/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "bundle_verify_helper.h"

#ifdef IS_SUPPORT_HAP_RUNNING

#include <algorithm>
#include <cstdlib>
#include <memory>
#include <utility>

#include "access_token_db_operator.h"
#include "accesstoken_common_log.h"
#include "accesstoken_id_manager.h"
#include "accesstoken_info_manager.h"
#include "accesstoken_info_utils.h"
#include "bundle_sign_info.h"
#include "data_translator.h"
#include "data_validator.h"
#include "hap_sign_verify_manager.h"
#include "hisysevent_adapter.h"
#include "kernel_and_db_transaction.h"
#include "multiple_mode_utils.h"
#include "permission_constraint_check.h"
#include "permission_data_brief.h"
#include "permission_kernel_utils.h"
#include "permission_map.h"
#include "spm_module_parser.h"
#include "time_util.h"

namespace OHOS {
namespace Security {
namespace AccessToken {

namespace {
constexpr int32_t INVALID_UID = -1;
// BriefPermData type bits: kernel-effect and has-value, same bits both verify call
// sites compose (single definition now that the boot path shares this helper).
constexpr uint32_t IS_KERNEL_EFFECT = (0x1 << 0);
constexpr uint32_t HAS_VALUE = (0x1 << 1);

// ======== anonymous-namespace helpers (extracted from boot_verify_scheduler.cpp) ========

HapTokenInfo ConvertToHapTokenInfo(const HapTokenInfoItem& item)
{
    HapTokenInfo hapInfo;
    hapInfo.tokenID = item.tokenId;
    hapInfo.userID = static_cast<int32_t>(item.userId);
    hapInfo.bundleName = item.bundleName;
    hapInfo.instIndex = static_cast<int32_t>(item.instIndex);
    hapInfo.dlpType = item.dlpType;
    hapInfo.apiVersion = item.apiVersion;
    hapInfo.uid = item.appUid;
    hapInfo.ver = static_cast<char>(item.version);
    hapInfo.tokenAttr = item.tokenAttr;
    return hapInfo;
}

void MergePreAuthPermissions(const PreAuthBundleInfo* preAuthInfo,
    std::vector<BriefPermData>& briefData, bool& isFixed)
{
    if (preAuthInfo == nullptr || preAuthInfo->permissions.empty()) {
        return;
    }
    for (auto& brief : briefData) {
        std::string permissionName = TransferOpcodeToPermission(brief.permCode);
        if (permissionName.empty()) {
            continue;
        }
        auto iter = preAuthInfo->permissions.find(permissionName);
        if (iter == preAuthInfo->permissions.end()) {
            continue;
        }
        BriefPermData newPerm = brief;
        newPerm.status = static_cast<int8_t>(PERMISSION_GRANTED);
        newPerm.flag = iter->second ? PERMISSION_PRE_AUTHORIZED_CANCELABLE : PERMISSION_SYSTEM_FIXED;
        PermissionDataBrief::GetInstance().UpdatePermStatus(brief, newPerm);
        if (brief.status != newPerm.status || brief.flag != newPerm.flag) {
            brief = newPerm;
            isFixed = true;
        }
    }
}

bool VerifyPreAuthSignature(const PreAuthBundleInfo* preAuthInfo,
    std::vector<TrustedBundleInfoInner>& trustedInfos)
{
    if (preAuthInfo == nullptr || preAuthInfo->appSignature.empty()) {
        return false;
    }
    HapSignVerifyManager& verifyManager = HapSignVerifyManager::GetInstance();
    for (auto& trustedInfo : trustedInfos) {
        if (verifyManager.ParseProvision(trustedInfo) == RET_SUCCESS &&
            trustedInfo.MatchAppSignature(preAuthInfo->appSignature)) {
            return true;
        }
    }
    return false;
}

// Apply one boot-staged pre-auth entry: an empty appSignature trusts the permission values
// directly; otherwise the signature must match the verified hap first.
void ApplyPreAuthInfo(const PreAuthBundleInfo& preAuthInfo, const VerifyPipelineData& data,
    std::vector<BriefPermData>& briefData, bool& isFixed)
{
    if (preAuthInfo.permissions.empty()) {
        return;
    }
    if (preAuthInfo.appSignature.empty()) {
        MergePreAuthPermissions(&preAuthInfo, briefData, isFixed);
        return;
    }
    // ParseProvision mutates the trusted infos, so a local copy is needed from the const pipeline data.
    std::vector<TrustedBundleInfoInner> trustedInfos = data.trustedInfos;
    if (VerifyPreAuthSignature(&preAuthInfo, trustedInfos)) {
        MergePreAuthPermissions(&preAuthInfo, briefData, isFixed);
    }
}

void FillUndefPerms(const BundleParam& param, const HapPolicy& policy,
    std::vector<GenericValues>& undefValues)
{
    for (const auto& status : policy.permStateList) {
        PermissionBriefDef briefDef;
        if (GetPermissionBriefDef(status.permissionName, briefDef) && briefDef.isEnable) {
            continue;
        }
        GenericValues value;
        value.Put(TokenFiledConst::FIELD_PERMISSION_NAME, status.permissionName);
        value.Put(TokenFiledConst::FIELD_APP_DISTRIBUTION_TYPE,
            Verify::AppDistTypeToString(static_cast<Verify::AppDistType>(param.distributionType)));
        auto aclIter = std::find(policy.aclRequestedList.begin(), policy.aclRequestedList.end(),
            status.permissionName);
        value.Put(TokenFiledConst::FIELD_ACL, aclIter != policy.aclRequestedList.end() ? 1 : 0);
        auto extendIter = policy.aclExtendedMap.find(status.permissionName);
        if (extendIter != policy.aclExtendedMap.end()) {
            value.Put(TokenFiledConst::FIELD_VALUE, extendIter->second);
        }
        undefValues.emplace_back(value);
    }
}

void BuildExtendedPermListFromPolicy(const HapPolicy& policy,
    std::vector<PermissionWithValue>& extendPermList)
{
    extendPermList.clear();
    for (const auto& [permissionName, value] : policy.aclExtendedMap) {
        PermissionBriefDef permissionBriefDef;
        if (!GetPermissionBriefDef(permissionName, permissionBriefDef) || !permissionBriefDef.isEnable) {
            continue;
        }
        PermissionWithValue item;
        item.permissionName = permissionName;
        item.value = value;
        extendPermList.emplace_back(item);
    }
}

void ConvertBriefPermDataToGenericValues(AccessTokenID tokenId,
    const std::vector<BriefPermData>& briefPermDataList, std::vector<GenericValues>& genericValuesList)
{
    uint64_t currentTimestamp = static_cast<uint64_t>(TimeUtil::GetCurrentTimestamp());
    for (const auto& data : briefPermDataList) {
        std::string permissionName = TransferOpcodeToPermission(data.permCode);
        if (permissionName.empty()) {
            continue;
        }
        GenericValues value;
        value.Put(TokenFiledConst::FIELD_TOKEN_ID, static_cast<int32_t>(tokenId));
        value.Put(TokenFiledConst::FIELD_PERMISSION_NAME, permissionName);
        value.Put(TokenFiledConst::FIELD_DEVICE_ID, "PHONE-001");
        value.Put(TokenFiledConst::FIELD_GRANT_IS_GENERAL, 1);
        value.Put(TokenFiledConst::FIELD_GRANT_STATE, static_cast<int32_t>(data.status));
        value.Put(TokenFiledConst::FIELD_GRANT_FLAG, static_cast<int32_t>(data.flag));
        value.Put(TokenFiledConst::FIELD_TIMESTAMP, static_cast<int64_t>(currentTimestamp));
        genericValuesList.emplace_back(value);
    }
}

bool IsExtendedPermListEqual(const std::vector<PermissionWithValue>& dbPerms,
    const std::vector<PermissionWithValue>& hapPerms)
{
    if (dbPerms.size() != hapPerms.size()) {
        return false;
    }
    std::map<std::string, std::string> dbPermMap;
    std::map<std::string, std::string> hapPermMap;
    for (const auto& perm : dbPerms) {
        dbPermMap[perm.permissionName] = perm.value;
    }
    for (const auto& perm : hapPerms) {
        hapPermMap[perm.permissionName] = perm.value;
    }
    return dbPermMap == hapPermMap;
}

void ConvertExtendPermToGenericValues(AccessTokenID tokenId,
    const std::vector<PermissionWithValue>& extendPermList, std::vector<GenericValues>& genericValuesList)
{
    for (const auto& extendPerm : extendPermList) {
        GenericValues value;
        value.Put(TokenFiledConst::FIELD_TOKEN_ID, static_cast<int32_t>(tokenId));
        value.Put(TokenFiledConst::FIELD_PERMISSION_NAME, extendPerm.permissionName);
        value.Put(TokenFiledConst::FIELD_VALUE, extendPerm.value);
        genericValuesList.emplace_back(value);
    }
}

void UpdateBundleSignInfoByTrustedInfos(BundleSignInfo& signInfo,
    const std::vector<uint32_t>& changedIndexList, const std::vector<TrustedBundleInfoInner>& trustedInfos)
{
    const size_t infoSize = trustedInfos.size();
    if (infoSize != signInfo.persistDataList.size() || infoSize != signInfo.moduleNameList.size() ||
        infoSize != signInfo.bundleType.size()) {
        return;
    }
    for (const auto& index : changedIndexList) {
        if (index >= infoSize || trustedInfos[index].bootstrapInfo == nullptr) {
            continue;
        }
        std::unique_ptr<uint8_t[]> dumpData(trustedInfos[index].bootstrapInfo->Dump());
        uint64_t dumpSize = trustedInfos[index].bootstrapInfo->GetSize();
        if (dumpData == nullptr || dumpSize == 0) {
            continue;
        }
        signInfo.persistDataList[index] = std::vector<uint8_t>(dumpData.get(), dumpData.get() + dumpSize);
        signInfo.moduleNameList[index] = trustedInfos[index].GetModuleName();
        signInfo.bundleType[index] = static_cast<uint32_t>(trustedInfos[index].GetBundleType());
    }
}

std::vector<DelInfo> BuildSignInfoDeleteInfos(const std::vector<BundleSignInfo>& infos)
{
    std::vector<DelInfo> delInfoVec;
    for (const auto& info : infos) {
        GenericValues condition;
        condition.Put(TokenFiledConst::FIELD_BUNDLE_NAME, info.bundleName);
        condition.Put(TokenFiledConst::FIELD_MODE, static_cast<int32_t>(info.mode));
        delInfoVec.emplace_back(
            DelInfo { AtmDataType::ACCESSTOKEN_HAP_PACKAGE_INFO, condition });
    }
    return delInfoVec;
}

// Merge by permCode: an existing entry is updated in place, a new one appended.
void MergeBriefPermData(std::vector<BriefPermData>& permBriefDataList, const BriefPermData& data)
{
    for (auto& item : permBriefDataList) {
        if (item.permCode == data.permCode) {
            item.status = data.status;
            item.flag = data.flag;
            item.type = data.type;
            return;
        }
    }
    permBriefDataList.emplace_back(data);
}

// Phase 1 of VerifySingleBundle: verify each hap's signature against its persisted
// bootstrap data and collect the trusted infos plus the changed indices.
int32_t VerifyHapSignInfoList(const BundleSignInfo& updatedInfo,
    std::vector<TrustedBundleInfoInner>& trustedInfos, std::vector<uint32_t>& changedIndexList)
{
    HapSignVerifyManager& verifyManager = HapSignVerifyManager::GetInstance();
    trustedInfos.reserve(updatedInfo.pathList.size());
    for (uint32_t i = 0; i < updatedInfo.pathList.size(); ++i) {
        TrustedBundleInfoInner trustedInfo;
        bool isChanged = false;
        trustedInfo.bootstrapInfo = std::make_shared<Security::Verify::BootstrapInfo>();
        trustedInfo.bootstrapInfo->Load(
            const_cast<uint8_t*>(updatedInfo.persistDataList[i].data()),
            updatedInfo.persistDataList[i].size());
        int32_t ret = verifyManager.CheckHapsSignInfo(
            HapSignVerifyManager::MakeVerifyParams(updatedInfo.pathList[i],
                Security::Verify::VerifyType::Fast, -1),
            true, trustedInfo, isChanged);
        if (ret != RET_SUCCESS) {
            LOGC(ATM_DOMAIN, ATM_TAG, "Verify hap sign failed, index=%{public}u, ret=%{public}d.", i, ret);
            return AccessTokenError::ERR_HAP_SIGN_VERIFY_FAILED;
        }
        trustedInfos.emplace_back(std::move(trustedInfo));
        if (isChanged) {
            changedIndexList.emplace_back(i);
        }
    }
    return RET_SUCCESS;
}

} // anonymous namespace

// ======== BundleVerifyHelper: VerifySingleBundle pipeline ========

int32_t BundleVerifyHelper::VerifySingleBundle(VerifyContext& ctx, const std::string& key,
    BundleSignInfo& updatedInfo, VerifiedBundleState& state)
{
    state.bundleName = updatedInfo.bundleName;
    HapSignVerifyManager& verifyManager = HapSignVerifyManager::GetInstance();

    // Phase 1: verify each hap's signature.
    std::vector<TrustedBundleInfoInner> trustedInfos;
    std::vector<uint32_t> changedIndexList;
    int32_t ret = VerifyHapSignInfoList(updatedInfo, trustedInfos, changedIndexList);
    if (ret != RET_SUCCESS) {
        return ret;
    }

    // Phase 2: cross-hap consistency.
    ret = verifyManager.CheckMultipleHaps(trustedInfos);
    if (ret != RET_SUCCESS) {
        LOGC(ATM_DOMAIN, ATM_TAG, "Check multiple haps failed, bundleName=%{public}s, ret=%{public}d.",
            key.c_str(), ret);
        return ret;
    }
    if (!trustedInfos.empty() && updatedInfo.bundleName != trustedInfos[0].GetBundleName()) {
        LOGC(ATM_DOMAIN, ATM_TAG, "Bundle name mismatch, bundleName=%{public}s, trusted=%{public}s.",
            key.c_str(), trustedInfos[0].GetBundleName().c_str());
        return AccessTokenError::ERR_HAP_SIGN_VERIFY_FAILED;
    }

    // Phase 3: update the sign info from verified profile data.
    if (!changedIndexList.empty()) {
        UpdateBundleSignInfoByTrustedInfos(updatedInfo, changedIndexList, trustedInfos);
        state.needUpdateSignInfo = true;
        std::lock_guard<std::mutex> lock(ctx.verifyMutex);
        ctx.bundleSignInfoMap[key] = updatedInfo;
    }

    // Phase 4: build the hap policy and bundle the pipeline data.
    VerifyPipelineData data;
    ret = verifyManager.BuildHapPolicy(trustedInfos, data.policy, data.param);
    if (ret != RET_SUCCESS) {
        LOGC(ATM_DOMAIN, ATM_TAG, "BuildHapPolicy failed, bundleName=%{public}s, ret=%{public}d.",
            key.c_str(), ret);
        return ret;
    }
    data.trustedInfos = std::move(trustedInfos);

    // Phase 5: reconcile the verify context.
    return ReconcileVerifiedBundleCache(ctx, key, data, state);
}

int32_t BundleVerifyHelper::ReconcileVerifiedBundleCache(VerifyContext& ctx, const std::string& key,
    const VerifyPipelineData& data, VerifiedBundleState& state)
{
    std::shared_ptr<BundleInfoInner> bundleInfo = nullptr;
    BundleNoCachedInfo noCachedInfo;
    AccessTokenInfoUtils::BuildBundleFullInfo(data.param, data.policy, bundleInfo, noCachedInfo);
    std::vector<PermissionWithValue> fixedExtendPerms;
    BuildExtendedPermListFromPolicy(data.policy, fixedExtendPerms);
    std::vector<GenericValues> undefValues;
    FillUndefPerms(data.param, data.policy, undefValues);

    std::lock_guard<std::mutex> lock(ctx.verifyMutex);
    auto bundleIter = ctx.bundleInfoMap.find(key);
    if (bundleIter == ctx.bundleInfoMap.end() || bundleIter->second == nullptr) {
        LOGC(ATM_DOMAIN, ATM_TAG, "Bundle info not exist, bundleName=%{public}s.", key.c_str());
        return ERR_BUNDLE_NOT_EXIST;
    }
    const auto tokenIds = bundleIter->second->tokenIds;

    for (const auto tokenId : tokenIds) {
        if (ctx.hapTokenInfoMap.find(tokenId) == ctx.hapTokenInfoMap.end()) {
            LOGC(ATM_DOMAIN, ATM_TAG, "Hap token info not exist, tokenId=%{public}u.", tokenId);
            return ERR_TOKENID_NOT_EXIST;
        }
        ReconcileHapTokenInfo(ctx, tokenId, data, state);
        ReconcilePermData(ctx, tokenId, data, bundleInfo, state);
        ReconcileExtendPerm(ctx, tokenId, fixedExtendPerms, state);
        ReconcileUndefPerm(ctx, tokenId, undefValues, state);
    }
    ctx.bundleNoCachedInfoMap[key] = noCachedInfo;
    bundleInfo->tokenIds = tokenIds;
    ctx.bundleInfoMap[key] = bundleInfo;
    return RET_SUCCESS;
}

void BundleVerifyHelper::ReconcileHapTokenInfo(VerifyContext& ctx, AccessTokenID tokenId,
    const VerifyPipelineData& data, VerifiedBundleState& state)
{
    HapTokenInfoItem fixedItem = ctx.hapTokenInfoMap[tokenId];
    bool hapInfoFixed = false;
    PermissionConstraintCheck::FixPersistentHapInfo(data.param, data.policy, fixedItem, hapInfoFixed);
    if (hapInfoFixed) {
        ctx.hapTokenInfoMap[tokenId] = fixedItem;
        state.needPersistHapInfo = true;
    }
}

void BundleVerifyHelper::ReconcilePermData(VerifyContext& ctx, AccessTokenID tokenId,
    const VerifyPipelineData& data, const std::shared_ptr<BundleInfoInner>& bundleInfo,
    VerifiedBundleState& state)
{
    // The bundle info built once by the caller (ReconcileVerifiedBundleCache) is reused
    // for every token, keeping the perm-fixing list consistent with the cached one.
    if (bundleInfo == nullptr) {
        return;
    }
    std::vector<BriefPermData> fixedPermBriefData = ctx.requestedPermData[tokenId];
    bool briefDataFixed = false;
    PermissionConstraintCheck::FixBriefPermData(
        *bundleInfo, ctx.hapTokenInfoMap[tokenId].dlpType, fixedPermBriefData, briefDataFixed);
    // Pre-auth: the reconcile entry staged under the bundle mode key is caller-delivered,
    // used directly without a signature check and wins over the boot entry for the same
    // bundle; the boot entry staged under the bundleName key is signature-gated.
    const std::string modeKey = MultipleModeUtils::GetBundleModeKey(data.param.bundleName,
        static_cast<int32_t>(MultipleModeUtils::GetTokenMode(
            static_cast<int32_t>(ctx.hapTokenInfoMap[tokenId].instIndex))));
    auto reconcileIter = ctx.preAuthReconcileMap.find(modeKey);
    if (reconcileIter != ctx.preAuthReconcileMap.end()) {
        MergePreAuthPermissions(&reconcileIter->second, fixedPermBriefData, briefDataFixed);
    } else {
        auto bootIter = ctx.preAuthBootMap.find(data.param.bundleName);
        if (bootIter != ctx.preAuthBootMap.end()) {
            ApplyPreAuthInfo(bootIter->second, data, fixedPermBriefData, briefDataFixed);
        }
    }
    if (briefDataFixed) {
        ctx.requestedPermData[tokenId] = fixedPermBriefData;
        state.needPersistPermState = true;
    }
}

void BundleVerifyHelper::ReconcileExtendPerm(VerifyContext& ctx, AccessTokenID tokenId,
    const std::vector<PermissionWithValue>& fixedExtendPerms, VerifiedBundleState& state)
{
    bool needUpdateExtendPerm = false;
    auto extendIter = ctx.extendedPermMap.find(tokenId);
    if (extendIter == ctx.extendedPermMap.end()) {
        needUpdateExtendPerm = !fixedExtendPerms.empty();
    } else {
        needUpdateExtendPerm = !IsExtendedPermListEqual(extendIter->second, fixedExtendPerms);
    }
    if (needUpdateExtendPerm) {
        ctx.extendedPermMap[tokenId] = fixedExtendPerms;
        state.needUpdateExtendPerm = true;
    }
}

void BundleVerifyHelper::ReconcileUndefPerm(VerifyContext& ctx, AccessTokenID tokenId,
    const std::vector<GenericValues>& undefValues, VerifiedBundleState& state)
{
    if (undefValues.empty()) {
        return;
    }
    std::vector<GenericValues> tokenUndefValues = undefValues;
    AccessTokenInfoUtils::AddTokenIdToUndefValues(tokenId, tokenUndefValues);
    ctx.undefinedPermMap[tokenId] = tokenUndefValues;
    state.needUpdateUndefineInfo = true;
}

// ======== BundleVerifyHelper: AddSpmDataAndCommitCache pipeline ========

int32_t BundleVerifyHelper::AddSpmDataAndCommitCache(VerifyContext& ctx, const std::string& key,
    const VerifiedBundleState& state, bool checkAppVerifyGate)
{
    int32_t ret = AddSpmDataForBundle(ctx, key, checkAppVerifyGate);
    if (ret != RET_SUCCESS) {
        return ret;
    }

    ret = PersistVerifiedBundleState(ctx, key, state);
    if (ret != RET_SUCCESS) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Failed to modify database, bundleName=%{public}s.", key.c_str());
        ReportSysCommonEventError(AccessTokenServiceStartSceneCode::PERSIST_BUNDLE_DATA, ret);
        return ret;
    }

    {
        std::lock_guard<std::mutex> lock(ctx.verifyMutex);
        FinishCommitBundleVerifyLocked(ctx, key);
    }
    ctx.verifyCondition.notify_all();
    return RET_SUCCESS;
}

void BundleVerifyHelper::HandleVerifyBundleFailure(VerifyContext& ctx, const std::string& key, int32_t ret)
{
    ReportSysCommonEventError(AccessTokenServiceStartSceneCode::VERIFY_HAP, ret);
    if (!AccessTokenInfoUtils::IsSystemSpmEnforcing()) {
        // Non-enforcing: load to the cache only — no kernel push, no db persist (the
        // verify failed; the db keeps the current rows).
        std::lock_guard<std::mutex> lock(ctx.verifyMutex);
        FinishCommitBundleVerifyLocked(ctx, key);
        return;
    }
    // Enforcing: the signature check failed — mark the bundle's tokens untrusted, with no
    // kernel push and no cache commit. The id manager call runs without ctx.verifyMutex.
    std::vector<AccessTokenID> tokenIds;
    {
        std::lock_guard<std::mutex> lock(ctx.verifyMutex);
        auto bundleIter = ctx.bundleInfoMap.find(key);
        if (bundleIter == ctx.bundleInfoMap.end() || bundleIter->second == nullptr) {
            LOGE(ATM_DOMAIN, ATM_TAG, "Change tokenId status failed, bundle info not exist, bundleName=%{public}s.",
                key.c_str());
            return;
        }
        tokenIds = bundleIter->second->tokenIds;
    }
    for (const auto tokenId : tokenIds) {
        int32_t statusRet = AccessTokenIDManager::GetInstance().ChangeTokenIdStatus(tokenId,
            TokenIdStatus::UNTRUSTED);
        if (statusRet != RET_SUCCESS) {
            LOGE(ATM_DOMAIN, ATM_TAG, "ChangeTokenIdStatus failed, tokenId=%{public}u, ret=%{public}d.",
                tokenId, statusRet);
        }
    }
}

void BundleVerifyHelper::ResetBundleVerifyStateOnFailure(VerifyContext& ctx, const std::string& key, int32_t ret)
{
    {
        std::lock_guard<std::mutex> lock(ctx.verifyMutex);
        ctx.isVerifyingMap[key] = false;
    }
    LOGE(ATM_DOMAIN, ATM_TAG, "Verify bundle failed, bundleName=%{public}s, ret=%{public}d.",
        key.c_str(), ret);
    ctx.verifyCondition.notify_all();
}

int32_t BundleVerifyHelper::AddSpmDataForBundle(VerifyContext& ctx, const std::string& key,
    bool checkAppVerifyGate)
{
    // checkAppVerifyGate: the boot side skips the push once the param is set; the
    // reconcile restore always pushes.
    if (!PermissionKernelUtils::IsKernelSupportSpm() ||
        (checkAppVerifyGate && AccessTokenInfoUtils::IsSystemAppVerified())) {
        return RET_SUCCESS;
    }

    SpmBuildResult result;
    int32_t ret = BuildSpmParams(ctx, key, result);
    if (ret != RET_SUCCESS) {
        return ret;
    }
    if (result.hapInfoCache.empty()) {
        return RET_SUCCESS;
    }

#ifdef SPM_DATA_ENABLE
    KernelAndDBWriteTransaction txn;
    ret = txn.StageKernelUpdate(result.params);
    // A kernel conflict is tolerated (the entry is already loaded).
    if (ret != RET_SUCCESS && ret != ERR_DATA_CONFLICT_WITH_KERNEL) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Update spm data failed, bundleName=%{public}s, ret=%{public}d.",
            key.c_str(), ret);
        return ret;
    }
    txn.Commit();
#endif
    return RET_SUCCESS;
}

int32_t BundleVerifyHelper::BuildSpmParams(VerifyContext& ctx, const std::string& key,
    SpmBuildResult& result)
{
    result = {};
    std::lock_guard<std::mutex> lock(ctx.verifyMutex);
    auto bundleIter = ctx.bundleInfoMap.find(key);
    auto noCachedIter = ctx.bundleNoCachedInfoMap.find(key);
    if (bundleIter == ctx.bundleInfoMap.end() || bundleIter->second == nullptr ||
        noCachedIter == ctx.bundleNoCachedInfoMap.end()) {
        return ERR_BUNDLE_NOT_EXIST;
    }
    result.noCachedInfo = noCachedIter->second;
    const auto tokenIds = bundleIter->second->tokenIds;
    result.hapInfoCache.reserve(tokenIds.size());
    result.permBriefDataListCache.reserve(tokenIds.size());
    result.extendPermListCache.reserve(tokenIds.size());
    result.params.reserve(tokenIds.size());
    for (const auto tokenId : tokenIds) {
        auto hapIter = ctx.hapTokenInfoMap.find(tokenId);
        auto permIter = ctx.requestedPermData.find(tokenId);
        if (hapIter == ctx.hapTokenInfoMap.end() || permIter == ctx.requestedPermData.end()) {
            return ERR_TOKENID_NOT_EXIST;
        }
        if (hapIter->second.appUid == INVALID_UID) {
            LOGC(ATM_DOMAIN, ATM_TAG,
                "bundleName=%{public}s, tokenId=%{public}u skip load to kernel.", key.c_str(), tokenId);
            ReportSysCommonEventError(AccessTokenServiceStartSceneCode::LOAD_SPM_DATA_TO_KERNEL,
                AccessTokenServiceStartErrorCode::UID_INVALID);
            continue;
        }
        result.hapInfoCache.emplace_back(ConvertToHapTokenInfo(hapIter->second));
        result.permBriefDataListCache.emplace_back(permIter->second);
        result.extendPermListCache.emplace_back(ctx.extendedPermMap[tokenId]);
        result.params.emplace_back(SpmDataParam {
            result.hapInfoCache.back(), result.noCachedInfo,
            result.permBriefDataListCache.back(), result.extendPermListCache.back() });
    }
    return RET_SUCCESS;
}

int32_t BundleVerifyHelper::PersistVerifiedBundleState(VerifyContext& ctx, const std::string& key,
    const VerifiedBundleState& state)
{
    if (!state.needUpdateSignInfo && !state.needPersistHapInfo && !state.needPersistPermState &&
        !state.needUpdateExtendPerm && !state.needUpdateUndefineInfo) {
        return RET_SUCCESS;
    }
    std::vector<DelInfo> delInfoVec;
    std::vector<AddInfo> addInfoVec;
    int32_t ret = BuildVerifiedBundlePersistInfo(ctx, key, state, delInfoVec, addInfoVec);
    if (ret != RET_SUCCESS) {
        return ret;
    }
    ret = AccessTokenDbOperator::DeleteAndInsertValues(delInfoVec, addInfoVec);
    if (ret != RET_SUCCESS) {
        return ret;
    }
    return RET_SUCCESS;
}

int32_t BundleVerifyHelper::PersistVerifiedBundleStates(VerifyContext& ctx,
    const std::vector<std::pair<std::string, VerifiedBundleState>>& bundleStates)
{
    if (bundleStates.empty()) {
        return RET_SUCCESS;
    }
    std::vector<DelInfo> delInfoVec;
    std::vector<AddInfo> addInfoVec;
    int32_t ret = RET_SUCCESS;
    for (const auto& [key, state] : bundleStates) {
        std::vector<DelInfo> currentDelInfoVec;
        std::vector<AddInfo> currentAddInfoVec;
        ret = BuildVerifiedBundlePersistInfo(ctx, key, state, currentDelInfoVec, currentAddInfoVec);
        if (ret != RET_SUCCESS) {
            ResetBundleVerifyStateOnFailure(ctx, key, ret);
            LOGE(ATM_DOMAIN, ATM_TAG, "Failed to build persist info %{public}s.", key.c_str());
            continue;
        }
        delInfoVec.insert(delInfoVec.end(), currentDelInfoVec.begin(), currentDelInfoVec.end());
        addInfoVec.insert(addInfoVec.end(), currentAddInfoVec.begin(), currentAddInfoVec.end());
    }
    ret = AccessTokenDbOperator::DeleteAndInsertValues(delInfoVec, addInfoVec);
    if (ret != RET_SUCCESS) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Failed to persist verified bundle states, ret=%{public}d.", ret);
        for (const auto& [key, state] : bundleStates) {
            (void)state;
            ResetBundleVerifyStateOnFailure(ctx, key, ret);
        }
    }
    return ret;
}

int32_t BundleVerifyHelper::BuildVerifiedBundlePersistInfo(VerifyContext& ctx, const std::string& key,
    const VerifiedBundleState& state, std::vector<DelInfo>& delInfoVec, std::vector<AddInfo>& addInfoVec)
{
    delInfoVec.clear();
    addInfoVec.clear();
    std::vector<AccessTokenID> tokenIds;
    {
        std::lock_guard<std::mutex> lock(ctx.verifyMutex);
        auto bundleIter = ctx.bundleInfoMap.find(key);
        if (bundleIter == ctx.bundleInfoMap.end() || bundleIter->second == nullptr) {
            return ERR_BUNDLE_NOT_EXIST;
        }
        tokenIds = bundleIter->second->tokenIds;
    }
    for (const auto tokenId : tokenIds) {
        BuildBundlePersistInfos(ctx, tokenId, state, delInfoVec, addInfoVec);
    }
    if (state.needUpdateSignInfo) {
        BuildSignInfoPersistInfo(ctx, key, delInfoVec, addInfoVec);
    }
    return RET_SUCCESS;
}

// ======== BundleVerifyHelper: per-table persist blocks (anonymous helpers) ========
namespace {

// One table's delete/insert infos for one token: hap token info rows.
void AppendHapInfoPersistInfos(VerifyContext& ctx, AccessTokenID tokenId, const GenericValues& condition,
    std::vector<DelInfo>& delInfoVec, std::vector<AddInfo>& addInfoVec)
{
    delInfoVec.emplace_back(DelInfo { AtmDataType::ACCESSTOKEN_HAP_TOKEN_INFO, condition });
    std::vector<GenericValues> hapInfoValues;
    {
        std::lock_guard<std::mutex> lock(ctx.verifyMutex);
        ctx.hapTokenInfoMap[tokenId].BuildAddValue(hapInfoValues);
    }
    if (!hapInfoValues.empty()) {
        addInfoVec.emplace_back(AddInfo { AtmDataType::ACCESSTOKEN_HAP_TOKEN_INFO, hapInfoValues });
    }
}

// One table's delete/insert infos for one token: permission state rows.
void AppendPermStatePersistInfos(VerifyContext& ctx, AccessTokenID tokenId, const GenericValues& condition,
    std::vector<DelInfo>& delInfoVec, std::vector<AddInfo>& addInfoVec)
{
    delInfoVec.emplace_back(DelInfo { AtmDataType::ACCESSTOKEN_PERMISSION_STATE, condition });
    std::vector<BriefPermData> permData;
    std::vector<GenericValues> permStateValues;
    {
        std::lock_guard<std::mutex> lock(ctx.verifyMutex);
        permData = ctx.requestedPermData[tokenId];
    }
    ConvertBriefPermDataToGenericValues(tokenId, permData, permStateValues);
    addInfoVec.emplace_back(AddInfo { AtmDataType::ACCESSTOKEN_PERMISSION_STATE, permStateValues });
}

// One table's delete/insert infos for one token: extended permission value rows.
void AppendExtendPermPersistInfos(VerifyContext& ctx, AccessTokenID tokenId, const GenericValues& condition,
    std::vector<DelInfo>& delInfoVec, std::vector<AddInfo>& addInfoVec)
{
    delInfoVec.emplace_back(DelInfo { AtmDataType::ACCESSTOKEN_PERMISSION_EXTEND_VALUE, condition });
    std::vector<PermissionWithValue> extendPermList;
    std::vector<GenericValues> extendPermValues;
    {
        std::lock_guard<std::mutex> lock(ctx.verifyMutex);
        auto iter = ctx.extendedPermMap.find(tokenId);
        if (iter != ctx.extendedPermMap.end()) {
            extendPermList = iter->second;
        }
    }
    ConvertExtendPermToGenericValues(tokenId, extendPermList, extendPermValues);
    if (!extendPermValues.empty()) {
        addInfoVec.emplace_back(
            AddInfo { AtmDataType::ACCESSTOKEN_PERMISSION_EXTEND_VALUE, extendPermValues });
    }
}

// One table's delete/insert infos for one token: undefined permission rows.
void AppendUndefPermPersistInfos(VerifyContext& ctx, AccessTokenID tokenId, const GenericValues& condition,
    std::vector<DelInfo>& delInfoVec, std::vector<AddInfo>& addInfoVec)
{
    delInfoVec.emplace_back(DelInfo { AtmDataType::ACCESSTOKEN_HAP_UNDEFINE_INFO, condition });
    std::vector<GenericValues> undefValues;
    {
        std::lock_guard<std::mutex> lock(ctx.verifyMutex);
        auto iter = ctx.undefinedPermMap.find(tokenId);
        if (iter != ctx.undefinedPermMap.end()) {
            undefValues = iter->second;
        }
    }
    if (!undefValues.empty()) {
        addInfoVec.emplace_back(AddInfo { AtmDataType::ACCESSTOKEN_HAP_UNDEFINE_INFO, undefValues });
    }
}
} // anonymous namespace

void BundleVerifyHelper::BuildBundlePersistInfos(VerifyContext& ctx, AccessTokenID tokenId,
    const VerifiedBundleState& state, std::vector<DelInfo>& delInfoVec, std::vector<AddInfo>& addInfoVec)
{
    GenericValues condition;
    condition.Put(TokenFiledConst::FIELD_TOKEN_ID, static_cast<int32_t>(tokenId));
    if (state.needPersistHapInfo) {
        AppendHapInfoPersistInfos(ctx, tokenId, condition, delInfoVec, addInfoVec);
    }
    if (state.needPersistPermState) {
        AppendPermStatePersistInfos(ctx, tokenId, condition, delInfoVec, addInfoVec);
    }
    if (state.needUpdateExtendPerm) {
        AppendExtendPermPersistInfos(ctx, tokenId, condition, delInfoVec, addInfoVec);
    }
    if (state.needUpdateUndefineInfo) {
        AppendUndefPermPersistInfos(ctx, tokenId, condition, delInfoVec, addInfoVec);
    }
}

void BundleVerifyHelper::BuildSignInfoPersistInfo(VerifyContext& ctx, const std::string& key,
    std::vector<DelInfo>& delInfoVec, std::vector<AddInfo>& addInfoVec)
{
    BundleSignInfo bundleSignInfo;
    {
        std::lock_guard<std::mutex> lock(ctx.verifyMutex);
        auto iter = ctx.bundleSignInfoMap.find(key);
        if (iter != ctx.bundleSignInfoMap.end()) {
            bundleSignInfo = iter->second;
        }
    }
    auto signInfoDelInfos = BuildSignInfoDeleteInfos({ bundleSignInfo });
    delInfoVec.insert(delInfoVec.end(), signInfoDelInfos.begin(), signInfoDelInfos.end());
    std::vector<GenericValues> values;
    bundleSignInfo.ToGenericValues(values);
    if (!values.empty()) {
        addInfoVec.emplace_back(AddInfo { AtmDataType::ACCESSTOKEN_HAP_PACKAGE_INFO, values });
    }
}

void BundleVerifyHelper::FinishCommitBundleVerifyLocked(VerifyContext& ctx, const std::string& key)
{
    if (ctx.isVerifiedMap[key]) {
        return;
    }
    CommitBundleCacheLocked(ctx, key);
    ctx.isVerifiedMap[key] = true;
    ctx.isVerifyingMap[key] = false;
}

void BundleVerifyHelper::CommitBundleCacheLocked(VerifyContext& ctx, const std::string& key)
{
    auto bundleIter = ctx.bundleInfoMap.find(key);
    if (bundleIter == ctx.bundleInfoMap.end() || bundleIter->second == nullptr) {
        return;
    }
    std::vector<AccessTokenInfoManager::HapTokenRestoreData> tokenRestoreDataList;
    for (const auto tokenId : bundleIter->second->tokenIds) {
        auto hapIter = ctx.hapTokenInfoMap.find(tokenId);
        if (hapIter == ctx.hapTokenInfoMap.end()) {
            continue;
        }
        (void)PermissionKernelUtils::AddHapPermToKernel(tokenId, ctx.requestedPermData[tokenId]);
        AccessTokenInfoManager::HapTokenRestoreData restoreData;
        restoreData.hapTokenInfoItem = hapIter->second;
        restoreData.requestedPermData = ctx.requestedPermData[tokenId];
        auto extendedPermIter = ctx.extendedPermMap.find(tokenId);
        if (extendedPermIter != ctx.extendedPermMap.end()) {
            restoreData.extendedPermList = extendedPermIter->second;
        }
        tokenRestoreDataList.emplace_back(restoreData);
        (void)AccessTokenIDManager::GetInstance().ChangeTokenIdStatus(tokenId, TokenIdStatus::ACTIVE);
    }
    AccessTokenInfoManager::GetInstance().RestoreHapCache(tokenRestoreDataList);
}

// ======== BundleVerifyHelper: per-bundle rebuild from the db (anonymous helpers) ========
namespace {

// Token-level data collected by the per-bundle rebuild, then applied to the context.
struct RebuildTokenData {
    std::vector<AccessTokenID> tokenIds;
    std::map<AccessTokenID, HapTokenInfoItem> tokenItems;
    std::map<AccessTokenID, std::vector<BriefPermData>> permDataMap;
    std::map<AccessTokenID, std::vector<PermissionWithValue>> extendPermMap;
};

// Build one token row for the rebuild; false when the row is filtered out (empty
// bundle name, reserved token, or mode mismatch).
bool BuildRebuildTokenItem(const GenericValues& tokenValue, const BundleSignInfo& signInfo,
    HapTokenInfoItem& item)
{
    int32_t mode = static_cast<int32_t>(
        MultipleModeUtils::GetTokenMode(tokenValue.GetInt(TokenFiledConst::FIELD_INST_INDEX)));
    item.tokenId = static_cast<AccessTokenID>(tokenValue.GetInt(TokenFiledConst::FIELD_TOKEN_ID));
    item.userId = static_cast<uint32_t>(tokenValue.GetInt(TokenFiledConst::FIELD_USER_ID));
    item.bundleName = tokenValue.GetString(TokenFiledConst::FIELD_BUNDLE_NAME);
    item.reserved = static_cast<ReservedType>(tokenValue.GetInt(TokenFiledConst::FIELD_RESERVED));
    if (item.bundleName.empty() || item.reserved != ReservedType::NONE ||
        mode != static_cast<int32_t>(signInfo.mode)) {
        return false;
    }
    item.apiVersion = tokenValue.GetInt(TokenFiledConst::FIELD_API_VERSION);
    item.instIndex = static_cast<uint32_t>(tokenValue.GetInt(TokenFiledConst::FIELD_INST_INDEX));
    item.dlpType = static_cast<HapDlpType>(tokenValue.GetInt(TokenFiledConst::FIELD_DLP_TYPE));
    item.appId = tokenValue.GetString(TokenFiledConst::FIELD_APP_ID);
    item.version = static_cast<uint32_t>(tokenValue.GetInt(TokenFiledConst::FIELD_TOKEN_VERSION));
    item.tokenAttr = static_cast<uint32_t>(tokenValue.GetInt(TokenFiledConst::FIELD_TOKEN_ATTR));
    item.apl = static_cast<ATokenAplEnum>(tokenValue.GetInt(TokenFiledConst::FIELD_APL));
    item.deviceId = tokenValue.GetString(TokenFiledConst::FIELD_DEVICE_ID);
    item.appUid = tokenValue.GetInt(TokenFiledConst::FIELD_UID);
    return true;
}

// Load and collect the bundle's active token rows (token info + perm state + extended
// perm) from the db; false when the query fails or no active token rows remain.
bool CollectRebuildTokenData(const BundleSignInfo& signInfo, RebuildTokenData& data)
{
    GenericValues condition;
    condition.Put(TokenFiledConst::FIELD_BUNDLE_NAME, signInfo.bundleName);
    std::vector<GenericValues> hapTokenResults;
    int32_t ret = AccessTokenDbOperator::Find(AtmDataType::ACCESSTOKEN_HAP_TOKEN_INFO, condition, hapTokenResults);
    if (ret != RET_SUCCESS) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Query hap token rows failed, bundleName=%{public}s, ret=%{public}d.",
            signInfo.bundleName.c_str(), ret);
        return false;
    }
    for (const auto& tokenValue : hapTokenResults) {
        HapTokenInfoItem item;
        if (!BuildRebuildTokenItem(tokenValue, signInfo, item)) {
            continue;
        }
        AccessTokenID tokenId = item.tokenId;
        GenericValues tokenCondition;
        tokenCondition.Put(TokenFiledConst::FIELD_TOKEN_ID, static_cast<int32_t>(tokenId));
        std::vector<GenericValues> permStateResults;
        std::vector<GenericValues> extendResults;
        if (AccessTokenDbOperator::Find(
            AtmDataType::ACCESSTOKEN_PERMISSION_STATE, tokenCondition, permStateResults) != RET_SUCCESS) {
            continue;
        }
        if (AccessTokenDbOperator::Find(
            AtmDataType::ACCESSTOKEN_PERMISSION_EXTEND_VALUE, tokenCondition, extendResults) != RET_SUCCESS) {
            continue;
        }
        std::vector<BriefPermData> briefPermData;
        BundleVerifyHelper::BuildBriefPermDataFromDb(permStateResults, briefPermData);
        std::vector<PermissionWithValue> extendPerms;
        for (const auto& permValue : extendResults) {
            PermissionWithValue perm;
            if (DataTranslator::TranslationIntoExtendedPermission(permValue, perm) == RET_SUCCESS) {
                extendPerms.emplace_back(perm);
            }
        }
        data.tokenIds.emplace_back(tokenId);
        data.tokenItems[tokenId] = item;
        data.permDataMap[tokenId] = briefPermData;
        data.extendPermMap[tokenId] = extendPerms;
    }
    return !data.tokenIds.empty();
}

// Apply the rebuilt data to the context under its lock, staging the caller-delivered
// pre-authorization atomically with the rebuild.
void ApplyRebuildToContext(VerifyContext& ctx, const std::string& key, const BundleSignInfo& signInfo,
    const PreAuthBundleInfo& preAuthInfo, const RebuildTokenData& data)
{
    std::lock_guard<std::mutex> lock(ctx.verifyMutex);
    auto& bundleInfo = ctx.bundleInfoMap[key];
    if (bundleInfo == nullptr) {
        bundleInfo = std::make_shared<BundleInfoInner>();
    }
    for (const auto tokenId : data.tokenIds) {
        bundleInfo->tokenIds.emplace_back(tokenId);
        ctx.hapTokenInfoMap[tokenId] = data.tokenItems.at(tokenId);
        ctx.requestedPermData[tokenId] = data.permDataMap.at(tokenId);
        ctx.extendedPermMap[tokenId] = data.extendPermMap.at(tokenId);
    }
    ctx.bundleNoCachedInfoMap[key].apl = data.tokenItems.at(data.tokenIds.front()).apl;
    ctx.bundleSignInfoMap[key] = signInfo;
    // Stage the caller-delivered pre-authorization (F-SCOPE-7) under the bundle mode key
    // into the reconcile map, atomically with the rebuild: the worker reads it under the
    // same mutex in ReconcilePermData, with no signature check.
    ctx.preAuthReconcileMap[key] = preAuthInfo;
    ctx.isVerifiedMap[key] = false;
    ctx.isVerifyingMap[key] = false;
}
} // anonymous namespace

bool BundleVerifyHelper::RebuildBundleVerifyContext(VerifyContext& ctx, const std::string& key,
    const BundleSignInfo& signInfo, const PreAuthBundleInfo& preAuthInfo)
{
    // Per-bundle indexed read: sign info is persisted by the caller, token/perm data is
    // queried by bundleName+mode (index hit, no full table scan).
    RebuildTokenData data;
    if (!CollectRebuildTokenData(signInfo, data)) {
        return false;
    }
    ApplyRebuildToContext(ctx, key, signInfo, preAuthInfo, data);
    return true;
}

void BundleVerifyHelper::BuildBriefPermDataFromDb(const std::vector<GenericValues>& permStateValues,
    std::vector<BriefPermData>& briefPermData)
{
    // Full translation (same as the boot read chain): resolve and validate each permission
    // name, then carry permCode, status/flag and type bits; undefined rows are skipped.
    briefPermData.clear();
    for (const auto& stateValue : permStateValues) {
        PermissionStatus state;
        if (DataTranslator::TranslationIntoPermissionStatus(stateValue, state) != RET_SUCCESS) {
            continue;
        }
        uint32_t permCode = 0;
        PermissionBriefDef briefDef;
        if (!GetPermissionBriefDef(state.permissionName, briefDef, permCode) || !briefDef.isEnable) {
            LOGW(ATM_DOMAIN, ATM_TAG, "Permission %{public}s is invalid or disabled, skip.",
                state.permissionName.c_str());
            continue;
        }

        BriefPermData data {};
        data.status = static_cast<int8_t>(state.grantStatus);
        data.permCode = static_cast<uint16_t>(permCode);
        data.flag = state.grantFlag;
        if (briefDef.isKernelEffect) {
            data.type |= IS_KERNEL_EFFECT;
        }
        if (briefDef.hasValue) {
            data.type |= HAS_VALUE;
        }
        MergeBriefPermData(briefPermData, data);
    }
}

} // namespace AccessToken
} // namespace Security
} // namespace OHOS

#endif // IS_SUPPORT_HAP_RUNNING
