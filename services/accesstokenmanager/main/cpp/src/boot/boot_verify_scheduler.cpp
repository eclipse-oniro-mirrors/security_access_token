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

#include "boot_verify_scheduler.h"

#include <algorithm>
#include <chrono>
#include <memory>
#include <set>
#include <thread>
#include <unistd.h>
#include <utility>

#include "access_token_error.h"
#include "accesstoken_common_log.h"
#include "accesstoken_id_manager.h"
#include "uid_utils.h"
#include "accesstoken_info_manager.h"
#include "accesstoken_migration_manager.h"
#ifdef IS_SUPPORT_HAP_RUNNING
#include "bundle_verify_helper.h"
#endif
#include "add_spm_data_task.h"
#include "data_translator.h"
#include "data_validator.h"
#include "hisysevent_adapter.h"
#include "json_parse_loader.h"
#include "libraryloader.h"
#if defined(IS_SUPPORT_HAP_RUNNING)
#include "rebuild_database_scheduler.h"
#include "hap_sign_verify_helper.h"
#include "multiple_mode_utils.h"
#include "permission_map.h"
#include "permission_constraint_check.h"
#include "permission_data_brief.h"
#include "permission_manager.h"
#include "pre_authorization_parser.h"
#endif
#include "accesstoken_info_utils.h"
#include "kernel_and_db_transaction.h"
#include "parameter.h"
#include "time_util.h"
#include "user_policy_manager.h"

namespace OHOS {
namespace Security {
namespace AccessToken {

// Constructor is in the common section: the executor is needed in both variants.
BootVerifyScheduler::BootVerifyScheduler()
    : executor_(std::make_unique<AsyncVerifyExecutor>("boot_verify"))
{
    // The boot batch is one-shot: the worker exits as soon as the queue drains, releasing
    // the whole migrated context right after the batch-complete callback runs.
    executor_->SetIdleExitSeconds(0);
}

void BootVerifyScheduler::SetVerifyFinishedFunc(std::function<void()> func)
{
    handleVerifyFinishedFunc_ = func;
    executor_->SetHandleThreadExitFunc(handleVerifyFinishedFunc_);
}

bool BootVerifyScheduler::IsVerifyFinished()
{
    return executor_->IsThreadFinished();
}

#if !defined(IS_SUPPORT_HAP_RUNNING)
BootVerifyScheduler& BootVerifyScheduler::GetInstance()
{
    static BootVerifyScheduler instance;
    return instance;
}

int32_t BootVerifyScheduler::VerifyBundleSignInfoWhenStart(uint32_t& hapSize)
{
    (void)hapSize;
    return RET_SUCCESS;
}

void BootVerifyScheduler::StartVerifyNormalBundleListAsync()
{}

int32_t BootVerifyScheduler::PreVerifyBundle(const std::string& bundleName)
{
    (void)bundleName;
    return RET_SUCCESS;
}

int32_t BootVerifyScheduler::PreVerifyBundle(const std::string& bundleName, int32_t instIndex)
{
    return executor_->PreVerifyBundle(bundleName, instIndex);
}

int32_t BootVerifyScheduler::PreVerifyBundle(uint32_t tokenID)
{
    (void)tokenID;
    return RET_SUCCESS;
}

int32_t BootVerifyScheduler::PreVerifyBundle(int32_t appUid)
{
    (void)appUid;
    return RET_SUCCESS;
}

bool BootVerifyScheduler::GetBootVerifyTokenIdentities(std::vector<HapTokenIdentity>& infos)
{
    (void)infos;
    // Verify capability not enabled: the boot source is unavailable, the caller serves from
    // the AccessTokenInfoManager cache.
    return false;
}
#else
namespace {
constexpr uint32_t VERIFY_THREAD_COUNT = 4;
constexpr AccessTokenID INVALID_TOKEN_ID = 0;
constexpr int32_t INVALID_UID = -1;
constexpr int32_t VERIFY_WAIT_TIMEOUT_SECONDS = 3;
// The upper 32 bits of the full token id are tokenAttr; the low 32 bits are the token id.
constexpr int32_t TOKEN_ATTR_SHIFT_BITS = 32;
const std::string APP_DISTRIBUTION_TYPE_ENTERPRISE_MDM = "enterprise_mdm";
const std::string APP_DISTRIBUTION_TYPE_ENTERPRISE_NORMAL = "enterprise_normal";
const std::string APP_DISTRIBUTION_TYPE_NONE = "none";

#if defined(IS_SUPPORT_HAP_RUNNING)
// Rebuild database phase: merge the pre-authorized permissions from
// install_list_permissions.json into brief perm data (signature-verified first).

void ReportNormalBundleVerifyFinish(uint32_t hapSize)
{
    InitDfxInfo dfxInfo = {};
    dfxInfo.hapSize = hapSize;
    ReportSysEventServiceStart(dfxInfo);
}

} // namespace

BootVerifyScheduler& BootVerifyScheduler::GetInstance()
{
    static BootVerifyScheduler instance;
    return instance;
}

bool BootVerifyScheduler::CheckAndSetVerifyState(const std::vector<std::string>& keys)
{
    if (keys.empty()) {
        return true;
    }
    std::vector<std::string> pendingKeys = keys;
    constexpr int32_t MAX_CLAIM_ATTEMPTS = 3;
    for (int32_t attempt = 0; attempt < MAX_CLAIM_ATTEMPTS; ++attempt) {
        std::vector<std::string> inFlightKeys;
        executor_->CheckAndSetVerifyState(pendingKeys, inFlightKeys);
        if (inFlightKeys.empty()) {
            return true;
        }
        // Only the still in-flight keys are waited on (bounded per key, the wait returns
        // early once the boot verify notifies); the others were already claimed.
        for (const auto& key : inFlightKeys) {
            executor_->WaitForNotVerifying(key, VERIFY_WAIT_TIMEOUT_SECONDS);
        }
        pendingKeys = std::move(inFlightKeys);
    }
    LOGE(ATM_DOMAIN, ATM_TAG, "Boot verify still in-flight after wait, keyNum=%{public}zu.",
        pendingKeys.size());
    return false;
}

bool BootVerifyScheduler::GetBootVerifyTokenIdentities(std::vector<HapTokenIdentity>& infos)
{
    if (isAllHapBundlesVerified_) {
        return false;
    }
    infos.clear();
    // Read from BOTH contexts: before the whole-map migration all data is in the
    // scheduler's context; after it, in the executor's until the worker releases it.
    {
        std::lock_guard<std::mutex> lock(executor_->context_.verifyMutex);
        for (const auto& item : executor_->context_.hapTokenInfoMap) {
            const HapTokenInfoItem& tokenItem = item.second;
            if (tokenItem.bundleName.empty() || tokenItem.reserved != ReservedType::NONE) {
                continue;
            }
            HapTokenIdentity info;
            info.baseInfo.userID = static_cast<int32_t>(tokenItem.userId);
            info.baseInfo.bundleName = tokenItem.bundleName;
            info.baseInfo.instIndex = static_cast<int32_t>(tokenItem.instIndex);
            info.identity.tokenId = (static_cast<uint64_t>(tokenItem.tokenAttr) << TOKEN_ATTR_SHIFT_BITS) |
                tokenItem.tokenId;
            info.identity.uid = -1;
            info.identity.appUid = tokenItem.appUid;
            infos.emplace_back(info);
        }
    }
    return true;
}

int32_t BootVerifyScheduler::LoadVerifyDataFromDb()
{
    GenericValues conditionValue;
    std::vector<GenericValues> hapTokenRes;
    std::vector<GenericValues> permStateRes;
    std::vector<GenericValues> extendedPermRes;
    int32_t ret = AccessTokenDbOperator::Find(AtmDataType::ACCESSTOKEN_HAP_TOKEN_INFO, conditionValue, hapTokenRes);
    if (ret != RET_SUCCESS) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Load hap token info failed, ret=%{public}d.", ret);
        return ret;
    }
#if defined(SPM_DATA_ENABLE) && defined(IS_SUPPORT_HAP_RUNNING)
    // The empty-device migration completion decision runs here on the already-queried
    // table state; Initialize also settles the manager flags for the rest of the boot chain.
    AccessTokenMigrationManager::GetInstance().Initialize(hapTokenRes.empty());
    migrationCompleted_.store(AccessTokenMigrationManager::GetInstance().IsMigrationCompleted());
#endif
    ret = AccessTokenDbOperator::Find(AtmDataType::ACCESSTOKEN_PERMISSION_STATE, conditionValue, permStateRes);
    if (ret != RET_SUCCESS) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Load permission state failed, ret=%{public}d.", ret);
        return ret;
    }
    ret = AccessTokenDbOperator::Find(
        AtmDataType::ACCESSTOKEN_PERMISSION_EXTEND_VALUE, conditionValue, extendedPermRes);
    if (ret != RET_SUCCESS) {
        LOGW(ATM_DOMAIN, ATM_TAG, "Load extended permission failed, ret=%{public}d.", ret);
        extendedPermRes.clear();
    }
    std::vector<GenericValues> hapInfoRes;
#ifdef SPM_DATA_ENABLE
    ret = AccessTokenDbOperator::Find(AtmDataType::ACCESSTOKEN_HAP_PACKAGE_INFO, conditionValue, hapInfoRes);
    if (ret != RET_SUCCESS) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Get bundle sign info failed, ret=%{public}d.", ret);
        return ret;
    }
#endif
    return InitVerifyDataFromDbResults(hapTokenRes, permStateRes, extendedPermRes, hapInfoRes);
}

int32_t BootVerifyScheduler::InitVerifyDataFromDbResults(const std::vector<GenericValues>& hapTokenRes,
    const std::vector<GenericValues>& permStateRes, const std::vector<GenericValues>& extendedPermRes,
    const std::vector<GenericValues>& hapInfoRes)
{
    InitBundleVerifyContext(hapTokenRes, permStateRes, extendedPermRes);
    return InitBundleSignInfoMapFromResults(hapInfoRes);
}

void BootVerifyScheduler::InitBundleVerifyContext(const std::vector<GenericValues>& hapTokenRes,
    const std::vector<GenericValues>& permStateRes, const std::vector<GenericValues>& extendedPermRes)
{
    std::map<AccessTokenID, std::vector<GenericValues>> permStateMap;
    std::map<AccessTokenID, std::vector<GenericValues>> extendedPermMap;
    InitPermStateContext(permStateRes, permStateMap);
    InitExtendedPermContext(extendedPermRes, extendedPermMap);
    InitHapTokenContext(hapTokenRes, permStateMap, extendedPermMap);
}

void BootVerifyScheduler::ClearBundleVerifyContext()
{
    std::lock_guard<std::mutex> lock(context_.verifyMutex);
    context_.ReleaseData();
    highPrivilegeBundleList_.clear();
    normalBundleList_.clear();
    verifyPriorityBundles_.clear();
    appUidSet_.clear();
#ifdef SPM_DATA_ENABLE
    pendingReassignTokens_.clear();
#endif
}

void BootVerifyScheduler::InitPermStateContext(const std::vector<GenericValues>& permStateRes,
    std::map<AccessTokenID, std::vector<GenericValues>>& permStateMap)
{
    for (const auto& permStateValue : permStateRes) {
        AccessTokenID tokenId = static_cast<AccessTokenID>(permStateValue.GetInt(TokenFiledConst::FIELD_TOKEN_ID));
        permStateMap[tokenId].emplace_back(permStateValue);
    }
}

void BootVerifyScheduler::InitExtendedPermContext(const std::vector<GenericValues>& extendedPermRes,
    std::map<AccessTokenID, std::vector<GenericValues>>& extendedPermMap)
{
    for (const auto& permValue : extendedPermRes) {
        AccessTokenID tokenId = static_cast<AccessTokenID>(permValue.GetInt(TokenFiledConst::FIELD_TOKEN_ID));
        extendedPermMap[tokenId].emplace_back(permValue);
        PermissionWithValue perm;
        if (DataTranslator::TranslationIntoExtendedPermission(permValue, perm) != RET_SUCCESS) {
            LOGD(ATM_DOMAIN, ATM_TAG, "Translate extended permission failed, tokenId=%{public}u.", tokenId);
            continue;
        }
        if (!IsDefinedPermissionInner(perm.permissionName)) {
            LOGE(ATM_DOMAIN, ATM_TAG, "Permission %{public}s is not defined, tokenId=%{public}u.",
                perm.permissionName.c_str(), tokenId);
            continue;
        }
        context_.extendedPermMap[tokenId].emplace_back(perm);
    }
}

void BootVerifyScheduler::InitHapTokenContext(const std::vector<GenericValues>& hapTokenRes,
    const std::map<AccessTokenID, std::vector<GenericValues>>& permStateMap,
    const std::map<AccessTokenID, std::vector<GenericValues>>& extendedPermMap)
{
    for (const auto& tokenValue : hapTokenRes) {
        if (!InitSingleHapTokenContext(tokenValue, permStateMap, extendedPermMap)) {
            continue;
        }
    }
}

bool BootVerifyScheduler::InitHapInfoAppUid(const std::string& bundleName, AccessTokenID tokenId,
    int32_t appUid)
{
    if (appUid <= 0) {
        return true;
    }

    if (appUidSet_.count(appUid) == 0) {
        appUidSet_.insert(appUid);
        AccessTokenIDManager::GetInstance().InitSingleBundleIdCache(appUid);
        return true;
    }
    LOGC(ATM_DOMAIN, ATM_TAG,
        "Duplicate appUid found for bundleName=%{public}s, tokenId=%{public}u, appUid=%{public}d.",
        bundleName.c_str(), tokenId, appUid);
    ReportSysCommonEventError(AccessTokenServiceStartSceneCode::REGISTER_UID,
        AccessTokenServiceStartErrorCode::UID_CONFLICT);
    // No inline reassignment: the caller defers this token and the fresh uid is allocated
    // in CompletePendingAppUidReassign after the whole db read registers all uids.
    return false;
}

#ifdef SPM_DATA_ENABLE
void BootVerifyScheduler::DeferDuplicateAppUidToken(const std::string& bundleName, AccessTokenID tokenId,
    const GenericValues& tokenValue, bool isReservedToken, const std::vector<BriefPermData>& briefPermData)
{
    PendingReassignToken pending;
    pending.bundleName = bundleName;
    pending.tokenId = tokenId;
    pending.userId = tokenValue.GetInt(TokenFiledConst::FIELD_USER_ID);
    pending.oldAppUid = tokenValue.GetInt(TokenFiledConst::FIELD_UID);
    pending.isReservedToken = isReservedToken;
    pending.tokenValue = tokenValue;
    pending.briefPermData = briefPermData;
    pendingReassignTokens_.emplace_back(pending);
}

void BootVerifyScheduler::PersistReassignedTokenUid(AccessTokenID tokenId, const GenericValues& tokenValue)
{
    GenericValues condition;
    condition.Put(TokenFiledConst::FIELD_TOKEN_ID, static_cast<int32_t>(tokenId));
    std::vector<DelInfo> delInfoVec;
    delInfoVec.emplace_back(DelInfo { AtmDataType::ACCESSTOKEN_HAP_TOKEN_INFO, condition });
    std::vector<GenericValues> addValues;
    addValues.emplace_back(tokenValue);
    std::vector<AddInfo> addInfoVec;
    addInfoVec.emplace_back(AddInfo { AtmDataType::ACCESSTOKEN_HAP_TOKEN_INFO, addValues });
    if (AccessTokenDbOperator::DeleteAndInsertValues(delInfoVec, addInfoVec) == RET_SUCCESS) {
        return;
    }
    // Keep the in-memory reassign for this boot; the old row makes the conflict
    // reappear on the next boot.
    LOGC(ATM_DOMAIN, ATM_TAG, "Persist reassigned uid failed, tokenId=%{public}u.", tokenId);
    ReportSysCommonEventError(AccessTokenServiceStartSceneCode::PERSIST_BUNDLE_DATA, RET_FAILED);
}

void BootVerifyScheduler::CompletePendingAppUidReassign()
{
    for (const auto& pending : pendingReassignTokens_) {
        int32_t newAppUid = pending.oldAppUid;
        if (AccessTokenIDManager::GetInstance().AllocAppUid(pending.userId, newAppUid) != RET_SUCCESS) {
            LOGE(ATM_DOMAIN, ATM_TAG,
                "Reassign appUid failed, fallback to skip, bundleName=%{public}s, tokenId=%{public}u.",
                pending.bundleName.c_str(), pending.tokenId);
            continue;
        }
        LOGI(ATM_DOMAIN, ATM_TAG, "Duplicate appUid reassigned, tokenId=%{public}u, appUid=%{public}d.",
            pending.tokenId, newAppUid);
        GenericValues tokenValue = pending.tokenValue;
        tokenValue.Remove(TokenFiledConst::FIELD_UID);
        tokenValue.Put(TokenFiledConst::FIELD_UID, newAppUid);
        // Persist-first: a uid-only change never sets needPersistHapInfo in the verify
        // pipeline, so the row is durable here (Kernel→DB→Cache order).
        PersistReassignedTokenUid(pending.tokenId, tokenValue);
        if (pending.isReservedToken) {
            // Reserved tokens stay out of the verify context; only the uid slot matters.
            continue;
        }
        HapTokenInfoItem hapTokenInfoItem;
        if (!BuildHapTokenInfoItemFromDb(pending.tokenId, tokenValue, hapTokenInfoItem)) {
            LOGE(ATM_DOMAIN, ATM_TAG, "Build hap token info failed, tokenId=%{public}u.", pending.tokenId);
            continue;
        }
        context_.hapTokenInfoMap[pending.tokenId] = hapTokenInfoItem;
        context_.requestedPermData[pending.tokenId] = pending.briefPermData;
        UpdateBundleVerifyContext(pending.bundleName, pending.tokenId, tokenValue, pending.briefPermData);
    }
    pendingReassignTokens_.clear();
}
#endif

// Consume a reserved token row from the db read: register the reserved info (and defer
// the duplicate-uid case under SPM). True when the caller must skip this row.
bool BootVerifyScheduler::ConsumeReservedToken(const std::string& bundleName,
    AccessTokenID tokenId, const GenericValues& tokenValue)
{
    bool isReservedToken = false;
    AccessTokenInfoManager::GetInstance().AddReservedHapInfoFromDbValues(tokenValue, isReservedToken);
    if (!isReservedToken) {
        return false;
    }
#ifdef SPM_DATA_ENABLE
    int32_t appUid = tokenValue.GetInt(TokenFiledConst::FIELD_UID);
    if (!InitHapInfoAppUid(bundleName, tokenId, appUid)) {
        DeferDuplicateAppUidToken(bundleName, tokenId, tokenValue, true, {});
    }
#endif
    return true;
}

bool BootVerifyScheduler::InitSingleHapTokenContext(const GenericValues& tokenValue,
    const std::map<AccessTokenID, std::vector<GenericValues>>& permStateMap,
    const std::map<AccessTokenID, std::vector<GenericValues>>& extendedPermMap)
{
    const std::string bundleName = tokenValue.GetString(TokenFiledConst::FIELD_BUNDLE_NAME);
    AccessTokenID tokenId = static_cast<AccessTokenID>(tokenValue.GetInt(TokenFiledConst::FIELD_TOKEN_ID));
    if (bundleName.empty() || tokenId == INVALID_TOKEN_ID) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Init token context failed, bundleName=%{public}s, tokenId=%{public}u.",
            bundleName.c_str(), tokenId);
        return false;
    }
    if (ConsumeReservedToken(bundleName, tokenId, tokenValue)) {
        return false;
    }

    HapTokenInfoItem hapTokenInfoItem;
    if (!BuildHapTokenInfoItemFromDb(tokenId, tokenValue, hapTokenInfoItem)) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Build hap token info failed, tokenId=%{public}u.", tokenId);
        return false;
    }
    const std::vector<GenericValues> emptyPermState;
    auto permStateIter = permStateMap.find(tokenId);
    std::vector<BriefPermData> briefPermData;
    const auto& permStateValues = (permStateIter == permStateMap.end()) ? emptyPermState : permStateIter->second;
    BundleVerifyHelper::BuildBriefPermDataFromDb(permStateValues, briefPermData);

    int32_t ret = AccessTokenIDManager::GetInstance().RegisterTokenId(tokenId, TOKEN_HAP);
    if (ret != RET_SUCCESS) {
        LOGC(ATM_DOMAIN, ATM_TAG, "RegisterTokenId failed, tokenId=%{public}u, ret=%{public}d.", tokenId, ret);
        ReportSysCommonEventError(AccessTokenServiceStartSceneCode::REGISTER_TOKEN_ID,
            AccessTokenServiceStartErrorCode::REGISTER_TOKEN_ID_FAILED);
        return false;
    }
#if SPM_DATA_ENABLE
    if (!InitHapInfoAppUid(bundleName, tokenId, hapTokenInfoItem.appUid)) {
        DeferDuplicateAppUidToken(bundleName, tokenId, tokenValue, false, briefPermData);
        return false;
    }
#endif
    context_.hapTokenInfoMap[tokenId] = hapTokenInfoItem;
    context_.requestedPermData[tokenId] = briefPermData;

    UpdateBundleVerifyContext(bundleName, tokenId, tokenValue, briefPermData);
    return true;
}

bool BootVerifyScheduler::BuildHapTokenInfoItemFromDb(AccessTokenID tokenId, const GenericValues& tokenValue,
    HapTokenInfoItem& hapTokenInfoItem)
{
    hapTokenInfoItem.tokenId = tokenId;
    hapTokenInfoItem.userId = static_cast<uint32_t>(tokenValue.GetInt(TokenFiledConst::FIELD_USER_ID));
    hapTokenInfoItem.bundleName = tokenValue.GetString(TokenFiledConst::FIELD_BUNDLE_NAME);
    if (!DataValidator::IsBundleNameValid(hapTokenInfoItem.bundleName)) {
        return false;
    }
    hapTokenInfoItem.apiVersion = tokenValue.GetInt(TokenFiledConst::FIELD_API_VERSION);
    hapTokenInfoItem.instIndex = static_cast<uint32_t>(tokenValue.GetInt(TokenFiledConst::FIELD_INST_INDEX));
    hapTokenInfoItem.dlpType = static_cast<HapDlpType>(tokenValue.GetInt(TokenFiledConst::FIELD_DLP_TYPE));
    hapTokenInfoItem.appId = tokenValue.GetString(TokenFiledConst::FIELD_APP_ID);
    hapTokenInfoItem.version = static_cast<uint32_t>(tokenValue.GetInt(TokenFiledConst::FIELD_TOKEN_VERSION));
    hapTokenInfoItem.tokenAttr = static_cast<uint32_t>(tokenValue.GetInt(TokenFiledConst::FIELD_TOKEN_ATTR));
    hapTokenInfoItem.apl = static_cast<ATokenAplEnum>(tokenValue.GetInt(TokenFiledConst::FIELD_APL));
    hapTokenInfoItem.deviceId = tokenValue.GetString(TokenFiledConst::FIELD_DEVICE_ID);
    hapTokenInfoItem.permDialogCapState = tokenValue.GetInt(TokenFiledConst::FIELD_FORBID_PERM_DIALOG) != 0;
    hapTokenInfoItem.isSideload = tokenValue.GetInt(TokenFiledConst::FIELD_IS_SIDELOAD) != 0;
#ifdef SPM_DATA_ENABLE
    hapTokenInfoItem.reserved = static_cast<ReservedType>(tokenValue.GetInt(TokenFiledConst::FIELD_RESERVED));
    hapTokenInfoItem.migrated = tokenValue.GetInt(TokenFiledConst::FIELD_MIGRATED) != 0;
    // The uid column persists the app-level identity: appUid loads it, while the runtime
    // uid stays INVALID until the reconcile flow derives it.
    hapTokenInfoItem.appUid = tokenValue.GetInt(TokenFiledConst::FIELD_UID);
    // Only the appUid form carries the user segment: the runtime uid legitimately equals
    // userId for switched bundles, so the cross-user consistency gate applies to appUid.
    if (hapTokenInfoItem.appUid != INVALID_UID &&
        ExtractUserId(hapTokenInfoItem.appUid) != static_cast<int32_t>(hapTokenInfoItem.userId)) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Token appUid %{public}d inconsistent with userId %{public}u, tokenId=%{public}u.",
            hapTokenInfoItem.appUid, hapTokenInfoItem.userId, tokenId);
        AccessTokenIDManager::GetInstance().ChangeTokenIdStatus(tokenId, TokenIdStatus::UNTRUSTED);
        return false;
    }
#endif

    return true;
}

void BootVerifyScheduler::UpdateBundleVerifyContext(const std::string& bundleName, AccessTokenID tokenId,
    const GenericValues& tokenValue, const std::vector<BriefPermData>& briefPermData)
{
    int32_t mode = static_cast<int32_t>(
        MultipleModeUtils::GetTokenMode(tokenValue.GetInt(TokenFiledConst::FIELD_INST_INDEX)));
    std::string key = MultipleModeUtils::GetBundleModeKey(bundleName, mode);
    auto& bundleInfo = context_.bundleInfoMap[key];
    if (bundleInfo == nullptr) {
        bundleInfo = std::make_shared<BundleInfoInner>();
    }
    bundleInfo->tokenIds.emplace_back(tokenId);
    context_.bundleNoCachedInfoMap[key].apl =
        static_cast<ATokenAplEnum>(tokenValue.GetInt(TokenFiledConst::FIELD_APL));
    for (const auto& permData : briefPermData) {
        if (std::find(bundleInfo->permCodeList.begin(), bundleInfo->permCodeList.end(), permData.permCode) ==
            bundleInfo->permCodeList.end()) {
            bundleInfo->permCodeList.emplace_back(static_cast<uint16_t>(permData.permCode));
        }
    }
}

void BootVerifyScheduler::LoadVerifyPriorityBundles()
{
    AccessTokenConfigValue value;
    LibraryLoader loader(CONFIG_PARSE_LIBPATH, CONFIG_PARSE_CREATE_SYMBOL, CONFIG_PARSE_DESTROY_SYMBOL);
    ConfigPolicyLoaderInterface* policy = loader.GetObject<ConfigPolicyLoaderInterface>();
    if (policy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Dlopen libaccesstoken_json_parse failed.");
        return;
    }
    if (!policy->GetConfigValue(ConfigType::ACCESSTOKEN_SERVICE, value) ||
        value.atConfig.verifyPriorityBundles.empty()) {
        return;
    }
    std::string bundleNames;
    for (const auto& bundle : value.atConfig.verifyPriorityBundles) {
        verifyPriorityBundles_.insert(MultipleModeUtils::GetBundleModeKey(bundle,
            static_cast<int32_t>(MultipleMode::DEFAULT_OR_MAIN_MODE)));
        verifyPriorityBundles_.insert(MultipleModeUtils::GetBundleModeKey(bundle,
            static_cast<int32_t>(MultipleMode::SUB_MODE)));
        if (!bundleNames.empty()) {
            bundleNames += ',';
        }
        bundleNames += bundle;
    }
    LOGI(ATM_DOMAIN, ATM_TAG, "Verify priority bundles: %{public}s.", bundleNames.c_str());
}

void BootVerifyScheduler::BuildPriorityBundleList()
{
    std::set<std::string> bundleKeySet;
    CollectBundleKeySet(bundleKeySet);
    for (const auto& key : bundleKeySet) {
        ClassifyBundle(key);
    }
    SortPriorityBundleList();
}

void BootVerifyScheduler::CollectBundleKeySet(std::set<std::string>& bundleKeySet)
{
    for (const auto& item : context_.bundleSignInfoMap) {
        bundleKeySet.insert(item.first);
    }
    for (const auto& item : context_.hapTokenInfoMap) {
        if (item.second.bundleName.empty()) {
            continue;
        }
        int32_t mode = static_cast<int32_t>(
            MultipleModeUtils::GetTokenMode(static_cast<int32_t>(item.second.instIndex)));
        bundleKeySet.insert(MultipleModeUtils::GetBundleModeKey(item.second.bundleName, mode));
    }
}

void BootVerifyScheduler::ClassifyBundle(const std::string& key)
{
    if (context_.bundleInfoMap[key] == nullptr) {
        context_.bundleInfoMap[key] = std::make_shared<BundleInfoInner>();
    }
    context_.isVerifiedMap[key] = false;
    context_.isVerifyingMap[key] = false;
#if defined(SPM_DATA_ENABLE) && defined(IS_SUPPORT_HAP_RUNNING)
#ifndef ATM_SKIP_ASYNC_VERIFY_TEST
    if (!migrationCompleted_.load()) {
        // Migration not completed, verify all bundles with high priority.
        highPrivilegeBundleList_.emplace_back(key);
        return;
    }
#else
    highPrivilegeBundleList_.emplace_back(key);
    return;
#endif
#endif

    auto signInfoIter = context_.bundleSignInfoMap.find(key);
    if (signInfoIter == context_.bundleSignInfoMap.end()) {
        // only has hap token info, no sign info, treat as high privilege bundle
        highPrivilegeBundleList_.emplace_back(key);
        return;
    }
    if (signInfoIter->second.isPreInstalled) {
        highPrivilegeBundleList_.emplace_back(key);
    } else {
        normalBundleList_.emplace_back(key);
    }
}

void BootVerifyScheduler::SortPriorityBundleList()
{
    // Configured priority bundles always rank before non-priority ones; the rest keep
    // the path-count descending / key ascending order.
    auto bundleComparator = [this](const std::string& left, const std::string& right) {
        bool leftPriority = verifyPriorityBundles_.count(left) > 0;
        bool rightPriority = verifyPriorityBundles_.count(right) > 0;
        if (leftPriority != rightPriority) {
            return leftPriority;
        }
        size_t leftCount = 0;
        auto leftIter = context_.bundleSignInfoMap.find(left);
        if (leftIter != context_.bundleSignInfoMap.end()) {
            leftCount = leftIter->second.pathList.size();
        }
        size_t rightCount = 0;
        auto rightIter = context_.bundleSignInfoMap.find(right);
        if (rightIter != context_.bundleSignInfoMap.end()) {
            rightCount = rightIter->second.pathList.size();
        }
        if (leftCount != rightCount) {
            return leftCount > rightCount;
        }
        return left < right;
    };
    std::sort(highPrivilegeBundleList_.begin(), highPrivilegeBundleList_.end(), bundleComparator);
    std::sort(normalBundleList_.begin(), normalBundleList_.end(), bundleComparator);
}

int32_t BootVerifyScheduler::InitBundleSignInfoMapFromResults(const std::vector<GenericValues>& results)
{
#ifdef SPM_DATA_ENABLE
    for (const auto& result : results) {
        std::string bundleName = result.GetString(TokenFiledConst::FIELD_BUNDLE_NAME);
        int32_t mode = result.GetInt(TokenFiledConst::FIELD_MODE);
        if (mode < 0) {
            mode = 0;
        }
        std::string key = MultipleModeUtils::GetBundleModeKey(bundleName, mode);
        auto& info = context_.bundleSignInfoMap[key];
        int32_t bundleType = result.GetInt(TokenFiledConst::FIELD_BUNDLE_TYPE);
        if (bundleType != static_cast<int32_t>(AppExecFwk::Spm::BundleType::APP) &&
            bundleType != static_cast<int32_t>(AppExecFwk::Spm::BundleType::ATOMIC_SERVICE) &&
            bundleType != static_cast<int32_t>(AppExecFwk::Spm::BundleType::APP_SERVICE_FWK)) {
            LOGI(ATM_DOMAIN, ATM_TAG,
                "bundleName=%{public}s, bundleType=%{public}d is not necessary to load into cache.",
                bundleName.c_str(), bundleType);
            continue;
        }
        info.bundleType.emplace_back(static_cast<uint32_t>(bundleType));
        info.bundleName = bundleName;
        info.mode = static_cast<MultipleMode>(mode);
        info.isPreInstalled = (result.GetInt(TokenFiledConst::FIELD_IS_PREINSTALLED) != 0);
        std::string moduleName = result.GetString(TokenFiledConst::FIELD_MODULE_NAME);
        info.moduleNameList.emplace_back(moduleName);
        info.pathList.emplace_back(result.GetString(TokenFiledConst::FIELD_PATH));
        info.persistDataList.emplace_back(result.GetBlob(TokenFiledConst::FIELD_PERSIST_DATA));
    }
#endif
    return RET_SUCCESS;
}

bool BootVerifyScheduler::IsAllBundlesVerified() const
{
    return isAllHapBundlesVerified_.load();
}

int32_t BootVerifyScheduler::VerifySingleBundle(const std::string& key, BundleSignInfo& updatedInfo,
    VerifiedBundleState& state)
{
    // Delegate to the pure utility class with the shared context.
    return BundleVerifyHelper::VerifySingleBundle(context_, key, updatedInfo, state);
}

void BootVerifyScheduler::ChangeTokenIdToUntrustedStatus(const std::string& key)
{
    if (!AccessTokenInfoUtils::IsSystemSpmEnforcing()) {
        return;
    }
    auto bundleIter = context_.bundleInfoMap.find(key);
    if (bundleIter == context_.bundleInfoMap.end() || bundleIter->second == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Change tokenId status failed, bundle info not exist, bundleName=%{public}s.",
            key.c_str());
        return;
    }
    const auto tokenIds = bundleIter->second->tokenIds;
    for (const auto tokenId : tokenIds) {
        int32_t ret = AccessTokenIDManager::GetInstance().ChangeTokenIdStatus(tokenId, TokenIdStatus::UNTRUSTED);
        if (ret != RET_SUCCESS) {
            LOGE(ATM_DOMAIN, ATM_TAG, "ChangeTokenIdStatus failed, tokenId=%{public}u, ret=%{public}d.", tokenId, ret);
        }
    }
}

void BootVerifyScheduler::StartVerifyNormalBundleListAsync()
{
    const uint32_t hapSize = static_cast<uint32_t>(normalBundleList_.size());
    if (normalBundleList_.empty()) {
        isAllHapBundlesVerified_.store(true);
        ClearBundleVerifyContext();
        // Empty batch: no worker thread will spawn, so the registered verify-finished
        // judge runs here instead of from the worker-thread exit.
        if (handleVerifyFinishedFunc_) {
            handleVerifyFinishedFunc_();
        }
        AccessTokenDbOperator::ClearCache();
        ReportNormalBundleVerifyFinish(hapSize);
        return;
    }
    // Migrate all verify data to the executor's context, then enqueue — the async
    // verify pipeline works on its own context.
    MoveVerifyDataToExecutor();
    // Register the boot completion handler: called by the executor when the queue drains;
    // it sets the verified flag, clears the context and notifies all waiters.
    executor_->SetHandleBatchCompleteFunc([this]() { HandleNormalBundleVerifiyFinish(); });
    executor_->Enqueue(normalBundleList_);
}

void BootVerifyScheduler::HandleNormalBundleVerifiyFinish()
{
    // Called by the executor's batch-complete callback when the queue drains. The
    // app-verify param is set later by the registered verify-finished judge, once the
    // worker thread exits and every async verify flow has ended.
    isAllHapBundlesVerified_.store(true);
    ClearBundleVerifyContext();
    context_.verifyCondition.notify_all();
}

// Boot-time database recovery: when the hap token table is empty while the bms db
// exists, run the rebuild-database flow and reload the verify context from its results.
void BootVerifyScheduler::TryRebuildDatabaseIfNeeded()
{
    std::lock_guard<std::mutex> lock(context_.verifyMutex);
    // Both db files were corrupted and rebuilt as empty tables: enter the rebuild flow,
    // which flags ReconcileVerifiedBundleCache to fill from hap parsed values.
    if (!context_.hapTokenInfoMap.empty() || !AccessTokenInfoUtils::IsBmsDbExisted()) {
        return;
    }
    ReportSysEventDbException(AccessTokenDbSceneCode::AT_DB_HAP_DATA_EMPTY, EIO,
        "hap_token_info_table: empty");
    RebuildDatabaseData rebuildDatabaseData;
    int32_t rebuildDatabaseRet =
        RebuildDatabaseScheduler::GetInstance().StartRebuildDatabase(rebuildDatabaseData);
    if (rebuildDatabaseRet != RET_SUCCESS) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Rebuild database failed, ret=%{public}d.", rebuildDatabaseRet);
    }
    // Mark migration completed after the rebuild lands in db; otherwise sign verification
    // would be skipped, leaving the parsed permission list unpersisted.
    (void)AccessTokenMigrationManager::MarkMigrationCompleted();
    migrationCompleted_.store(true);
    (void)InitVerifyDataFromDbResults(rebuildDatabaseData.hapTokenInfoRes, rebuildDatabaseData.permStateRes,
        rebuildDatabaseData.extendedPermRes, rebuildDatabaseData.hapSignInfoRes);
}

int32_t BootVerifyScheduler::VerifyBundleSignInfoWhenStart(uint32_t& hapSize)
{
    ClearBundleVerifyContext();
    isAllHapBundlesVerified_.store(false);
    int32_t ret = LoadVerifyDataFromDb();
    if (ret != RET_SUCCESS) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Load verify data failed, ret=%{public}d.", ret);
        return ret;
    }
#if defined(IS_SUPPORT_HAP_RUNNING)
    TryRebuildDatabaseIfNeeded();
    PreAuthorizationParser::GetInstance().Init();
    // Stage the parsed local pre-auth into the verify context (bundleName key): the boot
    // pipeline consumes it from the context in ReconcilePermData; the parser storage is
    // released right after the copy.
    context_.preAuthBootMap = PreAuthorizationParser::GetInstance().GetAllPreAuthBundleInfo();
    PreAuthorizationParser::GetInstance().Clear();
#endif

    (void)AccessTokenIDManager::GetInstance().InitBundleIdConfig();
#ifdef SPM_DATA_ENABLE
    // Reassign the deferred duplicate uids only now: every uid from the db read is registered
    // and the allocator is seeded, so each fresh uid is final (no cascading rewrites).
    CompletePendingAppUidReassign();
#endif

    LoadVerifyPriorityBundles();
    BuildPriorityBundleList();
    hapSize = static_cast<uint32_t>(highPrivilegeBundleList_.size());
    std::map<std::string, VerifiedBundleState> stateList;
    VerifyHighPrivilegeBundleList(stateList);
    HandleHighPrivilegeBundleSpmData(stateList);

    return RET_SUCCESS;
}

void BootVerifyScheduler::MoveVerifyDataToExecutor()
{
    // Move ALL verify data to the executor's context with map-level moves under both
    // locks; the data is quiescent since the high-priority batch verify has finished.
    std::lock_guard<std::mutex> schedLock(context_.verifyMutex);
    std::lock_guard<std::mutex> execLock(executor_->context_.verifyMutex);
    executor_->context_.hapTokenInfoMap = std::move(context_.hapTokenInfoMap);
    executor_->context_.bundleInfoMap = std::move(context_.bundleInfoMap);
    executor_->context_.bundleNoCachedInfoMap = std::move(context_.bundleNoCachedInfoMap);
    executor_->context_.requestedPermData = std::move(context_.requestedPermData);
    executor_->context_.extendedPermMap = std::move(context_.extendedPermMap);
    executor_->context_.undefinedPermMap = std::move(context_.undefinedPermMap);
    executor_->context_.bundleSignInfoMap = std::move(context_.bundleSignInfoMap);
    executor_->context_.preAuthBootMap = std::move(context_.preAuthBootMap);
    executor_->context_.preAuthReconcileMap = std::move(context_.preAuthReconcileMap);
    executor_->context_.isVerifiedMap = std::move(context_.isVerifiedMap);
    executor_->context_.isVerifyingMap = std::move(context_.isVerifyingMap);
}

void BootVerifyScheduler::VerifyHighPrivilegeBundleList(std::map<std::string, VerifiedBundleState>& stateList)
{
    std::vector<std::map<std::string, VerifiedBundleState>> stateGroups;
    RunHighPrivilegeBundleVerifyTasks(stateGroups);
    stateList.clear();
    for (const auto& infoGroup : stateGroups) {
        stateList.insert(infoGroup.begin(), infoGroup.end());
    }
}

void BootVerifyScheduler::VerifyBundleList(std::atomic_size_t& nextBundleIndex,
    std::map<std::string, VerifiedBundleState>& stateList)
{
    const size_t bundleCount = highPrivilegeBundleList_.size();
    for (size_t bundleIndex = nextBundleIndex.fetch_add(1); bundleIndex < bundleCount;
        bundleIndex = nextBundleIndex.fetch_add(1)) {
        const std::string& key = highPrivilegeBundleList_[bundleIndex];
        BundleSignInfo updatedInfo;
        VerifiedBundleState state;
        {
            std::lock_guard<std::mutex> lock(context_.verifyMutex);
            if (!PrepareBundleForBatchVerifyLocked(key, updatedInfo)) {
                continue;
            }
        }
        // The batch verify calls BundleVerifyHelper directly (same path as the async pipeline).
        int32_t ret = BundleVerifyHelper::VerifySingleBundle(context_, key, updatedInfo, state);
        if (ret != RET_SUCCESS) {
            ChangeTokenIdToUntrustedStatus(key);
            BundleVerifyHelper::ResetBundleVerifyStateOnFailure(context_, key, ret);
            ReportSysCommonEventError(AccessTokenServiceStartSceneCode::VERIFY_HAP, ret);
            continue;
        }
        stateList.emplace(key, state);
    }
}

void BootVerifyScheduler::RunHighPrivilegeBundleVerifyTasks(
    std::vector<std::map<std::string, VerifiedBundleState>>& stateGroups)
{
    std::vector<std::thread> threads;
    const size_t threadCount = std::min(highPrivilegeBundleList_.size(), static_cast<size_t>(VERIFY_THREAD_COUNT));
    stateGroups.assign(threadCount, {});
    threads.reserve(threadCount);
    std::atomic_size_t nextBundleIndex = 0;
    for (size_t i = 0; i < threadCount; ++i) {
        threads.emplace_back([this, &stateGroups, &nextBundleIndex, i]() {
            VerifyBundleList(nextBundleIndex, stateGroups[i]);
        });
    }
    for (auto& thread : threads) {
        if (thread.joinable()) {
            thread.join();
        }
    }
}

void BootVerifyScheduler::HandleHighPrivilegeBundleSpmData(const std::map<std::string, VerifiedBundleState>& stateMap)
{
    std::vector<std::pair<std::string, VerifiedBundleState>> bundleStatesToPersist;
    // The batch SPM/persist/finish calls BundleVerifyHelper directly; after each
    // high-priority bundle is done, its context data is no longer needed.
    for (const auto& key : highPrivilegeBundleList_) {
        auto stateIter = stateMap.find(key);
        if (stateIter == stateMap.end()) {
            // verify failed, skip persist and commit, but still need to notify the waiting threads
            std::lock_guard<std::mutex> lock(context_.verifyMutex);
            if (!AccessTokenInfoUtils::IsSystemSpmEnforcing()) {
                BundleVerifyHelper::FinishCommitBundleVerifyLocked(context_, key);
            }
            continue;
        }
        bundleStatesToPersist.emplace_back(key, stateIter->second);
        // SPM to kernel
        int32_t ret = BundleVerifyHelper::AddSpmDataForBundle(context_, key);
        if (ret != RET_SUCCESS) {
            LOGE(ATM_DOMAIN, ATM_TAG, "Add spm data failed, bundleName=%{public}s, ret=%{public}d.",
                key.c_str(), ret);
        }
    }
    // Persist to DB
    int32_t ret = BundleVerifyHelper::PersistVerifiedBundleStates(context_, bundleStatesToPersist);
    if (ret != RET_SUCCESS) {
        LOGC(ATM_DOMAIN, ATM_TAG, "Persist verified bundle states failed, ret=%{public}d.", ret);
        ReportSysCommonEventError(AccessTokenServiceStartSceneCode::PERSIST_BUNDLE_DATA, ret);
    }
    for (const auto& [key, state] : bundleStatesToPersist) {
        (void)state;
        // Mark done + cache commit
        {
            std::lock_guard<std::mutex> lock(context_.verifyMutex);
            BundleVerifyHelper::FinishCommitBundleVerifyLocked(context_, key);
            LOGI(ATM_DOMAIN, ATM_TAG, "Fast verify finished, bundleName=%{public}s.", key.c_str());
        }
    }
}

bool BootVerifyScheduler::ShouldSkipVerifyLocked(const std::string& key) const
{
#if defined(SPM_DATA_ENABLE) && defined(IS_SUPPORT_HAP_RUNNING)
    // skip verify only when migration is not completed.
    if (!migrationCompleted_.load()) {
        return true;
    }
#endif
    auto bundleIter = context_.bundleInfoMap.find(key);
    if (bundleIter == context_.bundleInfoMap.end() || bundleIter->second == nullptr ||
        bundleIter->second->tokenIds.empty()) {
        return true;
    }
    // Skip verification only when all tokens in the bundle carry an unassigned appUid; a
    // half-assigned token still enters verification (reported via the UID_INVALID path).
    bool allUidInvalid = true;
    for (const auto tokenId : bundleIter->second->tokenIds) {
        auto hapIter = context_.hapTokenInfoMap.find(tokenId);
        if (hapIter == context_.hapTokenInfoMap.end()) {
            continue;
        }
        if (hapIter->second.appUid != INVALID_UID) {
            allUidInvalid = false;
            break;
        }
    }
    if (allUidInvalid) {
        return true;
    }
    return context_.bundleSignInfoMap.find(key) == context_.bundleSignInfoMap.end();
}

void BootVerifyScheduler::FinishSkippedBundleVerifyLocked(const std::string& key)
{
    BundleVerifyHelper::FinishCommitBundleVerifyLocked(context_, key);
    LOGI(ATM_DOMAIN, ATM_TAG, "Skip fast verify finished, bundleName=%{public}s.", key.c_str());
}

bool BootVerifyScheduler::PrepareBundleForBatchVerifyLocked(const std::string& key, BundleSignInfo& updatedInfo)
{
    if (ShouldSkipVerifyLocked(key)) {
        FinishSkippedBundleVerifyLocked(key);
        return false;
    }
    if (context_.isVerifyingMap[key] || context_.isVerifiedMap[key]) {
        LOGD(ATM_DOMAIN, ATM_TAG, "Bundle is already being verified, bundleName=%{public}s.", key.c_str());
        return false;
    }

    auto signInfoIter = context_.bundleSignInfoMap.find(key);
    if (signInfoIter == context_.bundleSignInfoMap.end()) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Prepare batch verify failed, bundleName=%{public}s.", key.c_str());
        return false;
    }
    updatedInfo = signInfoIter->second;
    context_.isVerifyingMap[key] = true;
    return true;
}

int32_t BootVerifyScheduler::PreVerifyBundle(const std::string& bundleName)
{
    if (IsAllBundlesVerified()) {
        return RET_SUCCESS;
    }
    // The mode-finding and per-key pre-verify logic lives in the executor.
    return executor_->PreVerifyBundle(bundleName);
}

int32_t BootVerifyScheduler::PreVerifyBundle(const std::string& bundleName, int32_t instIndex)
{
    if (IsAllBundlesVerified()) {
        return RET_SUCCESS;
    }
    return executor_->PreVerifyBundle(bundleName, instIndex);
}

int32_t BootVerifyScheduler::PreVerifyBundle(uint32_t tokenID)
{
    return executor_->PreVerifyBundle(tokenID);
}

int32_t BootVerifyScheduler::PreVerifyBundle(int32_t appUid)
{
    if (appUid <= 0 || IsAllBundlesVerified()) {
        return RET_SUCCESS;
    }

    return executor_->PreVerifyBundle(appUid);
}
#endif
#endif
} // namespace AccessToken
} // namespace Security
} // namespace OHOS
