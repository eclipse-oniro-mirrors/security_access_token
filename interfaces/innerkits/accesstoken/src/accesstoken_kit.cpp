/*
 * Copyright (c) 2021-2026 Huawei Device Co., Ltd.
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

#include "accesstoken_kit.h"
#include <cerrno>
#include <cinttypes>
#include <cstring>
#include <set>
#include <string>
#include <vector>
#include "accesstoken_common_log.h"
#include "access_token_error.h"
#include "accesstoken_manager_client.h"
#include "constant_common.h"
#include "data_validator.h"
#include "hap_token_info.h"
#include "permission_def.h"
#include "permission_map.h"
#include "perm_setproc.h"
#include "perm_setproc_c.h"
#include "perm_state_change_callback_customize.h"
#include "spm_setproc.h"
#include "tokenid_kit.h"
#include "token_setproc.h"

namespace OHOS {
namespace Security {
namespace AccessToken {
namespace {
static const uint64_t SYSTEM_APP_MASK = (static_cast<uint64_t>(1) << 32);
static const uint64_t ATOMIC_SERVICE_MASK = (static_cast<uint64_t>(1) << 33);
static const uint64_t TOKEN_ID_LOWMASK = 0xffffffff;
static const int INVALID_DLP_TOKEN_FLAG = -1;
static const int FIRSTCALLER_TOKENID_DEFAULT = 0;
static const int MAX_LENGTH = 256;
#ifdef SPM_DATA_ENABLE
// Reconcile batch upper bound: one request carries 1~50 apps, delivered in batches
// by the caller.
static constexpr size_t MAX_RECONCILE_APP_NUM = 50;
#endif
static constexpr uint32_t SPM_QUERY_EXTEND_BUF_SIZE = 4096;
static constexpr uint32_t SPM_QUERY_NAME_BUF_SIZE = 256;
} // namespace

static int32_t BuildReqPermissionsFromKernel(AccessTokenID tokenID, PermissionGrantType filter,
    std::vector<PermissionStateFull>& reqPermList)
{
    reqPermList.clear();
    SpmData* entry = SpmDataNew(MAX_PERM_BIT_MAP_SIZE * sizeof(uint32_t),
        SPM_QUERY_EXTEND_BUF_SIZE, SPM_QUERY_NAME_BUF_SIZE);
    if (entry == nullptr) {
        LOGW(ATM_DOMAIN, ATM_TAG, "SpmDataNew failed.");
        return AccessTokenError::ERR_KERNEL_COMMON_FAILED;
    }
    int32_t ret = SpmGetEntry(static_cast<uint32_t>(tokenID), entry);
    if (ret != ACCESS_TOKEN_OK) {
        LOGD(ATM_DOMAIN, ATM_TAG, "SpmGetEntry failed, ret=%{public}d.", ret);
        SpmDataFree(entry);
        return AccessTokenError::ERR_KERNEL_COMMON_FAILED;
    }
    uint32_t grantedPerms[MAX_PERM_BIT_MAP_SIZE] = {0};
    ret = ::GetPermissionsFromKernel(static_cast<uint32_t>(tokenID), grantedPerms, MAX_PERM_BIT_MAP_SIZE);
    if (ret != ACCESS_TOKEN_OK) {
        LOGE(ATM_DOMAIN, ATM_TAG, "GetPermissionsFromKernel failed, ret=%{public}d.", ret);
        SpmDataFree(entry);
        return AccessTokenError::ERR_KERNEL_COMMON_FAILED;
    }
    const uint32_t* words = reinterpret_cast<const uint32_t*>(entry->perms.buf);
    uint32_t wordCount = entry->perms.bufSize / sizeof(uint32_t);
    for (uint32_t idx = 0; idx < wordCount; ++idx) {
        uint32_t word = words[idx];
        while (word != 0) {
            uint32_t bitIdx = static_cast<uint32_t>(__builtin_ctz(word));
            word &= word - 1;
            uint32_t opCode = idx * UINT32_T_BITS + bitIdx;
            PermissionBriefDef briefDef;
            GetPermissionBriefDef(opCode, briefDef);
            bool modeMismatch = (filter != PermissionGrantType::ALL) &&
                ((filter == PermissionGrantType::SYSTEM_GRANT) != (briefDef.grantMode == GrantMode::SYSTEM_GRANT));
            if (briefDef.permissionName == nullptr || modeMismatch) {
                continue;
            }
            bool isGranted = ((grantedPerms[idx] & (static_cast<uint32_t>(0x01) << bitIdx)) != 0);
            PermissionStateFull perm;
            perm.permissionName = briefDef.permissionName;
            perm.isGeneral = true;
            perm.resDeviceID.emplace_back("PHONE-001");
            perm.grantStatus.emplace_back(isGranted ? PermissionState::PERMISSION_GRANTED : PERMISSION_DENIED);
            // grantFlags in query results is deprecated and has no consumer; kept for compatibility
            perm.grantFlags.emplace_back(0);
            reqPermList.emplace_back(perm);
        }
    }
    SpmDataFree(entry);
    return RET_SUCCESS;
}

static bool GetNativeTokenInfoFromKernel(AccessTokenID tokenID, NativeTokenInfo& nativeTokenInfoRes)
{
    SpmData* spmData = SpmDataNew(MAX_PERM_BIT_MAP_SIZE * sizeof(uint32_t),
        SPM_QUERY_EXTEND_BUF_SIZE, SPM_QUERY_NAME_BUF_SIZE);
    if (spmData == nullptr) {
        LOGW(ATM_DOMAIN, ATM_TAG, "SpmDataNew failed.");
        return false;
    }
    int32_t ret = SpmGetEntry(static_cast<uint32_t>(tokenID), spmData);
    if (ret != ACCESS_TOKEN_OK) {
        LOGD(ATM_DOMAIN, ATM_TAG, "SpmGetEntry failed, ret=%{public}d.", ret);
        SpmDataFree(spmData);
        return false;
    }
    if ((spmData->apl < APL_NORMAL) || (spmData->apl >= APL_ENUM_BUTT)) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Spm apl is invalid, apl=%{public}u.", spmData->apl);
        SpmDataFree(spmData);
        return false;
    }
    nativeTokenInfoRes.apl = static_cast<ATokenAplEnum>(spmData->apl);
    nativeTokenInfoRes.processName.assign(
        spmData->name.buf, strnlen(spmData->name.buf, spmData->name.bufSize));
    SpmDataFree(spmData);
    return true;
}

PermUsedTypeEnum AccessTokenKit::GetPermissionUsedType(
    AccessTokenID tokenID, const std::string& permissionName)
{
    LOGD(ATM_DOMAIN, ATM_TAG, "TokenID=%{public}d, permissionName=%{public}s.",
        tokenID, permissionName.c_str());
    if ((tokenID == INVALID_TOKENID) || (!DataValidator::IsPermissionNameValid(permissionName))) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Input param failed.");
        return PermUsedTypeEnum::INVALID_USED_TYPE;
    }
    return AccessTokenManagerClient::GetInstance().GetPermissionUsedType(tokenID, permissionName);
}

int AccessTokenKit::GrantPermissionForSpecifiedTime(
    AccessTokenID tokenID, const std::string& permissionName, uint32_t onceTime)
{
    LOGI(ATM_DOMAIN, ATM_TAG, "TokenID=%{public}d, permissionName=%{public}s, onceTime=%{public}d.",
        tokenID, permissionName.c_str(), onceTime);
    if (tokenID == INVALID_TOKENID) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Invalid tokenID");
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    if (!DataValidator::IsPermissionNameValid(permissionName)) {
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    return AccessTokenManagerClient::GetInstance().GrantPermissionForSpecifiedTime(tokenID, permissionName, onceTime);
}

static bool IsRenderToken(AccessTokenID tokenID)
{
    AccessTokenIDInner* idInner = reinterpret_cast<AccessTokenIDInner*>(&tokenID);
    return idInner->renderFlag;
}

static bool IsNeedCrossIpc(AccessTokenID verifyingTokenID)
{
    uint64_t selfTokenId = GetSelfTokenID();
    bool isSelfNormalApp = (AccessTokenKit::GetTokenTypeFlag(selfTokenId) == TOKEN_HAP) &&
                           (!AccessTokenKit::IsSystemAppByFullTokenID(selfTokenId));

    return isSelfNormalApp && ((selfTokenId & TOKEN_ID_LOWMASK) != verifyingTokenID);
}

static void TransferHapPolicyParams(const HapPolicyParams& policyIn, HapPolicy& policyOut)
{
    policyOut.apl = policyIn.apl;
    policyOut.domain = policyIn.domain;
    policyOut.permList.assign(policyIn.permList.begin(), policyIn.permList.end());
    policyOut.aclRequestedList.assign(policyIn.aclRequestedList.begin(), policyIn.aclRequestedList.end());
    policyOut.preAuthorizationInfo.assign(policyIn.preAuthorizationInfo.begin(), policyIn.preAuthorizationInfo.end());
    for (const auto& perm : policyIn.permStateList) {
        PermissionStatus tmp;
        tmp.permissionName = perm.permissionName;
        tmp.grantStatus = perm.grantStatus.empty() ? PERMISSION_DENIED : perm.grantStatus[0];
        tmp.grantFlag = perm.grantFlags.empty() ? PERMISSION_DEFAULT_FLAG : perm.grantFlags[0];
        tmp.feature = perm.feature;
        policyOut.permStateList.emplace_back(tmp);
    }
    policyOut.checkIgnore = policyIn.checkIgnore;
    policyOut.aclExtendedMap = policyIn.aclExtendedMap;
    policyOut.isDebugGrant = policyIn.isDebugGrant;
}

AccessTokenIDEx AccessTokenKit::AllocHapToken(const HapInfoParams& info, const HapPolicyParams& policy)
{
    AccessTokenIDEx res = {0};
    LOGI(ATM_DOMAIN, ATM_TAG, "UserID: %{public}d, bundleName :%{public}s, \
permList: %{public}zu, stateList: %{public}zu, checkIgnore: %{public}d, isAtomicService: %{public}d",
        info.userID, info.bundleName.c_str(), policy.permList.size(), policy.permStateList.size(), policy.checkIgnore,
        info.isAtomicService);
    if ((!DataValidator::IsUserIdValid(info.userID)) || !DataValidator::IsAppIDDescValid(info.appIDDesc) ||
        !DataValidator::IsBundleNameValid(info.bundleName) || !DataValidator::IsAplNumValid(policy.apl) ||
        !DataValidator::IsDomainValid(policy.domain) || !DataValidator::IsDlpTypeValid(info.dlpType)) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Input param failed");
        return res;
    }
    HapPolicy newPolicy;
    TransferHapPolicyParams(policy, newPolicy);
    return AccessTokenManagerClient::GetInstance().AllocHapToken(info, newPolicy);
}

int32_t AccessTokenKit::InitHapToken(const HapInfoParams& info, HapPolicyParams& policy,
    AccessTokenIDEx& fullTokenId)
{
    HapInfoCheckResult result;
    return InitHapToken(info, policy, fullTokenId, result);
}

int32_t AccessTokenKit::InitHapToken(const HapInfoParams& info, HapPolicyParams& policy,
    AccessTokenIDEx& fullTokenId, HapInfoCheckResult& result)
{
    LOGI(ATM_DOMAIN, ATM_TAG, "UserID: %{public}d, bundleName :%{public}s, permList: %{public}zu, "
        "stateList: %{public}zu, aclExtendedMap: %{public}zu, checkIgnore: %{public}d, isAtomicService: %{public}d",
        info.userID, info.bundleName.c_str(), policy.permList.size(), policy.permStateList.size(),
        policy.aclExtendedMap.size(), policy.checkIgnore, info.isAtomicService);
    if (!info.isSkillHap && ((!DataValidator::IsUserIdValid(info.userID)) ||
        !DataValidator::IsAppIDDescValid(info.appIDDesc) || !DataValidator::IsBundleNameValid(info.bundleName) ||
        !DataValidator::IsAplNumValid(policy.apl) || !DataValidator::IsDomainValid(policy.domain) ||
        !DataValidator::IsDlpTypeValid(info.dlpType) ||
        !DataValidator::IsAclExtendedMapSizeValid(policy.aclExtendedMap))) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Input param failed");
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    HapPolicy newPolicy;
    TransferHapPolicyParams(policy, newPolicy);
    return AccessTokenManagerClient::GetInstance().InitHapToken(info, newPolicy, fullTokenId, result);
}

FullTokenID AccessTokenKit::AllocLocalTokenID(const std::string& remoteDeviceID, AccessTokenID remoteTokenID)
{
    LOGI(ATM_DOMAIN, ATM_TAG, "DeviceID=%{public}s, tokenID=%{public}d",
        ConstantCommon::EncryptDevId(remoteDeviceID).c_str(), remoteTokenID);
#ifdef DEBUG_API_PERFORMANCE
    LOGD(ATM_DOMAIN, ATM_TAG, "Api_performance:start call");
    FullTokenID resID = AccessTokenManagerClient::GetInstance().AllocLocalTokenID(remoteDeviceID, remoteTokenID);
    LOGD(ATM_DOMAIN, ATM_TAG, "Api_performance:end call");
    return resID;
#else
    return AccessTokenManagerClient::GetInstance().AllocLocalTokenID(remoteDeviceID, remoteTokenID);
#endif
}

int32_t AccessTokenKit::UpdateHapToken(
    AccessTokenIDEx& tokenIdEx, const UpdateHapInfoParams& info, const HapPolicyParams& policy)
{
    HapInfoCheckResult result;
    return UpdateHapToken(tokenIdEx, info, policy, result);
}

int32_t AccessTokenKit::UpdateHapToken(AccessTokenIDEx& tokenIdEx, const UpdateHapInfoParams& info,
    const HapPolicyParams& policy, HapInfoCheckResult& result)
{
    LOGI(ATM_DOMAIN, ATM_TAG, "TokenID: %{public}d, isSystemApp: %{public}d, \
permList: %{public}zu, stateList: %{public}zu, aclExtendedMap: %{public}zu, checkIgnore: %{public}d, \
isAtomicService: %{public}d",
        tokenIdEx.tokenIdExStruct.tokenID, info.isSystemApp, policy.permList.size(), policy.permStateList.size(),
        policy.aclExtendedMap.size(), policy.checkIgnore, info.isAtomicService);
    if (!info.isSkillHap && ((tokenIdEx.tokenIdExStruct.tokenID == INVALID_TOKENID) ||
        (!DataValidator::IsAppIDDescValid(info.appIDDesc)) || (!DataValidator::IsAplNumValid(policy.apl)) ||
        !DataValidator::IsAclExtendedMapSizeValid(policy.aclExtendedMap))) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Input param failed");
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    HapPolicy newPolicy;
    TransferHapPolicyParams(policy, newPolicy);
    return AccessTokenManagerClient::GetInstance().UpdateHapToken(tokenIdEx, info, newPolicy, result);
}

int32_t AccessTokenKit::MigrateInstalledBundles(const std::vector<MigratedInfo>& migratedInfoList,
    std::vector<BundleMigrateResult>& results)
{
#ifdef SPM_DATA_ENABLE
    results.clear();
    constexpr size_t MAX_MIGRATED_INFO_SIZE = 50;
    LOGI(ATM_DOMAIN, ATM_TAG, "MigrateInstalledBundles size=%{public}zu.", migratedInfoList.size());
    if (migratedInfoList.size() > MAX_MIGRATED_INFO_SIZE) {
        return AccessTokenError::ERR_PARAM_INVALID;
    }

    return AccessTokenManagerClient::GetInstance().MigrateInstalledBundles(migratedInfoList, results);
#else
    return ERR_OK;
#endif
}

int32_t AccessTokenKit::FinishMigration()
{
#ifdef SPM_DATA_ENABLE
    LOGI(ATM_DOMAIN, ATM_TAG, "FinishMigration.");
    return AccessTokenManagerClient::GetInstance().FinishMigration();
#else
    return ERR_OK;
#endif
}

int32_t AccessTokenKit::CheckMigratedUidSet(
    const std::set<int32_t>& totalAppUids, std::set<int32_t>& unreceivedAppUids)
{
#ifdef SPM_DATA_ENABLE
    LOGI(ATM_DOMAIN, ATM_TAG, "CheckMigratedUidSet size=%{public}zu.", totalAppUids.size());
    return AccessTokenManagerClient::GetInstance().CheckMigratedUidSet(totalAppUids, unreceivedAppUids);
#else
    return ERR_OK;
#endif
}

int32_t AccessTokenKit::IsMigrationDone(bool& isDone)
{
#ifdef SPM_DATA_ENABLE
    LOGI(ATM_DOMAIN, ATM_TAG, "IsMigrationDone.");
    return AccessTokenManagerClient::GetInstance().IsMigrationDone(isDone);
#else
    isDone = true;
    return ERR_OK;
#endif
}

int AccessTokenKit::DeleteToken(AccessTokenID tokenID)
{
    return DeleteToken(tokenID, false);
}

int AccessTokenKit::DeleteToken(AccessTokenID tokenID, bool isTokenReserved)
{
    LOGI(ATM_DOMAIN, ATM_TAG, "TokenID=%{public}d, isTokenReserved=%{public}d.", tokenID, isTokenReserved);
    if (tokenID == INVALID_TOKENID) {
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    return AccessTokenManagerClient::GetInstance().DeleteToken(tokenID, isTokenReserved);
}

int32_t AccessTokenKit::DeleteIdentity(AccessTokenID tokenID, const std::string& bundleName, ReservedType type)
{
#ifdef SPM_DATA_ENABLE
    LOGI(ATM_DOMAIN, ATM_TAG, "TokenID=%{public}u, bundle=%{public}s, type=%{public}d.",
        tokenID, bundleName.c_str(), static_cast<int32_t>(type));
    if (bundleName.empty() || (type < ReservedType::NONE) || (type > ReservedType::RESERVED_DATA)) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Invalid param.");
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    return AccessTokenManagerClient::GetInstance().DeleteIdentity(tokenID, bundleName, type);
#else
    return ERR_OK;
#endif
}

int32_t AccessTokenKit::DeleteToolTokenByPid(int32_t pid)
{
    LOGI(ATM_DOMAIN, ATM_TAG, "Pid=%{public}d.", pid);
    if (pid < 0) {
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    return AccessTokenManagerClient::GetInstance().DeleteToolTokenByPid(pid);
}

ATokenTypeEnum AccessTokenKit::GetTokenType(AccessTokenID tokenID) __attribute__((no_sanitize("cfi")))
{
    LOGD(ATM_DOMAIN, ATM_TAG, "TokenID=%{public}d.", tokenID);
    if (tokenID == INVALID_TOKENID) {
        LOGE(ATM_DOMAIN, ATM_TAG, "TokenID is invalid.");
        return TOKEN_INVALID;
    }
    return AccessTokenManagerClient::GetInstance().GetTokenType(tokenID);
}

ATokenTypeEnum AccessTokenKit::GetTokenTypeFlag(AccessTokenID tokenID)
{
    LOGD(ATM_DOMAIN, ATM_TAG, "TokenID=%{public}d.", tokenID);
    if (tokenID == INVALID_TOKENID) {
        return TOKEN_INVALID;
    }
    AccessTokenIDInner* idInner = reinterpret_cast<AccessTokenIDInner*>(&tokenID);
    return static_cast<ATokenTypeEnum>(idInner->type);
}

ATokenTypeEnum AccessTokenKit::GetTokenType(FullTokenID tokenID)
{
    AccessTokenID id = tokenID & TOKEN_ID_LOWMASK;
    LOGD(ATM_DOMAIN, ATM_TAG, "TokenID=%{public}d.", id);
    if (id == INVALID_TOKENID) {
        LOGE(ATM_DOMAIN, ATM_TAG, "TokenID is invalid");
        return TOKEN_INVALID;
    }
    return AccessTokenManagerClient::GetInstance().GetTokenType(id);
}

ATokenTypeEnum AccessTokenKit::GetTokenTypeFlag(FullTokenID tokenID)
{
    AccessTokenID id = tokenID & TOKEN_ID_LOWMASK;
    LOGD(ATM_DOMAIN, ATM_TAG, "TokenID=%{public}d.", id);
    if (id == INVALID_TOKENID) {
        return TOKEN_INVALID;
    }
    AccessTokenIDInner* idInner = reinterpret_cast<AccessTokenIDInner*>(&id);
    return static_cast<ATokenTypeEnum>(idInner->type);
}

bool AccessTokenKit::IsCliToolToken(uint64_t tokenId)
{
    AccessTokenID id = tokenId & TOKEN_ID_LOWMASK;
    LOGD(ATM_DOMAIN, ATM_TAG, "TokenID=%{public}d.", id);
    if (id == INVALID_TOKENID) {
        LOGE(ATM_DOMAIN, ATM_TAG, "TokenID is invalid.");
        return false;
    }
    AccessTokenIDInner* idInner = reinterpret_cast<AccessTokenIDInner*>(&id);

    return (idInner->toolFlag == 1) &&
        (static_cast<ATokenTypeEnum>(idInner->type) == TOKEN_SHELL);
}

AccessTokenID AccessTokenKit::GetHapTokenID(
    int32_t userID, const std::string& bundleName, int32_t instIndex) __attribute__((no_sanitize("cfi")))
{
    LOGD(ATM_DOMAIN, ATM_TAG, "UserID=%{public}d, bundleName=%{public}s, instIndex=%{public}d.",
        userID, bundleName.c_str(), instIndex);
    if ((!DataValidator::IsUserIdValid(userID)) || (!DataValidator::IsBundleNameValid(bundleName))) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Hap token param check failed");
        return INVALID_TOKENID;
    }
    AccessTokenIDEx tokenIdEx =
        AccessTokenManagerClient::GetInstance().GetHapTokenID(userID, bundleName, instIndex);
    return tokenIdEx.tokenIdExStruct.tokenID;
}

AccessTokenIDEx AccessTokenKit::GetHapTokenIDEx(int32_t userID, const std::string& bundleName, int32_t instIndex)
{
    AccessTokenIDEx tokenIdEx = {0};
    LOGD(ATM_DOMAIN, ATM_TAG, "UserID=%{public}d, bundleName=%{public}s, instIndex=%{public}d.",
        userID, bundleName.c_str(), instIndex);
    if ((!DataValidator::IsUserIdValid(userID)) || (!DataValidator::IsBundleNameValid(bundleName))) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Hap token param check failed");
        return tokenIdEx;
    }
    return AccessTokenManagerClient::GetInstance().GetHapTokenID(userID, bundleName, instIndex);
}

int32_t AccessTokenKit::GetHapIdentity(const HapBaseInfo& info, Identity& identity)
{
#ifdef SPM_DATA_ENABLE
    LOGD(ATM_DOMAIN, ATM_TAG, "UserID=%{public}d, bundleName=%{public}s, instIndex=%{public}d.",
        info.userID, info.bundleName.c_str(), info.instIndex);
    if ((!DataValidator::IsUserIdValid(info.userID)) || (!DataValidator::IsBundleNameValid(info.bundleName))) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Hap base info param check failed");
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    return AccessTokenManagerClient::GetInstance().GetHapIdentity(info, identity);
#else
    return ERR_OK;
#endif
}

int32_t AccessTokenKit::GetHapBaseInfoByUid(int32_t appUid, HapBaseInfo& info)
{
#ifdef SPM_DATA_ENABLE
    if (appUid <= 0) {
        LOGE(ATM_DOMAIN, ATM_TAG, "AppUid=%{public}d is invalid.", appUid);
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    return AccessTokenManagerClient::GetInstance().GetHapBaseInfoByUid(appUid, info);
#else
    return ERR_OK;
#endif
}

int32_t AccessTokenKit::GetTokenIDByUserID(
    int32_t userID, std::unordered_set<AccessTokenID>& tokenIdList, int32_t subProfileId)
{
    LOGD(ATM_DOMAIN, ATM_TAG, "UserID=%{public}d, subProfileId=%{public}d.", userID, subProfileId);
    if (!DataValidator::IsUserIdValid(userID)) {
        LOGE(ATM_DOMAIN, ATM_TAG, "UserID=%{public}d is invalid", userID);
        return  AccessTokenError::ERR_PARAM_INVALID;
    }
    return AccessTokenManagerClient::GetInstance().GetTokenIDByUserID(userID, tokenIdList, subProfileId);
}

int AccessTokenKit::GetHapTokenInfo(
    AccessTokenID tokenID, HapTokenInfo& hapTokenInfoRes) __attribute__((no_sanitize("cfi")))
{
    LOGD(ATM_DOMAIN, ATM_TAG, "TokenID=%{public}d.", tokenID);
    if (GetTokenTypeFlag(tokenID) != TOKEN_HAP) {
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    if (IsRenderToken(tokenID)) {
        LOGW(ATM_DOMAIN, ATM_TAG, "TokenID %{public}d is render process.", tokenID);
        return ERR_TOKENID_NOT_EXIST;
    }

    return AccessTokenManagerClient::GetInstance().GetHapTokenInfo(tokenID, hapTokenInfoRes);
}

int AccessTokenKit::GetNativeTokenInfo(
    AccessTokenID tokenID, NativeTokenInfo& nativeTokenInfoRes) __attribute__((no_sanitize("cfi")))
{
    LOGD(ATM_DOMAIN, ATM_TAG, "TokenID=%{public}d.", tokenID);
    if (GetTokenTypeFlag(tokenID) != TOKEN_NATIVE && GetTokenTypeFlag(tokenID) != TOKEN_SHELL) {
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    if (IsKernelSupportSpm() && GetNativeTokenInfoFromKernel(tokenID, nativeTokenInfoRes)) {
        return RET_SUCCESS;
    }
    return AccessTokenManagerClient::GetInstance().GetNativeTokenInfo(tokenID, nativeTokenInfoRes);
}

int32_t AccessTokenKit::GetSelfPermissionStatus(const std::string& permissionName, PermissionOper& status)
{
    if (permissionName.empty() || permissionName.size() > MAX_LENGTH) {
        return ERR_PARAM_INVALID;
    }
    return AccessTokenManagerClient::GetInstance().GetSelfPermissionStatus(permissionName, status);
}

PermissionOper AccessTokenKit::GetSelfPermissionsState(std::vector<PermissionListState>& permList,
    PermissionGrantInfo& info)
{
    LOGD(ATM_DOMAIN, ATM_TAG, "PermList.size=%{public}zu.", permList.size());
    return AccessTokenManagerClient::GetInstance().GetSelfPermissionsState(permList, info);
}

bool AccessTokenKit::IsBinPermissionDialogEnabled()
{
#ifdef ACCESS_TOKEN_BIN_PERMISSION_DIALOG_ENABLE
    return true;
#else
    return false;
#endif
}

int32_t AccessTokenKit::GetPermissionsStatus(AccessTokenID tokenID, std::vector<PermissionListState>& permList)
{
    LOGD(ATM_DOMAIN, ATM_TAG, "TokenID=%{public}d, permList.size=%{public}zu.", tokenID, permList.size());
    if (tokenID == INVALID_TOKENID) {
        LOGE(ATM_DOMAIN, ATM_TAG, "TokenID is invalid");
        return ERR_PARAM_INVALID;
    }
    return AccessTokenManagerClient::GetInstance().GetPermissionsStatus(tokenID, permList);
}

int32_t AccessTokenKit::GetPermissionStatusDetails(AccessTokenID tokenID,
    const std::vector<std::string>& permissionList, std::vector<PermissionStatusDetail>& resultList)
{
    if (!DataValidator::IsTokenIDValid(tokenID)) {
        return ERR_PARAM_INVALID;
    }
    if (!DataValidator::IsListSizeValid(permissionList.size())) {
        return ERR_PARAM_INVALID;
    }
    for (const auto& permissionName : permissionList) {
        if (!DataValidator::IsPermissionNameValid(permissionName)) {
            return ERR_PARAM_INVALID;
        }
    }
    return AccessTokenManagerClient::GetInstance().GetPermissionStatusDetails(tokenID, permissionList, resultList);
}

int AccessTokenKit::VerifyAccessToken(AccessTokenID tokenID, const std::string& permissionName, bool crossIpc)
{
    LOGD(ATM_DOMAIN, ATM_TAG, "TokenID=%{public}d, permissionName=%{public}s, crossIpc=%{public}d.",
        tokenID, permissionName.c_str(), crossIpc);
    if (IsRenderToken(tokenID)) {
        LOGI(ATM_DOMAIN, ATM_TAG, "TokenID %{public}d is render process, perm denied.", tokenID);
        return PERMISSION_DENIED;
    }
    uint32_t code;
    if (!TransferPermissionToOpcode(permissionName, code)) {
        return PERMISSION_DENIED;
    }
    if (crossIpc || IsNeedCrossIpc(tokenID)) {
        return AccessTokenManagerClient::GetInstance().VerifyAccessToken(tokenID, permissionName);
    }
    bool isGranted = false;
    int32_t ret = GetPermissionFromKernel(tokenID, code, isGranted);
    if (ret != 0) {
        return AccessTokenManagerClient::GetInstance().VerifyAccessToken(tokenID, permissionName);
    }
    return isGranted ? PERMISSION_GRANTED : PERMISSION_DENIED;
}

int AccessTokenKit::VerifyAccessToken(
    AccessTokenID callerTokenID, AccessTokenID firstTokenID, const std::string& permissionName, bool crossIpc)
{
    LOGD(ATM_DOMAIN, ATM_TAG, "CallerToken=%{public}d, firstToken=%{public}d, permissionName=%{public}s.",
        callerTokenID, firstTokenID, permissionName.c_str());
    int ret = AccessTokenKit::VerifyAccessToken(callerTokenID, permissionName, crossIpc);
    if (ret != PERMISSION_GRANTED) {
        return ret;
    }
    if (firstTokenID == FIRSTCALLER_TOKENID_DEFAULT) {
        return ret;
    }
    return AccessTokenKit::VerifyAccessToken(firstTokenID, permissionName, crossIpc);
}

int AccessTokenKit::VerifyAccessToken(AccessTokenID tokenID, const std::string& permissionName)
{
    LOGD(ATM_DOMAIN, ATM_TAG, "TokenID=%{public}d, permissionName=%{public}s.",
        tokenID, permissionName.c_str());
    if (IsRenderToken(tokenID)) {
        LOGI(ATM_DOMAIN, ATM_TAG, "TokenID %{public}d is render process, perm denied.", tokenID);
        return PERMISSION_DENIED;
    }
    if (IsNeedCrossIpc(tokenID)) {
        return AccessTokenManagerClient::GetInstance().VerifyAccessToken(tokenID, permissionName);
    }
    uint32_t code;
    if (!TransferPermissionToOpcode(permissionName, code)) {
        return PERMISSION_DENIED;
    }
    bool isGranted = false;
    int32_t ret = GetPermissionFromKernel(tokenID, code, isGranted);
    if (ret != 0) {
        return AccessTokenManagerClient::GetInstance().VerifyAccessToken(tokenID, permissionName);
    }
    return isGranted ? PERMISSION_GRANTED : PERMISSION_DENIED;
}

int AccessTokenKit::VerifyAccessToken(
    AccessTokenID callerTokenID, AccessTokenID firstTokenID, const std::string& permissionName)
{
    LOGD(ATM_DOMAIN, ATM_TAG, "CallerToken=%{public}d, firstToken=%{public}d, permissionName=%{public}s.",
        callerTokenID, firstTokenID, permissionName.c_str());
    int ret = AccessTokenKit::VerifyAccessToken(callerTokenID, permissionName);
    if (ret != PERMISSION_GRANTED) {
        return ret;
    }
    if (firstTokenID == FIRSTCALLER_TOKENID_DEFAULT) {
        return ret;
    }
    return AccessTokenKit::VerifyAccessToken(firstTokenID, permissionName);
}

int AccessTokenKit::VerifyAccessToken(AccessTokenID tokenID, const std::vector<std::string>& permissionList,
    std::vector<int32_t>& permStateList, bool crossIpc)
{
    LOGD(ATM_DOMAIN, ATM_TAG, "TokenID=%{public}d, permissionlist.size=%{public}zu, crossIpc=%{public}d.",
        tokenID, permissionList.size(), crossIpc);
    permStateList.clear();
    if (IsRenderToken(tokenID)) {
        LOGI(ATM_DOMAIN, ATM_TAG, "TokenID %{public}d is render process, perm denied.", tokenID);
        permStateList.resize(permissionList.size(), PERMISSION_DENIED);
        return RET_SUCCESS;
    }
    if (crossIpc || IsNeedCrossIpc(tokenID)) {
        return AccessTokenManagerClient::GetInstance().VerifyAccessToken(tokenID, permissionList, permStateList);
    }

    permStateList.resize(permissionList.size(), PERMISSION_DENIED);
    std::vector<std::string> permListCrossIpc;
    std::unordered_map<size_t, size_t> permToState;
    for (size_t i = 0; i < permissionList.size(); i++) {
        bool isGranted = false;
        uint32_t code;
        if (!TransferPermissionToOpcode(permissionList[i], code)) {
            permStateList[i] = PERMISSION_DENIED;
            continue;
        }
        int32_t ret = GetPermissionFromKernel(tokenID, code, isGranted);
        if (ret != 0) {
            permToState[permListCrossIpc.size()] = i;
            permListCrossIpc.emplace_back(permissionList[i]);
            continue;
        }
        permStateList[i] = isGranted ? PERMISSION_GRANTED : PERMISSION_DENIED;
    }
    if (!permListCrossIpc.empty()) {
        std::vector<int32_t> permStateCrossIpc;
        int ret = AccessTokenManagerClient::GetInstance().VerifyAccessToken(tokenID,
            permListCrossIpc, permStateCrossIpc);
        if (ret != ERR_OK) {
            return ret;
        }
        for (size_t i = 0; i < permStateCrossIpc.size(); i++) {
            if (permToState.find(i) != permToState.end()) {
                permStateList[permToState[i]] = permStateCrossIpc[i];
            }
        }
    }
    return ERR_OK;
}

int AccessTokenKit::GetDefPermission(const std::string& permissionName, PermissionDef& permissionDefResult,
    bool needResource)
{
    LOGD(ATM_DOMAIN, ATM_TAG, "Perm=%{public}s, needResource=%{public}d.", permissionName.c_str(), needResource);
    if (!DataValidator::IsPermissionNameValid(permissionName)) {
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    if (needResource) {
        return AccessTokenManagerClient::GetInstance().GetDefPermission(permissionName, permissionDefResult);
    }
    (void)AccessTokenManagerClient::GetInstance().SyncExtPermissionDefinitionOnce();
    PermissionBriefDef briefDef;
    if (!GetPermissionBriefDef(permissionName, briefDef) || !briefDef.isEnable) {
        return AccessTokenError::ERR_PERMISSION_NOT_EXIST;
    }
    ConvertPermissionBriefToDef(briefDef, permissionDefResult);
    return RET_SUCCESS;
}

int AccessTokenKit::GetReqPermissions(
    AccessTokenID tokenID, std::vector<PermissionStateFull>& reqPermList, bool isSystemGrant)
{
    return GetReqPermissions(tokenID, reqPermList,
        isSystemGrant ? PermissionGrantType::SYSTEM_GRANT : PermissionGrantType::NON_SYSTEM_GRANT);
}

int AccessTokenKit::GetReqPermissions(
    AccessTokenID tokenID, std::vector<PermissionStateFull>& reqPermList, PermissionGrantType filter)
{
    LOGD(ATM_DOMAIN, ATM_TAG, "TokenID=%{public}d, filter=%{public}d.", tokenID, static_cast<int32_t>(filter));
    if (tokenID == INVALID_TOKENID) {
        LOGE(ATM_DOMAIN, ATM_TAG, "TokenID is invalid");
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    if (GetTokenTypeFlag(tokenID) != TOKEN_HAP) {
        LOGE(ATM_DOMAIN, ATM_TAG, "TokenID %{public}d is not hap token.", tokenID);
        return AccessTokenError::ERR_TOKENID_NOT_EXIST;
    }
    if (IsKernelSupportSpm()) {
        int32_t ret = BuildReqPermissionsFromKernel(tokenID, filter, reqPermList);
        if (ret == RET_SUCCESS) {
            return RET_SUCCESS;
        }
        LOGI(ATM_DOMAIN, ATM_TAG, "Kernel query failed, ret=%{public}d, fallback to ipc.", ret);
    }
    return AccessTokenManagerClient::GetInstance().GetReqPermissions(tokenID, reqPermList, filter);
}

int AccessTokenKit::GetPermissionFlag(AccessTokenID tokenID, const std::string& permissionName, uint32_t& flag)
{
    LOGD(ATM_DOMAIN, ATM_TAG, "TokenID=%{public}d, permissionName=%{public}s.",
        tokenID, permissionName.c_str());
    if (tokenID == INVALID_TOKENID) {
        LOGE(ATM_DOMAIN, ATM_TAG, "TokenID is invalid");
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    if (!DataValidator::IsPermissionNameValid(permissionName)) {
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    int result = AccessTokenManagerClient::GetInstance().GetPermissionFlag(tokenID, permissionName, flag);
    LOGI(ATM_DOMAIN, ATM_TAG, "Ret: %{public}d, id: %{public}u, perm: %{public}s, flag: %{public}u.",
        result, tokenID, permissionName.c_str(), flag);
    return result;
}

int AccessTokenKit::GetPermissionFlagEx(
    AccessTokenID tokenID, const std::string& permissionName, uint32_t& flag)
{
    LOGD(ATM_DOMAIN, ATM_TAG, "Query privacy permission flag, TokenID=%{public}d, permissionName=%{public}s.",
        tokenID, permissionName.c_str());
    if (tokenID == INVALID_TOKENID || !DataValidator::IsPermissionNameValid(permissionName)) {
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    return AccessTokenManagerClient::GetInstance().GetPermissionFlag(tokenID, permissionName, flag);
}

int AccessTokenKit::GrantPermission(
    AccessTokenID tokenID, const std::string& permissionName, uint32_t flag, UpdatePermissionFlag updateFlag)
{
    LOGD(ATM_DOMAIN, ATM_TAG, "TokenID=%{public}d, permissionName=%{public}s, flag=%{public}u.",
        tokenID, permissionName.c_str(), flag);
    if (tokenID == INVALID_TOKENID) {
        LOGE(ATM_DOMAIN, ATM_TAG, "TokenID is invalid");
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    if (IsRenderToken(tokenID)) {
        LOGI(ATM_DOMAIN, ATM_TAG, "TokenID %{public}d is render process.", tokenID);
        return ERR_TOKENID_NOT_EXIST;
    }
    if (!DataValidator::IsPermissionNameValid(permissionName)) {
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    if (!DataValidator::IsPermissionFlagValid(flag) || DataValidator::IsAdminPermissionFlag(flag)) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Flag is invalid");
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    return AccessTokenManagerClient::GetInstance().GrantPermission(tokenID, permissionName, flag, updateFlag);
}

int AccessTokenKit::RevokePermission(
    AccessTokenID tokenID, const std::string& permissionName, uint32_t flag,
    UpdatePermissionFlag updateFlag, bool killProcess)
{
    LOGD(ATM_DOMAIN, ATM_TAG,
        "TokenID=%{public}d, permissionName=%{public}s, flag=%{public}u, killProcess=%{public}d.",
        tokenID, permissionName.c_str(), flag, killProcess);
    if (tokenID == INVALID_TOKENID) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Invalid tokenID");
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    if (IsRenderToken(tokenID)) {
        LOGI(ATM_DOMAIN, ATM_TAG, "TokenID %{public}d is render process.", tokenID);
        return ERR_TOKENID_NOT_EXIST;
    }
    if (!DataValidator::IsPermissionNameValid(permissionName)) {
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    if (!DataValidator::IsPermissionFlagValid(flag) || DataValidator::IsAdminPermissionFlag(flag)) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Invalid flag");
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    return AccessTokenManagerClient::GetInstance().RevokePermission(
        tokenID, permissionName, flag, updateFlag, killProcess);
}

int AccessTokenKit::ClearUserGrantedPermissionState(AccessTokenID tokenID)
{
    LOGD(ATM_DOMAIN, ATM_TAG, "TokenID=%{public}d.", tokenID);
    if (tokenID == INVALID_TOKENID) {
        LOGE(ATM_DOMAIN, ATM_TAG, "TokenID is invalid");
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    return AccessTokenManagerClient::GetInstance().ClearUserGrantedPermissionState(tokenID);
}

int32_t AccessTokenKit::ClearUserGrantedPermStateByBundle(const std::string& bundleName)
{
    LOGD(ATM_DOMAIN, ATM_TAG, "BundleName=%{public}s.", bundleName.c_str());
    if (!DataValidator::IsBundleNameValid(bundleName)) {
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    return AccessTokenManagerClient::GetInstance().ClearUserGrantedPermStateByBundle(bundleName);
}

int32_t AccessTokenKit::SetPermissionRequestToggleStatus(const std::string& permissionName, uint32_t status,
    int32_t userID, int32_t subProfileId)
{
    LOGD(ATM_DOMAIN, ATM_TAG,
        "PermissionName=%{public}s, status=%{public}d, userID=%{public}d, subProfileId=%{public}d.",
        permissionName.c_str(), status, userID, subProfileId);
    if (!DataValidator::IsPermissionNameValid(permissionName)) {
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    if (!DataValidator::IsToggleStatusValid(status)) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Toggle status is invalid.");
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    if (!DataValidator::IsUserIdValid(userID)) {
        LOGE(ATM_DOMAIN, ATM_TAG, "UserID is invalid.");
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    return AccessTokenManagerClient::GetInstance().SetPermissionRequestToggleStatus(
        permissionName, status, userID, subProfileId);
}

int32_t AccessTokenKit::GetPermissionRequestToggleStatus(const std::string& permissionName, uint32_t& status,
    int32_t userID, int32_t subProfileId)
{
    LOGD(ATM_DOMAIN, ATM_TAG, "PermissionName=%{public}s, userID=%{public}d, subProfileId=%{public}d.",
        permissionName.c_str(), userID, subProfileId);
    if (!DataValidator::IsPermissionNameValid(permissionName)) {
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    if (!DataValidator::IsUserIdValid(userID)) {
        LOGE(ATM_DOMAIN, ATM_TAG, "UserID is invalid.");
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    return AccessTokenManagerClient::GetInstance().GetPermissionRequestToggleStatus(
        permissionName, status, userID, subProfileId);
}

int32_t AccessTokenKit::RequestAppPermOnSetting(AccessTokenID tokenID)
{
    LOGD(ATM_DOMAIN, ATM_TAG, "tokenID=%{public}d.", tokenID);
    if (tokenID == INVALID_TOKENID) {
        LOGE(ATM_DOMAIN, ATM_TAG, "TokenID is invalid");
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    return AccessTokenManagerClient::GetInstance().RequestAppPermOnSetting(tokenID);
}

int32_t AccessTokenKit::RegisterPermStateChangeCallback(
    const std::shared_ptr<PermStateChangeCallbackCustomize>& callback)
{
    return AccessTokenManagerClient::GetInstance().RegisterPermStateChangeCallback(callback, SYSTEM_REGISTER_TYPE);
}

int32_t AccessTokenKit::UnRegisterPermStateChangeCallback(
    const std::shared_ptr<PermStateChangeCallbackCustomize>& callback)
{
    return AccessTokenManagerClient::GetInstance().UnRegisterPermStateChangeCallback(callback, SYSTEM_REGISTER_TYPE);
}

int32_t AccessTokenKit::RegisterSelfPermStateChangeCallback(
    const std::shared_ptr<PermStateChangeCallbackCustomize>& callback)
{
    return AccessTokenManagerClient::GetInstance().RegisterPermStateChangeCallback(callback, SELF_REGISTER_TYPE);
}

int32_t AccessTokenKit::UnRegisterSelfPermStateChangeCallback(
    const std::shared_ptr<PermStateChangeCallbackCustomize>& callback)
{
    return AccessTokenManagerClient::GetInstance().UnRegisterPermStateChangeCallback(callback, SELF_REGISTER_TYPE);
}

int32_t AccessTokenKit::GetHapDlpFlag(AccessTokenID tokenID)
{
    LOGD(ATM_DOMAIN, ATM_TAG, "TokenID=%{public}d.", tokenID);
    if (tokenID == INVALID_TOKENID) {
        LOGE(ATM_DOMAIN, ATM_TAG, "TokenID is invalid");
        return INVALID_DLP_TOKEN_FLAG;
    }
    AccessTokenIDInner* idInner = reinterpret_cast<AccessTokenIDInner*>(&tokenID);
    return static_cast<int32_t>(idInner->dlpFlag);
}

int32_t AccessTokenKit::ReloadNativeTokenInfo()
{
#ifndef ATM_BUILD_VARIANT_USER_ENABLE
    return AccessTokenManagerClient::GetInstance().ReloadNativeTokenInfo();
#else
    return 0;
#endif
}

int AccessTokenKit::GetHapTokenInfoExtension(AccessTokenID tokenID, HapTokenInfoExt& info)
{
    LOGD(ATM_DOMAIN, ATM_TAG, "TokenID=%{public}d.", tokenID);
    if (GetTokenTypeFlag(tokenID) != TOKEN_HAP) {
        LOGE(ATM_DOMAIN, ATM_TAG, "TokenID =%{public}d is invalid.", tokenID);
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    if (IsRenderToken(tokenID)) {
        LOGI(ATM_DOMAIN, ATM_TAG, "TokenID %{public}d is render process.", tokenID);
        return ERR_TOKENID_NOT_EXIST;
    }

    return AccessTokenManagerClient::GetInstance().GetHapTokenInfoExtension(tokenID, info);
}

AccessTokenID AccessTokenKit::GetNativeTokenId(const std::string& processName)
{
    if (!DataValidator::IsProcessNameValid(processName)) {
        LOGE(ATM_DOMAIN, ATM_TAG, "ProcessName is invalid, processName=%{public}s", processName.c_str());
        return INVALID_TOKENID;
    }
    return AccessTokenManagerClient::GetInstance().GetNativeTokenId(processName);
}

#ifdef TOKEN_SYNC_ENABLE
int AccessTokenKit::GetHapTokenInfoFromRemote(AccessTokenID tokenID, HapTokenInfoForSync& hapSync)
{
    LOGD(ATM_DOMAIN, ATM_TAG, "TokenID=%{public}d.", tokenID);
    if (tokenID == INVALID_TOKENID) {
        LOGE(ATM_DOMAIN, ATM_TAG, "TokenID is invalid");
        return AccessTokenError::ERR_PARAM_INVALID;
    }

    return AccessTokenManagerClient::GetInstance().GetHapTokenInfoFromRemote(tokenID, hapSync);
}

int AccessTokenKit::SetRemoteHapTokenInfo(const std::string& deviceID,
    const HapTokenInfoForSync& hapSync)
{
    LOGD(ATM_DOMAIN, ATM_TAG, "DeviceID=%{public}s, tokenID=%{public}d.",
        ConstantCommon::EncryptDevId(deviceID).c_str(), hapSync.baseInfo.tokenID);
    return AccessTokenManagerClient::GetInstance().SetRemoteHapTokenInfo(deviceID, hapSync);
}

int AccessTokenKit::DeleteRemoteToken(const std::string& deviceID, AccessTokenID tokenID)
{
    LOGD(ATM_DOMAIN, ATM_TAG, "DeviceID=%{public}s, tokenID=%{public}d.",
        ConstantCommon::EncryptDevId(deviceID).c_str(), tokenID);
    return AccessTokenManagerClient::GetInstance().DeleteRemoteToken(deviceID, tokenID);
}

int AccessTokenKit::DeleteRemoteDeviceTokens(const std::string& deviceID)
{
    LOGD(ATM_DOMAIN, ATM_TAG, "DeviceID=%{public}s.", ConstantCommon::EncryptDevId(deviceID).c_str());
    return AccessTokenManagerClient::GetInstance().DeleteRemoteDeviceTokens(deviceID);
}

AccessTokenID AccessTokenKit::GetRemoteNativeTokenID(const std::string& deviceID, AccessTokenID tokenID)
{
    LOGD(ATM_DOMAIN, ATM_TAG, "DeviceID=%{public}s., tokenID=%{public}d",
        ConstantCommon::EncryptDevId(deviceID).c_str(), tokenID);
    return AccessTokenManagerClient::GetInstance().GetRemoteNativeTokenID(deviceID, tokenID);
}

int32_t AccessTokenKit::RegisterTokenSyncCallback(const std::shared_ptr<TokenSyncKitInterface>& syncCallback)
{
    LOGD(ATM_DOMAIN, ATM_TAG, "Call RegisterTokenSyncCallback.");
    return AccessTokenManagerClient::GetInstance().RegisterTokenSyncCallback(syncCallback);
}

int32_t AccessTokenKit::UnRegisterTokenSyncCallback()
{
    LOGD(ATM_DOMAIN, ATM_TAG, "Call UnRegisterTokenSyncCallback.");
    return AccessTokenManagerClient::GetInstance().UnRegisterTokenSyncCallback();
}
#endif

void AccessTokenKit::DumpTokenInfo(const AtmToolsParamInfo& info, std::string& dumpInfo)
{
    LOGD(ATM_DOMAIN, ATM_TAG, "TokenID=%{public}d, bundleName=%{public}s, processName=%{public}s.",
        info.tokenId, info.bundleName.c_str(), info.processName.c_str());

    AccessTokenManagerClient::GetInstance().DumpTokenInfo(info, dumpInfo);
}

int32_t AccessTokenKit::GetVersion(uint32_t& version)
{
    return AccessTokenManagerClient::GetInstance().GetVersion(version);
}

int32_t AccessTokenKit::SetPermDialogCap(const HapBaseInfo& hapBaseInfo, bool enable)
{
    return AccessTokenManagerClient::GetInstance().SetPermDialogCap(hapBaseInfo, enable);
}

void AccessTokenKit::GetPermissionManagerInfo(PermissionGrantInfo& info)
{
    AccessTokenManagerClient::GetInstance().GetPermissionManagerInfo(info);
}

int32_t AccessTokenKit::SetUserPolicy(const std::vector<UserPermissionPolicy>& userPermissionList)
{
#ifdef SUPPORT_MANAGE_USER_POLICY
    LOGI(ATM_DOMAIN, ATM_TAG, "Enter.");
    return AccessTokenManagerClient::GetInstance().SetUserPolicy(userPermissionList);
#else
    LOGW(ATM_DOMAIN, ATM_TAG, "Not support.");
    return ERR_CAPABILITY_NOT_SUPPORT;
#endif
}

int32_t AccessTokenKit::ClearUserPolicy(const std::vector<std::string>& permissionList)
{
#ifdef SUPPORT_MANAGE_USER_POLICY
    LOGI(ATM_DOMAIN, ATM_TAG, "Enter.");
    return AccessTokenManagerClient::GetInstance().ClearUserPolicy(permissionList);
#else
    LOGW(ATM_DOMAIN, ATM_TAG, "Not support.");
    return ERR_CAPABILITY_NOT_SUPPORT;
#endif
}

int32_t AccessTokenKit::UpdatePolicyWhiteList(
    AccessTokenID tokenId, const std::string& permission, UpdateWhiteListType type)
{
#ifdef SUPPORT_MANAGE_USER_POLICY
    LOGI(ATM_DOMAIN, ATM_TAG, "TokenID=%{public}u, permissionName=%{public}s, type=%{public}d.",
        tokenId, permission.c_str(), static_cast<int32_t>(type));
    if (!DataValidator::IsTokenIDValid(tokenId) || !DataValidator::IsUpdateWhiteListTypeValid(type)) {
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    if (GetTokenTypeFlag(tokenId) != TOKEN_HAP) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Id=%{public}u is not hap.", tokenId);
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    uint32_t permCode = 0;
    if (!TransferPermissionToOpcode(permission, permCode)) {
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    return AccessTokenManagerClient::GetInstance().UpdatePolicyWhiteList(tokenId, permCode, type);
#else
    LOGW(ATM_DOMAIN, ATM_TAG, "Not support.");
    return ERR_CAPABILITY_NOT_SUPPORT;
#endif
}

int32_t AccessTokenKit::GetPolicyWhiteList(const std::string& permission, std::vector<AccessTokenID>& tokenIdList)
{
#ifdef SUPPORT_MANAGE_USER_POLICY
    tokenIdList.clear();
    uint32_t permCode = 0;
    if (!TransferPermissionToOpcode(permission, permCode)) {
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    return AccessTokenManagerClient::GetInstance().GetPolicyWhiteList(permCode, tokenIdList);
#else
    LOGE(ATM_DOMAIN, ATM_TAG, "Not support.");
    return ERR_CAPABILITY_NOT_SUPPORT;
#endif
}

bool AccessTokenKit::IsSystemAppByFullTokenID(uint64_t tokenId)
{
    return (tokenId & SYSTEM_APP_MASK) == SYSTEM_APP_MASK;
}

uint64_t AccessTokenKit::GetRenderTokenID(uint64_t tokenId)
{
    AccessTokenID id = tokenId & TOKEN_ID_LOWMASK;
    if (id == INVALID_TOKENID) {
        LOGE(ATM_DOMAIN, ATM_TAG, "TokenID is invalid");
        return tokenId;
    }
    AccessTokenIDInner* idInner = reinterpret_cast<AccessTokenIDInner*>(&id);
    idInner->renderFlag = 1;

    id = *reinterpret_cast<AccessTokenID*>(idInner);
    return static_cast<uint64_t>(id);
}

bool AccessTokenKit::IsBinTokenId(AccessTokenID tokenId)
{
    if (tokenId == INVALID_TOKENID) {
        LOGE(ATM_DOMAIN, ATM_TAG, "TokenID is invalid.");
        return false;
    }
    AccessTokenIDInner* idInner = reinterpret_cast<AccessTokenIDInner*>(&tokenId);
    return idInner->type_ext == 1;
}

int32_t AccessTokenKit::GetUsedPermissionsByCliPermission(
    const std::vector<std::string>& cliPermissions, std::vector<CliPermissionQueryResult>& queryResults)
{
    queryResults.clear();
    if (cliPermissions.empty()) {
        LOGE(ATM_DOMAIN, ATM_TAG, "CliPermissions is empty.");
        return AccessTokenError::ERR_PARAM_INVALID;
    }

    queryResults.reserve(cliPermissions.size());
    for (const auto& cliPermission : cliPermissions) {
        CliPermissionQueryResult queryResult;
        if (cliPermission.empty() || !DataValidator::IsPermissionNameValid(cliPermission)) {
            LOGE(ATM_DOMAIN, ATM_TAG, "CliPermission is invalid, cliPermission=%{public}s.", cliPermission.c_str());
            queryResult.result = AccessTokenError::ERR_PARAM_INVALID;
            queryResults.emplace_back(std::move(queryResult));
            continue;
        }

        if (QueryMappedPermissionsByCliPermission(cliPermission, queryResult.usedPermissions)) {
            queryResult.result = RET_SUCCESS;
            queryResults.emplace_back(std::move(queryResult));
            continue;
        }

        if (!IsDefinedPermissionInner(cliPermission)) {
            LOGE(ATM_DOMAIN, ATM_TAG,
                "CliPermission=%{public}s has no mapping and no definition.", cliPermission.c_str());
            queryResult.result = AccessTokenError::ERR_PERMISSION_NOT_EXIST;
        } else {
            queryResult.result = RET_SUCCESS;
        }
        queryResults.emplace_back(std::move(queryResult));
    }
    return RET_SUCCESS;
}

int32_t AccessTokenKit::GetKernelPermissions(
    AccessTokenID tokenID, std::vector<PermissionWithValue>& kernelPermList)
{
    LOGI(ATM_DOMAIN, ATM_TAG, "TokenID=%{public}d.", tokenID);
    return AccessTokenManagerClient::GetInstance().GetKernelPermissions(tokenID, kernelPermList);
}

int32_t AccessTokenKit::InitCliToken(const CliInitInfo& info,
    AccessTokenIDEx& tokenIdEx, std::vector<PermissionWithValue>& kernelPermList)
{
    return AccessTokenManagerClient::GetInstance().InitCliToken(info, tokenIdEx, kernelPermList);
}

int32_t AccessTokenKit::GetHostTokenId(AccessTokenID toolTokenId, AccessTokenID& hostTokenId)
{
    if (toolTokenId == INVALID_TOKENID) {
        LOGE(ATM_DOMAIN, ATM_TAG, "GetHostTokenId input invalid, toolTokenId=%{public}u.", toolTokenId);
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    return AccessTokenManagerClient::GetInstance().GetHostTokenId(toolTokenId, hostTokenId);
}

int32_t AccessTokenKit::ResetDatabaseRecoveryStatus()
{
    return AccessTokenManagerClient::GetInstance().ResetDatabaseRecoveryStatus();
}

int32_t AccessTokenKit::GetReqPermissionByName(
    AccessTokenID tokenID, const std::string& permissionName, std::string& value)
{
    LOGI(ATM_DOMAIN, ATM_TAG,
        "TokenID=%{public}d permissionName=%{public}s.", tokenID, permissionName.c_str());
    if (!DataValidator::IsPermissionNameValid(permissionName)) {
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    return AccessTokenManagerClient::GetInstance().GetReqPermissionByName(tokenID, permissionName, value);
}

#ifdef SECURITY_COMPONENT_ENHANCE_ENABLE
int32_t AccessTokenKit::RegisterSecCompEnhance(const SecCompEnhanceData& enhance)
{
    return AccessTokenManagerClient::GetInstance().RegisterSecCompEnhance(enhance);
}

int32_t AccessTokenKit::UpdateSecCompEnhance(int32_t pid, uint32_t seqNum)
{
    return AccessTokenManagerClient::GetInstance().UpdateSecCompEnhance(pid, seqNum);
}

int32_t AccessTokenKit::GetSecCompEnhance(int32_t pid, uint32_t tokenId, SecCompEnhanceData& enhance)
{
    return AccessTokenManagerClient::GetInstance().GetSecCompEnhance(pid, tokenId, enhance);
}

int32_t AccessTokenKit::StoreSecCompEnhanceKey(const SecCompEnhanceKey& enhanceKey)
{
    if ((enhanceKey.key.size == 0) || (enhanceKey.key.size > MAX_HMAC_SIZE)) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Enhance key size %{public}u is invalid.", enhanceKey.key.size);
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    return AccessTokenManagerClient::GetInstance().StoreSecCompEnhanceKey(enhanceKey);
}

int32_t AccessTokenKit::GetSecCompEnhanceKey(SecCompEnhanceKey& enhanceKey)
{
    return AccessTokenManagerClient::GetInstance().GetSecCompEnhanceKey(enhanceKey);
}
#endif

int32_t AccessTokenKit::PrepareSecCompEnhance()
{
    return AccessTokenManagerClient::GetInstance().PrepareSecCompEnhance();
}

int32_t AccessTokenKit::RestoreSecCompEnhance()
{
    return AccessTokenManagerClient::GetInstance().RestoreSecCompEnhance();
}

bool AccessTokenKit::IsAtomicServiceByFullTokenID(uint64_t tokenId)
{
    LOGD(ATM_DOMAIN, ATM_TAG, "Called, tokenId=%{public}" PRId64, tokenId);
    return (tokenId & ATOMIC_SERVICE_MASK) == ATOMIC_SERVICE_MASK;
}

int32_t AccessTokenKit::SetPermissionStatusWithPolicy(
    uint32_t tokenID, const std::vector<std::string>& permissionList, int32_t status, uint32_t flag)
{
    LOGI(ATM_DOMAIN, ATM_TAG, "TokenID=%{public}d, permList.size=%{public}zu, status=%{public}d, flag=%{public}u.",
        tokenID, permissionList.size(), status, flag);
    if (tokenID == INVALID_TOKENID) {
        LOGE(ATM_DOMAIN, ATM_TAG, "tokenID: %{public}d, TokenID is invalid.", tokenID);
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    if (permissionList.empty()) {
        LOGE(ATM_DOMAIN, ATM_TAG, "PermissionList is empty.");
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    if (!DataValidator::IsListSizeValid(permissionList.size())) {
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    for (const auto& perm : permissionList) {
        if (!DataValidator::IsPermissionNameValid(perm)) {
            return AccessTokenError::ERR_PARAM_INVALID;
        }
    }
    if (!DataValidator::IsPermissionStatusValid(status)) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Status: %{public}d, status is invalid.", status);
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    if (!DataValidator::IsPermissionFlagValidForAdmin(flag)) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Flag: %{public}u, flag is invalid.", flag);
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    return AccessTokenManagerClient::GetInstance().SetPermissionStatusWithPolicy(tokenID, permissionList, status, flag);
}

bool AccessTokenKit::IsSupportPermission(const std::string& permissionName)
{
    bool isSupported = false;
    (void)IsSupportedPermission(permissionName, isSupported);
    return isSupported;
}

int32_t AccessTokenKit::IsSupportedPermission(const std::string& permissionName, bool& result)
{
    result = false;
    uint32_t permCode = 0;
    PermissionBriefDef permissionBriefDef;
    if (!AccessToken::GetPermissionBriefDef(permissionName, permissionBriefDef, permCode)) {
        return RET_SUCCESS;
    }
    if (permissionBriefDef.isEnable) {
        result = true;
        return RET_SUCCESS;
    }
    int32_t ret = AccessTokenManagerClient::GetInstance().SyncExtPermissionDefinitionOnce();
    if (ret != RET_SUCCESS) {
        return ret;
    }
    if (AccessToken::GetPermissionBriefDef(permissionName, permissionBriefDef, permCode)
        && permissionBriefDef.isEnable) {
        result = true;
    }
    return RET_SUCCESS;
}
 	 

bool AccessTokenKit::TransferPermissionToOpcode(const std::string& permissionName, uint32_t& permCode)
{
    if (!AccessToken::TransferPermissionToOpcode(permissionName, permCode)) {
        return false;
    }
    return IsSupportPermission(permissionName);
}

bool AccessTokenKit::TransferOpcodeToPermission(uint32_t permCode, std::string& permissionName)
{
    permissionName = AccessToken::TransferOpcodeToPermission(permCode);
    if (permissionName.empty()) {
        return false;
    }
    return true;
}

int32_t AccessTokenKit::QueryStatusByPermission(const std::vector<std::string>& permissionList,
    std::vector<PermissionStatus>& permissionInfoList, bool onlyHap)
{
    // Validate permission list size
    if (!DataValidator::IsListSizeValid(permissionList.size())) {
        return AccessTokenError::ERR_PARAM_INVALID;
    }

    // Convert permissionList to permCodeList for IPC
    std::vector<uint32_t> permCodeList;
    permCodeList.reserve(permissionList.size());
    for (const auto& permissionName : permissionList) {
        // Validate permission name format
        if (!DataValidator::IsPermissionNameValid(permissionName)) {
            return AccessTokenError::ERR_PARAM_INVALID;
        }

        // Validate permission exists and convert to permCode
        uint32_t permCode = 0;
        if (!AccessToken::TransferPermissionToOpcode(permissionName, permCode)) {
            return AccessTokenError::ERR_PERMISSION_NOT_EXIST;
        }
        permCodeList.emplace_back(permCode);
    }

    return AccessTokenManagerClient::GetInstance().QueryStatusByPermission(
        permCodeList, permissionInfoList, onlyHap);
}

int32_t AccessTokenKit::QueryStatusByTokenID(const std::vector<AccessTokenID>& tokenIDList,
    std::vector<PermissionStatus>& permissionInfoList, bool needTimestamp)
{
    if (!DataValidator::IsListSizeValid(tokenIDList.size())) {
        LOGE(ATM_DOMAIN, ATM_TAG, "TokenIDList size is invalid: %{public}zu", tokenIDList.size());
        return ERR_PARAM_INVALID;
    }
    return AccessTokenManagerClient::GetInstance().QueryStatusByTokenID(
        tokenIDList, permissionInfoList, needTimestamp);
}

int32_t AccessTokenKit::SetAutomationControlStatus(
    AccessTokenID controllerTokenId,
    const std::vector<AutomationControlTargetParam>& targetList,
    std::vector<AutomationControlSetResult>& results)
{
#ifdef ENABLE_AUTOMATION_CONTROL
    if (controllerTokenId == INVALID_TOKENID || !DataValidator::IsListSizeValid(targetList.size())) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Invalid param: controller=%{public}u, listSize=%{public}zu.",
            controllerTokenId, targetList.size());
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    if (GetTokenTypeFlag(controllerTokenId) != TOKEN_HAP) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Controller tokenId %{public}u is not HAP.", controllerTokenId);
        return AccessTokenError::ERR_TOKENID_NOT_EXIST;
    }
    return AccessTokenManagerClient::GetInstance().SetAutomationControlStatus(
        controllerTokenId, targetList, results);
#else
    return AccessTokenError::ERR_CAPABILITY_NOT_SUPPORT;
#endif
}

int32_t AccessTokenKit::GetAutomationControlTargets(
    AccessTokenID controllerTokenId,
    std::vector<AutomationControlTargetResult>& results)
{
#ifdef ENABLE_AUTOMATION_CONTROL
    if (GetTokenTypeFlag(controllerTokenId) != TOKEN_HAP) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Controller tokenId %{public}u is not HAP.", controllerTokenId);
        return AccessTokenError::ERR_TOKENID_NOT_EXIST;
    }
    return AccessTokenManagerClient::GetInstance().GetAutomationControlTargets(
        controllerTokenId, results);
#else
    return AccessTokenError::ERR_CAPABILITY_NOT_SUPPORT;
#endif
}

int32_t AccessTokenKit::GetAutomationControlControllers(
    AccessTokenID targetTokenId,
    std::vector<AutomationControlControllerInfo>& results)
{
#ifdef ENABLE_AUTOMATION_CONTROL
    if (GetTokenTypeFlag(targetTokenId) != TOKEN_HAP) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Target tokenId %{public}u is not HAP.", targetTokenId);
        return AccessTokenError::ERR_TOKENID_NOT_EXIST;
    }
    return AccessTokenManagerClient::GetInstance().GetAutomationControlControllers(
        targetTokenId, results);
#else
    return AccessTokenError::ERR_CAPABILITY_NOT_SUPPORT;
#endif
}

int32_t AccessTokenKit::CheckAutomationControlAccess(
    AccessTokenID controllerTokenId,
    const std::vector<AccessTokenID>& targetList,
    std::vector<AutomationControlAccessDecision>& decisionResults)
{
#ifdef ENABLE_AUTOMATION_CONTROL
    if (controllerTokenId == INVALID_TOKENID || !DataValidator::IsListSizeValid(targetList.size())) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Invalid param: controller=%{public}u, listSize=%{public}zu.",
            controllerTokenId, targetList.size());
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    if (GetTokenTypeFlag(controllerTokenId) != TOKEN_HAP) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Controller tokenId %{public}u is not HAP.", controllerTokenId);
        return AccessTokenError::ERR_TOKENID_NOT_EXIST;
    }
    return AccessTokenManagerClient::GetInstance().CheckAutomationControlAccess(
        controllerTokenId, targetList, decisionResults);
#else
    return AccessTokenError::ERR_CAPABILITY_NOT_SUPPORT;
#endif
}

int32_t AccessTokenKit::CheckHapSignInfo(const BundleHapList& list, uint32_t flag, int32_t& sessionId,
    std::vector<TrustedBundleInfo>& bundleInfo, HapVerifyResultInfo& resultInfo)
{
#ifdef SPM_DATA_ENABLE
    LOGI(ATM_DOMAIN, ATM_TAG, "hapPaths size=%{public}zu, flag=%{public}u.", list.hapPaths.size(), flag);
    if (!DataValidator::IsHapListSizeValid(list.hapPaths.size()) ||
        !DataValidator::IsSignInfoQueryFlagValid(flag)) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Param is invalid, hapPaths size=%{public}zu, flag=%{public}u.",
            list.hapPaths.size(), flag);
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    return AccessTokenManagerClient::GetInstance().CheckHapSignInfo(list, flag, sessionId, bundleInfo, resultInfo);
#else
    LOGW(ATM_DOMAIN, ATM_TAG, "Not support.");
    return RET_SUCCESS;
#endif
}

int32_t AccessTokenKit::CheckHapPermissionInfo(int32_t sessionId, InstallTypeEnum type, MultipleMode mode,
    HapInfoCheckResult& result)
{
#ifdef SPM_DATA_ENABLE
    LOGI(ATM_DOMAIN, ATM_TAG, "sessionId=%{public}d, type=%{public}d, mode=%{public}d",
        sessionId, static_cast<int32_t>(type), static_cast<int32_t>(mode));
    if (sessionId <= 0) {
        LOGE(ATM_DOMAIN, ATM_TAG, "sessionId is 0.");
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    return AccessTokenManagerClient::GetInstance().CheckHapPermissionInfo(sessionId, type, mode, result);
#else
    LOGW(ATM_DOMAIN, ATM_TAG, "Not support.");
    return RET_SUCCESS;
#endif
}

int32_t AccessTokenKit::PrepareHapIdentity(int32_t& sessionId, const HapBaseInfo& info,
    const BundlePolicy& policy, Identity& identity)
{
#ifdef SPM_DATA_ENABLE
    LOGI(ATM_DOMAIN, ATM_TAG, "sessionId=%{public}d, user=%{public}d, "
        "bundleName=%{public}s, index=%{public}d", sessionId, info.userID, info.bundleName.c_str(),
        info.instIndex);
    if (sessionId < 0 || !DataValidator::IsUserIdValid(info.userID) ||
        !DataValidator::IsBundleNameValid(info.bundleName)) {
        LOGE(ATM_DOMAIN, ATM_TAG, "HapBaseInfo param check failed.");
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    return AccessTokenManagerClient::GetInstance().PrepareHapIdentity(sessionId, info, policy, identity);
#else
    LOGW(ATM_DOMAIN, ATM_TAG, "Not support.");
    return RET_SUCCESS;
#endif
}

int32_t AccessTokenKit::UpdateHapPolicy(int32_t sessionId, AccessTokenIDEx& tokenIdEx,
    const BundlePolicy& policy, int32_t& uid)
{
#ifdef SPM_DATA_ENABLE
    LOGI(ATM_DOMAIN, ATM_TAG, "sessionId=%{public}d, tokenId=%{public}u, uid=%{public}d.",
        sessionId, tokenIdEx.tokenIdExStruct.tokenID, uid);
    if (sessionId <= 0) {
        LOGE(ATM_DOMAIN, ATM_TAG, "SessionId is invalid.");
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    return AccessTokenManagerClient::GetInstance().UpdateHapPolicy(sessionId, tokenIdEx, policy, uid);
#else
    LOGW(ATM_DOMAIN, ATM_TAG, "Not support.");
    return RET_SUCCESS;
#endif
}

int32_t AccessTokenKit::UpdateHapPolicy(int32_t sessionId, AccessTokenIDEx& tokenIdEx,
    const BundlePolicy& policy, int32_t& appUid, int32_t& uid)
{
#ifdef SPM_DATA_ENABLE
    LOGI(ATM_DOMAIN, ATM_TAG, "SessionId=%{public}d, tokenId=%{public}u, appUid=%{public}d.",
        sessionId, tokenIdEx.tokenIdExStruct.tokenID, appUid);
    if (sessionId <= 0) {
        LOGE(ATM_DOMAIN, ATM_TAG, "SessionId is invalid.");
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    return AccessTokenManagerClient::GetInstance().UpdateHapPolicy(
        sessionId, tokenIdEx, policy, appUid, uid);
#else
    LOGW(ATM_DOMAIN, ATM_TAG, "Not support.");
    return RET_SUCCESS;
#endif
}

int32_t AccessTokenKit::FinishInstall(int32_t sessionId, bool isPersistent,
    const std::map<std::string, std::string>& modulePathMap)
{
#ifdef SPM_DATA_ENABLE
    LOGI(ATM_DOMAIN, ATM_TAG, "sessionId=%{public}d, isPersistent=%{public}d.",
        sessionId, isPersistent);
    if (sessionId <= 0) {
        LOGE(ATM_DOMAIN, ATM_TAG, "SessionId is invalid.");
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    return AccessTokenManagerClient::GetInstance().FinishInstall(sessionId, isPersistent, modulePathMap);
#else
    LOGW(ATM_DOMAIN, ATM_TAG, "Not support.");
    return RET_SUCCESS;
#endif
}

int32_t AccessTokenKit::GetCacheSignInfoBySessionId(int32_t sessionId, uint32_t flag,
    std::vector<TrustedBundleInfo>& bundleInfo)
{
#ifdef SPM_DATA_ENABLE
    LOGI(ATM_DOMAIN, ATM_TAG, "sessionId=%{public}d, flag=%{public}u.", sessionId, flag);
    if (sessionId <= 0) {
        LOGE(ATM_DOMAIN, ATM_TAG, "SessionId is invalid.");
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    if (!DataValidator::IsSignInfoQueryFlagValid(flag)) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Query flag is invalid.");
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    return AccessTokenManagerClient::GetInstance().GetCacheSignInfoBySessionId(sessionId, flag, bundleInfo);
#else
    LOGW(ATM_DOMAIN, ATM_TAG, "Not support.");
    return RET_SUCCESS;
#endif
}

int32_t AccessTokenKit::GetHapSignInfo(const std::string& bundleName, uint32_t flag,
    std::vector<TrustedBundleInfo>& bundleInfo)
{
    return GetHapSignInfo(bundleName, flag, MultipleMode::CURRENT_MODE, bundleInfo);
}

int32_t AccessTokenKit::GetHapSignInfo(const std::string& bundleName, uint32_t flag, MultipleMode mode,
    std::vector<TrustedBundleInfo>& bundleInfo)
{
#ifdef SPM_DATA_ENABLE
    LOGI(ATM_DOMAIN, ATM_TAG, "bundleName=%{public}s, flag=%{public}u.", bundleName.c_str(), flag);
    if (!DataValidator::IsBundleNameValid(bundleName)) {
        LOGE(ATM_DOMAIN, ATM_TAG, "BundleName is invalid.");
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    if (!DataValidator::IsSignInfoQueryFlagValid(flag)) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Query flag is invalid.");
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    if (!DataValidator::IsQueryModeValid(mode)) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Query mode is invalid.");
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    return AccessTokenManagerClient::GetInstance().GetHapSignInfo(bundleName, flag, mode, bundleInfo);
#else
    LOGW(ATM_DOMAIN, ATM_TAG, "Not support.");
    return RET_SUCCESS;
#endif
}

int32_t AccessTokenKit::GetCachePolicyBySessionId(int32_t sessionId, const std::string& bundleName,
    BundlePolicyInfo& bundlePolicyInfo)
{
#ifdef SPM_DATA_ENABLE
    LOGI(ATM_DOMAIN, ATM_TAG, "sessionId=%{public}d, bundleName=%{public}s.",
        sessionId, bundleName.c_str());
    if (sessionId <= 0 || !DataValidator::IsBundleNameValid(bundleName)) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Param is invalid.");
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    return AccessTokenManagerClient::GetInstance().GetCachePolicyBySessionId(sessionId, bundleName,
        bundlePolicyInfo);
#else
    LOGW(ATM_DOMAIN, ATM_TAG, "Not support.");
    return RET_SUCCESS;
#endif
}

int32_t AccessTokenKit::GetHapTokenIdentityList(std::vector<HapTokenIdentity>& infos)
{
#ifdef SPM_DATA_ENABLE
    LOGI(ATM_DOMAIN, ATM_TAG, "GetHapTokenIdentityList called.");
    return AccessTokenManagerClient::GetInstance().GetHapTokenIdentityList(infos);
#else
    LOGW(ATM_DOMAIN, ATM_TAG, "Not support.");
    return AccessTokenError::ERR_CAPABILITY_NOT_SUPPORT;
#endif
}

int32_t AccessTokenKit::ReconcileHapPathInfoList(const std::vector<HapReconcileInfo>& infoList)
{
#ifdef SPM_DATA_ENABLE
    LOGI(ATM_DOMAIN, ATM_TAG, "ReconcileHapPathInfoList appNum=%{public}zu.", infoList.size());
    // Client-side pre-validation mirrors the service contract: 1~50 apps, each
    // with a valid bundleName and an explicit mode; rejection modifies no data.
    if (infoList.empty() || infoList.size() > MAX_RECONCILE_APP_NUM) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Invalid app num, appNum=%{public}zu.", infoList.size());
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    for (const auto& info : infoList) {
        if (!DataValidator::IsBundleNameValid(info.bundleName) ||
            (info.mode != MultipleMode::DEFAULT_OR_MAIN_MODE &&
            info.mode != MultipleMode::SUB_MODE)) {
            LOGE(ATM_DOMAIN, ATM_TAG, "Invalid params, bundleName=%{public}s, mode=%{public}d.",
                info.bundleName.c_str(), static_cast<int32_t>(info.mode));
            return AccessTokenError::ERR_PARAM_INVALID;
        }
    }
    return AccessTokenManagerClient::GetInstance().ReconcileHapPathInfoList(infoList);
#else
    LOGW(ATM_DOMAIN, ATM_TAG, "Not support.");
    return AccessTokenError::ERR_CAPABILITY_NOT_SUPPORT;
#endif
}

int32_t AccessTokenKit::UpdatePreAuthorizationList(const std::vector<BundlePreAuthorization>& preAuthorizationList)
{
    constexpr size_t MAX_PRE_AUTH_BUNDLE_COUNT = 2048;
    LOGI(ATM_DOMAIN, ATM_TAG, "UpdatePreAuthorizationList size=%{public}zu.", preAuthorizationList.size());
    if (preAuthorizationList.size() > MAX_PRE_AUTH_BUNDLE_COUNT) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Pre-authorization bundle count is over limitation.");
        return AccessTokenError::ERR_PARAM_INVALID;
    }

    for (const auto& bundle : preAuthorizationList) {
        if (bundle.bundleName.empty() || bundle.preAuthorizationInfo.empty()) {
            LOGE(ATM_DOMAIN, ATM_TAG, "Invalid pre-authorization bundle.");
            return AccessTokenError::ERR_PARAM_INVALID;
        }
    }

    return AccessTokenManagerClient::GetInstance().UpdatePreAuthorizationList(preAuthorizationList);
}

} // namespace AccessToken
} // namespace Security
} // namespace OHOS
