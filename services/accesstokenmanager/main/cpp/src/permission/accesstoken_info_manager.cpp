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

#include "accesstoken_info_manager.h"

#include <cinttypes>
#include <cstdint>
#include <cstdio>
#include <cerrno>
#include <fcntl.h>
#include <map>
#include <unistd.h>
#include <securec.h>
#include <utility>
#include "access_token.h"
#include "accesstoken_dfx_define.h"
#include "accesstoken_id_manager.h"
#include "uid_utils.h"
#include "accesstoken_info_utils.h"
#include "accesstoken_common_log.h"
#include "accesstoken_remote_token_manager.h"
#include "access_token_db_operator.h"
#include "access_token_error.h"
#include "atm_tools_param_info_parcel.h"
#include "callback_manager.h"
#include "constant_common.h"
#include "data_translator.h"
#include "data_validator.h"
#ifdef SUPPORT_SANDBOX_APP
#include "dlp_permission_set_manager.h"
#endif
#include "generic_values.h"
#include "hap_token_info_inner.h"
#include "multiple_mode_utils.h"
#include "hisysevent_adapter.h"
#include "ipc_skeleton.h"
#include "json_parse_loader.h"
#include "kernel_and_db_transaction.h"
#include "libraryloader.h"
#include "permission_change_notifier.h"
#include "permission_constraint_check.h"
#ifdef ACCESS_TOKEN_SUPPORT_SUBPROFILE
#include "os_account_manager_lite.h"
#endif
#include "permission_feature_manager.h"
#include "permission_kernel_utils.h"
#include "permission_map.h"
#include "permission_manager.h"
#include "permission_validator.h"
#include "permission_data_brief.h"
#include "parameter.h"
#include "parameters.h"
#include "idl_common.h"
#include "perm_setproc.h"
#include "spm_setproc.h"
#include "tokenid_attributes.h"
#include "token_field_const.h"
#include "token_setproc.h"
#include "user_policy_manager.h"
#ifdef ENABLE_AUTOMATION_CONTROL
#include "automation_control_switch_manager.h"
#endif
#ifdef TOKEN_SYNC_ENABLE
#include "token_modify_notifier.h"
#endif

namespace OHOS {
namespace Security {
namespace AccessToken {
namespace {
std::recursive_mutex g_instanceMutex;
static const uint32_t SYSTEM_APP_FLAG = 0x0001;
static const uint32_t ATOMIC_SERVICE_FLAG = 0x0002;
static const uint32_t TOKEN_RESERVED_FLAG = 0x0004;
static const uint32_t DEBUG_APP_FLAG = 0x0008;
static constexpr int32_t BASE_USER_RANGE = 200000;
#ifdef TOKEN_SYNC_ENABLE
static const int MAX_PTHREAD_NAME_LEN = 15; // pthread name max length
static const char* ACCESS_TOKEN_PACKAGE_NAME = "ohos.security.distributed_token_sync";
#endif
static constexpr uint32_t TOKEN_ID_LOWMASK = 0xffffffff;
// The upper 32 bits of the full token id are tokenAttr; the low 32 bits are the token id.
static constexpr int32_t TOKEN_ATTR_SHIFT_BITS = 32;
static constexpr int32_t DEFAULT_MAX_QUERY_RESULT_SIZE = ACCESS_TOKEN_DEFAULT_MAX_QUERY_RESULT_SIZE;
static constexpr int32_t DEFAULT_SUBPROFILE_INDEX = -1;

void ClearNonPersistedUserPolicyFlags(std::vector<GenericValues>& permStateValues)
{
    for (auto& permStateValue : permStateValues) {
        uint32_t permCode = 0;
        const std::string permissionName = permStateValue.GetString(TokenFiledConst::FIELD_PERMISSION_NAME);
        if (!TransferPermissionToOpcode(permissionName, permCode)) {
            continue;
        }
        if (UserPolicyManager::GetInstance().IsPolicyPersisted(permCode)) {
            continue;
        }
        uint32_t grantFlag = static_cast<uint32_t>(permStateValue.GetInt(TokenFiledConst::FIELD_GRANT_FLAG));
        grantFlag = ConstantCommon::GetFlagWithoutSpecifiedElement(grantFlag, PERMISSION_RESTRICTED_BY_ADMIN);
        permStateValue.Remove(TokenFiledConst::FIELD_GRANT_FLAG);
        permStateValue.Put(TokenFiledConst::FIELD_GRANT_FLAG, static_cast<int32_t>(grantFlag));
    }
}

uint64_t GetPermissionTimestamp(const GenericValues& stateValue)
{
    int64_t timestamp = stateValue.GetInt64(TokenFiledConst::FIELD_TIMESTAMP);
    return timestamp <= 0 ? 0 : static_cast<uint64_t>(timestamp);
}

void RollbackRestrictedFlag(AccessTokenID tokenId, uint32_t permCode, bool isRestricted)
{
    PermissionDataBrief::PermissionStatusChangeType rollbackChangeType =
        PermissionDataBrief::PermissionStatusChangeType::NO_CHANGE;
    int32_t ret = PermissionDataBrief::GetInstance().UpdatePermissionFlag(
        tokenId, permCode, PERMISSION_RESTRICTED_BY_ADMIN, !isRestricted, rollbackChangeType);
    if (ret != RET_SUCCESS) {
        LOGE(ATM_DOMAIN, ATM_TAG,
            "Rollback restricted flag failed, tokenId=%{public}u, permCode=%{public}u, ret=%{public}d.",
            tokenId, permCode, ret);
    }
}

void AddGrantedNativePermissionStatus(
    AccessTokenID tokenID, uint32_t permCode, std::vector<PermissionStatusIdl>& permissionInfoList)
{
    PermissionStatusIdl idl;
    idl.tokenID = tokenID;
    idl.permCode = permCode;
    idl.grantStatus = PERMISSION_GRANTED;
    idl.grantFlag = PERMISSION_SYSTEM_FIXED;
    idl.timestamp = 0;
    permissionInfoList.emplace_back(idl);
}

void AddNativePermissionsFromCache(const NativeTokenInfoCache& cache, AccessTokenID tokenID,
    const std::unordered_set<uint32_t>& permCodeSet, std::vector<PermissionStatusIdl>& permissionInfoList)
{
    for (const auto opCode : cache.opCodeList) {
        uint32_t permCode = static_cast<uint16_t>(opCode);
        if (permCodeSet.find(permCode) == permCodeSet.end()) {
            continue;
        }
        AddGrantedNativePermissionStatus(tokenID, permCode, permissionInfoList);
    }
}

void GetHapPermissionsFromCache(const std::vector<PermissionStatus>& permStateList, AccessTokenID tokenID,
    std::vector<PermissionStatusIdl>& permissionInfoList)
{
    for (const auto& permState : permStateList) {
        uint32_t permCode = 0;
        if (!TransferPermissionToOpcode(permState.permissionName, permCode)) {
            continue;
        }

        PermissionStatusIdl idl;
        idl.tokenID = tokenID;
        idl.permCode = permCode;
        idl.grantStatus = permState.grantStatus;
        idl.grantFlag = permState.grantFlag;
        idl.timestamp = 0;
        permissionInfoList.emplace_back(idl);
    }
}

int32_t ValidateQueryTokenIdList(const std::vector<AccessTokenID>& tokenIDList,
    std::vector<AccessTokenID>& uniqueTokenIDs)
{
    std::unordered_set<AccessTokenID> tokenIdSet;
    tokenIdSet.reserve(tokenIDList.size());
    uniqueTokenIDs.clear();
    uniqueTokenIDs.reserve(tokenIDList.size());
    for (const auto tokenID : tokenIDList) {
        if (tokenIdSet.find(tokenID) != tokenIdSet.end()) {
            continue;
        }
        if (tokenID == 0) {
            LOGE(ATM_DOMAIN, ATM_TAG, "TokenID cannot be 0.");
            return AccessTokenError::ERR_PARAM_INVALID;
        }
        if (!AccessTokenInfoManager::GetInstance().IsTokenIdExist(tokenID)) {
            LOGE(ATM_DOMAIN, ATM_TAG, "TokenID %{public}u does not exist.", tokenID);
            return AccessTokenError::ERR_TOKENID_NOT_EXIST;
        }
        if (TokenIDAttributes::GetTokenIdTypeEnum(tokenID) != TOKEN_HAP) {
            LOGE(ATM_DOMAIN, ATM_TAG, "TokenID %{public}u is not HAP type.", tokenID);
            return AccessTokenError::ERR_PARAM_INVALID;
        }
        tokenIdSet.emplace(tokenID);
        uniqueTokenIDs.emplace_back(tokenID);
    }
    return RET_SUCCESS;
}

void AddNativePermissionsFromKernel(const std::vector<uint32_t>& permCodeList, AccessTokenID tokenID,
    std::vector<PermissionStatusIdl>& permissionInfoList)
{
    std::vector<uint32_t> grantedPermCodeList;
    int32_t ret = GetPermissionsFromKernel(static_cast<uint32_t>(tokenID), grantedPermCodeList);
    if (ret != ACCESS_TOKEN_OK) {
        LOGE(ATM_DOMAIN, ATM_TAG,
            "Get native perms from kernel failed, tokenId=%{public}u, ret=%{public}d.", tokenID, ret);
        return;
    }

    std::unordered_set<uint32_t> grantedPermCodeSet(grantedPermCodeList.begin(), grantedPermCodeList.end());
    for (const auto permCode : permCodeList) {
        if (grantedPermCodeSet.find(permCode) != grantedPermCodeSet.end()) {
            AddGrantedNativePermissionStatus(tokenID, permCode, permissionInfoList);
        }
    }
}

int32_t RestoreRestrictedFlag(AccessTokenID tokenId, uint32_t permCode, uint32_t originalFlag)
{
    int32_t currentStatus = PERMISSION_DENIED;
    uint32_t currentFlag = 0;
    int32_t ret = PermissionDataBrief::GetInstance().QueryStoredPermissionStatusAndFlag(
        tokenId, permCode, currentStatus, currentFlag);
    if (ret != RET_SUCCESS) {
        return ret;
    }
    bool currentRestricted = (currentFlag & PERMISSION_RESTRICTED_BY_ADMIN) != 0;
    bool originalRestricted = (originalFlag & PERMISSION_RESTRICTED_BY_ADMIN) != 0;
    if (currentRestricted == originalRestricted) {
        return RET_SUCCESS;
    }

    PermissionDataBrief::PermissionStatusChangeType rollbackChangeType =
        PermissionDataBrief::PermissionStatusChangeType::NO_CHANGE;
    return PermissionDataBrief::GetInstance().UpdatePermissionFlag(
        tokenId, permCode, PERMISSION_RESTRICTED_BY_ADMIN, originalRestricted, rollbackChangeType);
}

void RestoreKernelPermissionState(
    AccessTokenID tokenId, uint32_t permCode, int32_t originalStatus, uint32_t originalFlag)
{
    std::string permissionName = TransferOpcodeToPermission(permCode);
    bool kernelStatus = ((originalFlag & PERMISSION_RESTRICTED_BY_ADMIN) == 0) &&
        (originalStatus == PERMISSION_GRANTED);
    PermissionKernelUtils::SetPermToKernel(tokenId, permissionName, kernelStatus);
}

void AddGrantedHapPermsToKernel(AccessTokenID tokenId)
{
    std::vector<uint32_t> opCodeList;
    HapTokenInfoInner::GetGrantedPermCodeList(tokenId, opCodeList);
    (void)PermissionKernelUtils::AddHapPermToKernel(tokenId, opCodeList);
}

}

int32_t AccessTokenInfoManager::FindPermissionByNameFromDb(const std::vector<uint32_t>& permCodeList,
    std::unordered_map<std::string, uint32_t>& permissionNameToCodeMap, std::vector<GenericValues>& permStateResults)
{
    std::unordered_set<AccessTokenID> hapTokenIdSet;
    int32_t userId = IPCSkeleton::GetCallingAppUid() / BASE_USER_RANGE;
    if (userId == 0) {
        GetAllHapTokenId(hapTokenIdSet);
    } else {
        GetTokenIDByUserID(userId, -1, hapTokenIdSet);
    }

    if (hapTokenIdSet.empty()) {
        return RET_SUCCESS;
    }

    std::vector<VariantValue> permissionValues;
    permissionValues.reserve(permCodeList.size());
    for (const auto permCode : permCodeList) {
        const std::string permissionName = TransferOpcodeToPermission(permCode);
        if (permissionName.empty()) {
            return AccessTokenError::ERR_PERMISSION_NOT_EXIST;
        }
        if (permissionNameToCodeMap.find(permissionName) != permissionNameToCodeMap.end()) {
            continue;
        }

        permissionNameToCodeMap.emplace(permissionName, permCode);
        permissionValues.emplace_back(permissionName);
    }

    int32_t ret = AccessTokenDbOperator::Find(AtmDataType::ACCESSTOKEN_PERMISSION_STATE,
        TokenFiledConst::FIELD_PERMISSION_NAME, permissionValues, permStateResults);
    if (ret != RET_SUCCESS) {
        return ret;
    }

    permStateResults.erase(std::remove_if(permStateResults.begin(), permStateResults.end(),
        [&hapTokenIdSet](const GenericValues& value) {
            return hapTokenIdSet.count(static_cast<AccessTokenID>(value.GetInt(TokenFiledConst::FIELD_TOKEN_ID))) == 0;
        }), permStateResults.end());
    return RET_SUCCESS;
}

int32_t AccessTokenInfoManager::FindPermissionByTokenIdFromDb(const std::vector<AccessTokenID>& uniqueTokenIDs,
    std::vector<GenericValues>& permStateResults)
{
    std::vector<VariantValue> tokenIdValues;
    tokenIdValues.reserve(uniqueTokenIDs.size());
    for (const auto tokenID : uniqueTokenIDs) {
        tokenIdValues.emplace_back(static_cast<int32_t>(tokenID));
    }

    return AccessTokenDbOperator::Find(
        AtmDataType::ACCESSTOKEN_PERMISSION_STATE, TokenFiledConst::FIELD_TOKEN_ID, tokenIdValues, permStateResults);
}

int32_t AccessTokenInfoManager::QueryStatusByTokenIdFromCache(const std::vector<AccessTokenID>& uniqueTokenIDs,
    std::vector<PermissionStatusIdl>& permissionInfoList)
{
    std::vector<std::shared_ptr<HapTokenInfoInner>> hapInfoList;
    hapInfoList.reserve(uniqueTokenIDs.size());
    {
        std::shared_lock<std::shared_mutex> infoGuard(this->hapTokenInfoLock_);
        for (const auto tokenID : uniqueTokenIDs) {
            auto iter = hapTokenInfoMap_.find(tokenID);
            if ((iter == hapTokenInfoMap_.end()) || (iter->second == nullptr)) {
                LOGE(ATM_DOMAIN, ATM_TAG, "TokenID %{public}u is not in hap cache.", tokenID);
                return AccessTokenError::ERR_TOKENID_NOT_EXIST;
            }
            hapInfoList.emplace_back(iter->second);
        }
    }

    for (size_t i = 0; i < uniqueTokenIDs.size(); ++i) {
        std::vector<PermissionStatus> permStateList;
        int32_t ret = hapInfoList[i]->GetPermissionStateList(permStateList);
        if (ret != RET_SUCCESS) {
            LOGE(ATM_DOMAIN, ATM_TAG, "Get permission states from cache failed, tokenID=%{public}u, ret=%{public}d.",
                uniqueTokenIDs[i], ret);
            return ret;
        }
        GetHapPermissionsFromCache(permStateList, uniqueTokenIDs[i], permissionInfoList);
    }
    return RET_SUCCESS;
}

AccessTokenInfoManager::AccessTokenInfoManager()
    : hasInited_(false), maxQueryResultSize_(DEFAULT_MAX_QUERY_RESULT_SIZE) {}

// Caller must hold hapTokenInfoLock_ (unique): write one token's live cache
// entries - token info map, identity-triple index, permission brief data and
// the userId cache. The item ctor fills the token base info plus the
// sideload/migrated flags.
void AccessTokenInfoManager::UpsertHapTokenCacheLocked(const HapTokenInfoItem& hapInfoItem,
    const std::vector<BriefPermData>& briefPermData,
    const std::vector<PermissionWithValue>& aclExtendedList)
{
    AccessTokenID tokenID = hapInfoItem.tokenId;
    std::shared_ptr<HapTokenInfoInner> hapInfoInner = std::make_shared<HapTokenInfoInner>(hapInfoItem);
    hapTokenInfoMap_[tokenID] = hapInfoInner;
    hapTokenIdMap_[AccessTokenInfoUtils::GetHapUniqueStr(hapInfoInner)] = tokenID;
    userIdSet_.insert(hapInfoItem.userId);
    PermissionDataBrief::GetInstance().ReplaceBriefPermDataByTokenId(tokenID, briefPermData, aclExtendedList);
}

void AccessTokenInfoManager::RestoreHapCache(const std::vector<HapTokenRestoreData>& tokenRestoreDataList)
{
    std::unique_lock<std::shared_mutex> infoGuard(this->hapTokenInfoLock_);
    for (const auto& tokenRestoreData : tokenRestoreDataList) {
        UpsertHapTokenCacheLocked(tokenRestoreData.hapTokenInfoItem,
            tokenRestoreData.requestedPermData, tokenRestoreData.extendedPermList);
    }
}

void AccessTokenInfoManager::CommitCreateHapCache(const HapTokenInfoItem& hapInfoItem,
    const std::vector<BriefPermData>& briefPermData,
    const std::vector<PermissionWithValue>& aclExtendedList)
{
    std::unique_lock<std::shared_mutex> infoGuard(this->hapTokenInfoLock_);
    UpsertHapTokenCacheLocked(hapInfoItem, briefPermData, aclExtendedList);
}

void AccessTokenInfoManager::CommitUpdateHapCache(const HapTokenInfoItem& hapInfoItem,
    const std::vector<BriefPermData>& briefPermData,
    const std::vector<PermissionWithValue>& aclExtendedList)
{
    AccessTokenID tokenID = hapInfoItem.tokenId;
    std::unique_lock<std::shared_mutex> infoGuard(this->hapTokenInfoLock_);
    auto oldHapIter = hapTokenInfoMap_.find(tokenID);
    std::shared_ptr<HapTokenInfoInner> oldHapInfo =
        (oldHapIter == hapTokenInfoMap_.end()) ? nullptr : oldHapIter->second;
    if (oldHapInfo == nullptr) {
        // rebuild the live cache entry; the token becomes ACTIVE on commit.
        UpsertHapTokenCacheLocked(hapInfoItem, briefPermData, aclExtendedList);
        return;
    }
    // The identity-triple <-> tokenID mapping never changes on update: only
    // the token info carried by the item and the permission brief are refreshed.
    oldHapInfo->UpdateHapInfo(hapInfoItem);
    PermissionDataBrief::GetInstance().ReplaceBriefPermDataByTokenId(tokenID, briefPermData, aclExtendedList);
}

void AccessTokenInfoManager::CommitDeleteHapCache(AccessTokenID tokenID)
{
    std::unique_lock<std::shared_mutex> infoGuard(this->hapTokenInfoLock_);
    std::shared_ptr<HapTokenInfoInner> oldHapInfo = nullptr;
    auto oldHapIter = hapTokenInfoMap_.find(tokenID);
    if (oldHapIter != hapTokenInfoMap_.end()) {
        oldHapInfo = oldHapIter->second;
    }
    if (oldHapInfo != nullptr && !oldHapInfo->IsRemote()) {
        std::string uniqueKey = AccessTokenInfoUtils::GetHapUniqueStr(oldHapInfo);
        auto iter = hapTokenIdMap_.find(uniqueKey);
        if (iter != hapTokenIdMap_.end() && iter->second == tokenID) {
            hapTokenIdMap_.erase(iter);
        }
    }
    hapTokenInfoMap_.erase(tokenID);
    (void)PermissionDataBrief::GetInstance().DeleteBriefPermDataByTokenId(tokenID);
}

AccessTokenInfoManager::~AccessTokenInfoManager()
{
    if (!hasInited_) {
        return;
    }

#ifdef TOKEN_SYNC_ENABLE
    int32_t ret = DistributedHardware::DeviceManager::GetInstance().UnInitDeviceManager(ACCESS_TOKEN_PACKAGE_NAME);
    if (ret != ERR_OK) {
        LOGE(ATM_DOMAIN, ATM_TAG, "UnInitDeviceManager failed, code: %{public}d", ret);
    }
#endif

    this->hasInited_ = false;
    std::unique_lock<std::shared_mutex> monitorLock(this->monitorLock_);
    this->tokenMonitor_ = nullptr;
}

void AccessTokenInfoManager::Init(uint32_t& nativeSize, uint32_t& pefDefSize, uint32_t& dlpSize)
{
    std::unique_lock<std::shared_mutex> lk(this->managerLock_);
    if (hasInited_) {
        return;
    }

    LOGI(ATM_DOMAIN, ATM_TAG, "Init begin!");
    LibraryLoader loader(CONFIG_PARSE_LIBPATH, CONFIG_PARSE_CREATE_SYMBOL, CONFIG_PARSE_DESTROY_SYMBOL);
    ConfigPolicyLoaderInterface* policy = loader.GetObject<ConfigPolicyLoaderInterface>();
    if (policy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Dlopen libaccesstoken_json_parse failed.");
        return;
    }
    std::vector<NativeTokenInfoBase> tokenInfos;
    int ret = policy->GetAllNativeTokenInfo(tokenInfos);
    if (ret != RET_SUCCESS) {
        ReportSysEventServiceStartError(
            INIT_NATIVE_TOKENINFO_ERROR, "GetAllNativeTokenInfo fail from native json.", ret);
        LOGE(ATM_DOMAIN, ATM_TAG, "Failed to load native from native json, err=%{public}d.", ret);
        return;
    }

#ifdef SUPPORT_SANDBOX_APP
    std::vector<PermissionDlpMode> dlpPerms;
    ret = policy->GetDlpPermissions(dlpPerms);
    dlpSize = dlpPerms.size();
    if (ret == RET_SUCCESS) {
        LOGI(ATM_DOMAIN, ATM_TAG, "Load dlpPer size=%{public}u.", dlpSize);
        DlpPermissionSetManager::GetInstance().ProcessDlpPermInfos(dlpPerms);
    }
#endif

    AccessTokenConfigValue featureValue;
    if (policy->GetConfigValue(ConfigType::PERMISSION_FEATURES, featureValue)) {
        PermissionFeatureManager::GetInstance().SetFeatures(featureValue.permissionFeatures);
    }

    LoadPermissionDefinitionExt(*policy);
    nativeSize = tokenInfos.size();
    InitNativeTokenInfos(tokenInfos);
    pefDefSize = GetDefPermissionsSize();

    LOGI(ATM_DOMAIN, ATM_TAG,
        "Init success, nativeSize %{public}u, pefDefSize %{public}u, dlpSize %{public}u.",
        nativeSize, pefDefSize, dlpSize);

    hasInited_ = true;
    {
        std::unique_lock<std::shared_mutex> monitorLock(this->monitorLock_);
        if (this->tokenMonitor_ == nullptr) {
            this->tokenMonitor_ = std::make_shared<VerifyAccessTokenMonitor>();
        }
    }
}

void AccessTokenInfoManager::LoadPermissionDefinitionExt(ConfigPolicyLoaderInterface& policy)
{
    std::vector<std::string> permissions;
    if (policy.GetPermissionDefinitionExt(permissions) != RET_SUCCESS) {
        LOGE(ATM_DOMAIN, ATM_TAG,
            "Failed to get permission definition extension");
        return;
    }
    std::vector<uint16_t> extPermCodeList;
    for (const auto& permissionName : permissions) {
        if (!SetPermissionBriefEnabled(permissionName, true)) {
            LOGW(ATM_DOMAIN, ATM_TAG,
                "Permission in ext file is invalid %{public}s.", permissionName.c_str());
            continue;
        }
        uint32_t permCode = 0;
        if (TransferPermissionToOpcode(permissionName, permCode)) {
            extPermCodeList.emplace_back(static_cast<uint16_t>(permCode));
        }
    }
    std::unique_lock<std::shared_mutex> lock(extPermCodeListLock_);
    extPermCodeList_ = std::move(extPermCodeList);
}

void AccessTokenInfoManager::GetExtPermCodeList(std::vector<uint16_t>& permCodeList)
{
    std::shared_lock<std::shared_mutex> lock(extPermCodeListLock_);
    permCodeList = extPermCodeList_;
}

void AccessTokenInfoManager::AddReservedHapInfoFromDbValues(const GenericValues& tokenValue, bool& isReservedToken)
{
    isReservedToken = false;
    AccessTokenID tokenId = static_cast<AccessTokenID>(tokenValue.GetInt(TokenFiledConst::FIELD_TOKEN_ID));
    std::string bundle = tokenValue.GetString(TokenFiledConst::FIELD_BUNDLE_NAME);
    ReservedType type = AccessTokenInfoUtils::GetReservedTokenTypeDBValue(tokenValue);
    if (type != ReservedType::NONE) {
        isReservedToken = true;
        AccessTokenIDManager::GetInstance().AddReservedTokenId(tokenId);
        LOGI(ATM_DOMAIN, ATM_TAG, "Restore reserved hap token %{public}u bundle name %{public}s ",
            tokenId, bundle.c_str());
    }
}

#ifdef TOKEN_SYNC_ENABLE
void AccessTokenInfoManager::InitDmCallback(void)
{
    std::function<void()> runner = []() {
        std::string name = "AtmInfoMgrInit";
        pthread_setname_np(pthread_self(), name.substr(0, MAX_PTHREAD_NAME_LEN).c_str());
        std::shared_ptr<AccessTokenDmInitCallback> ptrDmInitCallback = std::make_shared<AccessTokenDmInitCallback>();
        int32_t ret = DistributedHardware::DeviceManager::GetInstance().InitDeviceManager(ACCESS_TOKEN_PACKAGE_NAME,
            ptrDmInitCallback);
        if (ret != ERR_OK) {
            LOGE(ATM_DOMAIN, ATM_TAG, "Initialize: InitDeviceManager error, result: %{public}d", ret);
        }
        LOGI(ATM_DOMAIN, ATM_TAG, "device manager part init end");
        return;
    };
    std::thread initThread(runner);
    initThread.detach();
}
#endif

int AccessTokenInfoManager::AddHapTokenInfo(const std::shared_ptr<HapTokenInfoInner>& info, AccessTokenID& oriTokenId)
{
    if (info == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Token info is null.");
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    AccessTokenID id = info->GetTokenID();
    AccessTokenID idRemoved = INVALID_TOKENID;
    {
        std::unique_lock<std::shared_mutex> infoGuard(this->hapTokenInfoLock_);
        if (hapTokenInfoMap_.count(id) > 0) {
            LOGC(ATM_DOMAIN, ATM_TAG, "Token %{public}u info has exist.", id);
            return AccessTokenError::ERR_TOKENID_HAS_EXISTED;
        }

        if (!info->IsRemote()) {
            std::string hapUniqueKey = AccessTokenInfoUtils::GetHapUniqueStr(info);
            auto iter = hapTokenIdMap_.find(hapUniqueKey);
            if (iter != hapTokenIdMap_.end()) {
                LOGI(ATM_DOMAIN, ATM_TAG, "Token %{public}u Unique info has exist, update.", id);
                idRemoved = iter->second;
            }
            hapTokenIdMap_[hapUniqueKey] = id;
        }
        hapTokenInfoMap_[id] = info;
    }
    if (idRemoved != INVALID_TOKENID) {
        oriTokenId = idRemoved;
        (void)RemoveHapTokenInfo(idRemoved);
    }
    AddGrantedHapPermsToKernel(id);
    return RET_SUCCESS;
}

std::shared_ptr<HapTokenInfoInner> AccessTokenInfoManager::GetHapTokenInfoInner(AccessTokenID id)
{
    std::shared_lock<std::shared_mutex> infoGuard(this->hapTokenInfoLock_);
    auto iter = hapTokenInfoMap_.find(id);
    if (iter != hapTokenInfoMap_.end()) {
        return iter->second;
    }
    return nullptr;
}

int32_t AccessTokenInfoManager::GetHapAppIdByTokenId(AccessTokenID tokenID, std::string& appId)
{
    GenericValues conditionValue;
    conditionValue.Put(TokenFiledConst::FIELD_TOKEN_ID, static_cast<int32_t>(tokenID));
    std::vector<GenericValues> hapTokenResults;
    int32_t ret = AccessTokenDbOperator::Find(AtmDataType::ACCESSTOKEN_HAP_TOKEN_INFO, conditionValue,
        hapTokenResults);
    if (ret != RET_SUCCESS) {
        LOGE(ATM_DOMAIN, ATM_TAG,
            "Failed to find Id(%{public}u) from hap_token_table, err: %{public}d.", tokenID, ret);
        return ret;
    }

    if (hapTokenResults.empty()) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Id(%{public}u) is not in hap_token_table.", tokenID);
        return AccessTokenError::ERR_TOKENID_NOT_EXIST;
    }
    std::string result = hapTokenResults[0].GetString(TokenFiledConst::FIELD_APP_ID);
    if (!DataValidator::IsAppIDDescValid(result)) {
        LOGE(ATM_DOMAIN, ATM_TAG, "TokenID: 0x%{public}x appID is error.", tokenID);
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    appId = result;
    return RET_SUCCESS;
}

int32_t AccessTokenInfoManager::RestoreInstallPolicyFromKernel(const std::string& bundleName, MultipleMode mode,
    const BundlePolicy& bundlePolicy, BundleParam& param, HapPolicy& policy)
{
    std::shared_ptr<HapTokenInfoInner> baseHapInfo = nullptr;
    AccessTokenID baseTokenId = INVALID_TOKENID;
    std::set<int32_t> userIds;
    {
        std::shared_lock<std::shared_mutex> infoGuard(this->hapTokenInfoLock_);
        userIds = userIdSet_;
    }
    // No full token scan: for every known userId probe the same-bundleName
    // same-mode main app (mode's base instIndex) by its identity triple and
    // read its kernel data.
    const int32_t baseInstIndex = static_cast<int32_t>(mode) * MAIN_CLONE_INDEX_BASE;
    for (const auto& userId : userIds) {
        AccessTokenIDEx tokenIdEx = GetHapTokenID(userId, bundleName, baseInstIndex);
        AccessTokenID tokenId = tokenIdEx.tokenIdExStruct.tokenID;
        if (tokenId == 0) {
            continue;
        }
        // GetHapTokenID only resolves local triple-index entries, never remote
        std::shared_ptr<HapTokenInfoInner> tokenInfoPtr = GetHapTokenInfoInner(tokenId);
        if (tokenInfoPtr == nullptr) {
            continue;
        }
        baseTokenId = tokenId;
        baseHapInfo = tokenInfoPtr;
        break;
    }

    BundleNoCachedInfo noCached;
    std::vector<PermissionWithValue> extendedPermList;
    std::vector<uint16_t> permCodeList;
    int32_t ret = PermissionKernelUtils::GetBundleInfoFromKernel(baseTokenId, noCached, extendedPermList,
        permCodeList);
    if (ret != RET_SUCCESS) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Get kernel bundle info failed, tokenId=%{public}u, ret=%{public}d.",
            baseTokenId, ret);
        return ret;
    }
    // the kernel bitmap drives the expected perm codes, no cache read here
    BundleInfoInner bundleInfo;
    bundleInfo.permCodeList = std::move(permCodeList);
    std::vector<BriefPermData> briefPermDataList;
    bool isFixed = false;
    policy = HapPolicy();
    policy.apl = noCached.apl;
    policy.preAuthorizationInfo = bundlePolicy.preAuthorizationInfo;
    policy.isDebugGrant = bundlePolicy.isDebugGrant;
    PermissionConstraintCheck::FixBriefPermData(bundleInfo, bundlePolicy.dlpType, briefPermDataList, isFixed);

    HapTokenInfo hapInfo;
    baseHapInfo->TranslateToHapTokenInfo(hapInfo);

    param = BundleParam();
    param.bundleName = bundleName;
    param.appIdentifier = noCached.ownerid;
    param.apiVersion = hapInfo.apiVersion;
    param.distributionType = noCached.distributionType;
    param.isSystem = AccessTokenInfoUtils::CheckSpecifiedFlag(hapInfo.tokenAttr, SYSTEM_APP_FLAG);
    param.isAtomicService = AccessTokenInfoUtils::CheckSpecifiedFlag(hapInfo.tokenAttr, ATOMIC_SERVICE_FLAG);
    param.isDebug = AccessTokenInfoUtils::CheckSpecifiedFlag(hapInfo.tokenAttr, DEBUG_APP_FLAG);
    param.idType = noCached.idType;
    param.isSideloadApp = baseHapInfo->IsSideloadApp();
    param.appId = "";

    policy.permStateList.reserve(briefPermDataList.size());
    for (const auto& briefPermData : briefPermDataList) {
        policy.permStateList.emplace_back(PermissionDataBrief::BuildPermissionStatusFromBrief(briefPermData));
    }
    policy.aclRequestedList.reserve(policy.permStateList.size());
    for (const auto& status : policy.permStateList) {
        policy.aclRequestedList.emplace_back(status.permissionName);
    }
    for (const auto& extendedPerm : extendedPermList) {
        policy.aclExtendedMap[extendedPerm.permissionName] = extendedPerm.value;
    }
    return RET_SUCCESS;
}

std::shared_ptr<HapTokenInfoInner> AccessTokenInfoManager::GetHapTokenInfoAndStatus(
    AccessTokenID id, TokenIdStatus& status)
{
    // Not-found keeps the caller on the not-exist path (never the reserved
    // defensive rejection).
    status = TokenIdStatus::ACTIVE;
    if (AccessTokenIDManager::GetInstance().GetTokenIdStatus(id, status) != RET_SUCCESS) {
        return nullptr;
    }
    if (status == TokenIdStatus::ACTIVE) {
        return GetHapTokenInfoInner(id);
    }
    // UNTRUSTED / RESERVED: pure db snapshot without memory side effects;
    // the caller owns the status-based decisions (the reserved defense lives
    // in the delete entry).
    return LoadHapTokenInfoFromDbAndNoCache(id);
}

static std::shared_ptr<HapTokenInfoInner> LoadHapTokenInfoFromDbByCondition(const GenericValues& conditionValue)
{
    std::vector<GenericValues> hapTokenResults;
    int32_t ret = AccessTokenDbOperator::Find(AtmDataType::ACCESSTOKEN_HAP_TOKEN_INFO, conditionValue,
        hapTokenResults);
    if (ret != RET_SUCCESS || hapTokenResults.empty()) {
        return nullptr;
    }
    // Reuse the db-layer item translation + the pure field-copy constructor:
    // no permission brief registration, no id-set mutation, no cache writes.
    std::vector<HapTokenInfoItem> items;
    HapTokenInfoItem::LoadFromDB(hapTokenResults, items);
    if (items.empty()) {
        return nullptr;
    }
    return std::make_shared<HapTokenInfoInner>(items[0]);
}

std::shared_ptr<HapTokenInfoInner> AccessTokenInfoManager::LoadHapTokenInfoFromDbAndNoCache(AccessTokenID id)
{
    GenericValues conditionValue;
    conditionValue.Put(TokenFiledConst::FIELD_TOKEN_ID, static_cast<int32_t>(id));
    return LoadHapTokenInfoFromDbByCondition(conditionValue);
}

std::shared_ptr<HapTokenInfoInner> AccessTokenInfoManager::LoadHapTokenInfoFromDbAndNoCache(
    int32_t userID, const std::string& bundleName, int32_t instIndex)
{
    GenericValues conditionValue;
    conditionValue.Put(TokenFiledConst::FIELD_USER_ID, userID);
    conditionValue.Put(TokenFiledConst::FIELD_BUNDLE_NAME, bundleName);
    conditionValue.Put(TokenFiledConst::FIELD_INST_INDEX, instIndex);
    return LoadHapTokenInfoFromDbByCondition(conditionValue);
}

int32_t AccessTokenInfoManager::GetHapTokenDlpType(AccessTokenID id)
{
    std::shared_lock<std::shared_mutex> infoGuard(this->hapTokenInfoLock_);
    auto iter = hapTokenInfoMap_.find(id);
    if ((iter != hapTokenInfoMap_.end()) && (iter->second != nullptr)) {
        return iter->second->GetDlpType();
    }
    LOGE(ATM_DOMAIN, ATM_TAG, "Token %{public}u is invalid, mapSize: %{public}zu.", id, hapTokenInfoMap_.size());
    return BUTT_DLP_TYPE;
}

bool AccessTokenInfoManager::IsTokenIdExist(AccessTokenID id)
{
    {
        std::shared_lock<std::shared_mutex> infoGuard(this->hapTokenInfoLock_);
        if (hapTokenInfoMap_.count(id) != 0) {
            return true;
        }
    }
    {
        std::shared_lock<std::shared_mutex> infoGuard(this->nativeTokenInfoLock_);
        if (nativeTokenInfoMap_.count(id) != 0) {
            return true;
        }
    }
    return false;
}

bool AccessTokenInfoManager::IsHapTokenIdExist(AccessTokenID id)
{
    std::shared_lock<std::shared_mutex> infoGuard(this->hapTokenInfoLock_);
    return hapTokenInfoMap_.count(id) != 0;
}

void AccessTokenInfoManager::GetTokenIDByUserID(
    int32_t userID, int32_t subProfileId, std::unordered_set<AccessTokenID>& tokenIdList)
{
    int32_t resolvedIndex = DEFAULT_SUBPROFILE_INDEX;
#ifdef ACCESS_TOKEN_SUPPORT_SUBPROFILE
    if (subProfileId >= 0) {
        int32_t ret = OHOS::AccountSA::OsAccountManagerLite::GetOsAccountSubProfileIndex(
            userID, subProfileId, resolvedIndex);
        if ((ret != ERR_OK) || (resolvedIndex < 0)) {
            LOGE(ATM_DOMAIN, ATM_TAG,
                "Get subProfile index failed, userID=%{public}d, subProfileId=%{public}d, ret=%{public}d, "
                "index=%{public}d.",
                userID, subProfileId, ret, resolvedIndex);
            return;
        }
    }
#endif
    std::shared_lock<std::shared_mutex> infoGuard(hapTokenInfoLock_);
    for (const auto& [key, tokenInfoPtr] : hapTokenInfoMap_) {
        if ((tokenInfoPtr == nullptr) || (tokenInfoPtr->GetUserID() != userID)) {
            continue;
        }
        if ((resolvedIndex != DEFAULT_SUBPROFILE_INDEX) && (tokenInfoPtr->GetInstIndex() != resolvedIndex)) {
            continue;
        }
        tokenIdList.emplace(tokenInfoPtr->GetTokenID());
    }
}

void AccessTokenInfoManager::GetAllNativeTokenPerms(const std::vector<uint32_t>& permCodeList,
    std::vector<PermissionStatusIdl>& permissionInfoList)
{
    std::shared_lock<std::shared_mutex> infoGuard(nativeTokenInfoLock_);
    std::unordered_set<uint32_t> permCodeSet(permCodeList.begin(), permCodeList.end());
    for (const auto& [tokenID, cache] : nativeTokenInfoMap_) {
        if (!PermissionKernelUtils::IsKernelSupportSpm()) {
            AddNativePermissionsFromCache(cache, tokenID, permCodeSet, permissionInfoList);
            continue;
        }
        AddNativePermissionsFromKernel(permCodeList, tokenID, permissionInfoList);
    }
}

void AccessTokenInfoManager::GetAllHapTokenId(std::unordered_set<AccessTokenID>& tokenIdList)
{
    std::shared_lock<std::shared_mutex> infoGuard(hapTokenInfoLock_);
    for (const auto& [key, tokenInfoPtr] : hapTokenInfoMap_) {
        if (tokenInfoPtr != nullptr) {
            tokenIdList.emplace(tokenInfoPtr->GetTokenID());
        }
    }
}

void AccessTokenInfoManager::GetHapTokenIdentityFromCache(std::vector<HapTokenIdentity>& infos)
{
    infos.clear();
    std::shared_lock<std::shared_mutex> infoGuard(hapTokenInfoLock_);
    infos.reserve(hapTokenInfoMap_.size());
    for (const auto& [key, tokenInfoPtr] : hapTokenInfoMap_) {
        // Remote tokens are out of reconcile scope; reserved (uninstalled-kept) tokens never
        // enter the active cache, so uninstalled-kept entries are excluded here by design.
        if (tokenInfoPtr == nullptr || tokenInfoPtr->IsRemote()) {
            continue;
        }
        HapTokenIdentity info;
        info.baseInfo.userID = tokenInfoPtr->GetUserID();
        info.baseInfo.bundleName = tokenInfoPtr->GetBundleName();
        info.baseInfo.instIndex = tokenInfoPtr->GetInstIndex();
        // fullTokenId = high 32 bits tokenAttr | low 32 bits tokenId, same composition as rebuild.
        info.identity.tokenId = (static_cast<uint64_t>(tokenInfoPtr->GetAttr()) << TOKEN_ATTR_SHIFT_BITS) |
            tokenInfoPtr->GetTokenID();
        info.identity.uid = -1; // spec: uid is reserved for the identity list, appUid carries the identity
        info.identity.appUid = tokenInfoPtr->GetAppUid();
        infos.emplace_back(info);
    }
}

int32_t AccessTokenInfoManager::GetHapTokenIdListByBundleName(
    const std::string& bundleName, std::vector<AccessTokenID>& tokenIdList)
{
    tokenIdList.clear();
    std::shared_lock<std::shared_mutex> infoGuard(hapTokenInfoLock_);
    for (const auto& item : hapTokenInfoMap_) {
        const auto& tokenInfoPtr = item.second;
        if (tokenInfoPtr != nullptr && !tokenInfoPtr->IsRemote() &&
            tokenInfoPtr->GetBundleName() == bundleName) {
            tokenIdList.emplace_back(tokenInfoPtr->GetTokenID());
        }
    }
    if (tokenIdList.empty()) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Bundle %{public}s does not exist.", bundleName.c_str());
        return ERR_BUNDLE_NOT_EXIST;
    }
    return RET_SUCCESS;
}

void AccessTokenInfoManager::GetAllNativeTokenId(std::unordered_set<AccessTokenID>& tokenIdList)
{
    std::shared_lock<std::shared_mutex> infoGuard(nativeTokenInfoLock_);
    for (const auto& [tokenID, cache] : nativeTokenInfoMap_) {
        tokenIdList.emplace(tokenID);
    }
}

int32_t AccessTokenInfoManager::ResolveQueryTokenID(AccessTokenID tokenID, AccessTokenID& queryTokenID)
{
    queryTokenID = tokenID;
    if (!TokenIDAttributes::IsBinTokenId(tokenID)) {
        return RET_SUCCESS;
    }

    uint64_t parent = INVALID_TOKENID;
    int32_t ret = GetParentHapTokenID(tokenID, &parent);
    if (ret == ENOTSUP) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Parent hap ioctl unsupported, binTokenID=%{public}u.", tokenID);
        return AccessTokenError::ERR_IOCTL_UNSUPPORT;
    }
    if (ret != ACCESS_TOKEN_OK) {
        LOGE(ATM_DOMAIN, ATM_TAG,
            "Parent hap query failed, binTokenID=%{public}u, ret=%{public}d.", tokenID, ret);
        return AccessTokenError::ERR_TOKENID_NOT_EXIST;
    }
    if (parent == INVALID_TOKENID) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Parent hap token invalid, binTokenID=%{public}u.", tokenID);
        return AccessTokenError::ERR_TOKENID_NOT_EXIST;
    }
    AccessTokenIDEx parentTokenIdEx = {0};
    parentTokenIdEx.tokenIDEx = parent;
    queryTokenID = parentTokenIdEx.tokenIdExStruct.tokenID;
    return RET_SUCCESS;
}

int AccessTokenInfoManager::GetHapTokenInfo(AccessTokenID tokenID, HapTokenInfo& info)
{
    AccessTokenID queryTokenID = INVALID_TOKENID;
    int32_t ret = ResolveQueryTokenID(tokenID, queryTokenID);
    if (ret != RET_SUCCESS) {
        return AccessTokenError::ERR_TOKENID_NOT_EXIST;
    }
    std::shared_ptr<HapTokenInfoInner> infoPtr = GetHapTokenInfoInner(queryTokenID);
    if (infoPtr == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG,
            "Token %{public}u is invalid, queryTokenID=%{public}u.", tokenID, queryTokenID);
        return AccessTokenError::ERR_TOKENID_NOT_EXIST;
    }
    infoPtr->TranslateToHapTokenInfo(info);
    return RET_SUCCESS;
}

int AccessTokenInfoManager::GetNativeTokenInfo(AccessTokenID tokenID, NativeTokenInfoBase& info)
{
    std::shared_lock<std::shared_mutex> infoGuard(this->nativeTokenInfoLock_);
    auto iter = nativeTokenInfoMap_.find(tokenID);
    if (iter == nativeTokenInfoMap_.end()) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Id %{public}u is not exist.", tokenID);
        return AccessTokenError::ERR_TOKENID_NOT_EXIST;
    }
    info.apl = iter->second.apl;
    info.processName = iter->second.processName;
    return RET_SUCCESS;
}

int32_t AccessTokenInfoManager::RemoveHapTokenInfoInner(std::shared_ptr<HapTokenInfoInner>& info,
    AccessTokenID id, bool isTokenReserved)
{
    std::unique_lock<std::shared_mutex> infoGuard(this->hapTokenInfoLock_);
    if (hapTokenInfoMap_.count(id) == 0) {
        LOGC(ATM_DOMAIN, ATM_TAG, "Hap token %{public}u no exist.", id);
        return ERR_TOKENID_NOT_EXIST;
    }

    info = hapTokenInfoMap_[id];
    if (info == nullptr) {
        LOGC(ATM_DOMAIN, ATM_TAG, "Hap token %{public}u is null.", id);
        return ERR_TOKEN_INVALID;
    }
    if (info->IsRemote()) {
        LOGC(ATM_DOMAIN, ATM_TAG, "Remote hap token %{public}u can not delete.", id);
        return ERR_IDENTITY_CHECK_FAILED;
    }

    PermissionKernelUtils::RemovePermFromKernel(id); // remove hap to kernel
    AccessTokenIDManager::GetInstance().ReleaseTokenId(id);

    std::string hapUniqueKey = AccessTokenInfoUtils::GetHapUniqueStr(info);
    auto iter = hapTokenIdMap_.find(hapUniqueKey);
    if ((iter != hapTokenIdMap_.end()) && (iter->second == id)) {
        hapTokenIdMap_.erase(hapUniqueKey);
    }
    if (isTokenReserved) {
        AddReservedHapTokenId(info->GetUserID(), info->GetBundleName(), info->GetInstIndex(), id);
    }
    hapTokenInfoMap_.erase(id);
    return RET_SUCCESS;
}

int AccessTokenInfoManager::RemoveHapTokenInfo(AccessTokenID id, bool isTokenReserved)
{
    ATokenTypeEnum type = AccessTokenIDManager::GetInstance().GetTokenIdType(id);
    if (type != TOKEN_HAP) {
        LOGC(ATM_DOMAIN, ATM_TAG, "Token %{public}u is not hap.", id);
        return ERR_PARAM_INVALID;
    }
    std::shared_ptr<HapTokenInfoInner> info;
    int32_t ret = RemoveHapTokenInfoInner(info, id, isTokenReserved);
    if (ret != RET_SUCCESS) {
        return ret;
    }
    ret = RemoveHapTokenInfoFromDb(info, isTokenReserved, id);
    if (ret != RET_SUCCESS) {
        LOGC(ATM_DOMAIN, ATM_TAG, "Remove info from db failed, ret is %{public}d", ret);
    }
#ifdef ENABLE_AUTOMATION_CONTROL
    if (ret == RET_SUCCESS) {
        AutomationControlSwitchManager::GetInstance().ClearByTokenId(id);
    }
#endif

    LOGI(ATM_DOMAIN, ATM_TAG, "Remove hap token %{public}u ok!", id);
    std::vector<std::string> permissionList;
    HapTokenInfoInner::GetGrantedPermList(id, permissionList);
    if (permissionList.size() != 0) {
        PermissionChangeNotifier::GetInstance().ParamUpdate(permissionList[0], 0, true);
    }
    for (const auto& perm : permissionList) {
        CallbackManager::GetInstance().ExecuteCallbackAsync(id, perm, STATE_CHANGE_REVOKED);
    }

#ifdef TOKEN_SYNC_ENABLE
    TokenModifyNotifier::GetInstance().NotifyTokenDelete(id);
#endif

    return RET_SUCCESS;
}

int AccessTokenInfoManager::RemoveNativeTokenInfo(AccessTokenID id)
{
    ATokenTypeEnum type = AccessTokenIDManager::GetInstance().GetTokenIdType(id);
    if ((type != TOKEN_NATIVE) && (type != TOKEN_SHELL)) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Token %{public}u is not native or shell.", id);
        return ERR_PARAM_INVALID;
    }

    {
        std::unique_lock<std::shared_mutex> infoGuard(this->nativeTokenInfoLock_);
        if (nativeTokenInfoMap_.count(id) == 0) {
            LOGE(ATM_DOMAIN, ATM_TAG, "Native token %{public}u is null.", id);
            return ERR_TOKENID_NOT_EXIST;
        }

        // remove native to kernel
        PermissionKernelUtils::RemovePermFromKernel(id);
        nativeTokenInfoMap_.erase(id);
    }
    AccessTokenIDManager::GetInstance().ReleaseTokenId(id);
    LOGI(ATM_DOMAIN, ATM_TAG, "Remove native token %{public}u ok!", id);

    return RET_SUCCESS;
}

int32_t AccessTokenInfoManager::CheckHapInfoParam(const HapInfoParams& info, const HapPolicy& policy)
{
    if ((!DataValidator::IsUserIdValid(info.userID)) || (!DataValidator::IsBundleNameValid(info.bundleName)) ||
        (!DataValidator::IsAppIDDescValid(info.appIDDesc)) || (!DataValidator::IsDomainValid(policy.domain)) ||
        (!DataValidator::IsAplNumValid(policy.apl)) ||
        (!DataValidator::IsDlpTypeValid(info.dlpType)) || (info.isRestore && info.tokenID == INVALID_TOKENID) ||
        (!DataValidator::IsAclExtendedMapSizeValid(policy.aclExtendedMap)) ||
        (!DataValidator::IsAppProvisionTypeValid(info.appProvisionType))) {
        LOGC(ATM_DOMAIN, ATM_TAG, "Hap token param failed");
        return AccessTokenError::ERR_PARAM_INVALID;
    }

    for (const auto& extendValue : policy.aclExtendedMap) {
        if (!IsDefinedPermissionInner(extendValue.first)) {
            continue;
        }
        if (!DataValidator::IsAclExtendedMapContentValid(extendValue.first, extendValue.second)) {
            LOGC(ATM_DOMAIN, ATM_TAG, "Acl extended content is invalid.");
            return AccessTokenError::ERR_PARAM_INVALID;
        }
    }
    return ERR_OK;
}

void AccessTokenInfoManager::ReportAddHapIdChange(const std::shared_ptr<HapTokenInfoInner>& hapInfo,
    AccessTokenID oriTokenId)
{
    HapDfxInfo dfxInfo;
    dfxInfo.sceneCode = AddHapSceneCode::TOKEN_ID_CHANGE;
    dfxInfo.tokenId = hapInfo->GetTokenID();
    dfxInfo.oriTokenId = oriTokenId;
    dfxInfo.userID = hapInfo->GetUserID();
    dfxInfo.bundleName = hapInfo->GetBundleName();
    dfxInfo.instIndex = hapInfo->GetInstIndex();
    ReportSysEventAddHap(RET_SUCCESS, dfxInfo, false);
}

int32_t AccessTokenInfoManager::RegisterTokenId(const HapInfoParams& info, AccessTokenID& tokenId)
{
    int32_t res = RET_SUCCESS;

    if (info.isRestore) {
        LOGI(ATM_DOMAIN, ATM_TAG, "IsRestore is true, tokenId is %{public}u.", info.tokenID);

        res = AccessTokenIDManager::GetInstance().RegisterTokenId(info.tokenID, TOKEN_HAP);
        if (res != RET_SUCCESS) {
            LOGC(ATM_DOMAIN, ATM_TAG, "Token Id register failed, errCode is %{public}d.", res);
            return res;
        }

        tokenId = info.tokenID;
    } else {
        int32_t dlpFlag = (info.dlpType > DLP_COMMON) ? 1 : 0;
        int32_t cloneFlag = ((dlpFlag == 0) && (info.instIndex % MAIN_CLONE_INDEX_BASE != 0)) ? 1 : 0;
        tokenId = AccessTokenIDManager::GetInstance().CreateAndRegisterTokenId(TOKEN_HAP, dlpFlag, cloneFlag, 0);
        if (tokenId == 0) {
            LOGC(ATM_DOMAIN, ATM_TAG, "Token Id create failed");
            return ERR_TOKENID_CREATE_FAILED;
        }
    }

    return res;
}

void AccessTokenInfoManager::AddTokenIdToUndefValues(AccessTokenID tokenId, std::vector<GenericValues>& undefValues)
{
    for (auto& value : undefValues) {
        value.Put(TokenFiledConst::FIELD_TOKEN_ID, static_cast<int32_t>(tokenId));
    }
}

const std::vector<GenericValues>& AccessTokenInfoManager::HapTokenDbContext::GetEmptyPermStateValues()
{
    static const std::vector<GenericValues> emptyPermStateValues;
    return emptyPermStateValues;
}

AccessTokenInfoManager::HapTokenDbContext::HapTokenDbContext(const std::string& appIdValue,
    const HapPolicy& policyValue, const std::vector<GenericValues>& undefValuesValue,
    const std::vector<GenericValues>& oldPermStateValuesValue, bool isUpdateValue)
    : appId(appIdValue), policy(policyValue), undefValues(undefValuesValue),
      oldPermStateValues(oldPermStateValuesValue), isUpdate(isUpdateValue)
{
}
void AccessTokenInfoManager::RemoveReservedHapTokenId(int32_t userID,
    const std::string& bundleName, int32_t instIndex)
{
#ifdef SPM_DATA_ENABLE
    // SPM: resolve through the db, then release the id-set entry.
    AccessTokenID reservedTokenId = GetReservedHapTokenId(userID, bundleName, instIndex);
    if (reservedTokenId != 0) {
        AccessTokenIDManager::GetInstance().RemoveReservedTokenId(reservedTokenId);
    }
#else
    std::unique_lock<std::shared_mutex> infoGuard(this->reservedHapTokenInfoLock_);
    std::string hapUniqueKey = AccessTokenInfoUtils::GetHapUniqueStr(userID, bundleName, instIndex);
    auto it = reservedHapTokenIdMap_.find(hapUniqueKey);
    if (it == reservedHapTokenIdMap_.end()) {
        return;
    }
    AccessTokenIDManager::GetInstance().RemoveReservedTokenId(it->second);
    reservedHapTokenIdMap_.erase(it);
    return;
#endif
}

AccessTokenID AccessTokenInfoManager::GetReservedHapTokenId(int32_t userID,
    const std::string& bundleName, int32_t instIndex)
{
#ifdef SPM_DATA_ENABLE
    // SPM: db lookup by identity triple (FIELD_USER_ID survives the uid
    // rewrite); TOKEN_ATTR bit covers legacy old-path rows.
    GenericValues condition;
    condition.Put(TokenFiledConst::FIELD_USER_ID, userID);
    condition.Put(TokenFiledConst::FIELD_BUNDLE_NAME, bundleName);
    condition.Put(TokenFiledConst::FIELD_INST_INDEX, instIndex);
    std::vector<GenericValues> results;
    int32_t ret = AccessTokenDbOperator::Find(AtmDataType::ACCESSTOKEN_HAP_TOKEN_INFO, condition, results);
    if (ret != RET_SUCCESS) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Failed to query reserved token for bundle %{public}s.", bundleName.c_str());
        return 0;
    }
    for (const auto& row : results) {
        bool isReserved = AccessTokenInfoUtils::CheckSpecifiedFlag(
            row.GetInt(TokenFiledConst::FIELD_TOKEN_ATTR), TOKEN_RESERVED_FLAG);
        if (isReserved) {
            return static_cast<AccessTokenID>(row.GetInt(TokenFiledConst::FIELD_TOKEN_ID));
        }
    }
    return 0;
#else
    std::shared_lock<std::shared_mutex> infoGuard(this->reservedHapTokenInfoLock_);
    std::string hapUniqueKey = AccessTokenInfoUtils::GetHapUniqueStr(userID, bundleName, instIndex);
    auto it = reservedHapTokenIdMap_.find(hapUniqueKey);
    if (it == reservedHapTokenIdMap_.end()) {
        return 0;
    }
    return it->second;
#endif
}

void AccessTokenInfoManager::AddReservedHapTokenId(int32_t userID,
    const std::string& bundleName, int32_t instIndex, AccessTokenID tokenID)
{
#ifdef SPM_DATA_ENABLE
    // SPM: reserved state lives in the db row; only id-set registration remains.
    (void)userID;
    (void)bundleName;
    (void)instIndex;
    AccessTokenIDManager::GetInstance().AddReservedTokenId(tokenID);
#else
    std::unique_lock<std::shared_mutex> infoGuard(this->reservedHapTokenInfoLock_);
    std::string hapUniqueKey = AccessTokenInfoUtils::GetHapUniqueStr(userID, bundleName, instIndex);
    auto it = reservedHapTokenIdMap_.find(hapUniqueKey);
    if (it != reservedHapTokenIdMap_.end()) {
        return;
    }
    reservedHapTokenIdMap_[hapUniqueKey] = tokenID;
    AccessTokenIDManager::GetInstance().AddReservedTokenId(tokenID);
#endif
}

int AccessTokenInfoManager::CreateHapTokenInfo(const HapInfoParams& info, const HapPolicy& policy,
    AccessTokenIDEx& tokenIdEx, std::vector<GenericValues>& undefValues)
{
    if (CheckHapInfoParam(info, policy) != ERR_OK) {
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    AccessTokenID tokenId;
    int32_t ret = RegisterTokenId(info, tokenId);
    if (ret != RET_SUCCESS) {
        return ret;
    }
    HapPolicy policyNew = policy;
#ifdef SUPPORT_SANDBOX_APP
    if (info.dlpType != DLP_COMMON) {
        DlpPermissionSetManager::GetInstance().FilterPermState(info.dlpType, policyNew.permStateList);
    }
#endif
    UserPolicyManager::GetInstance().UpdatePermissionStatusListForUserPolicy(
        tokenId, info.userID, policyNew.permStateList);
    std::shared_ptr<HapTokenInfoInner> tokenInfo = std::make_shared<HapTokenInfoInner>(tokenId, info, policyNew);
    HapTokenDbContext context(info.appIDDesc, policyNew, undefValues);
    // Query before the db write: AddHapTokenInfoToDb deletes the reserved row in the
    // same transaction, so a post-write lookup can no longer find it and the rollback
    // below would lose the reserved identity or write a row with TOKEN_ID 0.
    AccessTokenID reservedTokenId = GetReservedHapTokenId(info.userID, info.bundleName, info.instIndex);
    ret = AddHapTokenInfoToDb(tokenInfo, context);
    if (ret != RET_SUCCESS) {
        LOGC(ATM_DOMAIN, ATM_TAG, "AddHapTokenInfoToDb failed, errCode is %{public}d.", ret);
        AccessTokenIDManager::GetInstance().ReleaseTokenId(tokenId);
        return ret;
    }

    AccessTokenID oriTokenID = 0;
    ret = AddHapTokenInfo(tokenInfo, oriTokenID);
    if (ret != RET_SUCCESS) {
        LOGC(ATM_DOMAIN, ATM_TAG, "%{public}s add token info failed", info.bundleName.c_str());
        AccessTokenIDManager::GetInstance().ReleaseTokenId(tokenId);
        (void)RemoveHapTokenInfoFromDb(tokenInfo, reservedTokenId != INVALID_TOKENID, reservedTokenId);
        return ret;
    }
    RemoveReservedHapTokenId(info.userID, info.bundleName, info.instIndex);

    if (oriTokenID != 0) {
        ReportAddHapIdChange(tokenInfo, oriTokenID);
    }

    LOGI(ATM_DOMAIN, ATM_TAG,
        "Create hap token %{public}u bundleName %{public}s user %{public}d inst %{public}d isRestore %{public}d ok",
        tokenId, tokenInfo->GetBundleName().c_str(), tokenInfo->GetUserID(), tokenInfo->GetInstIndex(), info.isRestore);
    (void)AllocAccessTokenIDEx(info, tokenId, tokenIdEx);
    return RET_SUCCESS;
}

int AccessTokenInfoManager::AllocAccessTokenIDEx(
    const HapInfoParams& info, AccessTokenID tokenId, AccessTokenIDEx& tokenIdEx)
{
    tokenIdEx.tokenIdExStruct.tokenID = tokenId;
    if (info.isSystemApp) {
        tokenIdEx.tokenIdExStruct.tokenAttr |= SYSTEM_APP_FLAG;
    }
    if (info.isAtomicService) {
        tokenIdEx.tokenIdExStruct.tokenAttr |= ATOMIC_SERVICE_FLAG;
    }
    if (info.appProvisionType == "debug") {
        tokenIdEx.tokenIdExStruct.tokenAttr |= DEBUG_APP_FLAG;
    }
    return RET_SUCCESS;
}

AccessTokenIDEx AccessTokenInfoManager::GetHapTokenID(int32_t userID, const std::string& bundleName, int32_t instIndex)
{
    std::shared_lock<std::shared_mutex> infoGuard(this->hapTokenInfoLock_);
    std::string hapUniqueKey = AccessTokenInfoUtils::GetHapUniqueStr(userID, bundleName, instIndex);
    AccessTokenIDEx tokenIdEx = {0};
    auto iter = hapTokenIdMap_.find(hapUniqueKey);
    if (iter != hapTokenIdMap_.end()) {
        AccessTokenID tokenId = iter->second;
        auto infoIter = hapTokenInfoMap_.find(tokenId);
        if (infoIter != hapTokenInfoMap_.end()) {
            if (infoIter->second == nullptr) {
                LOGE(ATM_DOMAIN, ATM_TAG, "HapTokenInfoInner is nullptr");
                return tokenIdEx;
            }
            HapTokenInfo info = infoIter->second->GetHapInfoBasic();
            tokenIdEx.tokenIdExStruct.tokenID = info.tokenID;
            tokenIdEx.tokenIdExStruct.tokenAttr = info.tokenAttr;
        }
    }
    return tokenIdEx;
}


int32_t AccessTokenInfoManager::GetHapIdentity(const HapBaseInfo& info, Identity& identity)
{
    AccessTokenIDEx tokenIdEx = GetHapTokenID(info.userID, info.bundleName, info.instIndex);
    if (tokenIdEx.tokenIdExStruct.tokenID == INVALID_TOKENID) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Hap info not exist, userId=%{public}d, bundleName=%{public}s, instIndex=%{public}d.",
            info.userID, info.bundleName.c_str(), info.instIndex);
        return AccessTokenError::ERR_TOKENID_NOT_EXIST;
    }

    HapTokenInfo hapInfo;
    int32_t ret = GetHapTokenInfo(tokenIdEx.tokenIdExStruct.tokenID, hapInfo);
    if (ret != RET_SUCCESS) {
        return ret;
    }
    // The runtime uid is derived: the app-level identity from the token record plus
    // the sharedUid decision recovered from the kernel entry (the existing kernel
    // bundle-info reader). Kernel miss or unsupported keeps the conservative
    // (uid == appUid) form.
    BundleNoCachedInfo noCached;
    std::vector<PermissionWithValue> kernelPermList;
    std::vector<uint16_t> kernelPermCodes;
    (void)PermissionKernelUtils::GetBundleInfoFromKernel(tokenIdEx.tokenIdExStruct.tokenID, noCached,
        kernelPermList, kernelPermCodes);
    identity.uid = ResolveHapUid(hapInfo.uid, noCached.isSharedUid);
    identity.appUid = hapInfo.uid;
    identity.tokenId = tokenIdEx.tokenIDEx;
    return RET_SUCCESS;
}

int32_t AccessTokenInfoManager::GetHapBaseInfoByUid(int32_t appUid, HapBaseInfo& info)
{
    if (appUid <= 0) {
        LOGE(ATM_DOMAIN, ATM_TAG, "AppUid %{public}d is invalid.", appUid);
        return AccessTokenError::ERR_PARAM_INVALID;
    }

    std::shared_lock<std::shared_mutex> infoGuard(this->hapTokenInfoLock_);
    for (const auto& [tokenId, hapInfoPtr] : hapTokenInfoMap_) {
        if (hapInfoPtr == nullptr) {
            continue;
        }
        HapTokenInfo hapInfo = hapInfoPtr->GetHapInfoBasic();
        if (hapInfo.uid != appUid) {
            continue;
        }
        info.userID = hapInfo.userID;
        info.bundleName = hapInfo.bundleName;
        info.instIndex = hapInfo.instIndex;
        return RET_SUCCESS;
    }
    return AccessTokenError::ERR_UID_NOT_EXIST;
}

void AccessTokenInfoManager::GetNativePermissionList(const NativeTokenInfoBase& native,
    std::vector<uint32_t>& opCodeList, std::vector<bool>& statusList)
{
    // need to process aclList
    for (const auto& state : native.permStateList) {
        std::string permission = state.permissionName;
        PermissionBriefDef briefDef;
        uint32_t code;
        if (!GetPermissionBriefDef(permission, briefDef, code) || !briefDef.isEnable) {
            continue;
        }
        if ((native.apl < briefDef.availableLevel) &&
            std::find(native.nativeAcls.begin(), native.nativeAcls.end(), permission) == native.nativeAcls.end()) {
            continue;
        }
        opCodeList.emplace_back(code);
        statusList.emplace_back(state.grantStatus == PERMISSION_GRANTED);
    }
}

void AccessTokenInfoManager::InitNativeTokenInfos(const std::vector<NativeTokenInfoBase>& tokenInfos)
{
    for (const auto& info: tokenInfos) {
        AccessTokenID tokenId = info.tokenID;
        std::string process = info.processName;
        // add tokenId to cache
        ATokenTypeEnum type = TokenIDAttributes::GetTokenIdTypeEnum(tokenId);
        int32_t res = AccessTokenIDManager::GetInstance().RegisterTokenId(tokenId, type);
        if (res != RET_SUCCESS && res != ERR_TOKENID_HAS_EXISTED) {
            LOGE(ATM_DOMAIN, ATM_TAG, "Token id register fail, res is %{public}d.", res);
            ReportSysEventServiceStartError(INIT_NATIVE_TOKENINFO_ERROR,
                "RegisterTokenId fail, " + process + std::to_string(tokenId), res);
            continue;
        }
        std::vector<uint32_t> opCodeList;
        std::vector<bool> statusList;
        GetNativePermissionList(info, opCodeList, statusList);
        // add native token info to cache
        std::unique_lock<std::shared_mutex> infoGuard(this->nativeTokenInfoLock_);
        NativeTokenInfoCache cache;
        cache.processName = process;
        cache.apl = static_cast<ATokenAplEnum>(info.apl);
        if (!PermissionKernelUtils::IsKernelSupportSpm()) {
            for (const auto& code : opCodeList) {
                cache.opCodeList.emplace_back(static_cast<uint16_t>(code));
            }
        }

        nativeTokenInfoMap_[tokenId] = cache;
        LOGD(ATM_DOMAIN, ATM_TAG,
            "Init native token %{public}u process name %{public}s, permSize %{public}zu ok!",
            tokenId, process.c_str(), info.permStateList.size());
    }
}

void AccessTokenInfoManager::UpdateTokenAttr(const UpdateHapInfoParams& info, AccessTokenIDEx& tokenIdEx)
{
    if (info.isSystemApp) {
        tokenIdEx.tokenIdExStruct.tokenAttr |= SYSTEM_APP_FLAG;
    } else {
        tokenIdEx.tokenIdExStruct.tokenAttr &= ~SYSTEM_APP_FLAG;
    }
    if (info.isAtomicService) {
        tokenIdEx.tokenIdExStruct.tokenAttr |= ATOMIC_SERVICE_FLAG;
    } else {
        tokenIdEx.tokenIdExStruct.tokenAttr &= ~ATOMIC_SERVICE_FLAG;
    }
    if (info.appProvisionType == "release") {
        tokenIdEx.tokenIdExStruct.tokenAttr &= ~DEBUG_APP_FLAG;
    } else if (info.appProvisionType == "debug") {
        tokenIdEx.tokenIdExStruct.tokenAttr |= DEBUG_APP_FLAG;
    }
}

int32_t AccessTokenInfoManager::UpdateHapToken(AccessTokenIDEx& tokenIdEx, const UpdateHapInfoParams& info,
    const std::vector<PermissionStatus>& permStateList, const HapPolicy& hapPolicy,
    std::vector<GenericValues>& undefValues)
{
    AccessTokenID tokenID = tokenIdEx.tokenIdExStruct.tokenID;
    if (!DataValidator::IsAppIDDescValid(info.appIDDesc)) {
        LOGC(ATM_DOMAIN, ATM_TAG, "Token %{public}u parm format error!", tokenID);
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    std::shared_ptr<HapTokenInfoInner> infoPtr = GetHapTokenInfoInner(tokenID);
    if (infoPtr == nullptr) {
        LOGC(ATM_DOMAIN, ATM_TAG, "Token %{public}u is invalid, can not update!", tokenID);
        return AccessTokenError::ERR_TOKENID_NOT_EXIST;
    }

    if (infoPtr->IsRemote()) {
        LOGC(ATM_DOMAIN, ATM_TAG, "Remote hap token %{public}u can not update!", tokenID);
        return ERR_IDENTITY_CHECK_FAILED;
    }
    UpdateTokenAttr(info, tokenIdEx);

    std::vector<GenericValues> oldPermStateValues;
    std::vector<PermissionStatus> adjustedPermStateList = permStateList;
    GenericValues conditionValue;
    conditionValue.Put(TokenFiledConst::FIELD_TOKEN_ID, static_cast<int32_t>(tokenID));
    int32_t ret = AccessTokenDbOperator::Find(AtmDataType::ACCESSTOKEN_PERMISSION_STATE,
        conditionValue, oldPermStateValues);
    if (ret != RET_SUCCESS) {
        LOGC(ATM_DOMAIN, ATM_TAG, "Failed to find old permission states for token %{public}u, ret %{public}d.",
            tokenID, ret);
        return ret;
    }
    UserPolicyManager::GetInstance().UpdatePermissionStatusListForUserPolicy(
        tokenID, infoPtr->GetUserID(), adjustedPermStateList);
    {
        std::unique_lock<std::shared_mutex> infoGuard(this->hapTokenInfoLock_);
        infoPtr->Update(info, adjustedPermStateList, hapPolicy);
    }

    HapTokenDbContext context(info.appIDDesc, hapPolicy, undefValues, oldPermStateValues, true);
    ret = AddHapTokenInfoToDb(infoPtr, context);
    if (ret != RET_SUCCESS) {
        LOGC(ATM_DOMAIN, ATM_TAG, "Add hap info %{public}u to db failed!", tokenID);
        return ret;
    }
    LOGI(ATM_DOMAIN, ATM_TAG, "Token %{public}u bundle name %{public}s user %{public}d \
        inst %{public}d tokenAttr %{public}d update ok!", tokenID, infoPtr->GetBundleName().c_str(),
        infoPtr->GetUserID(), infoPtr->GetInstIndex(), infoPtr->GetHapInfoBasic().tokenAttr);

#ifdef TOKEN_SYNC_ENABLE
    TokenModifyNotifier::GetInstance().NotifyTokenModify(tokenID);
#endif
    // update hap to kernel
    std::vector<uint32_t> opCodeList;
    HapTokenInfoInner::GetGrantedPermCodeList(tokenID, opCodeList);
    (void)PermissionKernelUtils::AddHapPermToKernel(tokenID, opCodeList);
    return RET_SUCCESS;
}

#ifdef TOKEN_SYNC_ENABLE
int AccessTokenInfoManager::GetHapTokenSync(AccessTokenID tokenID, HapTokenInfoForSync& hapSync)
{
    std::shared_ptr<HapTokenInfoInner> infoPtr = GetHapTokenInfoInner(tokenID);
    if (infoPtr == nullptr || infoPtr->IsRemote()) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Token %{public}u is invalid.", tokenID);
        return ERR_IDENTITY_CHECK_FAILED;
    }
    hapSync.baseInfo = infoPtr->GetHapInfoBasic();
    return infoPtr->GetPermissionStateList(hapSync.permStateList);
}

int AccessTokenInfoManager::GetHapTokenInfoFromRemote(AccessTokenID tokenID,
    HapTokenInfoForSync& hapSync)
{
    int ret = GetHapTokenSync(tokenID, hapSync);
    TokenModifyNotifier::GetInstance().AddHapTokenObservation(tokenID);
    return ret;
}

int AccessTokenInfoManager::UpdateRemoteHapTokenInfo(AccessTokenID mapID, HapTokenInfoForSync& hapSync)
{
    std::shared_ptr<HapTokenInfoInner> infoPtr = GetHapTokenInfoInner(mapID);
    if (infoPtr == nullptr || !infoPtr->IsRemote()) {
        LOGI(ATM_DOMAIN, ATM_TAG, "Token %{public}u is null or not remote, can not update!", mapID);
        return ERR_IDENTITY_CHECK_FAILED;
    }
    std::unique_lock<std::shared_mutex> infoGuard(this->hapTokenInfoLock_);
    auto iter = hapTokenInfoMap_.find(mapID);
    if (iter == hapTokenInfoMap_.end() || iter->second != infoPtr || !iter->second->IsRemote()) {
        LOGI(ATM_DOMAIN, ATM_TAG, "Token %{public}u is removed or no longer remote, can not update!", mapID);
        return ERR_IDENTITY_CHECK_FAILED;
    }
    infoPtr->UpdateRemoteHapTokenInfo(mapID, hapSync.baseInfo, hapSync.permStateList);
    // update remote hap to kernel
    std::vector<uint32_t> opCodeList;
    HapTokenInfoInner::GetGrantedPermCodeList(mapID, opCodeList);
    (void)PermissionKernelUtils::AddHapPermToKernel(mapID, opCodeList);
    return RET_SUCCESS;
}

int AccessTokenInfoManager::CreateRemoteHapTokenInfo(AccessTokenID mapID, HapTokenInfoForSync& hapSync)
{
    std::shared_ptr<HapTokenInfoInner> hap = std::make_shared<HapTokenInfoInner>(mapID, hapSync);
    hap->SetRemote(true);

    AccessTokenID oriTokenId = 0;
    int ret = AddHapTokenInfo(hap, oriTokenId);
    if (ret != RET_SUCCESS) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Add local token failed, err: %{public}d.", ret);
        return ret;
    }

    HapDfxInfo dfxInfo;
    dfxInfo.sceneCode = AddHapSceneCode::MAP;
    dfxInfo.tokenId = hap->GetTokenID();
    dfxInfo.oriTokenId = oriTokenId;
    dfxInfo.userID = hap->GetUserID();
    dfxInfo.bundleName = hap->GetBundleName();
    dfxInfo.instIndex = hap->GetInstIndex();
    ReportSysEventAddHap(RET_SUCCESS, dfxInfo, false);

    return RET_SUCCESS;
}

bool AccessTokenInfoManager::IsRemoteHapTokenValid(const std::string& deviceID, const HapTokenInfoForSync& hapSync)
{
    std::string errReason;
    if (!DataValidator::IsDeviceIdValid(deviceID)) {
        errReason = "respond deviceID error";
    } else if (!DataValidator::IsUserIdValid(hapSync.baseInfo.userID)) {
        errReason = "respond userID error";
    } else if (!DataValidator::IsBundleNameValid(hapSync.baseInfo.bundleName)) {
        errReason = "respond bundleName error";
    } else if (!DataValidator::IsTokenIDValid(hapSync.baseInfo.tokenID)) {
        errReason = "respond tokenID error";
    } else if (!DataValidator::IsDlpTypeValid(hapSync.baseInfo.dlpType)) {
        errReason = "respond dlpType error";
    } else if (hapSync.baseInfo.ver != DEFAULT_TOKEN_VERSION) {
        errReason = "respond version error";
    } else if (TokenIDAttributes::GetTokenIdTypeEnum(hapSync.baseInfo.tokenID) != TOKEN_HAP) {
        errReason = "respond token type error";
    } else {
        return true;
    }

    ReportPermissionSyncEvent(TOKEN_SYNC_RESPONSE_ERROR, ConstantCommon::EncryptDevId(deviceID), errReason);
    return false;
}

int AccessTokenInfoManager::SetRemoteHapTokenInfo(const std::string& deviceID, HapTokenInfoForSync& hapSync)
{
    if (!IsRemoteHapTokenValid(deviceID, hapSync)) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Device %{public}s parms invalid", ConstantCommon::EncryptDevId(deviceID).c_str());
        return ERR_IDENTITY_CHECK_FAILED;
    }

    AccessTokenID remoteID = hapSync.baseInfo.tokenID;
    AccessTokenID mapID = AccessTokenRemoteTokenManager::GetInstance().GetDeviceMappingTokenID(deviceID, remoteID);
    if (mapID != 0) {
        LOGI(ATM_DOMAIN, ATM_TAG, "Device %{public}s token %{public}u update exist remote hap token %{public}u.",
            ConstantCommon::EncryptDevId(deviceID).c_str(), remoteID, mapID);
        // update remote token mapping id
        hapSync.baseInfo.tokenID = mapID;
        return UpdateRemoteHapTokenInfo(mapID, hapSync);
    }

    mapID = AccessTokenRemoteTokenManager::GetInstance().MapRemoteDeviceTokenToLocal(deviceID, remoteID);
    if (mapID == 0) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Device %{public}s token %{public}u map failed.",
            ConstantCommon::EncryptDevId(deviceID).c_str(), remoteID);
        return ERR_TOKEN_MAP_FAILED;
    }

    // update remote token mapping id
    hapSync.baseInfo.tokenID = mapID;
    int ret = CreateRemoteHapTokenInfo(mapID, hapSync);
    if (ret != RET_SUCCESS) {
        int result = AccessTokenRemoteTokenManager::GetInstance().RemoveDeviceMappingTokenID(deviceID, mapID);
        if (result != RET_SUCCESS) {
            LOGE(ATM_DOMAIN, ATM_TAG, "remove device map token id failed");
        }
        LOGI(ATM_DOMAIN, ATM_TAG, "Device %{public}s token %{public}u map to local token %{public}u failed.",
            ConstantCommon::EncryptDevId(deviceID).c_str(), remoteID, mapID);
        return ret;
    }
    LOGI(ATM_DOMAIN, ATM_TAG, "Device %{public}s token %{public}u map to local token %{public}u success.",
        ConstantCommon::EncryptDevId(deviceID).c_str(), remoteID, mapID);
    return RET_SUCCESS;
}

int AccessTokenInfoManager::DeleteRemoteToken(const std::string& deviceID, AccessTokenID tokenID)
{
    if (!DataValidator::IsDeviceIdValid(deviceID)) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Device %{public}s parms invalid.",
            ConstantCommon::EncryptDevId(deviceID).c_str());
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    AccessTokenID mapID = AccessTokenRemoteTokenManager::GetInstance().GetDeviceMappingTokenID(deviceID, tokenID);
    if (mapID == 0) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Device %{public}s tokenId %{public}u is not mapped.",
            ConstantCommon::EncryptDevId(deviceID).c_str(), tokenID);
        return ERR_TOKEN_MAP_FAILED;
    }

    ATokenTypeEnum type = TokenIDAttributes::GetTokenIdTypeEnum(mapID);
    if (type == TOKEN_HAP) {
        {
            std::unique_lock<std::shared_mutex> infoGuard(this->hapTokenInfoLock_);
            if (hapTokenInfoMap_.count(mapID) == 0) {
                LOGE(ATM_DOMAIN, ATM_TAG, "Hap token %{public}u no exist.", mapID);
                return ERR_TOKEN_INVALID;
            }
            hapTokenInfoMap_.erase(mapID);
        }

        PermissionKernelUtils::RemovePermFromKernel(mapID);
        (void)PermissionDataBrief::GetInstance().DeleteBriefPermDataByTokenId(mapID);
    } else if ((type == TOKEN_NATIVE) || (type == TOKEN_SHELL)) {
        {
            std::unique_lock<std::shared_mutex> infoGuard(this->nativeTokenInfoLock_);
            if (nativeTokenInfoMap_.count(mapID) == 0) {
                LOGE(ATM_DOMAIN, ATM_TAG, "Native token %{public}u is null.", mapID);
                return ERR_TOKEN_INVALID;
            }
            nativeTokenInfoMap_.erase(mapID);
        }
        PermissionKernelUtils::RemovePermFromKernel(mapID);
    } else {
        LOGE(ATM_DOMAIN, ATM_TAG, "Mapping tokenId %{public}u type is unknown.", mapID);
    }

    return AccessTokenRemoteTokenManager::GetInstance().RemoveDeviceMappingTokenID(deviceID, tokenID);
}

AccessTokenID AccessTokenInfoManager::GetRemoteNativeTokenID(const std::string& deviceID, AccessTokenID tokenID)
{
    if ((!DataValidator::IsDeviceIdValid(deviceID)) || (tokenID == 0) ||
        ((TokenIDAttributes::GetTokenIdTypeEnum(tokenID) != TOKEN_NATIVE) &&
        (TokenIDAttributes::GetTokenIdTypeEnum(tokenID) != TOKEN_SHELL))) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Device %{public}s parms invalid.",
            ConstantCommon::EncryptDevId(deviceID).c_str());
        return 0;
    }
    return AccessTokenRemoteTokenManager::GetInstance().GetDeviceMappingTokenID(deviceID, tokenID);
}

int AccessTokenInfoManager::DeleteRemoteDeviceTokens(const std::string& deviceID)
{
    if (!DataValidator::IsDeviceIdValid(deviceID)) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Device %{public}s parms invalid.",
            ConstantCommon::EncryptDevId(deviceID).c_str());
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    std::vector<AccessTokenID> remoteTokens;
    int ret = AccessTokenRemoteTokenManager::GetInstance().GetDeviceAllRemoteTokenID(deviceID, remoteTokens);
    if (ret != RET_SUCCESS) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Device %{public}s have no remote token.",
            ConstantCommon::EncryptDevId(deviceID).c_str());
        return ret;
    }
    for (AccessTokenID remoteID : remoteTokens) {
        ret = DeleteRemoteToken(deviceID, remoteID);
        if (ret != RET_SUCCESS) {
            LOGE(ATM_DOMAIN, ATM_TAG, "delete remote token failed! deviceId=%{public}s, remoteId=%{public}d.", \
                ConstantCommon::EncryptDevId(deviceID).c_str(), remoteID);
        }
    }
    return ret;
}

FullTokenID AccessTokenInfoManager::GetFullRemoteTokenId(AccessTokenID id)
{
    HapTokenInfo info;
    int32_t ret = GetHapTokenInfo(id, info);
    if (ret != 0) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Failed to GetHapTokenInfo, ret is %{public}d.", ret);
        return id;
    }
    AccessTokenIDEx idEx;
    idEx.tokenIdExStruct.tokenID = id;
    idEx.tokenIdExStruct.tokenAttr = info.tokenAttr;
    return idEx.tokenIDEx;
}

FullTokenID AccessTokenInfoManager::AllocLocalTokenID(const std::string& remoteDeviceID,
    AccessTokenID remoteTokenID)
{
    if (!DataValidator::IsDeviceIdValid(remoteDeviceID)) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Device %{public}s parms invalid.",
            ConstantCommon::EncryptDevId(remoteDeviceID).c_str());
        ReportPermissionSyncEvent(
            TOKEN_SYNC_CALL_ERROR, ConstantCommon::EncryptDevId(remoteDeviceID), "deviceID error");
        return 0;
    }
    uint64_t fullTokenId = IPCSkeleton::GetCallingFullTokenID();
    int result = SetFirstCallerTokenID(fullTokenId); // for debug
    LOGI(ATM_DOMAIN, ATM_TAG, "Set first caller %{public}" PRIu64 "., ret is %{public}d", fullTokenId, result);

    std::string remoteUdid;
    DistributedHardware::DeviceManager::GetInstance().GetUdidByNetworkId(ACCESS_TOKEN_PACKAGE_NAME, remoteDeviceID,
        remoteUdid);
    LOGI(ATM_DOMAIN, ATM_TAG, "Device %{public}s remoteUdid.", ConstantCommon::EncryptDevId(remoteUdid).c_str());
    AccessTokenID mapID = AccessTokenRemoteTokenManager::GetInstance().GetDeviceMappingTokenID(remoteUdid,
        remoteTokenID);
    if (mapID != 0) {
        return GetFullRemoteTokenId(mapID);
    }
    int ret = TokenModifyNotifier::GetInstance().GetRemoteHapTokenInfo(remoteUdid, remoteTokenID);
    if (ret != RET_SUCCESS) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Device %{public}s token %{public}u sync failed",
            ConstantCommon::EncryptDevId(remoteUdid).c_str(), remoteTokenID);
        ReportPermissionSyncEvent(TOKEN_SYNC_CALL_ERROR, ConstantCommon::EncryptDevId(remoteDeviceID),
            "token sync call error, error number is " + std::to_string(ret));
        return 0;
    }

    mapID = AccessTokenRemoteTokenManager::GetInstance().GetDeviceMappingTokenID(remoteUdid, remoteTokenID);
    return GetFullRemoteTokenId(mapID);
}
#else
uint64_t AccessTokenInfoManager::AllocLocalTokenID(const std::string& remoteDeviceID,
    AccessTokenID remoteTokenID)
{
    LOGE(ATM_DOMAIN, ATM_TAG, "Tokensync is disable, check dependent components");
    return 0;
}
#endif

AccessTokenInfoManager& AccessTokenInfoManager::GetInstance()
{
    static AccessTokenInfoManager* instance = nullptr;
    if (instance == nullptr) {
        std::lock_guard<std::recursive_mutex> lock(g_instanceMutex);
        if (instance == nullptr) {
            AccessTokenInfoManager* tmp = new (std::nothrow) AccessTokenInfoManager();
            instance = std::move(tmp);
        }
    }
    return *instance;
}

static void GeneratePermExtendValues(AccessTokenID tokenID, const std::vector<PermissionWithValue> kernelPermList,
    std::vector<GenericValues>& permExtendValues)
{
    for (auto& extendValue : kernelPermList) {
        GenericValues genericValues;
        genericValues.Put(TokenFiledConst::FIELD_TOKEN_ID, static_cast<int32_t>(tokenID));
        genericValues.Put(TokenFiledConst::FIELD_PERMISSION_NAME, extendValue.permissionName);
        genericValues.Put(TokenFiledConst::FIELD_VALUE, extendValue.value);
        permExtendValues.emplace_back(genericValues);
    }
}

static void GetUserGrantPermFromDef(const std::vector<PermissionDef>& permList, AccessTokenID tokenID,
    std::vector<GenericValues>& permDefValues)
{
    for (const auto& def : permList) {
        GenericValues value;
        value.Put(TokenFiledConst::FIELD_TOKEN_ID, static_cast<int32_t>(tokenID));
        DataTranslator::TranslationIntoGenericValues(def, value);
        permDefValues.emplace_back(value);
    }
}

void AccessTokenInfoManager::GenerateAddInfoToVec(AtmDataType type, const std::vector<GenericValues>& addValues,
    std::vector<AddInfo>& addInfoVec)
{
    AddInfo addInfo;
    addInfo.addType = type;
    addInfo.addValues = addValues;
    addInfoVec.emplace_back(addInfo);
}

void AccessTokenInfoManager::GenerateDelInfoToVec(AtmDataType type, const GenericValues& delValue,
    std::vector<DelInfo>& delInfoVec)
{
    DelInfo delInfo;
    delInfo.delType = type;
    delInfo.delValue = delValue;
    delInfoVec.emplace_back(delInfo);
}

int AccessTokenInfoManager::AddHapTokenInfoToDb(
    const std::shared_ptr<HapTokenInfoInner>& hapInfo, const HapTokenDbContext& context)
{
    if ((hapInfo == nullptr) || hapInfo->IsRemote()) {
        LOGC(ATM_DOMAIN, ATM_TAG, "%{public}s", hapInfo == nullptr ? "Token info is null!" : "It is a remote hap!");
        return AccessTokenError::ERR_TOKENID_NOT_EXIST;
    }

    AccessTokenID tokenID = hapInfo->GetTokenID();
    bool isSystemRes = AccessTokenInfoUtils::IsSystemResource(hapInfo->GetBundleName());

    std::vector<AddInfo> addInfoVec;
    std::vector<GenericValues> undefValues = context.undefValues;
    AddTokenIdToUndefValues(tokenID, undefValues);
    GenerateAddInfoToVec(AtmDataType::ACCESSTOKEN_HAP_UNDEFINE_INFO, undefValues, addInfoVec);

    std::vector<GenericValues> hapInfoValues;
    hapInfo->GenerateHapInfoValues(context.appId, context.policy.apl, hapInfoValues);
    GenerateAddInfoToVec(AtmDataType::ACCESSTOKEN_HAP_TOKEN_INFO, hapInfoValues, addInfoVec);

    std::vector<GenericValues> permStateValues;
    hapInfo->GeneratePermStateValues(context.oldPermStateValues, permStateValues);
    ClearNonPersistedUserPolicyFlags(permStateValues);
    GenerateAddInfoToVec(AtmDataType::ACCESSTOKEN_PERMISSION_STATE, permStateValues, addInfoVec);

    std::vector<PermissionWithValue> extendedPermList;
    PermissionDataBrief::GetInstance().GetExtendedValueList(tokenID, extendedPermList);
    std::vector<GenericValues> permExtendValues;
    GeneratePermExtendValues(tokenID, extendedPermList, permExtendValues);
    AccessTokenInfoUtils::GenerateAddInfoToVec(AtmDataType::ACCESSTOKEN_PERMISSION_EXTEND_VALUE,
        permExtendValues, addInfoVec);

    if (isSystemRes) {
        std::vector<GenericValues> permDefValues;
        GetUserGrantPermFromDef(context.policy.permList, tokenID, permDefValues);
        GenerateAddInfoToVec(AtmDataType::ACCESSTOKEN_PERMISSION_DEF, permDefValues, addInfoVec);
    }

    std::vector<DelInfo> delInfoVec;
    GenericValues delValue;
    HapTokenInfo info = hapInfo->GetHapInfoBasic();
    AccessTokenID reservedTokenId = GetReservedHapTokenId(info.userID, info.bundleName, info.instIndex);
    if (reservedTokenId != INVALID_TOKENID) {
        GenericValues delValueReserved;
        delValueReserved.Put(TokenFiledConst::FIELD_TOKEN_ID, static_cast<int32_t>(reservedTokenId));
        AccessTokenInfoUtils::GenerateDelInfoToVec(
            AtmDataType::ACCESSTOKEN_HAP_TOKEN_INFO, delValueReserved, delInfoVec);
    }

    delValue.Put(TokenFiledConst::FIELD_TOKEN_ID, static_cast<int32_t>(tokenID));
    if (context.isUpdate) {
        for (auto const& addInfo : addInfoVec) {
            AccessTokenInfoUtils::GenerateDelInfoToVec(addInfo.addType, delValue, delInfoVec);
        }
    }

    return AccessTokenDbOperator::DeleteAndInsertValues(delInfoVec, addInfoVec);
}

int AccessTokenInfoManager::RemoveHapTokenInfoFromDb(
    const std::shared_ptr<HapTokenInfoInner>& info, bool isTokenReserved, AccessTokenID reservedTokenId)
{
    AccessTokenID tokenID = info->GetTokenID();
    GenericValues condition;
    condition.Put(TokenFiledConst::FIELD_TOKEN_ID, static_cast<int32_t>(tokenID));

    std::vector<DelInfo> delInfoVec;
    AccessTokenInfoUtils::GenerateDelInfoToVec(AtmDataType::ACCESSTOKEN_HAP_TOKEN_INFO, condition, delInfoVec);
    AccessTokenInfoUtils::GenerateDelInfoToVec(AtmDataType::ACCESSTOKEN_PERMISSION_STATE, condition, delInfoVec);
    AccessTokenInfoUtils::GenerateDelInfoToVec(
        AtmDataType::ACCESSTOKEN_PERMISSION_EXTEND_VALUE, condition, delInfoVec);
    AccessTokenInfoUtils::GenerateDelInfoToVec(AtmDataType::ACCESSTOKEN_HAP_UNDEFINE_INFO, condition, delInfoVec);

    if (AccessTokenInfoUtils::IsSystemResource(info->GetBundleName())) {
        AccessTokenInfoUtils::GenerateDelInfoToVec(AtmDataType::ACCESSTOKEN_PERMISSION_DEF, condition, delInfoVec);
    }

#ifdef ENABLE_AUTOMATION_CONTROL
    GenericValues ctrlCond;
    ctrlCond.Put(TokenFiledConst::FIELD_AUTOMATION_SOURCE_TOKEN_ID,
        static_cast<int32_t>(tokenID));
    AccessTokenInfoUtils::GenerateDelInfoToVec(
        AtmDataType::ACCESSTOKEN_CONTROL_SWITCH, ctrlCond, delInfoVec);
    GenericValues tgtCond;
    tgtCond.Put(TokenFiledConst::FIELD_AUTOMATION_TARGET_TOKEN_ID,
        static_cast<int32_t>(tokenID));
    AccessTokenInfoUtils::GenerateDelInfoToVec(
        AtmDataType::ACCESSTOKEN_CONTROL_SWITCH, tgtCond, delInfoVec);
#endif

    std::vector<AddInfo> addInfoVec;
    if (isTokenReserved) {
        std::vector<GenericValues> addValues;
        info->GenerateHapInfoValues("", APL_INVALID, addValues);
        if (!addValues.empty()) {
            addValues[0].Remove(TokenFiledConst::FIELD_TOKEN_ATTR);
            addValues[0].Put(TokenFiledConst::FIELD_TOKEN_ATTR,
                static_cast<int32_t>(info->GetAttr() | TOKEN_RESERVED_FLAG));
            if (reservedTokenId != tokenID) {
                addValues[0].Remove(TokenFiledConst::FIELD_TOKEN_ID);
                addValues[0].Put(TokenFiledConst::FIELD_TOKEN_ID, static_cast<int32_t>(reservedTokenId));
            }
            GenerateAddInfoToVec(AtmDataType::ACCESSTOKEN_HAP_TOKEN_INFO, addValues, addInfoVec);
        }
    }
    int32_t ret = AccessTokenDbOperator::DeleteAndInsertValues(delInfoVec, addInfoVec);
    if (ret != RET_SUCCESS) {
        LOGC(ATM_DOMAIN, ATM_TAG, "Id %{public}d DeleteAndInsertHap failed, ret %{public}d.", tokenID, ret);
        return ret;
    }
    return RET_SUCCESS;
}

AccessTokenID AccessTokenInfoManager::GetNativeTokenId(const std::string& processName)
{
    AccessTokenID tokenID = INVALID_TOKENID;
    std::shared_lock<std::shared_mutex> infoGuard(this->nativeTokenInfoLock_);
    for (auto iter = nativeTokenInfoMap_.begin(); iter != nativeTokenInfoMap_.end(); ++iter) {
        if (iter->second.processName == processName) {
            tokenID = iter->first;
            break;
        }
    }
    return tokenID;
}

int32_t AccessTokenInfoManager::ClearUserGrantedPermissionState(AccessTokenID tokenID)
{
    int32_t ret = RET_SUCCESS;
    if ((ret = ClearUserGrantedPermission(tokenID)) != RET_SUCCESS) {
        return ret;
    }
    std::vector<AccessTokenID> tokenIdList;
    GetRelatedSandBoxHapList(tokenID, tokenIdList);
    for (const auto& id : tokenIdList) {
        (void)ClearUserGrantedPermission(id);
    }
    // DFX
    ReportClearUserPermStateEvent(tokenID, static_cast<uint32_t>(tokenIdList.size()));
    return ret;
}

int32_t AccessTokenInfoManager::ClearUserGrantedPermission(AccessTokenID id)
{
    std::shared_ptr<HapTokenInfoInner> infoPtr = AccessTokenInfoManager::GetInstance().GetHapTokenInfoInner(id);
    if (infoPtr == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Token %{public}u is invalid.", id);
        return ERR_PARAM_INVALID;
    }
    if (infoPtr->IsRemote()) {
        LOGE(ATM_DOMAIN, ATM_TAG, "It is a remote hap token %{public}u!", id);
        return ERR_IDENTITY_CHECK_FAILED;
    }
    std::vector<std::string> grantedPermListBefore;
    HapTokenInfoInner::GetGrantedPermList(id, grantedPermListBefore);

    // reset permission.
    int32_t ret = infoPtr->ResetUserGrantPermissionStatus();
    if (ret != RET_SUCCESS) {
        return ret;
    }

    std::vector<uint32_t> opCodeList;
    HapTokenInfoInner::GetGrantedPermCodeList(id, opCodeList);
    (void)PermissionKernelUtils::AddHapPermToKernel(id, opCodeList);
    std::vector<std::string> grantedPermListAfter;
    for (auto opCode: opCodeList) {
        grantedPermListAfter.emplace_back(TransferOpcodeToPermission(opCode));
    }
    LOGI(ATM_DOMAIN, ATM_TAG,
        "grantedPermListBefore size %{public}zu, grantedPermListAfter size %{public}zu!",
        grantedPermListBefore.size(), grantedPermListAfter.size());
    PermissionManager::GetInstance().NotifyUpdatedPermList(grantedPermListBefore, grantedPermListAfter, id);
    return RET_SUCCESS;
}

int32_t AccessTokenInfoManager::UpdateRestrictedFlag(
    AccessTokenID tokenId, uint32_t permCode, bool isRestricted, bool isPersist, bool& hasFlagChanged)
{
    hasFlagChanged = false;
    PermissionDataBrief::PermissionStatusChangeType changeType =
        PermissionDataBrief::PermissionStatusChangeType::NO_CHANGE;
    int32_t ret = PermissionDataBrief::GetInstance().UpdatePermissionFlag(
        tokenId, permCode, PERMISSION_RESTRICTED_BY_ADMIN, isRestricted, changeType);
    if (ret != RET_SUCCESS) {
        return ret;
    }
    hasFlagChanged = (changeType != PermissionDataBrief::PermissionStatusChangeType::NO_CHANGE);
    if (!hasFlagChanged || !isPersist) {
        return RET_SUCCESS;
    }

    ret = UpdateRestrictedFlagToDb(tokenId, permCode);
    if (ret != RET_SUCCESS) {
        RollbackRestrictedFlag(tokenId, permCode, isRestricted);
    }
    return ret;
}

int32_t AccessTokenInfoManager::UpdateRestrictedFlagToDb(AccessTokenID tokenId, uint32_t permCode)
{
    std::string permissionName = TransferOpcodeToPermission(permCode);
    std::vector<GenericValues> permStateValues;
    int32_t ret = PermissionDataBrief::GetInstance().BuildPermissionStateValues(tokenId, {}, permStateValues);
    if (ret != RET_SUCCESS) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Build permission state failed, id=%{public}u, permCode=%{public}u, ret=%{public}d.",
            tokenId, permCode, ret);
        return ret;
    }
    bool hasUpdatedTargetPermState = false;
    for (const auto& permStateValue : permStateValues) {
        if (permStateValue.GetString(TokenFiledConst::FIELD_PERMISSION_NAME) != permissionName) {
            continue;
        }
        GenericValues conditionValue;
        conditionValue.Put(TokenFiledConst::FIELD_TOKEN_ID, static_cast<int32_t>(tokenId));
        conditionValue.Put(TokenFiledConst::FIELD_PERMISSION_NAME, permissionName);
        ret = AccessTokenDbOperator::Modify(AtmDataType::ACCESSTOKEN_PERMISSION_STATE, permStateValue, conditionValue);
        if (ret != RET_SUCCESS) {
            LOGE(ATM_DOMAIN, ATM_TAG,
                "Modify permission state failed, tokenId=%{public}u, permission=%{public}s, ret=%{public}d.",
                tokenId, permissionName.c_str(), ret);
            return AccessTokenError::ERR_DATABASE_OPERATE_FAILED;
        }
        hasUpdatedTargetPermState = true;
        break;
    }
    if (!hasUpdatedTargetPermState) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Permission %{public}s not found when update restricted flag db, tokenId=%{public}u.",
            permissionName.c_str(), tokenId);
        return AccessTokenError::ERR_PERMISSION_NOT_EXIST;
    }
    return RET_SUCCESS;
}

int32_t AccessTokenInfoManager::UpdateRestrictedFlagAndRefreshKernel(
    AccessTokenID tokenId, uint32_t permCode, bool isRestricted, bool isPersist, const char* source)
{
    int32_t originalStatus = PERMISSION_DENIED;
    uint32_t originalFlag = 0;
    int32_t ret = PermissionDataBrief::GetInstance().QueryStoredPermissionStatusAndFlag(
        tokenId, permCode, originalStatus, originalFlag);
    if (ret != RET_SUCCESS) {
        return ret;
    }

    bool isFlagChanged = false;
    ret = UpdateRestrictedFlag(tokenId, permCode, isRestricted, isPersist, isFlagChanged);
    if (ret != RET_SUCCESS) {
        return ret;
    }
    std::string permissionName = TransferOpcodeToPermission(permCode);
    bool kernelStatusBefore =
        ((originalFlag & PERMISSION_RESTRICTED_BY_ADMIN) == 0) && (originalStatus == PERMISSION_GRANTED);
    bool kernelStatusAfter = !isRestricted && (originalStatus == PERMISSION_GRANTED);
    if (isFlagChanged) {
        PermissionChangeNotifier::GetInstance().ParamFlagUpdate();
    }
    if (kernelStatusBefore != kernelStatusAfter) {
        PermissionKernelUtils::SetPermToKernel(tokenId, permissionName, kernelStatusAfter);
        int32_t changeType = kernelStatusAfter ? STATE_CHANGE_GRANTED : STATE_CHANGE_REVOKED;
        CallbackManager::GetInstance().ExecuteCallbackAsync(tokenId, permissionName, changeType);
    }
    LOGI(ATM_DOMAIN, ATM_TAG, "Perm %{public}s refreshed by %{public}s, isAllowed %{public}d.",
        permissionName.c_str(), source, kernelStatusAfter);
    return RET_SUCCESS;
}

int32_t AccessTokenInfoManager::RefreshUserPolicyFlagForUser(int32_t userId, const UserPolicyChange& policy,
    std::vector<UserPolicyRefreshSnapshot>& appliedSnapshots)
{
    std::unordered_set<AccessTokenID> hapTokenIdSet;
    GetTokenIDByUserID(userId, -1, hapTokenIdSet);
    for (const auto tokenId : hapTokenIdSet) {
        bool isRestricted = UserPolicyManager::GetInstance().IsPermissionRestricted(tokenId, userId, policy.permCode);
        int32_t originalStatus = PERMISSION_DENIED;
        uint32_t originalFlag = 0;
        int32_t ret = PermissionDataBrief::GetInstance().QueryStoredPermissionStatusAndFlag(
            tokenId, policy.permCode, originalStatus, originalFlag);
        if (ret == AccessTokenError::ERR_PERMISSION_NOT_EXIST) {
            continue;
        }
        if (ret != RET_SUCCESS) {
            return ret;
        }
        ret = UpdateRestrictedFlagAndRefreshKernel(
            tokenId, policy.permCode, isRestricted, policy.isPersist, "user policy");
        if (ret == AccessTokenError::ERR_PERMISSION_NOT_EXIST) {
            continue;
        }
        if (ret != RET_SUCCESS) {
            return ret;
        }
        appliedSnapshots.emplace_back(UserPolicyRefreshSnapshot {
            .target = UserPolicyRefreshTarget::HAP,
            .tokenId = tokenId,
            .permCode = policy.permCode,
            .originalStatus = originalStatus,
            .originalFlag = originalFlag
        });
    }
    return RET_SUCCESS;
}

void AccessTokenInfoManager::RollbackUserPolicyFlag(const std::vector<UserPolicyRefreshSnapshot>& appliedSnapshots)
{
    for (auto iter = appliedSnapshots.rbegin(); iter != appliedSnapshots.rend(); ++iter) {
        if (iter->target != UserPolicyRefreshTarget::HAP) {
            continue;
        }
        int32_t ret = RestoreRestrictedFlag(iter->tokenId, iter->permCode, iter->originalFlag);
        if (ret != RET_SUCCESS) {
            LOGE(ATM_DOMAIN, ATM_TAG,
                "Rollback restricted flag failed, tokenId=%{public}u, permCode=%{public}u, ret=%{public}d.",
                iter->tokenId, iter->permCode, ret);
        }
        ret = UpdateRestrictedFlagToDb(iter->tokenId, iter->permCode);
        if (ret != RET_SUCCESS && ret != AccessTokenError::ERR_PERMISSION_NOT_EXIST) {
            LOGE(ATM_DOMAIN, ATM_TAG,
                "Rollback restricted flag db failed, tokenId=%{public}u, permCode=%{public}u, ret=%{public}d.",
                iter->tokenId, iter->permCode, ret);
        }
        RestoreKernelPermissionState(iter->tokenId, iter->permCode, iter->originalStatus, iter->originalFlag);
    }
}

int32_t AccessTokenInfoManager::RefreshUserPolicyFlag(const std::vector<UserPolicyChange>& changedPolicyList,
    std::vector<UserPolicyRefreshSnapshot>& appliedSnapshots)
{
    for (const auto& policy : changedPolicyList) {
        for (const auto& userId : policy.changedUserList) {
            int32_t ret = RefreshUserPolicyFlagForUser(userId, policy, appliedSnapshots);
            if (ret != RET_SUCCESS) {
                return ret;
            }
        }
    }
    return RET_SUCCESS;
}

void AccessTokenInfoManager::GetRelatedSandBoxHapList(AccessTokenID tokenId, std::vector<AccessTokenID>& tokenIdList)
{
    std::shared_lock<std::shared_mutex> infoGuard(this->hapTokenInfoLock_);

    auto infoIter = hapTokenInfoMap_.find(tokenId);
    if (infoIter == hapTokenInfoMap_.end()) {
        return;
    }
    if (infoIter->second == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "HapTokenInfoInner is nullptr.");
        return;
    }
    std::string bundleName = infoIter->second->GetBundleName();
    int32_t userID = infoIter->second->GetUserID();
    int32_t index = infoIter->second->GetInstIndex();
    int32_t dlpType = infoIter->second->GetDlpType();
    // the permissions of a common application whose index is not equal 0 are managed independently.
    // updated permissoin states of dlp application need sync to main app, and vice versa
    if ((dlpType == DLP_COMMON) && (!MultipleModeUtils::IsMainAppIndex(index))) {
        return;
    }
    MultipleMode mode = MultipleModeUtils::GetTokenMode(index);

    for (auto iter = hapTokenInfoMap_.begin(); iter != hapTokenInfoMap_.end(); ++iter) {
        if (iter->second == nullptr) {
            continue;
        }
        if ((bundleName == iter->second->GetBundleName()) && (userID == iter->second->GetUserID()) &&
            (tokenId != iter->second->GetTokenID())) {
            if ((iter->second->GetDlpType() == DLP_COMMON) &&
                (!MultipleModeUtils::IsMainAppIndex(iter->second->GetInstIndex()))) {
                continue;
            }
            if (MultipleModeUtils::GetTokenMode(iter->second->GetInstIndex()) != mode) {
                continue;
            }
            tokenIdList.emplace_back(iter->second->GetTokenID());
        }
    }
}

int32_t AccessTokenInfoManager::SetPermDialogCap(AccessTokenID tokenID, bool enable)
{
    std::unique_lock<std::shared_mutex> infoGuard(this->hapTokenInfoLock_);
    auto infoIter = hapTokenInfoMap_.find(tokenID);
    if ((infoIter == hapTokenInfoMap_.end()) || (infoIter->second == nullptr)) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Id %{publid}u is not exits.", tokenID);
        return ERR_TOKENID_NOT_EXIST;
    }
    if (!UpdateCapStateToDatabase(tokenID, enable)) {
        return ERR_DATABASE_OPERATE_FAILED;
    }
    infoIter->second->SetPermDialogForbidden(enable);

    return RET_SUCCESS;
}


bool AccessTokenInfoManager::GetPermDialogCap(AccessTokenID tokenID)
{
    if (tokenID == INVALID_TOKENID) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Invalid tokenId.");
        return true;
    }
    std::shared_lock<std::shared_mutex> infoGuard(this->hapTokenInfoLock_);
    auto infoIter = hapTokenInfoMap_.find(tokenID);
    if ((infoIter == hapTokenInfoMap_.end()) || (infoIter->second == nullptr)) {
        LOGE(ATM_DOMAIN, ATM_TAG, "TokenId is not exist in map.");
        return true;
    }
    return infoIter->second->IsPermDialogForbidden();
}

bool AccessTokenInfoManager::UpdateCapStateToDatabase(AccessTokenID tokenID, bool enable)
{
    GenericValues modifyValue;
    modifyValue.Put(TokenFiledConst::FIELD_FORBID_PERM_DIALOG, enable);

    GenericValues conditionValue;
    conditionValue.Put(TokenFiledConst::FIELD_TOKEN_ID, static_cast<int32_t>(tokenID));

    int32_t res = AccessTokenDbOperator::Modify(AtmDataType::ACCESSTOKEN_HAP_TOKEN_INFO, modifyValue, conditionValue);
    if (res != 0) {
        LOGE(ATM_DOMAIN, ATM_TAG,
            "Update tokenID %{public}u permissionDialogForbidden %{public}d to database failed", tokenID, enable);
        return false;
    }

    return true;
}

static bool IsCallerNormalApp(uint64_t fulltokenID)
{
    ATokenTypeEnum tokenType =
        TokenIDAttributes::GetTokenIdTypeEnum(static_cast<AccessTokenID>(fulltokenID & TOKEN_ID_LOWMASK));
    if (tokenType != TOKEN_HAP) {
        return false;
    }
    return !TokenIDAttributes::IsSystemApp(fulltokenID);
}

static bool GetPermissionFromKernelCache(AccessTokenID tokenID, const std::string& permissionName, int32_t& res)
{
    uint32_t code = 0;
    if (!IsDefinedPermissionInner(permissionName)) {
        res = PERMISSION_DENIED;
        return true;
    }
    (void)TransferPermissionToOpcode(permissionName, code);

    bool isGranted = false;
    if (GetPermissionFromKernel(tokenID, static_cast<int32_t>(code), isGranted) != RET_SUCCESS) {
        return false;
    }
    res = isGranted ? PERMISSION_GRANTED : PERMISSION_DENIED;
    return true;
}

int AccessTokenInfoManager::VerifyNativeAccessToken(AccessTokenID tokenID, const std::string& permissionName)
{
    if (!IsDefinedPermissionInner(permissionName)) {
        return PERMISSION_DENIED;
    }
    uint32_t code;
    if (!TransferPermissionToOpcode(permissionName, code)) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Invalid perm(%{public}s)", permissionName.c_str());
        return PERMISSION_DENIED;
    }

    std::shared_lock<std::shared_mutex> infoGuard(this->nativeTokenInfoLock_);
    auto iter = nativeTokenInfoMap_.find(tokenID);
    if (iter == nativeTokenInfoMap_.end()) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Id %{public}u is not exist.", tokenID);
        return PERMISSION_DENIED;
    }
    if (!PermissionKernelUtils::IsKernelSupportSpm()) {
        NativeTokenInfoCache cache = iter->second;
        for (size_t i = 0; i < cache.opCodeList.size(); ++i) {
            if (code == static_cast<uint32_t>(cache.opCodeList[i])) {
                return PERMISSION_GRANTED;
            }
        }
    }

    return PERMISSION_DENIED;
}

int32_t AccessTokenInfoManager::VerifyAccessToken(AccessTokenID tokenID, const std::string& permissionName)
{
    if (tokenID == INVALID_TOKENID) {
        ReportPermissionCheckEvent(VERIFY_TOKEN_ID_ERROR, "TokenID is invalid, permission: " + permissionName);
        LOGE(ATM_DOMAIN, ATM_TAG, "TokenID is invalid");
        return PERMISSION_DENIED;
    }

    if (!PermissionValidator::IsPermissionNameValid(permissionName)) {
        return PERMISSION_DENIED;
    }
    uint64_t callerFullTokenID = IPCSkeleton::GetCallingFullTokenID();
    AccessTokenID callertokenID = static_cast<AccessTokenID>(callerFullTokenID & TOKEN_ID_LOWMASK);
    bool isCallerNormalApp = IsCallerNormalApp(callerFullTokenID);
    ATokenTypeEnum tokenType = AccessTokenIDManager::GetInstance().GetTokenIdType(tokenID);
    if (isCallerNormalApp && tokenID != callertokenID) {
        std::shared_lock<std::shared_mutex> monitorLock(this->monitorLock_);
        if (tokenMonitor_ != nullptr) {
            tokenMonitor_->ReportExceptionalAccessTokenUsage();
        }
        if (tokenType == ATokenTypeEnum::TOKEN_INVALID) {
            // record
            std::shared_ptr<HapTokenInfoInner> hap = GetHapTokenInfoInner(callertokenID);
            if (hap == nullptr) {
                LOGE(ATM_DOMAIN, ATM_TAG, "TokenID(%{public}u) not exist!", callertokenID);
                return PERMISSION_DENIED;
            }
            if (tokenMonitor_ != nullptr) {
                tokenMonitor_->RecordExceptionalBehavior(hap->GetHapInfoBasic(), tokenID, permissionName);
            }
            return PERMISSION_DENIED;
        }
        if (tokenMonitor_ != nullptr && tokenMonitor_->IsInPunishingTime(callertokenID)) {
            LOGE(ATM_DOMAIN, ATM_TAG, "TokenID(%{public}u) is in punishing time!", callertokenID);
            return PERMISSION_DENIED;
        }
    }
    int32_t res = PERMISSION_DENIED;
    if (GetPermissionFromKernelCache(tokenID, permissionName, res)) {
        return res;
    }
    if ((tokenType == TOKEN_NATIVE) || (tokenType == TOKEN_SHELL)) {
        return VerifyNativeAccessToken(tokenID, permissionName);
    }
    if (tokenType == TOKEN_HAP) {
        return HapTokenInfoInner::VerifyPermissionStatus(tokenID, permissionName);
    }
    LOGE(ATM_DOMAIN, ATM_TAG, "TokenID: %{public}d, invalid tokenType!", tokenID);
    return PERMISSION_DENIED;
}

bool AccessTokenInfoManager::GetApiVersionByTokenId(AccessTokenID tokenID, int32_t& apiVersion)
{
    AccessTokenIDInner* idInner = reinterpret_cast<AccessTokenIDInner*>(&tokenID);
    ATokenTypeEnum tokenType = static_cast<ATokenTypeEnum>(idInner->type);
    if (tokenType != TOKEN_HAP) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Invalid token type %{public}d", tokenType);
        return false;
    }

    HapTokenInfo hapInfo;
    int32_t ret = GetHapTokenInfo(tokenID, hapInfo);
    if (ret != RET_SUCCESS) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Get hap token info error!");
        return false;
    }

    apiVersion = hapInfo.apiVersion;
    return true;
}

int32_t AccessTokenInfoManager::GetKernelPermissions(
    AccessTokenID tokenId, std::vector<PermissionWithValue>& kernelPermList)
{
    return PermissionDataBrief::GetInstance().GetKernelPermissions(tokenId, kernelPermList);
}

int32_t AccessTokenInfoManager::QueryStatusByPermission(const std::vector<uint32_t>& permCodeList,
    std::vector<PermissionStatusIdl>& permissionInfoList, bool onlyHap)
{
    permissionInfoList.clear();

    std::unordered_map<std::string, uint32_t> permissionNameToCodeMap;
    std::vector<GenericValues> permStateResults;
    int32_t ret = FindPermissionByNameFromDb(permCodeList, permissionNameToCodeMap, permStateResults);
    if (ret != RET_SUCCESS) {
        return ret;
    }

    permissionInfoList.reserve(permStateResults.size());
    for (const auto& stateValue : permStateResults) {
        const auto tokenID = static_cast<AccessTokenID>(stateValue.GetInt(TokenFiledConst::FIELD_TOKEN_ID));
        const std::string permissionName = stateValue.GetString(TokenFiledConst::FIELD_PERMISSION_NAME);
        const auto permIter = permissionNameToCodeMap.find(permissionName);

        int32_t status = PERMISSION_DENIED;
        uint32_t flag = 0;
        (void)PermissionDataBrief::GetInstance().QueryEffectivePermissionStatusAndFlag(
            tokenID, permIter->second, status, flag);

        PermissionStatusIdl idl;
        idl.tokenID = tokenID;
        idl.permCode = permIter->second;
        idl.grantStatus = status;
        idl.grantFlag = flag;
        idl.timestamp = GetPermissionTimestamp(stateValue);
        permissionInfoList.emplace_back(idl);
    }

    if (!onlyHap) {
        GetAllNativeTokenPerms(permCodeList, permissionInfoList);
    }
    LOGI(ATM_DOMAIN, ATM_TAG, "End result size: %{public}zu", permissionInfoList.size());
    return RET_SUCCESS;
}

int32_t AccessTokenInfoManager::QueryStatusByTokenID(const std::vector<AccessTokenID>& tokenIDList,
    std::vector<PermissionStatusIdl>& permissionInfoList, bool needTimestamp)
{
    std::vector<AccessTokenID> uniqueTokenIDs;
    int32_t ret = ValidateQueryTokenIdList(tokenIDList, uniqueTokenIDs);
    if (ret != RET_SUCCESS) {
        return ret;
    }
    permissionInfoList.clear();
    if (!needTimestamp) {
        ret = QueryStatusByTokenIdFromCache(uniqueTokenIDs, permissionInfoList);
        return ret;
    }

    std::vector<GenericValues> permStateResults;
    ret = FindPermissionByTokenIdFromDb(uniqueTokenIDs, permStateResults);
    if (ret != RET_SUCCESS) {
        return ret;
    }

    permissionInfoList.reserve(permStateResults.size());
    for (const auto& stateValue : permStateResults) {
        const auto tokenID = static_cast<AccessTokenID>(stateValue.GetInt(TokenFiledConst::FIELD_TOKEN_ID));
        const std::string permissionName = stateValue.GetString(TokenFiledConst::FIELD_PERMISSION_NAME);
        uint32_t permCode = 0;
        if (!TransferPermissionToOpcode(permissionName, permCode)) {
            continue;
        }

        int32_t status = PERMISSION_DENIED;
        uint32_t flag = 0;
        (void)PermissionDataBrief::GetInstance().QueryEffectivePermissionStatusAndFlag(
            tokenID, permCode, status, flag);

        PermissionStatusIdl idl;
        idl.tokenID = tokenID;
        idl.permCode = permCode;
        idl.grantStatus = status;
        idl.grantFlag = flag;
        idl.timestamp = GetPermissionTimestamp(stateValue);
        permissionInfoList.emplace_back(idl);
    }

    LOGI(ATM_DOMAIN, ATM_TAG, "QueryPermissionInfosByTokenID result: %{public}zu",
        permissionInfoList.size());
    return RET_SUCCESS;
}

int32_t AccessTokenInfoManager::GetReqPermissionByName(
    AccessTokenID tokenId, const std::string& permissionName, std::string& value)
{
    return PermissionDataBrief::GetInstance().GetReqPermissionByName(
        tokenId, permissionName, value, true);
}

size_t AccessTokenInfoManager::GetMaxQueryResultSize() const
{
    return maxQueryResultSize_;
}

#ifdef ATM_TEST_ENABLE
void AccessTokenInfoManager::SetMaxQueryResultSize(size_t maxSize)
{
    maxQueryResultSize_ = maxSize;
}
#endif

namespace {
struct PreAuthStage {
    AccessTokenID tokenId = 0;
    std::vector<BriefPermData> oldPermList;
    std::vector<BriefPermData> newPermList;
    bool changed = false;
};

void ApplyPreAuthToStage(AccessTokenID tokenId,
    const std::vector<PreAuthorizationInfo>& preAuthorizationInfo,
    std::map<AccessTokenID, PreAuthStage>& stageMap)
{
    auto stageIter = stageMap.find(tokenId);
    if (stageIter == stageMap.end()) {
        std::vector<BriefPermData> oldPermList;
        if (PermissionDataBrief::GetInstance().GetBriefPermDataByTokenId(tokenId, oldPermList)
            != RET_SUCCESS) {
            LOGW(ATM_DOMAIN, ATM_TAG, "Token %{public}u has no brief entry, skipped.", tokenId);
            return;
        }
        PreAuthStage stage;
        stage.tokenId = tokenId;
        stage.oldPermList = oldPermList;
        stage.newPermList = std::move(oldPermList);
        stageIter = stageMap.emplace(tokenId, std::move(stage)).first;
    }
    if (PermissionDataBrief::MergePreAuthorizationIntoBriefData(preAuthorizationInfo,
        stageIter->second.newPermList)) {
        stageIter->second.changed = true;
    }
}

int32_t BuildPreAuthDbPayload(const std::vector<PreAuthStage>& stages,
    std::vector<DelInfo>& delInfoVec, std::vector<AddInfo>& addInfoVec)
{
    for (const auto& stage : stages) {
        GenericValues conditionValue;
        conditionValue.Put(TokenFiledConst::FIELD_TOKEN_ID, static_cast<int32_t>(stage.tokenId));
        std::vector<GenericValues> oldPermStateValues;
        int32_t ret = AccessTokenDbOperator::Find(AtmDataType::ACCESSTOKEN_PERMISSION_STATE,
            conditionValue, oldPermStateValues);
        if (ret != RET_SUCCESS) {
            LOGE(ATM_DOMAIN, ATM_TAG, "Find old permission states failed, tokenId=%{public}u, "
                "ret=%{public}d.", stage.tokenId, ret);
            return ret;
        }
        std::vector<GenericValues> permStateValues;
        ret = PermissionDataBrief::GetInstance().BuildPermissionStateValuesFromBriefData(stage.tokenId,
            stage.newPermList, oldPermStateValues, permStateValues);
        if (ret != RET_SUCCESS) {
            LOGE(ATM_DOMAIN, ATM_TAG, "Build permission state values failed, tokenId=%{public}u, "
                "ret=%{public}d.", stage.tokenId, ret);
            return ret;
        }
        AccessTokenInfoUtils::GenerateAddInfoToVec(AtmDataType::ACCESSTOKEN_PERMISSION_STATE,
            permStateValues, addInfoVec);
        AccessTokenInfoUtils::GenerateDelInfoToVec(AtmDataType::ACCESSTOKEN_PERMISSION_STATE,
            conditionValue, delInfoVec);
    }
    return RET_SUCCESS;
}

std::vector<uint32_t> GetEffectiveGrantedOpCodes(const std::vector<BriefPermData>& permList)
{
    std::vector<uint32_t> opCodeList;
    for (const auto& data : permList) {
        if ((data.flag & PERMISSION_RESTRICTED_BY_ADMIN) != 0) {
            continue;
        }
        if (ConstantCommon::IsPermGrantedBySecComp(data.flag) || data.status == PERMISSION_GRANTED) {
            opCodeList.emplace_back(data.permCode);
        }
    }
    return opCodeList;
}

void RestorePreAuthKernelState(const std::vector<PreAuthStage>& stages, size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        (void)PermissionKernelUtils::AddHapPermToKernel(stages[i].tokenId,
            GetEffectiveGrantedOpCodes(stages[i].oldPermList));
    }
}

int32_t CommitPreAuthStages(const std::vector<PreAuthStage>& stages, KernelAndDBWriteTransaction& txn)
{
    std::vector<DelInfo> delInfoVec;
    std::vector<AddInfo> addInfoVec;
    int32_t ret = BuildPreAuthDbPayload(stages, delInfoVec, addInfoVec);
    if (ret != RET_SUCCESS) {
        return ret; // nothing mutated yet; the transaction rollback is a no-op
    }
    // kernel: refresh each token's granted set from the staged post-merge list
    for (size_t i = 0; i < stages.size(); ++i) {
        int32_t permRet = PermissionKernelUtils::AddHapPermToKernel(stages[i].tokenId,
            GetEffectiveGrantedOpCodes(stages[i].newPermList));
        if (permRet != RET_SUCCESS) {
            LOGE(ATM_DOMAIN, ATM_TAG, "Write pre-auth to kernel failed, tokenId=%{public}u, ret=%{public}d.",
                stages[i].tokenId, permRet);
            RestorePreAuthKernelState(stages, i);
            return permRet;
        }
    }
    // database: one batched write — one CommitDb call is one db transaction
    ret = txn.CommitDb(delInfoVec, addInfoVec);
    if (ret != RET_SUCCESS) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Commit pre-auth permission states failed, ret=%{public}d.", ret);
        RestorePreAuthKernelState(stages, stages.size());
        return ret;
    }
    // cache: replace each token's whole list, the same list the db rows came from
    for (const auto& stage : stages) {
        PermissionDataBrief::GetInstance().ReplaceBriefPermDataByTokenId(stage.tokenId,
            stage.newPermList);
    }
    txn.Commit();
    return RET_SUCCESS;
}

std::vector<std::string> GetGrantedPermListFromStage(const std::vector<BriefPermData>& permList)
{
    std::vector<std::string> permissionList;
    for (const auto& data : permList) {
        if ((data.flag & PERMISSION_RESTRICTED_BY_ADMIN) != 0) {
            continue;
        }
        if (ConstantCommon::IsPermGrantedBySecComp(data.flag) || data.status == PERMISSION_GRANTED) {
            permissionList.emplace_back(TransferOpcodeToPermission(data.permCode));
        }
    }
    return permissionList;
}

void NotifyPreAuthObservers(const std::vector<PreAuthStage>& stages)
{
    for (const auto& stage : stages) {
        PermissionManager::GetInstance().NotifyUpdatedPermList(GetGrantedPermListFromStage(stage.oldPermList),
            GetGrantedPermListFromStage(stage.newPermList), stage.tokenId);
    }
}
} // namespace

int32_t AccessTokenInfoManager::UpdatePreAuthorizationList(
    const std::vector<BundlePreAuthorization>& preAuthorizationList)
{
    std::vector<PreAuthStage> stages;
    int32_t ret = RET_SUCCESS;
    {
        KernelAndDBWriteTransaction txn;
        // Step 0: resolve the target tokens and stage each post-merge state.
        std::map<AccessTokenID, PreAuthStage> stageMap;
        for (const auto& bundlePreAuth : preAuthorizationList) {
            std::vector<AccessTokenID> tokenIdList;
            ret = GetHapTokenIdListByBundleName(bundlePreAuth.bundleName, tokenIdList);
            if (ret != RET_SUCCESS) {
                return ret;
            }
            for (const auto tokenId : tokenIdList) {
                std::shared_ptr<HapTokenInfoInner> infoPtr = GetHapTokenInfoInner(tokenId);
                if (infoPtr == nullptr || infoPtr->IsRemote()) {
                    LOGW(ATM_DOMAIN, ATM_TAG, "Token %{public}u is invalid.", tokenId);
                    continue;
                }
                if (infoPtr->GetDlpType() != DLP_COMMON) {
                    continue; // DLP tokens inherit from the main app and are not refreshed individually
                }
                ApplyPreAuthToStage(tokenId, bundlePreAuth.preAuthorizationInfo, stageMap);
            }
        }
        // Keep only the changed tokens, ordered by ascending token id.
        for (auto& entry : stageMap) {
            if (entry.second.changed) {
                stages.emplace_back(std::move(entry.second));
            }
        }
        // Steps 1-3 (kernel, db, cache) commit inside the same transaction.
        if (!stages.empty()) {
            ret = CommitPreAuthStages(stages, txn);
        }
    }
    if (ret != RET_SUCCESS) {
        return ret;
    }
    if (!stages.empty()) {
        NotifyPreAuthObservers(stages);
    }
    return RET_SUCCESS;
}

} // namespace AccessToken
} // namespace Security
} // namespace OHOS
