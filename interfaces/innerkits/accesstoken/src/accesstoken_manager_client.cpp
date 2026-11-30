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

#include "accesstoken_manager_client.h"

#include <atomic>
#include <cerrno>
#include <cinttypes>
#include <cstring>
#include <map>
#include "access_token_error.h"
#include "access_token_manager_proxy.h"
#include "accesstoken_callbacks.h"
#include "accesstoken_common_log.h"
#include "atm_tools_param_info_parcel.h"
#include "hap_token_info.h"
#include "hap_token_info_for_sync_parcel.h"
#include "idl_common.h"
#include "iservice_registry.h"
#include "parameter.h"
#include "perm_state_change_scope_parcel.h"
#include "permission_grant_info_parcel.h"
#include "permission_map.h"
#include "permission_status_parcel.h"
#ifdef SECURITY_COMPONENT_ENHANCE_ENABLE
#include "sec_comp_enhance_data_parcel.h"
#include "securec.h"
#endif
#include "spm_setproc.h"
#include "system_ability_status_change_listener.h"
#ifdef SPM_DATA_ENABLE
#include "bundle_infos_rawdata_helper.h"
#include "check_hap_sign_result_rawdata_helper.h"
#include "proxy_death_callback_stub.h"
#endif

namespace OHOS {
namespace Security {
namespace AccessToken {
namespace {
static constexpr int32_t VALUE_MAX_LEN = 32;
static constexpr const char* ACCESS_TOKEN_SERVICE_INIT_KEY = "accesstoken.permission.init";
std::recursive_mutex g_instanceMutex;
static constexpr int32_t SA_ID_ACCESSTOKEN_MANAGER_SERVICE = 3503;
static constexpr int32_t MAX_SUBSCRIBE_RETRY_TIMES = 3;
static constexpr int32_t MAX_PERMISSION_SIZE = 1024;
#ifdef SUPPORT_MANAGE_USER_POLICY
static constexpr int32_t MAX_USER_POLICY_SIZE = 200;
#endif
static constexpr int32_t MAX_EXTENDED_VALUE_LIST_SIZE = 512;
static constexpr uint32_t MAX_CALLBACK_MAP_SIZE = 200;
static constexpr uint32_t ERR_SERVICE_DIED = 29189;
static constexpr int32_t ERR_DEAD_OBJECT = 32;
static constexpr uint32_t MAX_PERMISSION_BITMAP_WORDS = 64;
static constexpr uint32_t DEFAULT_NATIVE_EXTENDED_PERMS = 8;
static constexpr uint32_t SPM_NAME_BUF_SIZE = 256;
#ifdef ACCESSTOKEN_MANAGER_CLIENT_TEST_ENABLE
static constexpr size_t MAX_MIGRATED_UID_SET_SIZE = 99;
#else
static constexpr size_t MAX_MIGRATED_UID_SET_SIZE = 65536 * 999;
#endif

#ifdef SECURITY_COMPONENT_ENHANCE_ENABLE
bool IsEnhanceKeySizeValid(size_t size)
{
    return (size > 0) && (size <= MAX_HMAC_SIZE);
}

void ClearSecCompEnhanceKey(SecCompEnhanceKey& enhanceKey)
{
    if (memset_s(enhanceKey.key.data, MAX_HMAC_SIZE, 0, MAX_HMAC_SIZE) != EOK) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Clear enhance key failed.");
    }
    enhanceKey.key.size = 0;
    enhanceKey.epoch = 0;
}

SecCompEnhanceKeyIdl ConvertSecCompEnhanceKey(const SecCompEnhanceKey& enhanceKey)
{
    SecCompEnhanceKeyIdl enhanceKeyIdl;
    enhanceKeyIdl.epoch = enhanceKey.epoch;
    if (IsEnhanceKeySizeValid(enhanceKey.key.size)) {
        enhanceKeyIdl.key.assign(enhanceKey.key.data, enhanceKey.key.data + enhanceKey.key.size);
    }
    return enhanceKeyIdl;
}

bool ConvertSecCompEnhanceKey(const SecCompEnhanceKeyIdl& enhanceKeyIdl, SecCompEnhanceKey& enhanceKey)
{
    ClearSecCompEnhanceKey(enhanceKey);
    if (!IsEnhanceKeySizeValid(enhanceKeyIdl.key.size())) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Enhance key size %{public}zu is invalid.", enhanceKeyIdl.key.size());
        return false;
    }
    enhanceKey.epoch = enhanceKeyIdl.epoch;
    enhanceKey.key.size = static_cast<uint32_t>(enhanceKeyIdl.key.size());
    if (memcpy_s(enhanceKey.key.data, MAX_HMAC_SIZE, enhanceKeyIdl.key.data(), enhanceKeyIdl.key.size()) != EOK) {
        ClearSecCompEnhanceKey(enhanceKey);
        LOGE(ATM_DOMAIN, ATM_TAG, "Copy enhance key failed.");
        return false;
    }
    return true;
}
#endif

CliInfoIdl ConvertCliInfo(const CliInfo& info)
{
    return {
        .cliName = info.cliName,
        .subCliName = info.subCliName,
    };
}

CliInitInfoIdl ConvertCliInitInfo(const CliInitInfo& info)
{
    return {
        .hostTokenId = info.hostTokenId,
        .challenge = info.challenge,
        .cliInfo = ConvertCliInfo(info.cliInfo),
    };
}

PermissionDecisionStatus ConvertPermissionDecisionStatus(PermissionDecisionStatusIdl status)
{
    return static_cast<PermissionDecisionStatus>(status);
}

CliPermissionsResult ConvertCliPermissionsResult(const CliPermissionsResultIdl& resultIdl)
{
    CliPermissionsResult result;
    result.permList.reserve(resultIdl.permList.size());
    for (const auto& permResultIdl : resultIdl.permList) {
        CliCommandPermissionResult permResult;
        permResult.requiredCliPermissions.reserve(permResultIdl.requiredCliPermissions.size());
        for (const auto& cliPermDetailIdl : permResultIdl.requiredCliPermissions) {
            permResult.requiredCliPermissions.emplace_back(CliPermissionDetail {
                .requiredCliPermission = cliPermDetailIdl.requiredCliPermission,
                .cliPermissionStatus = ConvertPermissionDecisionStatus(cliPermDetailIdl.cliPermissionStatus),
                .usedPermissions = cliPermDetailIdl.usedPermissions,
            });
        }
        result.permList.emplace_back(std::move(permResult));
    }
    return result;
}

PermissionDialogResult ConvertPermissionDialogResult(const PermissionDialogResultIdl& resultIdl)
{
    PermissionDialogResult result;
    result.detailList.reserve(resultIdl.detailList.size());
    for (const auto& detailIdl : resultIdl.detailList) {
        PermissionDialogDetail detail;
        detail.needPermissionDialog = detailIdl.needPermissionDialog;
        detail.permissionNameList = detailIdl.permissionNameList;
        detail.authResult = detailIdl.authResult;
        detail.statusList.reserve(detailIdl.statusList.size());
        for (const auto& statusIdl : detailIdl.statusList) {
            detail.statusList.emplace_back(ConvertPermissionDecisionStatus(statusIdl));
        }
        result.detailList.emplace_back(std::move(detail));
    }
    return result;
}

CliAuthInfoIdl ConvertCliAuthInfo(const CliAuthInfo& info)
{
    CliAuthInfoIdl authInfoIdl;
    authInfoIdl.cliInfo = ConvertCliInfo(info.cliInfo);
    authInfoIdl.permissionNames = info.permissionNames;
    authInfoIdl.authorizationResults.assign(info.authorizationResults.begin(), info.authorizationResults.end());
    return authInfoIdl;
}

ToolAuthResult ConvertToolAuthResult(const ToolAuthResultIdl& resultIdl)
{
    ToolAuthResult result;
    result.authResults = resultIdl.authResults;
    return result;
}

PermissionResultType ConvertPermissionResultType(PermissionResultTypeIdl status)
{
    return static_cast<PermissionResultType>(status);
}

PermissionStatusDetail ConvertPermissionStatusDetail(const PermissionStatusDetailIdl& resultIdl)
{
    PermissionStatusDetail result;
    result.permissionName = resultIdl.permissionName;
    result.grantStatus = resultIdl.grantStatus;
    result.grantFlag = resultIdl.grantFlag;
    result.resultType = ConvertPermissionResultType(resultIdl.resultType);
    return result;
}
#ifdef SPM_DATA_ENABLE
ReservedTypeIdl ConvertReservedType(ReservedType reserved)
{
    return static_cast<ReservedTypeIdl>(reserved);
}

ReservedType ConvertReservedType(ReservedTypeIdl reserved)
{
    return static_cast<ReservedType>(reserved);
}
#endif
} // namespace

#if defined(SECURITY_COMPONENT_ENHANCE_ENABLE) && defined(ACCESSTOKEN_MANAGER_CLIENT_TEST_ENABLE)
bool TestClientIsEnhanceKeySizeValid(size_t size)
{
    return IsEnhanceKeySizeValid(size);
}

void TestClientClearSecCompEnhanceKey(SecCompEnhanceKey& enhanceKey)
{
    ClearSecCompEnhanceKey(enhanceKey);
}

SecCompEnhanceKeyIdl TestClientConvertSecCompEnhanceKeyToIdl(const SecCompEnhanceKey& enhanceKey)
{
    return ConvertSecCompEnhanceKey(enhanceKey);
}

bool TestClientConvertSecCompEnhanceKeyFromIdl(const SecCompEnhanceKeyIdl& enhanceKeyIdl,
    SecCompEnhanceKey& enhanceKey)
{
    return ConvertSecCompEnhanceKey(enhanceKeyIdl, enhanceKey);
}
#endif

AccessTokenManagerClient& AccessTokenManagerClient::GetInstance()
{
    static AccessTokenManagerClient* instance = nullptr;
    if (instance == nullptr) {
        std::lock_guard<std::recursive_mutex> lock(g_instanceMutex);
        if (instance == nullptr) {
            AccessTokenManagerClient* tmp = new (std::nothrow) AccessTokenManagerClient();
            instance = std::move(tmp);
        }
    }
    return *instance;
}

AccessTokenManagerClient::AccessTokenManagerClient()
{}

AccessTokenManagerClient::~AccessTokenManagerClient()
{
    LOGE(ATM_DOMAIN, ATM_TAG, "~AccessTokenManagerClient");
    std::lock_guard<std::mutex> lock(proxyMutex_);
    ReleaseProxy();
}

int32_t AccessTokenManagerClient::ConvertResult(int32_t ret)
{
    switch (ret) {
        case ERR_INVALID_DATA:
            ret = ERR_WRITE_PARCEL_FAILED;
            break;
        case ERR_DEAD_OBJECT:
        case ERR_SERVICE_DIED:
            OnRemoteDiedHandle();
            [[fallthrough]];
        case ERR_TRANSACTION_FAILED:
            ret = ERR_SERVICE_ABNORMAL;
            break;
        default:
            return ret;
    }
    return ret;
}

PermUsedTypeEnum AccessTokenManagerClient::GetPermissionUsedType(
    AccessTokenID tokenID, const std::string &permissionName)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return PermUsedTypeEnum::INVALID_USED_TYPE;
    }
    int32_t permUsedType;
    int32_t errCode = proxy->GetPermissionUsedType(tokenID, permissionName, permUsedType);
    if (errCode != RET_SUCCESS) {
        errCode = ConvertResult(errCode);
        LOGE(ATM_DOMAIN, ATM_TAG, "Request fail, result: %{public}d", errCode);
        return PermUsedTypeEnum::INVALID_USED_TYPE;
    }
    if ((permUsedType < static_cast<int32_t>(PermUsedTypeEnum::INVALID_USED_TYPE)) ||
        (permUsedType >= static_cast<int32_t>(PermUsedTypeEnum::PERM_USED_TYPE_BUTT))) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Invalid permUsedType %{public}d.", permUsedType);
        return PermUsedTypeEnum::INVALID_USED_TYPE;
    }
    PermUsedTypeEnum result = static_cast<PermUsedTypeEnum>(permUsedType);
    return result;
}

int AccessTokenManagerClient::VerifyAccessToken(AccessTokenID tokenID, const std::string& permissionName)
{
    auto proxy = GetProxy();
    if (proxy != nullptr) {
        int32_t state = PERMISSION_DENIED;
        int32_t errCode = proxy->VerifyAccessToken(tokenID, permissionName, state);
        if (errCode != RET_SUCCESS) {
            errCode = ConvertResult(errCode);
            LOGE(ATM_DOMAIN, ATM_TAG, "Request fail, result: %{public}d", errCode);
            return PERMISSION_DENIED;
        }
        return state;
    }
    char value[VALUE_MAX_LEN] = {0};
    int32_t ret = GetParameter(ACCESS_TOKEN_SERVICE_INIT_KEY, "", value, VALUE_MAX_LEN - 1);
    if ((ret < 0) || (static_cast<uint64_t>(std::atoll(value)) != 0)) {
        LOGE(ATM_DOMAIN, ATM_TAG, "At service has been started, ret=%{public}d.", ret);
        return PERMISSION_DENIED;
    }
    AccessTokenIDInner* idInner = reinterpret_cast<AccessTokenIDInner*>(&tokenID);
    if (static_cast<ATokenTypeEnum>(idInner->type) == TOKEN_NATIVE) {
        LOGI(ATM_DOMAIN, ATM_TAG, "At service has not been started.");
        return PERMISSION_GRANTED;
    }
    LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
    return PERMISSION_DENIED;
}

int AccessTokenManagerClient::VerifyAccessToken(AccessTokenID tokenID,
    const std::vector<std::string>& permissionList, std::vector<int32_t>& permStateList)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }
    int32_t errCode = proxy->VerifyAccessToken(tokenID, permissionList, permStateList);
    if (errCode != RET_SUCCESS) {
        errCode = ConvertResult(errCode);
        LOGE(ATM_DOMAIN, ATM_TAG, "Request fail, result: %{public}d", errCode);
    }
    return errCode;
}

int AccessTokenManagerClient::GetDefPermission(
    const std::string& permissionName, PermissionDef& permissionDefResult)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }
    PermissionDefParcel permissionDefParcel;
    int result = proxy->GetDefPermission(permissionName, permissionDefParcel);
    permissionDefResult = permissionDefParcel.permissionDef;
    if (result != RET_SUCCESS) {
        result = ConvertResult(result);
        LOGE(ATM_DOMAIN, ATM_TAG, "Request fail, result: %{public}d", result);
    }
    return result;
}

int AccessTokenManagerClient::GetReqPermissions(
    AccessTokenID tokenID, std::vector<PermissionStateFull>& reqPermList, PermissionGrantType filter)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }
    std::vector<PermissionStatusParcel> parcelList;
    int result = proxy->GetReqPermissions(tokenID, parcelList, static_cast<PermissionGrantTypeIdl>(filter));
    if (result != RET_SUCCESS) {
        result = ConvertResult(result);
        LOGE(ATM_DOMAIN, ATM_TAG, "Request fail, result: %{public}d", result);
        return result;
    }

    uint32_t reqPermSize = parcelList.size();
    if (reqPermSize > MAX_PERMISSION_SIZE) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Size(%{public}u) is oversize.", reqPermSize);
        return ERR_OVERSIZE;
    }

    for (const auto& permParcel : parcelList) {
        PermissionStateFull perm;
        perm.permissionName = permParcel.permState.permissionName;
        perm.isGeneral = true;
        perm.resDeviceID.emplace_back("PHONE-001");
        perm.grantStatus.emplace_back(permParcel.permState.grantStatus);
        perm.grantFlags.emplace_back(permParcel.permState.grantFlag);
        reqPermList.emplace_back(perm);
    }
    return result;
}

int AccessTokenManagerClient::GetPermissionFlag(
    AccessTokenID tokenID, const std::string& permissionName, uint32_t& flag)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }
    int32_t result = proxy->GetPermissionFlag(tokenID, permissionName, flag);
    if (result != RET_SUCCESS) {
        result = ConvertResult(result);
    }
    return result;
}

int32_t AccessTokenManagerClient::GetSelfPermissionStatus(const std::string& permissionName, PermissionOper& status)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        status = INVALID_OPER;
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }
    int32_t retStatus = INVALID_OPER;
    int32_t result = proxy->GetSelfPermissionStatus(permissionName, retStatus);
    if (result != RET_SUCCESS) {
        result = ConvertResult(result);
    }
    status = static_cast<PermissionOper>(retStatus);
    LOGI(ATM_DOMAIN, ATM_TAG, "Result is %{public}d, status is %{public}d.", result, retStatus);
    return result;
}

PermissionOper AccessTokenManagerClient::GetSelfPermissionsState(std::vector<PermissionListState>& permList,
    PermissionGrantInfo& info)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return INVALID_OPER;
    }

    size_t len = permList.size();
    if (len == 0) {
        LOGD(ATM_DOMAIN, ATM_TAG, "Len is zero.");
        return PASS_OPER;
    }

    std::vector<PermissionListStateParcel> parcelList;

    for (const auto& perm : permList) {
        PermissionListStateParcel permParcel;
        permParcel.permsState = perm;
        parcelList.emplace_back(permParcel);
    }
    PermissionGrantInfoParcel infoParcel;
    int32_t permOper;
    int32_t errCode = proxy->GetSelfPermissionsState(parcelList, infoParcel, permOper);
    if (errCode != RET_SUCCESS) {
        errCode = ConvertResult(errCode);
        LOGE(ATM_DOMAIN, ATM_TAG, "Request fail, result: %{public}d", errCode);
        return INVALID_OPER;
    }

    size_t size = parcelList.size();
    if (size != len) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Size(%{public}zu) from server is not equal inputSize(%{public}zu)!",
            size, len);
        return INVALID_OPER;
    }
    if (size > MAX_PERMISSION_SIZE) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Size(%{public}zu) is oversize.", size);
        for (auto& perm: permList) {
            perm.state = INVALID_OPER;
            perm.errorReason = PERM_INVALID;
        }
        return INVALID_OPER;
    }

    for (uint32_t i = 0; i < len; i++) {
        PermissionListState perm = parcelList[i].permsState;
        permList[i].state = perm.state;
        permList[i].errorReason = perm.errorReason;
    }

    info = infoParcel.info;
    return static_cast<PermissionOper>(permOper);
}

int32_t AccessTokenManagerClient::GetPermissionsStatus(
    AccessTokenID tokenID, std::vector<PermissionListState>& permList)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }

    size_t len = permList.size();
    if (len == 0) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Len is zero.");
        return AccessTokenError::ERR_PARAM_INVALID;
    }

    std::vector<PermissionListStateParcel> parcelList;

    for (const auto& perm : permList) {
        PermissionListStateParcel permParcel;
        permParcel.permsState = perm;
        parcelList.emplace_back(permParcel);
    }
    int32_t result = proxy->GetPermissionsStatus(tokenID, parcelList);
    if (result != RET_SUCCESS) {
        result = ConvertResult(result);
        LOGE(ATM_DOMAIN, ATM_TAG, "Request fail, result: %{public}d", result);
        return result;
    }

    size_t size = parcelList.size();
    if (size != len) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Size(%{public}zu) from server is not equal inputSize(%{public}zu)!",
            size, len);
        return ERR_SIZE_NOT_EQUAL;
    }

    for (uint32_t i = 0; i < len; i++) {
        PermissionListState perm = parcelList[i].permsState;
        permList[i].state = perm.state;
    }

    return result;
}

int AccessTokenManagerClient::GrantPermission(
    AccessTokenID tokenID, const std::string& permissionName, uint32_t flag, UpdatePermissionFlag updateFlag)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }
    int32_t result = proxy->GrantPermission(tokenID, permissionName, flag, updateFlag);
    if (result != RET_SUCCESS) {
        result = ConvertResult(result);
    }
    LOGI(ATM_DOMAIN, ATM_TAG, "Result is %{public}d.", result);
    return result;
}

int AccessTokenManagerClient::RevokePermission(
    AccessTokenID tokenID, const std::string& permissionName, uint32_t flag,
    UpdatePermissionFlag updateFlag, bool killProcess)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }
    int32_t result = proxy->RevokePermission(tokenID, permissionName, flag, updateFlag, killProcess);
    if (result != RET_SUCCESS) {
        result = ConvertResult(result);
    }
    LOGI(ATM_DOMAIN, ATM_TAG, "Result is %{public}d.", result);
    return result;
}

int AccessTokenManagerClient::GrantPermissionForSpecifiedTime(
    AccessTokenID tokenID, const std::string& permissionName, uint32_t onceTime)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }
    int32_t result = proxy->GrantPermissionForSpecifiedTime(tokenID, permissionName, onceTime);
    if (result != RET_SUCCESS) {
        result = ConvertResult(result);
    }
    LOGI(ATM_DOMAIN, ATM_TAG, "Result is %{public}d.", result);
    return result;
}

int AccessTokenManagerClient::ClearUserGrantedPermissionState(AccessTokenID tokenID)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }
    int32_t result = proxy->ClearUserGrantedPermissionState(tokenID);
    if (result != RET_SUCCESS) {
        result = ConvertResult(result);
    }
    LOGI(ATM_DOMAIN, ATM_TAG, "Result is %{public}d.", result);
    return result;
}

int32_t AccessTokenManagerClient::ClearUserGrantedPermStateByBundle(const std::string& bundleName)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }
    int32_t result = proxy->ClearUserGrantedPermStateByBundle(bundleName);
    if (result != RET_SUCCESS) {
        result = ConvertResult(result);
    }
    LOGI(ATM_DOMAIN, ATM_TAG, "Result is %{public}d, bundleName is %{public}s.", result, bundleName.c_str());
    return result;
}

int32_t AccessTokenManagerClient::SetPermissionStatusWithPolicy(
    AccessTokenID tokenID, const std::vector<std::string>& permissionList, int32_t status, uint32_t flag)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }
    int32_t result = proxy->SetPermissionStatusWithPolicy(tokenID, permissionList, status, flag);
    if (result != RET_SUCCESS) {
        result = ConvertResult(result);
    }
    LOGI(ATM_DOMAIN, ATM_TAG, "Result is %{public}d.", result);
    return result;
}

int32_t AccessTokenManagerClient::SetPermissionRequestToggleStatus(const std::string& permissionName, uint32_t status,
    int32_t userID, int32_t subProfileId)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }
    int32_t result = proxy->SetPermissionRequestToggleStatus(permissionName, status, userID, subProfileId);
    if (result != RET_SUCCESS) {
        result = ConvertResult(result);
    }
    LOGI(ATM_DOMAIN, ATM_TAG, "Result is %{public}d.", result);
    return result;
}

int32_t AccessTokenManagerClient::GetPermissionRequestToggleStatus(const std::string& permissionName, uint32_t& status,
    int32_t userID, int32_t subProfileId)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }
    int32_t result = proxy->GetPermissionRequestToggleStatus(permissionName, status, userID, subProfileId);
    if (result != RET_SUCCESS) {
        result = ConvertResult(result);
    }
    LOGI(ATM_DOMAIN, ATM_TAG, "Result is %{public}d, status is %{public}d.", result, status);
    return result;
}

int32_t AccessTokenManagerClient::RequestAppPermOnSetting(AccessTokenID tokenID)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }
    int32_t result = proxy->RequestAppPermOnSetting(tokenID);
    if (result != RET_SUCCESS) {
        result = ConvertResult(result);
    }
    LOGI(ATM_DOMAIN, ATM_TAG, "Result is %{public}d.", result);
    return result;
}

int32_t AccessTokenManagerClient::CreatePermStateChangeCallback(
    const std::shared_ptr<PermStateChangeCallbackCustomize>& customizedCb, RegisterPermChangeType type,
    sptr<PermissionStateChangeCallback>& callback)
{
    std::lock_guard<std::mutex> lock(callbackMutex_);
    if (callbackMap_.size() == MAX_CALLBACK_MAP_SIZE) {
        LOGE(ATM_DOMAIN, ATM_TAG, "The maximum number of callback has been reached");
        return AccessTokenError::ERR_CALLBACKS_EXCEED_LIMITATION;
    }

    auto goalCallback = callbackMap_.find(customizedCb);
    if (goalCallback != callbackMap_.end()) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Already has the same callback");
        return AccessTokenError::ERR_CALLBACK_ALREADY_EXIST;
    } else {
        callback = new (std::nothrow) PermissionStateChangeCallback(customizedCb);
        if (!callback) {
            LOGE(ATM_DOMAIN, ATM_TAG, "Memory allocation for callback failed!");
            return AccessTokenError::ERR_SERVICE_ABNORMAL;
        }
        callbackMap_[customizedCb] = { callback, type };
    }
    return RET_SUCCESS;
}

int32_t AccessTokenManagerClient::RegisterPermStateChangeCallback(
    const std::shared_ptr<PermStateChangeCallbackCustomize>& customizedCb, RegisterPermChangeType type)
{
    if (customizedCb == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "CustomizedCb is nullptr");
        return AccessTokenError::ERR_PARAM_INVALID;
    }

    sptr<PermissionStateChangeCallback> callback = nullptr;
    int32_t result = CreatePermStateChangeCallback(customizedCb, type, callback);
    if (result != RET_SUCCESS) {
        return result;
    }
    auto removeCallback = [this, &customizedCb]() {
        std::lock_guard<std::mutex> lock(callbackMutex_);
        callbackMap_.erase(customizedCb);
    };
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        removeCallback();
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }

    PermStateChangeScopeParcel scopeParcel;
    customizedCb->GetScope(scopeParcel.scope);

    if (scopeParcel.scope.permList.size() > PERMS_LIST_SIZE_MAX) {
        LOGE(ATM_DOMAIN, ATM_TAG, "PermList scope oversize");
        removeCallback();
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    if (type == SYSTEM_REGISTER_TYPE) {
        if (scopeParcel.scope.tokenIDs.size() > TOKENIDS_LIST_SIZE_MAX) {
            LOGE(ATM_DOMAIN, ATM_TAG, "TokenIDs scope oversize");
            removeCallback();
            return AccessTokenError::ERR_PARAM_INVALID;
        }
        result = proxy->RegisterPermStateChangeCallback(scopeParcel, callback->AsObject());
    } else {
        if (scopeParcel.scope.tokenIDs.size() != 1) {
            LOGE(ATM_DOMAIN, ATM_TAG, "TokenIDs scope invalid");
            removeCallback();
            return AccessTokenError::ERR_PARAM_INVALID;
        }
        result = proxy->RegisterSelfPermStateChangeCallback(scopeParcel, callback->AsObject());
    }
    if (result != RET_SUCCESS) {
        removeCallback();
        result = ConvertResult(result);
    }
    LOGI(ATM_DOMAIN, ATM_TAG, "Result is %{public}d.", result);
    return result;
}

int32_t AccessTokenManagerClient::UnRegisterPermStateChangeCallback(
    const std::shared_ptr<PermStateChangeCallbackCustomize>& customizedCb, RegisterPermChangeType type)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }

    sptr<PermissionStateChangeCallback> callback;
    {
        std::lock_guard<std::mutex> lock(callbackMutex_);
        auto goalCallback = callbackMap_.find(customizedCb);
        if (goalCallback == callbackMap_.end()) {
            LOGE(ATM_DOMAIN, ATM_TAG, "GoalCallback already is not exist");
            return AccessTokenError::ERR_INTERFACE_NOT_USED_TOGETHER;
        }
        if (goalCallback->second.callback == nullptr) {
            LOGE(ATM_DOMAIN, ATM_TAG, "GoalCallback is null");
            return AccessTokenError::ERR_INTERFACE_NOT_USED_TOGETHER;
        }
        callback = goalCallback->second.callback;
    }
    int32_t result;
    if (type == SYSTEM_REGISTER_TYPE) {
        result = proxy->UnRegisterPermStateChangeCallback(callback->AsObject());
    } else {
        result = proxy->UnRegisterSelfPermStateChangeCallback(callback->AsObject());
    }
    if (result == RET_SUCCESS) {
        std::lock_guard<std::mutex> lock(callbackMutex_);
        auto goalCallback = callbackMap_.find(customizedCb);
        if (goalCallback != callbackMap_.end() && goalCallback->second.callback == callback) {
            callbackMap_.erase(goalCallback);
        }
    }
    if (result != RET_SUCCESS) {
        result = ConvertResult(result);
    }
    LOGI(ATM_DOMAIN, ATM_TAG, "Result is %{public}d.", result);
    return result;
}

AccessTokenIDEx AccessTokenManagerClient::AllocHapToken(const HapInfoParams& info, const HapPolicy& policy)
{
    AccessTokenIDEx tokenIdEx = { 0 };
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return tokenIdEx;
    }
    HapInfoParcel hapInfoParcel;
    HapPolicyParcel hapPolicyParcel;
    hapInfoParcel.hapInfoParameter = info;
    hapPolicyParcel.hapPolicy = policy;

    uint64_t fullTokenId;
    int32_t errCode = proxy->AllocHapToken(hapInfoParcel, hapPolicyParcel, fullTokenId);
    if (errCode != RET_SUCCESS) {
        errCode = ConvertResult(errCode);
        LOGE(ATM_DOMAIN, ATM_TAG, "Request fail, result: %{public}d", errCode);
        return tokenIdEx;
    }
    tokenIdEx.tokenIDEx = fullTokenId;
    LOGI(ATM_DOMAIN, ATM_TAG, "Result tokenId is %{public}llu.", tokenIdEx.tokenIDEx);
    return tokenIdEx;
}

int32_t AccessTokenManagerClient::InitHapToken(const HapInfoParams& info, HapPolicy& policy,
    AccessTokenIDEx& fullTokenId, HapInfoCheckResult& result)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }
    HapInfoParcel hapInfoParcel;
    HapPolicyParcel hapPolicyParcel;
    hapInfoParcel.hapInfoParameter = info;
    hapPolicyParcel.hapPolicy = policy;

    HapInfoCheckResultIdl resultInfoIdl;
    uint64_t fullToken = 0;
    int32_t res = proxy->InitHapToken(hapInfoParcel, hapPolicyParcel, fullToken, resultInfoIdl);
    if ((fullToken == 0) && (res == RET_SUCCESS) && (resultInfoIdl.realResult != RET_SUCCESS)) {
        res = AccessTokenError::ERR_PERM_REQUEST_CFG_FAILED;
        PermissionInfoCheckResult permCheckResult;
        permCheckResult.permissionName = resultInfoIdl.permissionName;
        int32_t rule = static_cast<int32_t>(resultInfoIdl.rule);
        permCheckResult.rule = static_cast<PermissionRulesEnum>(rule);
        result.permCheckResult = permCheckResult;
    }
    fullTokenId.tokenIDEx = fullToken;
    if (res != RET_SUCCESS) {
        res = ConvertResult(res);
    }
    LOGI(ATM_DOMAIN, ATM_TAG, "Result is %{public}d, id is %{public}llu.", res, fullTokenId.tokenIDEx);
    return res;
}

int AccessTokenManagerClient::DeleteToken(AccessTokenID tokenID, bool isTokenReserved)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }
    int32_t result = proxy->DeleteToken(tokenID, isTokenReserved);
    if (result != RET_SUCCESS) {
        result = ConvertResult(result);
    }
    LOGI(ATM_DOMAIN, ATM_TAG, "Result is %{public}d, id is %{public}u.", result, tokenID);
    return result;
}

int32_t AccessTokenManagerClient::DeleteToolTokenByPid(int32_t pid)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }
    int32_t result = proxy->DeleteToolTokenByPid(pid);
    if (result != RET_SUCCESS) {
        result = ConvertResult(result);
    }
    LOGI(ATM_DOMAIN, ATM_TAG, "Result is %{public}d, claw pid is %{public}d.", result, pid);
    return result;
}

#ifdef SPM_DATA_ENABLE
int32_t AccessTokenManagerClient::DeleteIdentity(
    AccessTokenID tokenID, const std::string& bundleName, ReservedType type)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }
    int32_t result = proxy->DeleteIdentity(tokenID, bundleName, static_cast<ReservedTypeIdl>(type));
    if (result != RET_SUCCESS) {
        result = ConvertResult(result);
    }
    LOGI(ATM_DOMAIN, ATM_TAG, "Result is %{public}d, id is %{public}u.", result, tokenID);
    return result;
}
namespace {
void TransferHapBaseInfoToIdl(const HapBaseInfo& info, HapBaseInfoIdl& infoIdl)
{
    infoIdl.userID = info.userID;
    infoIdl.bundleName = info.bundleName;
    infoIdl.instIndex = info.instIndex;
}

void TransferBundlePolicyToIdl(const BundlePolicy& policy, BundlePolicyIdl& policyIdl)
{
    for (const auto& preInfo : policy.preAuthorizationInfo) {
        PreAuthorizationInfoIdl preInfoIdl;
        preInfoIdl.permissionName = preInfo.permissionName;
        preInfoIdl.userCancelable = preInfo.userCancelable;
        policyIdl.preAuthorizationInfo.emplace_back(preInfoIdl);
    }
    policyIdl.dlpType = static_cast<DlpTypeIdl>(policy.dlpType);
    policyIdl.isDebugGrant = policy.isDebugGrant;
}
}

int32_t AccessTokenManagerClient::CheckHapSignInfo(const BundleHapList& list, uint32_t flag, int32_t& sessionId,
    std::vector<TrustedBundleInfo>& bundleInfo, HapVerifyResultInfo& resultInfo)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }
    auto anonyStub = GetAnonyStub();
    if (anonyStub == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "anonyStub is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }
    BundleHapListIdl listIdl;
    listIdl.hapPaths = list.hapPaths;
    listIdl.isPreInstalled = list.isPreInstalled;
    listIdl.userIdForEnterpriseSign = list.userIdForEnterpriseSign;

    CheckHapSignResultRawdata resultRawData;
    int32_t res = proxy->CheckHapSignInfo(listIdl, anonyStub->AsObject(), flag, resultRawData);
    if (res != RET_SUCCESS) {
        res = ConvertResult(res);
        LOGE(ATM_DOMAIN, ATM_TAG, "Failed, err=%{public}d, flag=%{public}u.", res, flag);
        return res;
    }

    if (!CheckHapSignResultRawdataHelper::ReadFromRawData(
        resultRawData, res, sessionId, bundleInfo, resultInfo)) {
        LOGE(ATM_DOMAIN, ATM_TAG, "ReadFromRawData failed.");
        bundleInfo.clear();
        return AccessTokenError::ERR_READ_PARCEL_FAILED;
    }

    LOGI(ATM_DOMAIN, ATM_TAG, "Result %{public}d, sessionId %{public}d", res, sessionId);
    return res;
}

int32_t AccessTokenManagerClient::CheckHapPermissionInfo(int32_t sessionId, InstallTypeEnum type,
    MultipleMode mode, HapInfoCheckResult& result)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }

    HapInfoCheckResultIdl resultInfoIdl;
    int32_t res = proxy->CheckHapPermissionInfo(sessionId, static_cast<InstallTypeEnumIdl>(type),
        static_cast<MultipleModeEnumIdl>(mode), resultInfoIdl);
    if (res != RET_SUCCESS) {
        res = ConvertResult(res);
        LOGE(ATM_DOMAIN, ATM_TAG, "Failed, err=%{public}d.", res);
        return res;
    }

    res = resultInfoIdl.realResult;
    if (res != RET_SUCCESS) {
        PermissionInfoCheckResult permCheckResult;
        permCheckResult.permissionName = resultInfoIdl.permissionName;
        int32_t rule = static_cast<int32_t>(resultInfoIdl.rule);
        permCheckResult.rule = static_cast<PermissionRulesEnum>(rule);
        result.permCheckResult = permCheckResult;
    }

    LOGI(ATM_DOMAIN, ATM_TAG, "Result %{public}d", res);
    return res;
}

int32_t AccessTokenManagerClient::PrepareHapIdentity(int32_t& sessionId, const HapBaseInfo& info,
    const BundlePolicy& policy, Identity& identity)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }
    auto anonyStub = GetAnonyStub();
    if (anonyStub == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "anonyStub is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }

    HapBaseInfoIdl infoIdl;
    TransferHapBaseInfoToIdl(info, infoIdl);
    BundlePolicyIdl policyIdl;
    TransferBundlePolicyToIdl(policy, policyIdl);

    IdentityIdl identityIdl;
    identityIdl.uid = identity.uid;
#ifndef ACCESS_TOKEN_ENABLE_SHAREDUID
    identityIdl.appUid = identity.uid;
#else
    identityIdl.appUid = identity.appUid;
#endif
    identityIdl.tokenId = identity.tokenId;
    int32_t res = proxy->PrepareHapIdentity(sessionId, infoIdl, policyIdl, anonyStub->AsObject(), identityIdl);
    if (res != RET_SUCCESS) {
        res = ConvertResult(res);
        LOGE(ATM_DOMAIN, ATM_TAG, "Failed, err=%{public}d.", res);
        return res;
    }
    identity.uid = identityIdl.uid;
    identity.appUid = identityIdl.appUid;
    identity.tokenId = identityIdl.tokenId;

    LOGI(ATM_DOMAIN, ATM_TAG, "Result=%{public}d, sessionId=%{public}d, appUid=%{public}d, "
        "fulltokenId=%{public}" PRIu64 ", tokenId=%{public}u",
        res, sessionId, identity.appUid, identity.tokenId, static_cast<uint32_t>(identity.tokenId));
    return res;
}

int32_t AccessTokenManagerClient::UpdateHapPolicy(
    int32_t sessionId, AccessTokenIDEx& tokenIdEx, const BundlePolicy& policy, int32_t& uid)
{
    int32_t dummyUid = uid;
    return UpdateHapPolicy(sessionId, tokenIdEx, policy, uid, dummyUid);
}

int32_t AccessTokenManagerClient::UpdateHapPolicy(
    int32_t sessionId, AccessTokenIDEx& tokenIdEx, const BundlePolicy& policy,
    int32_t& appUid, int32_t& uid)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }

    BundlePolicyIdl policyIdl;
    TransferBundlePolicyToIdl(policy, policyIdl);

    uint64_t tokenIdExVal = tokenIdEx.tokenIDEx;
    int32_t res = proxy->UpdateHapPolicy(sessionId, tokenIdExVal, policyIdl, appUid, uid);
    if (res != RET_SUCCESS) {
        res = ConvertResult(res);
        LOGE(ATM_DOMAIN, ATM_TAG, "Failed, err=%{public}d.", res);
        return res;
    }
    tokenIdEx.tokenIDEx = tokenIdExVal;

    LOGI(ATM_DOMAIN, ATM_TAG, "Result=%{public}d, uid=%{public}d, fullTokenId=%{public}" PRIu64,
        res, uid, static_cast<uint64_t>(tokenIdEx.tokenIDEx));
    return res;
}

int32_t AccessTokenManagerClient::FinishInstall(int32_t sessionId, bool isPersistent,
    const std::map<std::string, std::string>& modulePathMap)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }

    int32_t res = proxy->FinishInstall(sessionId, isPersistent, modulePathMap);
    if (res != RET_SUCCESS) {
        res = ConvertResult(res);
        LOGE(ATM_DOMAIN, ATM_TAG, "Failed, err=%{public}d.", res);
        return res;
    }

    LOGI(ATM_DOMAIN, ATM_TAG, "Result=%{public}d", res);
    return res;
}

int32_t AccessTokenManagerClient::GetCacheSignInfoBySessionId(int32_t sessionId, uint32_t flag,
    std::vector<TrustedBundleInfo>& bundleInfo)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }

    BundleInfosRawdata bundleInfosRawdata;
    int32_t res = proxy->GetCacheSignInfoBySessionId(sessionId, flag, bundleInfosRawdata);
    if (res != RET_SUCCESS) {
        res = ConvertResult(res);
        LOGE(ATM_DOMAIN, ATM_TAG, "Failed, err=%{public}d.", res);
        return res;
    }
    if (!BundleInfosRawdataHelper::ReadFromRawData(bundleInfosRawdata, bundleInfo)) {
        LOGE(ATM_DOMAIN, ATM_TAG, "ReadFromRawData failed.");
        bundleInfo.clear();
        return AccessTokenError::ERR_READ_PARCEL_FAILED;
    }

    LOGI(ATM_DOMAIN, ATM_TAG, "Result=%{public}d", res);
    return res;
}

int32_t AccessTokenManagerClient::GetHapSignInfo(const std::string& bundleName, uint32_t flag,
    MultipleMode mode, std::vector<TrustedBundleInfo>& bundleInfo)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }

    BundleInfosRawdata bundleInfosRawdata;
    int32_t res = proxy->GetHapSignInfo(bundleName, flag, static_cast<int32_t>(mode), bundleInfosRawdata);
    if (res != RET_SUCCESS) {
        res = ConvertResult(res);
        LOGE(ATM_DOMAIN, ATM_TAG, "Failed, err=%{public}d.", res);
        return res;
    }
    if (!BundleInfosRawdataHelper::ReadFromRawData(bundleInfosRawdata, bundleInfo)) {
        LOGE(ATM_DOMAIN, ATM_TAG, "ReadFromRawData failed.");
        bundleInfo.clear();
        return AccessTokenError::ERR_READ_PARCEL_FAILED;
    }

    LOGI(ATM_DOMAIN, ATM_TAG, "Result=%{public}d", res);
    return res;
}

int32_t AccessTokenManagerClient::GetCachePolicyBySessionId(int32_t sessionId, const std::string& bundleName,
    BundlePolicyInfo& bundlePolicyInfo)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }

    BundlePolicyInfoIdl bundlePolicyInfoIdl;
    int32_t res = proxy->GetCachePolicyBySessionId(sessionId, bundleName, bundlePolicyInfoIdl);
    if (res != RET_SUCCESS) {
        res = ConvertResult(res);
        LOGE(ATM_DOMAIN, ATM_TAG, "Failed, err=%{public}d.", res);
        return res;
    }
    bundlePolicyInfo.reqPermissions = bundlePolicyInfoIdl.reqPermissions;
    LOGI(ATM_DOMAIN, ATM_TAG, "Result=%{public}d", res);
    return res;
}

sptr<ProxyDeathCallBack> AccessTokenManagerClient::GetAnonyStub()
{
    std::lock_guard<std::mutex> lock(stubMutex_);
    if (anonyStub_ == nullptr) {
        anonyStub_ = sptr<ProxyDeathCallBackStub>::MakeSptr();
    }
    return anonyStub_;
}

int32_t AccessTokenManagerClient::GetHapIdentity(const HapBaseInfo& info, Identity& identity)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }
    HapBaseInfoParcel infoParcel;
    infoParcel.hapBaseInfo = info;
    IdentityIdl identityIdl;
    int32_t errCode = proxy->GetHapIdentity(infoParcel, identityIdl);
    if (errCode != RET_SUCCESS) {
        errCode = ConvertResult(errCode);
        LOGE(ATM_DOMAIN, ATM_TAG, "Request fail, result: %{public}d", errCode);
        return errCode;
    }
    identity.uid = identityIdl.uid;
    identity.appUid = identityIdl.appUid;
    identity.tokenId = identityIdl.tokenId;
    return RET_SUCCESS;
}

int32_t AccessTokenManagerClient::GetHapBaseInfoByUid(int32_t appUid, HapBaseInfo& info)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }
    HapBaseInfoParcel infoParcel;
    int32_t errCode = proxy->GetHapBaseInfoByUid(appUid, infoParcel);
    if (errCode != RET_SUCCESS) {
        errCode = ConvertResult(errCode);
        LOGE(ATM_DOMAIN, ATM_TAG, "Request fail, result: %{public}d", errCode);
        return errCode;
    }
    info = infoParcel.hapBaseInfo;
    return RET_SUCCESS;
}

int32_t AccessTokenManagerClient::MigrateInstalledBundles(const std::vector<MigratedInfo>& migratedInfoList,
    std::vector<BundleMigrateResult>& results)
{
    results.clear();
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }

    std::vector<MigratedInfoIdl> migratedInfoIdlList;
    for (const auto& migratedInfo : migratedInfoList) {
        MigratedInfoIdl migratedInfoIdl;
        migratedInfoIdl.bundleName = migratedInfo.bundleName;
        migratedInfoIdl.pathList.hapPaths = migratedInfo.pathList.hapPaths;
        migratedInfoIdl.pathList.isPreInstalled = migratedInfo.pathList.isPreInstalled;
        migratedInfoIdl.mode = static_cast<MultipleModeEnumIdl>(migratedInfo.mode);
        for (const auto& hapBaseInfo : migratedInfo.hapBaseInfoList) {
            HapBaseInfoIdl hapBaseInfoIdl;
            hapBaseInfoIdl.userID = hapBaseInfo.userID;
            hapBaseInfoIdl.bundleName = hapBaseInfo.bundleName;
            hapBaseInfoIdl.instIndex = hapBaseInfo.instIndex;
            migratedInfoIdl.hapBaseInfoList.emplace_back(hapBaseInfoIdl);
        }
        migratedInfoIdl.uidList = migratedInfo.uidList;
        for (const auto& reserved : migratedInfo.reservedTypeList) {
            migratedInfoIdl.reservedTypeList.emplace_back(ConvertReservedType(reserved));
        }
        migratedInfoIdlList.emplace_back(migratedInfoIdl);
    }

    std::vector<BundleMigrateResultIdl> resultsIdl;
    int32_t result = proxy->MigrateInstalledBundles(migratedInfoIdlList, resultsIdl);
    if (result != RET_SUCCESS) {
        return ConvertResult(result);
    }

    results.reserve(resultsIdl.size());
    for (const auto& resultIdl : resultsIdl) {
        BundleMigrateResult resultItem;
        resultItem.errcode = resultIdl.errcode;
        resultItem.tokenIdList.reserve(resultIdl.tokenIdList.size());
        for (const auto tokenId : resultIdl.tokenIdList) {
            AccessTokenIDEx tidEx;
            tidEx.tokenIDEx = tokenId;
            resultItem.tokenIdList.emplace_back(tidEx);
        }
        resultItem.reservedTypeList.reserve(resultIdl.reservedTypeList.size());
        for (const auto& reserved : resultIdl.reservedTypeList) {
            resultItem.reservedTypeList.emplace_back(ConvertReservedType(reserved));
        }
        results.emplace_back(std::move(resultItem));
    }
    return RET_SUCCESS;
}

int32_t AccessTokenManagerClient::FinishMigration()
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }

    int32_t result = proxy->FinishMigration();
    if (result != RET_SUCCESS) {
        result = ConvertResult(result);
    }
    return result;
}

int32_t AccessTokenManagerClient::CheckMigratedUidSet(
    const std::set<int32_t>& totalAppUids, std::set<int32_t>& unreceivedAppUids)
{
    if (totalAppUids.size() > MAX_MIGRATED_UID_SET_SIZE) {
        LOGE(ATM_DOMAIN, ATM_TAG, "totalAppUids size %{public}zu is invalid.", totalAppUids.size());
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    unreceivedAppUids.clear();
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }

    int32_t result = proxy->CheckMigratedUidSet(totalAppUids, unreceivedAppUids);
    if (result != RET_SUCCESS) {
        return ConvertResult(result);
    }
    return RET_SUCCESS;
}

int32_t AccessTokenManagerClient::IsMigrationDone(bool& isDone)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }

    int32_t result = proxy->IsMigrationDone(isDone);
    if (result != RET_SUCCESS) {
        return ConvertResult(result);
    }
    return RET_SUCCESS;
}
#endif

ATokenTypeEnum AccessTokenManagerClient::GetTokenType(AccessTokenID tokenID)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return TOKEN_INVALID;
    }
    int32_t tokenType = static_cast<int32_t>(TOKEN_INVALID);
    int32_t result = proxy->GetTokenType(tokenID, tokenType);
    if (result != RET_SUCCESS) {
        result = ConvertResult(result);
        LOGE(ATM_DOMAIN, ATM_TAG, "Result is %{public}d.", result);
    }
    return static_cast<ATokenTypeEnum>(tokenType);
}

AccessTokenIDEx AccessTokenManagerClient::GetHapTokenID(
    int32_t userID, const std::string& bundleName, int32_t instIndex)
{
    AccessTokenIDEx result = {0};
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return result;
    }
    uint64_t fullTokenId;
    int32_t errCode = proxy->GetHapTokenID(userID, bundleName, instIndex, fullTokenId);
    if (errCode != RET_SUCCESS) {
        errCode = ConvertResult(errCode);
        LOGE(ATM_DOMAIN, ATM_TAG, "Request fail, result: %{public}d", errCode);
        return result;
    }
    result.tokenIDEx = fullTokenId;
    return result;
}

FullTokenID AccessTokenManagerClient::AllocLocalTokenID(
    const std::string& remoteDeviceID, AccessTokenID remoteTokenID)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return INVALID_TOKENID;
    }
    FullTokenID tokenId;
    int32_t errCode = proxy->AllocLocalTokenID(remoteDeviceID, remoteTokenID, tokenId);
    if (errCode != RET_SUCCESS) {
        errCode = ConvertResult(errCode);
        LOGE(ATM_DOMAIN, ATM_TAG, "Request fail, result: %{public}d", errCode);
        return INVALID_TOKENID;
    }
    LOGI(ATM_DOMAIN, ATM_TAG, "Result full tokenId is %{public}" PRIu64 ", tokenId is %{public}u",
        tokenId, static_cast<uint32_t>(tokenId));
    return tokenId;
}

int32_t AccessTokenManagerClient::UpdateHapToken(AccessTokenIDEx& tokenIdEx, const UpdateHapInfoParams& info,
    const HapPolicy& policy, HapInfoCheckResult& result)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }
    HapPolicyParcel hapPolicyParcel;
    hapPolicyParcel.hapPolicy = policy;
    UpdateHapInfoParamsIdl infoIdl;
    infoIdl.appIDDesc = info.appIDDesc;
    infoIdl.apiVersion = info.apiVersion;
    infoIdl.isSystemApp = info.isSystemApp;
    infoIdl.appDistributionType = info.appDistributionType;
    infoIdl.isAtomicService = info.isAtomicService;
    infoIdl.dataRefresh = info.dataRefresh;
    infoIdl.appProvisionType = info.appProvisionType;
    infoIdl.isSkillHap = info.isSkillHap;
    infoIdl.isSideloadApp = info.isSideloadApp;
    HapInfoCheckResultIdl resultInfoIdl;
    uint64_t fullTokenId = tokenIdEx.tokenIDEx;
    int32_t res = proxy->UpdateHapToken(fullTokenId, infoIdl, hapPolicyParcel, resultInfoIdl);
    tokenIdEx.tokenIDEx = fullTokenId;
    if (res == RET_SUCCESS && resultInfoIdl.realResult != RET_SUCCESS) {
        res = AccessTokenError::ERR_PERM_REQUEST_CFG_FAILED;
        PermissionInfoCheckResult permCheckResult;
        permCheckResult.permissionName = resultInfoIdl.permissionName;
        int32_t rule = static_cast<int32_t>(resultInfoIdl.rule);
        permCheckResult.rule = static_cast<PermissionRulesEnum>(rule);
        result.permCheckResult = permCheckResult;
    }
    if (res != RET_SUCCESS) {
        res = ConvertResult(res);
    }
    LOGI(ATM_DOMAIN, ATM_TAG, "Result is %{public}d.", res);
    return res;
}

int32_t AccessTokenManagerClient::GetTokenIDByUserID(
    int32_t userID, std::unordered_set<AccessTokenID>& tokenIdList, int32_t subProfileId)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }
    std::vector<uint32_t> tokenIds;
    auto result = proxy->GetTokenIDByUserID(userID, tokenIds, subProfileId);
    if (result != RET_SUCCESS) {
        result = ConvertResult(result);
        LOGI(ATM_DOMAIN, ATM_TAG, "Result from server (error=%{public}d).", result);
        return result;
    }
    std::copy(tokenIds.begin(), tokenIds.end(), std::inserter(tokenIdList, tokenIdList.begin()));
    return result;
}

int AccessTokenManagerClient::GetHapTokenInfo(AccessTokenID tokenID, HapTokenInfo& hapTokenInfoRes)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }
    HapTokenInfoParcel hapTokenInfoParcel;
    int res = proxy->GetHapTokenInfo(tokenID, hapTokenInfoParcel);
    if (res != RET_SUCCESS) {
        res = ConvertResult(res);
        LOGI(ATM_DOMAIN, ATM_TAG, "Result from server (error=%{public}d).", res);
        return res;
    }

    hapTokenInfoRes = hapTokenInfoParcel.hapTokenInfoParams;
    return res;
}

bool AccessTokenManagerClient::GetNativeTokenInfoFromSpm(
    AccessTokenID tokenID, NativeTokenInfo& nativeTokenInfoRes)
{
    // SpmDataNew/SpmGetEntry/SpmDataFree are reentrant (per-call fd, no shared state), so the
    // hot path runs lock-free. Once ENOTSUP is observed, the atomic flag makes later calls
    // fall back to IPC directly without touching SPM.
    if (!nativeTokenSpmSupport_.load(std::memory_order_acquire)) {
        return false;
    }
    SpmData *spmData = SpmDataNew(MAX_PERMISSION_BITMAP_WORDS * sizeof(uint32_t),
        DEFAULT_NATIVE_EXTENDED_PERMS, SPM_NAME_BUF_SIZE);
    if (spmData == nullptr) {
        LOGW(ATM_DOMAIN, ATM_TAG, "SpmDataNew failed, fallback to ipc.");
        return false;
    }
    int ret = SpmGetEntry(static_cast<uint32_t>(tokenID), spmData);
    if (ret == RET_SUCCESS) {
        uint16_t apl = spmData->apl;
        if (apl < static_cast<uint16_t>(APL_NORMAL) || apl > static_cast<uint16_t>(APL_SYSTEM_CORE)) {
            LOGW(ATM_DOMAIN, ATM_TAG, "SpmGetEntry returned invalid apl %{public}u, fallback to ipc.", apl);
            SpmDataFree(spmData);
            return false;
        }
        nativeTokenInfoRes.apl = static_cast<ATokenAplEnum>(apl);
        nativeTokenInfoRes.processName.assign(
            spmData->name.buf, strnlen(spmData->name.buf, spmData->name.bufSize));
        SpmDataFree(spmData);
        return true;
    }
    if (ret == ENOTSUP) {
        nativeTokenSpmSupport_.store(false, std::memory_order_release);
    }
    LOGD(ATM_DOMAIN, ATM_TAG, "SpmGetEntry failed (error=%{public}d), fallback to ipc.", ret);
    SpmDataFree(spmData);
    return false;
}

int AccessTokenManagerClient::GetNativeTokenInfo(AccessTokenID tokenID, NativeTokenInfo& nativeTokenInfoRes)
{
    if (GetNativeTokenInfoFromSpm(tokenID, nativeTokenInfoRes)) {
        return RET_SUCCESS;
    }

    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }
    NativeTokenInfoParcel nativeTokenInfoParcel;
    int res = proxy->GetNativeTokenInfo(tokenID, nativeTokenInfoParcel);
    if (res != RET_SUCCESS) {
        res = ConvertResult(res);
        LOGI(ATM_DOMAIN, ATM_TAG, "Result from server (error=%{public}d).", res);
        return res;
    }
    nativeTokenInfoRes = nativeTokenInfoParcel.nativeTokenInfoParams;
    return res;
}

#ifndef ATM_BUILD_VARIANT_USER_ENABLE
int32_t AccessTokenManagerClient::ReloadNativeTokenInfo()
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }
    int32_t res = proxy->ReloadNativeTokenInfo();
    if (res != RET_SUCCESS) {
        res = ConvertResult(res);
        LOGI(ATM_DOMAIN, ATM_TAG, "Result from server (error=%{public}d).", res);
        return res;
    }
    return res;
}
#endif

int AccessTokenManagerClient::GetHapTokenInfoExtension(AccessTokenID tokenID, HapTokenInfoExt& info)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }

    HapTokenInfoParcel hapTokenInfoParcel;
    int res = proxy->GetHapTokenInfoExtension(tokenID, hapTokenInfoParcel, info.appID);
    if (res != RET_SUCCESS) {
        res = ConvertResult(res);
        LOGI(ATM_DOMAIN, ATM_TAG, "Result from server (error=%{public}d).", res);
        return res;
    }
    info.baseInfo = hapTokenInfoParcel.hapTokenInfoParams;
    return res;
}

AccessTokenID AccessTokenManagerClient::GetNativeTokenId(const std::string& processName)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return INVALID_TOKENID;
    }
    uint32_t tokenID;
    ErrCode errCode = proxy->GetNativeTokenId(processName, tokenID);
    if (errCode != RET_SUCCESS) {
        errCode = ConvertResult(errCode);
        LOGE(ATM_DOMAIN, ATM_TAG, "Request fail, result: %{public}d", errCode);
        return INVALID_TOKENID;
    }
    return tokenID;
}

#ifdef TOKEN_SYNC_ENABLE
int AccessTokenManagerClient::GetHapTokenInfoFromRemote(AccessTokenID tokenID, HapTokenInfoForSync& hapSync)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }

    HapTokenInfoForSyncParcel hapSyncParcel;
    int res = proxy->GetHapTokenInfoFromRemote(tokenID, hapSyncParcel);
    if (res != RET_SUCCESS) {
        res = ConvertResult(res);
        LOGE(ATM_DOMAIN, ATM_TAG, "Request fail, result: %{public}d", res);
        return res;
    }
    hapSync = hapSyncParcel.hapTokenInfoForSyncParams;
    return res;
}

int AccessTokenManagerClient::SetRemoteHapTokenInfo(const std::string& deviceID, const HapTokenInfoForSync& hapSync)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }

    HapTokenInfoForSyncParcel hapSyncParcel;
    hapSyncParcel.hapTokenInfoForSyncParams = hapSync;

    int res = proxy->SetRemoteHapTokenInfo(deviceID, hapSyncParcel);
    if (res != RET_SUCCESS) {
        res = ConvertResult(res);
    }
    LOGI(ATM_DOMAIN, ATM_TAG, "Result is %{public}d.", res);
    return res;
}

int AccessTokenManagerClient::DeleteRemoteToken(const std::string& deviceID, AccessTokenID tokenID)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }

    int res = proxy->DeleteRemoteToken(deviceID, tokenID);
    if (res != RET_SUCCESS) {
        res = ConvertResult(res);
    }
    LOGI(ATM_DOMAIN, ATM_TAG, "Result is %{public}d.", res);
    return res;
}

AccessTokenID AccessTokenManagerClient::GetRemoteNativeTokenID(const std::string& deviceID, AccessTokenID tokenID)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return INVALID_TOKENID;
    }

    uint32_t tokenId;
    ErrCode errCode = proxy->GetRemoteNativeTokenID(deviceID, tokenID, tokenId);
    if (errCode != RET_SUCCESS) {
        errCode = ConvertResult(errCode);
        LOGE(ATM_DOMAIN, ATM_TAG, "Request fail, result: %{public}d", errCode);
        return INVALID_TOKENID;
    }
    LOGI(ATM_DOMAIN, ATM_TAG, "Result tokenId is %{public}u.", tokenId);
    return tokenId;
}

int AccessTokenManagerClient::DeleteRemoteDeviceTokens(const std::string& deviceID)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }

    int res = proxy->DeleteRemoteDeviceTokens(deviceID);
    if (res != RET_SUCCESS) {
        res = ConvertResult(res);
    }
    LOGI(ATM_DOMAIN, ATM_TAG, "Result is %{public}d.", res);
    return res;
}

int32_t AccessTokenManagerClient::RegisterTokenSyncCallback(
    const std::shared_ptr<TokenSyncKitInterface>& syncCallback)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }

    if (syncCallback == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Input callback is null.");
        return AccessTokenError::ERR_PARAM_INVALID;
    }

    sptr<TokenSyncCallback> callback = sptr<TokenSyncCallback>(new (std::nothrow) TokenSyncCallback(syncCallback));
    if (callback == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Memory allocation for callback failed!");
        return AccessTokenError::ERR_MALLOC_FAILED;
    }

    int32_t res = RET_SUCCESS;
    {
        std::lock_guard<std::mutex> lock(tokenSyncCallbackMutex_);
        res = proxy->RegisterTokenSyncCallback(callback->AsObject());
        if (res == RET_SUCCESS) {
            tokenSyncCallback_ = callback;
            syncCallbackImpl_ = syncCallback;
        }
    }
    if (res != RET_SUCCESS) {
        res = ConvertResult(res);
    }
    LOGI(ATM_DOMAIN, ATM_TAG, "Result is %{public}d.", res);
    return res;
}

void AccessTokenManagerClient::ReregisterTokenSyncCallback()
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return;
    }
    int32_t res;
    {
        std::lock_guard<std::mutex> lock(tokenSyncCallbackMutex_);
        if (tokenSyncCallback_ == nullptr || syncCallbackImpl_ == nullptr) {
            LOGE(ATM_DOMAIN, ATM_TAG, "Input callback is null.");
            return;
        }
        res = proxy->RegisterTokenSyncCallback(tokenSyncCallback_->AsObject());
    }
    if (res != RET_SUCCESS) {
        res = ConvertResult(res);
    }
    LOGI(ATM_DOMAIN, ATM_TAG, "Result is %{public}d.", res);
    return;
}

int32_t AccessTokenManagerClient::UnRegisterTokenSyncCallback()
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }
    int32_t res;
    {
        std::lock_guard<std::mutex> lock(tokenSyncCallbackMutex_);
        res = proxy->UnRegisterTokenSyncCallback();
        if (res == RET_SUCCESS) {
            tokenSyncCallback_ = nullptr;
            syncCallbackImpl_ = nullptr;
        }
    }
    if (res != RET_SUCCESS) {
        res = ConvertResult(res);
    }
    LOGI(ATM_DOMAIN, ATM_TAG, "Result is %{public}d.", res);
    return res;
}
#endif

void AccessTokenManagerClient::DumpTokenInfo(const AtmToolsParamInfo& info, std::string& dumpInfo)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return;
    }

    AtmToolsParamInfoParcel infoParcel;
    infoParcel.info = info;
    int32_t errCode = proxy->DumpTokenInfo(infoParcel, dumpInfo);
    if (errCode != RET_SUCCESS) {
        errCode = ConvertResult(errCode);
        LOGE(ATM_DOMAIN, ATM_TAG, "Request fail, result: %{public}d", errCode);
    }
}

int32_t AccessTokenManagerClient::GetVersion(uint32_t& version)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }

    int32_t errCode = proxy->GetVersion(version);
    if (errCode != RET_SUCCESS) {
        errCode = ConvertResult(errCode);
        LOGE(ATM_DOMAIN, ATM_TAG, "Request fail, result: %{public}d", errCode);
    }
    return errCode;
}

int32_t AccessTokenManagerClient::IsSupportedPermission(const std::string& permissionName, bool& result)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }

    int32_t errCode = proxy->IsSupportPermission(permissionName, result);
    if (errCode != RET_SUCCESS) {
        errCode = ConvertResult(errCode);
        LOGE(ATM_DOMAIN, ATM_TAG, "Request fail, errcode: %{public}d", errCode);
        return errCode;
    }
    return RET_SUCCESS;
}

void AccessTokenManagerClient::InitProxy()
{
    if (proxy_ == nullptr || proxy_->AsObject() == nullptr || proxy_->AsObject()->IsObjectDead()) {
        auto sam = SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
        if (sam == nullptr) {
            LOGE(ATM_DOMAIN, ATM_TAG, "GetSystemAbilityManager is null");
            return;
        }
        sptr<IRemoteObject> accesstokenSa =
            sam->GetSystemAbility(SA_ID_ACCESSTOKEN_MANAGER_SERVICE);
        if (accesstokenSa == nullptr) {
            LOGE(ATM_DOMAIN, ATM_TAG, "GetSystemAbility %{public}d is null",
                SA_ID_ACCESSTOKEN_MANAGER_SERVICE);
            return;
        }

        serviceDeathObserver_ = sptr<AccessTokenDeathRecipient>::MakeSptr();
        if (serviceDeathObserver_ != nullptr) {
            accesstokenSa->AddDeathRecipient(serviceDeathObserver_);
        }
        proxy_ = new (std::nothrow) AccessTokenManagerProxy(accesstokenSa);
        if (proxy_ == nullptr || proxy_->AsObject() == nullptr || proxy_->AsObject()->IsObjectDead()) {
            LOGE(ATM_DOMAIN, ATM_TAG, "Iface_cast get null");
        }
    }
}

std::function<void(int32_t, const std::string&)> AtmSaAddCallback()
{
    return [](int32_t systemAbilityId, const std::string &deviceId) {
        if (systemAbilityId == SA_ID_ACCESSTOKEN_MANAGER_SERVICE) {
            AccessTokenManagerClient::GetInstance().OnAddAccessTokenSa();
        }
    };
}

bool AccessTokenManagerClient::SubscribeSystemAbility(
    const std::function<void(int32_t, const std::string&)>& callbackFunc)
{
    sptr<AtmSystemAbilityStatusChangeListener> statusChangeListener =
        new (std::nothrow) AtmSystemAbilityStatusChangeListener(callbackFunc);
    if (statusChangeListener == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "StatusChangeListener is nullptr.");
        return false;
    }
    for (int32_t i = 0; i < MAX_SUBSCRIBE_RETRY_TIMES; i++) {
        auto saProxy = SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
        if (saProxy == nullptr) {
            LOGE(ATM_DOMAIN, ATM_TAG, "SaProxy is NULL, retry times %{public}d.", i + 1);
            continue;
        }
        int32_t ret = saProxy->SubscribeSystemAbility(
            SA_ID_ACCESSTOKEN_MANAGER_SERVICE, statusChangeListener);
        if (ret == ERR_OK) {
            LOGI(ATM_DOMAIN, ATM_TAG, "SubscribeSystemAbility success.");
            return true;
        }
        LOGE(ATM_DOMAIN, ATM_TAG, "SubscribeSystemAbility failed, ret %{public}d, retry times %{public}d.",
            ret, i + 1);
    }
    return false;
}

void AccessTokenManagerClient::OnAddAccessTokenSa(void)
{
    LOGI(ATM_DOMAIN, ATM_TAG, "Enter.");
    ReregisterPermStateChangeCallback();
}

void AccessTokenManagerClient::ReregisterPermStateChangeCallback()
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return;
    }
    std::vector<std::pair<std::shared_ptr<PermStateChangeCallbackCustomize>, PermStateChangeCallbackInfo>>
        callbackInfos;
    {
        std::lock_guard<std::mutex> lock(callbackMutex_);
        LOGI(ATM_DOMAIN, ATM_TAG, "callbackMap_ size %{public}zu.", callbackMap_.size());
        callbackInfos.reserve(callbackMap_.size());
        for (const auto& item : callbackMap_) {
            callbackInfos.emplace_back(item.first, item.second);
        }
    }
    for (const auto& item : callbackInfos) {
        sptr<PermissionStateChangeCallback> callback = item.second.callback;
        if (callback == nullptr) {
            LOGE(ATM_DOMAIN, ATM_TAG, "Callback is null.");
            continue;
        }
        PermStateChangeScopeParcel scopeParcel;
        item.first->GetScope(scopeParcel.scope);
        int32_t result;
        if (item.second.type == SYSTEM_REGISTER_TYPE) {
            result = proxy->RegisterPermStateChangeCallback(scopeParcel, callback->AsObject());
        } else {
            result = proxy->RegisterSelfPermStateChangeCallback(scopeParcel, callback->AsObject());
        }
        if (result != RET_SUCCESS) {
            result = ConvertResult(result);
            LOGE(ATM_DOMAIN, ATM_TAG, "Reregister callback failed, result: %{public}d, type is %{public}d",
                result, static_cast<int32_t>(item.second.type));
        }
    }
}

void AccessTokenManagerClient::OnRemoteDiedHandle()
{
    {
        std::lock_guard<std::mutex> lock(proxyMutex_);
        ReleaseProxy();
        InitProxy();
    }
    // Subscribe once; SAM keeps the subscription across service restarts.
    // CAS makes the check-and-set atomic, so only one thread subscribes.
    // Roll back to false on failure, allowing a retry on the next restart.
    bool expected = false;
    if (isSubscribeSA_.compare_exchange_strong(expected, true)) {
        if (!SubscribeSystemAbility(AtmSaAddCallback())) {
            isSubscribeSA_.store(false);
        }
    }

#ifdef TOKEN_SYNC_ENABLE
    ReregisterTokenSyncCallback();
#endif // TOKEN_SYNC_ENABLE
}

sptr<IAccessTokenManager> AccessTokenManagerClient::GetProxy()
{
    std::lock_guard<std::mutex> lock(proxyMutex_);
    if (proxy_ == nullptr || proxy_->AsObject() == nullptr || proxy_->AsObject()->IsObjectDead()) {
        InitProxy();
    }
    return proxy_;
}

int32_t AccessTokenManagerClient::SetPermDialogCap(const HapBaseInfo& hapBaseInfo, bool enable)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }
    HapBaseInfoParcel hapBaseInfoParcel;
    hapBaseInfoParcel.hapBaseInfo = hapBaseInfo;
    int32_t errCode = proxy->SetPermDialogCap(hapBaseInfoParcel, enable);
    if (errCode != RET_SUCCESS) {
        errCode = ConvertResult(errCode);
        LOGE(ATM_DOMAIN, ATM_TAG, "Request fail, result: %{public}d", errCode);
    }
    return errCode;
}

void AccessTokenManagerClient::GetPermissionManagerInfo(PermissionGrantInfo& info)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return;
    }
    PermissionGrantInfoParcel infoParcel;
    int32_t errorCode = proxy->GetPermissionManagerInfo(infoParcel);
    if (errorCode != RET_SUCCESS) {
        errorCode = ConvertResult(errorCode);
        LOGE(ATM_DOMAIN, ATM_TAG, "Request fail, result: %{public}d", errorCode);
        return;
    }
    info = infoParcel.info;
}

#ifdef SUPPORT_MANAGE_USER_POLICY
int32_t AccessTokenManagerClient::SetUserPolicy(const std::vector<UserPermissionPolicy>& userPermissionList)
{
    size_t policySize = userPermissionList.size();
    if ((policySize == 0) || (policySize > MAX_USER_POLICY_SIZE)) {
        LOGE(ATM_DOMAIN, ATM_TAG, "PolicySize %{public}zu is invalid.", policySize);
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }

    std::vector<UserPermissionPolicyIdl> userPermissionListIdl;
    for (const auto& permPolicy : userPermissionList) {
        UserPermissionPolicyIdl permPolicyIdl;
        permPolicyIdl.permissionName = permPolicy.permissionName;
        for (const auto& userPolicy : permPolicy.userPolicyList) {
            UserPolicyIdl policyIdl;
            policyIdl.userId = userPolicy.userId;
            policyIdl.isRestricted = userPolicy.isRestricted;
            permPolicyIdl.userPolicyList.emplace_back(policyIdl);
        }
        permPolicyIdl.isPersist = permPolicy.isPersist;
        userPermissionListIdl.emplace_back(permPolicyIdl);
    }
    int32_t errCode = proxy->SetUserPolicy(userPermissionListIdl);
    if (errCode != RET_SUCCESS) {
        errCode = ConvertResult(errCode);
        LOGE(ATM_DOMAIN, ATM_TAG, "Request fail, result: %{public}d.", errCode);
    }
    return errCode;
}

int32_t AccessTokenManagerClient::ClearUserPolicy(const std::vector<std::string>& permissionList)
{
    size_t permLen = permissionList.size();
    if ((permLen == 0) || (permLen > MAX_USER_POLICY_SIZE)) {
        LOGE(ATM_DOMAIN, ATM_TAG, "PermLen %{public}zu is invalid.", permLen);
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }
    int32_t errCode = proxy->ClearUserPolicy(permissionList);
    if (errCode != RET_SUCCESS) {
        errCode = ConvertResult(errCode);
        LOGE(ATM_DOMAIN, ATM_TAG, "Request fail, result: %{public}d.", errCode);
    }
    return errCode;
}

int32_t AccessTokenManagerClient::UpdatePolicyWhiteList(
    AccessTokenID tokenId, uint32_t permCode, UpdateWhiteListType type)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }
    int32_t errCode = proxy->UpdatePolicyWhiteList(tokenId, permCode, static_cast<int32_t>(type));
    if (errCode != RET_SUCCESS) {
        errCode = ConvertResult(errCode);
        LOGE(ATM_DOMAIN, ATM_TAG, "Request fail, result: %{public}d.", errCode);
    }
    return errCode;
}

int32_t AccessTokenManagerClient::GetPolicyWhiteList(uint32_t permCode, std::vector<AccessTokenID>& tokenIdList)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }
    int32_t errCode = proxy->GetPolicyWhiteList(permCode, tokenIdList);
    if (errCode != RET_SUCCESS) {
        errCode = ConvertResult(errCode);
        LOGE(ATM_DOMAIN, ATM_TAG, "Request fail, result: %{public}d.", errCode);
    }
    return errCode;
}
#endif

void AccessTokenManagerClient::ReleaseProxy()
{
    if (proxy_ != nullptr && serviceDeathObserver_ != nullptr && proxy_->AsObject() != nullptr) {
        proxy_->AsObject()->RemoveDeathRecipient(serviceDeathObserver_);
    }
    proxy_ = nullptr;
    serviceDeathObserver_ = nullptr;
}

int32_t AccessTokenManagerClient::GetKernelPermissions(
    AccessTokenID tokenId, std::vector<PermissionWithValue>& kernelPermList)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }
    std::vector<PermissionWithValueIdl> kernelPermIdlList;
    int32_t errCode = proxy->GetKernelPermissions(tokenId, kernelPermIdlList);
    if (errCode != RET_SUCCESS) {
        errCode = ConvertResult(errCode);
        LOGE(ATM_DOMAIN, ATM_TAG, "Request fail, result: %{public}d", errCode);
        return errCode;
    }

    if (kernelPermIdlList.size() > MAX_EXTENDED_VALUE_LIST_SIZE) {
        return AccessTokenError::ERR_OVERSIZE;
    }

    for (const auto& item : kernelPermIdlList) {
        PermissionWithValue tmp;
        tmp.permissionName = item.permissionName;
        tmp.value = item.value;
        if (tmp.value == "true") {
            tmp.value.clear();
        }
        kernelPermList.emplace_back(tmp);
    }

    return errCode;
}

int32_t AccessTokenManagerClient::InitCliToken(const CliInitInfo& info, AccessTokenIDEx& tokenIdEx,
    std::vector<PermissionWithValue>& kernelPermList)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }
    std::vector<PermissionWithValueIdl> kernelPermIdlList;
    uint64_t fullToken = 0;
    int32_t errCode = proxy->InitCliToken(ConvertCliInitInfo(info), fullToken, kernelPermIdlList);
    if (errCode != RET_SUCCESS) {
        return ConvertResult(errCode);
    }
    kernelPermList.clear();
    for (const auto& item : kernelPermIdlList) {
        PermissionWithValue tmp;
        tmp.permissionName = item.permissionName;
        tmp.value = item.value;
        kernelPermList.emplace_back(tmp);
    }
    tokenIdEx.tokenIDEx = fullToken;
    return RET_SUCCESS;
}

int32_t AccessTokenManagerClient::GetPermissionStatusDetails(AccessTokenID tokenID,
    const std::vector<std::string>& permissionList, std::vector<PermissionStatusDetail>& resultList)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }

    std::vector<PermissionStatusDetailIdl> resultIdlList;
    int32_t errCode = proxy->GetPermissionStatusDetails(tokenID, permissionList, resultIdlList);
    if (errCode != RET_SUCCESS) {
        errCode = ConvertResult(errCode);
        LOGE(ATM_DOMAIN, ATM_TAG, "Request fail, result: %{public}d", errCode);
        return errCode;
    }

    resultList.clear();
    resultList.reserve(resultIdlList.size());
    for (const auto& resultIdl : resultIdlList) {
        resultList.emplace_back(ConvertPermissionStatusDetail(resultIdl));
    }
    return RET_SUCCESS;
}

int32_t AccessTokenManagerClient::GetHostTokenId(AccessTokenID toolTokenId, AccessTokenID& hostTokenId)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null when get host token, toolTokenId=%{public}u.", toolTokenId);
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }
    int32_t errCode = proxy->GetHostTokenId(toolTokenId, hostTokenId);
    if (errCode != RET_SUCCESS) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy GetHostTokenId failed, toolTokenId=%{public}u, errCode=%{public}d.",
            toolTokenId, errCode);
        return ConvertResult(errCode);
    }
    return RET_SUCCESS;
}

int32_t AccessTokenManagerClient::ResetDatabaseRecoveryStatus()
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }
    return ConvertResult(proxy->ResetDatabaseRecoveryStatus());
}

int32_t AccessTokenManagerClient::GetReqPermissionByName(
    AccessTokenID tokenId, const std::string& permissionName, std::string& value)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }
    int32_t errCode = proxy->GetReqPermissionByName(tokenId, permissionName, value);
    if (errCode != RET_SUCCESS) {
        errCode = ConvertResult(errCode);
        LOGE(ATM_DOMAIN, ATM_TAG, "Request fail, result: %{public}d", errCode);
    }
    return errCode;
}

#ifdef SECURITY_COMPONENT_ENHANCE_ENABLE
int32_t AccessTokenManagerClient::RegisterSecCompEnhance(const SecCompEnhanceData& enhance)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }
    SecCompEnhanceDataParcel registerParcel;
    registerParcel.enhanceData = enhance;
    int32_t ret = proxy->RegisterSecCompEnhance(registerParcel);
    return ConvertResult(ret);
}

int32_t AccessTokenManagerClient::UpdateSecCompEnhance(int32_t pid, uint32_t seqNum)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }
    int32_t ret = proxy->UpdateSecCompEnhance(pid, seqNum);
    return ConvertResult(ret);
}

int32_t AccessTokenManagerClient::GetSecCompEnhance(int32_t pid, SecCompEnhanceData& enhance)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }
    SecCompEnhanceDataParcel parcel;
    int32_t res = proxy->GetSecCompEnhance(pid, parcel);
    if (res != RET_SUCCESS) {
        return ConvertResult(res);
    }
    enhance = parcel.enhanceData;
    return RET_SUCCESS;
}

int32_t AccessTokenManagerClient::StoreSecCompEnhanceKey(const SecCompEnhanceKey& enhanceKey)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }
    if (!IsEnhanceKeySizeValid(enhanceKey.key.size)) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Enhance key size %{public}u is invalid.", enhanceKey.key.size);
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    return ConvertResult(proxy->StoreSecCompEnhanceKey(ConvertSecCompEnhanceKey(enhanceKey)));
}

int32_t AccessTokenManagerClient::GetSecCompEnhanceKey(SecCompEnhanceKey& enhanceKey)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }
    SecCompEnhanceKeyIdl enhanceKeyIdl;
    int32_t res = proxy->GetSecCompEnhanceKey(enhanceKeyIdl);
    if (res != RET_SUCCESS) {
        return ConvertResult(res);
    }
    if (!ConvertSecCompEnhanceKey(enhanceKeyIdl, enhanceKey)) {
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    return RET_SUCCESS;
}
#endif // SECURITY_COMPONENT_ENHANCE_ENABLE

int32_t AccessTokenManagerClient::PrepareSecCompEnhance()
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }
    int32_t errCode = proxy->PrepareSecCompEnhance();
    if (errCode != RET_SUCCESS) {
        errCode = ConvertResult(errCode);
        LOGE(ATM_DOMAIN, ATM_TAG, "Request fail, result: %{public}d", errCode);
    }
    return errCode;
}

int32_t AccessTokenManagerClient::RestoreSecCompEnhance()
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }
    int32_t errCode = proxy->RestoreSecCompEnhance();
    if (errCode != RET_SUCCESS) {
        errCode = ConvertResult(errCode);
        LOGE(ATM_DOMAIN, ATM_TAG, "Request fail, result: %{public}d", errCode);
    }
    return errCode;
}

int32_t AccessTokenManagerClient::QueryStatusByPermission(const std::vector<uint32_t>& permCodeList,
    std::vector<PermissionStatus>& permissionInfoList, bool onlyHap)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }
    std::vector<PermissionStatusIdl> idlList;
    int32_t res = proxy->QueryStatusByPermission(permCodeList, idlList, onlyHap);
    if (res != RET_SUCCESS) {
        return ConvertResult(res);
    }

    // Convert PermissionStatusIdl to PermissionStatus
    permissionInfoList.clear();
    permissionInfoList.reserve(idlList.size());
    for (const auto& idl : idlList) {
        PermissionStatus status;
        status.tokenID = idl.tokenID;
        status.permissionName = AccessToken::TransferOpcodeToPermission(idl.permCode);
        status.grantStatus = idl.grantStatus;
        status.grantFlag = idl.grantFlag;
        status.timestamp = idl.timestamp;
        permissionInfoList.emplace_back(status);
    }

    return RET_SUCCESS;
}

int32_t AccessTokenManagerClient::QueryStatusByTokenID(const std::vector<AccessTokenID>& tokenIDList,
    std::vector<PermissionStatus>& permissionInfoList, bool needTimestamp)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }
    std::vector<PermissionStatusIdl> idlList;
    int32_t res = proxy->QueryStatusByTokenID(tokenIDList, idlList, needTimestamp);
    if (res != RET_SUCCESS) {
        return ConvertResult(res);
    }

    // Convert PermissionStatusIdl to PermissionStatus
    permissionInfoList.clear();
    permissionInfoList.reserve(idlList.size());
    for (const auto& idl : idlList) {
        PermissionStatus status;
        status.tokenID = idl.tokenID;
        status.permissionName = AccessToken::TransferOpcodeToPermission(idl.permCode);
        status.grantStatus = idl.grantStatus;
        status.grantFlag = idl.grantFlag;
        status.timestamp = idl.timestamp;
        permissionInfoList.emplace_back(status);
    }

    return RET_SUCCESS;
}

#ifdef ENABLE_AUTOMATION_CONTROL
int32_t AccessTokenManagerClient::SetAutomationControlStatus(AccessTokenID controllerTokenId,
    const std::vector<AutomationControlTargetParam>& targetList,
    std::vector<AutomationControlSetResult>& results)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }
    std::vector<uint32_t> targetTokenIds;
    std::vector<int32_t> statusList;
    targetTokenIds.reserve(targetList.size());
    statusList.reserve(targetList.size());
    for (const auto& item : targetList) {
        targetTokenIds.emplace_back(item.targetTokenID);
        statusList.emplace_back(item.status);
    }
    std::vector<int32_t> resultInts;
    int32_t result = proxy->SetAutomationControlStatus(
        controllerTokenId, targetTokenIds, statusList, resultInts);
    if (result != RET_SUCCESS) {
        return ConvertResult(result);
    }
    results.reserve(resultInts.size());
    for (int32_t val : resultInts) {
        results.emplace_back(static_cast<AutomationControlSetResult>(val));
    }
    return RET_SUCCESS;
}

int32_t AccessTokenManagerClient::GetAutomationControlTargets(AccessTokenID controllerTokenId,
    std::vector<AutomationControlTargetResult>& results)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }
    std::vector<uint32_t> targetTokenIds;
    std::vector<int32_t> statusList;
    std::vector<std::string> bundleNames;
    int32_t result = proxy->GetAutomationControlTargets(
        controllerTokenId, targetTokenIds, statusList, bundleNames);
    if (result != RET_SUCCESS) {
        return ConvertResult(result);
    }
    results.clear();
    for (size_t i = 0; i < targetTokenIds.size(); i++) {
        AutomationControlTargetResult item;
        item.targetTokenID = targetTokenIds[i];
        item.status = (i < statusList.size()) ? statusList[i] : 0;
        item.bundleName = (i < bundleNames.size()) ? bundleNames[i] : "";
        results.emplace_back(item);
    }
    return RET_SUCCESS;
}

int32_t AccessTokenManagerClient::GetAutomationControlControllers(AccessTokenID targetTokenId,
    std::vector<AutomationControlControllerInfo>& results)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }
    std::vector<uint32_t> controllerTokenIds;
    std::vector<std::string> bundleNames;
    int32_t result = proxy->GetAutomationControlControllers(
        targetTokenId, controllerTokenIds, bundleNames);
    if (result != RET_SUCCESS) {
        return ConvertResult(result);
    }
    results.clear();
    for (size_t i = 0; i < controllerTokenIds.size(); i++) {
        AutomationControlControllerInfo item;
        item.controllerTokenID = controllerTokenIds[i];
        item.bundleName = (i < bundleNames.size()) ? bundleNames[i] : "";
        results.emplace_back(item);
    }
    return RET_SUCCESS;
}

int32_t AccessTokenManagerClient::CheckAutomationControlAccess(AccessTokenID controllerTokenId,
    const std::vector<AccessTokenID>& targetList,
    std::vector<AutomationControlAccessDecision>& decisionResults)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }
    std::vector<int32_t> resultInts;
    int32_t result = proxy->CheckAutomationControlAccess(
        controllerTokenId, targetList, resultInts);
    if (result != RET_SUCCESS) {
        return ConvertResult(result);
    }
    decisionResults.clear();
    for (int32_t val : resultInts) {
        decisionResults.emplace_back(static_cast<AutomationControlAccessDecision>(val));
    }
    return RET_SUCCESS;
}
#endif

int32_t AccessTokenManagerClient::GetCliPermissionRequestInfo(
    const std::string& agentID, const std::vector<CliInfo>& cliInfoList, PermissionDialogResult& result)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }

    std::vector<CliInfoIdl> idlList;
    idlList.reserve(cliInfoList.size());
    for (const auto& item : cliInfoList) {
        idlList.emplace_back(ConvertCliInfo(item));
    }

    PermissionDialogResultIdl resultIdl;
    int32_t errCode = proxy->GetCliPermissionRequestInfo(agentID, idlList, resultIdl);
    if (errCode != RET_SUCCESS) {
        return ConvertResult(errCode);
    }
    result = ConvertPermissionDialogResult(resultIdl);
    return RET_SUCCESS;
}

int32_t AccessTokenManagerClient::GetCliPermissions(AccessTokenID hostTokenID, const std::string& agentID,
    const std::vector<CliInfo>& cliInfoList, CliPermissionsResult& result)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }

    std::vector<CliInfoIdl> idlList;
    idlList.reserve(cliInfoList.size());
    for (const auto& item : cliInfoList) {
        idlList.emplace_back(ConvertCliInfo(item));
    }

    CliPermissionsResultIdl resultIdl;
    int32_t errCode = proxy->GetCliPermissions(hostTokenID, agentID, idlList, resultIdl);
    if (errCode != RET_SUCCESS) {
        return ConvertResult(errCode);
    }
    result = ConvertCliPermissionsResult(resultIdl);
    return RET_SUCCESS;
}

int32_t AccessTokenManagerClient::GenerateCliAuthResult(
    AccessTokenID hostTokenID, const std::string& agentID,
    const std::vector<CliAuthInfo>& authInfoList, ToolAuthResult& result)
{
    auto proxy = GetProxy();
    if (proxy == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Proxy is null.");
        return AccessTokenError::ERR_SERVICE_ABNORMAL;
    }
    std::vector<CliAuthInfoIdl> authInfoIdlList;
    authInfoIdlList.reserve(authInfoList.size());
    for (const auto& item : authInfoList) {
        authInfoIdlList.emplace_back(ConvertCliAuthInfo(item));
    }
    ToolAuthResultIdl resultIdl;
    int32_t errCode = proxy->GenerateCliAuthResult(hostTokenID, agentID, authInfoIdlList, resultIdl);
    if (errCode != RET_SUCCESS) {
        return ConvertResult(errCode);
    }
    result = ConvertToolAuthResult(resultIdl);
    return RET_SUCCESS;
}
} // namespace AccessToken
} // namespace Security
} // namespace OHOS
