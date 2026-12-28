/*
 * Copyright (c) 2022-2026 Huawei Device Co., Ltd.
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

#include "privacy_manager_service.h"

#include <atomic>
#include <cinttypes>
#include <cstring>
#include <stack>

#include "access_token.h"
#include "accesstoken_kit.h"
#include "accesstoken_common_log.h"
#include "active_change_response_parcel.h"
#include "active_status_callback_manager.h"
#include "disable_policy_cbk_manager.h"
#ifdef COMMON_EVENT_SERVICE_ENABLE
#include "privacy_common_event_subscriber.h"
#endif //COMMON_EVENT_SERVICE_ENABLE
#include "constant_common.h"
#include "constant.h"
#include "data_usage_dfx.h"
#include "hisysevent.h"
#include "ipc_skeleton.h"
#include "permission_record_manager.h"
#include "privacy_error.h"
#include "privacy_manager_proxy_death_param.h"
#include "system_ability_definition.h"
#include "string_ex.h"
#include "tokenid_attributes.h"

#ifdef HITRACE_NATIVE_ENABLE
#include "hitrace_meter.h"
#define PRIVACY_SYNC_TRACE HITRACE_METER_NAME(HITRACE_TAG_ACCESS_CONTROL, __PRETTY_FUNCTION__)
#endif

#ifdef HICOLLIE_ENABLE
#include "xcollie/xcollie.h"
#endif // HICOLLIE_ENABLE

namespace OHOS {
namespace Security {
namespace AccessToken {
namespace {
constexpr const char* PERMISSION_USED_STATS = "ohos.permission.PERMISSION_USED_STATS";
constexpr const char* REMOVE_PERMISSION_USED_RECORD = "ohos.permission.REMOVE_PERMISSION_USED_RECORD";
constexpr const char* PERMISSION_RECORD_TOGGLE = "ohos.permission.PERMISSION_RECORD_TOGGLE";
constexpr const char* SET_FOREGROUND_HAP_REMINDER = "ohos.permission.SET_FOREGROUND_HAP_REMINDER";
constexpr const char* SET_MUTE_POLICY = "ohos.permission.SET_MUTE_POLICY";
constexpr const char* MANAGE_EDM_POLICY = "ohos.permission.MANAGE_EDM_POLICY";
constexpr const char* GET_PERMISSION_POLICY = "ohos.permission.GET_PERMISSION_POLICY";
static constexpr int32_t BASE_USER_RANGE = 200000;
static const int32_t SA_ID_PRIVACY_MANAGER_SERVICE = 3505;
static constexpr int32_t MAX_PERMISSION_NAME_LENGTH = 256;
static const uint32_t PERM_LIST_SIZE_MAX = 1024;
static const int32_t RETRY_COUNT = 50;

bool IsValidCallbackRegisterType(int32_t type)
{
    return (type == static_cast<int32_t>(CallbackRegisterType::ALL)) ||
        (type == static_cast<int32_t>(CallbackRegisterType::TOKEN_ONLY));
}

static const int32_t RETRY_TIMES_MS = 100; // 0.1s
static const int32_t ASYNC_RETRY_COUNT = 43200; // 30d * 24h * 60m
static const int32_t ASYNC_RETRY_TIMES_MS = 60 * 1000; // 1min
static const int32_t ASYNC_RETRY_DFX_COUNT = 60;
static const int32_t PUBLISH_ERROR_CODE = -1;
static constexpr int32_t SA_LISTENER_ERROR = -2;
std::mutex g_accessTokenRunningMutex;
bool g_isAccessTokenRunning = false;
// Publish retry thread gate: ensure at most one async retry thread is running
static std::atomic<bool> g_publishRetryRunning = false;

#ifdef HICOLLIE_ENABLE
constexpr uint32_t TIMEOUT = 40; // 40s
thread_local std::stack<int32_t> g_timerIdStack;
const std::string PRIVACY_TIMER_NAME = "PrivacyTimer";
#endif // HICOLLIE_ENABLE

bool IsCliTokenSelfRecordCalling(AccessTokenID callingTokenID, AccessTokenID infoTokenId)
{
    if (!AccessTokenKit::IsCliToolToken(callingTokenID)) {
        return false;
    }
    LOGI(PRI_DOMAIN, PRI_TAG, "callingTokenID is %{public}d, infoTokenId is %{public}d", callingTokenID, infoTokenId);
    return callingTokenID == infoTokenId;
}

int32_t ResolveToggleUserId(int32_t userID)
{
    int32_t callingUid = IPCSkeleton::GetCallingAppUid();
    int32_t callingUserId = callingUid / BASE_USER_RANGE;
    return (callingUserId == 0) ? userID : callingUserId;
}
}

static void KickOffPublishRetry();

const bool REGISTER_RESULT =
    SystemAbility::MakeAndRegisterAbility(DelayedSingleton<PrivacyManagerService>::GetInstance().get());

PrivacyManagerService::PrivacyManagerService()
    : SystemAbility(SA_ID_PRIVACY_MANAGER_SERVICE, true), state_(ServiceRunningState::STATE_NOT_START)
{
    LOGI(PRI_DOMAIN, PRI_TAG, "PrivacyManagerService()");
}

PrivacyManagerService::~PrivacyManagerService()
{
    LOGI(PRI_DOMAIN, PRI_TAG, "~PrivacyManagerService()");
#ifdef COMMON_EVENT_SERVICE_ENABLE
    PrivacyCommonEventSubscriber::UnRegisterEvent();
#endif //COMMON_EVENT_SERVICE_ENABLE
}

void PrivacyManagerService::OnStart()
{
    std::lock_guard<std::mutex> lock(stateMutex_);
    if (state_ == ServiceRunningState::STATE_INITIALIZED || state_ == ServiceRunningState::STATE_RUNNING) {
        LOGI(PRI_DOMAIN, PRI_TAG, "PrivacyManagerService has already started!");
        return;
    }
    if (state_ == ServiceRunningState::STATE_PUBLISH_FAILED) {
        LOGI(PRI_DOMAIN, PRI_TAG, "PrivacyManagerService publish failed before, kick off publish retry");
        KickOffPublishRetry();
        return;
    }

    LOGI(PRI_DOMAIN, PRI_TAG, "PrivacyManagerService is starting");
    if (!AddSystemAbilityListener(ACCESS_TOKEN_MANAGER_SERVICE_ID)) {
        LOGE(PRI_DOMAIN, PRI_TAG, "Failed to add access token manager listener!");
        NotifyOnStartFailed(SA_LISTENER_ERROR);
        return;
    }
    PermissionRecordManager::GetInstance().Init();
    state_ = ServiceRunningState::STATE_INITIALIZED;

    AddSystemAbilityListener(COMMON_EVENT_SERVICE_ID);
    AddSystemAbilityListener(SCREENLOCK_SERVICE_ID);
    AddSystemAbilityListener(POWER_MANAGER_SERVICE_ID);
}

void PrivacyManagerService::OnStop()
{
    std::lock_guard<std::mutex> lock(stateMutex_);
    LOGI(PRI_DOMAIN, PRI_TAG, "Stop service");
    state_ = ServiceRunningState::STATE_NOT_START;
}

int32_t PrivacyManagerService::AddPermissionUsedRecord(const AddPermParamInfoParcel& infoParcel)
{
#ifdef HITRACE_NATIVE_ENABLE
    PRIVACY_SYNC_TRACE;
#endif

    uint32_t callingTokenID = IPCSkeleton::GetCallingTokenID();
    if ((AccessTokenKit::GetTokenTypeFlag(callingTokenID) == TOKEN_HAP) && (!IsSystemAppCalling())) {
        return PrivacyError::ERR_NOT_SYSTEM_APP;
    }
    if (!VerifyPermission(PERMISSION_USED_STATS) &&
        !IsCliTokenSelfRecordCalling(callingTokenID, infoParcel.info.tokenId)) {
        return PrivacyError::ERR_PERMISSION_DENIED;
    }

    AddPermParamInfo info = infoParcel.info;
    return PermissionRecordManager::GetInstance().AddPermissionUsedRecord(info);
}

int32_t PrivacyManagerService::AddPermissionUsedRecordAsync(const AddPermParamInfoParcel& infoParcel)
{
    return AddPermissionUsedRecord(infoParcel);
}

int32_t PrivacyManagerService::SetPermissionUsedRecordToggleStatus(int32_t userID, bool status, int32_t subProfileId)
{
    uint32_t callingTokenID = IPCSkeleton::GetCallingTokenID();
    if ((AccessTokenKit::GetTokenTypeFlag(callingTokenID) == TOKEN_HAP) && (!IsSystemAppCalling())) {
        return PrivacyError::ERR_NOT_SYSTEM_APP;
    }
    if (!IsPrivilegedCalling() && !VerifyPermission(PERMISSION_RECORD_TOGGLE)) {
        return PrivacyError::ERR_PERMISSION_DENIED;
    }
    int32_t resolvedUserId = ResolveToggleUserId(userID);

    LOGI(PRI_DOMAIN, PRI_TAG, "UserID: %{public}d, subProfileId: %{public}d, status: %{public}d",
        resolvedUserId, subProfileId, status ? 1 : 0);
    return PermissionRecordManager::GetInstance().SetPermissionUsedRecordToggleStatus(
        resolvedUserId, status, subProfileId);
}

int32_t PrivacyManagerService::GetPermissionUsedRecordToggleStatus(int32_t userID, bool& status, int32_t subProfileId)
{
    uint32_t callingTokenID = IPCSkeleton::GetCallingTokenID();
    if ((AccessTokenKit::GetTokenTypeFlag(callingTokenID) == TOKEN_HAP) && (!IsSystemAppCalling())) {
        return PrivacyError::ERR_NOT_SYSTEM_APP;
    }
    if (!IsPrivilegedCalling() && !VerifyPermission(PERMISSION_USED_STATS)) {
        return PrivacyError::ERR_PERMISSION_DENIED;
    }
    int32_t resolvedUserId = ResolveToggleUserId(userID);

    LOGD(PRI_DOMAIN, PRI_TAG, "UserID: %{public}d, subProfileId: %{public}d", resolvedUserId, subProfileId);
    return PermissionRecordManager::GetInstance().GetPermissionUsedRecordToggleStatus(
        resolvedUserId, status, subProfileId);
}

std::shared_ptr<ProxyDeathHandler> PrivacyManagerService::GetProxyDeathHandler()
{
    std::lock_guard<std::mutex> lock(deathHandlerMutex_);
    if (proxyDeathHandler_ == nullptr) {
        proxyDeathHandler_ = std::make_shared<ProxyDeathHandler>();
    }
    return proxyDeathHandler_;
}

void PrivacyManagerService::ProcessProxyDeathStub(const sptr<IRemoteObject>& anonyStub, int32_t callerPid)
{
    if (anonyStub == nullptr) {
        LOGE(PRI_DOMAIN, PRI_TAG, "AnonyStub is nullptr.");
        return;
    }
    std::shared_ptr<ProxyDeathParam> param = std::make_shared<PrivacyManagerProxyDeathParam>(callerPid);
    if (param == nullptr) {
        LOGE(PRI_DOMAIN, PRI_TAG, "Create param failed.");
        return;
    }
    auto handler = GetProxyDeathHandler();
    if (handler == nullptr) {
        LOGE(PRI_DOMAIN, PRI_TAG, "Handler is nullptr.");
        return;
    }
    handler->AddProxyStub(anonyStub, param);
}

void PrivacyManagerService::ReleaseDeathStub(int32_t callerPid)
{
    if (PermissionRecordManager::GetInstance().HasCallerInStartList(callerPid)) {
        return;
    }
    LOGI(PRI_DOMAIN, PRI_TAG, "No permission record from caller = %{public}d", callerPid);
    std::shared_ptr<ProxyDeathParam> param = std::make_shared<PrivacyManagerProxyDeathParam>(callerPid);
    if (param == nullptr) {
        LOGE(PRI_DOMAIN, PRI_TAG, "Create param failed.");
        return;
    }
    auto handler = GetProxyDeathHandler();
    if (handler == nullptr) {
        LOGE(PRI_DOMAIN, PRI_TAG, "Handler is nullptr.");
        return;
    }
    handler->ReleaseProxyByParam(param);
}

int32_t PrivacyManagerService::StartUsingPermission(
    const PermissionUsedTypeInfoParcel &infoParcel, const sptr<IRemoteObject>& anonyStub)
{
    uint32_t callingTokenID = IPCSkeleton::GetCallingTokenID();
    if ((AccessTokenKit::GetTokenTypeFlag(callingTokenID) == TOKEN_HAP) && (!IsSystemAppCalling())) {
        return PrivacyError::ERR_NOT_SYSTEM_APP;
    }
    if (!VerifyPermission(PERMISSION_USED_STATS)) {
        return PrivacyError::ERR_PERMISSION_DENIED;
    }

    int32_t callerPid = IPCSkeleton::GetCallingPid();
    ProcessProxyDeathStub(anonyStub, callerPid);
    return PermissionRecordManager::GetInstance().StartUsingPermission(infoParcel.info, callerPid);
}

int32_t PrivacyManagerService::StartUsingPermissionCallback(const PermissionUsedTypeInfoParcel &infoParcel,
    const sptr<IRemoteObject>& callback, const sptr<IRemoteObject>& anonyStub)
{
#ifdef HITRACE_NATIVE_ENABLE
    PRIVACY_SYNC_TRACE;
#endif
    uint32_t callingTokenID = IPCSkeleton::GetCallingTokenID();
    if ((AccessTokenKit::GetTokenTypeFlag(callingTokenID) == TOKEN_HAP) && (!IsSystemAppCalling())) {
        return PrivacyError::ERR_NOT_SYSTEM_APP;
    }
    if (!VerifyPermission(PERMISSION_USED_STATS)) {
        return PrivacyError::ERR_PERMISSION_DENIED;
    }

    int32_t callerPid = IPCSkeleton::GetCallingPid();
    ProcessProxyDeathStub(anonyStub, callerPid);
    return PermissionRecordManager::GetInstance().StartUsingPermission(infoParcel.info, callback, callerPid);
}

int32_t PrivacyManagerService::StopUsingPermission(
    AccessTokenID tokenId, int32_t pid, const std::string& permissionName, const std::string& enhancedIdentity)
{
    uint32_t callingTokenID = IPCSkeleton::GetCallingTokenID();
    if ((AccessTokenKit::GetTokenTypeFlag(callingTokenID) == TOKEN_HAP) && (!IsSystemAppCalling())) {
        return PrivacyError::ERR_NOT_SYSTEM_APP;
    }
    if (!VerifyPermission(PERMISSION_USED_STATS)) {
        return PrivacyError::ERR_PERMISSION_DENIED;
    }

    LOGI(PRI_DOMAIN, PRI_TAG, "Id: %{public}u, pid: %{public}d, perm: %{public}s, enhancedIdentity: %{public}s",
        tokenId, pid, permissionName.c_str(), enhancedIdentity.c_str());
    int32_t callerPid = IPCSkeleton::GetCallingPid();
    int32_t ret = PermissionRecordManager::GetInstance().StopUsingPermission(
        tokenId, pid, permissionName, callerPid, enhancedIdentity);
    if (ret != Constant::SUCCESS) {
        return ret;
    }
    ReleaseDeathStub(callerPid);
    return ret;
}

#ifdef REMOTE_PRIVACY_ENABLE
int32_t PrivacyManagerService::StartRemoteUsingPermission(const RemotePermissionUsedInfoParcel &infoParcel,
    const sptr<IRemoteObject>& anonyStub)
{
    uint32_t callingTokenID = IPCSkeleton::GetCallingTokenID();
    if ((AccessTokenKit::GetTokenTypeFlag(callingTokenID) == TOKEN_HAP) && (!IsSystemAppCalling())) {
        return PrivacyError::ERR_NOT_SYSTEM_APP;
    }
    if (!VerifyPermission(PERMISSION_USED_STATS)) {
        return PrivacyError::ERR_PERMISSION_DENIED;
    }

    int32_t callerPid = IPCSkeleton::GetCallingPid();
    LOGI(PRI_DOMAIN, PRI_TAG, "Caller pid = %{public}d.", callerPid);
    ProcessProxyDeathStub(anonyStub, callerPid);
    return PermissionRecordManager::GetInstance().StartRemoteUsingPermission(infoParcel.info, callerPid);
}

int32_t PrivacyManagerService::StopRemoteUsingPermission(const std::string& remoteDeviceId,
    const std::string& remoteDeviceName, const std::string& permissionName)
{
    uint32_t callingTokenID = IPCSkeleton::GetCallingTokenID();
    if ((AccessTokenKit::GetTokenTypeFlag(callingTokenID) == TOKEN_HAP) && (!IsSystemAppCalling())) {
        return PrivacyError::ERR_NOT_SYSTEM_APP;
    }
    if (!VerifyPermission(PERMISSION_USED_STATS)) {
        return PrivacyError::ERR_PERMISSION_DENIED;
    }

    LOGI(PRI_DOMAIN, PRI_TAG, "deviceId: %{public}s, perm: %{public}s",
        ConstantCommon::EncryptDevId(remoteDeviceId).c_str(), permissionName.c_str());
    int32_t callerPid = IPCSkeleton::GetCallingPid();
    int32_t ret = PermissionRecordManager::GetInstance().StopRemoteUsingPermission(
        remoteDeviceId, remoteDeviceName, permissionName, callerPid);
    if (ret != Constant::SUCCESS) {
        return ret;
    }
    ReleaseDeathStub(callerPid);
    return ret;
}

int32_t PrivacyManagerService::AddRemotePermissionUsedRecord(const RemoteAddPermParamInfoParcel& infoParcel)
{
#ifdef HITRACE_NATIVE_ENABLE
    PRIVACY_SYNC_TRACE;
#endif

    uint32_t callingTokenID = IPCSkeleton::GetCallingTokenID();
    if ((AccessTokenKit::GetTokenTypeFlag(callingTokenID) == TOKEN_HAP) && (!IsSystemAppCalling())) {
        return PrivacyError::ERR_NOT_SYSTEM_APP;
    }
    if (!VerifyPermission(PERMISSION_USED_STATS)) {
        return PrivacyError::ERR_PERMISSION_DENIED;
    }

    RemoteAddPermParamInfo info = infoParcel.info;
    return PermissionRecordManager::GetInstance().AddRemotePermissionUsedRecord(info);
}

int32_t PrivacyManagerService::AddRemotePermissionUsedRecordAsync(const RemoteAddPermParamInfoParcel& infoParcel)
{
    return AddRemotePermissionUsedRecord(infoParcel);
}

int32_t PrivacyManagerService::GetRemotePermissionUsedRecords(
    const PermissionUsedRequestParcel& request, PermissionUsedResultParcel& resultParcel)
{
    uint32_t callingTokenID = IPCSkeleton::GetCallingTokenID();
    if ((AccessTokenKit::GetTokenTypeFlag(callingTokenID) == TOKEN_HAP) && (!IsSystemAppCalling())) {
        return PrivacyError::ERR_NOT_SYSTEM_APP;
    }
    if (!VerifyPermission(PERMISSION_USED_STATS)) {
        return PrivacyError::ERR_PERMISSION_DENIED;
    }

    std::string permissionList;
    for (const auto& perm : request.request.permissionList) {
        permissionList.append(perm);
        permissionList.append(" ");
    }
    LOGI(PRI_DOMAIN, PRI_TAG,
        "Remote query - deviceId: %{public}s, timestamp: [%{public}s-%{public}s], flag: %{public}d, perm: %{public}s.",
        ConstantCommon::EncryptDevId(request.request.deviceId).c_str(),
        std::to_string(request.request.beginTimeMillis).c_str(), std::to_string(request.request.endTimeMillis).c_str(),
        request.request.flag, permissionList.c_str());

    int32_t callingUid = IPCSkeleton::GetCallingAppUid();
    int32_t callingUserId = callingUid / BASE_USER_RANGE;
    PermissionUsedResult permissionRecord;
    int32_t ret = PermissionRecordManager::GetInstance().GetRemotePermissionUsedRecords(
        request.request, callingUserId, permissionRecord);
    resultParcel.result = permissionRecord;
    return ret;
}
#endif

#ifdef PRIVACY_BUNDLE_START_STOP_ENABLE
int32_t PrivacyManagerService::StartUsingPermission(
    const std::string& bundleName, const std::string& permissionName, const sptr<IRemoteObject>& anonyStub)
{
    uint32_t callingTokenID = IPCSkeleton::GetCallingTokenID();
    if ((AccessTokenKit::GetTokenTypeFlag(callingTokenID) == TOKEN_HAP) && (!IsSystemAppCalling())) {
        return PrivacyError::ERR_NOT_SYSTEM_APP;
    }
    if (!VerifyPermission(PERMISSION_USED_STATS)) {
        return PrivacyError::ERR_PERMISSION_DENIED;
    }

    int32_t callerPid = IPCSkeleton::GetCallingPid();
    LOGI(PRI_DOMAIN, PRI_TAG, "Bundle start: %{public}s, %{public}s, %{public}d.",
        bundleName.c_str(), permissionName.c_str(), callerPid);
    ProcessProxyDeathStub(anonyStub, callerPid);
    return PermissionRecordManager::GetInstance().StartUsingPermission(bundleName, permissionName, callerPid);
}
#endif

#ifdef PRIVACY_BUNDLE_START_STOP_ENABLE
int32_t PrivacyManagerService::StopUsingPermission(
    const std::string& bundleName, const std::string& permissionName)
{
    uint32_t callingTokenID = IPCSkeleton::GetCallingTokenID();
    if ((AccessTokenKit::GetTokenTypeFlag(callingTokenID) == TOKEN_HAP) && (!IsSystemAppCalling())) {
        return PrivacyError::ERR_NOT_SYSTEM_APP;
    }
    if (!VerifyPermission(PERMISSION_USED_STATS)) {
        return PrivacyError::ERR_PERMISSION_DENIED;
    }

    int32_t callerPid = IPCSkeleton::GetCallingPid();
    LOGI(PRI_DOMAIN, PRI_TAG, "Bundle stop: %{public}s, %{public}s, %{public}d.",
        bundleName.c_str(), permissionName.c_str(), callerPid);
    int32_t ret = PermissionRecordManager::GetInstance().StopUsingPermission(bundleName, permissionName, callerPid);
    if (ret != Constant::SUCCESS) {
        return ret;
    }
    ReleaseDeathStub(callerPid);
    return ret;
}
#endif

int32_t PrivacyManagerService::RemovePermissionUsedRecords(
    AccessTokenID tokenId, const std::string& enhancedIdentity)
{
    uint32_t callingTokenID = IPCSkeleton::GetCallingTokenID();
    if ((AccessTokenKit::GetTokenTypeFlag(callingTokenID) == TOKEN_HAP) && (!IsSystemAppCalling())) {
        return PrivacyError::ERR_NOT_SYSTEM_APP;
    }
    if (!VerifyPermission(PERMISSION_USED_STATS) &&
        !VerifyPermission(REMOVE_PERMISSION_USED_RECORD)) {
        return PrivacyError::ERR_PERMISSION_DENIED;
    }

    LOGI(PRI_DOMAIN, PRI_TAG, "Id: %{public}u, enhancedIdentity: %{public}s", tokenId, enhancedIdentity.c_str());
    return PermissionRecordManager::GetInstance().RemovePermissionUsedRecords(tokenId, enhancedIdentity);
}

int32_t PrivacyManagerService::GetPermissionUsedRecords(
    const PermissionUsedRequestParcel& request, PermissionUsedResultParcel& resultParcel)
{
    uint32_t callingTokenID = IPCSkeleton::GetCallingTokenID();
    if ((AccessTokenKit::GetTokenTypeFlag(callingTokenID) == TOKEN_HAP) && (!IsSystemAppCalling())) {
        return PrivacyError::ERR_NOT_SYSTEM_APP;
    }
    if (!VerifyPermission(PERMISSION_USED_STATS)) {
        return PrivacyError::ERR_PERMISSION_DENIED;
    }

    std::string permissionList;
    for (const auto& perm : request.request.permissionList) {
        permissionList.append(perm);
        permissionList.append(" ");
    }
    LOGI(PRI_DOMAIN, PRI_TAG, "Id: %{public}d, timestamp: [%{public}s-%{public}s], flag: %{public}d, perm: %{public}s.",
        request.request.tokenId, std::to_string(request.request.beginTimeMillis).c_str(),
        std::to_string(request.request.endTimeMillis).c_str(), request.request.flag, permissionList.c_str());

    PermissionUsedResult permissionRecord;
    int32_t ret =  PermissionRecordManager::GetInstance().GetPermissionUsedRecords(request.request, permissionRecord);
    resultParcel.result = permissionRecord;
    return ret;
}

int32_t PrivacyManagerService::GetPermissionUsedRecordsAsync(
    const PermissionUsedRequestParcel& request, const sptr<OnPermissionUsedRecordCallback>& callback)
{
    uint32_t callingTokenID = IPCSkeleton::GetCallingTokenID();
    if ((AccessTokenKit::GetTokenTypeFlag(callingTokenID) == TOKEN_HAP) && (!IsSystemAppCalling())) {
        return PrivacyError::ERR_NOT_SYSTEM_APP;
    }
    if (!VerifyPermission(PERMISSION_USED_STATS)) {
        return PrivacyError::ERR_PERMISSION_DENIED;
    }

    LOGD(PRI_DOMAIN, PRI_TAG, "Id: %{public}d", request.request.tokenId);
    return PermissionRecordManager::GetInstance().GetPermissionUsedRecordsAsync(request.request, callback);
}

int32_t PrivacyManagerService::RegisterPermActiveStatusCallback(
    const std::vector<std::string>& permList, const sptr<IRemoteObject>& callback, int32_t type)
{
    uint32_t callingTokenID = IPCSkeleton::GetCallingTokenID();
    if ((AccessTokenKit::GetTokenTypeFlag(callingTokenID) == TOKEN_HAP) && (!IsSystemAppCalling())) {
        return PrivacyError::ERR_NOT_SYSTEM_APP;
    }
    if (!VerifyPermission(PERMISSION_USED_STATS)) {
        return PrivacyError::ERR_PERMISSION_DENIED;
    }

    if (permList.size() > PERM_LIST_SIZE_MAX) {
        LOGE(PRI_DOMAIN, PRI_TAG, "PermList oversize");
        return PrivacyError::ERR_OVERSIZE;
    }
    if (!IsValidCallbackRegisterType(type)) {
        return PrivacyError::ERR_PARAM_INVALID;
    }

    return PermissionRecordManager::GetInstance().RegisterPermActiveStatusCallback(
        IPCSkeleton::GetCallingTokenID(), permList, callback, type);
}

int32_t PrivacyManagerService::ResponseDumpCommand(int32_t fd, const std::vector<std::u16string>& args)
{
    if (args.size() < 2) { // 2 :need two args 0:command 1:tokenId
        return ERR_INVALID_VALUE;
    }
    long long tokenId = atoll(static_cast<const char*>(Str16ToStr8(args.at(1)).c_str()));
    PermissionUsedRequest request;
    if (tokenId <= 0) {
        return ERR_INVALID_VALUE;
    }
    request.tokenId = static_cast<uint32_t>(tokenId);
    request.flag = FLAG_PERMISSION_USAGE_SUMMARY;
    PermissionUsedResult result;
    if (PermissionRecordManager::GetInstance().GetPermissionUsedRecords(request, result) != 0) {
        return ERR_INVALID_VALUE;
    }
    std::string infos;
    if (result.bundleRecords.empty() || result.bundleRecords[0].permissionRecords.empty()) {
        dprintf(fd, "No Record \n");
        return ERR_OK;
    }
    size_t size = result.bundleRecords[0].permissionRecords.size();
    infos.append("{\n");
    infos.append(R"(  "permissionRecord": [)");
    infos.append("\n");
    for (size_t index = 0; index < size; index++) {
        infos.append("    {\n");
        infos.append(R"(      "bundleName": ")" + result.bundleRecords[0].bundleName + R"(")" + ",\n");
        std::string isRemoteStr = (result.bundleRecords[0].isRemote ? "true" : "false");
        infos.append(R"(      "isRemote": )" + isRemoteStr + ",\n");
        infos.append(R"(      "permissionName": ")" + result.bundleRecords[0].permissionRecords[index].permissionName +
                    R"(")" + ",\n");
        time_t lastAccessTime = static_cast<time_t>(result.bundleRecords[0].permissionRecords[index].lastAccessTime);
        infos.append(R"(      "lastAccessTime": )" + std::to_string(lastAccessTime) + ",\n");
        infos.append(R"(      "lastAccessDuration": )" +
                    std::to_string(result.bundleRecords[0].permissionRecords[index].lastAccessDuration) + ",\n");
        infos.append(R"(      "accessCount": )" +
            std::to_string(result.bundleRecords[0].permissionRecords[index].accessCount) + "\n");
        infos.append("    }");
        if (index != (size - 1)) {
            infos.append(",");
        }
        infos.append("\n");
    }
    infos.append("  ]\n");
    infos.append("}");
    dprintf(fd, "%s\n", infos.c_str());
    return ERR_OK;
}

int32_t PrivacyManagerService::Dump(int32_t fd, const std::vector<std::u16string>& args)
{
    if (fd < 0) {
        LOGE(PRI_DOMAIN, PRI_TAG, "Dump fd invalid value");
        return ERR_INVALID_VALUE;
    }
    int32_t ret = ERR_OK;
    dprintf(fd, "Privacy Dump:\n");
    if (args.size() == 0) {
        dprintf(fd, "please use hidumper -s said -a '-h' command help\n");
        return ret;
    }
    std::string arg0 = Str16ToStr8(args.at(0));
    if (arg0.compare("-h") == 0) {
        dprintf(fd, "Usage:\n");
        dprintf(fd, "       -h: command help\n");
        dprintf(fd, "       -t <TOKEN_ID>: according to specific token id dump permission used records\n");
    } else if (arg0.compare("-t") == 0) {
        ret = PrivacyManagerService::ResponseDumpCommand(fd, args);
    } else {
        dprintf(fd, "please use hidumper -s said -a '-h' command help\n");
        ret = ERR_INVALID_VALUE;
    }
    return ret;
}

int32_t PrivacyManagerService::UnRegisterPermActiveStatusCallback(const sptr<IRemoteObject>& callback)
{
    uint32_t callingTokenID = IPCSkeleton::GetCallingTokenID();
    if ((AccessTokenKit::GetTokenTypeFlag(callingTokenID) == TOKEN_HAP) && (!IsSystemAppCalling())) {
        return PrivacyError::ERR_NOT_SYSTEM_APP;
    }
    if (!VerifyPermission(PERMISSION_USED_STATS)) {
        return PrivacyError::ERR_PERMISSION_DENIED;
    }

    return PermissionRecordManager::GetInstance().UnRegisterPermActiveStatusCallback(callback);
}

int32_t PrivacyManagerService::IsAllowedUsingPermission(AccessTokenID tokenId, const std::string& permissionName,
    int32_t pid, bool& isAllowed)
{
#ifdef HITRACE_NATIVE_ENABLE
    PRIVACY_SYNC_TRACE;
#endif
    uint32_t callingTokenID = IPCSkeleton::GetCallingTokenID();
    if ((AccessTokenKit::GetTokenTypeFlag(callingTokenID) == TOKEN_HAP) && (!IsSystemAppCalling())) {
        LOGE(PRI_DOMAIN, PRI_TAG, "Permission denied(tokenID=%{public}d)", callingTokenID);
        return PrivacyError::ERR_NOT_SYSTEM_APP;
    }
    if (!VerifyPermission(PERMISSION_USED_STATS)) {
        return PrivacyError::ERR_PERMISSION_DENIED;
    }

    isAllowed = PermissionRecordManager::GetInstance().IsAllowedUsingPermission(tokenId, permissionName, pid);
    return ERR_OK;
}

int32_t PrivacyManagerService::SetMutePolicy(uint32_t policyType, uint32_t callerType, bool isMute,
    AccessTokenID tokenID)
{
    AccessTokenID callingTokenID = IPCSkeleton::GetCallingTokenID();
    if ((AccessTokenKit::GetTokenTypeFlag(callingTokenID) != TOKEN_NATIVE) &&
        (AccessTokenKit::GetTokenTypeFlag(callingTokenID) != TOKEN_SHELL)) {
        return PrivacyError::ERR_PERMISSION_DENIED;
    }

    if (!VerifyPermission(SET_MUTE_POLICY)) {
        return PrivacyError::ERR_PERMISSION_DENIED;
    }

    LOGI(PRI_DOMAIN, PRI_TAG, "PolicyType %{public}d, callerType %{public}d, isMute %{public}d, tokenId %{public}u",
        policyType, callerType, isMute, tokenID);
    return PermissionRecordManager::GetInstance().SetMutePolicy(
        static_cast<PolicyType>(policyType), static_cast<CallerType>(callerType), isMute, tokenID);
}

int32_t PrivacyManagerService::SetHapWithFGReminder(uint32_t tokenId, bool isAllowed)
{
    if (!VerifyPermission(SET_FOREGROUND_HAP_REMINDER)) {
        return PrivacyError::ERR_PERMISSION_DENIED;
    }

    LOGI(PRI_DOMAIN, PRI_TAG, "Id: %{public}d, isAllowed: %{public}d", tokenId, isAllowed);
    return PermissionRecordManager::GetInstance().SetHapWithFGReminder(tokenId, isAllowed);
}

int32_t PrivacyManagerService::GetPermissionUsedTypeInfos(const AccessTokenID tokenId,
    const std::string& permissionName, std::vector<PermissionUsedTypeInfoParcel>& resultsParcel)
{
    uint32_t callingTokenID = IPCSkeleton::GetCallingTokenID();
    if ((AccessTokenKit::GetTokenTypeFlag(callingTokenID) == TOKEN_HAP) && (!IsSystemAppCalling())) {
        return PrivacyError::ERR_NOT_SYSTEM_APP;
    }
    if (!VerifyPermission(PERMISSION_USED_STATS)) {
        return PrivacyError::ERR_PERMISSION_DENIED;
    }

    LOGD(PRI_DOMAIN, PRI_TAG, "Id: %{public}d, perm: %{public}s", tokenId, permissionName.c_str());
    std::vector<PermissionUsedTypeInfo> results;
    int32_t res = PermissionRecordManager::GetInstance().GetPermissionUsedTypeInfos(tokenId, permissionName, results);
    if (res != RET_SUCCESS) {
        return res;
    }

    for (const auto& result : results) {
        PermissionUsedTypeInfoParcel parcel;
        parcel.info = result;
        resultsParcel.emplace_back(parcel);
    }

    return RET_SUCCESS;
}

int32_t PrivacyManagerService::SetDisablePolicy(const std::string& permissionName, bool isDisable, int32_t userId)
{
    LOGI(PRI_DOMAIN, PRI_TAG, "Perm %{public}s, isDisable %{public}d, userId %{public}d.",
        permissionName.c_str(), isDisable, userId);

    if (!VerifyPermission(MANAGE_EDM_POLICY)) {
        LOGE(PRI_DOMAIN, PRI_TAG, "Caller without permission ohos.permission.MANAGE_EDM_POLICY!");
        return PrivacyError::ERR_PERMISSION_DENIED;
    }

    return PermissionRecordManager::GetInstance().SetDisablePolicy(permissionName, isDisable, userId);
}

int32_t PrivacyManagerService::GetDisablePolicy(const std::string& permissionName, bool& isDisable,
    int32_t userId)
{
    if (!VerifyPermission(GET_PERMISSION_POLICY)) {
        LOGE(PRI_DOMAIN, PRI_TAG, "Caller without permission ohos.permission.GET_PERMISSION_POLICY!");
        return PrivacyError::ERR_PERMISSION_DENIED;
    }

    return PermissionRecordManager::GetInstance().GetDisablePolicy(permissionName, isDisable, userId);
}

int32_t PrivacyManagerService::GetCurrUsingPermInfo(std::vector<ActiveChangeResponseParcel>& resultParcelList)
{
    uint32_t callingTokenID = IPCSkeleton::GetCallingTokenID();
    if (AccessTokenKit::GetTokenTypeFlag(callingTokenID) != TOKEN_NATIVE) {
        LOGE(PRI_DOMAIN, PRI_TAG, "TokenID %{public}u.", callingTokenID);
        return PrivacyError::ERR_PERMISSION_DENIED;
    }
    if (!VerifyPermission(PERMISSION_USED_STATS)) {
        LOGE(PRI_DOMAIN, PRI_TAG, "TokenID %{public}u.", callingTokenID);
        return PrivacyError::ERR_PERMISSION_DENIED;
    }
    std::vector<CurrUsingPermInfo> infoList;
    PermissionRecordManager::GetInstance().GetCurrUsingPermInfo(infoList);
    for (const auto& info : infoList) {
        ActiveChangeResponseParcel resultParcel;
        resultParcel.changeResponse = info;
        resultParcelList.emplace_back(resultParcel);
    }
    return RET_SUCCESS;
}

int32_t PrivacyManagerService::CheckPermissionInUse(const std::string& permissionName, bool& isUsing)
{
    uint32_t callingTokenID = IPCSkeleton::GetCallingTokenID();
    if ((AccessTokenKit::GetTokenTypeFlag(callingTokenID) == TOKEN_HAP) && (!IsSystemAppCalling())) {
        return PrivacyError::ERR_NOT_SYSTEM_APP;
    }
    if (!VerifyPermission(PERMISSION_USED_STATS)) {
        return PrivacyError::ERR_PERMISSION_DENIED;
    }
    if (permissionName.empty() || permissionName.length() > MAX_PERMISSION_NAME_LENGTH) {
        return PrivacyError::ERR_PARAM_INVALID;
    }

    return PermissionRecordManager::GetInstance().CheckPermissionInUse(permissionName, isUsing);
}

int32_t PrivacyManagerService::RegisterPermDisablePolicyCallback(const std::vector<std::string>& permList,
    const sptr<IRemoteObject>& callback)
{
    uint32_t callingTokenID = IPCSkeleton::GetCallingTokenID();

    if (!VerifyPermission(GET_PERMISSION_POLICY)) {
        LOGE(PRI_DOMAIN, PRI_TAG, "Caller without permission ohos.permission.GET_PERMISSION_POLICY!");
        return PrivacyError::ERR_PERMISSION_DENIED;
    }

    if (permList.size() > PERM_LIST_SIZE_MAX) {
        LOGE(PRI_DOMAIN, PRI_TAG, "PermList oversize");
        return PrivacyError::ERR_OVERSIZE;
    }

    return PermissionRecordManager::GetInstance().RegisterPermDisablePolicyCallback(callingTokenID, permList, callback);
}

int32_t PrivacyManagerService::UnRegisterPermDisablePolicyCallback(const sptr<IRemoteObject>& callback)
{
    if (!VerifyPermission(GET_PERMISSION_POLICY)) {
        LOGE(PRI_DOMAIN, PRI_TAG, "Caller without permission ohos.permission.GET_PERMISSION_POLICY!");
        return PrivacyError::ERR_PERMISSION_DENIED;
    }

    return PermissionRecordManager::GetInstance().UnRegisterPermDisablePolicyCallback(callback);
}

bool PrivacyManagerService::RetryPublishInner()
{
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        if (state_ == ServiceRunningState::STATE_RUNNING) {
            return true;
        }
    }
    bool ret = Publish(DelayedSingleton<PrivacyManagerService>::GetInstance().get());
    if (ret) {
        std::lock_guard<std::mutex> lock(stateMutex_);
        state_ = ServiceRunningState::STATE_RUNNING;
        LOGI(PRI_DOMAIN, PRI_TAG, "Congratulations, PrivacyManagerService retry start successfully!");
        return true;
    }
    return false;
}

static void RetryPublish()
{
    for (int32_t i = 1; i <= ASYNC_RETRY_COUNT; i++) {
        if (DelayedSingleton<PrivacyManagerService>::GetInstance()->RetryPublishInner()) {
            g_publishRetryRunning = false;
            return;
        }

        LOGE(PRI_DOMAIN, PRI_TAG, "Failed to publish service, retry!");
        if (i % ASYNC_RETRY_DFX_COUNT == 0) {
            HiSysEventWrite(HiviewDFX::HiSysEvent::Domain::ACCESS_TOKEN, "ACCESSTOKEN_SERVICE_START_ERROR",
                HiviewDFX::HiSysEvent::EventType::FAULT, "SCENE_CODE", 0, // SA_PUBLISH_FAILED
                "ERROR_CODE", PUBLISH_ERROR_CODE, "ERROR_MSG", "privacy_service Publish failed");
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(ASYNC_RETRY_TIMES_MS));
    }
    DelayedSingleton<PrivacyManagerService>::GetInstance()->NotifyOnStartFailed(PUBLISH_ERROR_CODE);
    g_publishRetryRunning = false;
}

static void KickOffPublishRetry()
{
    if (g_publishRetryRunning.exchange(true)) {
        return;
    }
    std::thread publishThread(RetryPublish);
    publishThread.detach();
}

void PrivacyManagerService::NotifyOnStartFailed(int32_t errCode)
{
    if (!OnStartFail(errCode)) {
        LOGE(PRI_DOMAIN, PRI_TAG, "Failed to notify samgr of OnStart failure, errCode: %{public}d", errCode);
    }
}

void PrivacyManagerService::OnAddSystemAbility(int32_t systemAbilityId, const std::string& deviceId)
{
    LOGI(PRI_DOMAIN, PRI_TAG, "SaId is %{public}d", systemAbilityId);
#ifdef COMMON_EVENT_SERVICE_ENABLE
    if (systemAbilityId == COMMON_EVENT_SERVICE_ID) {
        PrivacyCommonEventSubscriber::RegisterEvent();
        PermissionRecordManager::GetInstance().SetLockScreenStatus(
            PermissionRecordManager::GetInstance().GetLockScreenStatus(true));
        PermissionRecordManager::GetInstance().SetScreenOn(
            PermissionRecordManager::GetInstance().IsScreenOn(true));
        return;
    }
#endif //COMMON_EVENT_SERVICE_ENABLE

    if (systemAbilityId == SCREENLOCK_SERVICE_ID) {
        int32_t lockScreenStatus = PermissionRecordManager::GetInstance().GetLockScreenStatus(true);
        PermissionRecordManager::GetInstance().SetLockScreenStatus(lockScreenStatus);
        return;
    }

    if (systemAbilityId == POWER_MANAGER_SERVICE_ID) {
        bool isScreenOn = PermissionRecordManager::GetInstance().IsScreenOn(true);
        PermissionRecordManager::GetInstance().SetScreenOn(isScreenOn);
        return;
    }

    std::lock_guard<std::mutex> lock(stateMutex_);
    if (systemAbilityId == ACCESS_TOKEN_MANAGER_SERVICE_ID && state_ != ServiceRunningState::STATE_RUNNING) {
        {
            std::lock_guard<std::mutex> lock(g_accessTokenRunningMutex);
            if (g_isAccessTokenRunning) {
                return;
            }
            g_isAccessTokenRunning = true;
        }
        for (int32_t i = 1; i <= RETRY_COUNT; i++) {
            bool ret = Publish(DelayedSingleton<PrivacyManagerService>::GetInstance().get());
            if (ret) {
                state_ = ServiceRunningState::STATE_RUNNING;
                break;
            }
            LOGE(PRI_DOMAIN, PRI_TAG, "Failed to publish service, retry!");
            std::this_thread::sleep_for(std::chrono::milliseconds(RETRY_TIMES_MS * i));
        }
        if (state_ != ServiceRunningState::STATE_RUNNING) {
            LOGE(PRI_DOMAIN, PRI_TAG, "Publish retry all failed!");
            state_ = ServiceRunningState::STATE_PUBLISH_FAILED;
            KickOffPublishRetry();
            return;
        }
        LOGI(PRI_DOMAIN, PRI_TAG, "Congratulations, PrivacyManagerService start successfully!");
        return;
    }
}

bool PrivacyManagerService::IsPrivilegedCalling() const
{
    // shell process is root in debug mode.
#ifndef ATM_BUILD_VARIANT_USER_ENABLE
    int32_t callingUid = IPCSkeleton::GetCallingAppUid();
    return callingUid == ROOT_UID;
#else
    return false;
#endif
}

bool PrivacyManagerService::IsAccessTokenCalling() const
{
    int32_t callingUid = IPCSkeleton::GetCallingAppUid();
    return callingUid == ACCESSTOKEN_UID;
}

bool PrivacyManagerService::IsSystemAppCalling() const
{
    uint64_t fullTokenId = IPCSkeleton::GetCallingFullTokenID();
    return TokenIDAttributes::IsSystemApp(fullTokenId);
}

bool PrivacyManagerService::VerifyPermission(const std::string& permission) const
{
    uint32_t callingTokenID = IPCSkeleton::GetCallingTokenID();
    if (AccessTokenKit::VerifyAccessToken(callingTokenID, permission) == PERMISSION_DENIED) {
        LOGE(PRI_DOMAIN, PRI_TAG, "Permission denied(callingTokenID=%{public}d)", callingTokenID);
        return false;
    }
    return true;
}

int32_t PrivacyManagerService::CallbackEnter(uint32_t code)
{
#ifdef HICOLLIE_ENABLE
    g_timerIdStack.push(HiviewDFX::XCollie::GetInstance().SetTimer(PRIVACY_TIMER_NAME, TIMEOUT,
        nullptr, nullptr, HiviewDFX::XCOLLIE_FLAG_LOG));
#endif // HICOLLIE_ENABLE
    return ERR_OK;
}

int32_t PrivacyManagerService::CallbackExit(uint32_t code, int32_t result)
{
#ifdef HICOLLIE_ENABLE
    if (!g_timerIdStack.empty()) {
        HiviewDFX::XCollie::GetInstance().CancelTimer(g_timerIdStack.top());
        g_timerIdStack.pop();
    }
#endif // HICOLLIE_ENABLE
    return ERR_OK;
}
} // namespace AccessToken
} // namespace Security
} // namespace OHOS
