/*
 * Copyright (c) 2024-2025 Huawei Device Co., Ltd.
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

#include "el5_filekey_manager_service.h"

#include <dlfcn.h>

#include <algorithm>

#ifdef COMMON_EVENT_SERVICE_ENABLE
#include "common_event_manager.h"
#include "common_event_support.h"
#endif
#include "el5_filekey_manager_error.h"
#include "el5_filekey_manager_log.h"
#include "el5_memory_manager.h"
#include "ipc_skeleton.h"
#include "iremote_object.h"
#include "iservice_registry.h"
#ifdef THEME_SCREENLOCK_MGR_ENABLE
#include "screenlock_manager.h"
#endif
#include "sys_binder.h"
#include "system_ability_definition.h"
#include "tokenid_kit.h"

namespace OHOS {
namespace Security {
namespace AccessToken {
namespace {
const std::string PROTECT_DATA_PERMISSION = "ohos.permission.PROTECT_SCREEN_LOCK_DATA";
const std::string MEDIA_DATA_PERMISSION = "ohos.permission.ACCESS_SCREEN_LOCK_MEDIA_DATA";
const std::string ALL_DATA_PERMISSION = "ohos.permission.ACCESS_SCREEN_LOCK_ALL_DATA";
const std::string TASK_ID = "el5FilekeyManagerUnload";
const std::string STORAGE_DAEMON = "storage_daemon";
const std::string FOUNDATION = "foundation";
const std::string SET_POLICY_CALLER = "com.ohos.medialibrary.medialibrarydata";
// Trusted native processes allowed to acquire or release the user key access lock.
// The ability manager service (SA 180) runs in the foundation process.
const std::vector<std::string> USER_ACCESS_CALLERS = {FOUNDATION};
constexpr uint32_t INSTALLS_UID = 3060;
constexpr uint32_t API_DELAY_TIME = 5 * 1000; // 5s
#ifdef THEME_SCREENLOCK_MGR_ENABLE
constexpr uint32_t SCREEN_ON_DELAY_TIME = 30 * 1000; // 30s
#endif
constexpr uint32_t USERID_MASK = 200000;
constexpr int32_t MAX_USER_ACCESS_CALLBACK_RETRY = 3;
constexpr uint32_t USER_ACCESS_RETRY_DELAY_MS = 50; // 50ms, 100ms, 200ms
static const int32_t SENDREQ_FAIL_ERR = 32;
const std::string USER_ACCESS_TASK_PREFIX = "el5UserAccessTask";
typedef El5FilekeyServiceExtInterface* (*GetExtInstance)(void);
}

class El5FilekeyManagerService::UserAccessCallbackDeathRecipient : public IRemoteObject::DeathRecipient {
public:
    explicit UserAccessCallbackDeathRecipient(El5FilekeyManagerService *owner) : owner_(owner) {}
    ~UserAccessCallbackDeathRecipient() override = default;
    void OnRemoteDied(const wptr<IRemoteObject> &object) override
    {
        if (owner_ != nullptr) {
            owner_->RemovePendingUserAccess(object.promote());
        }
    }
private:
    El5FilekeyManagerService *owner_;
};

El5FilekeyManagerService::El5FilekeyManagerService()
    : serviceRunningState_(ServiceRunningState::STATE_NOT_START)
{
    LOG_INFO("Instance created.");
}

El5FilekeyManagerService::~El5FilekeyManagerService()
{
    if (handler_) {
        dlclose(handler_);
        handler_ = nullptr;
    }
    LOG_INFO("Instance destroyed.");
}

int32_t El5FilekeyManagerService::Init(const std::string& startReason)
{
    LOG_INFO("Ready to init.");
    serviceRunningState_ = ServiceRunningState::STATE_RUNNING;

#ifdef EVENTHANDLER_ENABLE
    auto runner = AppExecFwk::EventRunner::Create(true, AppExecFwk::ThreadMode::FFRT);
    unloadHandler_ = std::make_shared<AppExecFwk::EventHandler>(runner);
#endif

    handler_ = dlopen("/system/lib64/libel5_filekey_manager_api.z.so", RTLD_LAZY);
    if (handler_ == nullptr) {
        LOG_ERROR("Policy not exist, just start service.");
        return EFM_SUCCESS;
    }

    GetExtInstance getExtInstance = reinterpret_cast<GetExtInstance>(dlsym(handler_, "GetExtInstance"));
    if (getExtInstance == nullptr) {
        LOG_ERROR("GetExtInstance failed.");
        return EFM_ERR_CALL_POLICY_FAILED;
    }

    service_ = getExtInstance();
    if (service_ == nullptr) {
        LOG_ERROR("Ext instance is null.");
        return EFM_ERR_CALL_POLICY_ERROR;
    }
    service_->SetStartReason(startReason);

    return EFM_SUCCESS;
}

void El5FilekeyManagerService::UnInit()
{
    LOG_INFO("UnInit start");
    if (service_) {
        service_->UnInit();
    }
    CleanupPendingUserAccess();
}

// CallbackEnter, if "option_stub_hooks on", is called per IPC call at entrance of OnRemoteRequest
int32_t El5FilekeyManagerService::CallbackEnter(uint32_t code)
{
    El5MemoryManager::GetInstance().AddFunctionRuningNum();
    return ERR_OK;
}

// CallbackExit, if "option_stub_hooks on", is called per IPC call at exit of OnRemoteRequest
int32_t El5FilekeyManagerService::CallbackExit(uint32_t code, int32_t result)
{
    El5MemoryManager::GetInstance().DecreaseFunctionRuningNum();
    return ERR_OK;
}

void El5FilekeyManagerService::OnAddSystemAbility(int32_t systemAbilityId, const std::string& deviceId)
{
    LOG_INFO("SaId %{public}d added", systemAbilityId);
#ifdef COMMON_EVENT_SERVICE_ENABLE
    if (systemAbilityId == COMMON_EVENT_SERVICE_ID) {
        if (subscriber_ == nullptr) {
            EventFwk::MatchingSkills matchingSkills;
            matchingSkills.AddEvent(EventFwk::CommonEventSupport::COMMON_EVENT_SCREEN_LOCKED);
            matchingSkills.AddEvent(EventFwk::CommonEventSupport::COMMON_EVENT_SCREEN_UNLOCKED);
            EventFwk::CommonEventSubscribeInfo subscribeInfo(matchingSkills);
            subscriber_ = std::make_shared<El5FilekeyManagerSubscriber>(subscribeInfo);
            bool ret = EventFwk::CommonEventManager::SubscribeCommonEvent(subscriber_);
            if (!ret) {
                LOG_ERROR("Subscribe common event failed.");
                subscriber_ = nullptr;
            }
        }
    }
#endif

#ifdef THEME_SCREENLOCK_MGR_ENABLE
    if (systemAbilityId == SCREENLOCK_SERVICE_ID) {
        // screen is unlocked, sa is called by USER_REMOVED, auto stop in 30s.
        bool isScreenLocked = ScreenLock::ScreenLockManager::GetInstance()->IsScreenLocked();
        El5MemoryManager::GetInstance().SetIsAllowUnloadService(!isScreenLocked);
        if (!isScreenLocked) {
            LOG_INFO("Init when screen is unlocked.");
            PostDelayedUnloadTask(SCREEN_ON_DELAY_TIME);
        }
    }
#endif

    if (service_ != nullptr) {
        service_->OnAddSystemAbility(systemAbilityId, deviceId);
    }
}

void El5FilekeyManagerService::PostDelayedUnloadTask(uint32_t delayedTime)
{
#ifdef EVENTHANDLER_ENABLE
    if (unloadHandler_ == nullptr) {
        LOG_ERROR("Unload handler is null.");
        return;
    }
    {
        std::lock_guard<std::mutex> lock(userAccessMutex_);
        if (!pendingUserAccess_.empty()) {
            LOG_INFO("Pending user access exists, skip unload scheduling.");
            return;
        }
    }
    auto task = []() {
        LOG_INFO("Start to unload el5_filekey_manager.");
        auto systemAbilityManager = SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
        if (systemAbilityManager == nullptr) {
            LOG_ERROR("GetSystemAbilityManager is null.");
            return;
        }

        int32_t ret = systemAbilityManager->UnloadSystemAbility(EL5_FILEKEY_MANAGER_SERVICE_ID);
        if (ret != ERR_OK) {
            LOG_ERROR("Unload el5_filekey_manager failed.");
            return;
        }
    };
    unloadHandler_->RemoveTask(TASK_ID);
    unloadHandler_->PostTask(task, TASK_ID, delayedTime);
#endif
}

void El5FilekeyManagerService::CancelDelayedUnloadTask()
{
#ifdef EVENTHANDLER_ENABLE
    if (unloadHandler_ != nullptr) {
        unloadHandler_->RemoveTask(TASK_ID);
    }
#endif
}

int32_t El5FilekeyManagerService::AcquireAccess(DataLockType type)
{
    LOG_INFO("Acquire type %{public}d.", type);
    bool isApp = true;
    int32_t ret = CheckReqLockPermission(type, isApp);
    if (ret != EFM_SUCCESS) {
        return ret;
    }

    if (service_ == nullptr) {
        LOG_ERROR("Failed to get policy.");
        PostDelayedUnloadTask(API_DELAY_TIME);
        return EFM_SUCCESS;
    }

    return service_->AcquireAccess(type, isApp);
}

int32_t El5FilekeyManagerService::ReleaseAccess(DataLockType type)
{
    LOG_INFO("Release type %{public}d.", type);
    bool isApp = true;
    int32_t ret = CheckReqLockPermission(type, isApp);
    if (ret != EFM_SUCCESS) {
        return ret;
    }

    if (service_ == nullptr) {
        LOG_ERROR("Failed to get policy.");
        PostDelayedUnloadTask(API_DELAY_TIME);
        return EFM_SUCCESS;
    }

    return service_->ReleaseAccess(type, isApp);
}

int32_t El5FilekeyManagerService::GenerateAppKey(uint32_t uid, const std::string& bundleName, std::string& keyId)
{
    LOG_INFO("Generate app key for %{public}s.", bundleName.c_str());
    if (IPCSkeleton::GetCallingUid() != INSTALLS_UID) {
        LOG_ERROR("Generate app key permission denied.");
        return EFM_ERR_NO_PERMISSION;
    }

    if (service_ == nullptr) {
        LOG_ERROR("Failed to get policy.");
        PostDelayedUnloadTask(API_DELAY_TIME);
        return EFM_SUCCESS;
    }

    return service_->GenerateAppKey(uid, bundleName, keyId);
}

int32_t El5FilekeyManagerService::DeleteAppKey(const std::string& bundleName, int32_t userId)
{
    LOG_INFO("Delete %{public}d's %{public}s app key.", userId, bundleName.c_str());
    if (userId < 0) {
        LOG_ERROR("UserId is invalid!");
        return EFM_ERR_INVALID_PARAMETER;
    }
    if (IPCSkeleton::GetCallingUid() != INSTALLS_UID) {
        LOG_ERROR("Delete app key permission denied.");
        return EFM_ERR_NO_PERMISSION;
    }

    if (service_ == nullptr) {
        LOG_ERROR("Failed to get policy.");
        PostDelayedUnloadTask(API_DELAY_TIME);
        return EFM_SUCCESS;
    }

    return service_->DeleteAppKey(bundleName, userId);
}

int32_t El5FilekeyManagerService::SetFilePathPolicy()
{
    int32_t userId = IPCSkeleton::GetCallingUid() / USERID_MASK;
    LOG_INFO("Set user %{public}d file path policy.", userId);
    if (!VerifyHapCallingProcess(userId, SET_POLICY_CALLER, IPCSkeleton::GetCallingTokenID())) {
        LOG_ERROR("Set file path policy permission denied.");
        return EFM_ERR_NO_PERMISSION;
    }

    if (service_ == nullptr) {
        LOG_ERROR("Failed to get policy.");
        PostDelayedUnloadTask(API_DELAY_TIME);
        return EFM_SUCCESS;
    }

    return service_->SetFilePathPolicy(userId);
}

int32_t El5FilekeyManagerService::RegisterCallback(const sptr<El5FilekeyCallbackInterface> &callback)
{
    LOG_INFO("Register callback.");
    if (!VerifyNativeCallingProcess(FOUNDATION, IPCSkeleton::GetCallingTokenID())) {
        LOG_ERROR("Register callback permission denied.");
        return EFM_ERR_NO_PERMISSION;
    }

    if (service_ == nullptr) {
        LOG_ERROR("Failed to get policy.");
        PostDelayedUnloadTask(API_DELAY_TIME);
        return EFM_SUCCESS;
    }

    return service_->RegisterCallback(callback);
}

int32_t El5FilekeyManagerService::GenerateGroupIDKey(uint32_t uid, const std::string &groupID, std::string &keyId)
{
    LOG_INFO("Generate groupID for %{public}s.", groupID.c_str());
    if (IPCSkeleton::GetCallingUid() != INSTALLS_UID) {
        LOG_ERROR("Generate groupID permission denied.");
        return EFM_ERR_NO_PERMISSION;
    }

    if (service_ == nullptr) {
        LOG_ERROR("Failed to get policy.");
        PostDelayedUnloadTask(API_DELAY_TIME);
        return EFM_SUCCESS;
    }

    return service_->GenerateGroupIDKey(uid, groupID, keyId);
}

int32_t El5FilekeyManagerService::DeleteGroupIDKey(uint32_t uid, const std::string &groupID)
{
    LOG_INFO("Delete %{public}d's %{public}s app key.", uid, groupID.c_str());
    if (IPCSkeleton::GetCallingUid() != INSTALLS_UID) {
        LOG_ERROR("Delete app key permission denied.");
        return EFM_ERR_NO_PERMISSION;
    }

    if (service_ == nullptr) {
        LOG_ERROR("Failed to get policy.");
        PostDelayedUnloadTask(API_DELAY_TIME);
        return EFM_SUCCESS;
    }

    return service_->DeleteGroupIDKey(uid, groupID);
}

int32_t El5FilekeyManagerService::QueryAppKeyState(DataLockType type)
{
    LOG_INFO("Query type %{public}d.", type);
    bool isApp = true;
    int32_t ret = CheckReqLockPermission(type, isApp);
    if (ret != EFM_SUCCESS) {
        return ret;
    }

    if (service_ == nullptr) {
        LOG_ERROR("Failed to get policy.");
        PostDelayedUnloadTask(API_DELAY_TIME);
        return EFM_SUCCESS;
    }

    return service_->QueryAppKeyState(type, isApp);
}

int32_t El5FilekeyManagerService::LoadUserAppKey(int32_t userId, const LoadOptionIdl &option)
{
    LOG_INFO("Load user %{public}d app key, isLoadAllKeys:%{public}d.", userId, option.isLoadAllKeys);
    if (!VerifyNativeCallingProcess(STORAGE_DAEMON, IPCSkeleton::GetCallingTokenID())) {
        LOG_ERROR("Load user app key permission denied.");
        return EFM_ERR_NO_PERMISSION;
    }
    if (userId < 0) {
        LOG_ERROR("UserId is invalid!");
        return EFM_ERR_INVALID_PARAMETER;
    }
    if (service_ == nullptr) {
        LOG_ERROR("Failed to get policy.");
        PostDelayedUnloadTask(API_DELAY_TIME);
        return EFM_SUCCESS;
    }

    LoadOption loadOption;
    loadOption.isLoadAllKeys = option.isLoadAllKeys;
    return service_->LoadUserAppKey(userId, loadOption);
}

int32_t El5FilekeyManagerService::AcquireUserAccess(int32_t userId,
    const sptr<El5FilekeyUserAccessCallbackInterface> &callback)
{
    LOG_INFO("Acquire user %{public}d access.", userId);
    if (!VerifyTrustedNativeCallingProcess(USER_ACCESS_CALLERS, IPCSkeleton::GetCallingTokenID())) {
        LOG_ERROR("Acquire user access permission denied.");
        return EFM_ERR_NO_PERMISSION;
    }
    if (userId < 0 || callback == nullptr) {
        LOG_ERROR("Acquire user access params are invalid!");
        return EFM_ERR_INVALID_PARAMETER;
    }
    CancelDelayedUnloadTask();
    uint32_t taskId = 0;
    {
        std::lock_guard<std::mutex> lock(userAccessMutex_);
        taskId = ++userAccessTaskId_;
    }
    RegisterPendingUserAccess(userId, true, callback, taskId);
    auto task = [this, userId, taskId, callback]() {
        ProcessUserAccess(userId, true, taskId, callback);
    };
    PostUserAccessTask(task, taskId, 0);
    return EFM_SUCCESS;
}

int32_t El5FilekeyManagerService::ReleaseUserAccess(int32_t userId,
    const sptr<El5FilekeyUserAccessCallbackInterface> &callback)
{
    LOG_INFO("Release user %{public}d access.", userId);
    if (!VerifyTrustedNativeCallingProcess(USER_ACCESS_CALLERS, IPCSkeleton::GetCallingTokenID())) {
        LOG_ERROR("Release user access permission denied.");
        return EFM_ERR_NO_PERMISSION;
    }
    if (userId < 0 || callback == nullptr) {
        LOG_ERROR("Release user access params are invalid!");
        return EFM_ERR_INVALID_PARAMETER;
    }
    CancelDelayedUnloadTask();
    uint32_t taskId = 0;
    {
        std::lock_guard<std::mutex> lock(userAccessMutex_);
        taskId = ++userAccessTaskId_;
    }
    RegisterPendingUserAccess(userId, false, callback, taskId);
    auto task = [this, userId, taskId, callback]() {
        ProcessUserAccess(userId, false, taskId, callback);
    };
    PostUserAccessTask(task, taskId, 0);
    return EFM_SUCCESS;
}

void El5FilekeyManagerService::RegisterPendingUserAccess(int32_t userId, bool isAcquire,
    const sptr<El5FilekeyUserAccessCallbackInterface> &callback, uint32_t taskId)
{
    sptr<UserAccessCallbackDeathRecipient> recipient;
    {
        std::lock_guard<std::mutex> lock(userAccessMutex_);
        if (userAccessDeathRecipient_ == nullptr) {
            userAccessDeathRecipient_ = sptr<UserAccessCallbackDeathRecipient>::MakeSptr(this);
        }
        recipient = userAccessDeathRecipient_;
        PendingUserAccess pending = { userId, isAcquire, 0, taskId, callback };
        pendingUserAccess_.emplace_back(pending);
    }
    // binder calls are executed outside userAccessMutex_ to avoid blocking other paths
    if (callback->AsObject() == nullptr) {
        LOG_WARN("Callback remote object is null, death notify unavailable, taskId:%{public}u.", taskId);
    } else if (recipient == nullptr) {
        LOG_WARN("Death recipient is null, death notify unavailable, taskId:%{public}u.", taskId);
    } else {
        callback->AsObject()->AddDeathRecipient(recipient);
    }
    El5MemoryManager::GetInstance().AddFunctionRuningNum();
    LOG_INFO("Register pending user access, userId:%{public}d isAcquire:%{public}d taskId:%{public}u.",
        userId, isAcquire, taskId);
}

void El5FilekeyManagerService::ProcessUserAccess(int32_t userId, bool isAcquire, uint32_t taskId,
    const sptr<El5FilekeyUserAccessCallbackInterface> &callback)
{
    int32_t ret = EFM_SUCCESS;
    if (service_ != nullptr) {
        ret = isAcquire ? service_->AcquireUserAccess(userId) : service_->ReleaseUserAccess(userId);
    } else {
        LOG_ERROR("Failed to get policy.");
    }
    if (ret != EFM_SUCCESS) {
        LOG_ERROR("Process user access failed, userId:%{public}d isAcquire:%{public}d ret:%{public}d "
            "taskId:%{public}u.", userId, isAcquire, ret, taskId);
    } else {
        LOG_INFO("Process user access succeeded, userId:%{public}d isAcquire:%{public}d taskId:%{public}u.",
            userId, isAcquire, taskId);
    }
    NotifyUserAccessResult(userId, isAcquire, ret, taskId, callback, 0);
}

void El5FilekeyManagerService::NotifyUserAccessResult(int32_t userId, bool isAcquire, int32_t resultCode,
    uint32_t taskId, const sptr<El5FilekeyUserAccessCallbackInterface> &callback, int32_t retryCount)
{
    {
        std::lock_guard<std::mutex> lock(userAccessMutex_);
        auto it = std::find_if(pendingUserAccess_.begin(), pendingUserAccess_.end(),
            [taskId](const PendingUserAccess &pending) { return pending.taskId == taskId; });
        if (it == pendingUserAccess_.end()) {
            LOG_INFO("Pending user access is cleaned, taskId:%{public}u.", taskId);
            return;
        }
    }
    int32_t ret = isAcquire ? callback->OnAcquireUserAccessResult(userId, resultCode)
        : callback->OnReleaseUserAccessResult(userId, resultCode);
    if (ret != ERR_NONE) {
        if (IsCallbackRetryWorthy(ret) && retryCount < MAX_USER_ACCESS_CALLBACK_RETRY) {
            uint32_t delay = USER_ACCESS_RETRY_DELAY_MS * (retryCount + 1); // 50ms, 100ms, 200ms
            LOG_WARN("Notify user access result failed, userId:%{public}d taskId:%{public}u ret:%{public}d "
                "retry:%{public}d delay:%{public}u.", userId, taskId, ret, retryCount, delay);
            auto task = [this, userId, isAcquire, resultCode, taskId, callback, retryCount]() {
                NotifyUserAccessResult(userId, isAcquire, resultCode, taskId, callback, retryCount + 1);
            };
            PostUserAccessTask(task, taskId, delay);
            return;
        }
        LOG_ERROR("Notify user access result failed permanently, userId:%{public}d taskId:%{public}u ret:%{public}d "
            "retry:%{public}d.", userId, taskId, ret, retryCount);
    } else {
        LOG_INFO("Notify user access result done, userId:%{public}d isAcquire:%{public}d resultCode:%{public}d "
            "taskId:%{public}u.", userId, isAcquire, resultCode, taskId);
    }
    RemovePendingUserAccessByTaskId(taskId);
    TryPostDelayedUnloadTask();
}

void El5FilekeyManagerService::RemovePendingUserAccess(const sptr<IRemoteObject> &remoteObject)
{
    if (remoteObject == nullptr) {
        return;
    }
    std::vector<uint32_t> removedTaskIds;
    std::vector<sptr<IRemoteObject>> removedObjects;
    {
        std::lock_guard<std::mutex> lock(userAccessMutex_);
        auto it = pendingUserAccess_.begin();
        while (it != pendingUserAccess_.end()) {
            if (it->callback != nullptr && it->callback->AsObject() == remoteObject) {
                removedTaskIds.emplace_back(it->taskId);
                if (std::find(removedObjects.begin(), removedObjects.end(), it->callback->AsObject()) ==
                    removedObjects.end()) {
                    removedObjects.emplace_back(it->callback->AsObject());
                }
                it = pendingUserAccess_.erase(it);
            } else {
                ++it;
            }
        }
    }
    // binder calls are executed outside userAccessMutex_ to avoid blocking other paths
    for (const auto &object : removedObjects) {
        if (object != nullptr && userAccessDeathRecipient_ != nullptr) {
            object->RemoveDeathRecipient(userAccessDeathRecipient_);
        }
    }
    for (uint32_t taskId : removedTaskIds) {
        El5MemoryManager::GetInstance().DecreaseFunctionRuningNum();
#ifdef EVENTHANDLER_ENABLE
        if (unloadHandler_ != nullptr) {
            unloadHandler_->RemoveTask(USER_ACCESS_TASK_PREFIX + std::to_string(taskId));
        }
#endif
    }
    if (!removedTaskIds.empty()) {
        LOG_INFO("Remove pending user access by callback death, count:%{public}zu taskIds:%{public}zu.",
            removedTaskIds.size(), removedTaskIds.size());
        TryPostDelayedUnloadTask();
    }
}

void El5FilekeyManagerService::RemovePendingUserAccessByTaskId(uint32_t taskId)
{
    bool removed = false;
    sptr<IRemoteObject> remoteObject = nullptr;
    {
        std::lock_guard<std::mutex> lock(userAccessMutex_);
        auto it = std::find_if(pendingUserAccess_.begin(), pendingUserAccess_.end(),
            [taskId](const PendingUserAccess &pending) { return pending.taskId == taskId; });
        if (it != pendingUserAccess_.end()) {
            remoteObject = (it->callback != nullptr) ? it->callback->AsObject() : nullptr;
            pendingUserAccess_.erase(it);
            removed = true;
        }
    }
    // binder calls are executed outside userAccessMutex_ to avoid blocking other paths
    if (removed) {
        El5MemoryManager::GetInstance().DecreaseFunctionRuningNum();
        if (remoteObject != nullptr && userAccessDeathRecipient_ != nullptr &&
            !IsPendingUserAccessReferencing(remoteObject)) {
            remoteObject->RemoveDeathRecipient(userAccessDeathRecipient_);
        }
        LOG_INFO("Remove pending user access by taskId:%{public}u.", taskId);
    }
}

bool El5FilekeyManagerService::IsPendingUserAccessReferencing(const sptr<IRemoteObject> &remoteObject)
{
    std::lock_guard<std::mutex> lock(userAccessMutex_);
    return std::any_of(pendingUserAccess_.begin(), pendingUserAccess_.end(),
        [&remoteObject](const PendingUserAccess &pending) {
            return pending.callback != nullptr && pending.callback->AsObject() == remoteObject;
        });
}

void El5FilekeyManagerService::CleanupPendingUserAccess()
{
    std::vector<sptr<El5FilekeyUserAccessCallbackInterface>> callbacks;
    std::vector<uint32_t> taskIds;
    {
        std::lock_guard<std::mutex> lock(userAccessMutex_);
        for (auto &pending : pendingUserAccess_) {
            callbacks.emplace_back(pending.callback);
            taskIds.emplace_back(pending.taskId);
        }
        pendingUserAccess_.clear();
    }
    for (size_t i = 0; i < callbacks.size(); i++) {
        El5MemoryManager::GetInstance().DecreaseFunctionRuningNum();
        if (callbacks[i] != nullptr && callbacks[i]->AsObject() != nullptr &&
            userAccessDeathRecipient_ != nullptr) {
            callbacks[i]->AsObject()->RemoveDeathRecipient(userAccessDeathRecipient_);
        }
#ifdef EVENTHANDLER_ENABLE
        if (unloadHandler_ != nullptr) {
            unloadHandler_->RemoveTask(USER_ACCESS_TASK_PREFIX + std::to_string(taskIds[i]));
        }
#endif
    }
    if (!taskIds.empty()) {
        LOG_INFO("Cleanup pending user access on uninit, count:%{public}zu.", taskIds.size());
    }
}

void El5FilekeyManagerService::PostUserAccessTask(const std::function<void()> &task, uint32_t taskId,
    uint32_t delayMs)
{
#ifdef EVENTHANDLER_ENABLE
    if (unloadHandler_ != nullptr) {
        std::string taskName = USER_ACCESS_TASK_PREFIX + std::to_string(taskId);
        unloadHandler_->RemoveTask(taskName);
        unloadHandler_->PostTask(task, taskName, delayMs);
        return;
    }
#endif
    LOG_WARN("Event handler unavailable, process user access task synchronously, taskId:%{public}u.", taskId);
    task(); // fallback: process synchronously when event handler is unavailable
}

void El5FilekeyManagerService::TryPostDelayedUnloadTask()
{
    {
        std::lock_guard<std::mutex> lock(userAccessMutex_);
        if (!pendingUserAccess_.empty()) {
            return;
        }
    }
    PostDelayedUnloadTask(API_DELAY_TIME);
}

bool El5FilekeyManagerService::IsCallbackRetryWorthy(int32_t ret)
{
    return ret == BR_DEAD_REPLY || ret == BR_FAILED_REPLY || ret == SENDREQ_FAIL_ERR;
}

bool El5FilekeyManagerService::IsSystemApp()
{
    uint64_t fullTokenId = IPCSkeleton::GetCallingFullTokenID();
    return TokenIdKit::IsSystemAppByFullTokenID(fullTokenId);
}

int32_t El5FilekeyManagerService::CheckReqLockPermission(DataLockType type, bool& isApp)
{
    int32_t ret = EFM_ERR_NO_PERMISSION;
    AccessTokenID callingTokenID = IPCSkeleton::GetCallingTokenID();
    isApp = AccessTokenKit::GetTokenTypeFlag(callingTokenID) == ATokenTypeEnum::TOKEN_HAP;
    switch (type) {
        case DataLockType::DEFAULT_DATA:
            if (!isApp || (AccessTokenKit::VerifyAccessToken(callingTokenID, PROTECT_DATA_PERMISSION) !=
                PermissionState::PERMISSION_GRANTED)) {
                LOG_ERROR("Data protection is not enabled.");
                ret = EFM_ERR_FIND_ACCESS_FAILED;
            } else {
                ret = EFM_SUCCESS;
            }
            break;
        case DataLockType::MEDIA_DATA:
            if (isApp && !IsSystemApp()) {
                ret = EFM_ERR_NOT_SYSTEM_APP;
                LOG_ERROR("Not system app.");
            } else {
                if (AccessTokenKit::VerifyAccessToken(callingTokenID, MEDIA_DATA_PERMISSION) !=
                    PermissionState::PERMISSION_GRANTED) {
                    LOG_ERROR("Acquire or release type %{public}d permission denied.", type);
                } else {
                    ret = EFM_SUCCESS;
                }
            }
            break;
        case DataLockType::ALL_DATA:
            if (isApp && !IsSystemApp()) {
                ret = EFM_ERR_NOT_SYSTEM_APP;
                LOG_ERROR("Not system app.");
            } else {
                if (AccessTokenKit::VerifyAccessToken(callingTokenID, ALL_DATA_PERMISSION) !=
                    PermissionState::PERMISSION_GRANTED) {
                    LOG_ERROR("Acquire or release type %{public}d permission denied.", type);
                } else {
                    ret = EFM_SUCCESS;
                }
            }
            break;
        default:
            break;
    }
    return ret;
}

bool El5FilekeyManagerService::VerifyNativeCallingProcess(const std::string &validCaller,
    const AccessTokenID &callerTokenId)
{
    AccessTokenID tokenId = AccessTokenKit::GetNativeTokenId(validCaller);
    return tokenId == callerTokenId;
}

bool El5FilekeyManagerService::VerifyTrustedNativeCallingProcess(const std::vector<std::string> &validCallers,
    const AccessTokenID &callerTokenId)
{
    for (const auto &validCaller : validCallers) {
        if (VerifyNativeCallingProcess(validCaller, callerTokenId)) {
            return true;
        }
    }
    return false;
}

bool El5FilekeyManagerService::VerifyHapCallingProcess(int32_t userId, const std::string &validCaller,
    const AccessTokenID &callerTokenId)
{
    AccessTokenID tokenId = AccessTokenKit::GetHapTokenID(userId, validCaller, 0);
    return tokenId == callerTokenId;
}

int32_t El5FilekeyManagerService::SetPolicyScreenLocked()
{
    LOG_INFO("Service SetPolicyScreenLocked");
    if (service_ == nullptr) {
        LOG_ERROR("Failed to get policy.");
        PostDelayedUnloadTask(API_DELAY_TIME);
        return EFM_SUCCESS;
    }
    return service_->SetPolicyScreenLocked();
}

int32_t El5FilekeyManagerService::HandleUserCommonEvent(const std::string &eventName, int32_t userId)
{
    LOG_INFO("Service handle event:%{public}s userId:%{public}d", eventName.c_str(), userId);
    if (service_ == nullptr) {
        LOG_ERROR("Failed to get policy.");
        PostDelayedUnloadTask(API_DELAY_TIME);
        return EFM_SUCCESS;
    }
    return service_->HandleUserCommonEvent(eventName, userId);
}

int El5FilekeyManagerService::Dump(int fd, const std::vector<std::u16string>& args)
{
    LOG_INFO("El5FilekeyManager Dump");
    if (fd < 0) {
        return EFM_ERR_INVALID_PARAMETER;
    }

    dprintf(fd, "El5FilekeyManager Dump:\n");
    std::string arg0 = ((args.size() == 0) ? "" : Str16ToStr8(args.at(0)));
    if (arg0.compare("-h") == 0) {
        dprintf(fd, "Usage:\n");
        dprintf(fd, "       -h: command help\n");
        dprintf(fd, "       -a: dump all el5 data information \n");
        return EFM_SUCCESS;
    }

    if (service_ == nullptr) {
        LOG_ERROR("Failed to get policy.");
        PostDelayedUnloadTask(API_DELAY_TIME);
        return EFM_SUCCESS;
    }
    LOG_INFO("Start dump data");
    service_->DumpData(fd, args);

    return EFM_SUCCESS;
}
}  // namespace AccessToken
}  // namespace Security
}  // namespace OHOS
