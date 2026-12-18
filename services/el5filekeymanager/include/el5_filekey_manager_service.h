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

#ifndef EL5_FILEKEY_MANAGER_SERVICE_H
#define EL5_FILEKEY_MANAGER_SERVICE_H

#include <mutex>
#include <singleton.h>
#include <vector>

#include "nocopyable.h"

#include "accesstoken_kit.h"
#ifdef COMMON_EVENT_SERVICE_ENABLE
#include "el5_filkey_manager_subscriber.h"
#endif
#include "el5_filekey_manager_interface_stub.h"
#include "el5_filekey_service_ext_interface.h"
#ifdef EVENTHANDLER_ENABLE
#include "event_handler.h"
#endif

namespace OHOS {
namespace Security {
namespace AccessToken {
enum class ServiceRunningState { STATE_NOT_START, STATE_RUNNING };

class El5FilekeyManagerService : public El5FilekeyManagerInterfaceStub {
public:
    El5FilekeyManagerService();
    virtual ~El5FilekeyManagerService();

    int32_t Init(const std::string& startReason = "");
    void UnInit();

    int32_t AcquireAccess(DataLockType type) override;
    int32_t ReleaseAccess(DataLockType type) override;
    int32_t GenerateAppKey(uint32_t uid, const std::string& bundleName, std::string& keyId) override;
    int32_t DeleteAppKey(const std::string& bundleName, int32_t userId) override;
    int32_t SetFilePathPolicy() override;
    int32_t RegisterCallback(const sptr<El5FilekeyCallbackInterface> &callback) override;
    int32_t GenerateGroupIDKey(uint32_t uid, const std::string &groupID, std::string &keyId) override;
    int32_t DeleteGroupIDKey(uint32_t uid, const std::string &groupID) override;
    int32_t QueryAppKeyState(DataLockType type) override;
    int32_t LoadUserAppKey(int32_t userId, const LoadOptionIdl &option) override;
    int32_t AcquireUserAccess(int32_t userId,
        const sptr<El5FilekeyUserAccessResultInterface> &callback) override;
    int32_t ReleaseUserAccess(int32_t userId,
        const sptr<El5FilekeyUserAccessResultInterface> &callback) override;

    void OnAddSystemAbility(int32_t systemAbilityId, const std::string& deviceId);
    int32_t SetPolicyScreenLocked();
    int32_t HandleUserCommonEvent(const std::string &eventName, int32_t userId);
    void PostDelayedUnloadTask(uint32_t delayedTime);
    void CancelDelayedUnloadTask();
    int Dump(int fd, const std::vector<std::u16string>& args) override;
    int32_t CallbackEnter(uint32_t code) override;
    int32_t CallbackExit(uint32_t code, int32_t result) override;

private:
    ServiceRunningState serviceRunningState_ = ServiceRunningState::STATE_NOT_START;

    struct PendingUserAccess {
        int32_t userId;
        bool isAcquire;
        uint32_t taskId;
        sptr<El5FilekeyUserAccessResultInterface> callback;
    };
    class UserAccessCallbackDeathRecipient;

    bool IsSystemApp();
    int32_t CheckReqLockPermission(DataLockType type, bool& isApp);
    bool VerifyNativeCallingProcess(const std::string &validCaller, const AccessTokenID &callerTokenId);
    bool VerifyTrustedNativeCallingProcess(const std::vector<std::string> &validCallers,
        const AccessTokenID &callerTokenId);
    bool VerifyHapCallingProcess(int32_t userId, const std::string &validCaller, const AccessTokenID &callerTokenId);
    bool IsCallbackRetryWorthy(int32_t ret);
    int32_t RequestUserAccess(int32_t userId, bool isAcquire,
        const sptr<El5FilekeyUserAccessResultInterface> &callback);
    void ProcessUserAccess(int32_t userId, bool isAcquire, uint32_t taskId,
        const sptr<El5FilekeyUserAccessResultInterface> &callback);
    void NotifyUserAccessResult(int32_t userId, bool isAcquire, int32_t resultCode, uint32_t taskId,
        const sptr<El5FilekeyUserAccessResultInterface> &callback, int32_t retryCount);
    std::vector<PendingUserAccess> ErasePendingUserAccess(
        const std::function<bool(const PendingUserAccess &)> &match);
    void ReleasePendingUserAccess(const std::vector<PendingUserAccess> &removed);
    void RemovePendingUserAccess(const sptr<IRemoteObject> &remoteObject);
    void RemovePendingUserAccessByTaskId(uint32_t taskId);
    bool IsPendingUserAccessReferencing(const sptr<IRemoteObject> &remoteObject);
    void CleanupPendingUserAccess();
    void PostUserAccessTask(const std::function<void()> &task, uint32_t taskId, uint32_t delayMs);
    void TryPostDelayedUnloadTask();

    El5FilekeyServiceExtInterface* service_ = nullptr;
#ifdef COMMON_EVENT_SERVICE_ENABLE
    std::shared_ptr<El5FilekeyManagerSubscriber> subscriber_;
#endif
#ifdef EVENTHANDLER_ENABLE
    std::shared_ptr<AppExecFwk::EventHandler> unloadHandler_;
#endif
    void *handler_{ nullptr };
    std::mutex userAccessMutex_;
    std::vector<PendingUserAccess> pendingUserAccess_;
    sptr<UserAccessCallbackDeathRecipient> userAccessDeathRecipient_;
    uint32_t userAccessTaskId_ = 0;

    DISALLOW_COPY_AND_MOVE(El5FilekeyManagerService);
};
}  // namespace AccessToken
}  // namespace Security
}  // namespace OHOS
#endif  // EL5_FILEKEY_MANAGER_SERVICE_H
