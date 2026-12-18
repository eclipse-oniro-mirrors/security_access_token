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

#include "el5_filekey_user_access_callback.h"

#include "el5_filekey_manager_client.h"
#include "el5_filekey_manager_log.h"
#include "el5_filekey_user_access_callback_interface_stub.h"

namespace OHOS {
namespace Security {
namespace AccessToken {
namespace {
/**
 * @brief Internal binder stub bridging the pure business callback to the IPC callback
 * interface. It owns the business callback by shared ownership while the request is
 * pending, removes the pending record when the result is delivered, and forwards the
 * result to the business callback.
 */
class UserAccessCallbackStub : public El5FilekeyUserAccessCallbackInterfaceStub {
public:
    explicit UserAccessCallbackStub(const std::shared_ptr<El5FilekeyUserAccessCallback> &callback)
        : callback_(callback) {}
    ~UserAccessCallbackStub() override = default;

    ErrCode OnAcquireUserAccessResult(int32_t userId, int32_t resultCode) override
    {
        LOG_INFO("OnAcquireUserAccessResult userId:%{public}d resultCode:%{public}d.", userId, resultCode);
        El5FilekeyManagerClient::GetInstance().RemovePendingUserAccessCallback(this, userId, true);
        if (callback_ != nullptr) {
            callback_->OnAcquireResult(userId, resultCode);
        }
        return ERR_NONE;
    }

    ErrCode OnReleaseUserAccessResult(int32_t userId, int32_t resultCode) override
    {
        LOG_INFO("OnReleaseUserAccessResult userId:%{public}d resultCode:%{public}d.", userId, resultCode);
        El5FilekeyManagerClient::GetInstance().RemovePendingUserAccessCallback(this, userId, false);
        if (callback_ != nullptr) {
            callback_->OnReleaseResult(userId, resultCode);
        }
        return ERR_NONE;
    }

private:
    std::shared_ptr<El5FilekeyUserAccessCallback> callback_;
};
} // namespace

sptr<El5FilekeyUserAccessCallbackInterface> CreateUserAccessCallbackStub(
    const std::shared_ptr<El5FilekeyUserAccessCallback> &callback)
{
    return sptr<UserAccessCallbackStub>::MakeSptr(callback);
}
}  // namespace AccessToken
}  // namespace Security
}  // namespace OHOS
