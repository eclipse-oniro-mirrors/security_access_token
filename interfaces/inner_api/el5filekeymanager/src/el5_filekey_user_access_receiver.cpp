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

#include "el5_filekey_user_access_receiver.h"

#include <atomic>

#include "el5_filekey_manager_client.h"
#include "el5_filekey_manager_log.h"
#include "el5_filekey_user_access_result_interface_stub.h"

namespace OHOS {
namespace Security {
namespace AccessToken {
namespace {
/**
 * @brief Internal IPC stub bridging the pure business receiver to the IDL result
 * interface. One stub is created per request, it guarantees the notification is
 * delivered at most once (no re-entry), and all result paths (the real delivery,
 * the service-death fallback and defensive late duplicates) go through the same
 * decorated entry: once guard -> remove pending record -> forward to business.
 */
class UserAccessResultStub : public El5FilekeyUserAccessResultInterfaceStub {
public:
    explicit UserAccessResultStub(const std::shared_ptr<El5FilekeyUserAccessResultReceiver> &receiver)
        : receiver_(receiver) {}
    ~UserAccessResultStub() override = default;

    ErrCode OnResult(int32_t resultCode) override
    {
        NotifyResult(resultCode);
        return ERR_NONE;
    }

    void NotifyResult(int32_t resultCode)
    {
        // notification callbacks are allowed to be invoked at most once per request
        bool expected = false;
        if (!notified_.compare_exchange_strong(expected, true)) {
            LOG_WARN("User access result already notified, ignore, resultCode:%{public}d.", resultCode);
            return;
        }
        LOG_INFO("Notify user access result, resultCode:%{public}d.", resultCode);
        El5FilekeyManagerClient::GetInstance().RemovePendingUserAccessCallback(this);
        if (receiver_ != nullptr) {
            receiver_->OnResult(resultCode);
        }
    }

private:
    std::shared_ptr<El5FilekeyUserAccessResultReceiver> receiver_;
    std::atomic<bool> notified_ { false };
};
} // namespace

sptr<El5FilekeyUserAccessResultInterface> CreateUserAccessResultStub(
    const std::shared_ptr<El5FilekeyUserAccessResultReceiver> &receiver)
{
    return sptr<UserAccessResultStub>::MakeSptr(receiver);
}
}  // namespace AccessToken
}  // namespace Security
}  // namespace OHOS
