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

#ifndef EL5_FILEKEY_USER_ACCESS_RECEIVER_H
#define EL5_FILEKEY_USER_ACCESS_RECEIVER_H

#include <memory>

#include "el5_filekey_manager_error.h"
#include "el5_filekey_user_access_result_interface_stub.h"

namespace OHOS {
namespace Security {
namespace AccessToken {
/**
 * @brief Business receiver of the user access async result, a pure C++ interface.
 * Business services bind their own request context (such as the user id) inside
 * the implementation. OnResult is called exactly once per request, with the
 * business result (including caller and parameter validation results) or the
 * EFM_ERR_REMOTE_CONNECTION fallback when the service dies before delivery.
 */
class El5FilekeyUserAccessResultReceiver {
public:
    virtual ~El5FilekeyUserAccessResultReceiver() = default;

    /**
     * @brief Called exactly once with the async result of one request.
     * @param resultCode error code, see el5_filekey_manager_error.h
     */
    virtual void OnResult(int32_t resultCode) = 0;
};

/**
 * @brief Internal IPC stub bridging the pure business receiver to the IDL result
 * interface. One stub per request. When the service dies before the result is
 * delivered, the binder reference count drops to zero and the destructor
 * notifies the receiver with EFM_ERR_REMOTE_CONNECTION (see IDMCallbackService
 * of the account iam module for the reference pattern).
 */
class UserAccessResultStub : public El5FilekeyUserAccessResultInterfaceStub {
public:
    explicit UserAccessResultStub(const std::shared_ptr<El5FilekeyUserAccessResultReceiver> &receiver)
        : receiver_(receiver) {}

    ~UserAccessResultStub() override
    {
        if (!isCalled_ && (receiver_ != nullptr)) {
            receiver_->OnResult(EFM_ERR_REMOTE_CONNECTION);
        }
    }

    ErrCode OnResult(int32_t resultCode) override
    {
        isCalled_ = true;
        if (receiver_ == nullptr) {
            return ERR_INVALID_VALUE;
        }
        receiver_->OnResult(resultCode);
        return ERR_OK;
    }

private:
    std::shared_ptr<El5FilekeyUserAccessResultReceiver> receiver_;
    bool isCalled_ = false;
};
}  // namespace AccessToken
}  // namespace Security
}  // namespace OHOS

#endif  // EL5_FILEKEY_USER_ACCESS_RECEIVER_H
