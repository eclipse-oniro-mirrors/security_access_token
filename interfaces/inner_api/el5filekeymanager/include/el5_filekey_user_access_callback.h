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

#ifndef EL5_FILEKEY_USER_ACCESS_CALLBACK_H
#define EL5_FILEKEY_USER_ACCESS_CALLBACK_H

#include "el5_filekey_user_access_callback_interface_stub.h"

namespace OHOS {
namespace Security {
namespace AccessToken {
/**
 * @brief Base class of the user access async result callback.
 * Business services should inherit this class and implement OnAcquireResult
 * and OnReleaseResult to receive the async results of AcquireUserAccess and
 * ReleaseUserAccess.
 * When the el5 filekey manager service dies before the result is delivered,
 * the pending request of this callback will be notified with
 * EFM_ERR_REMOTE_CONNECTION (no new error code is introduced).
 */
class El5FilekeyUserAccessCallback : public El5FilekeyUserAccessCallbackInterfaceStub {
public:
    El5FilekeyUserAccessCallback() = default;
    ~El5FilekeyUserAccessCallback() override;

    /**
     * @brief Dispatch the acquire result, remove pending record, then call OnAcquireResult.
     */
    ErrCode OnAcquireUserAccessResult(int32_t userId, int32_t resultCode) override;
    /**
     * @brief Dispatch the release result, remove pending record, then call OnReleaseResult.
     */
    ErrCode OnReleaseUserAccessResult(int32_t userId, int32_t resultCode) override;

    /**
     * @brief Called with the async result of AcquireUserAccess.
     * @param userId The user id
     * @param resultCode error code, see el5_filekey_manager_error.h
     */
    virtual void OnAcquireResult(int32_t userId, int32_t resultCode) = 0;
    /**
     * @brief Called with the async result of ReleaseUserAccess.
     * @param userId The user id
     * @param resultCode error code, see el5_filekey_manager_error.h
     */
    virtual void OnReleaseResult(int32_t userId, int32_t resultCode) = 0;
};
}  // namespace AccessToken
}  // namespace Security
}  // namespace OHOS

#endif  // EL5_FILEKEY_USER_ACCESS_CALLBACK_H
