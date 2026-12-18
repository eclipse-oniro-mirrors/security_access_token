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

#include <memory>

namespace OHOS {
namespace Security {
namespace AccessToken {
/**
 * @brief Business callback of the user access async result.
 * This is a pure C++ interface: it is not necessarily an IPC object, and the
 * IPC details are fully hidden inside the el5 filekey manager sdk.
 * Business services should inherit this class and implement OnAcquireResult
 * and OnReleaseResult to receive the async results of AcquireUserAccess and
 * ReleaseUserAccess.
 * The callback is kept alive by shared ownership until its result is delivered
 * (including the EFM_ERR_REMOTE_CONNECTION fallback when the service dies
 * before the result is delivered), or the request is rejected.
 */
class El5FilekeyUserAccessCallback {
public:
    virtual ~El5FilekeyUserAccessCallback() = default;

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
