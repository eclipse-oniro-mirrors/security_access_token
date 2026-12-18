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

namespace OHOS {
namespace Security {
namespace AccessToken {
/**
 * @brief Business receiver of the user access async result.
 * This is a pure C++ interface designed for business callers: it deliberately
 * diverges from the internal IDL callback design (name and shape), the IPC
 * details are fully hidden inside the el5 filekey manager sdk.
 * Business services inherit this class and bind their own request context
 * (such as the user id and the request type), then OnResult is called exactly
 * once per request with the final result:
 * - the business result of the request, or
 * - EFM_ERR_REMOTE_CONNECTION when the service dies before the result is
 *   delivered (the death notification goes through the same single entry).
 * The receiver is kept alive by shared ownership until its result is notified,
 * or the request is rejected.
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
}  // namespace AccessToken
}  // namespace Security
}  // namespace OHOS

#endif  // EL5_FILEKEY_USER_ACCESS_RECEIVER_H
