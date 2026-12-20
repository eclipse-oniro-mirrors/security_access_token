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

#include "el5_filekey_callback.h"

#include "el5_filekey_manager_error.h"
#include "el5_filekey_manager_log.h"

namespace OHOS {
namespace Security {
namespace AccessToken {
UserAccessResultStub::UserAccessResultStub(
    const std::shared_ptr<El5FilekeyUserAccessResultReceiver> &receiver)
    : receiver_(receiver)
{}

UserAccessResultStub::~UserAccessResultStub()
{
    if (!isCalled_ && (receiver_ != nullptr)) {
        LOG_WARN("No valid result returned because system exception.");
        receiver_->OnResult(EFM_ERR_REMOTE_CONNECTION);
    }
}

ErrCode UserAccessResultStub::OnResult(int32_t resultCode)
{
    isCalled_ = true;
    if (receiver_ == nullptr) {
        LOG_ERROR("Receiver is nullptr.");
        return ERR_INVALID_VALUE;
    }
    receiver_->OnResult(resultCode);
    return ERR_OK;
}
}  // namespace AccessToken
}  // namespace Security
}  // namespace OHOS
