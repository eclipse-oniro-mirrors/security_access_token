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

namespace OHOS {
namespace Security {
namespace AccessToken {
El5FilekeyUserAccessCallback::~El5FilekeyUserAccessCallback()
{
    El5FilekeyManagerClient::GetInstance().RemoveAllPendingUserAccessCallback(this);
}

ErrCode El5FilekeyUserAccessCallback::OnAcquireUserAccessResult(int32_t userId, int32_t resultCode)
{
    LOG_INFO("OnAcquireUserAccessResult userId:%{public}d resultCode:%{public}d.", userId, resultCode);
    El5FilekeyManagerClient::GetInstance().RemovePendingUserAccessCallback(this, userId, true);
    OnAcquireResult(userId, resultCode);
    return ERR_NONE;
}

ErrCode El5FilekeyUserAccessCallback::OnReleaseUserAccessResult(int32_t userId, int32_t resultCode)
{
    LOG_INFO("OnReleaseUserAccessResult userId:%{public}d resultCode:%{public}d.", userId, resultCode);
    El5FilekeyManagerClient::GetInstance().RemovePendingUserAccessCallback(this, userId, false);
    OnReleaseResult(userId, resultCode);
    return ERR_NONE;
}
}  // namespace AccessToken
}  // namespace Security
}  // namespace OHOS
