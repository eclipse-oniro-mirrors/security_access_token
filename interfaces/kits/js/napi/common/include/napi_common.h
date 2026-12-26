/*
 * Copyright (c) 2022-2026 Huawei Device Co., Ltd.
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

#ifndef  INTERFACES_PRIVACY_KITS_NAPI_COMMON_H
#define  INTERFACES_PRIVACY_KITS_NAPI_COMMON_H

#include "access_token.h"
#include "napi_hisysevent_adapter.h"
#include "napi/native_api.h"
#include "napi/native_node_api.h"
#include <thread>

namespace OHOS {
namespace Security {
namespace AccessToken {
constexpr int32_t ASYNC_CALL_BACK_VALUES_NUM = 2;
constexpr int32_t ASYNC_CALL_BACK_PARAM_ERROR = 0;
constexpr int32_t ASYNC_CALL_BACK_PARAM_DATA = 1;

bool IsCurrentThread(std::thread::id threadId);
bool CompareCallbackRef(const napi_env env, napi_ref subscriberRef, napi_ref unsubscriberRef, std::thread::id threadId);
bool ParseBool(const napi_env& env, const napi_value& value, bool& result);
bool ParseInt32(const napi_env& env, const napi_value& value, int32_t& result);
bool ParseInt64(const napi_env& env, const napi_value& value, int64_t& result);
bool ParseUint32(const napi_env& env, const napi_value& value, uint32_t& result);
bool ParseString(const napi_env& env, const napi_value& value, std::string& result);
bool ParseStringArray(const napi_env& env, const napi_value& value, std::vector<std::string>& result);
bool ParseAccessTokenIDArray(const napi_env& env, const napi_value& value, std::vector<AccessTokenID>& result);
bool ParseCallback(const napi_env& env, const napi_value& value, napi_ref& result);
bool IsArray(const napi_env& env, const napi_value& value);
bool CheckType(const napi_env& env, const napi_value& value, const napi_valuetype& type);
bool IsUndefinedOrNull(const napi_env& env, const napi_value& value);
bool IsUndefined(const napi_env& env, const napi_value& value);
bool IsNull(const napi_env& env, const napi_value& value);
bool IsNeedParseProperty(
    const napi_env& env, const napi_value& value, const std::string& key, napi_value& property);

std::string TransPermissionsToString(const std::vector<std::string>& permList);
// Check permissions only for input-related dialogs (triggered by InputMethodExtensionContext).
// Only ohos.permission.CAMERA, ohos.permission.MICROPHONE and ohos.permission.READ_PASTEBOARD are allowed.
// For non-input dialogs (isInputDialog is false), returns true without checking.
// When isInputDialog is true and any permission is out of the allowlist, returns false and fills
// invalidPermission with the first disallowed permission name.
bool CheckPermissionsForInputDialog(const std::vector<std::string>& permissions, bool isInputDialog,
    std::string& invalidPermission);
}  // namespace AccessToken
}  // namespace Security
}  // namespace OHOS
#endif /* INTERFACES_PRIVACY_KITS_NAPI_COMMON_H */

