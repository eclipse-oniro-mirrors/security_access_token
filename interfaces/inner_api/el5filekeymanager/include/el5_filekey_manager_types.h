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

#ifndef EL5FILEKEYMANAGER_INCLUDE_EL5_FILEKEY_MANAGER_TYPES_H
#define EL5FILEKEYMANAGER_INCLUDE_EL5_FILEKEY_MANAGER_TYPES_H

namespace OHOS {
namespace Security {
namespace AccessToken {
/**
 * @brief Option for loading user app keys.
 */
struct LoadOption {
    bool isLoadAllKeys = true;
};

/**
 * @brief Option for unloading user app keys.
 */
struct UnloadOption {
    bool isUnloadImmediately = true;
};
}  // namespace AccessToken
}  // namespace Security
}  // namespace OHOS

#endif  // EL5FILEKEYMANAGER_INCLUDE_EL5_FILEKEY_MANAGER_TYPES_H
