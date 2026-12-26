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

#ifndef TEST_PERMISSION_PICKER_H
#define TEST_PERMISSION_PICKER_H

#include <set>
#include <string>

#include "access_token.h"
#include "permission_map.h"

namespace OHOS {
namespace Security {
namespace AccessToken {
namespace TestPermissionPicker {
inline std::string PickAclSystemBasicPermission(const std::set<std::string>& exclude = {})
{
    size_t total = GetDefPermissionsSize();
    for (uint32_t code = 0; code < total; ++code) {
        PermissionBriefDef def;
        GetPermissionBriefDef(code, def);
        std::string name = (def.permissionName == nullptr) ? "" : def.permissionName;
        if (name.empty() || !def.isEnable || def.hasValue) {
            continue;
        }
        if ((def.availableLevel != APL_SYSTEM_BASIC) ||
            (def.availableType != ATokenAvailableTypeEnum::NORMAL) ||
            (def.grantMode != SYSTEM_GRANT)) {
            continue;
        }
        if (exclude.find(name) != exclude.end()) {
            continue;
        }
        return name;
    }
    return "";
}

inline std::string PickHasValuePermission(const std::set<std::string>& exclude = {})
{
    size_t total = GetDefPermissionsSize();
    for (uint32_t code = 0; code < total; ++code) {
        PermissionBriefDef def;
        GetPermissionBriefDef(code, def);
        std::string name = (def.permissionName == nullptr) ? "" : def.permissionName;
        if (name.empty() || !def.isEnable || !def.hasValue) {
            continue;
        }
        if (exclude.find(name) != exclude.end()) {
            continue;
        }
        return name;
    }
    return "";
}

inline std::string PickNormalGrantPermission(const std::set<std::string>& exclude = {})
{
    size_t total = GetDefPermissionsSize();
    for (uint32_t code = 0; code < total; ++code) {
        PermissionBriefDef def;
        GetPermissionBriefDef(code, def);
        std::string name = (def.permissionName == nullptr) ? "" : def.permissionName;
        if (name.empty() || !def.isEnable || def.hasValue) {
            continue;
        }
        if ((def.availableLevel != APL_NORMAL) ||
            (def.availableType != ATokenAvailableTypeEnum::NORMAL) ||
            (def.grantMode != SYSTEM_GRANT)) {
            continue;
        }
        if (exclude.find(name) != exclude.end()) {
            continue;
        }
        return name;
    }
    return "";
}
} // namespace TestPermissionPicker
} // namespace AccessToken
} // namespace Security
} // namespace OHOS
#endif // TEST_PERMISSION_PICKER_H
