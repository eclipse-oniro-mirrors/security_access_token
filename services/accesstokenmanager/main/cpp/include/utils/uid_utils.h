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

#ifndef UID_UTILS_H
#define UID_UTILS_H

#include <cstdint>

namespace OHOS {
namespace Security {
namespace AccessToken {

// appUid layout: appUid = localId * UID_TRANSFORM_DIVISOR + bundleId, where the
// bundleId part stays within [BUNDLE_ID_MIN, BUNDLE_ID_MAX].
constexpr int32_t UID_TRANSFORM_DIVISOR = 200000;
constexpr int32_t BUNDLE_ID_MIN = 10000;
constexpr int32_t BUNDLE_ID_MAX = 65535;
// The kernel SPM capability switch version: versions below it keep the appUid form.
constexpr uint32_t SPM_MIN_VERSION_SUPPORT_APPUID = 2;

// Splits the bundleId part out of appUid; false when appUid is negative or the
// extracted value falls outside the fixed [BUNDLE_ID_MIN, BUNDLE_ID_MAX] range.
bool ExtractBundleId(int32_t appUid, int32_t& bundleId);

// The localId (user) part of appUid.
int32_t ExtractUserId(int32_t appUid);

// Resolves the runtime uid from appUid: INVALID_UID short-circuits; a failing kernel
// SPM version query or a version below the switch falls back to appUid; otherwise
// ExtractUserId(appUid) is returned only when isSharedUid is true.
int32_t ResolveHapUid(int32_t appUid, bool isSharedUid);

} // namespace AccessToken
} // namespace Security
} // namespace OHOS
#endif // UID_UTILS_H
