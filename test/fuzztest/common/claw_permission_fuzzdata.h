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

#ifndef TEST_FUZZTEST_COMMON_CLAW_PERMISSION_FUZZDATA_H
#define TEST_FUZZTEST_COMMON_CLAW_PERMISSION_FUZZDATA_H

#include <cstddef>
#include <string>

#include "claw_permission_info.h"
#include "fuzzer/FuzzedDataProvider.h"

namespace OHOS {
namespace Security {
namespace AccessToken {
namespace {
constexpr size_t MAX_CLAW_FUZZ_STRING_LENGTH = 64;
}

inline std::string ConsumeClawString(FuzzedDataProvider& provider)
{
    return provider.ConsumeRandomLengthString(MAX_CLAW_FUZZ_STRING_LENGTH);
}

} // namespace AccessToken
} // namespace Security
} // namespace OHOS

#endif // TEST_FUZZTEST_COMMON_CLAW_PERMISSION_FUZZDATA_H
