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

#ifndef ACCESS_TOKEN_RD_DEVICE_CHECKER_H
#define ACCESS_TOKEN_RD_DEVICE_CHECKER_H

#include <mutex>
#include <sys/types.h>

namespace OHOS {
namespace Security {
namespace AccessToken {
class RdDeviceChecker final {
public:
    static bool IsRdDevice();

private:
    RdDeviceChecker() = default;
    ~RdDeviceChecker() = default;

    enum DeviceMode {
        NOT_INITIALIZE = 0,
        DEVICE_MODE_RD,
        DEVICE_MODE_NOT_RD
    };

    static constexpr int32_t CMDLINE_MAX_BUF_LEN = 4096;
    static constexpr const char* PROC_CMDLINE_FILE_PATH = "/proc/cmdline";

    static int32_t isRdDevice;
    static std::mutex rdDeviceMutex;

    static bool CheckDeviceMode(char *buf, ssize_t bufLen);
    static bool CheckEfuseStatus(char *buf, ssize_t bufLen);
    static void ParseCMDLine();
};
} // namespace AccessToken
} // namespace Security
} // namespace OHOS
#endif // ACCESS_TOKEN_RD_DEVICE_CHECKER_H
