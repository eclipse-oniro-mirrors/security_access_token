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

#include "rd_device_checker.h"

#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <mutex>
#include <securec.h>
#include <unistd.h>

#include "accesstoken_common_log.h"

namespace OHOS {
namespace Security {
namespace AccessToken {
int32_t RdDeviceChecker::isRdDevice = RdDeviceChecker::NOT_INITIALIZE;
std::mutex RdDeviceChecker::rdDeviceMutex;

bool RdDeviceChecker::CheckDeviceMode(char *buf, ssize_t bufLen)
{
    bool status = false;
    char *onStr = strstr(buf, "oemmode=rd");
    char *offStr = strstr(buf, "oemmode=user");
    char *statusStr = strstr(buf, "oemmode=");
    if (onStr != nullptr && offStr != nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "cmdline attacked, both rd and user found, cmdline = %{private}s", buf);
    } else if (onStr == nullptr && offStr == nullptr) {
        LOGI(ATM_DOMAIN, ATM_TAG, "Not rd mode, cmdline = %{private}s", buf);
    } else if (offStr != nullptr && statusStr != nullptr && offStr != statusStr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "cmdline attacked, cmdline = %{private}s", buf);
    } else if (onStr != nullptr && offStr == nullptr) {
        status = true;
        LOGD(ATM_DOMAIN, ATM_TAG, "Oemode is rd");
    }
    return status;
}

bool RdDeviceChecker::CheckEfuseStatus(char *buf, ssize_t bufLen)
{
    bool status = false;
    char *onStr = strstr(buf, "efuse_status=1");
    char *offStr = strstr(buf, "efuse_status=0");
    char *statusStr = strstr(buf, "efuse_status=");
    if (onStr != nullptr && offStr != nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "cmdline attacked, both efused and not efused found, cmdline = %{private}s", buf);
    } else if (onStr == nullptr && offStr == nullptr) {
        LOGI(ATM_DOMAIN, ATM_TAG, "device is efused, cmdline = %{private}s", buf);
    } else if (offStr != nullptr && statusStr != nullptr && offStr != statusStr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "cmdline attacked, cmdline = %{private}s", buf);
    } else if (onStr != nullptr && offStr == nullptr) {
        status = true;
        LOGD(ATM_DOMAIN, ATM_TAG, "device is not efused");
    }
    return status;
}

void RdDeviceChecker::ParseCMDLine()
{
    int32_t fd = open(PROC_CMDLINE_FILE_PATH, O_RDONLY);
    if (fd < 0) {
        isRdDevice = DEVICE_MODE_NOT_RD;
        LOGE(ATM_DOMAIN, ATM_TAG, "open %{public}s failed, %{public}s",
            PROC_CMDLINE_FILE_PATH, strerror(errno));
        return;
    }
    fdsan_exchange_owner_tag(fd, 0, ATM_DOMAIN);
    char *buf = nullptr;
    int32_t status = DEVICE_MODE_NOT_RD;
    do {
        buf = static_cast<char *>(malloc(CMDLINE_MAX_BUF_LEN));
        if (buf == nullptr) {
            LOGE(ATM_DOMAIN, ATM_TAG, "Alloc buffer for reading cmdline failed.");
            break;
        }
        (void) memset_s(buf, CMDLINE_MAX_BUF_LEN, 0, CMDLINE_MAX_BUF_LEN);
        ssize_t bufLen = read(fd, buf, CMDLINE_MAX_BUF_LEN - 1);
        if (bufLen < 0) {
            LOGE(ATM_DOMAIN, ATM_TAG, "Read %{public}s failed, %{public}s.",
                PROC_CMDLINE_FILE_PATH, strerror(errno));
            break;
        }
        if (CheckDeviceMode(buf, bufLen) || CheckEfuseStatus(buf, bufLen)) {
            status = DEVICE_MODE_RD;
        }
    } while (0);
    isRdDevice = status;
    (void)fdsan_close_with_tag(fd, ATM_DOMAIN);
    free(buf);
}

bool RdDeviceChecker::IsRdDevice()
{
    std::lock_guard<std::mutex> lock(rdDeviceMutex);
    if (isRdDevice == NOT_INITIALIZE) {
        ParseCMDLine();
    }
    return isRdDevice == DEVICE_MODE_RD;
}
} // namespace AccessToken
} // namespace Security
} // namespace OHOS
