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

#include "uid_utils.h"

#include <atomic>
#include <cerrno>
#include <mutex>

#include "access_token.h"
#include "access_token_error.h"
#include "accesstoken_common_log.h"
#include "spm_setproc.h"

namespace OHOS {
namespace Security {
namespace AccessToken {
namespace {

constexpr int32_t INVALID_UID = -1;

// Query the SPM kernel version for the appUid/uid switch decision. The kernel SPM version
// is immutable at runtime, so the result is cached at this caller layer per review;
// failures are still logged on each uncached probe.
int32_t QuerySpmVersionForSharedUid(uint32_t& spmVersion)
{
#ifndef ATM_TEST_ENABLE
    static std::atomic<bool> hasCached{false};
    static std::atomic<int32_t> cachedRet{0};
    static std::atomic<uint32_t> cachedVersion{0};
    static std::mutex cacheMutex;

    if (hasCached.load(std::memory_order_acquire)) {
        spmVersion = cachedVersion.load(std::memory_order_acquire);
        return cachedRet.load(std::memory_order_acquire);
    }

    std::lock_guard<std::mutex> lock(cacheMutex);
    if (hasCached.load(std::memory_order_relaxed)) {
        spmVersion = cachedVersion.load(std::memory_order_relaxed);
        return cachedRet.load(std::memory_order_relaxed);
    }
#endif

    uint32_t version = 0;
    int32_t ret = SpmGetVersion(&version);
    if (ret != RET_SUCCESS) {
        LOGE(ATM_DOMAIN, ATM_TAG, "SpmGetVersion failed, ret=%{public}d, fallback to appUid.", ret);
    }
#ifndef ATM_TEST_ENABLE
    if (ret != RET_SUCCESS && ret != ENOTSUP && ret != EOPNOTSUPP) {
        // Transient failure: never cache it, retry the probe on the next call.
        return ret;
    }
    cachedVersion.store(version, std::memory_order_release);
    cachedRet.store(ret, std::memory_order_release);
    hasCached.store(true, std::memory_order_release);
#endif
    spmVersion = version;
    return ret;
}

} // namespace

bool ExtractBundleId(int32_t appUid, int32_t& bundleId)
{
    if (appUid < 0) {
        return false;
    }
    int32_t extracted = appUid % UID_TRANSFORM_DIVISOR;

    // Don't use a runtime-adjustable bundleIdMin here (system-parameter based),
    // which is invalid for existed bundleIds.
    if (extracted < BUNDLE_ID_MIN || extracted > BUNDLE_ID_MAX) {
        return false;
    }
    bundleId = extracted;
    return true;
}

int32_t ExtractUserId(int32_t appUid)
{
    return appUid / UID_TRANSFORM_DIVISOR;
}

int32_t ResolveHapUid(int32_t appUid, bool isSharedUid)
{
    if (appUid == INVALID_UID) {
        return INVALID_UID;
    }
    uint32_t spmVersion = 0;
    if (QuerySpmVersionForSharedUid(spmVersion) != RET_SUCCESS) {
        return appUid;
    }
    if (spmVersion < SPM_MIN_VERSION_SUPPORT_APPUID) {
        LOGD(ATM_DOMAIN, ATM_TAG, "Spm version %{public}u below switch version %{public}u, keep appUid form, "
            "appUid=%{public}d.", spmVersion, SPM_MIN_VERSION_SUPPORT_APPUID, appUid);
        return appUid;
    }
    int32_t uid = isSharedUid ? ExtractUserId(appUid) : appUid;
    LOGD(ATM_DOMAIN, ATM_TAG, "Resolved uid %{public}d from appUid %{public}d, switch flag %{public}d.",
        uid, appUid, isSharedUid);
    return uid;
}
} // namespace AccessToken
} // namespace Security
} // namespace OHOS
