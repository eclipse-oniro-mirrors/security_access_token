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

#include "async_verify_executor.h"
#ifdef IS_SUPPORT_HAP_RUNNING
#include "bundle_verify_helper.h"
#endif

#include <chrono>
#include <utility>

#include "access_token_db_operator.h"
#include "accesstoken_common_log.h"
#include "multiple_mode_utils.h"

namespace OHOS {
namespace Security {
namespace AccessToken {

void VerifyContext::ReleaseData()
{
    hapTokenInfoMap.clear();
    bundleInfoMap.clear();
    bundleNoCachedInfoMap.clear();
    requestedPermData.clear();
    extendedPermMap.clear();
    undefinedPermMap.clear();
    bundleSignInfoMap.clear();
    preAuthBootMap.clear();
    preAuthReconcileMap.clear();
    isVerifiedMap.clear();
    isVerifyingMap.clear();
}

AsyncVerifyExecutor::AsyncVerifyExecutor(const std::string& name)
    : name_(name) {}

AsyncVerifyExecutor::~AsyncVerifyExecutor() = default;

void AsyncVerifyExecutor::SetIdleExitSeconds(int32_t seconds)
{
    idleExitSeconds_ = seconds;
}

void AsyncVerifyExecutor::SetHandleBatchCompleteFunc(HandleBatchCompleteFunc func)
{
    handleBatchCompleteFunc_ = std::move(func);
}

void AsyncVerifyExecutor::SetHandleThreadExitFunc(HandleThreadExitFunc func)
{
    // Guarded by queueMutex_: the worker thread reads the handler at exit under the
    // same lock, and re-registration may happen while a worker is still running.
    std::lock_guard<std::mutex> lock(queueMutex_);
    handleThreadExitFunc_ = std::move(func);
}

bool AsyncVerifyExecutor::IsThreadFinished()
{
    std::lock_guard<std::mutex> lock(queueMutex_);
    return !workerAlive_;
}

void AsyncVerifyExecutor::Enqueue(const std::vector<std::string>& keys)
{
    if (keys.empty()) {
        return;
    }
    bool needSpawn = false;
    {
        std::lock_guard<std::mutex> lock(queueMutex_);
        for (const auto& key : keys) {
            queue_.emplace_back(key);
        }
        if (!workerAlive_) {
            workerAlive_ = true;
            needSpawn = true;
        }
    }
    queueCv_.notify_one();
    if (needSpawn) {
        std::thread([this]() {
            RunWorker();
        }).detach();
    }
}

int32_t AsyncVerifyExecutor::PreVerifyBundle(uint32_t tokenID)
{
    if (context_.hapTokenInfoMap.empty()) {
        return RET_SUCCESS;
    }
    std::string bundleName;
    int32_t mode = 0;
    {
        std::lock_guard<std::mutex> lock(context_.verifyMutex);
        auto tokenIter = context_.hapTokenInfoMap.find(tokenID);
        if (tokenIter == context_.hapTokenInfoMap.end()) {
            return RET_SUCCESS;
        }
        bundleName = tokenIter->second.bundleName;
        mode = static_cast<int32_t>(
            MultipleModeUtils::GetTokenMode(static_cast<int32_t>(tokenIter->second.instIndex)));
    }
    if (bundleName.empty()) {
        return RET_SUCCESS;
    }
    RunVerifyPipeline(MultipleModeUtils::GetBundleModeKey(bundleName, mode));
    return RET_SUCCESS;
}

int32_t AsyncVerifyExecutor::PreVerifyBundle(int32_t appUid)
{
    if (appUid <= 0 || context_.hapTokenInfoMap.empty()) {
        return RET_SUCCESS;
    }
    std::string bundleName;
    int32_t mode = 0;
    {
        std::lock_guard<std::mutex> lock(context_.verifyMutex);
        for (const auto& entry : context_.hapTokenInfoMap) {
            if (entry.second.appUid != appUid) {
                continue;
            }
            bundleName = entry.second.bundleName;
            mode = static_cast<int32_t>(
                MultipleModeUtils::GetTokenMode(static_cast<int32_t>(entry.second.instIndex)));
            break;
        }
    }
    if (bundleName.empty()) {
        return RET_SUCCESS;
    }
    RunVerifyPipeline(MultipleModeUtils::GetBundleModeKey(bundleName, mode));
    return RET_SUCCESS;
}

int32_t AsyncVerifyExecutor::PreVerifyBundle(const std::string& bundleName, int32_t instIndex)
{
    if (bundleName.empty()) {
        return RET_SUCCESS;
    }
    int32_t mode = static_cast<int32_t>(MultipleModeUtils::GetTokenMode(instIndex));
    RunVerifyPipeline(MultipleModeUtils::GetBundleModeKey(bundleName, mode));
    return RET_SUCCESS;
}

int32_t AsyncVerifyExecutor::PreVerifyBundle(const std::string& bundleName)
{
    if (bundleName.empty()) {
        return RET_SUCCESS;
    }
    for (int32_t mode = 0; mode <= 1; ++mode) {
        std::string key = MultipleModeUtils::GetBundleModeKey(bundleName, mode);
        {
            // Only the keys present in this executor's context are pre-verified, one pass
            // per mode (the pipeline runs inline on the caller thread).
            std::lock_guard<std::mutex> lock(context_.verifyMutex);
            if (context_.bundleInfoMap.find(key) == context_.bundleInfoMap.end()) {
                continue;
            }
        }
        RunVerifyPipeline(key);
    }
    return RET_SUCCESS;
}

bool AsyncVerifyExecutor::IsVerifiedLocked(const std::string& key) const
{
    return context_.isVerifiedMap.count(key) > 0 && context_.isVerifiedMap.at(key);
}

void AsyncVerifyExecutor::SetVerifiedLocked(const std::string& key, bool verified)
{
    context_.isVerifiedMap[key] = verified;
}

bool AsyncVerifyExecutor::IsVerifyingLocked(const std::string& key) const
{
    return context_.isVerifyingMap.count(key) > 0 && context_.isVerifyingMap.at(key);
}

void AsyncVerifyExecutor::SetVerifyingLocked(const std::string& key, bool verifying)
{
    context_.isVerifyingMap[key] = verifying;
}

bool AsyncVerifyExecutor::HasKeyLocked(const std::string& key) const
{
    return context_.isVerifiedMap.find(key) != context_.isVerifiedMap.end();
}

void AsyncVerifyExecutor::RemoveKeyLocked(const std::string& key)
{
    context_.isVerifiedMap.erase(key);
    context_.isVerifyingMap.erase(key);
}

void AsyncVerifyExecutor::ClearStateLocked()
{
    context_.isVerifiedMap.clear();
    context_.isVerifyingMap.clear();
}

bool AsyncVerifyExecutor::IsVerified(const std::string& key)
{
    std::lock_guard<std::mutex> lock(context_.verifyMutex);
    return IsVerifiedLocked(key);
}

void AsyncVerifyExecutor::SetVerified(const std::string& key, bool verified)
{
    std::lock_guard<std::mutex> lock(context_.verifyMutex);
    SetVerifiedLocked(key, verified);
}

bool AsyncVerifyExecutor::IsVerifying(const std::string& key)
{
    std::lock_guard<std::mutex> lock(context_.verifyMutex);
    return IsVerifyingLocked(key);
}

void AsyncVerifyExecutor::SetVerifying(const std::string& key, bool verifying)
{
    std::lock_guard<std::mutex> lock(context_.verifyMutex);
    SetVerifyingLocked(key, verifying);
}

bool AsyncVerifyExecutor::WaitForNotVerifying(const std::string& key, int32_t timeoutSeconds)
{
    std::unique_lock<std::mutex> lock(context_.verifyMutex);
    if (!IsVerifyingLocked(key)) {
        return true;
    }
    return context_.verifyCondition.wait_for(lock, std::chrono::seconds(timeoutSeconds),
        [this, &key]() { return !IsVerifyingLocked(key); });
}

void AsyncVerifyExecutor::NotifyStateAll()
{
    context_.verifyCondition.notify_all();
}

bool AsyncVerifyExecutor::HasPendingItems()
{
    std::lock_guard<std::mutex> lock(queueMutex_);
    return !queue_.empty();
}

void AsyncVerifyExecutor::CheckAndSetVerifyState(const std::vector<std::string>& keys,
    std::vector<std::string>& pendingKeys)
{
    pendingKeys.clear();
    std::lock_guard<std::mutex> lock(context_.verifyMutex);
    for (const auto& key : keys) {
        // In-flight (isVerifying=true and not verified): cannot be claimed now — return
        // it so the caller waits for the boot verify and retries only this key (use find
        // to avoid inserting default entries).
        auto verifyingIter = context_.isVerifyingMap.find(key);
        if (verifyingIter != context_.isVerifyingMap.end() && verifyingIter->second) {
            auto verifiedIter = context_.isVerifiedMap.find(key);
            if (verifiedIter == context_.isVerifiedMap.end() || !verifiedIter->second) {
                pendingKeys.emplace_back(key);
                continue;
            }
        }
        // Not in-flight: claim it settled so the verify pipeline (IsAlreadyVerified)
        // skips this key and only the caller's verify runs.
        context_.isVerifiedMap[key] = true;
        context_.isVerifyingMap[key] = false;
    }
}

bool AsyncVerifyExecutor::PrepareSignInfo(const std::string& key, BundleSignInfo& updatedInfo)
{
    std::lock_guard<std::mutex> lock(context_.verifyMutex);
    if (context_.isVerifyingMap.find(key) == context_.isVerifyingMap.end()) {
        return false;
    }
    context_.isVerifyingMap[key] = true;
    if (context_.bundleSignInfoMap.empty()) {
        LOGW(ATM_DOMAIN, ATM_TAG, "bundleSignInfoMap is empty, skip, bundleName=%{public}s.", key.c_str());
        return false;
    }
    auto signIter = context_.bundleSignInfoMap.find(key);
    if (signIter == context_.bundleSignInfoMap.end()) {
        LOGW(ATM_DOMAIN, ATM_TAG, "Key not found in bundleSignInfoMap, skip, bundleName=%{public}s.", key.c_str());
        return false;
    }
    updatedInfo = signIter->second;
    return true;
}

bool AsyncVerifyExecutor::IsAlreadyVerified(const std::string& key)
{
    std::lock_guard<std::mutex> lock(context_.verifyMutex);
    auto iter = context_.isVerifiedMap.find(key);
    return iter != context_.isVerifiedMap.end() && iter->second;
}

void AsyncVerifyExecutor::MarkVerifyDoneAndNotify(const std::string& key)
{
    std::lock_guard<std::mutex> lock(context_.verifyMutex);
    context_.isVerifiedMap[key] = true;
    context_.isVerifyingMap[key] = false;
    context_.verifyCondition.notify_all();
}

void AsyncVerifyExecutor::RunVerifyPipeline(const std::string& key)
{
#ifdef IS_SUPPORT_HAP_RUNNING
    do {
        BundleSignInfo updatedInfo;
        if (!PrepareSignInfo(key, updatedInfo)) {
            LOGD(ATM_DOMAIN, ATM_TAG, "PrepareSignInfo done, bundleName=%{public}s", key.c_str());
            break;
        }
        if (IsAlreadyVerified(key)) {
            LOGD(ATM_DOMAIN, ATM_TAG, "IsAlreadyVerified done, bundleName=%{public}s", key.c_str());
            break;
        }
        VerifiedBundleState state;
        int32_t ret = BundleVerifyHelper::VerifySingleBundle(context_, key, updatedInfo, state);
        if (ret != RET_SUCCESS) {
            LOGC(ATM_DOMAIN, ATM_TAG, "Verify failed, bundleName=%{public}s, ret=%{public}d.", key.c_str(), ret);
            // Fail-closed: a failed signature check never reaches the kernel SPM push or
            // the db persist — enforce the untrusted/cache-only split, then mark the key
            // done so this batch does not re-verify it.
            BundleVerifyHelper::HandleVerifyBundleFailure(context_, key, ret);
            MarkVerifyDoneAndNotify(key);
            return;
        }
        ret = BundleVerifyHelper::AddSpmDataAndCommitCache(context_, key, state);
        if (ret != RET_SUCCESS) {
            LOGC(ATM_DOMAIN, ATM_TAG, "Commit failed, bundleName=%{public}s, ret=%{public}d.", key.c_str(), ret);
            break;
        }
        // Success: AddSpmDataAndCommitCache already set the verified flags and notified
        // waiters, so the mark below is only for the break paths.
        return;
    } while (0);
    MarkVerifyDoneAndNotify(key);
#else
    (void)key;
    LOGW(ATM_DOMAIN, ATM_TAG, "Verify capability not enabled, skip, bundleName=%{public}s.", key.c_str());
#endif
}

void AsyncVerifyExecutor::RunWorker()
{
    LOGI(ATM_DOMAIN, ATM_TAG, "AsyncVerifyExecutor %{public}s worker started.", name_.c_str());
    bool workerRunning = true;
    while (workerRunning) {
        if (HasPendingItems()) {
            ProcessNextKey();
            continue;
        }
        {
            std::unique_lock<std::mutex> lock(queueMutex_);
            if (queueCv_.wait_for(lock, std::chrono::seconds(idleExitSeconds_)) ==
                std::cv_status::timeout && queue_.empty()) {
                workerAlive_ = false;
                LOGI(ATM_DOMAIN, ATM_TAG, "AsyncVerifyExecutor %{public}s worker idle exit.", name_.c_str());
                ReleaseWorkerContext();
                // The batch drained: release the db operator cache too (re-opened lazily on
                // the next db access).
                AccessTokenDbOperator::ClearCache();
                workerRunning = false;
            }
        }
    }
    // Thread exit: run the registered handler so the owner can judge whether all verify
    // threads finished. Copy under the lock, then invoke outside it — the handler
    // re-enters through IsThreadFinished(), which locks queueMutex_ again.
    HandleThreadExitFunc exitFunc;
    {
        std::lock_guard<std::mutex> lock(queueMutex_);
        exitFunc = handleThreadExitFunc_;
    }
    if (exitFunc) {
        exitFunc();
    }
}

void AsyncVerifyExecutor::ProcessNextKey()
{
    std::string key;
    {
        std::lock_guard<std::mutex> lock(queueMutex_);
        key = std::move(queue_.front());
        queue_.pop_front();
    }
    // The built-in verify pipeline runs directly — no externally registered callbacks.
    RunVerifyPipeline(key);
    {
        // Batch completion: the queue just transitioned from non-empty to empty (the last
        // item was processed). Call the registered handler once per drain.
        std::lock_guard<std::mutex> lock(queueMutex_);
        if (queue_.empty() && handleBatchCompleteFunc_) {
            handleBatchCompleteFunc_();
        }
    }
}

void AsyncVerifyExecutor::ReleaseWorkerContext()
{
    // Worker thread is ending — clear all cached data from the context.
    std::lock_guard<std::mutex> ctxLock(context_.verifyMutex);
    context_.ReleaseData();
}

} // namespace AccessToken
} // namespace Security
} // namespace OHOS
