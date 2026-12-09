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

#ifndef ACCESS_TOKEN_ASYNC_VERIFY_EXECUTOR_H
#define ACCESS_TOKEN_ASYNC_VERIFY_EXECUTOR_H

#include <condition_variable>
#include <deque>
#include <functional>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <vector>


#include "access_token.h"
#include "bundle_sign_info.h"
#include "generic_values.h"
#include "hap_data_structure.h"
#include "hap_token_info.h"
#include "json_parse_loader.h"
#include "permission_data_brief.h"
#include "table_item.h"

namespace OHOS {
namespace Security {
namespace AccessToken {

// Verified-bundle state flags produced by the verify pipeline.
struct VerifiedBundleState final {
    std::string bundleName;
    bool needUpdateSignInfo = false;
    bool needPersistHapInfo = false;
    bool needPersistPermState = false;
    bool needUpdateExtendPerm = false;
    bool needUpdateUndefineInfo = false;
};

// Verify pipeline data: intermediate artifacts bundled to keep sub-functions ≤5 params.
struct VerifyPipelineData;

// SPM build result: the output of BuildSpmParams packed into one struct.
struct SpmBuildResult;

// VerifyContext aggregates ALL the data the bundle verify pipeline reads and writes.
struct VerifyContext final {
    std::map<int, HapTokenInfoItem> hapTokenInfoMap;
    std::map<std::string, std::shared_ptr<BundleInfoInner>> bundleInfoMap;
    std::map<std::string, BundleNoCachedInfo> bundleNoCachedInfoMap;
    std::map<AccessTokenID, std::vector<BriefPermData>> requestedPermData;
    std::map<AccessTokenID, std::vector<PermissionWithValue>> extendedPermMap;
    std::map<AccessTokenID, std::vector<GenericValues>> undefinedPermMap;
    std::map<std::string, BundleSignInfo> bundleSignInfoMap;
    std::map<std::string, PreAuthBundleInfo> preAuthBootMap;
    std::map<std::string, PreAuthBundleInfo> preAuthReconcileMap;
    std::map<std::string, bool> isVerifiedMap;
    std::map<std::string, bool> isVerifyingMap;
    std::mutex verifyMutex;
    std::condition_variable verifyCondition;

    // Clears all cached verify data. The caller must hold verifyMutex.
    void ReleaseData();
};

// AsyncVerifyExecutor: owns the async verify queue and a single lazy worker thread, with
// priority insert and verify-state coordination. Shared by the boot and reconcile flows.
class AsyncVerifyExecutor final {
public:
    // stateMutex is shared with the owner's context mutex (e.g. BootVerifyScheduler's
    // verifyMutex_) so state updates stay atomic with context reads/writes.
    // checkAppVerifyGate: true (boot) skips the kernel push once the app-verify param is
    // set; false (reconcile) always pushes.
    explicit AsyncVerifyExecutor(const std::string& name, bool checkAppVerifyGate = true);
    ~AsyncVerifyExecutor();

    AsyncVerifyExecutor(const AsyncVerifyExecutor&) = delete;
    AsyncVerifyExecutor& operator=(const AsyncVerifyExecutor&) = delete;

    // Enqueue keys for async verify (back of queue); spawns the worker if dead.
    // The worker runs the built-in verify pipeline (RunVerifyPipeline) directly.
    void Enqueue(const std::vector<std::string>& keys);

    // Pre-verify by lookup key: resolve to a bundle mode key, then run the verify pipeline.
    int32_t PreVerifyBundle(uint32_t tokenID);
    int32_t PreVerifyBundle(int32_t appUid);
    int32_t PreVerifyBundle(const std::string& bundleName, int32_t instIndex);
    // Pre-verify by bundle name: iterate the bundle's modes and pre-verify each key
    // present in this executor's context (runs inline on the caller thread).
    int32_t PreVerifyBundle(const std::string& bundleName);

    // The built-in verify pipeline: build sign info, verify and commit one bundle.
    void RunVerifyPipeline(const std::string& key);

    // Set the idle exit timeout (seconds); default 30.
    void SetIdleExitSeconds(int32_t seconds);

    // Set the batch-complete callback, invoked when the queue drains to empty.
    using HandleBatchCompleteFunc = std::function<void()>;
    void SetHandleBatchCompleteFunc(HandleBatchCompleteFunc func);

    // Thread-exit callback: invoked when the async worker thread exits, so the owner can
    // judge whether all verify threads have finished verification.
    using HandleThreadExitFunc = std::function<void()>;
    void SetHandleThreadExitFunc(HandleThreadExitFunc func);

    // True when the async worker thread is not running: never spawned, or exited after
    // the queue drained (batch-complete already ran).
    bool IsThreadFinished();

    // Batch check-and-set the verify state: every key not in-flight is claimed settled
    // right away (isVerified=true, isVerifying=false) so the verify pipeline skips it; the
    // keys still in-flight (isVerifying=true, not verified) are returned in pendingKeys,
    // and the caller waits for them and retries only those.
    void CheckAndSetVerifyState(const std::vector<std::string>& keys,
        std::vector<std::string>& pendingKeys);

    // The verify context: all data the verify pipeline reads and writes.
    // Public for direct access by BootVerifyScheduler and ReconcileVerifyWorker.
    VerifyContext context_;

    // State management (caller must hold the shared state mutex for Locked variants).
    bool IsVerifiedLocked(const std::string& key) const;
    void SetVerifiedLocked(const std::string& key, bool verified);
    bool IsVerifyingLocked(const std::string& key) const;
    void SetVerifyingLocked(const std::string& key, bool verifying);
    bool HasKeyLocked(const std::string& key) const;
    void RemoveKeyLocked(const std::string& key);
    void ClearStateLocked();

    // Free variants (lock internally).
    bool IsVerified(const std::string& key);
    void SetVerified(const std::string& key, bool verified);
    bool IsVerifying(const std::string& key);
    void SetVerifying(const std::string& key, bool verifying);

    // Wait until the key is no longer being verified (bounded); false on timeout.
    bool WaitForNotVerifying(const std::string& key, int32_t timeoutSeconds);

    // Notify all state waiters.
    void NotifyStateAll();

    // Check whether the queue has pending items.
    bool HasPendingItems();

private:
    void RunWorker();
    // Worker-loop helpers: process one dequeued key (pipeline → batch-complete) and
    // release the whole context when the worker exits.
    void ProcessNextKey();
    void ReleaseWorkerContext();
    // RunVerifyPipeline helpers: prepare sign info (pre-check + skip flag),
    // already-verified check, mark done (flags + notify).
    bool PrepareSignInfo(const std::string& key, BundleSignInfo& updatedInfo);
    bool IsAlreadyVerified(const std::string& key);
    void MarkVerifyDoneAndNotify(const std::string& key);

private:
    std::string name_;
    bool checkAppVerifyGate_;
    HandleBatchCompleteFunc handleBatchCompleteFunc_;
    HandleThreadExitFunc handleThreadExitFunc_;
    int32_t idleExitSeconds_ = 30;
    std::mutex queueMutex_;
    std::condition_variable queueCv_;
    std::deque<std::string> queue_;
    bool workerAlive_ = false;
};

} // namespace AccessToken
} // namespace Security
} // namespace OHOS

#endif // ACCESS_TOKEN_ASYNC_VERIFY_EXECUTOR_H
