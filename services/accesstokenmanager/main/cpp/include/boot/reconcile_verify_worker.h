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

#ifndef ACCESS_TOKEN_RECONCILE_VERIFY_WORKER_H
#define ACCESS_TOKEN_RECONCILE_VERIFY_WORKER_H

#include <atomic>
#include <condition_variable>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include "async_verify_executor.h"
#include "hap_token_info.h"
#include "table_item.h"

namespace OHOS {
namespace Security {
namespace AccessToken {

class BootVerifyScheduler;
struct BundleInfoItems;
struct BundleSignInfo;

// Drives the reconcile-triggered recovery: the synchronous phase compares and persists on
// the IPC thread, then a single lazy worker runs the conflict-coordinated verify off it.
class ReconcileVerifyWorker final {
public:
    // Per-app reconcile parameters carried by one request batch.
    struct ReconcileParam final {
        std::string bundleName;
        int32_t mode = 0;
        std::vector<std::string> hapPaths;
        std::vector<PreAuthorizationInfo> preAuthInfo;
        bool isPreinstalled = false;
    };

    // An already-compared-and-persisted bundle awaiting the conflict-coordinated verify.
    struct ReconcileTask final {
        ReconcileParam param;
        BundleInfoItems items;
    };

    static ReconcileVerifyWorker& GetInstance();

    // Priority pre-verify: push a bundle to the verify queue front and wait for completion.
    // The bundle-name overload iterates the bundle's modes through the executor.
    int32_t PreVerifyBundle(const std::string& bundleName);
    int32_t PreVerifyBundle(const std::string& bundleName, int32_t mode);
    int32_t PreVerifyBundle(uint32_t tokenID);
    int32_t PreVerifyBundle(int32_t appUid);

    // Synchronous read-only preparation on the IPC thread: compare with hap_info_table
    // and build a verify task per differing bundle. No writes — the caller claims the
    // boot verify state, then PersistReconcileTasks makes them durable.
    void PrepareReconcileTasks(const std::vector<ReconcileParam>& params, std::vector<ReconcileTask>& tasks);

    // Persist-first for the prepared tasks (durable before the reply; a failed persist
    // drops the task and keeps the current state), then rebuild their verify context.
    // Called after the caller claimed the boot verify state for every task key.
    void PersistReconcileTasks(std::vector<ReconcileTask>& tasks);

    // Asynchronous phase: enqueue the prepared verify keys into the executor and return
    // without blocking; the executor's lazy worker handles the verify.
    void StartAsyncVerify(const std::vector<ReconcileTask>& tasks);

    // Register the verify-finished judge: invoked when the worker thread exits.
    void SetVerifyFinishedFunc(std::function<void()> func);
    // True when the reconcile verify ended: no pending request and the worker not running.
    bool IsVerifyFinished();
    // Mark/clear a pending reconcile request (pending is true by default).
    void MarkVerifyPending();
    void ClearVerifyPending();
    // Start a one-shot timer: if no reconcile worker starts within timeoutSeconds, clear
    // the pending marker and run onTimeout.
    void StartTimeoutTimer(int32_t timeoutSeconds, std::function<void()> onTimeout);

#ifdef ATM_TEST_ENABLE
    // Test-only synchronous entry running the same flow on the caller thread for
    // deterministic assertions; production code always goes through StartAsyncVerify.
    void ReconcileBundleListForTest(const std::vector<ReconcileParam>& params);
#endif

private:
    ReconcileVerifyWorker();
    ~ReconcileVerifyWorker() = default;
    ReconcileVerifyWorker(const ReconcileVerifyWorker&) = delete;
    ReconcileVerifyWorker& operator=(const ReconcileVerifyWorker&) = delete;

    // Synchronous per-bundle preparation (IPC thread): compare + build the restore items,
    // without persisting; produces the verify task on difference. Returns false for
    // consistent or invalid bundles.
    bool BuildReconcileTask(const ReconcileParam& param, ReconcileTask& task);

    // Async verify executor: manages the reconcile verify queue with a single lazy
    // worker and 30s idle exit.
    std::unique_ptr<AsyncVerifyExecutor> executor_;
    // True by default and while a request is accepted but not enqueued yet.
    std::atomic_bool verifyPending_ = true;
    // Set when the reconcile worker is spawned; reset at each timer start.
    std::atomic_bool workerStarted_ = false;
    // The timer is started at most once.
    std::atomic_bool timerStarted_ = false;
    std::mutex timerMutex_;
    std::condition_variable timerCv_;

#ifdef IS_SUPPORT_HAP_RUNNING
    // Per-app flow: compare with hap_info_table, persist the paths, then trigger the
    // async verify with conflict coordination (friend-granted, hap verify only).
#endif
};

} // namespace AccessToken
} // namespace Security
} // namespace OHOS

#endif // ACCESS_TOKEN_RECONCILE_VERIFY_WORKER_H
