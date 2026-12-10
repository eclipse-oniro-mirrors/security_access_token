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

#include "reconcile_verify_worker.h"

#include <algorithm>
#include <chrono>
#include <thread>
#include <utility>

#include "access_token_error.h"
#include "accesstoken_common_log.h"
#include "boot_verify_scheduler.h"
#include "bundle_sign_info.h"
#include "bundle_verify_helper.h"
#include "hisysevent_adapter.h"
#ifdef IS_SUPPORT_HAP_RUNNING
#include "access_token_db_operator.h"
#include "atm_data_type.h"
#include "multiple_mode_utils.h"
#include "spm_module_parser.h"
#include "table_item.h"
#endif

namespace OHOS {
namespace Security {
namespace AccessToken {
#ifdef IS_SUPPORT_HAP_RUNNING
namespace {
bool IsSamePathSet(const std::vector<std::string>& left, const std::vector<std::string>& right)
{
    if (left.size() != right.size()) {
        return false;
    }
    std::vector<std::string> leftSorted = left;
    std::vector<std::string> rightSorted = right;
    std::sort(leftSorted.begin(), leftSorted.end());
    std::sort(rightSorted.begin(), rightSorted.end());
    return leftSorted == rightSorted;
}

void CollectPaths(const std::vector<ModuleInfoItem>& modules, std::vector<std::string>& paths)
{
    paths.clear();
    paths.reserve(modules.size());
    for (const auto& moduleInfo : modules) {
        paths.emplace_back(moduleInfo.path);
    }
}

bool LoadHapInfoItems(const std::string& bundleName, int32_t mode, std::vector<BundleInfoItems>& items)
{
    BundleInfoItems condition;
    condition.bundleName = bundleName;
    condition.mode = static_cast<MultipleMode>(mode);
    GenericValues findValue;
    condition.BuildFindValues(findValue);
    std::vector<GenericValues> results;
    int32_t ret = AccessTokenDbOperator::Find(AtmDataType::ACCESSTOKEN_HAP_PACKAGE_INFO, findValue, results);
    if (ret != RET_SUCCESS) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Find hap info failed, bundleName=%{public}s, ret=%{public}d.",
            bundleName.c_str(), ret);
        return false;
    }
    BundleInfoItems::LoadFromDB(results, items);
    return true;
}

const ModuleInfoItem* FindModuleByPath(const std::vector<ModuleInfoItem>& modules,
    const std::string& hapPath)
{
    for (const auto& moduleInfo : modules) {
        if (moduleInfo.path == hapPath) {
            return &moduleInfo;
        }
    }
    return nullptr;
}

const ModuleInfoItem* FindMatchedModuleInfo(const std::vector<BundleInfoItems>& existingItems,
    const std::string& hapPath)
{
    for (const auto& existing : existingItems) {
        const ModuleInfoItem* matched = FindModuleByPath(existing.moduleInfoItems, hapPath);
        if (matched != nullptr) {
            return matched;
        }
    }
    return nullptr;
}

ModuleInfoItem BuildPlaceholderModuleInfo(const std::string& hapPath, int32_t moduleIndex,
    const ModuleInfoItem* templateInfo)
{
    ModuleInfoItem moduleInfo;
    moduleInfo.path = hapPath;
    moduleInfo.moduleName = "#" + std::to_string(moduleIndex);
    moduleInfo.bundleType = (templateInfo != nullptr) ? templateInfo->bundleType
        : static_cast<int32_t>(AppExecFwk::Spm::BundleType::APP);
    moduleInfo.persistData.clear();
    return moduleInfo;
}

BundleInfoItems BuildPersistItems(const std::string& bundleName, int32_t mode,
    const std::vector<std::string>& hapPaths, bool isPreinstalled,
    const std::vector<BundleInfoItems>& existingItems)
{
    BundleInfoItems items;
    items.bundleName = bundleName;
    items.mode = static_cast<MultipleMode>(mode);
    // The caller-delivered flag wins over the persisted rows: the reconcile restores
    // the install state to the caller's view (persist-first).
    items.isPreInstalled = isPreinstalled;
    const ModuleInfoItem* templateInfo = nullptr;
    if (!existingItems.empty()) {
        if (!existingItems.front().moduleInfoItems.empty()) {
            templateInfo = &(existingItems.front().moduleInfoItems.front());
        }
    }
    int32_t moduleIndex = 1;
    for (const auto& hapPath : hapPaths) {
        const ModuleInfoItem* matched = FindMatchedModuleInfo(existingItems, hapPath);
        ModuleInfoItem moduleInfo = (matched != nullptr) ? *matched
            : BuildPlaceholderModuleInfo(hapPath, moduleIndex, templateInfo);
        items.moduleInfoItems.emplace_back(std::move(moduleInfo));
        moduleIndex++;
    }
    return items;
}

// Persist-first: delete the bundle+mode rows and insert the incoming ones in one
// transaction; on failure the current state stays untouched.
bool PersistAndReportReconcilePaths(const BundleInfoItems& items)
{
    std::vector<GenericValues> addValues;
    items.BuildAddValue(addValues);
    std::vector<AddInfo> addInfoVec;
    BundleInfoItems::GenerateAddList(addValues, addInfoVec);

    GenericValues deleteValue;
    items.BuildDeleteValues(deleteValue);
    DelInfo delInfo;
    delInfo.delType = AtmDataType::ACCESSTOKEN_HAP_PACKAGE_INFO;
    delInfo.delValue = deleteValue;
    std::vector<DelInfo> delInfoVec;
    delInfoVec.emplace_back(delInfo);

    int32_t ret = AccessTokenDbOperator::DeleteAndInsertValues(delInfoVec, addInfoVec);
    if (ret != RET_SUCCESS) {
        LOGC(ATM_DOMAIN, ATM_TAG,
            "Reconcile persist failed, keep current state, bundleName=%{public}s, ret=%{public}d.",
            items.bundleName.c_str(), ret);
        ReportSysCommonEventError(AccessTokenServiceStartSceneCode::RECONCILE,
            AccessTokenError::ERR_DATABASE_OPERATE_FAILED);
        return false;
    }
    // LOGC fills the thread message so ReportSysCommonEventError emits the event.
    LOGC(ATM_DOMAIN, ATM_TAG, "Reconcile data restored, bundleName=%{public}s.",
        items.bundleName.c_str());
    ReportSysCommonEventError(AccessTokenServiceStartSceneCode::RECONCILE, RET_SUCCESS);
    return true;
}

// Loads the persisted rows and compares path sets; false when the rows already match the
// reconciled list (nothing to restore) or the load fails (round aborted, data untouched).
bool ShouldReconcilePaths(const std::string& key, const ReconcileVerifyWorker::ReconcileParam& param,
    std::vector<BundleInfoItems>& existingItems)
{
    if (!LoadHapInfoItems(param.bundleName, param.mode, existingItems)) {
        return false;
    }
    std::vector<std::string> existingPaths;
    if (!existingItems.empty()) {
        CollectPaths(existingItems.front().moduleInfoItems, existingPaths);
    }
    if (IsSamePathSet(existingPaths, param.hapPaths)) {
        LOGD(ATM_DOMAIN, ATM_TAG, "Reconcile paths consistent, skip, bundleName=%{public}s.", key.c_str());
        return false;
    }
    return true;
}
} // namespace

bool ReconcileVerifyWorker::BuildReconcileTask(const ReconcileParam& param, ReconcileTask& task)
{
    LOGD(ATM_DOMAIN, ATM_TAG,
        "Reconcile bundle start, bundleName=%{public}s, mode=%{public}d, hapNum=%{public}zu, preAuthNum=%{public}zu.",
        param.bundleName.c_str(), param.mode, param.hapPaths.size(), param.preAuthInfo.size());
    if (param.hapPaths.empty()) {
        LOGW(ATM_DOMAIN, ATM_TAG, "Reconcile skipped for empty hapPaths, bundleName=%{public}s.",
            param.bundleName.c_str());
        return false;
    }
    const std::string key = MultipleModeUtils::GetBundleModeKey(param.bundleName, param.mode);
    std::vector<BundleInfoItems> existingItems;
    if (!ShouldReconcilePaths(key, param, existingItems)) {
        return false;
    }
    // Differing: build the restore items. The persist itself is deferred to
    // PersistReconcileTasks so the caller can claim the boot verify state first.
    task.param = param;
    task.items = BuildPersistItems(param.bundleName, param.mode, param.hapPaths,
        param.isPreinstalled, existingItems);
    return true;
}

ReconcileVerifyWorker& ReconcileVerifyWorker::GetInstance()
{
    static ReconcileVerifyWorker instance;
    return instance;
}

ReconcileVerifyWorker::ReconcileVerifyWorker()
    // The restore flow always pushes the kernel update.
    : executor_(std::make_unique<AsyncVerifyExecutor>("reconcile", false))
{}

void ReconcileVerifyWorker::PrepareReconcileTasks(const std::vector<ReconcileParam>& params,
    std::vector<ReconcileTask>& tasks)
{
    // Synchronous read-only phase on the IPC thread: compare each bundle with
    // hap_info_table and build a task per differing one; consistent or invalid bundles
    // never produce a task. No writes — the caller claims the boot verify state first.
    tasks.clear();
    tasks.reserve(params.size());
    for (const auto& param : params) {
        ReconcileTask task;
        if (!BuildReconcileTask(param, task)) {
            continue;
        }
        tasks.emplace_back(std::move(task));
    }
}

void ReconcileVerifyWorker::PersistReconcileTasks(std::vector<ReconcileTask>& tasks)
{
    // Persist-first on the synchronous path: the restored rows are durable before the
    // reply. A failed persist drops the task and keeps the current state untouched.
    std::vector<ReconcileTask> persisted;
    persisted.reserve(tasks.size());
    for (auto& task : tasks) {
        if (!PersistAndReportReconcilePaths(task.items)) {
            continue;
        }
        persisted.emplace_back(std::move(task));
    }
    tasks = std::move(persisted);

    // Batch-load the differing bundles' data from the db into the reconcile executor's own
    // context so RunVerifyPipeline reads its own context_ for each dequeued key.
    VerifyContext& execCtx = executor_->context_;
    for (const auto& task : tasks) {
        const std::string key = MultipleModeUtils::GetBundleModeKey(task.param.bundleName, task.param.mode);
        // Per-bundle indexed read: sign info is already in task.items; token/perm data is
        // queried by bundleName+mode and the pre-auth is staged under the same lock.
        BundleSignInfo signInfo;
        signInfo.bundleName = task.items.bundleName;
        signInfo.mode = static_cast<MultipleMode>(task.items.mode);
        signInfo.isPreInstalled = task.items.isPreInstalled;
        for (const auto& moduleInfo : task.items.moduleInfoItems) {
            signInfo.moduleNameList.emplace_back(moduleInfo.moduleName);
            signInfo.pathList.emplace_back(moduleInfo.path);
            signInfo.bundleType.emplace_back(static_cast<uint32_t>(moduleInfo.bundleType));
            signInfo.persistDataList.emplace_back(moduleInfo.persistData);
        }
        // The caller-delivered pre-authorization list is converted to the staged entry
        // type here: it carries no appSignature and is used directly by ReconcilePermData.
        PreAuthBundleInfo preAuthInfo;
        preAuthInfo.bundleName = task.param.bundleName;
        for (const auto& preInfo : task.param.preAuthInfo) {
            preAuthInfo.permissions[preInfo.permissionName] = preInfo.userCancelable;
        }
        BundleVerifyHelper::RebuildBundleVerifyContext(execCtx, key, signInfo, preAuthInfo);
    }
}

int32_t ReconcileVerifyWorker::PreVerifyBundle(const std::string& bundleName)
{
    return executor_->PreVerifyBundle(bundleName);
}

int32_t ReconcileVerifyWorker::PreVerifyBundle(const std::string& bundleName, int32_t mode)
{
    return executor_->PreVerifyBundle(bundleName, mode);
}

int32_t ReconcileVerifyWorker::PreVerifyBundle(uint32_t tokenID)
{
    return executor_->PreVerifyBundle(tokenID);
}

int32_t ReconcileVerifyWorker::PreVerifyBundle(int32_t appUid)
{
    return executor_->PreVerifyBundle(appUid);
}

void ReconcileVerifyWorker::StartAsyncVerify(const std::vector<ReconcileTask>& tasks)
{
    if (tasks.empty()) {
        // No verify batch will run: the request ends here.
        ClearVerifyPending();
        return;
    }
    std::vector<std::string> keys;
    keys.reserve(tasks.size());
    for (const auto& task : tasks) {
        keys.emplace_back(MultipleModeUtils::GetBundleModeKey(task.param.bundleName, task.param.mode));
    }
    executor_->Enqueue(keys);
    // The worker is spawned: this cancels the timeout timer.
    workerStarted_.store(true);
    {
        std::lock_guard<std::mutex> lock(timerMutex_);
    }
    timerCv_.notify_all();
    ClearVerifyPending();
}

void ReconcileVerifyWorker::SetVerifyFinishedFunc(std::function<void()> func)
{
    executor_->SetHandleThreadExitFunc(std::move(func));
}

bool ReconcileVerifyWorker::IsVerifyFinished()
{
    return !verifyPending_.load() && executor_->IsThreadFinished();
}

void ReconcileVerifyWorker::MarkVerifyPending()
{
    verifyPending_.store(true);
}

void ReconcileVerifyWorker::ClearVerifyPending()
{
    verifyPending_.store(false);
}

void ReconcileVerifyWorker::StartTimeoutTimer(int32_t timeoutSeconds, std::function<void()> onTimeout)
{
    bool expected = false;
    if (!timerStarted_.compare_exchange_strong(expected, true)) {
        return; // already started
    }
    // Reset the start flag: only a worker started after this point cancels the wait —
    // a previously started round must not.
    workerStarted_.store(false);
    std::thread([this, timeoutSeconds, onTimeout = std::move(onTimeout)]() {
        std::unique_lock<std::mutex> lock(timerMutex_);
        bool started = timerCv_.wait_for(lock, std::chrono::seconds(timeoutSeconds),
            [this]() { return workerStarted_.load(); });
        if (started) {
            return; // the worker exit path will notify the judge
        }
        // No worker started in time: clear pending and run the finished logic.
        verifyPending_.store(false);
        if (onTimeout) {
            lock.unlock();
            onTimeout();
        }
    }).detach();
}

#endif

#ifdef ATM_TEST_ENABLE
void ReconcileVerifyWorker::ReconcileBundleListForTest(const std::vector<ReconcileParam>& params)
{
#ifdef IS_SUPPORT_HAP_RUNNING
    // Deterministic test path: the same synchronous phases (compare → claim → persist)
    // as production, without the queue or the lazy worker.
    std::vector<ReconcileTask> tasks;
    PrepareReconcileTasks(params, tasks);
    if (!tasks.empty()) {
        std::vector<std::string> keys;
        keys.reserve(tasks.size());
        for (const auto& task : tasks) {
            keys.emplace_back(MultipleModeUtils::GetBundleModeKey(task.param.bundleName, task.param.mode));
        }
        (void)BootVerifyScheduler::GetInstance().CheckAndSetVerifyState(keys);
        PersistReconcileTasks(tasks);
    }
#else
    LOGW(ATM_DOMAIN, ATM_TAG, "Reconcile is not supported in this build, keep current state.");
#endif
}
#endif
} // namespace AccessToken
} // namespace Security
} // namespace OHOS
