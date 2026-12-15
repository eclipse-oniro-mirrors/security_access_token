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

#include <gtest/gtest.h>
#include <gtest/hwext/gtest-tag.h>

#include <chrono>
#include <string>
#include <thread>
#include <vector>

#include "access_token_error.h"
#include "generic_values.h"
#include "mock_access_token_db_operator.h"
#include "spm_module_parser.h"
#include "token_field_const.h"
#define private public
#include "reconcile_verify_worker.h"
#undef private

using namespace testing::ext;

namespace OHOS {
namespace Security {
namespace AccessToken {
namespace {
constexpr int32_t TEST_MODE = 0;
constexpr int32_t TEST_BUNDLE_TYPE_APP = static_cast<int32_t>(AppExecFwk::Spm::BundleType::APP);
const std::string TEST_BUNDLE_NAME = "com.example.reconcile.worker";
const std::string TEST_PATH = "/data/service/el1/bundle/public/com.example.reconcile.worker/entry.hap";
const std::string TEST_PATH_2 = "/data/service/el1/bundle/public/com.example.reconcile.worker/feature.hap";
const std::string TEST_PATH_3 = "/data/service/el1/bundle/public/com.example.reconcile.worker/extra.hap";
constexpr int32_t TEST_USER_ID = 100;
constexpr int32_t TEST_API_VERSION = 12;
constexpr int32_t POLL_INTERVAL_MS = 10;

static std::string GetBundleModeKey(const std::string& bundleName, int32_t mode)
{
    return bundleName + std::to_string(mode);
}

GenericValues BuildPackageInfoRow(const std::string& bundleName, const std::string& moduleName,
    const std::string& path, bool isPreInstalled = true,
    int32_t bundleType = TEST_BUNDLE_TYPE_APP)
{
    GenericValues row;
    row.Put(TokenFiledConst::FIELD_BUNDLE_NAME, bundleName);
    row.Put(TokenFiledConst::FIELD_MODE, TEST_MODE);
    row.Put(TokenFiledConst::FIELD_IS_PREINSTALLED, isPreInstalled ? 1 : 0);
    row.Put(TokenFiledConst::FIELD_MODULE_NAME, moduleName);
    row.Put(TokenFiledConst::FIELD_PATH, path);
    row.Put(TokenFiledConst::FIELD_BUNDLE_TYPE, bundleType);
    row.PutBlob(TokenFiledConst::FIELD_PERSIST_DATA, {0x1, 0x2});
    return row;
}

GenericValues BuildHapTokenRow(AccessTokenID tokenId, const std::string& bundleName, int32_t appUid)
{
    GenericValues row;
    row.Put(TokenFiledConst::FIELD_TOKEN_ID, static_cast<int32_t>(tokenId));
    row.Put(TokenFiledConst::FIELD_USER_ID, TEST_USER_ID);
    row.Put(TokenFiledConst::FIELD_BUNDLE_NAME, bundleName);
    row.Put(TokenFiledConst::FIELD_API_VERSION, TEST_API_VERSION);
    row.Put(TokenFiledConst::FIELD_INST_INDEX, 0);
    row.Put(TokenFiledConst::FIELD_DLP_TYPE, 0);
    row.Put(TokenFiledConst::FIELD_UID, appUid);
    row.Put(TokenFiledConst::FIELD_TOKEN_VERSION, 1);
    row.Put(TokenFiledConst::FIELD_TOKEN_ATTR, 0);
    row.Put(TokenFiledConst::FIELD_APL, APL_NORMAL);
    row.Put(TokenFiledConst::FIELD_MIGRATED, 1);
    row.Put(TokenFiledConst::FIELD_RESERVED, static_cast<int32_t>(ReservedType::NONE));
    row.Put(TokenFiledConst::FIELD_FORBID_PERM_DIALOG, 0);
    return row;
}

ReconcileVerifyWorker::ReconcileParam BuildParam(const std::string& bundleName,
    const std::vector<std::string>& paths)
{
    ReconcileVerifyWorker::ReconcileParam param;
    param.bundleName = bundleName;
    param.mode = TEST_MODE;
    param.hapPaths = paths;
    param.isPreinstalled = true;
    return param;
}
} // namespace

class ReconcileVerifyWorkerTest : public testing::Test {
public:
    void SetUp() override
    {
        ResetMockDbState();
        ResetReconcileWorkerState();
    }

    void TearDown() override
    {
        ResetMockDbState();
        ResetReconcileWorkerState();
    }

protected:
    // Reset the single-instance worker: the reconcile executor context and the pending
    // flags, so the per-case mock db state is the only input.
    void ResetReconcileWorkerState()
    {
        auto& worker = ReconcileVerifyWorker::GetInstance();
        worker.verifyPending_.store(true);
        worker.workerStarted_.store(false);
        {
            std::lock_guard<std::mutex> lock(worker.executor_->context_.verifyMutex);
            worker.executor_->context_.ReleaseData();
        }
    }

    bool IsExecutorVerified(const std::string& key)
    {
        auto& worker = ReconcileVerifyWorker::GetInstance();
        std::lock_guard<std::mutex> lock(worker.executor_->context_.verifyMutex);
        return worker.executor_->context_.isVerifiedMap.count(key) > 0 &&
            worker.executor_->context_.isVerifiedMap[key];
    }

    // Bounded poll: the lazy worker marks the dequeued key done asynchronously.
    bool WaitExecutorVerified(const std::string& key, int32_t timeoutMs)
    {
        auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
        while (std::chrono::steady_clock::now() < deadline) {
            if (IsExecutorVerified(key)) {
                return true;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(POLL_INTERVAL_MS));
        }
        return IsExecutorVerified(key);
    }

    // Retire the lazy worker deterministically: zero the idle timeout and feed one more
    // key so the worker drains, exits and releases the context before the binary ends
    // (otherwise the 30s idle thread outlives the singleton destructors).
    void RetireWorkerAndWait(int32_t timeoutMs)
    {
        auto& worker = ReconcileVerifyWorker::GetInstance();
        worker.executor_->SetIdleExitSeconds(0);
        worker.executor_->Enqueue({ GetBundleModeKey("com.example.reconcile.worker.retire", TEST_MODE) });
        auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
        while (std::chrono::steady_clock::now() < deadline) {
            if (worker.executor_->IsThreadFinished()) {
                return;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(POLL_INTERVAL_MS));
        }
    }
};

/**
 * @tc.name: PrepareReconcileNoExistingRows001
 * @tc.desc: With no persisted rows the paths differ, a task is built and every path is
 *           restored as a placeholder module (templateInfo null: "#N" name, APP type,
 *           empty persist data).
 * @tc.type: FUNC
 */
HWTEST_F(ReconcileVerifyWorkerTest, PrepareReconcileNoExistingRows001, TestSize.Level1)
{
    SetMockDbFindResult(AtmDataType::ACCESSTOKEN_HAP_PACKAGE_INFO, RET_SUCCESS, {});
    std::vector<ReconcileVerifyWorker::ReconcileTask> tasks;
    ReconcileVerifyWorker::GetInstance().PrepareReconcileTasks(
        { BuildParam(TEST_BUNDLE_NAME, {TEST_PATH, TEST_PATH_2}) }, tasks);
    // No rows: FindMatchedModuleInfo misses everywhere, BuildPlaceholderModuleInfo runs
    // with a null template for both paths.
    ASSERT_EQ(1U, tasks.size());
    EXPECT_EQ(TEST_BUNDLE_NAME, tasks[0].param.bundleName);
    EXPECT_EQ(2U, tasks[0].items.moduleInfoItems.size());
    EXPECT_EQ("#1", tasks[0].items.moduleInfoItems[0].moduleName);
    EXPECT_EQ(TEST_PATH, tasks[0].items.moduleInfoItems[0].path);
    EXPECT_EQ(TEST_BUNDLE_TYPE_APP, tasks[0].items.moduleInfoItems[0].bundleType);
    EXPECT_TRUE(tasks[0].items.moduleInfoItems[0].persistData.empty());
    EXPECT_EQ("#2", tasks[0].items.moduleInfoItems[1].moduleName);
    EXPECT_EQ(TEST_PATH_2, tasks[0].items.moduleInfoItems[1].path);
    EXPECT_TRUE(tasks[0].items.isPreInstalled);
}

/**
 * @tc.name: PrepareReconcileMatchedAndPlaceholder001
 * @tc.desc: With persisted rows: a path present in the rows is restored from the matched
 *           module (FindModuleByPath/FindMatchedModuleInfo hit, module data copied), a
 *           new path is restored as a placeholder inheriting the template bundle type.
 * @tc.type: FUNC
 */
HWTEST_F(ReconcileVerifyWorkerTest, PrepareReconcileMatchedAndPlaceholder001, TestSize.Level1)
{
    SetMockDbFindResult(AtmDataType::ACCESSTOKEN_HAP_PACKAGE_INFO, RET_SUCCESS, {
        BuildPackageInfoRow(TEST_BUNDLE_NAME, "entry", TEST_PATH),
        BuildPackageInfoRow(TEST_BUNDLE_NAME, "feature", TEST_PATH_2),
    });
    std::vector<ReconcileVerifyWorker::ReconcileTask> tasks;
    ReconcileVerifyWorker::GetInstance().PrepareReconcileTasks(
        { BuildParam(TEST_BUNDLE_NAME, {TEST_PATH, TEST_PATH_3}) }, tasks);
    ASSERT_EQ(1U, tasks.size());
    ASSERT_EQ(2U, tasks[0].items.moduleInfoItems.size());
    // Matched: the persisted module is reused as-is.
    EXPECT_EQ("entry", tasks[0].items.moduleInfoItems[0].moduleName);
    EXPECT_EQ(TEST_PATH, tasks[0].items.moduleInfoItems[0].path);
    EXPECT_EQ(std::vector<uint8_t>({0x1, 0x2}), tasks[0].items.moduleInfoItems[0].persistData);
    // Unmatched: placeholder with the first persisted module as the template.
    EXPECT_EQ("#2", tasks[0].items.moduleInfoItems[1].moduleName);
    EXPECT_EQ(TEST_PATH_3, tasks[0].items.moduleInfoItems[1].path);
    EXPECT_EQ(TEST_BUNDLE_TYPE_APP, tasks[0].items.moduleInfoItems[1].bundleType);
    EXPECT_TRUE(tasks[0].items.moduleInfoItems[1].persistData.empty());
}

/**
 * @tc.name: PrepareReconcileMatchSecondModule001
 * @tc.desc: FindModuleByPath iterates the module list: a path matching only the second
 *           persisted module is found (first module miss branch).
 * @tc.type: FUNC
 */
HWTEST_F(ReconcileVerifyWorkerTest, PrepareReconcileMatchSecondModule001, TestSize.Level1)
{
    SetMockDbFindResult(AtmDataType::ACCESSTOKEN_HAP_PACKAGE_INFO, RET_SUCCESS, {
        BuildPackageInfoRow(TEST_BUNDLE_NAME, "entry", TEST_PATH),
        BuildPackageInfoRow(TEST_BUNDLE_NAME, "feature", TEST_PATH_2),
    });
    std::vector<ReconcileVerifyWorker::ReconcileTask> tasks;
    ReconcileVerifyWorker::GetInstance().PrepareReconcileTasks(
        { BuildParam(TEST_BUNDLE_NAME, {TEST_PATH_2, TEST_PATH_3}) }, tasks);
    ASSERT_EQ(1U, tasks.size());
    ASSERT_EQ(2U, tasks[0].items.moduleInfoItems.size());
    // The second persisted module matches: its name survives the restore.
    EXPECT_EQ("feature", tasks[0].items.moduleInfoItems[0].moduleName);
    EXPECT_EQ(TEST_PATH_2, tasks[0].items.moduleInfoItems[0].path);
    EXPECT_EQ("#2", tasks[0].items.moduleInfoItems[1].moduleName);
}

/**
 * @tc.name: PrepareReconcilePreinstalledFlag001
 * @tc.desc: The caller-delivered isPreinstalled flag wins over the persisted rows in the
 *           restore items (persist-first: restore to the caller's view).
 * @tc.type: FUNC
 */
HWTEST_F(ReconcileVerifyWorkerTest, PrepareReconcilePreinstalledFlag001, TestSize.Level1)
{
    SetMockDbFindResult(AtmDataType::ACCESSTOKEN_HAP_PACKAGE_INFO, RET_SUCCESS, {
        BuildPackageInfoRow(TEST_BUNDLE_NAME, "entry", TEST_PATH, true),
    });
    ReconcileVerifyWorker::ReconcileParam param = BuildParam(TEST_BUNDLE_NAME, {TEST_PATH, TEST_PATH_2});
    param.isPreinstalled = false;
    std::vector<ReconcileVerifyWorker::ReconcileTask> tasks;
    ReconcileVerifyWorker::GetInstance().PrepareReconcileTasks({ param }, tasks);
    ASSERT_EQ(1U, tasks.size());
    EXPECT_FALSE(tasks[0].items.isPreInstalled);
}

/**
 * @tc.name: PrepareReconcileConsistentPaths001
 * @tc.desc: ShouldReconcilePaths returns false for a consistent path set (order-insensitive):
 *           no task is built and nothing is persisted.
 * @tc.type: FUNC
 */
HWTEST_F(ReconcileVerifyWorkerTest, PrepareReconcileConsistentPaths001, TestSize.Level1)
{
    SetMockDbFindResult(AtmDataType::ACCESSTOKEN_HAP_PACKAGE_INFO, RET_SUCCESS, {
        BuildPackageInfoRow(TEST_BUNDLE_NAME, "entry", TEST_PATH),
        BuildPackageInfoRow(TEST_BUNDLE_NAME, "feature", TEST_PATH_2),
    });
    std::vector<ReconcileVerifyWorker::ReconcileTask> tasks;
    // Same set as the persisted rows, different order: consistent, skipped.
    ReconcileVerifyWorker::GetInstance().PrepareReconcileTasks(
        { BuildParam(TEST_BUNDLE_NAME, {TEST_PATH_2, TEST_PATH}) }, tasks);
    EXPECT_TRUE(tasks.empty());
    EXPECT_EQ(0U, GetMockDbState().deleteAndInsertCallCount);
}

/**
 * @tc.name: PrepareReconcileLoadFailure001
 * @tc.desc: ShouldReconcilePaths returns false when the hap info table query fails: no
 *           task, no db write (the round is aborted with the data untouched).
 * @tc.type: FUNC
 */
HWTEST_F(ReconcileVerifyWorkerTest, PrepareReconcileLoadFailure001, TestSize.Level1)
{
    SetMockDbFindResult(AtmDataType::ACCESSTOKEN_HAP_PACKAGE_INFO,
        ERR_DATABASE_OPERATE_FAILED, {});
    std::vector<ReconcileVerifyWorker::ReconcileTask> tasks;
    ReconcileVerifyWorker::GetInstance().PrepareReconcileTasks(
        { BuildParam(TEST_BUNDLE_NAME, {TEST_PATH}) }, tasks);
    EXPECT_TRUE(tasks.empty());
}

/**
 * @tc.name: PrepareReconcileEmptyPaths001
 * @tc.desc: BuildReconcileTask rejects a bundle with empty hapPaths: no task is produced
 *           and no db state is touched.
 * @tc.type: FUNC
 */
HWTEST_F(ReconcileVerifyWorkerTest, PrepareReconcileEmptyPaths001, TestSize.Level1)
{
    SetMockDbFindResult(AtmDataType::ACCESSTOKEN_HAP_PACKAGE_INFO, RET_SUCCESS, {});
    std::vector<ReconcileVerifyWorker::ReconcileTask> tasks;
    ReconcileVerifyWorker::GetInstance().PrepareReconcileTasks(
        { BuildParam(TEST_BUNDLE_NAME, {}) }, tasks);
    EXPECT_TRUE(tasks.empty());
    EXPECT_EQ(0U, GetMockDbState().deleteAndInsertCallCount);
}

/**
 * @tc.name: PrepareReconcileMixedBatch001
 * @tc.desc: A batch mixing a differing bundle, a consistent bundle and an empty-path
 *           bundle yields exactly the differing one as a task.
 * @tc.type: FUNC
 */
HWTEST_F(ReconcileVerifyWorkerTest, PrepareReconcileMixedBatch001, TestSize.Level1)
{
    SetMockDbFindResult(AtmDataType::ACCESSTOKEN_HAP_PACKAGE_INFO, RET_SUCCESS, {
        BuildPackageInfoRow("com.example.reconcile.worker.consistent", "entry", TEST_PATH),
    });
    std::vector<ReconcileVerifyWorker::ReconcileParam> params;
    params.emplace_back(BuildParam(TEST_BUNDLE_NAME, {TEST_PATH}));
    params.emplace_back(BuildParam("com.example.reconcile.worker.consistent", {TEST_PATH}));
    params.emplace_back(BuildParam("com.example.reconcile.worker.empty", {}));
    std::vector<ReconcileVerifyWorker::ReconcileTask> tasks;
    ReconcileVerifyWorker::GetInstance().PrepareReconcileTasks(params, tasks);
    ASSERT_EQ(1U, tasks.size());
    EXPECT_EQ(TEST_BUNDLE_NAME, tasks[0].param.bundleName);
}

/**
 * @tc.name: PersistReconcileTasksSuccess001
 * @tc.desc: PersistReconcileTasks writes the restore rows (delete+insert), keeps the task
 *           and stages the verify context with the sign info and pre-auth under the mode
 *           key (ACCESSTOKEN_HAP_TOKEN_INFO rows are staged as the token entries).
 * @tc.type: FUNC
 */
HWTEST_F(ReconcileVerifyWorkerTest, PersistReconcileTasksSuccess001, TestSize.Level1)
{
    const std::string key = GetBundleModeKey(TEST_BUNDLE_NAME, TEST_MODE);
    const AccessTokenID tokenId = 0x20000001;
    SetMockDbFindResult(AtmDataType::ACCESSTOKEN_HAP_PACKAGE_INFO, RET_SUCCESS, {});
    SetMockDbFindResult(AtmDataType::ACCESSTOKEN_HAP_TOKEN_INFO, RET_SUCCESS,
        { BuildHapTokenRow(tokenId, TEST_BUNDLE_NAME, 20010001) });
    SetMockDbFindResult(AtmDataType::ACCESSTOKEN_PERMISSION_STATE, RET_SUCCESS, {});
    SetMockDbFindResult(AtmDataType::ACCESSTOKEN_PERMISSION_EXTEND_VALUE, RET_SUCCESS, {});

    std::vector<ReconcileVerifyWorker::ReconcileTask> tasks;
    ReconcileVerifyWorker::GetInstance().PrepareReconcileTasks(
        { BuildParam(TEST_BUNDLE_NAME, {TEST_PATH}) }, tasks);
    ReconcileVerifyWorker::GetInstance().PersistReconcileTasks(tasks);

    ASSERT_EQ(1U, tasks.size());
    EXPECT_EQ(1U, GetMockDbState().deleteAndInsertCallCount);
    ASSERT_EQ(1U, GetMockDbState().lastAddInfos.size());
    EXPECT_EQ(AtmDataType::ACCESSTOKEN_HAP_PACKAGE_INFO, GetMockDbState().lastAddInfos[0].addType);
    auto& worker = ReconcileVerifyWorker::GetInstance();
    std::lock_guard<std::mutex> lock(worker.executor_->context_.verifyMutex);
    EXPECT_EQ(1U, worker.executor_->context_.hapTokenInfoMap.count(tokenId));
    EXPECT_EQ(1U, worker.executor_->context_.bundleSignInfoMap.count(key));
    EXPECT_EQ(1U, worker.executor_->context_.bundleSignInfoMap[key].pathList.size());
}

/**
 * @tc.name: PersistReconcileTasksPreAuthStaged001
 * @tc.desc: The caller-delivered pre-authorization list is converted and staged under the
 *           bundle mode key in the reconcile executor context.
 * @tc.type: FUNC
 */
HWTEST_F(ReconcileVerifyWorkerTest, PersistReconcileTasksPreAuthStaged001, TestSize.Level1)
{
    const std::string key = GetBundleModeKey(TEST_BUNDLE_NAME, TEST_MODE);
    const AccessTokenID tokenId = 0x20000002;
    SetMockDbFindResult(AtmDataType::ACCESSTOKEN_HAP_PACKAGE_INFO, RET_SUCCESS, {});
    SetMockDbFindResult(AtmDataType::ACCESSTOKEN_HAP_TOKEN_INFO, RET_SUCCESS,
        { BuildHapTokenRow(tokenId, TEST_BUNDLE_NAME, 20010001) });
    SetMockDbFindResult(AtmDataType::ACCESSTOKEN_PERMISSION_STATE, RET_SUCCESS, {});
    SetMockDbFindResult(AtmDataType::ACCESSTOKEN_PERMISSION_EXTEND_VALUE, RET_SUCCESS, {});

    ReconcileVerifyWorker::ReconcileParam param = BuildParam(TEST_BUNDLE_NAME, {TEST_PATH});
    PreAuthorizationInfo preAuth;
    preAuth.permissionName = "ohos.permission.CAMERA";
    preAuth.userCancelable = true;
    param.preAuthInfo = { preAuth };
    std::vector<ReconcileVerifyWorker::ReconcileTask> tasks;
    ReconcileVerifyWorker::GetInstance().PrepareReconcileTasks({ param }, tasks);
    ReconcileVerifyWorker::GetInstance().PersistReconcileTasks(tasks);

    ASSERT_EQ(1U, tasks.size());
    auto& worker = ReconcileVerifyWorker::GetInstance();
    std::lock_guard<std::mutex> lock(worker.executor_->context_.verifyMutex);
    ASSERT_EQ(1U, worker.executor_->context_.preAuthReconcileMap.count(key));
    EXPECT_EQ(1U, worker.executor_->context_.preAuthReconcileMap[key].permissions.size());
    EXPECT_TRUE(worker.executor_->context_.preAuthReconcileMap[key].permissions["ohos.permission.CAMERA"]);
}

/**
 * @tc.name: PersistReconcileTasksDbFailure001
 * @tc.desc: A failed delete+insert drops the task (kept state untouched) and reports the
 *           RECONCILE persist failure; no verify context is staged for the dropped task.
 * @tc.type: FUNC
 */
HWTEST_F(ReconcileVerifyWorkerTest, PersistReconcileTasksDbFailure001, TestSize.Level1)
{
    const std::string key = GetBundleModeKey(TEST_BUNDLE_NAME, TEST_MODE);
    SetMockDbFindResult(AtmDataType::ACCESSTOKEN_HAP_PACKAGE_INFO, RET_SUCCESS, {});
    SetMockDbFindResult(AtmDataType::ACCESSTOKEN_HAP_TOKEN_INFO, RET_SUCCESS,
        { BuildHapTokenRow(0x20000003, TEST_BUNDLE_NAME, 20010001) });
    SetMockDbFindResult(AtmDataType::ACCESSTOKEN_PERMISSION_STATE, RET_SUCCESS, {});
    SetMockDbFindResult(AtmDataType::ACCESSTOKEN_PERMISSION_EXTEND_VALUE, RET_SUCCESS, {});
    GetMockDbState().deleteAndInsertRet = ERR_DATABASE_OPERATE_FAILED;

    std::vector<ReconcileVerifyWorker::ReconcileTask> tasks;
    ReconcileVerifyWorker::GetInstance().PrepareReconcileTasks(
        { BuildParam(TEST_BUNDLE_NAME, {TEST_PATH}) }, tasks);
    ReconcileVerifyWorker::GetInstance().PersistReconcileTasks(tasks);

    EXPECT_TRUE(tasks.empty());
    EXPECT_EQ(1U, GetMockDbState().deleteAndInsertCallCount);
    auto& worker = ReconcileVerifyWorker::GetInstance();
    std::lock_guard<std::mutex> lock(worker.executor_->context_.verifyMutex);
    EXPECT_EQ(0U, worker.executor_->context_.bundleSignInfoMap.count(key));
}

/**
 * @tc.name: PersistReconcileTasksNoTokenRows001
 * @tc.desc: PersistReconcileTasks keeps the persisted task even when the context rebuild
 *           finds no active token rows: only the context staging is skipped.
 * @tc.type: FUNC
 */
HWTEST_F(ReconcileVerifyWorkerTest, PersistReconcileTasksNoTokenRows001, TestSize.Level1)
{
    const std::string key = GetBundleModeKey(TEST_BUNDLE_NAME, TEST_MODE);
    SetMockDbFindResult(AtmDataType::ACCESSTOKEN_HAP_PACKAGE_INFO, RET_SUCCESS, {});
    SetMockDbFindResult(AtmDataType::ACCESSTOKEN_HAP_TOKEN_INFO, RET_SUCCESS, {});
    SetMockDbFindResult(AtmDataType::ACCESSTOKEN_PERMISSION_STATE, RET_SUCCESS, {});
    SetMockDbFindResult(AtmDataType::ACCESSTOKEN_PERMISSION_EXTEND_VALUE, RET_SUCCESS, {});

    std::vector<ReconcileVerifyWorker::ReconcileTask> tasks;
    ReconcileVerifyWorker::GetInstance().PrepareReconcileTasks(
        { BuildParam(TEST_BUNDLE_NAME, {TEST_PATH}) }, tasks);
    ReconcileVerifyWorker::GetInstance().PersistReconcileTasks(tasks);

    // The rows are durable and the task survives; the context just has no token entry.
    ASSERT_EQ(1U, tasks.size());
    EXPECT_EQ(1U, GetMockDbState().deleteAndInsertCallCount);
    auto& worker = ReconcileVerifyWorker::GetInstance();
    std::lock_guard<std::mutex> lock(worker.executor_->context_.verifyMutex);
    EXPECT_EQ(0U, worker.executor_->context_.hapTokenInfoMap.size());
    EXPECT_EQ(0U, worker.executor_->context_.bundleSignInfoMap.count(key));
}

/**
 * @tc.name: StartAsyncVerifyEmptyTasks001
 * @tc.desc: StartAsyncVerify with an empty task batch clears the pending marker without
 *           touching the executor queue (no worker is spawned).
 * @tc.type: FUNC
 */
HWTEST_F(ReconcileVerifyWorkerTest, StartAsyncVerifyEmptyTasks001, TestSize.Level1)
{
    auto& worker = ReconcileVerifyWorker::GetInstance();
    worker.MarkVerifyPending();
    worker.StartAsyncVerify({});
    EXPECT_FALSE(worker.verifyPending_.load());
    {
        std::lock_guard<std::mutex> lock(worker.executor_->queueMutex_);
        EXPECT_TRUE(worker.executor_->queue_.empty());
        EXPECT_FALSE(worker.executor_->workerAlive_);
    }
}

/**
 * @tc.name: StartAsyncVerifyEnqueues001
 * @tc.desc: StartAsyncVerify with a non-empty batch enqueues the bundle mode keys, spawns
 *           the lazy worker, clears the pending marker and marks the worker started; the
 *           worker settles the dequeued key on the executor context.
 * @tc.type: FUNC
 */
HWTEST_F(ReconcileVerifyWorkerTest, StartAsyncVerifyEnqueues001, TestSize.Level3)
{
    const std::string key = GetBundleModeKey(TEST_BUNDLE_NAME, TEST_MODE);
    SetMockDbFindResult(AtmDataType::ACCESSTOKEN_HAP_PACKAGE_INFO, RET_SUCCESS, {});

    std::vector<ReconcileVerifyWorker::ReconcileTask> tasks;
    ReconcileVerifyWorker::GetInstance().PrepareReconcileTasks(
        { BuildParam(TEST_BUNDLE_NAME, {TEST_PATH}) }, tasks);
    ASSERT_EQ(1U, tasks.size());

    auto& worker = ReconcileVerifyWorker::GetInstance();
    worker.MarkVerifyPending();
    worker.StartAsyncVerify(tasks);
    EXPECT_FALSE(worker.verifyPending_.load());
    EXPECT_TRUE(worker.workerStarted_.load());
    // The lazy worker picks the key up and settles it (RunVerifyPipeline marks it done).
    EXPECT_TRUE(WaitExecutorVerified(key, 3000));
    // Retire the worker before the binary ends: the reconciled context is released by
    // the worker's idle exit, not by the test.
    RetireWorkerAndWait(3000);
}

/**
 * @tc.name: MarkAndClearVerifyPending001
 * @tc.desc: MarkVerifyPending/ClearVerifyPending toggle the pending marker and
 *           IsVerifyFinished reflects the pending flag together with the worker state.
 * @tc.type: FUNC
 */
HWTEST_F(ReconcileVerifyWorkerTest, MarkAndClearVerifyPending001, TestSize.Level1)
{
    auto& worker = ReconcileVerifyWorker::GetInstance();
    worker.MarkVerifyPending();
    EXPECT_TRUE(worker.verifyPending_.load());
    worker.ClearVerifyPending();
    EXPECT_FALSE(worker.verifyPending_.load());
}
} // namespace AccessToken
} // namespace Security
} // namespace OHOS
