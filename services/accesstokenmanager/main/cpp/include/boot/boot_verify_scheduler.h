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

#ifndef ACCESS_TOKEN_BOOT_VERIFY_SCHEDULER_H
#define ACCESS_TOKEN_BOOT_VERIFY_SCHEDULER_H

#include <atomic>
#include <condition_variable>
#include <functional>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <vector>

#include "access_token.h"
#include "async_verify_executor.h"
#include "access_token_db_operator.h"
#include "accesstoken_id_manager.h"
#include "accesstoken_info_manager.h"
#include "hap_token_info.h"

#ifdef IS_SUPPORT_HAP_RUNNING
#include "app_verify_adapter.h"
#include "bundle_sign_info.h"
#include "generic_values.h"
#include "hap_data_structure.h"
#include "hap_sign_verify_manager.h"
#include "hap_token_info_inner.h"
#include "permission_kernel_utils.h"
#include "permission_map.h"
#include "table_item.h"
#endif

namespace OHOS {
namespace Security {
namespace AccessToken {

#ifdef IS_SUPPORT_HAP_RUNNING
// VerifiedBundleState is defined in bundle_verify_helper.h (via async_verify_executor.h).

class AddSpmDataTask;
#endif

struct BootTokenIdInfo final {
    int32_t apl = 0;
    bool isSystemApp = false;
};

class BootVerifyScheduler final {
public:
    static BootVerifyScheduler& GetInstance();

    int32_t VerifyBundleSignInfoWhenStart(uint32_t& hapSize);
    void StartVerifyNormalBundleListAsync();
    // Register the verify-finished judge: the executor invokes it when the async verify
    // worker thread exits; the empty-batch path invokes it directly (no worker spawns).
    void SetVerifyFinishedFunc(std::function<void()> func);
    // True when the async verify thread is not running: never spawned, or exited after
    // the queue drained (batch-complete already ran).
    bool IsVerifyFinished();
    int32_t PreVerifyBundle(const std::string& bundleName);
    int32_t PreVerifyBundle(const std::string& bundleName, int32_t instIndex);
    int32_t PreVerifyBundle(uint32_t tokenID);
    // Overload by appUid: triggers pre-verification for the bundle whose cached token matches the given appUid.
    int32_t PreVerifyBundle(int32_t appUid);

    // ==== Reconcile support: read-only access to boot async verify state ====
    // True when boot async verify fully completed or not enabled — serve from the cache.
    bool IsBootAsyncVerifyCompleted() const;

    // Identity snapshot from the boot verify context: true with the snapshot while the
    // boot async verify is running; false once closed — the caller serves from the cache.
    bool GetBootVerifyTokenIdentities(std::vector<HapTokenIdentity>& infos);

    // Get the shared async verify executor for conflict coordination and priority pre-verify.
    AsyncVerifyExecutor& GetExecutor();
    // Get the shared verify context (batch verify writes, async executor reads).
    VerifyContext& GetContext();
    // Batch claim of the boot async verify state for the reconcile flow: claims every key
    // that is not in-flight right away, waits (bounded, per key) for the in-flight ones and
    // retries only those; false when some key is still in-flight after the bounded rounds.
    // Claimed keys are marked settled so the boot worker skips them.
    bool CheckAndSetVerifyState(const std::vector<std::string>& keys);

#ifdef IS_SUPPORT_HAP_RUNNING
private:
    // Drives reconcile-triggered single-bundle verification: path comparison and conflict
    // coordination against the boot verify state markers. Existing batch flow untouched.
    friend class ReconcileVerifyWorker;
    int32_t LoadVerifyDataFromDb();
    // Boot-time database recovery: rebuild from the bms db when the hap token table is
    // empty; reloads the verify context from the rebuild results.
    void TryRebuildDatabaseIfNeeded();
    void InitBundleVerifyContext(const std::vector<GenericValues>& hapTokenRes,
        const std::vector<GenericValues>& permStateRes, const std::vector<GenericValues>& extendedPermRes);
    void ClearBundleVerifyContext();
    void InitPermStateContext(const std::vector<GenericValues>& permStateRes,
        std::map<AccessTokenID, std::vector<GenericValues>>& permStateMap);
    void InitExtendedPermContext(const std::vector<GenericValues>& extendedPermRes,
        std::map<AccessTokenID, std::vector<GenericValues>>& extendedPermMap);
    void InitHapTokenContext(const std::vector<GenericValues>& hapTokenRes,
        const std::map<AccessTokenID, std::vector<GenericValues>>& permStateMap,
        const std::map<AccessTokenID, std::vector<GenericValues>>& extendedPermMap);
    // Consume a reserved token row from the db read: registers the reserved info and
    // defers the duplicate-uid case. True when the row is reserved (caller skips it).
    bool ConsumeReservedToken(const std::string& bundleName, AccessTokenID tokenId,
        const GenericValues& tokenValue);
    bool InitSingleHapTokenContext(const GenericValues& tokenValue,
        const std::map<AccessTokenID, std::vector<GenericValues>>& permStateMap,
        const std::map<AccessTokenID, std::vector<GenericValues>>& extendedPermMap);
    static bool BuildHapTokenInfoItemFromDb(AccessTokenID tokenId, const GenericValues& tokenValue,
        HapTokenInfoItem& hapTokenInfoItem);
    int32_t InitPermissionList(HapPolicy& policy, BundleParam& bundleParam, HapInfoCheckResult& result);
    void UpdateBundleVerifyContext(const std::string& bundleName, AccessTokenID tokenId,
        const GenericValues& tokenValue, const std::vector<BriefPermData>& briefPermData);
    void BuildPriorityBundleList();
    void CollectBundleKeySet(std::set<std::string>& bundleKeySet);
    void ClassifyBundle(const std::string& key);
    void SortPriorityBundleList();
    int32_t InitVerifyDataFromDbResults(const std::vector<GenericValues>& hapTokenRes,
        const std::vector<GenericValues>& permStateRes, const std::vector<GenericValues>& extendedPermRes,
        const std::vector<GenericValues>& hapInfoRes);
    int32_t InitBundleSignInfoMapFromResults(const std::vector<GenericValues>& results);
    void HandleNormalBundleVerifiyFinish();
    bool IsAllBundlesVerified() const;
    void VerifyBundleList(std::atomic_size_t& nextBundleIndex,
        std::map<std::string, VerifiedBundleState>& stateMap);
    int32_t VerifySingleBundle(const std::string& key, BundleSignInfo& updatedInfo,
        VerifiedBundleState& state);
    bool ShouldSkipVerifyLocked(const std::string& key) const;
    void FinishSkippedBundleVerifyLocked(const std::string& key);
    bool PrepareBundleForBatchVerifyLocked(const std::string& key, BundleSignInfo& updatedInfo);
    void HandleVerifyBundleFailure(const std::string& key, int32_t ret);
    void ChangeTokenIdToUntrustedStatus(const std::string& key);
    static bool IsPermissionValid(int32_t hapApl, const PermissionBriefDef& data,
        const std::string& value, bool isAcl);
    void VerifyHighPrivilegeBundleList(std::map<std::string, VerifiedBundleState>& stateMap);
    void RunHighPrivilegeBundleVerifyTasks(std::vector<std::map<std::string, VerifiedBundleState>>& stateGroups);
    void HandleHighPrivilegeBundleSpmData(const std::map<std::string, VerifiedBundleState>& stateMap);
    // Move all verify data from the scheduler's context to the executor's context.
    void MoveVerifyDataToExecutor();

    // Register a first-seen positive appUid; false when taken — the caller defers the token.
    bool InitHapInfoAppUid(const std::string& bundleName, AccessTokenID tokenId, int32_t appUid);
#ifdef SPM_DATA_ENABLE
    // Deferred duplicate-uid tokens collected during the db read; reassignment runs in
    // CompletePendingAppUidReassign after every uid is registered.
    struct PendingReassignToken {
        std::string bundleName;
        AccessTokenID tokenId;
        int32_t userId = 0;
        int32_t oldAppUid = 0;
        bool isReservedToken = false;
        GenericValues tokenValue;
        std::vector<BriefPermData> briefPermData;
    };
    void DeferDuplicateAppUidToken(const std::string& bundleName, AccessTokenID tokenId,
        const GenericValues& tokenValue, bool isReservedToken,
        const std::vector<BriefPermData>& briefPermData);
    void CompletePendingAppUidReassign();
    // Persist the reassigned uid row: the verify pipeline never flags a uid-only change.
    void PersistReassignedTokenUid(AccessTokenID tokenId, const GenericValues& tokenValue);
    std::vector<PendingReassignToken> pendingReassignTokens_;
#endif
    std::vector<std::string> highPrivilegeBundleList_;
    std::vector<std::string> normalBundleList_;
    // The staged pre-auth entries are read in place by ReconcilePermData, cleared with the
    // verify context or overwritten by a newer stage for the same key.
        std::atomic_bool isAllHapBundlesVerified_ = false;
    std::atomic_bool migrationCompleted_ = false;
    std::set<int32_t> appUidSet_;
#else
private:
#endif
    BootVerifyScheduler();
    ~BootVerifyScheduler() = default;
    DISALLOW_COPY_AND_MOVE(BootVerifyScheduler);

    // Common members (both variants): the shared executor and verify context. The executor
    // manages the async normal-bundle verify queue and releases the context once drained.
    std::unique_ptr<AsyncVerifyExecutor> executor_;
    // The registered verify-finished judge, kept to invoke it on the empty-batch path
    // where no worker thread ever spawns. Owned by the Initialize thread flow.
    std::function<void()> handleVerifyFinishedFunc_;
    // The scheduler's verify context: holds all data during boot load and batch verify; the
    // whole-map migration then moves it into the executor's context for the async verify.
    VerifyContext context_;
};
} // namespace AccessToken
} // namespace Security
} // namespace OHOS

#endif // ACCESS_TOKEN_BOOT_VERIFY_SCHEDULER_H
