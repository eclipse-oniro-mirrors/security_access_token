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

#ifndef ACCESS_TOKEN_BUNDLE_VERIFY_HELPER_H
#define ACCESS_TOKEN_BUNDLE_VERIFY_HELPER_H

#include <condition_variable>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include "access_token.h"
#include "atm_data_type.h"
#include "async_verify_executor.h"
#include "bundle_sign_info.h"
#include "generic_values.h"
#include "hap_data_structure.h"
#include "hap_sign_verify_manager.h"
#include "hap_token_info.h"
#include "permission_data_brief.h"
#include "permission_kernel_utils.h"
#include "table_item.h"

namespace OHOS {
namespace Security {
namespace AccessToken {

// BundleVerifyHelper: pure utility — all data is passed in via VerifyContext.
// Verify pipeline data: intermediate artifacts bundled so no sub-function exceeds 5 params.
struct VerifyPipelineData {
    HapPolicy policy;
    BundleParam param;
    std::vector<TrustedBundleInfoInner> trustedInfos;
};

// SPM build result: the output of BuildSpmParams packed into one struct.
// The SpmDataParam list holds references to the intermediate caches.
struct SpmBuildResult {
    BundleNoCachedInfo noCachedInfo;
    std::vector<HapTokenInfo> hapInfoCache;
    std::vector<std::vector<BriefPermData>> permBriefDataListCache;
    std::vector<std::vector<PermissionWithValue>> extendPermListCache;
    std::vector<SpmDataParam> params;
};

class BundleVerifyHelper final {
public:
    // Verify one bundle: signature check + policy build + context reconcile.
    static int32_t VerifySingleBundle(VerifyContext& ctx, const std::string& key,
        BundleSignInfo& updatedInfo, VerifiedBundleState& state);
    // Commit the verified bundle: kernel SPM + DB persist + cache commit + finish.
    // checkAppVerifyGate: true (boot) skips the kernel push once the app-verify param is
    // set; false (reconcile) always pushes.
    static int32_t AddSpmDataAndCommitCache(VerifyContext& ctx, const std::string& key,
        const VerifiedBundleState& state, bool checkAppVerifyGate = true);
    // Failed-verify handling shared by the verify pipelines: enforcing → mark the
    // bundle's tokens untrusted; non-enforcing → cache-only commit. Either way the failed
    // bundle never reaches the kernel SPM push or the db persist.
    static void HandleVerifyBundleFailure(VerifyContext& ctx, const std::string& key, int32_t ret);
    // Light failure settle shared by the verify and persist pipelines: clear the bundle's
    // in-flight marker, log and wake the waiters. No trust-status change, no cache commit
    // and no event report — the caller keeps its own failure policy.
    static void ResetBundleVerifyStateOnFailure(VerifyContext& ctx, const std::string& key, int32_t ret);

    // --- VerifySingleBundle sub-pipeline (internal, exposed for testing/reuse) ---
    static int32_t ReconcileVerifiedBundleCache(VerifyContext& ctx, const std::string& key,
        const VerifyPipelineData& data, VerifiedBundleState& state);
    static void ReconcileHapTokenInfo(VerifyContext& ctx, AccessTokenID tokenId,
        const VerifyPipelineData& data, VerifiedBundleState& state);
    static void ReconcilePermData(VerifyContext& ctx, AccessTokenID tokenId,
        const VerifyPipelineData& data, const std::shared_ptr<BundleInfoInner>& bundleInfo,
        VerifiedBundleState& state);
    static void ReconcileExtendPerm(VerifyContext& ctx, AccessTokenID tokenId,
        const std::vector<PermissionWithValue>& fixedExtendPerms, VerifiedBundleState& state);
    static void ReconcileUndefPerm(VerifyContext& ctx, AccessTokenID tokenId,
        const std::vector<GenericValues>& undefValues, VerifiedBundleState& state);

    // --- AddSpmDataAndCommitCache sub-pipeline (internal, exposed for testing/reuse) ---
    static int32_t AddSpmDataForBundle(VerifyContext& ctx, const std::string& key,
        bool checkAppVerifyGate = true);
    static int32_t BuildSpmParams(VerifyContext& ctx, const std::string& key, SpmBuildResult& result);
    static int32_t PersistVerifiedBundleState(VerifyContext& ctx, const std::string& key,
        const VerifiedBundleState& state);
    static int32_t PersistVerifiedBundleStates(VerifyContext& ctx,
        const std::vector<std::pair<std::string, VerifiedBundleState>>& bundleStates);
    static int32_t BuildVerifiedBundlePersistInfo(VerifyContext& ctx, const std::string& key,
        const VerifiedBundleState& state, std::vector<DelInfo>& delInfoVec,
        std::vector<AddInfo>& addInfoVec);
    static void BuildBundlePersistInfos(VerifyContext& ctx, AccessTokenID tokenId,
        const VerifiedBundleState& state, std::vector<DelInfo>& delInfoVec,
        std::vector<AddInfo>& addInfoVec);
    static void BuildSignInfoPersistInfo(VerifyContext& ctx, const std::string& key,
        std::vector<DelInfo>& delInfoVec, std::vector<AddInfo>& addInfoVec);
    static void FinishCommitBundleVerifyLocked(VerifyContext& ctx, const std::string& key);
    static void CommitBundleCacheLocked(VerifyContext& ctx, const std::string& key);

    // Rebuild one bundle's verify context from the db into the given VerifyContext, staging
    // the pre-authorization in the same locked section. False when no token rows exist.
    static bool RebuildBundleVerifyContext(VerifyContext& ctx, const std::string& key,
        const BundleSignInfo& signInfo, const PreAuthBundleInfo& preAuthInfo);
    // Build brief perm data from db rows (shared by Rebuild/BatchRebuild).
    static void BuildBriefPermDataFromDb(const std::vector<GenericValues>& permStateValues,
        std::vector<BriefPermData>& briefPermData);

private:
    BundleVerifyHelper() = default;
    ~BundleVerifyHelper() = default;
    DISALLOW_COPY_AND_MOVE(BundleVerifyHelper);
};

} // namespace AccessToken
} // namespace Security
} // namespace OHOS

#endif // ACCESS_TOKEN_BUNDLE_VERIFY_HELPER_H
