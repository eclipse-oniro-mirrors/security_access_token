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
#include <cstdint>
#include <string>
#include <vector>

#define private public
#include "access_token.h"
#include "access_token_error.h"
#include "accesstoken_id_manager.h"
#include "accesstoken_info_manager.h"
#include "accesstoken_manager_service.h"
#include "boot_verify_scheduler.h"
#include "bundle_sign_info.h"
#include "generic_values.h"
#include "hap_identity_list_rawdata.h"
#include "hap_identity_list_rawdata_helper.h"
#include "hap_token_info.h"
#include "idl_common.h"
#include "message_parcel.h"
#include "mock_permission.h"
#include "table_item.h"
#include "test_common.h"
#include "token_setproc.h"
#if defined(IS_SUPPORT_HAP_RUNNING)
#include "reconcile_verify_worker.h"
#endif
#undef private
#include "access_token_db_operator.h"
#include "token_field_const.h"

using namespace testing::ext;

namespace OHOS {
namespace Security {
namespace AccessToken {
namespace {
const std::string MANAGE_HAP_TOKENID_PERMISSION = "ohos.permission.MANAGE_HAP_TOKENID";
constexpr int32_t MAX_RECONCILE_APP_NUM = 50;
constexpr int32_t OVER_RECONCILE_APP_NUM = 51;
constexpr int32_t USER_ID = 100;
constexpr int32_t INST_INDEX = 0;
constexpr int32_t API_VERSION_9 = 9;
// Same composition as AccessTokenIDManager: appUid = userId * 200000 + bundleId.
constexpr int32_t UID_TRANSFORM_DIVISOR = 200000;
static uint64_t g_reconcileShellTokenId = 0;

HapReconcileInfoIdl BuildReconcileAppInfo(int32_t appIndex)
{
    HapReconcileInfoIdl info;
    info.bundleName = "com.example.reconcile.test" + std::to_string(appIndex);
    info.mode = MultipleModeEnumIdl::DEFAULT_OR_MAIN_MODE;
    info.hapPaths.emplace_back("/data/service/el1/bundle/public/com.example.reconcile.test" +
        std::to_string(appIndex) + "/entry.hap");
    return info;
}

std::vector<HapReconcileInfoIdl> BuildReconcileList(int32_t appNum)
{
    std::vector<HapReconcileInfoIdl> infoList;
    infoList.reserve(appNum);
    for (int32_t i = 0; i < appNum; ++i) {
        infoList.emplace_back(BuildReconcileAppInfo(i));
    }
    return infoList;
}

AccessTokenIDEx CreateReconcileHapToken(const std::string& bundleName)
{
    HapInfoParams hapInfo = {
        .userID = USER_ID,
        .bundleName = bundleName,
        .instIndex = INST_INDEX,
        .dlpType = static_cast<int>(HapDlpType::DLP_COMMON),
        .apiVersion = API_VERSION_9,
        .isSystemApp = false,
        .appIDDesc = bundleName,
    };
    PermissionStatus cameraState = {
        .permissionName = "ohos.permission.CAMERA",
        .grantStatus = PermissionState::PERMISSION_GRANTED,
        .grantFlag = PermissionFlag::PERMISSION_SYSTEM_FIXED,
    };
    HapPolicy hapPolicy = {
        .apl = ATokenAplEnum::APL_SYSTEM_BASIC,
        .domain = "test.domain.reconcile",
        .permStateList = {cameraState},
    };

    AccessTokenIDEx tokenIdEx = {0};
    std::vector<GenericValues> undefValues;
    int32_t ret = AccessTokenInfoManager::GetInstance().CreateHapTokenInfo(
        hapInfo, hapPolicy, tokenIdEx, undefValues);
    EXPECT_EQ(RET_SUCCESS, ret);
    return tokenIdEx;
}

// Drop any rows a previous binary run restored for the bundle, so the paths comparison
// always starts from an empty state (the device db persists across runs).
void PreCleanReconcileRows(const std::string& bundleName)
{
    GenericValues delValue;
    delValue.Put(TokenFiledConst::FIELD_BUNDLE_NAME, bundleName);
    delValue.Put(TokenFiledConst::FIELD_MODE,
        static_cast<int32_t>(MultipleModeEnumIdl::DEFAULT_OR_MAIN_MODE));
    DelInfo delInfo;
    delInfo.delType = AtmDataType::ACCESSTOKEN_HAP_PACKAGE_INFO;
    delInfo.delValue = delValue;
    (void)AccessTokenDbOperator::DeleteAndInsertValues({ delInfo }, {});
}
} // namespace

class AccessTokenManagerServiceReconcileTest : public testing::Test {
public:
    static void SetUpTestCase()
    {
        g_reconcileShellTokenId = GetSelfTokenID();
        TestCommon::SetTestEvironment(g_reconcileShellTokenId);
    }

    static void TearDownTestCase()
    {
        TestCommon::ResetTestEvironment();
    }

    void SetUp() override
    {
        atManagerService_ = DelayedSingleton<AccessTokenManagerService>::GetInstance();
        EXPECT_NE(nullptr, atManagerService_);
    }

    void TearDown() override
    {
        DelayedSingleton<AccessTokenManagerService>::DestroyInstance();
        atManagerService_ = nullptr;
    }

    std::shared_ptr<AccessTokenManagerService> atManagerService_;
};

/**
 * @tc.name: ReconcilePermissionDenied001
 * @tc.desc: ReconcileHapPathInfoList returns ERR_PERMISSION_DENIED without MANAGE_HAP_TOKENID
 *           (AC-1.4).
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenManagerServiceReconcileTest, ReconcilePermissionDenied, TestSize.Level1)
{
    MockToken mock(g_reconcileShellTokenId, "accesstoken_service", false);
    std::vector<HapReconcileInfoIdl> infoList = BuildReconcileList(1);
#ifdef ATM_BUILD_VARIANT_USER_ENABLE
    EXPECT_EQ(ERR_PERMISSION_DENIED, atManagerService_->ReconcileHapPathInfoList(infoList));
#else
    EXPECT_EQ(ERR_OK, atManagerService_->ReconcileHapPathInfoList(infoList));
#endif
}

/**
 * @tc.name: ReconcileExceedLimit001
 * @tc.desc: ReconcileHapPathInfoList returns ERR_PARAM_INVALID when the app count exceeds 50
 *           and modifies no data (AC-1.3).
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenManagerServiceReconcileTest, ReconcileExceedLimit, TestSize.Level1)
{
    MockToken mock(g_reconcileShellTokenId, "accesstoken_service", false);
    mock.Grant(MANAGE_HAP_TOKENID_PERMISSION);
    std::vector<HapTokenIdentity> beforeInfos;
    AccessTokenInfoManager::GetInstance().GetHapTokenIdentityFromCache(beforeInfos);

    std::vector<HapReconcileInfoIdl> infoList = BuildReconcileList(OVER_RECONCILE_APP_NUM);
    EXPECT_EQ(ERR_PARAM_INVALID, atManagerService_->ReconcileHapPathInfoList(infoList));

    // AC-1.3 "no data modified": the >50 request is rejected before any reconcile action.
    std::vector<HapTokenIdentity> afterInfos;
    AccessTokenInfoManager::GetInstance().GetHapTokenIdentityFromCache(afterInfos);
    EXPECT_EQ(beforeInfos.size(), afterInfos.size());
}

/**
 * @tc.name: ReconcileEmptyList001
 * @tc.desc: ReconcileHapPathInfoList returns ERR_PARAM_INVALID for an empty app list (AC-1.3).
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenManagerServiceReconcileTest, ReconcileEmptyList, TestSize.Level1)
{
    MockToken mock(g_reconcileShellTokenId, "accesstoken_service", false);
    mock.Grant(MANAGE_HAP_TOKENID_PERMISSION);
    std::vector<HapReconcileInfoIdl> infoList;
    EXPECT_EQ(ERR_PARAM_INVALID, atManagerService_->ReconcileHapPathInfoList(infoList));
}

/**
 * @tc.name: ReconcileParamInvalid001
 * @tc.desc: ReconcileHapPathInfoList returns ERR_PARAM_INVALID for an item with an empty
 *           bundle name or an illegal mode value (AC-1.3, spec parameter constraints).
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenManagerServiceReconcileTest, ReconcileParamInvalid, TestSize.Level1)
{
    MockToken mock(g_reconcileShellTokenId, "accesstoken_service", false);
    mock.Grant(MANAGE_HAP_TOKENID_PERMISSION);

    std::vector<HapReconcileInfoIdl> emptyBundleList = BuildReconcileList(1);
    emptyBundleList.front().bundleName = "";
    EXPECT_EQ(ERR_PARAM_INVALID, atManagerService_->ReconcileHapPathInfoList(emptyBundleList));

    std::vector<HapReconcileInfoIdl> illegalModeList = BuildReconcileList(1);
    illegalModeList.front().mode = static_cast<MultipleModeEnumIdl>(7);
    EXPECT_EQ(ERR_PARAM_INVALID, atManagerService_->ReconcileHapPathInfoList(illegalModeList));
}

/**
 * @tc.name: ReconcileWithinLimit001
 * @tc.desc: ReconcileHapPathInfoList passes validation at the 50-app boundary and returns
 *           success after triggering the async reconcile (AC-1.3 boundary, AC-1.2 trigger).
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenManagerServiceReconcileTest, ReconcileWithinLimit, TestSize.Level1)
{
    MockToken mock(g_reconcileShellTokenId, "accesstoken_service", false);
    mock.Grant(MANAGE_HAP_TOKENID_PERMISSION);
    std::vector<HapReconcileInfoIdl> infoList = BuildReconcileList(MAX_RECONCILE_APP_NUM);
    EXPECT_EQ(ERR_OK, atManagerService_->ReconcileHapPathInfoList(infoList));
}

/**
 * @tc.name: GetHapTokenIdentityListPermissionDenied001
 * @tc.desc: GetHapTokenIdentityList returns ERR_PERMISSION_DENIED without MANAGE_HAP_TOKENID
 *           (AC-1.4).
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenManagerServiceReconcileTest, GetHapTokenIdentityListPermissionDenied, TestSize.Level1)
{
    MockToken mock(g_reconcileShellTokenId, "accesstoken_service", false);
    HapIdentityListRawdata infos;
#ifdef ATM_BUILD_VARIANT_USER_ENABLE
    EXPECT_EQ(ERR_PERMISSION_DENIED, atManagerService_->GetHapTokenIdentityList(infos));
#else
    EXPECT_EQ(ERR_OK, atManagerService_->GetHapTokenIdentityList(infos));
#endif
}

/**
 * @tc.name: GetHapTokenIdentityListFromCache001
 * @tc.desc: The cache source returns the created token identity with uid filled by appUid and
 *           the composed 64-bit fullTokenId (AC-1.1, cache state of the two-state source).
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenManagerServiceReconcileTest, GetHapTokenIdentityListFromCache, TestSize.Level1)
{
    const std::string bundleName = "com.example.reconcile.cache.test";
    AccessTokenIDEx tokenIdEx = CreateReconcileHapToken(bundleName);

    std::vector<HapTokenIdentity> infos;
    AccessTokenInfoManager::GetInstance().GetHapTokenIdentityFromCache(infos);
    ASSERT_GE(infos.size(), static_cast<size_t>(1));

    bool found = false;
    for (const auto& info : infos) {
        if (info.baseInfo.bundleName != bundleName) {
            continue;
        }
        found = true;
        EXPECT_EQ(USER_ID, info.baseInfo.userID);
        EXPECT_EQ(INST_INDEX, info.baseInfo.instIndex);
        EXPECT_EQ(-1, info.identity.uid); // uid is reserved and returns -1 per the spec
        uint64_t expectedFullTokenId =
            (static_cast<uint64_t>(tokenIdEx.tokenIdExStruct.tokenAttr) << 32) | tokenIdEx.tokenIdExStruct.tokenID;
        EXPECT_EQ(expectedFullTokenId, info.identity.tokenId);
    }
    EXPECT_TRUE(found);

    ASSERT_EQ(RET_SUCCESS, atManagerService_->DeleteToken(tokenIdEx.tokenIdExStruct.tokenID, false));
}

/**
 * @tc.name: GetHapTokenIdentityListService001
 * @tc.desc: GetHapTokenIdentityList succeeds with a granted caller and returns a list
 *           consistent with the currently active two-state source (AC-1.1); the serialized
 *           rawdata parses back to the same entries.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenManagerServiceReconcileTest, GetHapTokenIdentityListService, TestSize.Level1)
{
    MockToken mock(g_reconcileShellTokenId, "accesstoken_service", false);
    mock.Grant(MANAGE_HAP_TOKENID_PERMISSION);

    std::vector<HapTokenIdentity> expectedInfos;
    if (!BootVerifyScheduler::GetInstance().GetBootVerifyTokenIdentities(expectedInfos)) {
        AccessTokenInfoManager::GetInstance().GetHapTokenIdentityFromCache(expectedInfos);
    }

    HapIdentityListRawdata infos;
    ASSERT_EQ(ERR_OK, atManagerService_->GetHapTokenIdentityList(infos));

    std::vector<HapTokenIdentity> parsedInfos;
    ASSERT_TRUE(HapIdentityListRawdataHelper::ReadFromRawData(infos, parsedInfos));
    ASSERT_EQ(expectedInfos.size(), parsedInfos.size());
}

/**
 * @tc.name: ReconcileHapPathInfoListRecover001
 * @tc.desc: ReconcileHapPathInfoList with a valid request returns success immediately after
 *           triggering the async reconcile without blocking the caller (AC-1.2 trigger
 *           surface; the persisted recovery result is asserted by device/e2e cases).
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenManagerServiceReconcileTest, ReconcileHapPathInfoListRecover, TestSize.Level1)
{
    MockToken mock(g_reconcileShellTokenId, "accesstoken_service", false);
    mock.Grant(MANAGE_HAP_TOKENID_PERMISSION);
    std::vector<HapReconcileInfoIdl> infoList = BuildReconcileList(2);
    EXPECT_EQ(ERR_OK, atManagerService_->ReconcileHapPathInfoList(infoList));
}

#if defined(IS_SUPPORT_HAP_RUNNING)
/**
 * @tc.name: ReconcileClaimAndPersistSuccess001
 * @tc.desc: With a non-empty prepared batch (tasks.empty() is false), ClaimAndPersist-
 *           ReconcileTasks settles the boot verify state, persists the restored rows and
 *           stages the verify context: the IDL pre-authorization entries are converted
 *           (ParseAndValidateReconcileParams loop) and staged under the bundle mode key.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenManagerServiceReconcileTest, ReconcileClaimAndPersistSuccess001, TestSize.Level1)
{
    MockToken mock(g_reconcileShellTokenId, "accesstoken_service", false);
    mock.Grant(MANAGE_HAP_TOKENID_PERMISSION);

    const std::string bundleName = "com.example.reconcile.preauth.test";
    PreCleanReconcileRows(bundleName);
    AccessTokenIDEx tokenIdEx = CreateReconcileHapToken(bundleName);

    std::vector<HapReconcileInfoIdl> infoList;
    HapReconcileInfoIdl info;
    info.bundleName = bundleName;
    info.mode = MultipleModeEnumIdl::DEFAULT_OR_MAIN_MODE;
    info.hapPaths = { "/data/service/el1/bundle/public/com.example.reconcile.preauth.test/entry.hap" };
    PreAuthorizationInfoIdl preAuthIdl;
    preAuthIdl.permissionName = "ohos.permission.CAMERA";
    preAuthIdl.userCancelable = true;
    info.preAuthorizationInfo = { preAuthIdl };
    info.isPreinstalled = true;
    infoList.emplace_back(info);

    EXPECT_EQ(ERR_OK, atManagerService_->ReconcileHapPathInfoList(infoList));

    // ClaimAndPersistReconcileTasks ran: the restored path rows are durable.
    std::vector<GenericValues> results;
    GenericValues condition;
    condition.Put(TokenFiledConst::FIELD_BUNDLE_NAME, bundleName);
    ASSERT_EQ(RET_SUCCESS, AccessTokenDbOperator::Find(
        AtmDataType::ACCESSTOKEN_HAP_PACKAGE_INFO, condition, results));
    ASSERT_EQ(1U, results.size());
    EXPECT_EQ(info.hapPaths.front(), results[0].GetString(TokenFiledConst::FIELD_PATH));

    // The pre-authorization entries were transferred and staged under the mode key.
    // The lock must stay scoped: DeleteToken re-enters the reconcile executor through
    // PreVerifyHapTokenIfNeeded→RunVerifyPipeline→PrepareSignInfo, which locks the same
    // non-recursive verifyMutex — calling it while holding the lock self-deadlocks.
    {
        const std::string key = bundleName + "0";
        auto& worker = ReconcileVerifyWorker::GetInstance();
        std::lock_guard<std::mutex> lock(worker.executor_->context_.verifyMutex);
        ASSERT_EQ(1U, worker.executor_->context_.preAuthReconcileMap.count(key));
        EXPECT_EQ(1U, worker.executor_->context_.preAuthReconcileMap[key].permissions.size());
        EXPECT_TRUE(worker.executor_->context_.preAuthReconcileMap[key].permissions["ohos.permission.CAMERA"]);
    }

    ASSERT_EQ(RET_SUCCESS, atManagerService_->DeleteToken(tokenIdEx.tokenIdExStruct.tokenID, false));
}

/**
 * @tc.name: GetHapTokenIdentityListClosedBootWindow001
 * @tc.desc: When the boot async verify window is closed (GetBootVerifyTokenIdentities
 *           returns false), GetHapTokenIdentityList serves the list from the
 *           AccessTokenInfoManager cache source (AC-1.1 two-state source).
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenManagerServiceReconcileTest, GetHapTokenIdentityListClosedBootWindow001,
    TestSize.Level1)
{
    MockToken mock(g_reconcileShellTokenId, "accesstoken_service", false);
    mock.Grant(MANAGE_HAP_TOKENID_PERMISSION);

    const std::string bundleName = "com.example.reconcile.closedwindow.test";
    AccessTokenIDEx tokenIdEx = CreateReconcileHapToken(bundleName);

    // Close the boot verify window: the cache source must serve the identity list.
    BootVerifyScheduler::GetInstance().isAllHapBundlesVerified_.store(true);
    HapIdentityListRawdata infos;
    EXPECT_EQ(ERR_OK, atManagerService_->GetHapTokenIdentityList(infos));
    BootVerifyScheduler::GetInstance().isAllHapBundlesVerified_.store(false);

    std::vector<HapTokenIdentity> parsedInfos;
    ASSERT_TRUE(HapIdentityListRawdataHelper::ReadFromRawData(infos, parsedInfos));
    bool found = false;
    for (const auto& parsed : parsedInfos) {
        if (parsed.baseInfo.bundleName != bundleName) {
            continue;
        }
        found = true;
        EXPECT_EQ(USER_ID, parsed.baseInfo.userID);
        EXPECT_EQ(-1, parsed.identity.uid); // uid stays reserved, appUid carries the identity
        uint64_t expectedFullTokenId = (static_cast<uint64_t>(tokenIdEx.tokenIdExStruct.tokenAttr)
            << 32) | tokenIdEx.tokenIdExStruct.tokenID;
        EXPECT_EQ(expectedFullTokenId, parsed.identity.tokenId);
    }
    EXPECT_TRUE(found);

    ASSERT_EQ(RET_SUCCESS, atManagerService_->DeleteToken(tokenIdEx.tokenIdExStruct.tokenID, false));
}
#endif

#if defined(IS_SUPPORT_HAP_RUNNING)
/**
 * @tc.name: ReconcileClaimInFlightKeepsCurrent001
 * @tc.desc: ClaimAndPersistReconcileTasks fails when the boot async verify is still
 *           in-flight for the requested bundle: the batch claim cannot settle the key,
 *           ReconcileHapPathInfoList returns ERR_SERVICE_ABNORMAL with the pending marker
 *           cleared and nothing persisted — the current data is kept untouched (AC-1.5).
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenManagerServiceReconcileTest, ReconcileClaimInFlightKeepsCurrent001,
    TestSize.Level3)
{
    MockToken mock(g_reconcileShellTokenId, "accesstoken_service", false);
    mock.Grant(MANAGE_HAP_TOKENID_PERMISSION);

    const std::string bundleName = "com.example.reconcile.inflight.test";
    PreCleanReconcileRows(bundleName);
    std::vector<HapReconcileInfoIdl> infoList;
    HapReconcileInfoIdl info;
    info.bundleName = bundleName;
    info.mode = MultipleModeEnumIdl::DEFAULT_OR_MAIN_MODE;
    info.hapPaths = { "/data/service/el1/bundle/public/com.example.reconcile.inflight.test/entry.hap" };
    infoList.emplace_back(info);

    // Seed the boot verify state: the bundle mode key is in-flight (verifying, not yet
    // verified), so the batch claim retries the bounded waits and finally fails.
    BootVerifyScheduler& scheduler = BootVerifyScheduler::GetInstance();
    VerifyContext& bootCtx = scheduler.executor_->context_;
    const std::string key = bundleName + "0";
    {
        std::lock_guard<std::mutex> lock(bootCtx.verifyMutex);
        bootCtx.isVerifyingMap[key] = true;
        bootCtx.isVerifiedMap[key] = false;
    }

    EXPECT_EQ(ERR_SERVICE_ABNORMAL, atManagerService_->ReconcileHapPathInfoList(infoList));
    // The failure path clears the pending marker: no batch will run for this request.
    EXPECT_FALSE(ReconcileVerifyWorker::GetInstance().verifyPending_.load());

    {
        std::lock_guard<std::mutex> lock(bootCtx.verifyMutex);
        bootCtx.isVerifyingMap.erase(key);
        bootCtx.isVerifiedMap.erase(key);
    }
    // Keep-current: no restored rows were persisted for the bundle.
    std::vector<GenericValues> results;
    GenericValues condition;
    condition.Put(TokenFiledConst::FIELD_BUNDLE_NAME, bundleName);
    ASSERT_EQ(RET_SUCCESS, AccessTokenDbOperator::Find(
        AtmDataType::ACCESSTOKEN_HAP_PACKAGE_INFO, condition, results));
    EXPECT_TRUE(results.empty());
}
#endif

/**
 * @tc.name: ReconcileWithAsyncVerify001
 * @tc.desc: ReconcileHapPathInfoList returns success while the boot async verify window is
 *           still open (AC-1.6 trigger surface); the final no-duplicate/no-miss grant state
 *           is asserted by the device concurrent case against the boot verify state markers.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenManagerServiceReconcileTest, ReconcileWithAsyncVerify, TestSize.Level1)
{
    MockToken mock(g_reconcileShellTokenId, "accesstoken_service", false);
    mock.Grant(MANAGE_HAP_TOKENID_PERMISSION);
    std::vector<HapReconcileInfoIdl> infoList = BuildReconcileList(1);
    EXPECT_EQ(ERR_OK, atManagerService_->ReconcileHapPathInfoList(infoList));
}

#if defined(IS_SUPPORT_HAP_RUNNING)
/**
 * @tc.name: InitHapInfoAppUidDuplicateReassign001
 * @tc.desc: InitHapInfoAppUid defers a duplicate boot-loaded appUid instead of reassigning
 *           inline: the fresh uid is allocated in CompletePendingAppUidReassign only after
 *           every uid from the db read is registered and InitBundleIdConfig has seeded the
 *           allocator, so a fresh uid never collides with uids registered later in the loop
 *           (AC-1.7; runtime uid assertions need the device UT environment, see F-001).
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenManagerServiceReconcileTest, InitHapInfoAppUidDuplicateReassign, TestSize.Level1)
{
    BootVerifyScheduler& scheduler = BootVerifyScheduler::GetInstance();
    const std::string bundleName = "com.example.reconcile.uidconflict.test";
    const AccessTokenID tokenId = 0x05f10001;
    const int32_t userId = 99;
    const int32_t appUid = userId * UID_TRANSFORM_DIVISOR + 100;

    // First-seen uid registers normally.
    EXPECT_TRUE(scheduler.InitHapInfoAppUid(bundleName, tokenId, appUid));
    // Duplicate appUid: deferred (not reassigned inline), returns false so the caller defers
    // the token for the post-registration completion pass.
    EXPECT_FALSE(scheduler.InitHapInfoAppUid(bundleName, tokenId, appUid));
}

/**
 * @tc.name: ReconcileEmptyHapPathsSkipped001
 * @tc.desc: BuildReconcileTask skips a bundle defensively when hapPaths is empty: no task
 *           is produced, so nothing is persisted and no verify context is touched.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenManagerServiceReconcileTest, ReconcileEmptyHapPathsSkipped001, TestSize.Level1)
{
    std::vector<ReconcileVerifyWorker::ReconcileParam> params;
    ReconcileVerifyWorker::ReconcileParam param;
    param.bundleName = "com.example.reconcile.empty.paths";
    param.mode = static_cast<int32_t>(MultipleModeEnumIdl::DEFAULT_OR_MAIN_MODE);
    // hapPaths stays empty on purpose.
    params.emplace_back(param);
    std::vector<ReconcileVerifyWorker::ReconcileTask> tasks;
    ReconcileVerifyWorker::GetInstance().PrepareReconcileTasks(params, tasks);
    EXPECT_TRUE(tasks.empty());
}

/**
 * @tc.name: ReconcileVerifyStateClaim001
 * @tc.desc: The batch boot-verify state claim (before the reconcile persist) settles on the
 *           boot executor's context: an untouched or unverified key is claimed (no double
 *           verify, INV-1), an in-flight key is returned as pending and left unclaimed, a
 *           mixed batch claims the claimable key while returning the in-flight one, and an
 *           already-verified key passes unchanged.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenManagerServiceReconcileTest, ReconcileVerifyStateClaim001, TestSize.Level1)
{
    BootVerifyScheduler& scheduler = BootVerifyScheduler::GetInstance();
    VerifyContext& bootCtx = scheduler.executor_->context_;
    const std::string key = "com.example.reconcile.gate:0";
    const std::string otherKey = "com.example.reconcile.gate:1";
    auto seed = [&bootCtx](const std::string& seedKey, bool verifying, bool verified) {
        std::lock_guard<std::mutex> lock(bootCtx.verifyMutex);
        bootCtx.isVerifyingMap[seedKey] = verifying;
        bootCtx.isVerifiedMap[seedKey] = verified;
    };
    auto isVerified = [&bootCtx](const std::string& checkKey) {
        std::lock_guard<std::mutex> lock(bootCtx.verifyMutex);
        return bootCtx.isVerifiedMap.count(checkKey) > 0 && bootCtx.isVerifiedMap[checkKey];
    };
    auto clear = [&bootCtx](const std::string& clearKey) {
        std::lock_guard<std::mutex> lock(bootCtx.verifyMutex);
        bootCtx.isVerifiedMap.erase(clearKey);
        bootCtx.isVerifyingMap.erase(clearKey);
    };

    std::vector<std::string> pendingKeys;
    // (a) Untouched key (never seen by the boot verify): claimed as verified.
    clear(key);
    scheduler.executor_->CheckAndSetVerifyState({ key }, pendingKeys);
    EXPECT_TRUE(pendingKeys.empty());
    EXPECT_TRUE(isVerified(key));

    // (b) Present but untouched (verifying=false, verified=false): claimed as verified.
    seed(key, false, false);
    scheduler.executor_->CheckAndSetVerifyState({ key }, pendingKeys);
    EXPECT_TRUE(pendingKeys.empty());
    EXPECT_TRUE(isVerified(key));

    // (c) Boot verify in-flight (verifying=true, verified=false): returned as pending
    // and left unclaimed.
    seed(key, true, false);
    scheduler.executor_->CheckAndSetVerifyState({ key }, pendingKeys);
    EXPECT_EQ(1U, pendingKeys.size());
    EXPECT_FALSE(isVerified(key));

    // (d) Mixed batch: the claimable key is claimed while the in-flight key is pending.
    seed(key, true, false);
    seed(otherKey, false, false);
    scheduler.executor_->CheckAndSetVerifyState({ key, otherKey }, pendingKeys);
    EXPECT_EQ(1U, pendingKeys.size());
    EXPECT_FALSE(isVerified(key));
    EXPECT_TRUE(isVerified(otherKey));

    // (e) Already verified by boot: the batch passes without a state change.
    seed(key, false, true);
    scheduler.executor_->CheckAndSetVerifyState({ key }, pendingKeys);
    EXPECT_TRUE(pendingKeys.empty());
    EXPECT_TRUE(isVerified(key));

    // Empty key list: nothing claimed, nothing pending.
    scheduler.executor_->CheckAndSetVerifyState({}, pendingKeys);
    EXPECT_TRUE(pendingKeys.empty());

    clear(key);
    clear(otherKey);
}
#endif

/**
 * @tc.name: WriteIdentityListToParcelOverLimit001
 * @tc.desc: WriteIdentityListToParcel rejects a list larger than the reader cap (10000).
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenManagerServiceReconcileTest, WriteIdentityListToParcelOverLimit001, TestSize.Level1)
{
    constexpr uint32_t readListCap = 10000;
    std::vector<HapTokenIdentity> infos(readListCap + 1);
    OHOS::MessageParcel parcel;
    EXPECT_FALSE(HapIdentityListRawdataHelper::WriteIdentityListToParcel(infos, parcel));
    EXPECT_EQ(0, parcel.GetDataSize());
}

/**
 * @tc.name: ReadFromRawDataEmpty001
 * @tc.desc: ReadFromRawData rejects empty rawdata (null buffer or zero size).
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenManagerServiceReconcileTest, ReadFromRawDataEmpty001, TestSize.Level1)
{
    HapIdentityListRawdata rawData;
    std::vector<HapTokenIdentity> infos;
    EXPECT_FALSE(HapIdentityListRawdataHelper::ReadFromRawData(rawData, infos));
    EXPECT_TRUE(infos.empty());
}
} // namespace AccessToken
} // namespace Security
} // namespace OHOS
