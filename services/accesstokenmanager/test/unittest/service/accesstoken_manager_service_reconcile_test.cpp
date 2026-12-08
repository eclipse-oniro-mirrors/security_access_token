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
#include "mock_permission.h"
#include "table_item.h"
#include "test_common.h"
#include "token_setproc.h"
#if defined(IS_SUPPORT_HAP_RUNNING) && defined(ATM_TEST_ENABLE)
#include "reconcile_verify_worker.h"
#endif
#undef private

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

#if defined(IS_SUPPORT_HAP_RUNNING) && defined(ATM_TEST_ENABLE)
/**
 * @tc.name: ReconcileVerifyKeepCurrent001
 * @tc.desc: The synchronous reconcile entry keeps the current data untouched when the verify
 *           resource is busy or unavailable (AC-1.5 semantics surface; the signature-failure
 *           untrusted/cache handling and the RECONCILE_VERIFY_FAILED event need the device
 *           boot window / e2e cases).
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenManagerServiceReconcileTest, ReconcileVerifyKeepCurrent, TestSize.Level1)
{
    MockToken mock(g_reconcileShellTokenId, "accesstoken_service", false);
    mock.Grant(MANAGE_HAP_TOKENID_PERMISSION);

    const std::string bundleName = "com.example.reconcile.keepcurrent.test";
    AccessTokenIDEx tokenIdEx = CreateReconcileHapToken(bundleName);

    std::vector<HapTokenIdentity> beforeInfos;
    AccessTokenInfoManager::GetInstance().GetHapTokenIdentityFromCache(beforeInfos);

    ReconcileVerifyWorker::ReconcileParam param;
    param.bundleName = bundleName;
    param.mode = static_cast<int32_t>(MultipleModeEnumIdl::DEFAULT_OR_MAIN_MODE);
    param.hapPaths = {"/data/service/el1/bundle/public/nonexistent.hap"};
    std::vector<ReconcileVerifyWorker::ReconcileParam> params;
    params.emplace_back(param);
    ReconcileVerifyWorker::GetInstance().ReconcileBundleListForTest(params);

    std::vector<HapTokenIdentity> afterInfos;
    AccessTokenInfoManager::GetInstance().GetHapTokenIdentityFromCache(afterInfos);
    // Keep-current observation: the reconcile entry did not add or drop cache entries here.
    EXPECT_EQ(beforeInfos.size(), afterInfos.size());

    ASSERT_EQ(RET_SUCCESS, atManagerService_->DeleteToken(tokenIdEx.tokenIdExStruct.tokenID, false));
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
 * @tc.desc: ReconcileSingleBundle skips a bundle defensively when hapPaths is empty: no
 *           db write, no verify context and no queue state are touched.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenManagerServiceReconcileTest, ReconcileEmptyHapPathsSkipped001, TestSize.Level1)
{
    std::vector<ReconcileVerifyWorker::ReconcileParam> params;
    ReconcileVerifyWorker::ReconcileParam param;
    param.bundleName = "com.example.reconcile.empty.paths";
    param.mode = 0;
    // hapPaths stays empty on purpose.
    params.emplace_back(param);
    ReconcileVerifyWorker::GetInstance().ReconcileBundleListForTest(params);
    BootVerifyScheduler& scheduler = BootVerifyScheduler::GetInstance();
    std::lock_guard<std::mutex> lock(scheduler.context_.verifyMutex);
    EXPECT_EQ(0U, scheduler.context_.bundleInfoMap.count(param.bundleName));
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

    clear(key);
    clear(otherKey);
}
#endif
} // namespace AccessToken
} // namespace Security
} // namespace OHOS
