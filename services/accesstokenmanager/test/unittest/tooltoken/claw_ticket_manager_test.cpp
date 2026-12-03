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

#include "claw_ticket_manager_test.h"

#include <string>

#include "access_token_error.h"
#include "accesstoken_common_log.h"
#include "accesstoken_info_manager.h"
#include "permission_map_fence.h"
#include "saf_agent_fence.h"
#ifdef SAF_AGENT_FENCE_ENABLE
#include "saf_result_code.h"
#endif

namespace OHOS {
namespace Security {
namespace AccessToken {

using namespace testing::ext;

namespace {
static constexpr int32_t TEST_USER_ID = 100;
static constexpr int32_t TEST_INST_INDEX = 0;

class CliRuntimePermissionsGuard final {
public:
    ~CliRuntimePermissionsGuard()
    {
        ClearMockCliRuntimePermissionsForTest();
    }
};

AccessTokenID CreateTestHapTokenHelper()
{
    HapInfoParams infoParms = {
        .userID = TEST_USER_ID,
        .bundleName = "claw_ticket_test",
        .instIndex = TEST_INST_INDEX,
        .appIDDesc = "test"
    };
    HapPolicy policyPrams = {
        .apl = APL_NORMAL,
        .domain = "test.domain"
    };
    AccessTokenIDEx tokenIdEx = {0};
    std::vector<GenericValues> undefValues;
    int32_t ret = AccessTokenInfoManager::GetInstance().CreateHapTokenInfo(
        infoParms, policyPrams, tokenIdEx, undefValues);
    if (ret != RET_SUCCESS) {
        return INVALID_TOKENID;
    }
    return tokenIdEx.tokenIdExStruct.tokenID;
}

} // anonymous namespace

void ClawTicketManagerTest::SetUpTestCase() {}

void ClawTicketManagerTest::TearDownTestCase() {}

void ClawTicketManagerTest::SetUp()
{
    ResetMockCounter();
    auto atManagerService = DelayedSingleton<AccessTokenManagerService>::GetInstance();
    ASSERT_NE(nullptr, atManagerService);
    testTokenId_ = CreateTestHapToken();
}

void ClawTicketManagerTest::TearDown()
{
    if (testTokenId_ != INVALID_TOKENID) {
        AccessTokenInfoManager::GetInstance().RemoveHapTokenInfo(testTokenId_);
        testTokenId_ = INVALID_TOKENID;
    }

    DelayedSingleton<AccessTokenManagerService>::DestroyInstance();
}

AccessTokenID ClawTicketManagerTest::CreateTestHapToken()
{
    return CreateTestHapTokenHelper();
}

void ClawTicketManagerTest::DeleteTestHapToken(AccessTokenID tokenId)
{
    if (tokenId != INVALID_TOKENID) {
        AccessTokenInfoManager::GetInstance().RemoveHapTokenInfo(tokenId);
    }
}

// ==================== VerifyCliClawTicket Test Cases ====================

#ifdef SAF_AGENT_FENCE_ENABLE
/**
 * @tc.name: VerifyCliClawTicketTest001
 * @tc.desc: Test VerifyCliClawTicket with legacy challenge is rejected via SAF verification
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawTicketManagerTest, VerifyCliClawTicketTest001, TestSize.Level0)
{
    AccessTokenID tokenId = CreateTestHapToken();
    ASSERT_NE(INVALID_TOKENID, tokenId);

    SetMockVerifyTicketV2Result({}, RET_SUCCESS);

    CliInfo cliInfo = {"test_cli", "test_sub"};
    std::vector<PermissionStatus> permList;
    int32_t ret = ClawTicketManager::GetInstance().VerifyCliClawTicket(
        tokenId, "legacy:legacy_challenge_001", cliInfo, permList);

    EXPECT_EQ(AccessTokenError::ERR_PARAM_INVALID, ret);
    EXPECT_TRUE(permList.empty());

    DeleteTestHapToken(tokenId);
}
#endif

#ifdef SAF_AGENT_FENCE_ENABLE
/**
 * @tc.name: VerifyCliClawTicketByVerifyInfoTest001
 * @tc.desc: Test VerifyCliClawTicketByVerifyInfo with non-existent host token
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawTicketManagerTest, VerifyCliClawTicketByVerifyInfoTest001, TestSize.Level1)
{
    CliInfo cliInfo = {"resolved", "run"};
    std::vector<PermissionStatus> permList;
    int32_t ret = ClawTicketManager::GetInstance().VerifyCliClawTicketByVerifyInfo(
        INVALID_TOKENID, "verify_info_001", cliInfo, permList);

    EXPECT_EQ(ERR_TOKENID_NOT_EXIST, ret);
    EXPECT_TRUE(permList.empty());
}

/**
 * @tc.name: VerifyCliClawTicketByVerifyInfoTest002
 * @tc.desc: Test VerifyCliClawTicketByVerifyInfo when VerifyTicket returns error
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawTicketManagerTest, VerifyCliClawTicketByVerifyInfoTest002, TestSize.Level1)
{
    AccessTokenID tokenId = CreateTestHapToken();
    ASSERT_NE(INVALID_TOKENID, tokenId);

    SetMockVerifyTicketV2Result({}, ERR_TICKET_NOT_LOGGED_IN);

    CliInfo cliInfo = {"resolved", "run"};
    std::vector<PermissionStatus> permList;
    int32_t ret = ClawTicketManager::GetInstance().VerifyCliClawTicketByVerifyInfo(
        tokenId, "verify_info_002", cliInfo, permList);

    EXPECT_EQ(ERR_NOT_LOGGED_IN, ret);
    EXPECT_TRUE(permList.empty());

    DeleteTestHapToken(tokenId);
}

/**
 * @tc.name: VerifyCliClawTicketByVerifyInfoTest003
 * @tc.desc: Test VerifyCliClawTicketByVerifyInfo with unmatched returned cli infos
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawTicketManagerTest, VerifyCliClawTicketByVerifyInfoTest003, TestSize.Level1)
{
    AccessTokenID tokenId = CreateTestHapToken();
    ASSERT_NE(INVALID_TOKENID, tokenId);

    SAF::CliInfo unmatchedCliInfo = {
        .callerTokenId = std::to_string(tokenId),
        .cliCmdName = "camera",
        .subCliCmdName = "capture",
        .permissionList = {"ohos.permission.cli.POWER_MANAGER"},
    };
    SAF::CliInfo wrongCallerCliInfo = {
        .callerTokenId = std::to_string(tokenId + 1),
        .cliCmdName = "resolved",
        .subCliCmdName = "run",
        .permissionList = {"ohos.permission.cli.POWER_MANAGER"},
    };
    SetMockVerifyTicketV2Result({unmatchedCliInfo, wrongCallerCliInfo}, RET_SUCCESS);

    CliInfo cliInfo = {"resolved", "run"};
    std::vector<PermissionStatus> permList;
    int32_t ret = ClawTicketManager::GetInstance().VerifyCliClawTicketByVerifyInfo(
        tokenId, "verify_info_003", cliInfo, permList);

    EXPECT_EQ(ERR_PARAM_INVALID, ret);
    EXPECT_TRUE(permList.empty());

    DeleteTestHapToken(tokenId);
}

/**
 * @tc.name: VerifyCliClawTicketByVerifyInfoTest004
 * @tc.desc: Test VerifyCliClawTicketByVerifyInfo deduplicates matched cli permissions
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawTicketManagerTest, VerifyCliClawTicketByVerifyInfoTest004, TestSize.Level1)
{
    AccessTokenID tokenId = CreateTestHapToken();
    ASSERT_NE(INVALID_TOKENID, tokenId);

    SAF::CliInfo unmatchedCliInfo = {
        .callerTokenId = std::to_string(tokenId),
        .cliCmdName = "camera",
        .subCliCmdName = "capture",
        .permissionList = {"ohos.permission.cli.camera_bundle"},
    };
    SAF::CliInfo matchedCliInfo = {
        .callerTokenId = std::to_string(tokenId),
        .cliCmdName = "resolved",
        .subCliCmdName = "run",
        .permissionList = {"ohos.permission.cli.POWER_MANAGER", "ohos.permission.cli.POWER_MANAGER"},
    };
    SetMockVerifyTicketV2Result({unmatchedCliInfo, matchedCliInfo}, RET_SUCCESS);

    CliInfo cliInfo = {"resolved", "run"};
    std::vector<PermissionStatus> permList;
    int32_t ret = ClawTicketManager::GetInstance().VerifyCliClawTicketByVerifyInfo(
        tokenId, "verify_info_004", cliInfo, permList);

    EXPECT_EQ(RET_SUCCESS, ret);
    ASSERT_EQ(1u, permList.size());
    EXPECT_EQ("ohos.permission.POWER_MANAGER", permList[0].permissionName);
    EXPECT_EQ(PERMISSION_GRANTED, permList[0].grantStatus);

    DeleteTestHapToken(tokenId);
}

/**
 * @tc.name: VerifyCliClawTicketByVerifyInfoTest005
 * @tc.desc: Test VerifyCliClawTicketByVerifyInfo when cli permission mapping fails
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawTicketManagerTest, VerifyCliClawTicketByVerifyInfoTest005, TestSize.Level1)
{
    AccessTokenID tokenId = CreateTestHapToken();
    ASSERT_NE(INVALID_TOKENID, tokenId);

    SAF::CliInfo matchedCliInfo = {
        .callerTokenId = std::to_string(tokenId),
        .cliCmdName = "missingmap",
        .subCliCmdName = "run",
        .permissionList = {"ohos.permission.cli.no_mapping"},
    };
    SetMockVerifyTicketV2Result({matchedCliInfo}, RET_SUCCESS);

    CliInfo cliInfo = {"missingmap", "run"};
    std::vector<PermissionStatus> permList;
    int32_t ret = ClawTicketManager::GetInstance().VerifyCliClawTicketByVerifyInfo(
        tokenId, "verify_info_005", cliInfo, permList);

    EXPECT_EQ(ERR_PERMISSION_NOT_EXIST, ret);
    EXPECT_TRUE(permList.empty());

    DeleteTestHapToken(tokenId);
}

/**
 * @tc.name: VerifyCliClawTicketByVerifyInfoTest006
 * @tc.desc: Test VerifyCliClawTicketByVerifyInfo deduplicates used permissions from different cli permissions
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawTicketManagerTest, VerifyCliClawTicketByVerifyInfoTest006, TestSize.Level1)
{
    AccessTokenID tokenId = CreateTestHapToken();
    ASSERT_NE(INVALID_TOKENID, tokenId);

    SetMockCliRuntimePermissionsForTest({
        {"ohos.permission.cli.dedup.first", {"ohos.permission.CAMERA"}},
        {"ohos.permission.cli.dedup.second", {"ohos.permission.CAMERA"}},
    });
    CliRuntimePermissionsGuard cliRuntimePermissionsGuard;

    SAF::CliInfo matchedCliInfo = {
        .callerTokenId = std::to_string(tokenId),
        .cliCmdName = "dedup",
        .subCliCmdName = "run",
        .permissionList = {"ohos.permission.cli.dedup.first", "ohos.permission.cli.dedup.second"},
    };
    SetMockVerifyTicketV2Result({matchedCliInfo}, RET_SUCCESS);

    CliInfo cliInfo = {"dedup", "run"};
    std::vector<PermissionStatus> permList;
    int32_t ret = ClawTicketManager::GetInstance().VerifyCliClawTicketByVerifyInfo(
        tokenId, "verify_info_006", cliInfo, permList);

    EXPECT_EQ(RET_SUCCESS, ret);
    ASSERT_EQ(1u, permList.size());
    EXPECT_EQ("ohos.permission.CAMERA", permList[0].permissionName);
    EXPECT_EQ(PERMISSION_GRANTED, permList[0].grantStatus);

    DeleteTestHapToken(tokenId);
}
#endif

// ==================== TransferErrorCode Test Cases ====================

/**
 * @tc.name: TransferErrorCodeTest001
 * @tc.desc: Test TransferErrorCode with ERR_TICKET_NOT_LOGGED_IN
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawTicketManagerTest, TransferErrorCodeTest001, TestSize.Level2)
{
    int32_t ret = TransferErrorCode(ERR_TICKET_NOT_LOGGED_IN);
    EXPECT_EQ(ERR_NOT_LOGGED_IN, ret);
}

/**
 * @tc.name: TransferErrorCodeTest002
 * @tc.desc: Test TransferErrorCode with ERR_TICKET_NETWORK_DISCONNECTED
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawTicketManagerTest, TransferErrorCodeTest002, TestSize.Level2)
{
    int32_t ret = TransferErrorCode(ERR_TICKET_NETWORK_DISCONNECTED);
    EXPECT_EQ(ERR_NETWORK_DISCONNECTED, ret);
}

/**
 * @tc.name: TransferErrorCodeTest003
 * @tc.desc: Test TransferErrorCode with unknown error code returns unchanged
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawTicketManagerTest, TransferErrorCodeTest003, TestSize.Level2)
{
    int32_t ret = TransferErrorCode(RET_SUCCESS);
    EXPECT_EQ(RET_SUCCESS, ret);

    ret = TransferErrorCode(ERR_PERMISSION_DENIED);
    EXPECT_EQ(ERR_PERMISSION_DENIED, ret);
}

#ifdef SAF_AGENT_FENCE_ENABLE
/**
 * @tc.name: TransferErrorCodeTest004
 * @tc.desc: Test TransferErrorCode with SAF_ERR_IPC_WRITE_DATA_FAIL
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawTicketManagerTest, TransferErrorCodeTest004, TestSize.Level2)
{
    int32_t ret = TransferErrorCode(SAF_ERR_IPC_WRITE_DATA_FAIL);
    EXPECT_EQ(ERR_WRITE_PARCEL_FAILED, ret);
}

/**
 * @tc.name: TransferErrorCodeTest005
 * @tc.desc: Test TransferErrorCode with SAF_ERR_IPC_READ_DATA_FAIL
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawTicketManagerTest, TransferErrorCodeTest005, TestSize.Level2)
{
    int32_t ret = TransferErrorCode(SAF_ERR_IPC_READ_DATA_FAIL);
    EXPECT_EQ(ERR_READ_PARCEL_FAILED, ret);
}

/**
 * @tc.name: TransferErrorCodeTest006
 * @tc.desc: Test TransferErrorCode with SAF_ERR_IPC_SEND_REQUEST_FAIL
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawTicketManagerTest, TransferErrorCodeTest006, TestSize.Level2)
{
    int32_t ret = TransferErrorCode(SAF_ERR_IPC_SEND_REQUEST_FAIL);
    EXPECT_EQ(ERROR_IPC_REQUEST_FAIL, ret);
}

/**
 * @tc.name: TransferErrorCodeTest007
 * @tc.desc: Test TransferErrorCode with SAF_ERR_IPC_PROXY_FAIL
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawTicketManagerTest, TransferErrorCodeTest007, TestSize.Level2)
{
    int32_t ret = TransferErrorCode(SAF_ERR_IPC_PROXY_FAIL);
    EXPECT_EQ(ERROR_IPC_REQUEST_FAIL, ret);
}

/**
 * @tc.name: TransferErrorCodeTest008
 * @tc.desc: Test TransferErrorCode with SAF_ERR_IPC_ERROR
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawTicketManagerTest, TransferErrorCodeTest008, TestSize.Level2)
{
    int32_t ret = TransferErrorCode(SAF_ERR_IPC_ERROR);
    EXPECT_EQ(ERROR_IPC_REQUEST_FAIL, ret);
}

/**
 * @tc.name: TransferErrorCodeTest009
 * @tc.desc: Test TransferErrorCode with SAF_ERR_IPC_INVALID_IPC_CODE
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawTicketManagerTest, TransferErrorCodeTest009, TestSize.Level2)
{
    int32_t ret = TransferErrorCode(SAF_ERR_IPC_INVALID_IPC_CODE);
    EXPECT_EQ(ERROR_IPC_REQUEST_FAIL, ret);
}

/**
 * @tc.name: TransferErrorCodeTest010
 * @tc.desc: Test TransferErrorCode with SAF_ERR_SERVICE_UNAVAILABLE
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawTicketManagerTest, TransferErrorCodeTest010, TestSize.Level2)
{
    int32_t ret = TransferErrorCode(SAF_ERR_SERVICE_UNAVAILABLE);
    EXPECT_EQ(ERR_SERVICE_ABNORMAL, ret);
}

/**
 * @tc.name: TransferErrorCodeTest011
 * @tc.desc: Test TransferErrorCode with SAF_ERR_SERVICE_IS_STOPPING
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ClawTicketManagerTest, TransferErrorCodeTest011, TestSize.Level2)
{
    int32_t ret = TransferErrorCode(SAF_ERR_SERVICE_IS_STOPPING);
    EXPECT_EQ(ERR_SERVICE_ABNORMAL, ret);
}
#endif
} // namespace AccessToken
} // namespace Security
} // namespace OHOS
