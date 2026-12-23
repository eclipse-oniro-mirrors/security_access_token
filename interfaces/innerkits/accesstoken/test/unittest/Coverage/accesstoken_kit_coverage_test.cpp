/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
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

#include "accesstoken_kit_coverage_test.h"
#include <thread>

#include "access_token.h"
#include "access_token_error.h"
#include "accesstoken_common_log.h"
#include "hap_token_info.h"
#include "nativetoken_kit.h"
#include "permission_grant_info.h"
#include "permission_state_change_info_parcel.h"
#include "string_ex.h"
#include "test_common.h"
#include "tokenid_kit.h"
#include "token_setproc.h"
#define private public
#include "accesstoken_manager_client.h"
#undef private

using namespace testing::ext;

namespace OHOS {
namespace Security {
namespace AccessToken {
namespace {
static constexpr int32_t DEFAULT_API_VERSION = 8;
static constexpr int32_t MAX_LENGTH = 256;
static constexpr uint64_t CLI_BINARY_MASK = (static_cast<uint64_t>(1) << 36);
static constexpr uint64_t EXISTING_TOKEN_ATTR_MASK =
    (static_cast<uint64_t>(1) << 32) | (static_cast<uint64_t>(1) << 33) |
    (static_cast<uint64_t>(1) << 34) | (static_cast<uint64_t>(1) << 35);
static constexpr uint64_t TOKEN_ID_LOWMASK = 0xffffffff;
static constexpr size_t SINGLE_QUERY_RESULT_COUNT = 1;
static constexpr size_t DUPLICATE_QUERY_RESULT_COUNT = 2;
static constexpr size_t PARTIAL_SUCCESS_QUERY_RESULT_COUNT = 3;
static constexpr size_t MAPPED_USED_PERMISSION_COUNT = 2;
static const std::string TEST_BUNDLE_NAME = "ohos";
static const std::string TEST_PERMISSION_NAME_ALPHA = "ohos.permission.ALPHA";
static const std::string TEST_PERMISSION_NAME_BETA = "ohos.permission.BETA";
static const int TEST_USER_ID = 0;
// limit in AccessTokenKit::UpdatePreAuthorizationList
static constexpr size_t KIT_MAX_PRE_AUTH_BUNDLE_COUNT = 2048;
uint64_t g_selfShellTokenId;

uint64_t BuildFullTokenId(ATokenTypeEnum type)
{
    AccessTokenIDInner idInner = {0};
    idInner.tokenUniqueID = 1;
    idInner.type = type;
    idInner.version = DEFAULT_TOKEN_VERSION;
    AccessTokenID tokenId = *reinterpret_cast<AccessTokenID*>(&idInner);
    return static_cast<uint64_t>(tokenId);
}
}

void AccessTokenCoverageTest::SetUpTestCase()
{
    g_selfShellTokenId = GetSelfTokenID();
    TestCommon::SetTestEvironment(g_selfShellTokenId);
}

void AccessTokenCoverageTest::TearDownTestCase()
{
    SetSelfTokenID(g_selfShellTokenId);
    TestCommon::ResetTestEvironment();
}

void AccessTokenCoverageTest::SetUp()
{
    g_selfShellTokenId = GetSelfTokenID();
    LOGI(ATM_DOMAIN, ATM_TAG, "SetUp ok.");
}

void AccessTokenCoverageTest::TearDown()
{
    EXPECT_EQ(0, SetSelfTokenID(g_selfShellTokenId));
}

class CbCustomizeTest : public PermStateChangeCallbackCustomize {
public:
    explicit CbCustomizeTest(const PermStateChangeScope &scopeInfo)
        : PermStateChangeCallbackCustomize(scopeInfo)
    {
    }

    ~CbCustomizeTest()
    {}

    virtual void PermStateChangeCallback(PermStateChangeInfo& result)
    {
        ready_ = true;
        int32_t status = (result.permStateChangeType == 1) ? PERMISSION_GRANTED : PERMISSION_DENIED;
        ASSERT_EQ(status, AccessTokenKit::VerifyAccessToken(result.tokenID, result.permissionName));
    }

    bool ready_;
};

/**
 * @tc.name: PermStateChangeCallback001
 * @tc.desc: PermissionStateChangeCallback::PermStateChangeCallback function test.
 * @tc.type: FUNC
 * @tc.require: issueI61NS6
 */
HWTEST_F(AccessTokenCoverageTest, PermStateChangeCallback001, TestSize.Level4)
{
    PermStateChangeInfo result = {
        .permStateChangeType = 0,
        .tokenID = 123,
        .permissionName = "ohos.permission.CAMERA"
    };

    std::shared_ptr<CbCustomizeTest> callbackPtr = nullptr;
    std::shared_ptr<PermissionStateChangeCallback> callback = std::make_shared<PermissionStateChangeCallback>(
        callbackPtr);
    ASSERT_NE(callback, nullptr);

    callback->PermStateChangeCallback(result);
    ASSERT_EQ(callback->customizedCallback_, nullptr);
    callback->Stop();
}

class TestCallBack : public PermissionStateChangeCallbackStub {
public:
    TestCallBack() = default;
    virtual ~TestCallBack() = default;

    void PermStateChangeCallback(PermStateChangeInfo& result)
    {
        GTEST_LOG_(INFO) << "PermStateChangeCallback,  tokenID is " << result.tokenID;
    }
};

/**
 * @tc.name: OnRemoteRequest001
 * @tc.desc: StateChangeCallbackStub::OnRemoteRequest function test
 * @tc.type: FUNC
 * @tc.require: issueI61A6M
 */
HWTEST_F(AccessTokenCoverageTest, OnRemoteRequest001, TestSize.Level4)
{
    PermStateChangeInfo info = {
        .permStateChangeType = 0,
        .tokenID = 123,
        .permissionName = "ohos.permission.CAMERA"
    };

    TestCallBack callback;
    PermissionStateChangeInfoParcel infoParcel;
    infoParcel.changeInfo = info;

    OHOS::MessageParcel data;
    std::string descriptor = "I don't know";
    data.WriteInterfaceToken(OHOS::Str8ToStr16(descriptor));
    ASSERT_EQ(true, data.WriteParcelable(&infoParcel));

    OHOS::MessageParcel reply;
    OHOS::MessageOption option(OHOS::MessageOption::TF_SYNC);
    ASSERT_NE(0,
        callback.OnRemoteRequest(static_cast<uint32_t>(AccesstokenStateChangeInterfaceCode::PERMISSION_STATE_CHANGE),
        data, reply, option)); // descriptor false

    ASSERT_EQ(true, data.WriteInterfaceToken(IPermissionStateCallback::GetDescriptor()));
    ASSERT_EQ(true, data.WriteParcelable(&infoParcel));
    uint32_t code = 10;
    ASSERT_NE(0, callback.OnRemoteRequest(code, data, reply, option)); // descriptor true + msgCode false
}

/**
 * @tc.name: CreatePermStateChangeCallback001
 * @tc.desc: AccessTokenManagerClient::CreatePermStateChangeCallback function test
 * @tc.type: FUNC
 * @tc.require: issueI61A6M
 */
HWTEST_F(AccessTokenCoverageTest, CreatePermStateChangeCallback001, TestSize.Level4)
{
    std::vector<std::string> reqPerm;
    reqPerm.emplace_back("ohos.permission.GET_SENSITIVE_PERMISSIONS");
    MockHapToken mock("CreatePermStateChangeCallback001", reqPerm, true);

    std::vector<std::shared_ptr<CbCustomizeTest>> callbackList;

    uint32_t times = 201;
    for (uint32_t i = 0; i < times; i++) {
        PermStateChangeScope scopeInfo;
        scopeInfo.permList = {};
        scopeInfo.tokenIDs = {};
        auto callbackPtr = std::make_shared<CbCustomizeTest>(scopeInfo);
        callbackList.emplace_back(callbackPtr);
        int32_t res = AccessTokenKit::RegisterPermStateChangeCallback(callbackPtr);

        if (i == 200) {
            EXPECT_EQ(AccessTokenError::ERR_CALLBACKS_EXCEED_LIMITATION, res);
            break;
        }
    }

    for (uint32_t i = 0; i < 200; i++) {
        ASSERT_EQ(0, AccessTokenKit::UnRegisterPermStateChangeCallback(callbackList[i]));
    }

    std::shared_ptr<PermStateChangeCallbackCustomize> customizedCb = nullptr;
    AccessTokenKit::RegisterPermStateChangeCallback(customizedCb); // customizedCb is null
}

/**
 * @tc.name: InitProxy001
 * @tc.desc: AccessTokenManagerClient::InitProxy function test
 * @tc.type: FUNC
 * @tc.require: issueI61A6M
 */
HWTEST_F(AccessTokenCoverageTest, InitProxy001, TestSize.Level4)
{
    ASSERT_NE(nullptr, AccessTokenManagerClient::GetInstance().proxy_);
    OHOS::sptr<IAccessTokenManager> proxy = AccessTokenManagerClient::GetInstance().proxy_; // backup
    AccessTokenManagerClient::GetInstance().proxy_ = nullptr;
    ASSERT_EQ(nullptr, AccessTokenManagerClient::GetInstance().proxy_);
    AccessTokenManagerClient::GetInstance().InitProxy(); // proxy_ is null
    AccessTokenManagerClient::GetInstance().proxy_ = proxy; // recovery
}

/**
 * @tc.name: AllocHapToken001
 * @tc.desc: AccessTokenKit::AllocHapToken function test
 * @tc.type: FUNC
 * @tc.require: issueI61A6M
 */
HWTEST_F(AccessTokenCoverageTest, AllocHapToken001, TestSize.Level4)
{
    HapInfoParams info;
    HapPolicyParams policy;
    info.userID = -1;
    AccessTokenIDEx tokenIdEx = AccessTokenKit::AllocHapToken(info, policy);
    ASSERT_EQ(INVALID_TOKENID, tokenIdEx.tokenIdExStruct.tokenID);
}

/**
 * @tc.name: VerifyAccessToken005
 * @tc.desc: AccessTokenKit::VerifyAccessToken function test
 * @tc.type: FUNC
 * @tc.require: issueI61A6M
 */
HWTEST_F(AccessTokenCoverageTest, VerifyAccessToken005, TestSize.Level4)
{
    HapInfoParams info = {
        .userID = TEST_USER_ID,
        .bundleName = "accesstoken_test3",
        .instIndex = 0,
        .appIDDesc = "test3",
        .apiVersion = DEFAULT_API_VERSION
    };
    PermissionStateFull permState = {
        .permissionName = "ohos.permission.GET_BUNDLE_INFO",
        .isGeneral = true,
        .resDeviceID = {"local3"},
        .grantStatus = {PermissionState::PERMISSION_GRANTED},
        .grantFlags = {1}
    };

    HapPolicyParams policy = {
        .apl = APL_NORMAL,
        .domain = "test.domain3",
        .permStateList = {permState}
    };

    AccessTokenIDEx tokenIdEx = {0};
    ASSERT_EQ(RET_SUCCESS, TestCommon::AllocTestHapToken(info, policy, tokenIdEx));
    AccessTokenID callerTokenID = tokenIdEx.tokenIdExStruct.tokenID;
    ASSERT_NE(INVALID_TOKENID, callerTokenID);
    AccessTokenID firstTokenID;

    // ret = PERMISSION_GRANTED + firstTokenID = 0
    std::string permissionName = "ohos.permission.GET_BUNDLE_INFO";
    firstTokenID = 0;
    EXPECT_EQ(PermissionState::PERMISSION_GRANTED, AccessTokenKit::VerifyAccessToken(
        callerTokenID, firstTokenID, permissionName, false));

    firstTokenID = 1;
    // ret = PERMISSION_GRANTED + firstTokenID != 0
    EXPECT_EQ(PermissionState::PERMISSION_DENIED, AccessTokenKit::VerifyAccessToken(
        callerTokenID, firstTokenID, permissionName, false));
    ASSERT_EQ(RET_SUCCESS, TestCommon::DeleteTestHapToken(callerTokenID));

    callerTokenID = 0;
    // ret = PERMISSION_DENIED
    EXPECT_EQ(PermissionState::PERMISSION_DENIED, AccessTokenKit::VerifyAccessToken(
        callerTokenID, firstTokenID, permissionName, false));
}

/**
 * @tc.name: GetRenderTokenIDTest001
 * @tc.desc: TokenIdKit::GetRenderTokenID function test
 * @tc.type: FUNC
 * @tc.require: issueI7MOA1
 */
HWTEST_F(AccessTokenCoverageTest, GetRenderTokenIDTest001, TestSize.Level4)
{
    uint64_t validTokenID = GetSelfTokenID();
    uint64_t retTokenId = validTokenID;

    retTokenId = TokenIdKit::GetRenderTokenID(validTokenID);
    ASSERT_NE(retTokenId, validTokenID);
    ASSERT_NE(retTokenId, INVALID_TOKENID);
}

/**
 * @tc.name: GetRenderTokenIDTest002
 * @tc.desc: TokenIdKit::GetRenderTokenID function test
 * @tc.type: FUNC
 * @tc.require: issueI7MOA1
 */
HWTEST_F(AccessTokenCoverageTest, GetRenderTokenIDTest002, TestSize.Level4)
{
    uint64_t invalidTokenID = 0;
    uint64_t retTokenId = 1;    /* 1, for testing purposes */

    retTokenId = TokenIdKit::GetRenderTokenID(invalidTokenID);
    ASSERT_EQ(invalidTokenID, retTokenId);
}

/**
 * @tc.name: GetRenderTokenIDTest003
 * @tc.desc: AccessTokenKit::GetRenderTokenID function test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenCoverageTest, GetRenderTokenIDTest003, TestSize.Level4)
{
    uint64_t invalidTokenID = 0;
    uint64_t retTokenId = 1;    /* 1, for testing purposes */

    retTokenId = AccessTokenKit::GetRenderTokenID(invalidTokenID);
    ASSERT_EQ(invalidTokenID, retTokenId);
}

/**
 * @tc.name: AddCliBinaryInvokerTokenFlagTest001
 * @tc.desc: TokenIdKit::AddCliBinaryInvokerTokenFlag function test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenCoverageTest, AddCliBinaryInvokerTokenFlagTest001, TestSize.Level4)
{
    uint64_t validTokenID = BuildFullTokenId(TOKEN_HAP);
    uint64_t retTokenId = TokenIdKit::AddCliBinaryInvokerTokenFlag(validTokenID);

    ASSERT_EQ(validTokenID & TOKEN_ID_LOWMASK, retTokenId & TOKEN_ID_LOWMASK);
    ASSERT_EQ(CLI_BINARY_MASK, retTokenId & CLI_BINARY_MASK);
}

/**
 * @tc.name: AddCliBinaryInvokerTokenFlagTest002
 * @tc.desc: TokenIdKit::AddCliBinaryInvokerTokenFlag invalid token id test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenCoverageTest, AddCliBinaryInvokerTokenFlagTest002, TestSize.Level4)
{
    uint64_t invalidTokenID = 0;
    uint64_t retTokenId = TokenIdKit::AddCliBinaryInvokerTokenFlag(invalidTokenID);

    ASSERT_EQ(INVALID_TOKENID, retTokenId);
}

/**
 * @tc.name: AddCliBinaryInvokerTokenFlagTest003
 * @tc.desc: TokenIdKit::AddCliBinaryInvokerTokenFlag native token id test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenCoverageTest, AddCliBinaryInvokerTokenFlagTest003, TestSize.Level4)
{
    uint64_t validTokenID = BuildFullTokenId(TOKEN_NATIVE);
    uint64_t retTokenId = TokenIdKit::AddCliBinaryInvokerTokenFlag(validTokenID);

    ASSERT_EQ(validTokenID & TOKEN_ID_LOWMASK, retTokenId & TOKEN_ID_LOWMASK);
    ASSERT_EQ(CLI_BINARY_MASK, retTokenId & CLI_BINARY_MASK);
}

/**
 * @tc.name: IsCliBinaryInvokerTokenTest001
 * @tc.desc: TokenIdKit::IsCliBinaryInvokerToken function test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenCoverageTest, IsCliBinaryInvokerTokenTest001, TestSize.Level4)
{
    uint64_t validTokenID = BuildFullTokenId(TOKEN_HAP);
    uint64_t cliBinaryTokenId = TokenIdKit::AddCliBinaryInvokerTokenFlag(validTokenID);

    ASSERT_TRUE(TokenIdKit::IsCliBinaryInvokerToken(cliBinaryTokenId));
}

/**
 * @tc.name: IsCliBinaryInvokerTokenTest002
 * @tc.desc: TokenIdKit::IsCliBinaryInvokerToken invalid token id test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenCoverageTest, IsCliBinaryInvokerTokenTest002, TestSize.Level4)
{
    uint64_t invalidTokenID = 0;

    ASSERT_FALSE(TokenIdKit::IsCliBinaryInvokerToken(invalidTokenID));
}

/**
 * @tc.name: IsCliBinaryInvokerTokenTest003
 * @tc.desc: TokenIdKit::IsCliBinaryInvokerToken native token id test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenCoverageTest, IsCliBinaryInvokerTokenTest003, TestSize.Level4)
{
    uint64_t validTokenID = BuildFullTokenId(TOKEN_NATIVE);
    uint64_t cliBinaryTokenId = TokenIdKit::AddCliBinaryInvokerTokenFlag(validTokenID);

    ASSERT_TRUE(TokenIdKit::IsCliBinaryInvokerToken(cliBinaryTokenId));
}

/**
 * @tc.name: IsCliBinaryInvokerTokenTest004
 * @tc.desc: TokenIdKit::IsCliBinaryInvokerToken untagged token id test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenCoverageTest, IsCliBinaryInvokerTokenTest004, TestSize.Level4)
{
    uint64_t validTokenID = BuildFullTokenId(TOKEN_HAP);

    ASSERT_FALSE(TokenIdKit::IsCliBinaryInvokerToken(validTokenID));
}

/**
 * @tc.name: CliBinaryInvokerTokenFlagPreserveAttrTest001
 * @tc.desc: TokenIdKit::AddCliBinaryInvokerTokenFlag preserves existing token attr bits.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenCoverageTest, CliBinaryInvokerTokenFlagPreserveAttrTest001, TestSize.Level4)
{
    uint64_t validTokenID = BuildFullTokenId(TOKEN_HAP) | EXISTING_TOKEN_ATTR_MASK;
    uint64_t cliBinaryTokenId = TokenIdKit::AddCliBinaryInvokerTokenFlag(validTokenID);

    ASSERT_EQ(EXISTING_TOKEN_ATTR_MASK, cliBinaryTokenId & EXISTING_TOKEN_ATTR_MASK);
    ASSERT_EQ(CLI_BINARY_MASK, cliBinaryTokenId & CLI_BINARY_MASK);
    ASSERT_TRUE(TokenIdKit::IsCliBinaryInvokerToken(cliBinaryTokenId));
}

/**
 * @tc.name: IsBinTokenIdTest001
 * @tc.desc: AccessTokenKit::IsBinTokenId function test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenCoverageTest, IsBinTokenIdTest001, TestSize.Level4)
{
    AccessTokenIDInner innerId = {0};
    innerId.tokenUniqueID = 1;
    innerId.type = TOKEN_HAP;
    innerId.version = DEFAULT_TOKEN_VERSION;
    innerId.type_ext = 1;
    AccessTokenID binTokenId = *reinterpret_cast<AccessTokenID*>(&innerId);

    ASSERT_TRUE(AccessTokenKit::IsBinTokenId(binTokenId));

    innerId.type_ext = 0;
    AccessTokenID normalTokenId = *reinterpret_cast<AccessTokenID*>(&innerId);
    ASSERT_FALSE(AccessTokenKit::IsBinTokenId(normalTokenId));
    ASSERT_FALSE(AccessTokenKit::IsBinTokenId(INVALID_TOKENID));
}

/**
 * @tc.name: GetUsedPermissionsByCliPermissionTest001
 * @tc.desc: AccessTokenKit::GetUsedPermissionsByCliPermission mapped CLI permission test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenCoverageTest, GetUsedPermissionsByCliPermissionTest001, TestSize.Level4)
{
    std::vector<CliPermissionQueryResult> queryResults;
    int32_t ret = AccessTokenKit::GetUsedPermissionsByCliPermission(
        {"ohos.permission.cli.CONTROL_LOCATION_SWITCH"}, queryResults);

    ASSERT_EQ(RET_SUCCESS, ret);
    ASSERT_EQ(SINGLE_QUERY_RESULT_COUNT, queryResults.size());
    ASSERT_EQ(RET_SUCCESS, queryResults[0].result);
    ASSERT_EQ(MAPPED_USED_PERMISSION_COUNT, queryResults[0].usedPermissions.size());
    EXPECT_EQ("ohos.permission.MANAGE_SECURE_SETTINGS", queryResults[0].usedPermissions[0]);
    EXPECT_EQ("ohos.permission.CONTROL_LOCATION_SWITCH", queryResults[0].usedPermissions[1]);
}

/**
 * @tc.name: GetUsedPermissionsByCliPermissionTest002
 * @tc.desc: AccessTokenKit::GetUsedPermissionsByCliPermission direct permission fallback test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenCoverageTest, GetUsedPermissionsByCliPermissionTest002, TestSize.Level4)
{
    std::vector<CliPermissionQueryResult> queryResults;
    int32_t ret = AccessTokenKit::GetUsedPermissionsByCliPermission({"ohos.permission.CAMERA"}, queryResults);

    ASSERT_EQ(RET_SUCCESS, ret);
    ASSERT_EQ(SINGLE_QUERY_RESULT_COUNT, queryResults.size());
    ASSERT_EQ(RET_SUCCESS, queryResults[0].result);
    EXPECT_TRUE(queryResults[0].usedPermissions.empty());
}

/**
 * @tc.name: GetUsedPermissionsByCliPermissionTest003
 * @tc.desc: AccessTokenKit::GetUsedPermissionsByCliPermission invalid input test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenCoverageTest, GetUsedPermissionsByCliPermissionTest003, TestSize.Level4)
{
    std::vector<CliPermissionQueryResult> queryResults;
    EXPECT_EQ(AccessTokenError::ERR_PARAM_INVALID,
        AccessTokenKit::GetUsedPermissionsByCliPermission({}, queryResults));
    ASSERT_EQ(RET_SUCCESS,
        AccessTokenKit::GetUsedPermissionsByCliPermission({"ohos.permission.cli.not.exist"}, queryResults));
    ASSERT_EQ(SINGLE_QUERY_RESULT_COUNT, queryResults.size());
    EXPECT_EQ(AccessTokenError::ERR_PERMISSION_NOT_EXIST, queryResults[0].result);
    EXPECT_TRUE(queryResults[0].usedPermissions.empty());
}

/**
 * @tc.name: GetUsedPermissionsByCliPermissionTest004
 * @tc.desc: AccessTokenKit::GetUsedPermissionsByCliPermission invalid permission name format test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenCoverageTest, GetUsedPermissionsByCliPermissionTest004, TestSize.Level4)
{
    std::vector<CliPermissionQueryResult> queryResults;
    std::string invalidCliPermission(MAX_LENGTH + 1, 'a');
    ASSERT_EQ(RET_SUCCESS,
        AccessTokenKit::GetUsedPermissionsByCliPermission({invalidCliPermission}, queryResults));
    ASSERT_EQ(SINGLE_QUERY_RESULT_COUNT, queryResults.size());
    EXPECT_EQ(AccessTokenError::ERR_PARAM_INVALID, queryResults[0].result);
    EXPECT_TRUE(queryResults[0].usedPermissions.empty());
}

/**
 * @tc.name: GetUsedPermissionsByCliPermissionTest005
 * @tc.desc: AccessTokenKit::GetUsedPermissionsByCliPermission keeps output size aligned with input and does not dedup
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenCoverageTest, GetUsedPermissionsByCliPermissionTest005, TestSize.Level4)
{
    std::vector<CliPermissionQueryResult> queryResults;
    int32_t ret = AccessTokenKit::GetUsedPermissionsByCliPermission(
        {"ohos.permission.cli.CONTROL_LOCATION_SWITCH", "ohos.permission.cli.CONTROL_LOCATION_SWITCH"},
        queryResults);

    ASSERT_EQ(RET_SUCCESS, ret);
    ASSERT_EQ(DUPLICATE_QUERY_RESULT_COUNT, queryResults.size());
    ASSERT_EQ(RET_SUCCESS, queryResults[0].result);
    ASSERT_EQ(RET_SUCCESS, queryResults[1].result);
    ASSERT_EQ(MAPPED_USED_PERMISSION_COUNT, queryResults[0].usedPermissions.size());
    ASSERT_EQ(MAPPED_USED_PERMISSION_COUNT, queryResults[1].usedPermissions.size());
    EXPECT_EQ("ohos.permission.MANAGE_SECURE_SETTINGS", queryResults[0].usedPermissions[0]);
    EXPECT_EQ("ohos.permission.CONTROL_LOCATION_SWITCH", queryResults[0].usedPermissions[1]);
    EXPECT_EQ("ohos.permission.MANAGE_SECURE_SETTINGS", queryResults[1].usedPermissions[0]);
    EXPECT_EQ("ohos.permission.CONTROL_LOCATION_SWITCH", queryResults[1].usedPermissions[1]);
}

/**
 * @tc.name: GetUsedPermissionsByCliPermissionTest006
 * @tc.desc: AccessTokenKit::GetUsedPermissionsByCliPermission supports partial success
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenCoverageTest, GetUsedPermissionsByCliPermissionTest006, TestSize.Level4)
{
    std::vector<CliPermissionQueryResult> queryResults;
    int32_t ret = AccessTokenKit::GetUsedPermissionsByCliPermission(
        {"ohos.permission.cli.CONTROL_LOCATION_SWITCH", "ohos.permission.cli.not.exist", "ohos.permission.CAMERA"},
        queryResults);

    ASSERT_EQ(RET_SUCCESS, ret);
    ASSERT_EQ(PARTIAL_SUCCESS_QUERY_RESULT_COUNT, queryResults.size());
    ASSERT_EQ(RET_SUCCESS, queryResults[0].result);
    ASSERT_EQ(MAPPED_USED_PERMISSION_COUNT, queryResults[0].usedPermissions.size());
    EXPECT_EQ(AccessTokenError::ERR_PERMISSION_NOT_EXIST, queryResults[1].result);
    EXPECT_TRUE(queryResults[1].usedPermissions.empty());
    EXPECT_EQ(RET_SUCCESS, queryResults[2].result);
    EXPECT_TRUE(queryResults[2].usedPermissions.empty());
}

#ifdef TOKEN_SYNC_ENABLE
namespace {
class TokenSyncCallbackStubTest : public TokenSyncCallbackStub {
public:
    TokenSyncCallbackStubTest() = default;
    virtual ~TokenSyncCallbackStubTest() = default;

    int32_t GetRemoteHapTokenInfo(const std::string& deviceID, AccessTokenID tokenID) override
    {
        return 0;
    };
    int32_t DeleteRemoteHapTokenInfo(AccessTokenID tokenID) override
    {
        return 0;
    };

    int32_t UpdateRemoteHapTokenInfo(const HapTokenInfoForSync& tokenInfo) override
    {
        return 0;
    };
};

static const int32_t FAKE_SYNC_RET = 0xabcdef;
class TokenSyncCallbackImpl : public TokenSyncKitInterface {
public:
    ~TokenSyncCallbackImpl()
    {}

    int32_t GetRemoteHapTokenInfo(const std::string& deviceID, AccessTokenID tokenID) const override
    {
        LOGI(ATM_DOMAIN, ATM_TAG, "GetRemoteHapTokenInfo called.");
        return FAKE_SYNC_RET;
    };

    int32_t DeleteRemoteHapTokenInfo(AccessTokenID tokenID) const override
    {
        LOGI(ATM_DOMAIN, ATM_TAG, "DeleteRemoteHapTokenInfo called.");
        return FAKE_SYNC_RET;
    };

    int32_t UpdateRemoteHapTokenInfo(const HapTokenInfoForSync& tokenInfo) const override
    {
        LOGI(ATM_DOMAIN, ATM_TAG, "UpdateRemoteHapTokenInfo called.");
        return FAKE_SYNC_RET;
    };
};
};

/**
 * @tc.name: TokenSyncCallbackStubTest001
 * @tc.desc: TokenSyncCallbackStub OnRemoteRequest deny test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenCoverageTest, TokenSyncCallbackStubTest001, TestSize.Level4)
{
    TokenSyncCallbackStubTest callback;

    OHOS::MessageParcel data;
    std::string descriptor = "I don't know";
    data.WriteInterfaceToken(OHOS::Str8ToStr16(descriptor));

    OHOS::MessageParcel reply;
    OHOS::MessageOption option(OHOS::MessageOption::TF_SYNC);
    EXPECT_EQ(ERROR_IPC_REQUEST_FAIL,
        callback.OnRemoteRequest(static_cast<uint32_t>(TokenSyncCallbackInterfaceCode::GET_REMOTE_HAP_TOKEN_INFO),
        data, reply, option)); // descriptor false
}

/**
 * @tc.name: TokenSyncCallbackStubTest002
 * @tc.desc: TokenSyncCallbackStub OnRemoteRequest err code
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenCoverageTest, TokenSyncCallbackStubTest002, TestSize.Level4)
{
    TokenSyncCallbackStubTest callback;
    OHOS::MessageParcel data;
    data.WriteInterfaceToken(ITokenSyncCallback::GetDescriptor());

    OHOS::MessageParcel reply;
    OHOS::MessageOption option(OHOS::MessageOption::TF_SYNC);
    EXPECT_NE(0, callback.OnRemoteRequest(static_cast<uint32_t>(0xff), // code false
        data, reply, option));
}

/**
 * @tc.name: TokenSyncCallbackStubTest003
 * @tc.desc: TokenSyncCallbackStub OnRemoteRequest deny call
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenCoverageTest, TokenSyncCallbackStubTest003, TestSize.Level4)
{
    TokenSyncCallbackStubTest callback;
    OHOS::MessageParcel data;
    data.WriteInterfaceToken(ITokenSyncCallback::GetDescriptor());

    OHOS::MessageParcel reply;
    OHOS::MessageOption option(OHOS::MessageOption::TF_SYNC);
    EXPECT_EQ(0, callback.OnRemoteRequest(
        static_cast<uint32_t>(TokenSyncCallbackInterfaceCode::GET_REMOTE_HAP_TOKEN_INFO),
        data, reply, option));
    EXPECT_EQ(ERR_IDENTITY_CHECK_FAILED, reply.ReadInt32());

    data.WriteInterfaceToken(ITokenSyncCallback::GetDescriptor());
    EXPECT_EQ(0, callback.OnRemoteRequest(
        static_cast<uint32_t>(TokenSyncCallbackInterfaceCode::DELETE_REMOTE_HAP_TOKEN_INFO),
        data, reply, option));
    EXPECT_EQ(ERR_IDENTITY_CHECK_FAILED, reply.ReadInt32());

    data.WriteInterfaceToken(ITokenSyncCallback::GetDescriptor());
    EXPECT_EQ(0, callback.OnRemoteRequest(
        static_cast<uint32_t>(TokenSyncCallbackInterfaceCode::UPDATE_REMOTE_HAP_TOKEN_INFO),
        data, reply, option));
    EXPECT_EQ(ERR_IDENTITY_CHECK_FAILED, reply.ReadInt32());
}

/**
 * @tc.name: TokenSyncCallbackStubTest004
 * @tc.desc: TokenSyncCallbackStub OnRemoteRequest normal call
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenCoverageTest, TokenSyncCallbackStubTest004, TestSize.Level4)
{
    setuid(3020); // ACCESSTOKEN_UID

    TokenSyncCallbackStubTest callback;
    OHOS::MessageParcel data;
    OHOS::MessageParcel reply;
    OHOS::MessageOption option(OHOS::MessageOption::TF_SYNC);

    data.WriteInterfaceToken(ITokenSyncCallback::GetDescriptor());
    data.WriteString("test deviceID"); // test deviceID
    data.WriteUint32(0); // test tokenid
    EXPECT_EQ(0, callback.OnRemoteRequest(
        static_cast<uint32_t>(TokenSyncCallbackInterfaceCode::GET_REMOTE_HAP_TOKEN_INFO),
        data, reply, option));
    EXPECT_EQ(0, reply.ReadInt32());

    data.WriteInterfaceToken(ITokenSyncCallback::GetDescriptor());
    data.WriteUint32(0); // test tokenid
    EXPECT_EQ(0, callback.OnRemoteRequest(
        static_cast<uint32_t>(TokenSyncCallbackInterfaceCode::DELETE_REMOTE_HAP_TOKEN_INFO),
        data, reply, option));
    EXPECT_EQ(0, reply.ReadInt32());

    data.WriteInterfaceToken(ITokenSyncCallback::GetDescriptor());
    HapTokenInfoForSync info;
    HapTokenInfoForSyncParcel tokenInfoParcel;
    tokenInfoParcel.hapTokenInfoForSyncParams = info;
    data.WriteParcelable(&tokenInfoParcel);
    EXPECT_EQ(0, callback.OnRemoteRequest(
        static_cast<uint32_t>(TokenSyncCallbackInterfaceCode::UPDATE_REMOTE_HAP_TOKEN_INFO),
        data, reply, option));
    EXPECT_EQ(0, reply.ReadInt32());
    setuid(0); // root uid
}

/**
 * @tc.name: TokenSyncCallbackTest001
 * @tc.desc: TokenSyncCallback inner call
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenCoverageTest, TokenSyncCallbackTest001, TestSize.Level4)
{
    TokenSyncCallback callback(nullptr);
    EXPECT_EQ(nullptr, callback.tokenSyncCallback_); // test input

    std::shared_ptr<TokenSyncKitInterface> ptr = std::make_shared<TokenSyncCallbackImpl>();
    std::shared_ptr<TokenSyncCallback> callbackImpl = std::make_shared<TokenSyncCallback>(ptr);
    EXPECT_NE(nullptr, callbackImpl->tokenSyncCallback_);
    EXPECT_EQ(FAKE_SYNC_RET, callbackImpl->GetRemoteHapTokenInfo("test", 0)); // test input
    EXPECT_EQ(FAKE_SYNC_RET, callbackImpl->DeleteRemoteHapTokenInfo(0)); // test input
    HapTokenInfoForSync info;
    EXPECT_EQ(FAKE_SYNC_RET, callbackImpl->UpdateRemoteHapTokenInfo(info)); // test input
}

/**
 * @tc.name: ReregisterTokenSyncCallback001
 * @tc.desc: AccessTokenManagerClient::ReregisterTokenSyncCallback function test
 * @tc.type: FUNC
 * @tc.require: issueI61A6M
 */
HWTEST_F(AccessTokenCoverageTest, ReregisterTokenSyncCallback001, TestSize.Level4)
{
    MockNativeToken mock("token_sync_service");
    LOGI(ATM_DOMAIN, ATM_TAG, "ReregisterTokenSyncCallback001 start.");
    std::shared_ptr<TokenSyncKitInterface> callback = std::make_shared<TokenSyncCallbackImpl>();
    EXPECT_EQ(RET_SUCCESS, AccessTokenKit::RegisterTokenSyncCallback(callback));
    EXPECT_NE(AccessTokenManagerClient::GetInstance().tokenSyncCallback_, nullptr);
    EXPECT_NE(AccessTokenManagerClient::GetInstance().syncCallbackImpl_, nullptr);
    AccessTokenManagerClient::GetInstance().serviceDeathObserver_->OnRemoteDied(nullptr);
    EXPECT_EQ(RET_SUCCESS, AccessTokenKit::UnRegisterTokenSyncCallback());
    EXPECT_EQ(AccessTokenManagerClient::GetInstance().tokenSyncCallback_, nullptr);
    EXPECT_EQ(AccessTokenManagerClient::GetInstance().syncCallbackImpl_, nullptr);
    AccessTokenManagerClient::GetInstance().serviceDeathObserver_->OnRemoteDied(nullptr);
}
#endif // TOKEN_SYNC_ENABLE

/**
 * @tc.name: GetPermissionManagerInfo001
 * @tc.desc:
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenCoverageTest, GetPermissionManagerInfo001, TestSize.Level4)
{
    PermissionGrantInfo info;
    AccessTokenKit::GetPermissionManagerInfo(info);
    ASSERT_EQ(false, info.grantBundleName.empty());
}

/**
 * @tc.name: ResetDatabaseRecoveryStatus001
 * @tc.desc: ResetDatabaseRecoveryStatus succeeds for a native caller with MANAGE_HAP_TOKENID.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenCoverageTest, ResetDatabaseRecoveryStatus001, TestSize.Level1)
{
    MockNativeToken mock("foundation");
    EXPECT_EQ(RET_SUCCESS, AccessTokenKit::ResetDatabaseRecoveryStatus());
}

/**
 * @tc.name: UpdatePreAuthorizationList001
 * @tc.desc: UpdatePreAuthorizationList rejects a bundle count over the kit limit before IPC.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenCoverageTest, UpdatePreAuthorizationList001, TestSize.Level2)
{
    std::vector<BundlePreAuthorization> list(KIT_MAX_PRE_AUTH_BUNDLE_COUNT + 1);
    EXPECT_EQ(AccessTokenError::ERR_PARAM_INVALID, AccessTokenKit::UpdatePreAuthorizationList(list));
}

/**
 * @tc.name: UpdatePreAuthorizationList002
 * @tc.desc: UpdatePreAuthorizationList rejects an entry with an empty bundle name.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenCoverageTest, UpdatePreAuthorizationList002, TestSize.Level2)
{
    BundlePreAuthorization bundle; // empty bundle name
    PreAuthorizationInfo info;
    info.permissionName = "ohos.permission.CAMERA";
    info.userCancelable = true;
    bundle.preAuthorizationInfo.emplace_back(info);

    std::vector<BundlePreAuthorization> list = {bundle};
    EXPECT_EQ(AccessTokenError::ERR_PARAM_INVALID, AccessTokenKit::UpdatePreAuthorizationList(list));
}

/**
 * @tc.name: UpdatePreAuthorizationList003
 * @tc.desc: UpdatePreAuthorizationList rejects an entry with an empty permission list.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenCoverageTest, UpdatePreAuthorizationList003, TestSize.Level2)
{
    BundlePreAuthorization bundle;
    bundle.bundleName = "com.example.preauth";
    // preAuthorizationInfo stays empty

    std::vector<BundlePreAuthorization> list = {bundle};
    EXPECT_EQ(AccessTokenError::ERR_PARAM_INVALID, AccessTokenKit::UpdatePreAuthorizationList(list));
}

/**
 * @tc.name: UpdatePreAuthorizationList004
 * @tc.desc: A valid entry passes kit validation and IPC, then fails on the service side.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenCoverageTest, UpdatePreAuthorizationList004, TestSize.Level1)
{
    MockNativeToken mock("foundation");
    BundlePreAuthorization bundle;
    bundle.bundleName = "com.example.preauth.nolocaltoken";
    PreAuthorizationInfo info;
    info.permissionName = "ohos.permission.CAMERA";
    info.userCancelable = true;
    bundle.preAuthorizationInfo.emplace_back(info);

    std::vector<BundlePreAuthorization> list = {bundle};
    EXPECT_EQ(ERR_BUNDLE_NOT_EXIST, AccessTokenKit::UpdatePreAuthorizationList(list));
}

/**
 * @tc.name: UpdatePreAuthorizationList005
 * @tc.desc: A payload over the 1MB binder inline limit reaches the service through the
 *           rawdata channel; the uninstalled bundles fail with ERR_BUNDLE_NOT_EXIST.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenCoverageTest, UpdatePreAuthorizationList005, TestSize.Level1)
{
    MockNativeToken mock("foundation");
    // 100 bundles * 500 permissions ≈ 2.1MB: over the ~1040KB binder inline limit,
    // under the 128MB rawdata limit and the 1024 per-bundle permission limit
    constexpr int32_t e2EBundleCount = 100;
    constexpr int32_t e2EPermCount = 500;
    std::vector<BundlePreAuthorization> list;
    for (int32_t i = 0; i < e2EBundleCount; ++i) {
        BundlePreAuthorization bundle;
        bundle.bundleName = "com.example.preauth.e2e." + std::to_string(i);
        for (int32_t j = 0; j < e2EPermCount; ++j) {
            PreAuthorizationInfo info;
            info.permissionName = "ohos.permission.PRE_AUTH_E2E_" +
                std::to_string(i * e2EPermCount + j);
            info.userCancelable = true;
            bundle.preAuthorizationInfo.emplace_back(info);
        }
        list.emplace_back(bundle);
    }

    EXPECT_EQ(ERR_BUNDLE_NOT_EXIST, AccessTokenKit::UpdatePreAuthorizationList(list));
}

} // namespace AccessToken
} // namespace Security
} // namespace OHOS
