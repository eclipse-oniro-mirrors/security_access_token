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

#include "update_pre_authorization_test.h"
#include "gtest/gtest.h"

#include <string>
#include <vector>

#define private public
#include "access_token_db_operator.h"
#include "access_token_error.h"
#include "accesstoken_info_manager.h"
#include "accesstoken_kit.h"
#include "generic_values.h"
#include "hap_token_info.h"
#include "mock_permission.h"
#include "permission_data_brief.h"
#include "pre_authorization_list_rawdata_helper.h"
#include "test_common.h"
#include "token_field_const.h"
#include "token_setproc.h"
#undef private

using namespace testing::ext;

namespace OHOS {
namespace Security {
namespace AccessToken {
namespace {
constexpr int32_t USER_ID = 100;
constexpr int32_t INST_INDEX = 0;
constexpr int32_t SECOND_INST_INDEX = 1;
constexpr int32_t API_VERSION = 9;
constexpr size_t MAX_PRE_AUTHORIZATION_LIST_SIZE = 2048;
// mirrors the DataValidator name length limit; the only invalid form reaching the service
constexpr size_t MAX_VALID_NAME_LENGTH = 256;
const std::string MANAGE_HAP_TOKENID = "ohos.permission.MANAGE_HAP_TOKENID";
const std::string MANAGE_EDM_POLICY = "ohos.permission.MANAGE_EDM_POLICY";
const std::string MANAGE_USER_POLICY = "ohos.permission.MANAGE_USER_POLICY";
// user_grant permissions, used to exercise the pre-authorization merge
const std::string PERM_CAMERA = "ohos.permission.CAMERA";
const std::string PERM_MICROPHONE = "ohos.permission.MICROPHONE";
// system_grant permission, pre-authorization must not touch it
const std::string PERM_INTERNET = "ohos.permission.INTERNET";
uint64_t g_selfShellTokenId = 0;

uint64_t CreateTestHapToken(const std::string& bundleName, int32_t instIndex,
    const std::vector<PermissionStatus>& permStateList, AccessTokenID& tokenId)
{
    HapInfoParams hapInfo = {
        .userID = USER_ID,
        .bundleName = bundleName,
        .instIndex = instIndex,
        .dlpType = static_cast<int>(HapDlpType::DLP_COMMON),
        .apiVersion = API_VERSION,
        .isSystemApp = false,
        .appIDDesc = bundleName,
    };
    HapPolicy hapPolicy = {
        .apl = APL_SYSTEM_BASIC,
        .domain = "test.domain",
        .permStateList = permStateList,
    };

    AccessTokenIDEx tokenIdEx = {0};
    std::vector<GenericValues> undefValues;
    int32_t ret = AccessTokenInfoManager::GetInstance().CreateHapTokenInfo(
        hapInfo, hapPolicy, tokenIdEx, undefValues);
    if (ret != RET_SUCCESS) {
        tokenId = INVALID_TOKENID;
        return 0;
    }
    tokenId = tokenIdEx.tokenIdExStruct.tokenID;
    return tokenIdEx.tokenIDEx;
}

int32_t CallUpdatePreAuthorizationList(const std::vector<BundlePreAuthorization>& preAuthList)
{
    PreAuthorizationListRawdata rawdata;
    if (!PreAuthorizationListRawdataHelper::WriteToRawData(preAuthList, rawdata)) {
        return AccessTokenError::ERR_WRITE_PARCEL_FAILED;
    }
    return DelayedSingleton<AccessTokenManagerService>::GetInstance()->UpdatePreAuthorizationList(rawdata);
}

uint32_t GetPermissionFlagByTokenId(AccessTokenID tokenId, const std::string& permissionName)
{
    uint32_t flag = 0;
    int32_t ret = DelayedSingleton<AccessTokenManagerService>::GetInstance()->GetPermissionFlag(
        tokenId, permissionName, flag);
    return (ret == RET_SUCCESS) ? flag : 0;
}

uint32_t GetStoredPermissionFlagByTokenId(AccessTokenID tokenId, const std::string& permissionName)
{
    uint32_t opCode = 0;
    if (!AccessTokenKit::TransferPermissionToOpcode(permissionName, opCode)) {
        return 0;
    }
    int32_t status = PERMISSION_DENIED;
    uint32_t flag = 0;
    int32_t ret = PermissionDataBrief::GetInstance().QueryStoredPermissionStatusAndFlag(
        tokenId, opCode, status, flag);
    return (ret == RET_SUCCESS) ? flag : 0;
}

int32_t GetDbGrantState(AccessTokenID tokenId, const std::string& permissionName)
{
    GenericValues conditionValue;
    conditionValue.Put(TokenFiledConst::FIELD_TOKEN_ID, static_cast<int32_t>(tokenId));
    std::vector<GenericValues> permStateValues;
    int32_t ret = AccessTokenDbOperator::Find(AtmDataType::ACCESSTOKEN_PERMISSION_STATE,
        conditionValue, permStateValues);
    if (ret != RET_SUCCESS) {
        return -1;
    }
    for (const auto& value : permStateValues) {
        if (value.GetString(TokenFiledConst::FIELD_PERMISSION_NAME) == permissionName) {
            return value.GetInt(TokenFiledConst::FIELD_GRANT_STATE);
        }
    }
    return -1;
}
} // namespace

void UpdatePreAuthorizationTest::SetUpTestCase()
{
    g_selfShellTokenId = GetSelfTokenID();
    TestCommon::SetTestEvironment(g_selfShellTokenId);
}

void UpdatePreAuthorizationTest::TearDownTestCase()
{
    TestCommon::ResetTestEvironment();
}

void UpdatePreAuthorizationTest::SetUp()
{
    atManagerService_ = DelayedSingleton<AccessTokenManagerService>::GetInstance();
    EXPECT_NE(nullptr, atManagerService_);
}

void UpdatePreAuthorizationTest::TearDown()
{
    DelayedSingleton<AccessTokenManagerService>::DestroyInstance();
    atManagerService_ = nullptr;
}

/**
 * @tc.name: PreAuthorizationUpdate001
 * @tc.desc: old spec rule: a default un-operated permission takes the pushed cancelable
 *           pre-authorization (PRE_AUTHORIZED_CANCELABLE).
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(UpdatePreAuthorizationTest, PreAuthorizationUpdate001, TestSize.Level1)
{
    MockToken mock(g_selfShellTokenId, "accesstoken_service", false);
    mock.Grant(MANAGE_HAP_TOKENID);
    AccessTokenID tokenId = INVALID_TOKENID;
    ASSERT_NE(0, CreateTestHapToken("pre_auth_update_001", INST_INDEX,
        {{.permissionName = PERM_CAMERA, .grantStatus = PERMISSION_DENIED,
          .grantFlag = PERMISSION_DEFAULT_FLAG}}, tokenId));

    std::vector<BundlePreAuthorization> preAuthList = {
        {.bundleName = "pre_auth_update_001",
         .preAuthorizationInfo = {{.permissionName = PERM_CAMERA, .userCancelable = true}}}
    };
    ASSERT_EQ(RET_SUCCESS, CallUpdatePreAuthorizationList(preAuthList));

    EXPECT_EQ(PERMISSION_GRANTED,
        AccessTokenInfoManager::GetInstance().VerifyAccessToken(tokenId, PERM_CAMERA));
    EXPECT_EQ(PERMISSION_PRE_AUTHORIZED_CANCELABLE, GetStoredPermissionFlagByTokenId(tokenId, PERM_CAMERA));
    (void)AccessTokenInfoManager::GetInstance().RemoveHapTokenInfo(tokenId);
}

/**
 * @tc.name: PreAuthorizationUpdate002
 * @tc.desc: old spec rule: an un-operated permission takes the pushed state;
 *           non-cancelable entry is granted with SYSTEM_FIXED.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(UpdatePreAuthorizationTest, PreAuthorizationUpdate002, TestSize.Level1)
{
    MockToken mock(g_selfShellTokenId, "accesstoken_service", false);
    mock.Grant(MANAGE_HAP_TOKENID);
    AccessTokenID tokenId = INVALID_TOKENID;
    ASSERT_NE(0, CreateTestHapToken("pre_auth_update_002", INST_INDEX,
        {{.permissionName = PERM_CAMERA, .grantStatus = PERMISSION_DENIED,
          .grantFlag = PERMISSION_DEFAULT_FLAG}}, tokenId));

    std::vector<BundlePreAuthorization> preAuthList = {
        {.bundleName = "pre_auth_update_002",
         .preAuthorizationInfo = {{.permissionName = PERM_CAMERA, .userCancelable = false}}}
    };
    ASSERT_EQ(RET_SUCCESS, CallUpdatePreAuthorizationList(preAuthList));

    EXPECT_EQ(PERMISSION_GRANTED,
        AccessTokenInfoManager::GetInstance().VerifyAccessToken(tokenId, PERM_CAMERA));
    EXPECT_EQ(PERMISSION_SYSTEM_FIXED, GetPermissionFlagByTokenId(tokenId, PERM_CAMERA));
    (void)AccessTokenInfoManager::GetInstance().RemoveHapTokenInfo(tokenId);
}

/**
 * @tc.name: PreAuthorizationUpdate003
 * @tc.desc: old spec rule: a user-granted permission keeps its user-operated state.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(UpdatePreAuthorizationTest, PreAuthorizationUpdate003, TestSize.Level1)
{
    MockToken mock(g_selfShellTokenId, "accesstoken_service", false);
    mock.Grant(MANAGE_HAP_TOKENID);
    AccessTokenID tokenId = INVALID_TOKENID;
    ASSERT_NE(0, CreateTestHapToken("pre_auth_update_003", INST_INDEX,
        {{.permissionName = PERM_CAMERA, .grantStatus = PERMISSION_GRANTED,
          .grantFlag = PERMISSION_USER_FIXED}}, tokenId));

    std::vector<BundlePreAuthorization> preAuthList = {
        {.bundleName = "pre_auth_update_003",
         .preAuthorizationInfo = {{.permissionName = PERM_CAMERA, .userCancelable = true}}}
    };
    ASSERT_EQ(RET_SUCCESS, CallUpdatePreAuthorizationList(preAuthList));

    EXPECT_EQ(PERMISSION_GRANTED,
        AccessTokenInfoManager::GetInstance().VerifyAccessToken(tokenId, PERM_CAMERA));
    EXPECT_EQ(PERMISSION_USER_FIXED, GetPermissionFlagByTokenId(tokenId, PERM_CAMERA));
    (void)AccessTokenInfoManager::GetInstance().RemoveHapTokenInfo(tokenId);
}

/**
 * @tc.name: PreAuthorizationUpdate004
 * @tc.desc: old spec rule: a user-denied permission keeps its user-operated state.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(UpdatePreAuthorizationTest, PreAuthorizationUpdate004, TestSize.Level1)
{
    MockToken mock(g_selfShellTokenId, "accesstoken_service", false);
    mock.Grant(MANAGE_HAP_TOKENID);
    AccessTokenID tokenId = INVALID_TOKENID;
    ASSERT_NE(0, CreateTestHapToken("pre_auth_update_004", INST_INDEX,
        {{.permissionName = PERM_CAMERA, .grantStatus = PERMISSION_DENIED,
          .grantFlag = PERMISSION_USER_FIXED}}, tokenId));

    std::vector<BundlePreAuthorization> preAuthList = {
        {.bundleName = "pre_auth_update_004",
         .preAuthorizationInfo = {{.permissionName = PERM_CAMERA, .userCancelable = true}}}
    };
    ASSERT_EQ(RET_SUCCESS, CallUpdatePreAuthorizationList(preAuthList));

    EXPECT_EQ(PERMISSION_DENIED,
        AccessTokenInfoManager::GetInstance().VerifyAccessToken(tokenId, PERM_CAMERA));
    EXPECT_EQ(PERMISSION_USER_FIXED, GetPermissionFlagByTokenId(tokenId, PERM_CAMERA));
    (void)AccessTokenInfoManager::GetInstance().RemoveHapTokenInfo(tokenId);
}

/**
 * @tc.name: PreAuthorizationUpdate005
 * @tc.desc: old spec rule: an un-operated cancelable state takes the pushed state;
 *           pushing non-cancelable turns the flag SYSTEM_FIXED.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(UpdatePreAuthorizationTest, PreAuthorizationUpdate005, TestSize.Level1)
{
    MockToken mock(g_selfShellTokenId, "accesstoken_service", false);
    mock.Grant(MANAGE_HAP_TOKENID);
    AccessTokenID tokenId = INVALID_TOKENID;
    ASSERT_NE(0, CreateTestHapToken("pre_auth_update_005", INST_INDEX,
        {{.permissionName = PERM_CAMERA, .grantStatus = PERMISSION_GRANTED,
          .grantFlag = PERMISSION_PRE_AUTHORIZED_CANCELABLE}}, tokenId));

    std::vector<BundlePreAuthorization> preAuthList = {
        {.bundleName = "pre_auth_update_005",
         .preAuthorizationInfo = {{.permissionName = PERM_CAMERA, .userCancelable = false}}}
    };
    ASSERT_EQ(RET_SUCCESS, CallUpdatePreAuthorizationList(preAuthList));

    EXPECT_EQ(PERMISSION_GRANTED,
        AccessTokenInfoManager::GetInstance().VerifyAccessToken(tokenId, PERM_CAMERA));
    EXPECT_EQ(PERMISSION_SYSTEM_FIXED, GetPermissionFlagByTokenId(tokenId, PERM_CAMERA));
    (void)AccessTokenInfoManager::GetInstance().RemoveHapTokenInfo(tokenId);
}

/**
 * @tc.name: PreAuthorizationUpdate006
 * @tc.desc: old spec rule: an un-operated SYSTEM_FIXED state takes the pushed state;
 *           pushing cancelable turns the flag PRE_AUTHORIZED_CANCELABLE.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(UpdatePreAuthorizationTest, PreAuthorizationUpdate006, TestSize.Level1)
{
    MockToken mock(g_selfShellTokenId, "accesstoken_service", false);
    mock.Grant(MANAGE_HAP_TOKENID);
    AccessTokenID tokenId = INVALID_TOKENID;
    ASSERT_NE(0, CreateTestHapToken("pre_auth_update_006", INST_INDEX,
        {{.permissionName = PERM_CAMERA, .grantStatus = PERMISSION_GRANTED,
          .grantFlag = PERMISSION_SYSTEM_FIXED}}, tokenId));

    std::vector<BundlePreAuthorization> preAuthList = {
        {.bundleName = "pre_auth_update_006",
         .preAuthorizationInfo = {{.permissionName = PERM_CAMERA, .userCancelable = true}}}
    };
    ASSERT_EQ(RET_SUCCESS, CallUpdatePreAuthorizationList(preAuthList));

    EXPECT_EQ(PERMISSION_GRANTED,
        AccessTokenInfoManager::GetInstance().VerifyAccessToken(tokenId, PERM_CAMERA));
    EXPECT_EQ(PERMISSION_PRE_AUTHORIZED_CANCELABLE, GetStoredPermissionFlagByTokenId(tokenId, PERM_CAMERA));
    (void)AccessTokenInfoManager::GetInstance().RemoveHapTokenInfo(tokenId);
}

/**
 * @tc.name: PreAuthorizationUpdate007
 * @tc.desc: grant-only semantics: an unlisted permission keeps its current state.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(UpdatePreAuthorizationTest, PreAuthorizationUpdate007, TestSize.Level1)
{
    MockToken mock(g_selfShellTokenId, "accesstoken_service", false);
    mock.Grant(MANAGE_HAP_TOKENID);
    AccessTokenID tokenId = INVALID_TOKENID;
    ASSERT_NE(0, CreateTestHapToken("pre_auth_update_007", INST_INDEX,
        {{.permissionName = PERM_CAMERA, .grantStatus = PERMISSION_GRANTED,
          .grantFlag = PERMISSION_PRE_AUTHORIZED_CANCELABLE},
         {.permissionName = PERM_MICROPHONE, .grantStatus = PERMISSION_DENIED,
          .grantFlag = PERMISSION_DEFAULT_FLAG}}, tokenId));

    // only MICROPHONE is listed; the pre-authorized CAMERA is unlisted and keeps its state
    std::vector<BundlePreAuthorization> preAuthList = {
        {.bundleName = "pre_auth_update_007",
         .preAuthorizationInfo = {{.permissionName = PERM_MICROPHONE, .userCancelable = true}}}
    };
    ASSERT_EQ(RET_SUCCESS, CallUpdatePreAuthorizationList(preAuthList));

    EXPECT_EQ(PERMISSION_GRANTED,
        AccessTokenInfoManager::GetInstance().VerifyAccessToken(tokenId, PERM_CAMERA));
    EXPECT_EQ(PERMISSION_PRE_AUTHORIZED_CANCELABLE, GetStoredPermissionFlagByTokenId(tokenId, PERM_CAMERA));
    (void)AccessTokenInfoManager::GetInstance().RemoveHapTokenInfo(tokenId);
}

/**
 * @tc.name: PreAuthorizationUpdate008
 * @tc.desc: system_grant permissions are not affected by the pre-authorization push.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(UpdatePreAuthorizationTest, PreAuthorizationUpdate008, TestSize.Level1)
{
    MockToken mock(g_selfShellTokenId, "accesstoken_service", false);
    mock.Grant(MANAGE_HAP_TOKENID);
    AccessTokenID tokenId = INVALID_TOKENID;
    ASSERT_NE(0, CreateTestHapToken("pre_auth_update_008", INST_INDEX,
        {{.permissionName = PERM_INTERNET, .grantStatus = PERMISSION_GRANTED,
          .grantFlag = PERMISSION_SYSTEM_FIXED}}, tokenId));

    std::vector<BundlePreAuthorization> preAuthList = {
        {.bundleName = "pre_auth_update_008",
         .preAuthorizationInfo = {{.permissionName = PERM_INTERNET, .userCancelable = true}}}
    };
    ASSERT_EQ(RET_SUCCESS, CallUpdatePreAuthorizationList(preAuthList));

    EXPECT_EQ(PERMISSION_GRANTED,
        AccessTokenInfoManager::GetInstance().VerifyAccessToken(tokenId, PERM_INTERNET));
    EXPECT_EQ(PERMISSION_SYSTEM_FIXED, GetPermissionFlagByTokenId(tokenId, PERM_INTERNET));
    (void)AccessTokenInfoManager::GetInstance().RemoveHapTokenInfo(tokenId);
}

/**
 * @tc.name: PreAuthorizationUpdate009
 * @tc.desc: all active tokens of the bundle (multiple instances) are refreshed.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(UpdatePreAuthorizationTest, PreAuthorizationUpdate009, TestSize.Level1)
{
    MockToken mock(g_selfShellTokenId, "accesstoken_service", false);
    mock.Grant(MANAGE_HAP_TOKENID);
    AccessTokenID tokenId0 = INVALID_TOKENID;
    AccessTokenID tokenId1 = INVALID_TOKENID;
    std::vector<PermissionStatus> permStateList = {
        {.permissionName = PERM_CAMERA, .grantStatus = PERMISSION_DENIED,
         .grantFlag = PERMISSION_DEFAULT_FLAG}};
    ASSERT_NE(0, CreateTestHapToken("pre_auth_update_009", INST_INDEX, permStateList, tokenId0));
    ASSERT_NE(0, CreateTestHapToken("pre_auth_update_009", SECOND_INST_INDEX, permStateList, tokenId1));

    std::vector<BundlePreAuthorization> preAuthList = {
        {.bundleName = "pre_auth_update_009",
         .preAuthorizationInfo = {{.permissionName = PERM_CAMERA, .userCancelable = true}}}
    };
    ASSERT_EQ(RET_SUCCESS, CallUpdatePreAuthorizationList(preAuthList));

    EXPECT_EQ(PERMISSION_GRANTED,
        AccessTokenInfoManager::GetInstance().VerifyAccessToken(tokenId0, PERM_CAMERA));
    EXPECT_EQ(PERMISSION_GRANTED,
        AccessTokenInfoManager::GetInstance().VerifyAccessToken(tokenId1, PERM_CAMERA));
    (void)AccessTokenInfoManager::GetInstance().RemoveHapTokenInfo(tokenId0);
    (void)AccessTokenInfoManager::GetInstance().RemoveHapTokenInfo(tokenId1);
}

/**
 * @tc.name: PreAuthorizationUpdate010
 * @tc.desc: caller without MANAGE_HAP_TOKENID is rejected and no state changes.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(UpdatePreAuthorizationTest, PreAuthorizationUpdate010, TestSize.Level1)
{
    // mock token without Grant: the established denial idiom
    MockToken mock(g_selfShellTokenId, "accesstoken_service", false);
    AccessTokenID tokenId = INVALID_TOKENID;
    ASSERT_NE(0, CreateTestHapToken("pre_auth_update_010", INST_INDEX,
        {{.permissionName = PERM_CAMERA, .grantStatus = PERMISSION_DENIED,
          .grantFlag = PERMISSION_DEFAULT_FLAG}}, tokenId));

    std::vector<BundlePreAuthorization> preAuthList = {
        {.bundleName = "pre_auth_update_010",
         .preAuthorizationInfo = {{.permissionName = PERM_CAMERA, .userCancelable = true}}}
    };
    EXPECT_EQ(AccessTokenError::ERR_PERMISSION_DENIED, CallUpdatePreAuthorizationList(preAuthList));

    EXPECT_EQ(PERMISSION_DENIED,
        AccessTokenInfoManager::GetInstance().VerifyAccessToken(tokenId, PERM_CAMERA));
    (void)AccessTokenInfoManager::GetInstance().RemoveHapTokenInfo(tokenId);
}

/**
 * @tc.name: PreAuthorizationUpdate011
 * @tc.desc: an empty list is rejected with a parameter error.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(UpdatePreAuthorizationTest, PreAuthorizationUpdate011, TestSize.Level1)
{
    MockToken mock(g_selfShellTokenId, "accesstoken_service", false);
    mock.Grant(MANAGE_HAP_TOKENID);
    std::vector<BundlePreAuthorization> preAuthList = {};
    EXPECT_EQ(AccessTokenError::ERR_PARAM_INVALID, CallUpdatePreAuthorizationList(preAuthList));
}

/**
 * @tc.name: PreAuthorizationUpdate012
 * @tc.desc: an over-length bundle name is rejected with a parameter error.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(UpdatePreAuthorizationTest, PreAuthorizationUpdate012, TestSize.Level1)
{
    MockToken mock(g_selfShellTokenId, "accesstoken_service", false);
    mock.Grant(MANAGE_HAP_TOKENID);
    std::vector<BundlePreAuthorization> preAuthList = {
        {.bundleName = std::string(MAX_VALID_NAME_LENGTH + 1, 'a'),
         .preAuthorizationInfo = {{.permissionName = PERM_CAMERA, .userCancelable = true}}}
    };
    EXPECT_EQ(AccessTokenError::ERR_PARAM_INVALID, CallUpdatePreAuthorizationList(preAuthList));
}

/**
 * @tc.name: PreAuthorizationUpdate013
 * @tc.desc: an over-length permission name is rejected with a parameter error.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(UpdatePreAuthorizationTest, PreAuthorizationUpdate013, TestSize.Level1)
{
    MockToken mock(g_selfShellTokenId, "accesstoken_service", false);
    mock.Grant(MANAGE_HAP_TOKENID);
    AccessTokenID tokenId = INVALID_TOKENID;
    ASSERT_NE(0, CreateTestHapToken("pre_auth_update_013", INST_INDEX,
        {{.permissionName = PERM_CAMERA, .grantStatus = PERMISSION_DENIED,
          .grantFlag = PERMISSION_DEFAULT_FLAG}}, tokenId));

    std::vector<BundlePreAuthorization> preAuthList = {
        {.bundleName = "pre_auth_update_013",
         .preAuthorizationInfo = {{.permissionName = std::string(MAX_VALID_NAME_LENGTH + 1, 'a'),
             .userCancelable = true}}}
    };
    EXPECT_EQ(AccessTokenError::ERR_PARAM_INVALID, CallUpdatePreAuthorizationList(preAuthList));
    (void)AccessTokenInfoManager::GetInstance().RemoveHapTokenInfo(tokenId);
}

/**
 * @tc.name: PreAuthorizationUpdate014
 * @tc.desc: a bundle without installed tokens is rejected with ERR_BUNDLE_NOT_EXIST and the
 *           valid entry after it is not processed.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(UpdatePreAuthorizationTest, PreAuthorizationUpdate014, TestSize.Level1)
{
    MockToken mock(g_selfShellTokenId, "accesstoken_service", false);
    mock.Grant(MANAGE_HAP_TOKENID);
    AccessTokenID tokenId = INVALID_TOKENID;
    ASSERT_NE(0, CreateTestHapToken("pre_auth_update_014", INST_INDEX,
        {{.permissionName = PERM_CAMERA, .grantStatus = PERMISSION_DENIED,
          .grantFlag = PERMISSION_DEFAULT_FLAG}}, tokenId));

    // the missing bundle is processed first, the valid one is not processed
    std::vector<BundlePreAuthorization> preAuthList = {
        {.bundleName = "bundle_not_installed",
         .preAuthorizationInfo = {{.permissionName = PERM_CAMERA, .userCancelable = true}}},
        {.bundleName = "pre_auth_update_014",
         .preAuthorizationInfo = {{.permissionName = PERM_CAMERA, .userCancelable = true}}}
    };
    EXPECT_EQ(ERR_BUNDLE_NOT_EXIST, CallUpdatePreAuthorizationList(preAuthList));

    EXPECT_EQ(PERMISSION_DENIED,
        AccessTokenInfoManager::GetInstance().VerifyAccessToken(tokenId, PERM_CAMERA));
    (void)AccessTokenInfoManager::GetInstance().RemoveHapTokenInfo(tokenId);
}

/**
 * @tc.name: PreAuthorizationUpdate015
 * @tc.desc: rawdata write/read round trip keeps the pushed list.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(UpdatePreAuthorizationTest, PreAuthorizationUpdate015, TestSize.Level1)
{
    std::vector<BundlePreAuthorization> preAuthList = {
        {.bundleName = "bundle_a",
         .preAuthorizationInfo = {{.permissionName = PERM_CAMERA, .userCancelable = true},
                                  {.permissionName = PERM_MICROPHONE, .userCancelable = false}}},
        {.bundleName = "bundle_b",
         .preAuthorizationInfo = {{.permissionName = PERM_CAMERA, .userCancelable = false}}}
    };
    PreAuthorizationListRawdata rawdata;
    ASSERT_TRUE(PreAuthorizationListRawdataHelper::WriteToRawData(preAuthList, rawdata));

    std::vector<BundlePreAuthorization> resultList;
    ASSERT_TRUE(PreAuthorizationListRawdataHelper::ReadFromRawData(rawdata, resultList));
    ASSERT_EQ(preAuthList.size(), resultList.size());
    EXPECT_EQ(preAuthList[0].bundleName, resultList[0].bundleName);
    ASSERT_EQ(2U, resultList[0].preAuthorizationInfo.size());
    EXPECT_EQ(preAuthList[0].preAuthorizationInfo[0].permissionName,
        resultList[0].preAuthorizationInfo[0].permissionName);
    EXPECT_EQ(preAuthList[0].preAuthorizationInfo[0].userCancelable,
        resultList[0].preAuthorizationInfo[0].userCancelable);
    EXPECT_EQ(preAuthList[0].preAuthorizationInfo[1].userCancelable,
        resultList[0].preAuthorizationInfo[1].userCancelable);
    EXPECT_EQ(preAuthList[1].bundleName, resultList[1].bundleName);
    EXPECT_EQ(preAuthList[1].preAuthorizationInfo[0].userCancelable,
        resultList[1].preAuthorizationInfo[0].userCancelable);
}

/**
 * @tc.name: PreAuthorizationUpdate016
 * @tc.desc: a list with more than 2048 bundles is rejected by the rawdata write bound.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(UpdatePreAuthorizationTest, PreAuthorizationUpdate016, TestSize.Level1)
{
    MockToken mock(g_selfShellTokenId, "accesstoken_service", false);
    mock.Grant(MANAGE_HAP_TOKENID);
    std::vector<BundlePreAuthorization> preAuthList;
    preAuthList.reserve(MAX_PRE_AUTHORIZATION_LIST_SIZE + 1);
    for (size_t i = 0; i <= MAX_PRE_AUTHORIZATION_LIST_SIZE; ++i) {
        preAuthList.push_back({.bundleName = "bundle_" + std::to_string(i),
            .preAuthorizationInfo = {{.permissionName = PERM_CAMERA, .userCancelable = true}}});
    }
    EXPECT_EQ(AccessTokenError::ERR_WRITE_PARCEL_FAILED, CallUpdatePreAuthorizationList(preAuthList));
}

/**
 * @tc.name: PreAuthorizationUpdate017
 * @tc.desc: after a successful push the database row is consistent with the merged state.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(UpdatePreAuthorizationTest, PreAuthorizationUpdate017, TestSize.Level1)
{
    MockToken mock(g_selfShellTokenId, "accesstoken_service", false);
    mock.Grant(MANAGE_HAP_TOKENID);
    AccessTokenID tokenId = INVALID_TOKENID;
    ASSERT_NE(0, CreateTestHapToken("pre_auth_update_017", INST_INDEX,
        {{.permissionName = PERM_CAMERA, .grantStatus = PERMISSION_DENIED,
          .grantFlag = PERMISSION_DEFAULT_FLAG},
         {.permissionName = PERM_MICROPHONE, .grantStatus = PERMISSION_DENIED,
          .grantFlag = PERMISSION_USER_FIXED}}, tokenId));

    std::vector<BundlePreAuthorization> preAuthList = {
        {.bundleName = "pre_auth_update_017",
         .preAuthorizationInfo = {{.permissionName = PERM_CAMERA, .userCancelable = true},
                                  {.permissionName = PERM_MICROPHONE, .userCancelable = true}}}
    };
    ASSERT_EQ(RET_SUCCESS, CallUpdatePreAuthorizationList(preAuthList));

    EXPECT_EQ(PERMISSION_GRANTED, GetDbGrantState(tokenId, PERM_CAMERA));
    // user-denied state is kept in memory and in db
    EXPECT_EQ(PERMISSION_DENIED, GetDbGrantState(tokenId, PERM_MICROPHONE));
    (void)AccessTokenInfoManager::GetInstance().RemoveHapTokenInfo(tokenId);
}

/**
 * @tc.name: PreAuthorizationUpdate018
 * @tc.desc: corrupted rawdata (arbitrary bytes) is rejected by the deserialization.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(UpdatePreAuthorizationTest, PreAuthorizationUpdate018, TestSize.Level1)
{
    MockToken mock(g_selfShellTokenId, "accesstoken_service", false);
    mock.Grant(MANAGE_HAP_TOKENID);
    PreAuthorizationListRawdata rawdata;
    rawdata.size = 32;
    const uint8_t bytes[32] = {0}; // count = 0, list empty
    ASSERT_EQ(0, rawdata.RawDataCpy(bytes));
    EXPECT_EQ(AccessTokenError::ERR_PARAM_INVALID,
        DelayedSingleton<AccessTokenManagerService>::GetInstance()->UpdatePreAuthorizationList(rawdata));

    rawdata.size = 32;
    const uint8_t malformedBytes[32] = {0xFF, 0}; // count = 0xFF but the payload is empty
    ASSERT_EQ(0, rawdata.RawDataCpy(malformedBytes));
    EXPECT_EQ(AccessTokenError::ERR_PARAM_INVALID,
        DelayedSingleton<AccessTokenManagerService>::GetInstance()->UpdatePreAuthorizationList(rawdata));
}
/**
 * @tc.name: PreAuthorizationUpdate019
 * @tc.desc: old spec rule: a dialog-granted permission (USER_SET) keeps its user state.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(UpdatePreAuthorizationTest, PreAuthorizationUpdate019, TestSize.Level1)
{
    MockToken mock(g_selfShellTokenId, "accesstoken_service", false);
    mock.Grant(MANAGE_HAP_TOKENID);
    AccessTokenID tokenId = INVALID_TOKENID;
    ASSERT_NE(0, CreateTestHapToken("pre_auth_update_019", INST_INDEX,
        {{.permissionName = PERM_CAMERA, .grantStatus = PERMISSION_GRANTED,
          .grantFlag = PERMISSION_USER_SET}}, tokenId));

    std::vector<BundlePreAuthorization> preAuthList = {
        {.bundleName = "pre_auth_update_019",
         .preAuthorizationInfo = {{.permissionName = PERM_CAMERA, .userCancelable = true}}}
    };
    ASSERT_EQ(RET_SUCCESS, CallUpdatePreAuthorizationList(preAuthList));

    EXPECT_EQ(PERMISSION_GRANTED,
        AccessTokenInfoManager::GetInstance().VerifyAccessToken(tokenId, PERM_CAMERA));
    EXPECT_EQ(PERMISSION_USER_SET, GetPermissionFlagByTokenId(tokenId, PERM_CAMERA));
    (void)AccessTokenInfoManager::GetInstance().RemoveHapTokenInfo(tokenId);
}

/**
 * @tc.name: PreAuthorizationUpdate020
 * @tc.desc: old spec rule: an admin-cancelled permission takes the pushed
 *           cancelable pre-authorization state.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(UpdatePreAuthorizationTest, PreAuthorizationUpdate020, TestSize.Level1)
{
    MockToken mock(g_selfShellTokenId, "accesstoken_service", false);
    mock.Grant(MANAGE_HAP_TOKENID);
    mock.Grant(MANAGE_EDM_POLICY);
    AccessTokenID tokenId = INVALID_TOKENID;
    ASSERT_NE(0, CreateTestHapToken("pre_auth_update_020", INST_INDEX,
        {{.permissionName = PERM_CAMERA, .grantStatus = PERMISSION_DENIED,
          .grantFlag = PERMISSION_DEFAULT_FLAG}}, tokenId));

    // the admin-cancel flag is only accepted on an admin-fixed permission: fix as denied first
    ASSERT_EQ(RET_SUCCESS, atManagerService_->SetPermissionStatusWithPolicy(
        tokenId, {PERM_CAMERA}, PERMISSION_DENIED, PERMISSION_FIXED_BY_ADMIN_POLICY));
    // edm then cancels the admin policy with the admin-cancel flag
    ASSERT_EQ(RET_SUCCESS, atManagerService_->SetPermissionStatusWithPolicy(
        tokenId, {PERM_CAMERA}, PERMISSION_DENIED, PERMISSION_ADMIN_POLICIES_CANCEL));
    EXPECT_EQ(PERMISSION_DENIED,
        AccessTokenInfoManager::GetInstance().VerifyAccessToken(tokenId, PERM_CAMERA));
    EXPECT_NE(0U, GetPermissionFlagByTokenId(tokenId, PERM_CAMERA) & PERMISSION_ADMIN_POLICIES_CANCEL);

    // old spec rule: admin-cancel + pushed cancelable pre-authorization takes the pushed state
    std::vector<BundlePreAuthorization> preAuthList = {
        {.bundleName = "pre_auth_update_020",
         .preAuthorizationInfo = {{.permissionName = PERM_CAMERA, .userCancelable = true}}}
    };
    ASSERT_EQ(RET_SUCCESS, CallUpdatePreAuthorizationList(preAuthList));

    EXPECT_EQ(PERMISSION_GRANTED,
        AccessTokenInfoManager::GetInstance().VerifyAccessToken(tokenId, PERM_CAMERA));
    EXPECT_EQ(PERMISSION_PRE_AUTHORIZED_CANCELABLE, GetStoredPermissionFlagByTokenId(tokenId, PERM_CAMERA));
    (void)AccessTokenInfoManager::GetInstance().RemoveHapTokenInfo(tokenId);
}

/**
 * @tc.name: PreAuthorizationUpdate021
 * @tc.desc: old spec rule: an admin-fixed permission takes the pushed
 *           non-cancelable (SYSTEM_FIXED) pre-authorization state.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(UpdatePreAuthorizationTest, PreAuthorizationUpdate021, TestSize.Level1)
{
    MockToken mock(g_selfShellTokenId, "accesstoken_service", false);
    mock.Grant(MANAGE_HAP_TOKENID);
    mock.Grant(MANAGE_EDM_POLICY);
    AccessTokenID tokenId = INVALID_TOKENID;
    ASSERT_NE(0, CreateTestHapToken("pre_auth_update_021", INST_INDEX,
        {{.permissionName = PERM_CAMERA, .grantStatus = PERMISSION_DENIED,
          .grantFlag = PERMISSION_DEFAULT_FLAG}}, tokenId));

    // edm grants the permission with the admin-fixed flag
    ASSERT_EQ(RET_SUCCESS, atManagerService_->SetPermissionStatusWithPolicy(
        tokenId, {PERM_CAMERA}, PERMISSION_GRANTED, PERMISSION_FIXED_BY_ADMIN_POLICY));
    EXPECT_EQ(PERMISSION_GRANTED,
        AccessTokenInfoManager::GetInstance().VerifyAccessToken(tokenId, PERM_CAMERA));
    EXPECT_NE(0U, GetPermissionFlagByTokenId(tokenId, PERM_CAMERA) & PERMISSION_FIXED_BY_ADMIN_POLICY);

    // old spec rule: admin-fixed + pushed SYSTEM_FIXED takes the pushed state
    std::vector<BundlePreAuthorization> preAuthList = {
        {.bundleName = "pre_auth_update_021",
         .preAuthorizationInfo = {{.permissionName = PERM_CAMERA, .userCancelable = false}}}
    };
    ASSERT_EQ(RET_SUCCESS, CallUpdatePreAuthorizationList(preAuthList));

    EXPECT_EQ(PERMISSION_GRANTED,
        AccessTokenInfoManager::GetInstance().VerifyAccessToken(tokenId, PERM_CAMERA));
    EXPECT_EQ(PERMISSION_SYSTEM_FIXED, GetPermissionFlagByTokenId(tokenId, PERM_CAMERA));
    (void)AccessTokenInfoManager::GetInstance().RemoveHapTokenInfo(tokenId);
}

/**
 * @tc.name: PreAuthorizationUpdate022
 * @tc.desc: a later push with an enlarged permission set grants the newly listed permission,
 *           in memory and in the database.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(UpdatePreAuthorizationTest, PreAuthorizationUpdate022, TestSize.Level1)
{
    MockToken mock(g_selfShellTokenId, "accesstoken_service", false);
    mock.Grant(MANAGE_HAP_TOKENID);
    AccessTokenID tokenId = INVALID_TOKENID;
    ASSERT_NE(0, CreateTestHapToken("pre_auth_update_022", INST_INDEX,
        {{.permissionName = PERM_CAMERA, .grantStatus = PERMISSION_DENIED,
          .grantFlag = PERMISSION_DEFAULT_FLAG},
         {.permissionName = PERM_MICROPHONE, .grantStatus = PERMISSION_DENIED,
          .grantFlag = PERMISSION_DEFAULT_FLAG}}, tokenId));

    std::vector<BundlePreAuthorization> firstPush = {
        {.bundleName = "pre_auth_update_022",
         .preAuthorizationInfo = {{.permissionName = PERM_CAMERA, .userCancelable = true}}}
    };
    ASSERT_EQ(RET_SUCCESS, CallUpdatePreAuthorizationList(firstPush));

    // enlarged set: MICROPHONE newly listed
    std::vector<BundlePreAuthorization> secondPush = {
        {.bundleName = "pre_auth_update_022",
         .preAuthorizationInfo = {{.permissionName = PERM_CAMERA, .userCancelable = true},
                                  {.permissionName = PERM_MICROPHONE, .userCancelable = true}}}
    };
    ASSERT_EQ(RET_SUCCESS, CallUpdatePreAuthorizationList(secondPush));

    EXPECT_EQ(PERMISSION_GRANTED,
        AccessTokenInfoManager::GetInstance().VerifyAccessToken(tokenId, PERM_MICROPHONE));
    EXPECT_EQ(PERMISSION_PRE_AUTHORIZED_CANCELABLE, GetStoredPermissionFlagByTokenId(tokenId, PERM_MICROPHONE));
    EXPECT_EQ(PERMISSION_GRANTED, GetDbGrantState(tokenId, PERM_MICROPHONE));
    (void)AccessTokenInfoManager::GetInstance().RemoveHapTokenInfo(tokenId);
}

/**
 * @tc.name: PreAuthorizationUpdate023
 * @tc.desc: a later push with a reduced permission set keeps the previously pushed permission
 *           granted in memory and in the database (grant-only semantics).
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(UpdatePreAuthorizationTest, PreAuthorizationUpdate023, TestSize.Level1)
{
    MockToken mock(g_selfShellTokenId, "accesstoken_service", false);
    mock.Grant(MANAGE_HAP_TOKENID);
    AccessTokenID tokenId = INVALID_TOKENID;
    ASSERT_NE(0, CreateTestHapToken("pre_auth_update_023", INST_INDEX,
        {{.permissionName = PERM_CAMERA, .grantStatus = PERMISSION_DENIED,
          .grantFlag = PERMISSION_DEFAULT_FLAG},
         {.permissionName = PERM_MICROPHONE, .grantStatus = PERMISSION_DENIED,
          .grantFlag = PERMISSION_DEFAULT_FLAG}}, tokenId));

    std::vector<BundlePreAuthorization> firstPush = {
        {.bundleName = "pre_auth_update_023",
         .preAuthorizationInfo = {{.permissionName = PERM_CAMERA, .userCancelable = true},
                                  {.permissionName = PERM_MICROPHONE, .userCancelable = true}}}
    };
    ASSERT_EQ(RET_SUCCESS, CallUpdatePreAuthorizationList(firstPush));

    // reduced set: MICROPHONE is no longer listed, CAMERA is pushed as non-cancelable
    std::vector<BundlePreAuthorization> secondPush = {
        {.bundleName = "pre_auth_update_023",
         .preAuthorizationInfo = {{.permissionName = PERM_CAMERA, .userCancelable = false}}}
    };
    ASSERT_EQ(RET_SUCCESS, CallUpdatePreAuthorizationList(secondPush));

    // the listed permission takes the new pushed flag
    EXPECT_EQ(PERMISSION_GRANTED,
        AccessTokenInfoManager::GetInstance().VerifyAccessToken(tokenId, PERM_CAMERA));
    EXPECT_EQ(PERMISSION_SYSTEM_FIXED, GetPermissionFlagByTokenId(tokenId, PERM_CAMERA));
    // the omitted permission keeps its pre-authorized state, in memory and in the database
    EXPECT_EQ(PERMISSION_GRANTED,
        AccessTokenInfoManager::GetInstance().VerifyAccessToken(tokenId, PERM_MICROPHONE));
    EXPECT_EQ(PERMISSION_PRE_AUTHORIZED_CANCELABLE, GetStoredPermissionFlagByTokenId(tokenId, PERM_MICROPHONE));
    EXPECT_EQ(PERMISSION_GRANTED, GetDbGrantState(tokenId, PERM_MICROPHONE));
    (void)AccessTokenInfoManager::GetInstance().RemoveHapTokenInfo(tokenId);
}

#ifdef SUPPORT_MANAGE_USER_POLICY
/**
 * @tc.name: PreAuthorizationUpdate024
 * @tc.desc: a user-policy restricted pre-authorized permission is not affected by the push;
 *           clearing the policy restores the pre-authorized state losslessly.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(UpdatePreAuthorizationTest, PreAuthorizationUpdate024, TestSize.Level1)
{
    MockToken mock(g_selfShellTokenId, "accesstoken_service", false);
    mock.Grant(MANAGE_HAP_TOKENID);
    AccessTokenID tokenId = INVALID_TOKENID;
    ASSERT_NE(0, CreateTestHapToken("pre_auth_update_024", INST_INDEX,
        {{.permissionName = PERM_CAMERA, .grantStatus = PERMISSION_DENIED,
          .grantFlag = PERMISSION_DEFAULT_FLAG}}, tokenId));

    std::vector<BundlePreAuthorization> preAuthList = {
        {.bundleName = "pre_auth_update_024",
         .preAuthorizationInfo = {{.permissionName = PERM_CAMERA, .userCancelable = true}}}
    };
    ASSERT_EQ(RET_SUCCESS, CallUpdatePreAuthorizationList(preAuthList));
    EXPECT_EQ(PERMISSION_GRANTED,
        AccessTokenInfoManager::GetInstance().VerifyAccessToken(tokenId, PERM_CAMERA));
    EXPECT_EQ(PERMISSION_PRE_AUTHORIZED_CANCELABLE, GetStoredPermissionFlagByTokenId(tokenId, PERM_CAMERA));

    {
        MockToken policyMock(g_selfShellTokenId, "accesstoken_service", false);
        policyMock.Grant(MANAGE_USER_POLICY);
        UserPermissionPolicyIdl policy;
        policy.permissionName = PERM_CAMERA;
        policy.userPolicyList = {{ .userId = USER_ID, .isRestricted = true }};
        policy.isPersist = true;
        ASSERT_EQ(RET_SUCCESS, atManagerService_->SetUserPolicy({policy}));
    }
    // the stored status keeps granted while the effective status turns denied by flag priority
    EXPECT_EQ(PERMISSION_DENIED,
        AccessTokenInfoManager::GetInstance().VerifyAccessToken(tokenId, PERM_CAMERA));
    EXPECT_NE(0U, GetPermissionFlagByTokenId(tokenId, PERM_CAMERA) & PERMISSION_RESTRICTED_BY_ADMIN);
    EXPECT_EQ(PERMISSION_GRANTED, GetDbGrantState(tokenId, PERM_CAMERA));

    // the push must not break the policy: still denied, restricted flag kept, db state unchanged
    ASSERT_EQ(RET_SUCCESS, CallUpdatePreAuthorizationList(preAuthList));
    EXPECT_EQ(PERMISSION_DENIED,
        AccessTokenInfoManager::GetInstance().VerifyAccessToken(tokenId, PERM_CAMERA));
    EXPECT_NE(0U, GetPermissionFlagByTokenId(tokenId, PERM_CAMERA) & PERMISSION_RESTRICTED_BY_ADMIN);
    EXPECT_EQ(PERMISSION_GRANTED, GetDbGrantState(tokenId, PERM_CAMERA));

    // clearing the policy restores the pre-authorized state losslessly
    {
        MockToken policyMock(g_selfShellTokenId, "accesstoken_service", false);
        policyMock.Grant(MANAGE_USER_POLICY);
        ASSERT_EQ(RET_SUCCESS, atManagerService_->ClearUserPolicy({PERM_CAMERA}));
    }
    EXPECT_EQ(PERMISSION_GRANTED,
        AccessTokenInfoManager::GetInstance().VerifyAccessToken(tokenId, PERM_CAMERA));
    EXPECT_EQ(PERMISSION_PRE_AUTHORIZED_CANCELABLE, GetStoredPermissionFlagByTokenId(tokenId, PERM_CAMERA));
    (void)AccessTokenInfoManager::GetInstance().RemoveHapTokenInfo(tokenId);
}

/**
 * @tc.name: PreAuthorizationUpdate025
 * @tc.desc: the first push under an active user policy lands on the base state; clearing
 *           the policy reveals the pushed state.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(UpdatePreAuthorizationTest, PreAuthorizationUpdate025, TestSize.Level1)
{
    MockToken mock(g_selfShellTokenId, "accesstoken_service", false);
    mock.Grant(MANAGE_HAP_TOKENID);
    AccessTokenID tokenId = INVALID_TOKENID;
    ASSERT_NE(0, CreateTestHapToken("pre_auth_update_025", INST_INDEX,
        {{.permissionName = PERM_CAMERA, .grantStatus = PERMISSION_DENIED,
          .grantFlag = PERMISSION_DEFAULT_FLAG}}, tokenId));

    // restrict CAMERA first, before any pre-authorization
    {
        MockToken policyMock(g_selfShellTokenId, "accesstoken_service", false);
        policyMock.Grant(MANAGE_USER_POLICY);
        UserPermissionPolicyIdl policy;
        policy.permissionName = PERM_CAMERA;
        policy.userPolicyList = {{ .userId = USER_ID, .isRestricted = true }};
        policy.isPersist = true;
        ASSERT_EQ(RET_SUCCESS, atManagerService_->SetUserPolicy({policy}));
    }
    EXPECT_EQ(PERMISSION_DENIED,
        AccessTokenInfoManager::GetInstance().VerifyAccessToken(tokenId, PERM_CAMERA));
    EXPECT_NE(0U, GetPermissionFlagByTokenId(tokenId, PERM_CAMERA) & PERMISSION_RESTRICTED_BY_ADMIN);

    // the db stores the grant while the effective status follows the restricted flag
    std::vector<BundlePreAuthorization> preAuthList = {
        {.bundleName = "pre_auth_update_025",
         .preAuthorizationInfo = {{.permissionName = PERM_CAMERA, .userCancelable = true}}}
    };
    ASSERT_EQ(RET_SUCCESS, CallUpdatePreAuthorizationList(preAuthList));
    EXPECT_EQ(PERMISSION_DENIED,
        AccessTokenInfoManager::GetInstance().VerifyAccessToken(tokenId, PERM_CAMERA));
    EXPECT_NE(0U, GetPermissionFlagByTokenId(tokenId, PERM_CAMERA) & PERMISSION_RESTRICTED_BY_ADMIN);
    EXPECT_EQ(PERMISSION_GRANTED, GetDbGrantState(tokenId, PERM_CAMERA));

    // clearing the policy reveals the pushed pre-authorized state
    {
        MockToken policyMock(g_selfShellTokenId, "accesstoken_service", false);
        policyMock.Grant(MANAGE_USER_POLICY);
        ASSERT_EQ(RET_SUCCESS, atManagerService_->ClearUserPolicy({PERM_CAMERA}));
    }
    EXPECT_EQ(PERMISSION_GRANTED,
        AccessTokenInfoManager::GetInstance().VerifyAccessToken(tokenId, PERM_CAMERA));
    EXPECT_EQ(PERMISSION_PRE_AUTHORIZED_CANCELABLE, GetStoredPermissionFlagByTokenId(tokenId, PERM_CAMERA));
    (void)AccessTokenInfoManager::GetInstance().RemoveHapTokenInfo(tokenId);
}

/**
 * @tc.name: PreAuthorizationUpdate026
 * @tc.desc: an admin-fixed permission is not downgraded by a cancelable pre-auth push:
 *           only a non-cancelable (SYSTEM_FIXED) push replaces the admin-fixed state.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(UpdatePreAuthorizationTest, PreAuthorizationUpdate026, TestSize.Level1)
{
    MockToken mock(g_selfShellTokenId, "accesstoken_service", false);
    mock.Grant(MANAGE_HAP_TOKENID);
    AccessTokenID tokenId = INVALID_TOKENID;
    ASSERT_NE(0, CreateTestHapToken("pre_auth_update_026", INST_INDEX,
        {{.permissionName = PERM_CAMERA, .grantStatus = PERMISSION_DENIED,
          .grantFlag = PERMISSION_DEFAULT_FLAG}}, tokenId));

    // edm grants the permission with the admin-fixed flag
    {
        MockToken edmMock(g_selfShellTokenId, "accesstoken_service", false);
        edmMock.Grant(MANAGE_EDM_POLICY);
        ASSERT_EQ(RET_SUCCESS, atManagerService_->SetPermissionStatusWithPolicy(
            tokenId, {PERM_CAMERA}, PERMISSION_GRANTED, PERMISSION_FIXED_BY_ADMIN_POLICY));
    }
    EXPECT_EQ(PERMISSION_GRANTED,
        AccessTokenInfoManager::GetInstance().VerifyAccessToken(tokenId, PERM_CAMERA));
    EXPECT_NE(0U, GetPermissionFlagByTokenId(tokenId, PERM_CAMERA) & PERMISSION_FIXED_BY_ADMIN_POLICY);

    // a cancelable pre-auth push must not downgrade the admin-fixed grant to user-cancelable
    std::vector<BundlePreAuthorization> preAuthList = {
        {.bundleName = "pre_auth_update_026",
         .preAuthorizationInfo = {{.permissionName = PERM_CAMERA, .userCancelable = true}}}
    };
    ASSERT_EQ(RET_SUCCESS, CallUpdatePreAuthorizationList(preAuthList));

    EXPECT_EQ(PERMISSION_GRANTED,
        AccessTokenInfoManager::GetInstance().VerifyAccessToken(tokenId, PERM_CAMERA));
    EXPECT_NE(0U, GetPermissionFlagByTokenId(tokenId, PERM_CAMERA) & PERMISSION_FIXED_BY_ADMIN_POLICY);
    // the stored (unstripped) flag must not carry the pre-auth marker on the admin-fixed state
    EXPECT_EQ(0U, GetStoredPermissionFlagByTokenId(tokenId, PERM_CAMERA) & PERMISSION_PRE_AUTHORIZED_CANCELABLE);
    (void)AccessTokenInfoManager::GetInstance().RemoveHapTokenInfo(tokenId);
}

/**
 * @tc.name: PreAuthorizationUpdate027
 * @tc.desc: the user cancel of a cancelable pre-authorization wins over later pushes: the
 *           permission stays denied and the pre-auth marker survives the user cancel.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(UpdatePreAuthorizationTest, PreAuthorizationUpdate027, TestSize.Level1)
{
    MockToken mock(g_selfShellTokenId, "accesstoken_service", false);
    mock.Grant(MANAGE_HAP_TOKENID);
    AccessTokenID tokenId = INVALID_TOKENID;
    ASSERT_NE(0, CreateTestHapToken("pre_auth_update_027", INST_INDEX,
        {{.permissionName = PERM_CAMERA, .grantStatus = PERMISSION_DENIED,
          .grantFlag = PERMISSION_DEFAULT_FLAG}}, tokenId));

    std::vector<BundlePreAuthorization> preAuthList = {
        {.bundleName = "pre_auth_update_027",
         .preAuthorizationInfo = {{.permissionName = PERM_CAMERA, .userCancelable = true}}}
    };
    ASSERT_EQ(RET_SUCCESS, CallUpdatePreAuthorizationList(preAuthList));
    EXPECT_EQ(PERMISSION_PRE_AUTHORIZED_CANCELABLE, GetStoredPermissionFlagByTokenId(tokenId, PERM_CAMERA));

    // the user cancels the cancelable pre-authorization
    ASSERT_EQ(RET_SUCCESS, atManagerService_->RevokePermission(
        tokenId, PERM_CAMERA, PERMISSION_USER_SET, USER_GRANTED_PERM, false));
    EXPECT_EQ(PERMISSION_DENIED,
        AccessTokenInfoManager::GetInstance().VerifyAccessToken(tokenId, PERM_CAMERA));
    // the marker survives the cancel; a later push does not resurrect it
    EXPECT_NE(0U, GetStoredPermissionFlagByTokenId(tokenId, PERM_CAMERA) & PERMISSION_PRE_AUTHORIZED_CANCELABLE);
    EXPECT_NE(0U, GetPermissionFlagByTokenId(tokenId, PERM_CAMERA) & PERMISSION_USER_SET);
    ASSERT_EQ(RET_SUCCESS, CallUpdatePreAuthorizationList(preAuthList));
    EXPECT_EQ(PERMISSION_DENIED,
        AccessTokenInfoManager::GetInstance().VerifyAccessToken(tokenId, PERM_CAMERA));
    (void)AccessTokenInfoManager::GetInstance().RemoveHapTokenInfo(tokenId);
}

/**
 * @tc.name: PreAuthorizationUpdate028
 * @tc.desc: the user cancel of a non-cancelable pre-authorization is rejected and the state
 *           keeps SYSTEM_FIXED.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(UpdatePreAuthorizationTest, PreAuthorizationUpdate028, TestSize.Level1)
{
    MockToken mock(g_selfShellTokenId, "accesstoken_service", false);
    mock.Grant(MANAGE_HAP_TOKENID);
    AccessTokenID tokenId = INVALID_TOKENID;
    ASSERT_NE(0, CreateTestHapToken("pre_auth_update_028", INST_INDEX,
        {{.permissionName = PERM_CAMERA, .grantStatus = PERMISSION_DENIED,
          .grantFlag = PERMISSION_DEFAULT_FLAG}}, tokenId));

    std::vector<BundlePreAuthorization> preAuthList = {
        {.bundleName = "pre_auth_update_028",
         .preAuthorizationInfo = {{.permissionName = PERM_CAMERA, .userCancelable = false}}}
    };
    ASSERT_EQ(RET_SUCCESS, CallUpdatePreAuthorizationList(preAuthList));
    EXPECT_EQ(PERMISSION_SYSTEM_FIXED, GetPermissionFlagByTokenId(tokenId, PERM_CAMERA));

    EXPECT_NE(RET_SUCCESS, atManagerService_->RevokePermission(
        tokenId, PERM_CAMERA, PERMISSION_USER_SET, USER_GRANTED_PERM, false));
    EXPECT_EQ(PERMISSION_GRANTED,
        AccessTokenInfoManager::GetInstance().VerifyAccessToken(tokenId, PERM_CAMERA));
    EXPECT_EQ(PERMISSION_SYSTEM_FIXED, GetPermissionFlagByTokenId(tokenId, PERM_CAMERA));
    (void)AccessTokenInfoManager::GetInstance().RemoveHapTokenInfo(tokenId);
}

/**
 * @tc.name: PreAuthorizationUpdate029
 * @tc.desc: an admin-cancelled permission takes the pushed non-cancelable pre-authorization
 *           (R1: SYSTEM_FIXED supersedes the admin cancel).
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(UpdatePreAuthorizationTest, PreAuthorizationUpdate029, TestSize.Level1)
{
    MockToken mock(g_selfShellTokenId, "accesstoken_service", false);
    mock.Grant(MANAGE_HAP_TOKENID);
    AccessTokenID tokenId = INVALID_TOKENID;
    ASSERT_NE(0, CreateTestHapToken("pre_auth_update_029", INST_INDEX,
        {{.permissionName = PERM_CAMERA, .grantStatus = PERMISSION_DENIED,
          .grantFlag = PERMISSION_DEFAULT_FLAG}}, tokenId));

    // the admin-cancel flag is only accepted on an admin-fixed permission: fix as denied first
    {
        MockToken edmMock(g_selfShellTokenId, "accesstoken_service", false);
        edmMock.Grant(MANAGE_EDM_POLICY);
        ASSERT_EQ(RET_SUCCESS, atManagerService_->SetPermissionStatusWithPolicy(
            tokenId, {PERM_CAMERA}, PERMISSION_DENIED, PERMISSION_FIXED_BY_ADMIN_POLICY));
        // edm then cancels the admin policy with the admin-cancel flag
        ASSERT_EQ(RET_SUCCESS, atManagerService_->SetPermissionStatusWithPolicy(
            tokenId, {PERM_CAMERA}, PERMISSION_DENIED, PERMISSION_ADMIN_POLICIES_CANCEL));
    }
    EXPECT_EQ(PERMISSION_DENIED,
        AccessTokenInfoManager::GetInstance().VerifyAccessToken(tokenId, PERM_CAMERA));

    std::vector<BundlePreAuthorization> preAuthList = {
        {.bundleName = "pre_auth_update_029",
         .preAuthorizationInfo = {{.permissionName = PERM_CAMERA, .userCancelable = false}}}
    };
    ASSERT_EQ(RET_SUCCESS, CallUpdatePreAuthorizationList(preAuthList));
    EXPECT_EQ(PERMISSION_GRANTED,
        AccessTokenInfoManager::GetInstance().VerifyAccessToken(tokenId, PERM_CAMERA));
    EXPECT_EQ(PERMISSION_SYSTEM_FIXED, GetPermissionFlagByTokenId(tokenId, PERM_CAMERA));
    (void)AccessTokenInfoManager::GetInstance().RemoveHapTokenInfo(tokenId);
}

/**
 * @tc.name: PreAuthorizationUpdate030
 * @tc.desc: a restricted default permission takes the pushed non-cancelable pre-authorization
 *           on the base state; clearing the policy reveals SYSTEM_FIXED.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(UpdatePreAuthorizationTest, PreAuthorizationUpdate030, TestSize.Level1)
{
    MockToken mock(g_selfShellTokenId, "accesstoken_service", false);
    mock.Grant(MANAGE_HAP_TOKENID);
    AccessTokenID tokenId = INVALID_TOKENID;
    ASSERT_NE(0, CreateTestHapToken("pre_auth_update_030", INST_INDEX,
        {{.permissionName = PERM_CAMERA, .grantStatus = PERMISSION_DENIED,
          .grantFlag = PERMISSION_DEFAULT_FLAG}}, tokenId));

    {
        MockToken policyMock(g_selfShellTokenId, "accesstoken_service", false);
        policyMock.Grant(MANAGE_USER_POLICY);
        UserPermissionPolicyIdl policy;
        policy.permissionName = PERM_CAMERA;
        policy.userPolicyList = {{ .userId = USER_ID, .isRestricted = true }};
        policy.isPersist = true;
        ASSERT_EQ(RET_SUCCESS, atManagerService_->SetUserPolicy({policy}));
    }
    std::vector<BundlePreAuthorization> preAuthList = {
        {.bundleName = "pre_auth_update_030",
         .preAuthorizationInfo = {{.permissionName = PERM_CAMERA, .userCancelable = false}}}
    };
    ASSERT_EQ(RET_SUCCESS, CallUpdatePreAuthorizationList(preAuthList));
    EXPECT_EQ(PERMISSION_DENIED,
        AccessTokenInfoManager::GetInstance().VerifyAccessToken(tokenId, PERM_CAMERA));
    EXPECT_NE(0U, GetPermissionFlagByTokenId(tokenId, PERM_CAMERA) & PERMISSION_RESTRICTED_BY_ADMIN);
    EXPECT_EQ(PERMISSION_GRANTED, GetDbGrantState(tokenId, PERM_CAMERA));

    {
        MockToken policyMock(g_selfShellTokenId, "accesstoken_service", false);
        policyMock.Grant(MANAGE_USER_POLICY);
        ASSERT_EQ(RET_SUCCESS, atManagerService_->ClearUserPolicy({PERM_CAMERA}));
    }
    EXPECT_EQ(PERMISSION_GRANTED,
        AccessTokenInfoManager::GetInstance().VerifyAccessToken(tokenId, PERM_CAMERA));
    EXPECT_EQ(PERMISSION_SYSTEM_FIXED, GetPermissionFlagByTokenId(tokenId, PERM_CAMERA));
    (void)AccessTokenInfoManager::GetInstance().RemoveHapTokenInfo(tokenId);
}

/**
 * @tc.name: PreAuthorizationUpdate031
 * @tc.desc: under an active user policy the pushed non-cancelable pre-authorization upgrades
 *           the pre-authorized base state; clearing the policy reveals SYSTEM_FIXED.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(UpdatePreAuthorizationTest, PreAuthorizationUpdate031, TestSize.Level1)
{
    MockToken mock(g_selfShellTokenId, "accesstoken_service", false);
    mock.Grant(MANAGE_HAP_TOKENID);
    AccessTokenID tokenId = INVALID_TOKENID;
    ASSERT_NE(0, CreateTestHapToken("pre_auth_update_031", INST_INDEX,
        {{.permissionName = PERM_CAMERA, .grantStatus = PERMISSION_DENIED,
          .grantFlag = PERMISSION_DEFAULT_FLAG}}, tokenId));

    std::vector<BundlePreAuthorization> cancelablePush = {
        {.bundleName = "pre_auth_update_031",
         .preAuthorizationInfo = {{.permissionName = PERM_CAMERA, .userCancelable = true}}}
    };
    ASSERT_EQ(RET_SUCCESS, CallUpdatePreAuthorizationList(cancelablePush));
    EXPECT_EQ(PERMISSION_PRE_AUTHORIZED_CANCELABLE, GetStoredPermissionFlagByTokenId(tokenId, PERM_CAMERA));

    {
        MockToken policyMock(g_selfShellTokenId, "accesstoken_service", false);
        policyMock.Grant(MANAGE_USER_POLICY);
        UserPermissionPolicyIdl policy;
        policy.permissionName = PERM_CAMERA;
        policy.userPolicyList = {{ .userId = USER_ID, .isRestricted = true }};
        policy.isPersist = true;
        ASSERT_EQ(RET_SUCCESS, atManagerService_->SetUserPolicy({policy}));
    }
    std::vector<BundlePreAuthorization> nonCancelablePush = {
        {.bundleName = "pre_auth_update_031",
         .preAuthorizationInfo = {{.permissionName = PERM_CAMERA, .userCancelable = false}}}
    };
    ASSERT_EQ(RET_SUCCESS, CallUpdatePreAuthorizationList(nonCancelablePush));
    EXPECT_EQ(PERMISSION_DENIED,
        AccessTokenInfoManager::GetInstance().VerifyAccessToken(tokenId, PERM_CAMERA));
    EXPECT_NE(0U, GetPermissionFlagByTokenId(tokenId, PERM_CAMERA) & PERMISSION_RESTRICTED_BY_ADMIN);

    {
        MockToken policyMock(g_selfShellTokenId, "accesstoken_service", false);
        policyMock.Grant(MANAGE_USER_POLICY);
        ASSERT_EQ(RET_SUCCESS, atManagerService_->ClearUserPolicy({PERM_CAMERA}));
    }
    EXPECT_EQ(PERMISSION_GRANTED,
        AccessTokenInfoManager::GetInstance().VerifyAccessToken(tokenId, PERM_CAMERA));
    EXPECT_EQ(PERMISSION_SYSTEM_FIXED, GetPermissionFlagByTokenId(tokenId, PERM_CAMERA));
    (void)AccessTokenInfoManager::GetInstance().RemoveHapTokenInfo(tokenId);
}
#endif
} // namespace AccessToken
} // namespace Security
} // namespace OHOS
