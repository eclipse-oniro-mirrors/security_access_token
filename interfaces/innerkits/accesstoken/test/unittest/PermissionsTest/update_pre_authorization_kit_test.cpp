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

#include <string>
#include <vector>

#include "access_token_error.h"
#include "accesstoken_kit.h"
#include "gtest/gtest.h"
#include "hap_token_info.h"
#include "mock_permission.h"
#include "test_common.h"
#include "token_setproc.h"

using namespace testing::ext;
using namespace OHOS;
using namespace OHOS::Security::AccessToken;

namespace {
constexpr int USER_ID = 100;
constexpr int INST_INDEX = 0;
constexpr int API_VERSION = 9;
constexpr size_t MAX_PRE_AUTHORIZATION_LIST_SIZE = 2048;
const std::string MANAGE_HAP_TOKENID = "ohos.permission.MANAGE_HAP_TOKENID";
const std::string MANAGE_EDM_POLICY = "ohos.permission.MANAGE_EDM_POLICY";
const std::string MANAGE_USER_POLICY = "ohos.permission.MANAGE_USER_POLICY";
// caller permission required by the server side of GetPermissionFlag
const std::string GET_SENSITIVE_PERMISSIONS = "ohos.permission.GET_SENSITIVE_PERMISSIONS";
// required by the RevokePermission server side from the mocked native caller
const std::string REVOKE_SENSITIVE_PERMISSIONS = "ohos.permission.REVOKE_SENSITIVE_PERMISSIONS";
// user_grant permissions for the merge semantics
const std::string PERM_CAMERA = "ohos.permission.CAMERA";
const std::string PERM_MICROPHONE = "ohos.permission.MICROPHONE";
// system_grant permission, pre-authorization must not touch it
const std::string PERM_INTERNET = "ohos.permission.INTERNET";
uint64_t g_selfShellTokenId = 0;

AccessTokenID AllocKitTestToken(const std::string& bundleName,
    const std::vector<PermissionStateFull>& permStateList, int32_t instIndex = INST_INDEX)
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
    HapPolicyParams hapPolicy = {
        .apl = APL_SYSTEM_BASIC,
        .domain = "test.domain",
        .permStateList = permStateList,
    };
    // AllocHapToken needs MANAGE_HAP_TOKENID from the caller; the identity lasts for this scope
    MockToken mock(g_selfShellTokenId, "accesstoken_service", false);
    mock.Grant(MANAGE_HAP_TOKENID);
    AccessTokenIDEx tokenIdEx = AccessTokenKit::AllocHapToken(hapInfo, hapPolicy);
    return tokenIdEx.tokenIdExStruct.tokenID;
}

PermissionStateFull BuildPermState(const std::string& permissionName, int grantStatus, int grantFlag)
{
    PermissionStateFull state = {
        .permissionName = permissionName,
        .isGeneral = true,
        .resDeviceID = {"local"},
        .grantStatus = {grantStatus},
        .grantFlags = {grantFlag},
    };
    return state;
}

int VerifyPermGranted(AccessTokenID tokenID, const std::string& permissionName)
{
    return AccessTokenKit::VerifyAccessToken(tokenID, permissionName, false);
}

uint32_t GetPermFlag(AccessTokenID tokenID, const std::string& permissionName)
{
    // GetPermissionFlag requires GET_SENSITIVE_PERMISSIONS from the caller
    MockToken mock(g_selfShellTokenId, "accesstoken_service", false);
    mock.Grant(GET_SENSITIVE_PERMISSIONS);
    uint32_t flag = 0;
    EXPECT_EQ(RET_SUCCESS, AccessTokenKit::GetPermissionFlag(tokenID, permissionName, flag));
    return flag;
}

uint32_t GetStoredPermFlag(AccessTokenID tokenID, const std::string& permissionName)
{
    MockToken mock(g_selfShellTokenId, "accesstoken_service", false);
    mock.Grant(GET_SENSITIVE_PERMISSIONS);
    std::vector<PermissionStateFull> reqPermList;
    if (AccessTokenKit::GetReqPermissions(tokenID, reqPermList, false) != RET_SUCCESS) {
        return 0;
    }
    for (const auto& perm : reqPermList) {
        if ((perm.permissionName == permissionName) && (!perm.grantFlags.empty())) {
            return static_cast<uint32_t>(perm.grantFlags[0]);
        }
    }
    return 0;
}
} // namespace

class UpdatePreAuthorizationKitTest : public testing::Test {
public:
    static void SetUpTestCase()
    {
        g_selfShellTokenId = GetSelfTokenID();
        TestCommon::SetTestEvironment(g_selfShellTokenId);
    }

    static void TearDownTestCase()
    {
        TestCommon::ResetTestEvironment();
    }

    void SetUp() {}
    void TearDown() {}
};

/**
 * @tc.name: UpdatePreAuthorizationListFuncTest001
 * @tc.desc: an un-operated user_grant permission takes the pushed cancelable pre-authorization.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(UpdatePreAuthorizationKitTest, UpdatePreAuthorizationListFuncTest001, TestSize.Level0)
{
    AccessTokenID tokenID = AllocKitTestToken("com.updatepreauth.func001",
        {BuildPermState(PERM_CAMERA, PermissionState::PERMISSION_DENIED, PERMISSION_DEFAULT_FLAG)});
    ASSERT_NE(INVALID_TOKENID, tokenID);

    MockToken mock(g_selfShellTokenId, "accesstoken_service", false);
    mock.Grant(MANAGE_HAP_TOKENID);
    std::vector<BundlePreAuthorization> preAuthList = {
        {.bundleName = "com.updatepreauth.func001",
         .preAuthorizationInfo = {{.permissionName = PERM_CAMERA, .userCancelable = true}}}
    };
    ASSERT_EQ(RET_SUCCESS, AccessTokenKit::UpdatePreAuthorizationList(preAuthList));

    EXPECT_EQ(PERMISSION_GRANTED, VerifyPermGranted(tokenID, PERM_CAMERA));
    EXPECT_EQ(PERMISSION_PRE_AUTHORIZED_CANCELABLE, GetStoredPermFlag(tokenID, PERM_CAMERA));
    EXPECT_EQ(RET_SUCCESS, TestCommon::DeleteTestHapToken(tokenID));
}

/**
 * @tc.name: UpdatePreAuthorizationListFuncTest002
 * @tc.desc: an un-operated user_grant permission takes the pushed non-cancelable pre-authorization.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(UpdatePreAuthorizationKitTest, UpdatePreAuthorizationListFuncTest002, TestSize.Level0)
{
    AccessTokenID tokenID = AllocKitTestToken("com.updatepreauth.func002",
        {BuildPermState(PERM_CAMERA, PermissionState::PERMISSION_DENIED, PERMISSION_DEFAULT_FLAG)});
    ASSERT_NE(INVALID_TOKENID, tokenID);

    MockToken mock(g_selfShellTokenId, "accesstoken_service", false);
    mock.Grant(MANAGE_HAP_TOKENID);
    std::vector<BundlePreAuthorization> preAuthList = {
        {.bundleName = "com.updatepreauth.func002",
         .preAuthorizationInfo = {{.permissionName = PERM_CAMERA, .userCancelable = false}}}
    };
    ASSERT_EQ(RET_SUCCESS, AccessTokenKit::UpdatePreAuthorizationList(preAuthList));

    EXPECT_EQ(PERMISSION_GRANTED, VerifyPermGranted(tokenID, PERM_CAMERA));
    EXPECT_EQ(PERMISSION_SYSTEM_FIXED, GetPermFlag(tokenID, PERM_CAMERA));
    EXPECT_EQ(RET_SUCCESS, TestCommon::DeleteTestHapToken(tokenID));
}

/**
 * @tc.name: UpdatePreAuthorizationListFuncTest003
 * @tc.desc: a permission the user already granted keeps its user-operated state.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(UpdatePreAuthorizationKitTest, UpdatePreAuthorizationListFuncTest003, TestSize.Level0)
{
    AccessTokenID tokenID = AllocKitTestToken("com.updatepreauth.func003",
        {BuildPermState(PERM_CAMERA, PermissionState::PERMISSION_GRANTED, PERMISSION_USER_FIXED)});
    ASSERT_NE(INVALID_TOKENID, tokenID);

    MockToken mock(g_selfShellTokenId, "accesstoken_service", false);
    mock.Grant(MANAGE_HAP_TOKENID);
    std::vector<BundlePreAuthorization> preAuthList = {
        {.bundleName = "com.updatepreauth.func003",
         .preAuthorizationInfo = {{.permissionName = PERM_CAMERA, .userCancelable = true}}}
    };
    ASSERT_EQ(RET_SUCCESS, AccessTokenKit::UpdatePreAuthorizationList(preAuthList));

    EXPECT_EQ(PERMISSION_GRANTED, VerifyPermGranted(tokenID, PERM_CAMERA));
    EXPECT_EQ(PERMISSION_USER_FIXED, GetPermFlag(tokenID, PERM_CAMERA));
    EXPECT_EQ(RET_SUCCESS, TestCommon::DeleteTestHapToken(tokenID));
}

/**
 * @tc.name: UpdatePreAuthorizationListFuncTest004
 * @tc.desc: a permission the user already denied keeps its user-operated state.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(UpdatePreAuthorizationKitTest, UpdatePreAuthorizationListFuncTest004, TestSize.Level0)
{
    AccessTokenID tokenID = AllocKitTestToken("com.updatepreauth.func004",
        {BuildPermState(PERM_CAMERA, PermissionState::PERMISSION_DENIED, PERMISSION_USER_FIXED)});
    ASSERT_NE(INVALID_TOKENID, tokenID);

    MockToken mock(g_selfShellTokenId, "accesstoken_service", false);
    mock.Grant(MANAGE_HAP_TOKENID);
    std::vector<BundlePreAuthorization> preAuthList = {
        {.bundleName = "com.updatepreauth.func004",
         .preAuthorizationInfo = {{.permissionName = PERM_CAMERA, .userCancelable = true}}}
    };
    ASSERT_EQ(RET_SUCCESS, AccessTokenKit::UpdatePreAuthorizationList(preAuthList));

    EXPECT_EQ(PERMISSION_DENIED, VerifyPermGranted(tokenID, PERM_CAMERA));
    EXPECT_EQ(PERMISSION_USER_FIXED, GetPermFlag(tokenID, PERM_CAMERA));
    EXPECT_EQ(RET_SUCCESS, TestCommon::DeleteTestHapToken(tokenID));
}

/**
 * @tc.name: UpdatePreAuthorizationListFuncTest005
 * @tc.desc: an un-operated pre-authorized (cancelable) state takes the pushed non-cancelable state.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(UpdatePreAuthorizationKitTest, UpdatePreAuthorizationListFuncTest005, TestSize.Level0)
{
    AccessTokenID tokenID = AllocKitTestToken("com.updatepreauth.func005",
        {BuildPermState(PERM_CAMERA, PermissionState::PERMISSION_GRANTED,
            PERMISSION_PRE_AUTHORIZED_CANCELABLE)});
    ASSERT_NE(INVALID_TOKENID, tokenID);

    MockToken mock(g_selfShellTokenId, "accesstoken_service", false);
    mock.Grant(MANAGE_HAP_TOKENID);
    std::vector<BundlePreAuthorization> preAuthList = {
        {.bundleName = "com.updatepreauth.func005",
         .preAuthorizationInfo = {{.permissionName = PERM_CAMERA, .userCancelable = false}}}
    };
    ASSERT_EQ(RET_SUCCESS, AccessTokenKit::UpdatePreAuthorizationList(preAuthList));

    EXPECT_EQ(PERMISSION_GRANTED, VerifyPermGranted(tokenID, PERM_CAMERA));
    EXPECT_EQ(PERMISSION_SYSTEM_FIXED, GetPermFlag(tokenID, PERM_CAMERA));
    EXPECT_EQ(RET_SUCCESS, TestCommon::DeleteTestHapToken(tokenID));
}

/**
 * @tc.name: UpdatePreAuthorizationListFuncTest006
 * @tc.desc: permissions not listed in the push keep their current state (grant-only semantics).
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(UpdatePreAuthorizationKitTest, UpdatePreAuthorizationListFuncTest006, TestSize.Level0)
{
    AccessTokenID tokenID = AllocKitTestToken("com.updatepreauth.func006",
        {BuildPermState(PERM_CAMERA, PermissionState::PERMISSION_DENIED, PERMISSION_DEFAULT_FLAG),
         BuildPermState(PERM_MICROPHONE, PermissionState::PERMISSION_DENIED, PERMISSION_DEFAULT_FLAG)});
    ASSERT_NE(INVALID_TOKENID, tokenID);

    MockToken mock(g_selfShellTokenId, "accesstoken_service", false);
    mock.Grant(MANAGE_HAP_TOKENID);
    // only CAMERA is listed; MICROPHONE stays untouched
    std::vector<BundlePreAuthorization> preAuthList = {
        {.bundleName = "com.updatepreauth.func006",
         .preAuthorizationInfo = {{.permissionName = PERM_CAMERA, .userCancelable = true}}}
    };
    ASSERT_EQ(RET_SUCCESS, AccessTokenKit::UpdatePreAuthorizationList(preAuthList));

    EXPECT_EQ(PERMISSION_GRANTED, VerifyPermGranted(tokenID, PERM_CAMERA));
    EXPECT_EQ(PERMISSION_DENIED, VerifyPermGranted(tokenID, PERM_MICROPHONE));
    EXPECT_EQ(PERMISSION_DEFAULT_FLAG, GetPermFlag(tokenID, PERM_MICROPHONE));
    EXPECT_EQ(RET_SUCCESS, TestCommon::DeleteTestHapToken(tokenID));
}

/**
 * @tc.name: UpdatePreAuthorizationListFuncTest007
 * @tc.desc: system_grant permissions are not affected by the push.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(UpdatePreAuthorizationKitTest, UpdatePreAuthorizationListFuncTest007, TestSize.Level0)
{
    AccessTokenID tokenID = AllocKitTestToken("com.updatepreauth.func007",
        {BuildPermState(PERM_INTERNET, PermissionState::PERMISSION_GRANTED, PERMISSION_SYSTEM_FIXED)});
    ASSERT_NE(INVALID_TOKENID, tokenID);

    MockToken mock(g_selfShellTokenId, "accesstoken_service", false);
    mock.Grant(MANAGE_HAP_TOKENID);
    std::vector<BundlePreAuthorization> preAuthList = {
        {.bundleName = "com.updatepreauth.func007",
         .preAuthorizationInfo = {{.permissionName = PERM_INTERNET, .userCancelable = true}}}
    };
    ASSERT_EQ(RET_SUCCESS, AccessTokenKit::UpdatePreAuthorizationList(preAuthList));

    EXPECT_EQ(PERMISSION_GRANTED, VerifyPermGranted(tokenID, PERM_INTERNET));
    EXPECT_EQ(PERMISSION_SYSTEM_FIXED, GetPermFlag(tokenID, PERM_INTERNET));
    EXPECT_EQ(RET_SUCCESS, TestCommon::DeleteTestHapToken(tokenID));
}

/**
 * @tc.name: UpdatePreAuthorizationListFuncTest008
 * @tc.desc: an admin-cancelled permission takes the pushed cancelable pre-authorization.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(UpdatePreAuthorizationKitTest, UpdatePreAuthorizationListFuncTest008, TestSize.Level0)
{
    AccessTokenID tokenID = AllocKitTestToken("com.updatepreauth.func008",
        {BuildPermState(PERM_CAMERA, PermissionState::PERMISSION_DENIED, PERMISSION_DEFAULT_FLAG)});
    ASSERT_NE(INVALID_TOKENID, tokenID);

    // the server only accepts ADMIN_POLICIES_CANCEL on an admin-fixed permission:
    // fix it as denied first, then cancel
    {
        MockToken edmMock(g_selfShellTokenId, "accesstoken_service", false);
        edmMock.Grant(MANAGE_EDM_POLICY);
        ASSERT_EQ(RET_SUCCESS, AccessTokenKit::SetPermissionStatusWithPolicy(
            tokenID, {PERM_CAMERA}, PERMISSION_DENIED, PERMISSION_FIXED_BY_ADMIN_POLICY));
        ASSERT_EQ(RET_SUCCESS, AccessTokenKit::SetPermissionStatusWithPolicy(
            tokenID, {PERM_CAMERA}, PERMISSION_DENIED, PERMISSION_ADMIN_POLICIES_CANCEL));
    }
    EXPECT_EQ(PERMISSION_DENIED, VerifyPermGranted(tokenID, PERM_CAMERA));
    EXPECT_NE(0U, GetPermFlag(tokenID, PERM_CAMERA) & PERMISSION_ADMIN_POLICIES_CANCEL);

    {
        MockToken pushMock(g_selfShellTokenId, "accesstoken_service", false);
        pushMock.Grant(MANAGE_HAP_TOKENID);
        std::vector<BundlePreAuthorization> preAuthList = {
            {.bundleName = "com.updatepreauth.func008",
             .preAuthorizationInfo = {{.permissionName = PERM_CAMERA, .userCancelable = true}}}
        };
        ASSERT_EQ(RET_SUCCESS, AccessTokenKit::UpdatePreAuthorizationList(preAuthList));
    }

    EXPECT_EQ(PERMISSION_GRANTED, VerifyPermGranted(tokenID, PERM_CAMERA));
    EXPECT_EQ(PERMISSION_PRE_AUTHORIZED_CANCELABLE, GetStoredPermFlag(tokenID, PERM_CAMERA));
    EXPECT_EQ(RET_SUCCESS, TestCommon::DeleteTestHapToken(tokenID));
}

/**
 * @tc.name: UpdatePreAuthorizationListFuncTest009
 * @tc.desc: an admin-fixed permission takes the pushed non-cancelable pre-authorization.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(UpdatePreAuthorizationKitTest, UpdatePreAuthorizationListFuncTest009, TestSize.Level0)
{
    AccessTokenID tokenID = AllocKitTestToken("com.updatepreauth.func009",
        {BuildPermState(PERM_CAMERA, PermissionState::PERMISSION_DENIED, PERMISSION_DEFAULT_FLAG)});
    ASSERT_NE(INVALID_TOKENID, tokenID);

    // edm grants the permission with the admin-fixed flag
    {
        MockToken edmMock(g_selfShellTokenId, "accesstoken_service", false);
        edmMock.Grant(MANAGE_EDM_POLICY);
        ASSERT_EQ(RET_SUCCESS, AccessTokenKit::SetPermissionStatusWithPolicy(
            tokenID, {PERM_CAMERA}, PERMISSION_GRANTED, PERMISSION_FIXED_BY_ADMIN_POLICY));
    }
    EXPECT_EQ(PERMISSION_GRANTED, VerifyPermGranted(tokenID, PERM_CAMERA));
    EXPECT_NE(0U, GetPermFlag(tokenID, PERM_CAMERA) & PERMISSION_FIXED_BY_ADMIN_POLICY);

    {
        MockToken pushMock(g_selfShellTokenId, "accesstoken_service", false);
        pushMock.Grant(MANAGE_HAP_TOKENID);
        std::vector<BundlePreAuthorization> preAuthList = {
            {.bundleName = "com.updatepreauth.func009",
             .preAuthorizationInfo = {{.permissionName = PERM_CAMERA, .userCancelable = false}}}
        };
        ASSERT_EQ(RET_SUCCESS, AccessTokenKit::UpdatePreAuthorizationList(preAuthList));
    }

    EXPECT_EQ(PERMISSION_GRANTED, VerifyPermGranted(tokenID, PERM_CAMERA));
    EXPECT_EQ(PERMISSION_SYSTEM_FIXED, GetPermFlag(tokenID, PERM_CAMERA));
    EXPECT_EQ(RET_SUCCESS, TestCommon::DeleteTestHapToken(tokenID));
}

/**
 * @tc.name: UpdatePreAuthorizationListFuncTest010
 * @tc.desc: all active tokens of the bundle (multiple instances) are refreshed.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(UpdatePreAuthorizationKitTest, UpdatePreAuthorizationListFuncTest010, TestSize.Level0)
{
    std::vector<PermissionStateFull> permStateList = {
        BuildPermState(PERM_CAMERA, PermissionState::PERMISSION_DENIED, PERMISSION_DEFAULT_FLAG)};
    AccessTokenID tokenID0 = AllocKitTestToken("com.updatepreauth.func010", permStateList, 0);
    AccessTokenID tokenID1 = AllocKitTestToken("com.updatepreauth.func010", permStateList, 1);
    ASSERT_NE(INVALID_TOKENID, tokenID0);
    ASSERT_NE(INVALID_TOKENID, tokenID1);

    MockToken mock(g_selfShellTokenId, "accesstoken_service", false);
    mock.Grant(MANAGE_HAP_TOKENID);
    std::vector<BundlePreAuthorization> preAuthList = {
        {.bundleName = "com.updatepreauth.func010",
         .preAuthorizationInfo = {{.permissionName = PERM_CAMERA, .userCancelable = true}}}
    };
    ASSERT_EQ(RET_SUCCESS, AccessTokenKit::UpdatePreAuthorizationList(preAuthList));

    EXPECT_EQ(PERMISSION_GRANTED, VerifyPermGranted(tokenID0, PERM_CAMERA));
    EXPECT_EQ(PERMISSION_GRANTED, VerifyPermGranted(tokenID1, PERM_CAMERA));
    EXPECT_EQ(PERMISSION_PRE_AUTHORIZED_CANCELABLE, GetStoredPermFlag(tokenID0, PERM_CAMERA));
    EXPECT_EQ(PERMISSION_PRE_AUTHORIZED_CANCELABLE, GetStoredPermFlag(tokenID1, PERM_CAMERA));
    EXPECT_EQ(RET_SUCCESS, TestCommon::DeleteTestHapToken(tokenID0));
    EXPECT_EQ(RET_SUCCESS, TestCommon::DeleteTestHapToken(tokenID1));
}

/**
 * @tc.name: UpdatePreAuthorizationListFuncTest011
 * @tc.desc: a later push with an enlarged permission set grants the newly listed permission.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(UpdatePreAuthorizationKitTest, UpdatePreAuthorizationListFuncTest011, TestSize.Level0)
{
    AccessTokenID tokenID = AllocKitTestToken("com.updatepreauth.func011",
        {BuildPermState(PERM_CAMERA, PermissionState::PERMISSION_DENIED, PERMISSION_DEFAULT_FLAG),
         BuildPermState(PERM_MICROPHONE, PermissionState::PERMISSION_DENIED, PERMISSION_DEFAULT_FLAG)});
    ASSERT_NE(INVALID_TOKENID, tokenID);

    MockToken mock(g_selfShellTokenId, "accesstoken_service", false);
    mock.Grant(MANAGE_HAP_TOKENID);
    std::vector<BundlePreAuthorization> firstPush = {
        {.bundleName = "com.updatepreauth.func011",
         .preAuthorizationInfo = {{.permissionName = PERM_CAMERA, .userCancelable = true}}}
    };
    ASSERT_EQ(RET_SUCCESS, AccessTokenKit::UpdatePreAuthorizationList(firstPush));
    EXPECT_EQ(PERMISSION_GRANTED, VerifyPermGranted(tokenID, PERM_CAMERA));
    EXPECT_EQ(PERMISSION_DENIED, VerifyPermGranted(tokenID, PERM_MICROPHONE));

    // enlarged set: MICROPHONE newly listed, CAMERA keeps its pushed state
    std::vector<BundlePreAuthorization> secondPush = {
        {.bundleName = "com.updatepreauth.func011",
         .preAuthorizationInfo = {{.permissionName = PERM_CAMERA, .userCancelable = true},
                                  {.permissionName = PERM_MICROPHONE, .userCancelable = true}}}
    };
    ASSERT_EQ(RET_SUCCESS, AccessTokenKit::UpdatePreAuthorizationList(secondPush));

    EXPECT_EQ(PERMISSION_GRANTED, VerifyPermGranted(tokenID, PERM_CAMERA));
    EXPECT_EQ(PERMISSION_PRE_AUTHORIZED_CANCELABLE, GetStoredPermFlag(tokenID, PERM_CAMERA));
    EXPECT_EQ(PERMISSION_GRANTED, VerifyPermGranted(tokenID, PERM_MICROPHONE));
    EXPECT_EQ(PERMISSION_PRE_AUTHORIZED_CANCELABLE, GetStoredPermFlag(tokenID, PERM_MICROPHONE));
    EXPECT_EQ(RET_SUCCESS, TestCommon::DeleteTestHapToken(tokenID));
}

/**
 * @tc.name: UpdatePreAuthorizationListFuncTest012
 * @tc.desc: a later push with a reduced permission set does not revoke previously pushed
 *           permissions (grant-only semantics).
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(UpdatePreAuthorizationKitTest, UpdatePreAuthorizationListFuncTest012, TestSize.Level0)
{
    AccessTokenID tokenID = AllocKitTestToken("com.updatepreauth.func012",
        {BuildPermState(PERM_CAMERA, PermissionState::PERMISSION_DENIED, PERMISSION_DEFAULT_FLAG),
         BuildPermState(PERM_MICROPHONE, PermissionState::PERMISSION_DENIED, PERMISSION_DEFAULT_FLAG)});
    ASSERT_NE(INVALID_TOKENID, tokenID);

    MockToken mock(g_selfShellTokenId, "accesstoken_service", false);
    mock.Grant(MANAGE_HAP_TOKENID);
    std::vector<BundlePreAuthorization> firstPush = {
        {.bundleName = "com.updatepreauth.func012",
         .preAuthorizationInfo = {{.permissionName = PERM_CAMERA, .userCancelable = true},
                                  {.permissionName = PERM_MICROPHONE, .userCancelable = true}}}
    };
    ASSERT_EQ(RET_SUCCESS, AccessTokenKit::UpdatePreAuthorizationList(firstPush));
    EXPECT_EQ(PERMISSION_GRANTED, VerifyPermGranted(tokenID, PERM_MICROPHONE));

    // reduced set: MICROPHONE is no longer listed, CAMERA is pushed as non-cancelable
    std::vector<BundlePreAuthorization> secondPush = {
        {.bundleName = "com.updatepreauth.func012",
         .preAuthorizationInfo = {{.permissionName = PERM_CAMERA, .userCancelable = false}}}
    };
    ASSERT_EQ(RET_SUCCESS, AccessTokenKit::UpdatePreAuthorizationList(secondPush));

    // the listed permission takes the new pushed flag; the omitted one keeps its state
    EXPECT_EQ(PERMISSION_GRANTED, VerifyPermGranted(tokenID, PERM_CAMERA));
    EXPECT_EQ(PERMISSION_SYSTEM_FIXED, GetPermFlag(tokenID, PERM_CAMERA));
    EXPECT_EQ(PERMISSION_GRANTED, VerifyPermGranted(tokenID, PERM_MICROPHONE));
    EXPECT_EQ(PERMISSION_PRE_AUTHORIZED_CANCELABLE, GetStoredPermFlag(tokenID, PERM_MICROPHONE));
    EXPECT_EQ(RET_SUCCESS, TestCommon::DeleteTestHapToken(tokenID));
}

/**
 * @tc.name: UpdatePreAuthorizationListFuncTest013
 * @tc.desc: one batch push handles per-bundle set growth and shrink independently.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(UpdatePreAuthorizationKitTest, UpdatePreAuthorizationListFuncTest013, TestSize.Level0)
{
    std::vector<PermissionStateFull> permStateList = {
        BuildPermState(PERM_CAMERA, PermissionState::PERMISSION_DENIED, PERMISSION_DEFAULT_FLAG),
        BuildPermState(PERM_MICROPHONE, PermissionState::PERMISSION_DENIED, PERMISSION_DEFAULT_FLAG)};
    AccessTokenID tokenA = AllocKitTestToken("com.updatepreauth.func013a", permStateList);
    AccessTokenID tokenB = AllocKitTestToken("com.updatepreauth.func013b", permStateList);
    ASSERT_NE(INVALID_TOKENID, tokenA);
    ASSERT_NE(INVALID_TOKENID, tokenB);

    MockToken mock(g_selfShellTokenId, "accesstoken_service", false);
    mock.Grant(MANAGE_HAP_TOKENID);
    std::vector<BundlePreAuthorization> firstPush = {
        {.bundleName = "com.updatepreauth.func013a",
         .preAuthorizationInfo = {{.permissionName = PERM_CAMERA, .userCancelable = true}}},
        {.bundleName = "com.updatepreauth.func013b",
         .preAuthorizationInfo = {{.permissionName = PERM_CAMERA, .userCancelable = true},
                                  {.permissionName = PERM_MICROPHONE, .userCancelable = true}}}
    };
    ASSERT_EQ(RET_SUCCESS, AccessTokenKit::UpdatePreAuthorizationList(firstPush));

    // one batch: bundle A grows (adds MICROPHONE), bundle B shrinks (drops MICROPHONE)
    std::vector<BundlePreAuthorization> secondPush = {
        {.bundleName = "com.updatepreauth.func013a",
         .preAuthorizationInfo = {{.permissionName = PERM_CAMERA, .userCancelable = true},
                                  {.permissionName = PERM_MICROPHONE, .userCancelable = true}}},
        {.bundleName = "com.updatepreauth.func013b",
         .preAuthorizationInfo = {{.permissionName = PERM_CAMERA, .userCancelable = true}}}
    };
    ASSERT_EQ(RET_SUCCESS, AccessTokenKit::UpdatePreAuthorizationList(secondPush));

    // bundle A: the newly listed MICROPHONE is granted
    EXPECT_EQ(PERMISSION_GRANTED, VerifyPermGranted(tokenA, PERM_MICROPHONE));
    EXPECT_EQ(PERMISSION_PRE_AUTHORIZED_CANCELABLE, GetStoredPermFlag(tokenA, PERM_MICROPHONE));
    // bundle B: the omitted MICROPHONE keeps its previously pushed state (grant-only)
    EXPECT_EQ(PERMISSION_GRANTED, VerifyPermGranted(tokenB, PERM_MICROPHONE));
    EXPECT_EQ(PERMISSION_PRE_AUTHORIZED_CANCELABLE, GetStoredPermFlag(tokenB, PERM_MICROPHONE));
    EXPECT_EQ(RET_SUCCESS, TestCommon::DeleteTestHapToken(tokenA));
    EXPECT_EQ(RET_SUCCESS, TestCommon::DeleteTestHapToken(tokenB));
}

/**
 * @tc.name: UpdatePreAuthorizationListFuncTest014
 * @tc.desc: a user-policy restricted pre-authorized permission is not affected by the push;
 *           clearing the policy restores the state losslessly.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(UpdatePreAuthorizationKitTest, UpdatePreAuthorizationListFuncTest014, TestSize.Level0)
{
    AccessTokenID tokenID = AllocKitTestToken("com.updatepreauth.func014",
        {BuildPermState(PERM_CAMERA, PermissionState::PERMISSION_DENIED, PERMISSION_DEFAULT_FLAG)});
    ASSERT_NE(INVALID_TOKENID, tokenID);

    MockToken mock(g_selfShellTokenId, "accesstoken_service", false);
    mock.Grant(MANAGE_HAP_TOKENID);
    std::vector<BundlePreAuthorization> preAuthList = {
        {.bundleName = "com.updatepreauth.func014",
         .preAuthorizationInfo = {{.permissionName = PERM_CAMERA, .userCancelable = true}}}
    };
    ASSERT_EQ(RET_SUCCESS, AccessTokenKit::UpdatePreAuthorizationList(preAuthList));
    EXPECT_EQ(PERMISSION_GRANTED, VerifyPermGranted(tokenID, PERM_CAMERA));
    EXPECT_EQ(PERMISSION_PRE_AUTHORIZED_CANCELABLE, GetStoredPermFlag(tokenID, PERM_CAMERA));

    // restrict CAMERA: stored granted, effective denied by flag priority
    {
        MockToken policyMock(g_selfShellTokenId, "accesstoken_service", false);
        policyMock.Grant(MANAGE_USER_POLICY);
        UserPermissionPolicy policy;
        policy.permissionName = PERM_CAMERA;
        policy.userPolicyList = {{.userId = USER_ID, .isRestricted = true}};
        policy.isPersist = true;
        ASSERT_EQ(RET_SUCCESS, AccessTokenKit::SetUserPolicy({policy}));
    }
    EXPECT_EQ(PERMISSION_DENIED, VerifyPermGranted(tokenID, PERM_CAMERA));
    EXPECT_NE(0U, GetPermFlag(tokenID, PERM_CAMERA) & PERMISSION_RESTRICTED_BY_ADMIN);

    // the push must not break the policy: still denied, restricted flag kept
    ASSERT_EQ(RET_SUCCESS, AccessTokenKit::UpdatePreAuthorizationList(preAuthList));
    EXPECT_EQ(PERMISSION_DENIED, VerifyPermGranted(tokenID, PERM_CAMERA));
    EXPECT_NE(0U, GetPermFlag(tokenID, PERM_CAMERA) & PERMISSION_RESTRICTED_BY_ADMIN);

    // clearing the policy restores the pre-authorized state losslessly
    {
        MockToken policyMock(g_selfShellTokenId, "accesstoken_service", false);
        policyMock.Grant(MANAGE_USER_POLICY);
        ASSERT_EQ(RET_SUCCESS, AccessTokenKit::ClearUserPolicy({PERM_CAMERA}));
    }
    EXPECT_EQ(PERMISSION_GRANTED, VerifyPermGranted(tokenID, PERM_CAMERA));
    EXPECT_EQ(PERMISSION_PRE_AUTHORIZED_CANCELABLE, GetStoredPermFlag(tokenID, PERM_CAMERA));
    EXPECT_EQ(RET_SUCCESS, TestCommon::DeleteTestHapToken(tokenID));
}

/**
 * @tc.name: UpdatePreAuthorizationListFuncTest015
 * @tc.desc: the first push under an active user policy lands on the base state; clearing
 *           the policy reveals the pushed state.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(UpdatePreAuthorizationKitTest, UpdatePreAuthorizationListFuncTest015, TestSize.Level0)
{
    AccessTokenID tokenID = AllocKitTestToken("com.updatepreauth.func015",
        {BuildPermState(PERM_CAMERA, PermissionState::PERMISSION_DENIED, PERMISSION_DEFAULT_FLAG)});
    ASSERT_NE(INVALID_TOKENID, tokenID);

    // restrict CAMERA first, before any pre-authorization
    {
        MockToken policyMock(g_selfShellTokenId, "accesstoken_service", false);
        policyMock.Grant(MANAGE_USER_POLICY);
        UserPermissionPolicy policy;
        policy.permissionName = PERM_CAMERA;
        policy.userPolicyList = {{.userId = USER_ID, .isRestricted = true}};
        policy.isPersist = true;
        ASSERT_EQ(RET_SUCCESS, AccessTokenKit::SetUserPolicy({policy}));
    }
    EXPECT_EQ(PERMISSION_DENIED, VerifyPermGranted(tokenID, PERM_CAMERA));
    EXPECT_NE(0U, GetPermFlag(tokenID, PERM_CAMERA) & PERMISSION_RESTRICTED_BY_ADMIN);

    // the push lands on the base state; the effective status follows the restricted flag
    MockToken mock(g_selfShellTokenId, "accesstoken_service", false);
    mock.Grant(MANAGE_HAP_TOKENID);
    std::vector<BundlePreAuthorization> preAuthList = {
        {.bundleName = "com.updatepreauth.func015",
         .preAuthorizationInfo = {{.permissionName = PERM_CAMERA, .userCancelable = true}}}
    };
    ASSERT_EQ(RET_SUCCESS, AccessTokenKit::UpdatePreAuthorizationList(preAuthList));
    EXPECT_EQ(PERMISSION_DENIED, VerifyPermGranted(tokenID, PERM_CAMERA));
    EXPECT_NE(0U, GetPermFlag(tokenID, PERM_CAMERA) & PERMISSION_RESTRICTED_BY_ADMIN);

    // clearing the policy reveals the pushed pre-authorized state
    {
        MockToken policyMock(g_selfShellTokenId, "accesstoken_service", false);
        policyMock.Grant(MANAGE_USER_POLICY);
        ASSERT_EQ(RET_SUCCESS, AccessTokenKit::ClearUserPolicy({PERM_CAMERA}));
    }
    EXPECT_EQ(PERMISSION_GRANTED, VerifyPermGranted(tokenID, PERM_CAMERA));
    EXPECT_EQ(PERMISSION_PRE_AUTHORIZED_CANCELABLE, GetStoredPermFlag(tokenID, PERM_CAMERA));
    EXPECT_EQ(RET_SUCCESS, TestCommon::DeleteTestHapToken(tokenID));
}

/**
 * @tc.name: UpdatePreAuthorizationListFuncTest016
 * @tc.desc: an admin-fixed permission is not downgraded by a cancelable pre-auth push:
 *           only a non-cancelable (SYSTEM_FIXED) push replaces the admin-fixed state.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(UpdatePreAuthorizationKitTest, UpdatePreAuthorizationListFuncTest016, TestSize.Level0)
{
    AccessTokenID tokenID = AllocKitTestToken("com.updatepreauth.func016",
        {BuildPermState(PERM_CAMERA, PermissionState::PERMISSION_DENIED, PERMISSION_DEFAULT_FLAG)});
    ASSERT_NE(INVALID_TOKENID, tokenID);

    // edm grants the permission with the admin-fixed flag
    {
        MockToken edmMock(g_selfShellTokenId, "accesstoken_service", false);
        edmMock.Grant(MANAGE_EDM_POLICY);
        ASSERT_EQ(RET_SUCCESS, AccessTokenKit::SetPermissionStatusWithPolicy(
            tokenID, {PERM_CAMERA}, PERMISSION_GRANTED, PERMISSION_FIXED_BY_ADMIN_POLICY));
    }
    EXPECT_EQ(PERMISSION_GRANTED, VerifyPermGranted(tokenID, PERM_CAMERA));
    EXPECT_NE(0U, GetPermFlag(tokenID, PERM_CAMERA) & PERMISSION_FIXED_BY_ADMIN_POLICY);

    // a cancelable pre-auth push must not downgrade the admin-fixed grant to user-cancelable
    MockToken mock(g_selfShellTokenId, "accesstoken_service", false);
    mock.Grant(MANAGE_HAP_TOKENID);
    std::vector<BundlePreAuthorization> preAuthList = {
        {.bundleName = "com.updatepreauth.func016",
         .preAuthorizationInfo = {{.permissionName = PERM_CAMERA, .userCancelable = true}}}
    };
    ASSERT_EQ(RET_SUCCESS, AccessTokenKit::UpdatePreAuthorizationList(preAuthList));

    EXPECT_EQ(PERMISSION_GRANTED, VerifyPermGranted(tokenID, PERM_CAMERA));
    EXPECT_NE(0U, GetPermFlag(tokenID, PERM_CAMERA) & PERMISSION_FIXED_BY_ADMIN_POLICY);
    // the stored (unstripped) flag must not carry the pre-auth marker on the admin-fixed state
    EXPECT_EQ(0U, GetStoredPermFlag(tokenID, PERM_CAMERA) & PERMISSION_PRE_AUTHORIZED_CANCELABLE);
    EXPECT_EQ(RET_SUCCESS, TestCommon::DeleteTestHapToken(tokenID));
}

/**
 * @tc.name: UpdatePreAuthorizationListFuncTest017
 * @tc.desc: the user cancel of a cancelable pre-authorization wins over later pushes.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(UpdatePreAuthorizationKitTest, UpdatePreAuthorizationListFuncTest017, TestSize.Level0)
{
    AccessTokenID tokenID = AllocKitTestToken("com.updatepreauth.func017",
        {BuildPermState(PERM_CAMERA, PermissionState::PERMISSION_DENIED, PERMISSION_DEFAULT_FLAG)});
    ASSERT_NE(INVALID_TOKENID, tokenID);

    MockToken mock(g_selfShellTokenId, "accesstoken_service", false);
    mock.Grant(MANAGE_HAP_TOKENID);
    mock.Grant(REVOKE_SENSITIVE_PERMISSIONS);
    std::vector<BundlePreAuthorization> preAuthList = {
        {.bundleName = "com.updatepreauth.func017",
         .preAuthorizationInfo = {{.permissionName = PERM_CAMERA, .userCancelable = true}}}
    };
    ASSERT_EQ(RET_SUCCESS, AccessTokenKit::UpdatePreAuthorizationList(preAuthList));
    EXPECT_EQ(PERMISSION_GRANTED, VerifyPermGranted(tokenID, PERM_CAMERA));
    EXPECT_EQ(PERMISSION_PRE_AUTHORIZED_CANCELABLE, GetStoredPermFlag(tokenID, PERM_CAMERA));

    // the user cancels the cancelable pre-authorization
    ASSERT_EQ(RET_SUCCESS, AccessTokenKit::RevokePermission(tokenID, PERM_CAMERA,
        PERMISSION_USER_SET, USER_GRANTED_PERM, false));
    EXPECT_EQ(PERMISSION_DENIED, VerifyPermGranted(tokenID, PERM_CAMERA));
    // the marker survives the cancel (the app-reset restore relies on it)
    EXPECT_NE(0U, GetStoredPermFlag(tokenID, PERM_CAMERA) & PERMISSION_PRE_AUTHORIZED_CANCELABLE);
    EXPECT_NE(0U, GetPermFlag(tokenID, PERM_CAMERA) & PERMISSION_USER_SET);

    // a later push does not resurrect a permission the user explicitly canceled
    ASSERT_EQ(RET_SUCCESS, AccessTokenKit::UpdatePreAuthorizationList(preAuthList));
    EXPECT_EQ(PERMISSION_DENIED, VerifyPermGranted(tokenID, PERM_CAMERA));
    EXPECT_EQ(RET_SUCCESS, TestCommon::DeleteTestHapToken(tokenID));
}

/**
 * @tc.name: UpdatePreAuthorizationListFuncTest018
 * @tc.desc: the user cancel of a non-cancelable pre-authorization is rejected and the state
 *           keeps SYSTEM_FIXED.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(UpdatePreAuthorizationKitTest, UpdatePreAuthorizationListFuncTest018, TestSize.Level0)
{
    AccessTokenID tokenID = AllocKitTestToken("com.updatepreauth.func018",
        {BuildPermState(PERM_CAMERA, PermissionState::PERMISSION_DENIED, PERMISSION_DEFAULT_FLAG)});
    ASSERT_NE(INVALID_TOKENID, tokenID);

    MockToken mock(g_selfShellTokenId, "accesstoken_service", false);
    mock.Grant(MANAGE_HAP_TOKENID);
    mock.Grant(REVOKE_SENSITIVE_PERMISSIONS);
    std::vector<BundlePreAuthorization> preAuthList = {
        {.bundleName = "com.updatepreauth.func018",
         .preAuthorizationInfo = {{.permissionName = PERM_CAMERA, .userCancelable = false}}}
    };
    ASSERT_EQ(RET_SUCCESS, AccessTokenKit::UpdatePreAuthorizationList(preAuthList));
    EXPECT_EQ(PERMISSION_GRANTED, VerifyPermGranted(tokenID, PERM_CAMERA));
    EXPECT_EQ(PERMISSION_SYSTEM_FIXED, GetPermFlag(tokenID, PERM_CAMERA));

    // the user cancel of a non-cancelable pre-authorization is rejected
    EXPECT_NE(RET_SUCCESS, AccessTokenKit::RevokePermission(tokenID, PERM_CAMERA,
        PERMISSION_USER_SET, USER_GRANTED_PERM, false));
    EXPECT_EQ(PERMISSION_GRANTED, VerifyPermGranted(tokenID, PERM_CAMERA));
    EXPECT_EQ(PERMISSION_SYSTEM_FIXED, GetPermFlag(tokenID, PERM_CAMERA));
    EXPECT_EQ(RET_SUCCESS, TestCommon::DeleteTestHapToken(tokenID));
}

/**
 * @tc.name: UpdatePreAuthorizationListFuncTest019
 * @tc.desc: an admin-cancelled permission takes the pushed non-cancelable pre-authorization
 *           (R1: SYSTEM_FIXED supersedes the admin cancel).
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(UpdatePreAuthorizationKitTest, UpdatePreAuthorizationListFuncTest019, TestSize.Level0)
{
    AccessTokenID tokenID = AllocKitTestToken("com.updatepreauth.func019",
        {BuildPermState(PERM_CAMERA, PermissionState::PERMISSION_DENIED, PERMISSION_DEFAULT_FLAG)});
    ASSERT_NE(INVALID_TOKENID, tokenID);

    // the admin-cancel flag is only accepted on an admin-fixed permission: fix as denied first
    {
        MockToken edmMock(g_selfShellTokenId, "accesstoken_service", false);
        edmMock.Grant(MANAGE_EDM_POLICY);
        ASSERT_EQ(RET_SUCCESS, AccessTokenKit::SetPermissionStatusWithPolicy(
            tokenID, {PERM_CAMERA}, PERMISSION_DENIED, PERMISSION_FIXED_BY_ADMIN_POLICY));
        // edm then cancels the admin policy with the admin-cancel flag
        ASSERT_EQ(RET_SUCCESS, AccessTokenKit::SetPermissionStatusWithPolicy(
            tokenID, {PERM_CAMERA}, PERMISSION_DENIED, PERMISSION_ADMIN_POLICIES_CANCEL));
    }
    EXPECT_EQ(PERMISSION_DENIED, VerifyPermGranted(tokenID, PERM_CAMERA));
    EXPECT_NE(0U, GetPermFlag(tokenID, PERM_CAMERA) & PERMISSION_ADMIN_POLICIES_CANCEL);

    MockToken mock(g_selfShellTokenId, "accesstoken_service", false);
    mock.Grant(MANAGE_HAP_TOKENID);
    std::vector<BundlePreAuthorization> preAuthList = {
        {.bundleName = "com.updatepreauth.func019",
         .preAuthorizationInfo = {{.permissionName = PERM_CAMERA, .userCancelable = false}}}
    };
    ASSERT_EQ(RET_SUCCESS, AccessTokenKit::UpdatePreAuthorizationList(preAuthList));
    EXPECT_EQ(PERMISSION_GRANTED, VerifyPermGranted(tokenID, PERM_CAMERA));
    EXPECT_EQ(PERMISSION_SYSTEM_FIXED, GetPermFlag(tokenID, PERM_CAMERA));
    EXPECT_EQ(RET_SUCCESS, TestCommon::DeleteTestHapToken(tokenID));
}

/**
 * @tc.name: UpdatePreAuthorizationListFuncTest020
 * @tc.desc: a restricted default permission takes the pushed non-cancelable pre-authorization
 *           on the base state; clearing the policy reveals SYSTEM_FIXED.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(UpdatePreAuthorizationKitTest, UpdatePreAuthorizationListFuncTest020, TestSize.Level0)
{
    AccessTokenID tokenID = AllocKitTestToken("com.updatepreauth.func020",
        {BuildPermState(PERM_CAMERA, PermissionState::PERMISSION_DENIED, PERMISSION_DEFAULT_FLAG)});
    ASSERT_NE(INVALID_TOKENID, tokenID);

    MockToken mock(g_selfShellTokenId, "accesstoken_service", false);
    mock.Grant(MANAGE_HAP_TOKENID);
    std::vector<BundlePreAuthorization> preAuthList = {
        {.bundleName = "com.updatepreauth.func020",
         .preAuthorizationInfo = {{.permissionName = PERM_CAMERA, .userCancelable = false}}}
    };

    {
        MockToken policyMock(g_selfShellTokenId, "accesstoken_service", false);
        policyMock.Grant(MANAGE_USER_POLICY);
        UserPermissionPolicy policy;
        policy.permissionName = PERM_CAMERA;
        policy.userPolicyList = {{.userId = USER_ID, .isRestricted = true}};
        policy.isPersist = true;
        ASSERT_EQ(RET_SUCCESS, AccessTokenKit::SetUserPolicy({policy}));
    }
    ASSERT_EQ(RET_SUCCESS, AccessTokenKit::UpdatePreAuthorizationList(preAuthList));
    EXPECT_EQ(PERMISSION_DENIED, VerifyPermGranted(tokenID, PERM_CAMERA));
    EXPECT_NE(0U, GetPermFlag(tokenID, PERM_CAMERA) & PERMISSION_RESTRICTED_BY_ADMIN);

    {
        MockToken policyMock(g_selfShellTokenId, "accesstoken_service", false);
        policyMock.Grant(MANAGE_USER_POLICY);
        ASSERT_EQ(RET_SUCCESS, AccessTokenKit::ClearUserPolicy({PERM_CAMERA}));
    }
    EXPECT_EQ(PERMISSION_GRANTED, VerifyPermGranted(tokenID, PERM_CAMERA));
    EXPECT_EQ(PERMISSION_SYSTEM_FIXED, GetPermFlag(tokenID, PERM_CAMERA));
    EXPECT_EQ(RET_SUCCESS, TestCommon::DeleteTestHapToken(tokenID));
}

/**
 * @tc.name: UpdatePreAuthorizationListFuncTest021
 * @tc.desc: under an active user policy the pushed non-cancelable pre-authorization upgrades
 *           the pre-authorized base state; clearing the policy reveals SYSTEM_FIXED.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(UpdatePreAuthorizationKitTest, UpdatePreAuthorizationListFuncTest021, TestSize.Level0)
{
    AccessTokenID tokenID = AllocKitTestToken("com.updatepreauth.func021",
        {BuildPermState(PERM_CAMERA, PermissionState::PERMISSION_DENIED, PERMISSION_DEFAULT_FLAG)});
    ASSERT_NE(INVALID_TOKENID, tokenID);

    MockToken mock(g_selfShellTokenId, "accesstoken_service", false);
    mock.Grant(MANAGE_HAP_TOKENID);
    std::vector<BundlePreAuthorization> cancelablePush = {
        {.bundleName = "com.updatepreauth.func021",
         .preAuthorizationInfo = {{.permissionName = PERM_CAMERA, .userCancelable = true}}}
    };
    ASSERT_EQ(RET_SUCCESS, AccessTokenKit::UpdatePreAuthorizationList(cancelablePush));
    EXPECT_EQ(PERMISSION_PRE_AUTHORIZED_CANCELABLE, GetStoredPermFlag(tokenID, PERM_CAMERA));

    {
        MockToken policyMock(g_selfShellTokenId, "accesstoken_service", false);
        policyMock.Grant(MANAGE_USER_POLICY);
        UserPermissionPolicy policy;
        policy.permissionName = PERM_CAMERA;
        policy.userPolicyList = {{.userId = USER_ID, .isRestricted = true}};
        policy.isPersist = true;
        ASSERT_EQ(RET_SUCCESS, AccessTokenKit::SetUserPolicy({policy}));
    }
    std::vector<BundlePreAuthorization> nonCancelablePush = {
        {.bundleName = "com.updatepreauth.func021",
         .preAuthorizationInfo = {{.permissionName = PERM_CAMERA, .userCancelable = false}}}
    };
    ASSERT_EQ(RET_SUCCESS, AccessTokenKit::UpdatePreAuthorizationList(nonCancelablePush));
    EXPECT_EQ(PERMISSION_DENIED, VerifyPermGranted(tokenID, PERM_CAMERA));
    EXPECT_NE(0U, GetPermFlag(tokenID, PERM_CAMERA) & PERMISSION_RESTRICTED_BY_ADMIN);

    {
        MockToken policyMock(g_selfShellTokenId, "accesstoken_service", false);
        policyMock.Grant(MANAGE_USER_POLICY);
        ASSERT_EQ(RET_SUCCESS, AccessTokenKit::ClearUserPolicy({PERM_CAMERA}));
    }
    EXPECT_EQ(PERMISSION_GRANTED, VerifyPermGranted(tokenID, PERM_CAMERA));
    EXPECT_EQ(PERMISSION_SYSTEM_FIXED, GetPermFlag(tokenID, PERM_CAMERA));
    EXPECT_EQ(RET_SUCCESS, TestCommon::DeleteTestHapToken(tokenID));
}

/**
 * @tc.name: UpdatePreAuthorizationListAbnormalTest001
 * @tc.desc: an empty list is rejected by the service.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(UpdatePreAuthorizationKitTest, UpdatePreAuthorizationListAbnormalTest001, TestSize.Level0)
{
    MockToken mock(g_selfShellTokenId, "accesstoken_service", false);
    mock.Grant(MANAGE_HAP_TOKENID);
    std::vector<BundlePreAuthorization> preAuthList = {};
    EXPECT_EQ(AccessTokenError::ERR_PARAM_INVALID,
        AccessTokenKit::UpdatePreAuthorizationList(preAuthList));
}

/**
 * @tc.name: UpdatePreAuthorizationListAbnormalTest002
 * @tc.desc: a list over 2048 entries is rejected before any ipc.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(UpdatePreAuthorizationKitTest, UpdatePreAuthorizationListAbnormalTest002, TestSize.Level0)
{
    MockToken mock(g_selfShellTokenId, "accesstoken_service", false);
    mock.Grant(MANAGE_HAP_TOKENID);
    std::vector<BundlePreAuthorization> preAuthList;
    preAuthList.reserve(MAX_PRE_AUTHORIZATION_LIST_SIZE + 1);
    for (size_t i = 0; i <= MAX_PRE_AUTHORIZATION_LIST_SIZE; ++i) {
        preAuthList.push_back({.bundleName = "bundle_" + std::to_string(i),
            .preAuthorizationInfo = {{.permissionName = PERM_CAMERA, .userCancelable = true}}});
    }
    EXPECT_EQ(AccessTokenError::ERR_PARAM_INVALID,
        AccessTokenKit::UpdatePreAuthorizationList(preAuthList));
}

/**
 * @tc.name: UpdatePreAuthorizationListAbnormalTest003
 * @tc.desc: a bundle without installed tokens fails the whole batch before any commit.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(UpdatePreAuthorizationKitTest, UpdatePreAuthorizationListAbnormalTest003, TestSize.Level0)
{
    AccessTokenID tokenID = AllocKitTestToken("com.updatepreauth.abnormal003",
        {BuildPermState(PERM_CAMERA, PermissionState::PERMISSION_DENIED, PERMISSION_DEFAULT_FLAG)});
    ASSERT_NE(INVALID_TOKENID, tokenID);

    MockToken mock(g_selfShellTokenId, "accesstoken_service", false);
    mock.Grant(MANAGE_HAP_TOKENID);
    std::vector<BundlePreAuthorization> preAuthList = {
        {.bundleName = "com.updatepreauth.abnormal003",
         .preAuthorizationInfo = {{.permissionName = PERM_CAMERA, .userCancelable = true}}},
        {.bundleName = "com.updatepreauth.notinstalled",
         .preAuthorizationInfo = {{.permissionName = PERM_CAMERA, .userCancelable = true}}}
    };
    EXPECT_EQ(ERR_BUNDLE_NOT_EXIST, AccessTokenKit::UpdatePreAuthorizationList(preAuthList));

    // the failure happens before any commit, so the whole batch stays unchanged
    EXPECT_EQ(PERMISSION_DENIED, VerifyPermGranted(tokenID, PERM_CAMERA));
    EXPECT_EQ(RET_SUCCESS, TestCommon::DeleteTestHapToken(tokenID));
}

/**
 * @tc.name: UpdatePreAuthorizationListAbnormalTest004
 * @tc.desc: a bundle entry with an empty permission list is rejected.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(UpdatePreAuthorizationKitTest, UpdatePreAuthorizationListAbnormalTest004, TestSize.Level0)
{
    MockToken mock(g_selfShellTokenId, "accesstoken_service", false);
    mock.Grant(MANAGE_HAP_TOKENID);
    std::vector<BundlePreAuthorization> preAuthList = {
        {.bundleName = "com.updatepreauth.abnormal004", .preAuthorizationInfo = {}}
    };
    EXPECT_EQ(AccessTokenError::ERR_PARAM_INVALID,
        AccessTokenKit::UpdatePreAuthorizationList(preAuthList));
}

/**
 * @tc.name: UpdatePreAuthorizationListAbnormalTest005
 * @tc.desc: a bundle entry with more than 1024 permissions is rejected.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(UpdatePreAuthorizationKitTest, UpdatePreAuthorizationListAbnormalTest005, TestSize.Level0)
{
    MockToken mock(g_selfShellTokenId, "accesstoken_service", false);
    mock.Grant(MANAGE_HAP_TOKENID);
    std::vector<PreAuthorizationInfo> permList;
    permList.reserve(1025); // 1024: max permission count of one bundle
    for (size_t i = 0; i <= 1024; ++i) {
        permList.push_back({.permissionName = PERM_CAMERA, .userCancelable = true});
    }
    std::vector<BundlePreAuthorization> preAuthList = {
        {.bundleName = "com.updatepreauth.abnormal005", .preAuthorizationInfo = permList}
    };
    EXPECT_EQ(AccessTokenError::ERR_PARAM_INVALID,
        AccessTokenKit::UpdatePreAuthorizationList(preAuthList));
}
