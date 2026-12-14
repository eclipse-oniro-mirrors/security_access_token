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

#include <cstddef>
#include <string>
#include <utility>
#include <vector>

#include "access_token.h"
#include "access_token_error.h"
#include "fake_token_setproc.h"
#include "hap_token_info.h"
#include "mock_access_token_db_operator.h"
#include "permission_data_brief.h"
#include "permission_map.h"
#include "token_field_const.h"
#define private public
#include "accesstoken_info_manager.h"
#undef private

using namespace testing::ext;

namespace OHOS {
namespace Security {
namespace AccessToken {
namespace {
constexpr AccessTokenID PRE_AUTH_TOKEN_ID_FIRST = 0x20500101;
constexpr AccessTokenID PRE_AUTH_TOKEN_ID_SECOND = 0x20500102;
constexpr AccessTokenID PRE_AUTH_TOKEN_ID_THIRD = 0x20500103;
constexpr AccessTokenID PRE_AUTH_TOKEN_ID_REMOTE = 0x20500104;
constexpr AccessTokenID PRE_AUTH_TOKEN_ID_NULL = 0x20500105;
const std::string PRE_AUTH_BUNDLE_FIRST = "com.example.preauth.first";
const std::string PRE_AUTH_BUNDLE_SECOND = "com.example.preauth.second";
const std::string TEST_PERMISSION_CAMERA = "ohos.permission.CAMERA";
const std::string TEST_PERMISSION_MICROPHONE = "ohos.permission.MICROPHONE";
const std::string TEST_PERMISSION_INTERNET = "ohos.permission.INTERNET";
const std::string TEST_PERMISSION_UNDEFINED = "ohos.permission.UNDEFINED";
// errno-style value a failed AddPermissionToKernel ioctl propagates (EOPNOTSUPP)
constexpr int32_t FAKE_KERNEL_WRITE_ERR = 95;

const std::vector<AccessTokenID> PRE_AUTH_TEST_TOKEN_IDS = {
    PRE_AUTH_TOKEN_ID_FIRST, PRE_AUTH_TOKEN_ID_SECOND, PRE_AUTH_TOKEN_ID_THIRD,
    PRE_AUTH_TOKEN_ID_REMOTE, PRE_AUTH_TOKEN_ID_NULL,
};

BriefPermData BuildBriefPermData(const std::string& permissionName, PermissionState status, uint32_t flag)
{
    uint32_t permCode = 0;
    EXPECT_TRUE(TransferPermissionToOpcode(permissionName, permCode));
    BriefPermData brief = {};
    brief.permCode = static_cast<uint16_t>(permCode);
    brief.status = static_cast<int8_t>(status);
    brief.flag = flag;
    return brief;
}

// Insert a token straight into the info manager cache; the refresh only reads this map.
void InsertToken(AccessTokenID tokenId, const std::string& bundleName, bool isRemote)
{
    HapTokenInfo info = {};
    info.ver = 1;
    info.userID = 100; // 100: test user id
    info.bundleName = bundleName;
    info.instIndex = 0;
    info.apiVersion = 12; // 12: test api version
    info.dlpType = DLP_COMMON;
    info.tokenID = tokenId;
    info.tokenAttr = 0;
    std::vector<PermissionStatus> permStateList;
    auto hapInfo = std::make_shared<HapTokenInfoInner>(tokenId, info, permStateList);
    hapInfo->SetRemote(isRemote);
    AccessTokenInfoManager::GetInstance().hapTokenInfoMap_[tokenId] = hapInfo;
}

BriefPermData* FindBriefByPermission(std::vector<BriefPermData>& list, const std::string& permissionName)
{
    uint32_t permCode = 0;
    if (!TransferPermissionToOpcode(permissionName, permCode)) {
        return nullptr;
    }
    for (auto& brief : list) {
        if (brief.permCode == static_cast<uint16_t>(permCode)) {
            return &brief;
        }
    }
    return nullptr;
}

BundlePreAuthorization BuildPreAuthBundle(const std::string& bundleName,
    const std::vector<std::pair<std::string, bool>>& permissions)
{
    BundlePreAuthorization bundle;
    bundle.bundleName = bundleName;
    for (const auto& permission : permissions) {
        PreAuthorizationInfo info;
        info.permissionName = permission.first;
        info.userCancelable = permission.second;
        bundle.preAuthorizationInfo.emplace_back(info);
    }
    return bundle;
}

size_t CountPermStateDelInfo(const std::vector<DelInfo>& delInfoVec, AccessTokenID tokenId)
{
    size_t count = 0;
    for (const auto& delInfo : delInfoVec) {
        if ((delInfo.delType == AtmDataType::ACCESSTOKEN_PERMISSION_STATE) &&
            (delInfo.delValue.GetInt(TokenFiledConst::FIELD_TOKEN_ID) == static_cast<int32_t>(tokenId))) {
            ++count;
        }
    }
    return count;
}
} // namespace

class PreAuthorizationUpdateTest : public testing::Test {
public:
    void SetUp() override
    {
        ResetMockDbState();
        ResetFakeSpmKernelState();
    }

    void TearDown() override
    {
        for (AccessTokenID tokenId : PRE_AUTH_TEST_TOKEN_IDS) {
            AccessTokenInfoManager::GetInstance().hapTokenInfoMap_.erase(tokenId);
            PermissionDataBrief::GetInstance().DeleteBriefPermDataByTokenId(tokenId);
        }
        ResetMockDbState();
        ResetFakeSpmKernelState();
    }
};

/**
 * @tc.name: UpdatePreAuthorizationList001
 * @tc.desc: The refresh grants declared permissions with the flag matching
 *           userCancelable and skips undeclared ones.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PreAuthorizationUpdateTest, UpdatePreAuthorizationList001, TestSize.Level0)
{
    InsertToken(PRE_AUTH_TOKEN_ID_FIRST, PRE_AUTH_BUNDLE_FIRST, false);
    std::vector<BriefPermData> briefList = {
        BuildBriefPermData(TEST_PERMISSION_CAMERA, PERMISSION_DENIED, PERMISSION_DEFAULT_FLAG),
        BuildBriefPermData(TEST_PERMISSION_MICROPHONE, PERMISSION_DENIED, PERMISSION_DEFAULT_FLAG),
    };
    PermissionDataBrief::GetInstance().ReplaceBriefPermDataByTokenId(PRE_AUTH_TOKEN_ID_FIRST, briefList);

    std::vector<BundlePreAuthorization> list = {BuildPreAuthBundle(PRE_AUTH_BUNDLE_FIRST,
        {{TEST_PERMISSION_CAMERA, true}, {TEST_PERMISSION_MICROPHONE, false},
            {TEST_PERMISSION_UNDEFINED, true}})};
    ASSERT_EQ(RET_SUCCESS, AccessTokenInfoManager::GetInstance().UpdatePreAuthorizationList(list));

    std::vector<BriefPermData> updated;
    ASSERT_EQ(RET_SUCCESS,
        PermissionDataBrief::GetInstance().GetBriefPermDataByTokenId(PRE_AUTH_TOKEN_ID_FIRST, updated));
    ASSERT_EQ(2U, updated.size()); // undeclared permission is not added
    auto* camera = FindBriefByPermission(updated, TEST_PERMISSION_CAMERA);
    ASSERT_NE(nullptr, camera);
    EXPECT_EQ(PERMISSION_GRANTED, camera->status);
    EXPECT_EQ(static_cast<uint32_t>(PERMISSION_PRE_AUTHORIZED_CANCELABLE), camera->flag);
    auto* microphone = FindBriefByPermission(updated, TEST_PERMISSION_MICROPHONE);
    ASSERT_NE(nullptr, microphone);
    EXPECT_EQ(PERMISSION_GRANTED, microphone->status);
    EXPECT_EQ(static_cast<uint32_t>(PERMISSION_SYSTEM_FIXED), microphone->flag);

    // one flush per changed token: one DelInfo + one AddInfo for the whole token
    EXPECT_EQ(1U, GetMockDbState().deleteAndInsertCallCount);
    EXPECT_EQ(1U, CountPermStateDelInfo(GetMockDbState().lastDeleteInfos, PRE_AUTH_TOKEN_ID_FIRST));
    ASSERT_EQ(1U, GetMockDbState().lastAddInfos.size());
    EXPECT_EQ(2U, GetMockDbState().lastAddInfos[0].addValues.size());
}

/**
 * @tc.name: UpdatePreAuthorizationList002
 * @tc.desc: An empty list is a valid no-op; a bundle without local tokens fails
 *           the whole call before the DB is touched.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PreAuthorizationUpdateTest, UpdatePreAuthorizationList002, TestSize.Level2)
{
    ASSERT_EQ(RET_SUCCESS, AccessTokenInfoManager::GetInstance().UpdatePreAuthorizationList({}));

    InsertToken(PRE_AUTH_TOKEN_ID_FIRST, PRE_AUTH_BUNDLE_FIRST, false);
    std::vector<BriefPermData> briefList = {
        BuildBriefPermData(TEST_PERMISSION_CAMERA, PERMISSION_DENIED, PERMISSION_DEFAULT_FLAG),
    };
    PermissionDataBrief::GetInstance().ReplaceBriefPermDataByTokenId(PRE_AUTH_TOKEN_ID_FIRST, briefList);

    // the missing bundle is processed first, so the valid entry is never reached
    std::vector<BundlePreAuthorization> list = {
        BuildPreAuthBundle("com.example.preauth.notinstalled", {{TEST_PERMISSION_CAMERA, true}}),
        BuildPreAuthBundle(PRE_AUTH_BUNDLE_FIRST, {{TEST_PERMISSION_CAMERA, true}})};
    ASSERT_EQ(ERR_BUNDLE_NOT_EXIST, AccessTokenInfoManager::GetInstance().UpdatePreAuthorizationList(list));

    std::vector<BriefPermData> updated;
    ASSERT_EQ(RET_SUCCESS,
        PermissionDataBrief::GetInstance().GetBriefPermDataByTokenId(PRE_AUTH_TOKEN_ID_FIRST, updated));
    auto* camera = FindBriefByPermission(updated, TEST_PERMISSION_CAMERA);
    ASSERT_NE(nullptr, camera);
    EXPECT_EQ(PERMISSION_DENIED, camera->status);
    EXPECT_EQ(static_cast<uint32_t>(PERMISSION_DEFAULT_FLAG), camera->flag);
    EXPECT_EQ(0U, GetMockDbState().deleteAndInsertCallCount);
}

/**
 * @tc.name: UpdatePreAuthorizationList003
 * @tc.desc: A permission already granted with the same flag is not rewritten
 *           and the DB is not touched.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PreAuthorizationUpdateTest, UpdatePreAuthorizationList003, TestSize.Level2)
{
    InsertToken(PRE_AUTH_TOKEN_ID_FIRST, PRE_AUTH_BUNDLE_FIRST, false);
    std::vector<BriefPermData> briefList = {
        BuildBriefPermData(TEST_PERMISSION_CAMERA, PERMISSION_GRANTED, PERMISSION_SYSTEM_FIXED),
    };
    PermissionDataBrief::GetInstance().ReplaceBriefPermDataByTokenId(PRE_AUTH_TOKEN_ID_FIRST, briefList);

    std::vector<BundlePreAuthorization> list = {BuildPreAuthBundle(PRE_AUTH_BUNDLE_FIRST,
        {{TEST_PERMISSION_CAMERA, false}})};
    ASSERT_EQ(RET_SUCCESS, AccessTokenInfoManager::GetInstance().UpdatePreAuthorizationList(list));

    std::vector<BriefPermData> updated;
    ASSERT_EQ(RET_SUCCESS,
        PermissionDataBrief::GetInstance().GetBriefPermDataByTokenId(PRE_AUTH_TOKEN_ID_FIRST, updated));
    auto* camera = FindBriefByPermission(updated, TEST_PERMISSION_CAMERA);
    ASSERT_NE(nullptr, camera);
    EXPECT_EQ(PERMISSION_GRANTED, camera->status);
    EXPECT_EQ(static_cast<uint32_t>(PERMISSION_SYSTEM_FIXED), camera->flag);
    EXPECT_EQ(0U, GetMockDbState().deleteAndInsertCallCount);
}

/**
 * @tc.name: UpdatePreAuthorizationList004
 * @tc.desc: Duplicate bundle entries are processed in order: the later
 *           userCancelable overwrites the earlier one.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PreAuthorizationUpdateTest, UpdatePreAuthorizationList004, TestSize.Level1)
{
    InsertToken(PRE_AUTH_TOKEN_ID_FIRST, PRE_AUTH_BUNDLE_FIRST, false);
    std::vector<BriefPermData> briefList = {
        BuildBriefPermData(TEST_PERMISSION_CAMERA, PERMISSION_DENIED, PERMISSION_DEFAULT_FLAG),
        BuildBriefPermData(TEST_PERMISSION_MICROPHONE, PERMISSION_DENIED, PERMISSION_DEFAULT_FLAG),
    };
    PermissionDataBrief::GetInstance().ReplaceBriefPermDataByTokenId(PRE_AUTH_TOKEN_ID_FIRST, briefList);

    std::vector<BundlePreAuthorization> list = {
        BuildPreAuthBundle(PRE_AUTH_BUNDLE_FIRST, {{TEST_PERMISSION_CAMERA, true}}),
        BuildPreAuthBundle(PRE_AUTH_BUNDLE_FIRST, {{TEST_PERMISSION_CAMERA, false},
            {TEST_PERMISSION_MICROPHONE, true}})};
    ASSERT_EQ(RET_SUCCESS, AccessTokenInfoManager::GetInstance().UpdatePreAuthorizationList(list));

    std::vector<BriefPermData> updated;
    ASSERT_EQ(RET_SUCCESS,
        PermissionDataBrief::GetInstance().GetBriefPermDataByTokenId(PRE_AUTH_TOKEN_ID_FIRST, updated));
    auto* camera = FindBriefByPermission(updated, TEST_PERMISSION_CAMERA);
    ASSERT_NE(nullptr, camera);
    EXPECT_EQ(static_cast<uint32_t>(PERMISSION_SYSTEM_FIXED), camera->flag); // later entry wins
    auto* microphone = FindBriefByPermission(updated, TEST_PERMISSION_MICROPHONE);
    ASSERT_NE(nullptr, microphone);
    EXPECT_EQ(static_cast<uint32_t>(PERMISSION_PRE_AUTHORIZED_CANCELABLE), microphone->flag);
    // duplicate entries collapse into one staged token
    EXPECT_EQ(1U, GetMockDbState().deleteAndInsertCallCount);
    EXPECT_EQ(1U, CountPermStateDelInfo(GetMockDbState().lastDeleteInfos, PRE_AUTH_TOKEN_ID_FIRST));
}

/**
 * @tc.name: UpdatePreAuthorizationList005
 * @tc.desc: One bundle entry refreshes every local token of the bundle in one batched flush.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PreAuthorizationUpdateTest, UpdatePreAuthorizationList005, TestSize.Level1)
{
    InsertToken(PRE_AUTH_TOKEN_ID_FIRST, PRE_AUTH_BUNDLE_FIRST, false);
    InsertToken(PRE_AUTH_TOKEN_ID_SECOND, PRE_AUTH_BUNDLE_FIRST, false);
    std::vector<BriefPermData> briefList = {
        BuildBriefPermData(TEST_PERMISSION_CAMERA, PERMISSION_DENIED, PERMISSION_DEFAULT_FLAG),
    };
    PermissionDataBrief::GetInstance().ReplaceBriefPermDataByTokenId(PRE_AUTH_TOKEN_ID_FIRST, briefList);
    PermissionDataBrief::GetInstance().ReplaceBriefPermDataByTokenId(PRE_AUTH_TOKEN_ID_SECOND, briefList);

    std::vector<BundlePreAuthorization> list = {BuildPreAuthBundle(PRE_AUTH_BUNDLE_FIRST,
        {{TEST_PERMISSION_CAMERA, true}})};
    ASSERT_EQ(RET_SUCCESS, AccessTokenInfoManager::GetInstance().UpdatePreAuthorizationList(list));

    for (AccessTokenID tokenId : {PRE_AUTH_TOKEN_ID_FIRST, PRE_AUTH_TOKEN_ID_SECOND}) {
        std::vector<BriefPermData> updated;
        ASSERT_EQ(RET_SUCCESS, PermissionDataBrief::GetInstance().GetBriefPermDataByTokenId(tokenId, updated));
        auto* camera = FindBriefByPermission(updated, TEST_PERMISSION_CAMERA);
        ASSERT_NE(nullptr, camera);
        EXPECT_EQ(PERMISSION_GRANTED, camera->status);
        EXPECT_EQ(static_cast<uint32_t>(PERMISSION_PRE_AUTHORIZED_CANCELABLE), camera->flag);
    }
    // one batched flush in ascending token id order, one del + one add per token
    EXPECT_EQ(1U, GetMockDbState().deleteAndInsertCallCount);
    EXPECT_EQ(1U, CountPermStateDelInfo(GetMockDbState().lastDeleteInfos, PRE_AUTH_TOKEN_ID_FIRST));
    EXPECT_EQ(1U, CountPermStateDelInfo(GetMockDbState().lastDeleteInfos, PRE_AUTH_TOKEN_ID_SECOND));
    ASSERT_EQ(2U, GetMockDbState().lastAddInfos.size());
    EXPECT_EQ(1U, GetMockDbState().lastAddInfos[0].addValues.size());
}

/**
 * @tc.name: UpdatePreAuthorizationList006
 * @tc.desc: A token with an empty brief entry: the refresh is a no-op success.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PreAuthorizationUpdateTest, UpdatePreAuthorizationList006, TestSize.Level2)
{
    InsertToken(PRE_AUTH_TOKEN_ID_FIRST, PRE_AUTH_BUNDLE_FIRST, false);
    std::vector<BriefPermData> emptyList;
    PermissionDataBrief::GetInstance().ReplaceBriefPermDataByTokenId(PRE_AUTH_TOKEN_ID_FIRST, emptyList);

    std::vector<BundlePreAuthorization> list = {BuildPreAuthBundle(PRE_AUTH_BUNDLE_FIRST,
        {{TEST_PERMISSION_CAMERA, true}})};
    ASSERT_EQ(RET_SUCCESS, AccessTokenInfoManager::GetInstance().UpdatePreAuthorizationList(list));

    std::vector<BriefPermData> updated;
    ASSERT_EQ(RET_SUCCESS,
        PermissionDataBrief::GetInstance().GetBriefPermDataByTokenId(PRE_AUTH_TOKEN_ID_FIRST, updated));
    EXPECT_TRUE(updated.empty());
    EXPECT_EQ(0U, GetMockDbState().deleteAndInsertCallCount);
}

/**
 * @tc.name: UpdatePreAuthorizationList007
 * @tc.desc: A DB commit failure fails the whole refresh: the kernel is restored
 *           from the saved pre-call data and the cache keeps the pre-refresh state.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PreAuthorizationUpdateTest, UpdatePreAuthorizationList007, TestSize.Level2)
{
    InsertToken(PRE_AUTH_TOKEN_ID_FIRST, PRE_AUTH_BUNDLE_FIRST, false);
    std::vector<BriefPermData> briefList = {
        BuildBriefPermData(TEST_PERMISSION_CAMERA, PERMISSION_DENIED, PERMISSION_DEFAULT_FLAG),
    };
    PermissionDataBrief::GetInstance().ReplaceBriefPermDataByTokenId(PRE_AUTH_TOKEN_ID_FIRST, briefList);
    GetMockDbState().deleteAndInsertRet = AccessTokenError::ERR_DATABASE_OPERATE_FAILED;

    std::vector<BundlePreAuthorization> list = {BuildPreAuthBundle(PRE_AUTH_BUNDLE_FIRST,
        {{TEST_PERMISSION_CAMERA, true}})};
    ASSERT_EQ(AccessTokenError::ERR_DATABASE_OPERATE_FAILED,
        AccessTokenInfoManager::GetInstance().UpdatePreAuthorizationList(list));

    std::vector<BriefPermData> rolledBack;
    ASSERT_EQ(RET_SUCCESS,
        PermissionDataBrief::GetInstance().GetBriefPermDataByTokenId(PRE_AUTH_TOKEN_ID_FIRST, rolledBack));
    auto* camera = FindBriefByPermission(rolledBack, TEST_PERMISSION_CAMERA);
    ASSERT_NE(nullptr, camera);
    EXPECT_EQ(PERMISSION_DENIED, camera->status);
    EXPECT_EQ(static_cast<uint32_t>(PERMISSION_DEFAULT_FLAG), camera->flag);
}

/**
 * @tc.name: UpdatePreAuthorizationList008
 * @tc.desc: A token missing its brief entry (broken invariant) is skipped; the
 *           earlier refreshed token keeps its new state.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PreAuthorizationUpdateTest, UpdatePreAuthorizationList008, TestSize.Level2)
{
    InsertToken(PRE_AUTH_TOKEN_ID_FIRST, PRE_AUTH_BUNDLE_FIRST, false);
    // the ctor registers an empty brief entry; drop it to simulate the broken invariant
    InsertToken(PRE_AUTH_TOKEN_ID_THIRD, PRE_AUTH_BUNDLE_SECOND, false);
    PermissionDataBrief::GetInstance().DeleteBriefPermDataByTokenId(PRE_AUTH_TOKEN_ID_THIRD);
    std::vector<BriefPermData> briefList = {
        BuildBriefPermData(TEST_PERMISSION_CAMERA, PERMISSION_DENIED, PERMISSION_DEFAULT_FLAG),
    };
    PermissionDataBrief::GetInstance().ReplaceBriefPermDataByTokenId(PRE_AUTH_TOKEN_ID_FIRST, briefList);

    std::vector<BundlePreAuthorization> list = {
        BuildPreAuthBundle(PRE_AUTH_BUNDLE_FIRST, {{TEST_PERMISSION_CAMERA, true}}),
        BuildPreAuthBundle(PRE_AUTH_BUNDLE_SECOND, {{TEST_PERMISSION_CAMERA, true}})};
    ASSERT_EQ(RET_SUCCESS, AccessTokenInfoManager::GetInstance().UpdatePreAuthorizationList(list));

    std::vector<BriefPermData> updated;
    ASSERT_EQ(RET_SUCCESS,
        PermissionDataBrief::GetInstance().GetBriefPermDataByTokenId(PRE_AUTH_TOKEN_ID_FIRST, updated));
    auto* camera = FindBriefByPermission(updated, TEST_PERMISSION_CAMERA);
    ASSERT_NE(nullptr, camera);
    EXPECT_EQ(PERMISSION_GRANTED, camera->status); // earlier token keeps the refreshed state
    EXPECT_EQ(static_cast<uint32_t>(PERMISSION_PRE_AUTHORIZED_CANCELABLE), camera->flag);
    EXPECT_EQ(1U, GetMockDbState().deleteAndInsertCallCount);
}

/**
 * @tc.name: UpdatePreAuthorizationList009
 * @tc.desc: A permission fixed by admin policy takes the new pre-authorized state
 *           when pushed as non-cancellable.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PreAuthorizationUpdateTest, UpdatePreAuthorizationList009, TestSize.Level2)
{
    InsertToken(PRE_AUTH_TOKEN_ID_FIRST, PRE_AUTH_BUNDLE_FIRST, false);
    std::vector<BriefPermData> briefList = {
        BuildBriefPermData(TEST_PERMISSION_CAMERA, PERMISSION_GRANTED, PERMISSION_FIXED_BY_ADMIN_POLICY),
    };
    PermissionDataBrief::GetInstance().ReplaceBriefPermDataByTokenId(PRE_AUTH_TOKEN_ID_FIRST, briefList);

    std::vector<BundlePreAuthorization> list = {BuildPreAuthBundle(PRE_AUTH_BUNDLE_FIRST,
        {{TEST_PERMISSION_CAMERA, false}})};
    ASSERT_EQ(RET_SUCCESS, AccessTokenInfoManager::GetInstance().UpdatePreAuthorizationList(list));

    std::vector<BriefPermData> updated;
    ASSERT_EQ(RET_SUCCESS,
        PermissionDataBrief::GetInstance().GetBriefPermDataByTokenId(PRE_AUTH_TOKEN_ID_FIRST, updated));
    auto* camera = FindBriefByPermission(updated, TEST_PERMISSION_CAMERA);
    ASSERT_NE(nullptr, camera);
    EXPECT_EQ(PERMISSION_GRANTED, camera->status);
    EXPECT_EQ(static_cast<uint32_t>(PERMISSION_SYSTEM_FIXED), camera->flag);
}

/**
 * @tc.name: UpdatePreAuthorizationList010
 * @tc.desc: A permission cancelled by admin policies takes the new pre-authorized
 *           state when pushed as cancellable.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PreAuthorizationUpdateTest, UpdatePreAuthorizationList010, TestSize.Level2)
{
    InsertToken(PRE_AUTH_TOKEN_ID_FIRST, PRE_AUTH_BUNDLE_FIRST, false);
    std::vector<BriefPermData> briefList = {
        BuildBriefPermData(TEST_PERMISSION_CAMERA, PERMISSION_DENIED, PERMISSION_ADMIN_POLICIES_CANCEL),
    };
    PermissionDataBrief::GetInstance().ReplaceBriefPermDataByTokenId(PRE_AUTH_TOKEN_ID_FIRST, briefList);

    std::vector<BundlePreAuthorization> list = {BuildPreAuthBundle(PRE_AUTH_BUNDLE_FIRST,
        {{TEST_PERMISSION_CAMERA, true}})};
    ASSERT_EQ(RET_SUCCESS, AccessTokenInfoManager::GetInstance().UpdatePreAuthorizationList(list));

    std::vector<BriefPermData> updated;
    ASSERT_EQ(RET_SUCCESS,
        PermissionDataBrief::GetInstance().GetBriefPermDataByTokenId(PRE_AUTH_TOKEN_ID_FIRST, updated));
    auto* camera = FindBriefByPermission(updated, TEST_PERMISSION_CAMERA);
    ASSERT_NE(nullptr, camera);
    EXPECT_EQ(PERMISSION_GRANTED, camera->status);
    EXPECT_EQ(static_cast<uint32_t>(PERMISSION_PRE_AUTHORIZED_CANCELABLE), camera->flag);
}

/**
 * @tc.name: UpdatePreAuthorizationList011
 * @tc.desc: A permission granted and set by the user keeps the user state: the
 *           pre-authorization push does not rewrite it and the DB is not touched.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PreAuthorizationUpdateTest, UpdatePreAuthorizationList011, TestSize.Level2)
{
    InsertToken(PRE_AUTH_TOKEN_ID_FIRST, PRE_AUTH_BUNDLE_FIRST, false);
    std::vector<BriefPermData> briefList = {
        BuildBriefPermData(TEST_PERMISSION_CAMERA, PERMISSION_GRANTED, PERMISSION_USER_SET),
    };
    PermissionDataBrief::GetInstance().ReplaceBriefPermDataByTokenId(PRE_AUTH_TOKEN_ID_FIRST, briefList);

    std::vector<BundlePreAuthorization> list = {BuildPreAuthBundle(PRE_AUTH_BUNDLE_FIRST,
        {{TEST_PERMISSION_CAMERA, true}})};
    ASSERT_EQ(RET_SUCCESS, AccessTokenInfoManager::GetInstance().UpdatePreAuthorizationList(list));

    std::vector<BriefPermData> updated;
    ASSERT_EQ(RET_SUCCESS,
        PermissionDataBrief::GetInstance().GetBriefPermDataByTokenId(PRE_AUTH_TOKEN_ID_FIRST, updated));
    auto* camera = FindBriefByPermission(updated, TEST_PERMISSION_CAMERA);
    ASSERT_NE(nullptr, camera);
    EXPECT_EQ(PERMISSION_GRANTED, camera->status);
    EXPECT_EQ(static_cast<uint32_t>(PERMISSION_USER_SET), camera->flag);
    EXPECT_EQ(0U, GetMockDbState().deleteAndInsertCallCount);
}

/**
 * @tc.name: UpdatePreAuthorizationList012
 * @tc.desc: The token scan skips null entries and remote tokens: only the local
 *           token of the bundle is refreshed.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PreAuthorizationUpdateTest, UpdatePreAuthorizationList012, TestSize.Level2)
{
    InsertToken(PRE_AUTH_TOKEN_ID_FIRST, PRE_AUTH_BUNDLE_FIRST, false);
    InsertToken(PRE_AUTH_TOKEN_ID_REMOTE, PRE_AUTH_BUNDLE_FIRST, true); // remote: no brief entry
    AccessTokenInfoManager::GetInstance().hapTokenInfoMap_[PRE_AUTH_TOKEN_ID_NULL] = nullptr;
    std::vector<BriefPermData> briefList = {
        BuildBriefPermData(TEST_PERMISSION_CAMERA, PERMISSION_DENIED, PERMISSION_DEFAULT_FLAG),
    };
    PermissionDataBrief::GetInstance().ReplaceBriefPermDataByTokenId(PRE_AUTH_TOKEN_ID_FIRST, briefList);

    std::vector<BundlePreAuthorization> list = {BuildPreAuthBundle(PRE_AUTH_BUNDLE_FIRST,
        {{TEST_PERMISSION_CAMERA, true}})};
    ASSERT_EQ(RET_SUCCESS, AccessTokenInfoManager::GetInstance().UpdatePreAuthorizationList(list));

    std::vector<BriefPermData> updated;
    ASSERT_EQ(RET_SUCCESS,
        PermissionDataBrief::GetInstance().GetBriefPermDataByTokenId(PRE_AUTH_TOKEN_ID_FIRST, updated));
    auto* camera = FindBriefByPermission(updated, TEST_PERMISSION_CAMERA);
    ASSERT_NE(nullptr, camera);
    EXPECT_EQ(PERMISSION_GRANTED, camera->status);
    EXPECT_EQ(static_cast<uint32_t>(PERMISSION_PRE_AUTHORIZED_CANCELABLE), camera->flag);
    EXPECT_EQ(1U, GetMockDbState().deleteAndInsertCallCount);
    EXPECT_EQ(1U, CountPermStateDelInfo(GetMockDbState().lastDeleteInfos, PRE_AUTH_TOKEN_ID_FIRST));
    EXPECT_EQ(0U, CountPermStateDelInfo(GetMockDbState().lastDeleteInfos, PRE_AUTH_TOKEN_ID_REMOTE));
}

/**
 * @tc.name: UpdatePreAuthorizationList013
 * @tc.desc: Unrequested permissions keep their state through the whole-token rewrite.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PreAuthorizationUpdateTest, UpdatePreAuthorizationList013, TestSize.Level2)
{
    InsertToken(PRE_AUTH_TOKEN_ID_FIRST, PRE_AUTH_BUNDLE_FIRST, false);
    std::vector<BriefPermData> briefList = {
        BuildBriefPermData(TEST_PERMISSION_CAMERA, PERMISSION_DENIED, PERMISSION_DEFAULT_FLAG),
        BuildBriefPermData(TEST_PERMISSION_MICROPHONE, PERMISSION_DENIED, PERMISSION_DEFAULT_FLAG),
    };
    PermissionDataBrief::GetInstance().ReplaceBriefPermDataByTokenId(PRE_AUTH_TOKEN_ID_FIRST, briefList);

    // only camera is requested; microphone keeps its denied state in the whole-token flush
    std::vector<BundlePreAuthorization> list = {BuildPreAuthBundle(PRE_AUTH_BUNDLE_FIRST,
        {{TEST_PERMISSION_CAMERA, true}})};
    ASSERT_EQ(RET_SUCCESS, AccessTokenInfoManager::GetInstance().UpdatePreAuthorizationList(list));

    std::vector<BriefPermData> updated;
    ASSERT_EQ(RET_SUCCESS,
        PermissionDataBrief::GetInstance().GetBriefPermDataByTokenId(PRE_AUTH_TOKEN_ID_FIRST, updated));
    auto* camera = FindBriefByPermission(updated, TEST_PERMISSION_CAMERA);
    ASSERT_NE(nullptr, camera);
    EXPECT_EQ(PERMISSION_GRANTED, camera->status);
    auto* microphone = FindBriefByPermission(updated, TEST_PERMISSION_MICROPHONE);
    ASSERT_NE(nullptr, microphone);
    EXPECT_EQ(PERMISSION_DENIED, microphone->status);
    EXPECT_EQ(static_cast<uint32_t>(PERMISSION_DEFAULT_FLAG), microphone->flag);
    EXPECT_EQ(1U, GetMockDbState().deleteAndInsertCallCount);
    EXPECT_EQ(1U, CountPermStateDelInfo(GetMockDbState().lastDeleteInfos, PRE_AUTH_TOKEN_ID_FIRST));
    // the AddInfo carries both rows of the token
    ASSERT_EQ(1U, GetMockDbState().lastAddInfos.size());
    ASSERT_EQ(2U, GetMockDbState().lastAddInfos[0].addValues.size());
    const GenericValues* microphoneRow = nullptr;
    for (const auto& value : GetMockDbState().lastAddInfos[0].addValues) {
        if (value.GetString(TokenFiledConst::FIELD_PERMISSION_NAME) == TEST_PERMISSION_MICROPHONE) {
            microphoneRow = &value;
        }
    }
    ASSERT_NE(nullptr, microphoneRow);
    EXPECT_EQ(static_cast<int32_t>(PERMISSION_DENIED),
        microphoneRow->GetInt(TokenFiledConst::FIELD_GRANT_STATE));
}

/**
 * @tc.name: UpdatePreAuthorizationList014
 * @tc.desc: A brief entry whose opcode has no known permission name is skipped;
 *           the valid permission of the same token is still refreshed.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PreAuthorizationUpdateTest, UpdatePreAuthorizationList014, TestSize.Level2)
{
    constexpr uint16_t invalidPermCode = 0xFFFF; // far beyond the permission map size
    InsertToken(PRE_AUTH_TOKEN_ID_FIRST, PRE_AUTH_BUNDLE_FIRST, false);
    std::vector<BriefPermData> briefList = {
        BuildBriefPermData(TEST_PERMISSION_CAMERA, PERMISSION_DENIED, PERMISSION_DEFAULT_FLAG),
    };
    BriefPermData invalid = {};
    invalid.permCode = invalidPermCode;
    invalid.status = static_cast<int8_t>(PERMISSION_GRANTED);
    invalid.flag = PERMISSION_DEFAULT_FLAG;
    briefList.emplace_back(invalid);
    PermissionDataBrief::GetInstance().ReplaceBriefPermDataByTokenId(PRE_AUTH_TOKEN_ID_FIRST, briefList);

    std::vector<BundlePreAuthorization> list = {BuildPreAuthBundle(PRE_AUTH_BUNDLE_FIRST,
        {{TEST_PERMISSION_CAMERA, true}})};
    ASSERT_EQ(RET_SUCCESS, AccessTokenInfoManager::GetInstance().UpdatePreAuthorizationList(list));

    std::vector<BriefPermData> updated;
    ASSERT_EQ(RET_SUCCESS,
        PermissionDataBrief::GetInstance().GetBriefPermDataByTokenId(PRE_AUTH_TOKEN_ID_FIRST, updated));
    auto* camera = FindBriefByPermission(updated, TEST_PERMISSION_CAMERA);
    ASSERT_NE(nullptr, camera);
    EXPECT_EQ(PERMISSION_GRANTED, camera->status);
    EXPECT_EQ(static_cast<uint32_t>(PERMISSION_PRE_AUTHORIZED_CANCELABLE), camera->flag);
    const BriefPermData* invalidEntry = nullptr;
    for (const auto& brief : updated) {
        if (brief.permCode == invalidPermCode) {
            invalidEntry = &brief;
        }
    }
    ASSERT_NE(nullptr, invalidEntry);
    EXPECT_EQ(static_cast<int8_t>(PERMISSION_GRANTED), invalidEntry->status);
    EXPECT_EQ(static_cast<uint32_t>(PERMISSION_DEFAULT_FLAG), invalidEntry->flag);
    EXPECT_EQ(1U, GetMockDbState().deleteAndInsertCallCount);
    EXPECT_EQ(1U, CountPermStateDelInfo(GetMockDbState().lastDeleteInfos, PRE_AUTH_TOKEN_ID_FIRST));
}

/**
 * @tc.name: UpdatePreAuthorizationList015
 * @tc.desc: A permission granted as pre-authorized cancelable flips to system fixed
 *           when pushed as non-cancelable.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PreAuthorizationUpdateTest, UpdatePreAuthorizationList015, TestSize.Level2)
{
    InsertToken(PRE_AUTH_TOKEN_ID_FIRST, PRE_AUTH_BUNDLE_FIRST, false);
    std::vector<BriefPermData> briefList = {
        BuildBriefPermData(TEST_PERMISSION_CAMERA, PERMISSION_GRANTED,
            PERMISSION_PRE_AUTHORIZED_CANCELABLE),
    };
    PermissionDataBrief::GetInstance().ReplaceBriefPermDataByTokenId(PRE_AUTH_TOKEN_ID_FIRST, briefList);

    std::vector<BundlePreAuthorization> list = {BuildPreAuthBundle(PRE_AUTH_BUNDLE_FIRST,
        {{TEST_PERMISSION_CAMERA, false}})};
    ASSERT_EQ(RET_SUCCESS, AccessTokenInfoManager::GetInstance().UpdatePreAuthorizationList(list));

    std::vector<BriefPermData> updated;
    ASSERT_EQ(RET_SUCCESS,
        PermissionDataBrief::GetInstance().GetBriefPermDataByTokenId(PRE_AUTH_TOKEN_ID_FIRST, updated));
    auto* camera = FindBriefByPermission(updated, TEST_PERMISSION_CAMERA);
    ASSERT_NE(nullptr, camera);
    EXPECT_EQ(PERMISSION_GRANTED, camera->status);
    EXPECT_EQ(static_cast<uint32_t>(PERMISSION_SYSTEM_FIXED), camera->flag);
    EXPECT_EQ(1U, GetMockDbState().deleteAndInsertCallCount);
}

/**
 * @tc.name: UpdatePreAuthorizationList016
 * @tc.desc: A permission granted as pre-authorized fixed flips to cancelable when
 *           pushed as cancelable.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PreAuthorizationUpdateTest, UpdatePreAuthorizationList016, TestSize.Level2)
{
    InsertToken(PRE_AUTH_TOKEN_ID_FIRST, PRE_AUTH_BUNDLE_FIRST, false);
    std::vector<BriefPermData> briefList = {
        BuildBriefPermData(TEST_PERMISSION_CAMERA, PERMISSION_GRANTED, PERMISSION_SYSTEM_FIXED),
    };
    PermissionDataBrief::GetInstance().ReplaceBriefPermDataByTokenId(PRE_AUTH_TOKEN_ID_FIRST, briefList);

    std::vector<BundlePreAuthorization> list = {BuildPreAuthBundle(PRE_AUTH_BUNDLE_FIRST,
        {{TEST_PERMISSION_CAMERA, true}})};
    ASSERT_EQ(RET_SUCCESS, AccessTokenInfoManager::GetInstance().UpdatePreAuthorizationList(list));

    std::vector<BriefPermData> updated;
    ASSERT_EQ(RET_SUCCESS,
        PermissionDataBrief::GetInstance().GetBriefPermDataByTokenId(PRE_AUTH_TOKEN_ID_FIRST, updated));
    auto* camera = FindBriefByPermission(updated, TEST_PERMISSION_CAMERA);
    ASSERT_NE(nullptr, camera);
    EXPECT_EQ(PERMISSION_GRANTED, camera->status);
    EXPECT_EQ(static_cast<uint32_t>(PERMISSION_PRE_AUTHORIZED_CANCELABLE), camera->flag);
    EXPECT_EQ(1U, GetMockDbState().deleteAndInsertCallCount);
}

/**
 * @tc.name: UpdatePreAuthorizationList017
 * @tc.desc: A system_grant permission is never touched by the pre-authorization
 *           push: it keeps its state and the DB is not flushed.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PreAuthorizationUpdateTest, UpdatePreAuthorizationList017, TestSize.Level2)
{
    InsertToken(PRE_AUTH_TOKEN_ID_FIRST, PRE_AUTH_BUNDLE_FIRST, false);
    std::vector<BriefPermData> briefList = {
        BuildBriefPermData(TEST_PERMISSION_INTERNET, PERMISSION_GRANTED, PERMISSION_SYSTEM_FIXED),
    };
    PermissionDataBrief::GetInstance().ReplaceBriefPermDataByTokenId(PRE_AUTH_TOKEN_ID_FIRST, briefList);

    std::vector<BundlePreAuthorization> list = {BuildPreAuthBundle(PRE_AUTH_BUNDLE_FIRST,
        {{TEST_PERMISSION_INTERNET, true}})};
    ASSERT_EQ(RET_SUCCESS, AccessTokenInfoManager::GetInstance().UpdatePreAuthorizationList(list));

    std::vector<BriefPermData> updated;
    ASSERT_EQ(RET_SUCCESS,
        PermissionDataBrief::GetInstance().GetBriefPermDataByTokenId(PRE_AUTH_TOKEN_ID_FIRST, updated));
    auto* internet = FindBriefByPermission(updated, TEST_PERMISSION_INTERNET);
    ASSERT_NE(nullptr, internet);
    EXPECT_EQ(PERMISSION_GRANTED, internet->status);
    EXPECT_EQ(static_cast<uint32_t>(PERMISSION_SYSTEM_FIXED), internet->flag);
    EXPECT_EQ(0U, GetMockDbState().deleteAndInsertCallCount);
}

/**
 * @tc.name: UpdatePreAuthorizationList018
 * @tc.desc: A permission granted by the user keeps the user state: the
 *           pre-authorization push does not rewrite it and the DB is not touched.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PreAuthorizationUpdateTest, UpdatePreAuthorizationList018, TestSize.Level2)
{
    InsertToken(PRE_AUTH_TOKEN_ID_FIRST, PRE_AUTH_BUNDLE_FIRST, false);
    std::vector<BriefPermData> briefList = {
        BuildBriefPermData(TEST_PERMISSION_CAMERA, PERMISSION_GRANTED, PERMISSION_USER_SET),
    };
    PermissionDataBrief::GetInstance().ReplaceBriefPermDataByTokenId(PRE_AUTH_TOKEN_ID_FIRST, briefList);

    std::vector<BundlePreAuthorization> list = {BuildPreAuthBundle(PRE_AUTH_BUNDLE_FIRST,
        {{TEST_PERMISSION_CAMERA, true}})};
    ASSERT_EQ(RET_SUCCESS, AccessTokenInfoManager::GetInstance().UpdatePreAuthorizationList(list));

    std::vector<BriefPermData> updated;
    ASSERT_EQ(RET_SUCCESS,
        PermissionDataBrief::GetInstance().GetBriefPermDataByTokenId(PRE_AUTH_TOKEN_ID_FIRST, updated));
    auto* camera = FindBriefByPermission(updated, TEST_PERMISSION_CAMERA);
    ASSERT_NE(nullptr, camera);
    EXPECT_EQ(PERMISSION_GRANTED, camera->status);
    EXPECT_EQ(static_cast<uint32_t>(PERMISSION_USER_SET), camera->flag);
    EXPECT_EQ(0U, GetMockDbState().deleteAndInsertCallCount);
}

/**
 * @tc.name: UpdatePreAuthorizationList019
 * @tc.desc: A permission denied by the user keeps the user state: the
 *           pre-authorization push does not grant it and the DB is not touched.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PreAuthorizationUpdateTest, UpdatePreAuthorizationList019, TestSize.Level2)
{
    InsertToken(PRE_AUTH_TOKEN_ID_FIRST, PRE_AUTH_BUNDLE_FIRST, false);
    std::vector<BriefPermData> briefList = {
        BuildBriefPermData(TEST_PERMISSION_CAMERA, PERMISSION_DENIED, PERMISSION_USER_SET),
    };
    PermissionDataBrief::GetInstance().ReplaceBriefPermDataByTokenId(PRE_AUTH_TOKEN_ID_FIRST, briefList);

    std::vector<BundlePreAuthorization> list = {BuildPreAuthBundle(PRE_AUTH_BUNDLE_FIRST,
        {{TEST_PERMISSION_CAMERA, true}})};
    ASSERT_EQ(RET_SUCCESS, AccessTokenInfoManager::GetInstance().UpdatePreAuthorizationList(list));

    std::vector<BriefPermData> updated;
    ASSERT_EQ(RET_SUCCESS,
        PermissionDataBrief::GetInstance().GetBriefPermDataByTokenId(PRE_AUTH_TOKEN_ID_FIRST, updated));
    auto* camera = FindBriefByPermission(updated, TEST_PERMISSION_CAMERA);
    ASSERT_NE(nullptr, camera);
    EXPECT_EQ(PERMISSION_DENIED, camera->status);
    EXPECT_EQ(static_cast<uint32_t>(PERMISSION_USER_SET), camera->flag);
    EXPECT_EQ(0U, GetMockDbState().deleteAndInsertCallCount);
}

/**
 * @tc.name: UpdatePreAuthorizationList020
 * @tc.desc: A kernel write failure aborts the whole refresh before the db and the
 *           cache commits; the tokens written before it are restored from their
 *           saved pre-call data.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PreAuthorizationUpdateTest, UpdatePreAuthorizationList020, TestSize.Level2)
{
    InsertToken(PRE_AUTH_TOKEN_ID_FIRST, PRE_AUTH_BUNDLE_FIRST, false);
    std::vector<BriefPermData> firstBrief = {
        BuildBriefPermData(TEST_PERMISSION_CAMERA, PERMISSION_DENIED, PERMISSION_DEFAULT_FLAG),
    };
    PermissionDataBrief::GetInstance().ReplaceBriefPermDataByTokenId(PRE_AUTH_TOKEN_ID_FIRST, firstBrief);
    InsertToken(PRE_AUTH_TOKEN_ID_SECOND, PRE_AUTH_BUNDLE_SECOND, false);
    std::vector<BriefPermData> secondBrief = {
        BuildBriefPermData(TEST_PERMISSION_CAMERA, PERMISSION_DENIED, PERMISSION_DEFAULT_FLAG),
    };
    PermissionDataBrief::GetInstance().ReplaceBriefPermDataByTokenId(PRE_AUTH_TOKEN_ID_SECOND, secondBrief);
    // ascending token id order: FIRST succeeds, SECOND fails twice (write + retry)
    GetFakeSpmKernelState().addPermRetSequence = {RET_SUCCESS, FAKE_KERNEL_WRITE_ERR, FAKE_KERNEL_WRITE_ERR};

    std::vector<BundlePreAuthorization> list = {
        BuildPreAuthBundle(PRE_AUTH_BUNDLE_FIRST, {{TEST_PERMISSION_CAMERA, true}}),
        BuildPreAuthBundle(PRE_AUTH_BUNDLE_SECOND, {{TEST_PERMISSION_CAMERA, true}})};
    ASSERT_EQ(FAKE_KERNEL_WRITE_ERR, AccessTokenInfoManager::GetInstance().UpdatePreAuthorizationList(list));

    // kernel call order: FIRST's new bitmap, SECOND's write + retry, FIRST's pre-call bitmap
    const FakeSpmKernelState& kernel = GetFakeSpmKernelState();
    ASSERT_EQ(4U, kernel.addPermTokenIds.size());
    EXPECT_EQ(PRE_AUTH_TOKEN_ID_FIRST, kernel.addPermTokenIds[0]);
    EXPECT_EQ(PRE_AUTH_TOKEN_ID_SECOND, kernel.addPermTokenIds[1]);
    EXPECT_EQ(PRE_AUTH_TOKEN_ID_SECOND, kernel.addPermTokenIds[2]);
    EXPECT_EQ(PRE_AUTH_TOKEN_ID_FIRST, kernel.addPermTokenIds[3]);
    // the rollback call restores FIRST's pre-call effective set: CAMERA was denied, so empty
    ASSERT_EQ(4U, kernel.addPermOpCodeBatches.size());
    EXPECT_TRUE(kernel.addPermOpCodeBatches[3].empty());
    // the batch aborted before the db flush and the cache commit
    EXPECT_EQ(0U, GetMockDbState().deleteAndInsertCallCount);
    std::vector<BriefPermData> rolledBack;
    ASSERT_EQ(RET_SUCCESS,
        PermissionDataBrief::GetInstance().GetBriefPermDataByTokenId(PRE_AUTH_TOKEN_ID_FIRST, rolledBack));
    auto* cameraFirst = FindBriefByPermission(rolledBack, TEST_PERMISSION_CAMERA);
    ASSERT_NE(nullptr, cameraFirst);
    EXPECT_EQ(PERMISSION_DENIED, cameraFirst->status);
    EXPECT_EQ(static_cast<uint32_t>(PERMISSION_DEFAULT_FLAG), cameraFirst->flag);
}
} // namespace AccessToken
} // namespace Security
} // namespace OHOS
