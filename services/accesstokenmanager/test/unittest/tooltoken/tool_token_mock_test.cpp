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

#include <algorithm>
#include <unistd.h>
#include <gtest/gtest.h>

#define private public
#include "accesstoken_manager_service.h"
#include "claw_token_info_manager.h"
#undef private

#include "access_token_error.h"
#include "accesstoken_id_manager.h"
#include "accesstoken_info_manager.h"
#include "claw_ticket_manager.h"
#include "claw_token_info_manager.h"
#include "generic_values.h"
#include "hap_info_parcel.h"
#include "hap_policy_parcel.h"
#include "mock_permission.h"
#include "permission_map.h"
#include "permission_map_fence.h"
#include "saf_agent_fence.h"
#include "test_common.h"
#include "token_setproc.h"

using namespace testing::ext;

namespace OHOS {
namespace Security {
namespace AccessToken {
namespace {
constexpr int32_t USER_ID = 100;
constexpr int32_t INST_INDEX = 0;
constexpr int32_t API_VERSION_9 = 9;
constexpr int32_t ROOT_UID = 0;
constexpr size_t MAX_CHALLENGE_LENGTH = 40960;
const std::string DEFAULT_AGENT_ID = "1001";
const std::string CUSTOM_SCREEN_CAPTURE = "ohos.permission.CUSTOM_SCREEN_CAPTURE";
const std::string ACCESS_SYSTEM_SETTINGS = "ohos.permission.ACCESS_SYSTEM_SETTINGS";
const std::string LOCATION_PERMISSION = "ohos.permission.LOCATION";
const std::string WIFI_PERMISSION = "ohos.permission.GET_WIFI_INFO";
const std::string CAMERA_PERMISSION = "ohos.permission.CAMERA";
const std::string MICROPHONE_PERMISSION = "ohos.permission.MICROPHONE";
const std::string AUDIO_PERMISSION = "ohos.permission.MANAGE_AUDIO_CONFIG";
const std::string PUSH_PERMISSION = "ohos.permission.ACCESS_PUSH_SERVICE";
const std::string MANAGE_TOOL_RUNTIME_PERMISSIONS = "ohos.permission.MANAGE_TOOL_RUNTIME_PERMISSIONS";
const std::string MANAGE_USER_POLICY = "ohos.permission.MANAGE_USER_POLICY";
const std::string KERNEL_PLUGIN_PERMISSION = "ohos.permission.kernel.SUPPORT_PLUGIN";
const std::string WRITE_CALENDAR_PERMISSION = "ohos.permission.WRITE_CALENDAR";
const std::string UNDECLARED_PERMISSION = "ohos.permission.TEST_UNDECLARED";
uint64_t g_selfShellTokenId = 0;

class FailingCliTokenInfoInner final : public ClawTokenInfoInnerBase {
public:
    int32_t InitForTest(const ClawTokenBaseInfo& baseInfo)
    {
        return InitBaseInfo(baseInfo);
    }

    ToolTokenType GetType() const override
    {
        return ToolTokenType::CLI;
    }
};

PermissionStatus BuildStatus(const std::string& name, int grantStatus, uint32_t flag)
{
    return { .permissionName = name, .grantStatus = grantStatus, .grantFlag = flag };
}

PermissionStatus BuildGrantedStatus(const std::string& name, uint32_t flag = PERMISSION_USER_SET)
{
    return BuildStatus(name, PERMISSION_GRANTED, flag);
}

std::vector<std::string> BuildMockTypeARuntimePermissions()
{
    return {
        LOCATION_PERMISSION,
        WIFI_PERMISSION,
        CAMERA_PERMISSION,
        MICROPHONE_PERMISSION,
        AUDIO_PERMISSION,
        PUSH_PERMISSION,
        KERNEL_PLUGIN_PERMISSION,
    };
}

std::map<std::string, std::vector<std::string>> BuildCliRuntimeMockMap()
{
    return {
        { CUSTOM_SCREEN_CAPTURE, BuildMockTypeARuntimePermissions() },
        { ACCESS_SYSTEM_SETTINGS, { ACCESS_SYSTEM_SETTINGS } },
        { CAMERA_PERMISSION, { CAMERA_PERMISSION } },
    };
}

std::map<std::string, std::vector<std::string>> BuildCliCommandMockMap()
{
    return {
        { "location:query", { CUSTOM_SCREEN_CAPTURE } },
        { "settings:set", { ACCESS_SYSTEM_SETTINGS } },
        { "camera:capture", { CAMERA_PERMISSION } },
    };
}

CliInfo BuildCliInfo(const std::string& cliName, const std::string& subCliName)
{
    return { .cliName = cliName, .subCliName = subCliName };
}

CliInitInfoIdl ConvertCliInitInfoToIdl(const CliInitInfo& info)
{
    return {
        .hostTokenId = info.hostTokenId,
        .challenge = info.challenge,
        .cliInfo = {
            .cliName = info.cliInfo.cliName,
            .subCliName = info.cliInfo.subCliName,
        },
    };
}

void MockVerifiedCliInfoForInit(AccessTokenID hostTokenId, const CliInfo& cliInfo,
    const std::vector<std::string>& permissions)
{
    SAF::CliInfo verifiedCliInfo = {
        .callerTokenId = std::to_string(hostTokenId),
        .cliCmdName = cliInfo.cliName,
        .subCliCmdName = cliInfo.subCliName,
        .permissionList = permissions,
    };
    SetMockVerifyTicketV2Result({ verifiedCliInfo }, RET_SUCCESS);
}

uint64_t CreateServiceTestToken(
    const std::string& bundleName, bool isSystemApp, const std::vector<PermissionStatus>& permStates)
{
    HapInfoParams hapInfo = {
        .userID = USER_ID,
        .bundleName = bundleName,
        .instIndex = INST_INDEX,
        .dlpType = static_cast<int>(HapDlpType::DLP_COMMON),
        .apiVersion = API_VERSION_9,
        .isSystemApp = isSystemApp,
        .appIDDesc = bundleName,
    };
    HapPolicy hapPolicy = { .apl = APL_SYSTEM_BASIC, .domain = "test.domain", .permStateList = permStates };
    AccessTokenIDEx tokenIdEx = {0};
    std::vector<GenericValues> undefValues;
    int32_t ret = AccessTokenInfoManager::GetInstance().CreateHapTokenInfo(
        hapInfo, hapPolicy, tokenIdEx, undefValues);
    if (ret != RET_SUCCESS) {
        return 0;
    }
    return tokenIdEx.tokenIDEx;
}

AccessTokenID GetTokenIdFromFullTokenId(uint64_t fullTokenId)
{
    AccessTokenIDEx tokenIdEx = {0};
    tokenIdEx.tokenIDEx = fullTokenId;
    return tokenIdEx.tokenIdExStruct.tokenID;
}

class SelfTokenGuard final {
public:
    SelfTokenGuard() : tokenId_(GetSelfTokenID()) {}
    ~SelfTokenGuard()
    {
        SetSelfTokenID(tokenId_);
    }

private:
    uint64_t tokenId_;
};

class UidGuard final {
public:
    UidGuard() : uid_(getuid()) {}
    ~UidGuard()
    {
        (void)setuid(uid_);
    }

private:
    uint32_t uid_;
};

class TokenCleaner final {
public:
    void Add(AccessTokenID tokenId)
    {
        if (tokenId != INVALID_TOKENID) {
            tokenIds_.emplace_back(tokenId);
        }
    }

    ~TokenCleaner()
    {
        for (auto tokenId : tokenIds_) {
            (void)AccessTokenInfoManager::GetInstance().RemoveHapTokenInfo(tokenId);
        }
    }

private:
    std::vector<AccessTokenID> tokenIds_;
};

void PrepareMockEnvironment(
    const std::map<std::string, std::vector<std::string>>& commandMap = BuildCliCommandMockMap())
{
    ResetMockCounter();
    SetMockCommandPermissionsForTest(commandMap);
    SetMockCliRuntimePermissionsForTest(BuildCliRuntimeMockMap());
}

int32_t VerifyRuntimePermission(AccessTokenID tokenId, const std::string& permissionName)
{
    return ToolTokenInfoManager::GetInstance().VerifyToolAccessToken(tokenId, permissionName);
}

} // namespace

class ToolTokenMockTest : public testing::Test {
public:
    static void SetUpTestCase()
    {
        g_selfShellTokenId = GetSelfTokenID();
        TestCommon::SetTestEvironment(g_selfShellTokenId);
    }

    static void TearDownTestCase()
    {
        TestCommon::ResetTestEvironment();
        SetSelfTokenID(g_selfShellTokenId);
    }

    void SetUp() override
    {
        atManagerService_ = DelayedSingleton<AccessTokenManagerService>::GetInstance();
        EXPECT_NE(nullptr, atManagerService_);
        atManagerService_->Initialize();

        ClearMockCliRuntimePermissionsForTest();
        ResetMockCounter();
        (void)ToolTokenInfoManager::GetInstance().DeleteToolTokenByPid(getpid());
    }

    void TearDown() override
    {
        ClearMockCliRuntimePermissionsForTest();
        ResetMockCounter();
        (void)ToolTokenInfoManager::GetInstance().DeleteToolTokenByPid(getpid());
        DelayedSingleton<AccessTokenManagerService>::DestroyInstance();
        atManagerService_ = nullptr;
    }

public:
    std::shared_ptr<AccessTokenManagerService> atManagerService_;

protected:
    int32_t InitCliToolTokenRet(const CliInitInfo& initInfo, uint64_t& fullTokenId,
        std::vector<PermissionWithValueIdl>& kernelPermIdlList)
    {
        UidGuard uidGuard;
        (void)setuid(ROOT_UID);
        return atManagerService_->InitCliToken(ConvertCliInitInfoToIdl(initInfo), fullTokenId, kernelPermIdlList);
    }

#ifdef SUPPORT_MANAGE_USER_POLICY
    int32_t SetUserPolicyRet(const std::vector<UserPermissionPolicyIdl>& userPermissionList)
    {
        MockToken mock(g_selfShellTokenId, "accesstoken_service", false);
        mock.Grant(MANAGE_USER_POLICY);
        return atManagerService_->SetUserPolicy(userPermissionList);
    }

    int32_t ClearUserPolicyRet(const std::vector<std::string>& permissionList)
    {
        MockToken mock(g_selfShellTokenId, "accesstoken_service", false);
        mock.Grant(MANAGE_USER_POLICY);
        return atManagerService_->ClearUserPolicy(permissionList);
    }
#endif
};

/**
 * @tc.name: InitCliToken_001
 * @tc.desc: Test InitCliToken fails when challenge does not exist.
 * @tc.type: FUNC
 */
HWTEST_F(ToolTokenMockTest, InitCliToken_001, TestSize.Level1)
{
    AccessTokenID hostTokenId = INVALID_TOKENID;
    TokenCleaner cleaner;
    uint64_t hostFullTokenId = CreateServiceTestToken("tooltoken_init_001_host", true,
        { BuildGrantedStatus(ACCESS_SYSTEM_SETTINGS) });
    ASSERT_NE(0, hostFullTokenId);
    hostTokenId = GetTokenIdFromFullTokenId(hostFullTokenId);
    cleaner.Add(hostTokenId);

    CliInitInfo initInfo = {
        .hostTokenId = hostTokenId,
        .challenge = "not_exist_challenge",
        .cliInfo = BuildCliInfo("settings", "set"),
    };
    uint64_t fullTokenId = 0;
    std::vector<PermissionWithValueIdl> kernelPermIdlList;
    EXPECT_EQ(AccessTokenError::ERR_PARAM_INVALID,
        InitCliToolTokenRet(initInfo, fullTokenId, kernelPermIdlList));
}

/**
 * @tc.name: InitCliToken_002
 * @tc.desc: Test consumed challenge cannot be reused after successful initialization.
 * @tc.type: FUNC
 */
HWTEST_F(ToolTokenMockTest, InitCliToken_002, TestSize.Level1)
{
    AccessTokenID hostTokenId = INVALID_TOKENID;
    TokenCleaner cleaner;
    uint64_t hostFullTokenId = CreateServiceTestToken(
        "tooltoken_init_002_host", true, { BuildGrantedStatus(ACCESS_SYSTEM_SETTINGS) });
    ASSERT_NE(0, hostFullTokenId);
    hostTokenId = GetTokenIdFromFullTokenId(hostFullTokenId);
    cleaner.Add(hostTokenId);

    PrepareMockEnvironment();
    MockVerifiedCliInfoForInit(hostTokenId, BuildCliInfo("settings", "set"), {ACCESS_SYSTEM_SETTINGS});
    const std::string challenge = "init_010_challenge";
    CliInitInfo initInfo = {
        .hostTokenId = hostTokenId,
        .challenge = challenge,
        .cliInfo = BuildCliInfo("settings", "set"),
    };
    uint64_t fullTokenId = 0;
    std::vector<PermissionWithValueIdl> kernelPermIdlList;
    ASSERT_EQ(RET_SUCCESS, InitCliToolTokenRet(initInfo, fullTokenId, kernelPermIdlList));
    AccessTokenID tokenId = GetTokenIdFromFullTokenId(fullTokenId);
    ASSERT_NE(INVALID_TOKENID, tokenId);

    uint64_t secondFullTokenId = 0;
    std::vector<PermissionWithValueIdl> secondKernelPermIdlList;
    EXPECT_EQ(AccessTokenError::ERR_PARAM_INVALID,
        InitCliToolTokenRet(initInfo, secondFullTokenId, secondKernelPermIdlList));
    EXPECT_EQ(RET_SUCCESS, ToolTokenInfoManager::GetInstance().DeleteToolTokenByPid(getpid()));
}

/**
 * @tc.name: InitCliToken_003
 * @tc.desc: Test mismatched cliInfo fails and original challenge can retry with correct cliInfo.
 * @tc.type: FUNC
 */
HWTEST_F(ToolTokenMockTest, InitCliToken_003, TestSize.Level1)
{
    AccessTokenID hostTokenId = INVALID_TOKENID;
    TokenCleaner cleaner;
    uint64_t hostFullTokenId = CreateServiceTestToken(
        "tooltoken_init_003_host", true, { BuildGrantedStatus(ACCESS_SYSTEM_SETTINGS) });
    ASSERT_NE(0, hostFullTokenId);
    hostTokenId = GetTokenIdFromFullTokenId(hostFullTokenId);
    cleaner.Add(hostTokenId);

    PrepareMockEnvironment();
    MockVerifiedCliInfoForInit(hostTokenId, BuildCliInfo("settings", "set"), {ACCESS_SYSTEM_SETTINGS});
    const std::string challenge = "init_011_challenge";
    CliInitInfo failedInitInfo = {
        .hostTokenId = hostTokenId,
        .challenge = challenge,
        .cliInfo = BuildCliInfo("settings", "wrong"),
    };
    uint64_t failedFullTokenId = 0;
    std::vector<PermissionWithValueIdl> failedKernelPermIdlList;
    EXPECT_EQ(AccessTokenError::ERR_PARAM_INVALID,
        InitCliToolTokenRet(failedInitInfo, failedFullTokenId, failedKernelPermIdlList));

    CliInitInfo initInfo = {
        .hostTokenId = hostTokenId,
        .challenge = challenge,
        .cliInfo = BuildCliInfo("settings", "set"),
    };
    uint64_t fullTokenId = 0;
    std::vector<PermissionWithValueIdl> kernelPermIdlList;
    MockVerifiedCliInfoForInit(hostTokenId, BuildCliInfo("settings", "set"), {ACCESS_SYSTEM_SETTINGS});
    ASSERT_EQ(RET_SUCCESS, InitCliToolTokenRet(initInfo, fullTokenId, kernelPermIdlList));
    AccessTokenID tokenId = GetTokenIdFromFullTokenId(fullTokenId);
    ASSERT_NE(INVALID_TOKENID, tokenId);
    EXPECT_EQ(RET_SUCCESS, ToolTokenInfoManager::GetInstance().DeleteToolTokenByPid(getpid()));
}

/**
 * @tc.name: InitCliToken_004
 * @tc.desc: Test mismatched hostTokenId fails and original challenge can retry with correct hostTokenId.
 * @tc.type: FUNC
 */
HWTEST_F(ToolTokenMockTest, InitCliToken_004, TestSize.Level1)
{
    AccessTokenID hostTokenId = INVALID_TOKENID;
    AccessTokenID otherHostTokenId = INVALID_TOKENID;
    TokenCleaner cleaner;
    uint64_t hostFullTokenId = CreateServiceTestToken(
        "tooltoken_init_004_host", true, { BuildGrantedStatus(ACCESS_SYSTEM_SETTINGS) });
    uint64_t otherHostFullTokenId = CreateServiceTestToken(
        "tooltoken_init_004_other_host", true, { BuildGrantedStatus(ACCESS_SYSTEM_SETTINGS) });
    ASSERT_NE(0, hostFullTokenId);
    ASSERT_NE(0, otherHostFullTokenId);
    hostTokenId = GetTokenIdFromFullTokenId(hostFullTokenId);
    otherHostTokenId = GetTokenIdFromFullTokenId(otherHostFullTokenId);
    cleaner.Add(hostTokenId);
    cleaner.Add(otherHostTokenId);

    PrepareMockEnvironment();
    MockVerifiedCliInfoForInit(hostTokenId, BuildCliInfo("settings", "set"), {ACCESS_SYSTEM_SETTINGS});
    const std::string challenge = "init_016_challenge";

    CliInitInfo failedInitInfo = {
        .hostTokenId = otherHostTokenId,
        .challenge = challenge,
        .cliInfo = BuildCliInfo("settings", "set"),
    };
    uint64_t failedFullTokenId = 0;
    std::vector<PermissionWithValueIdl> failedKernelPermIdlList;
    EXPECT_EQ(AccessTokenError::ERR_PARAM_INVALID,
        InitCliToolTokenRet(failedInitInfo, failedFullTokenId, failedKernelPermIdlList));

    CliInitInfo initInfo = {
        .hostTokenId = hostTokenId,
        .challenge = challenge,
        .cliInfo = BuildCliInfo("settings", "set"),
    };
    uint64_t fullTokenId = 0;
    std::vector<PermissionWithValueIdl> kernelPermIdlList;
    MockVerifiedCliInfoForInit(hostTokenId, BuildCliInfo("settings", "set"), {ACCESS_SYSTEM_SETTINGS});
    ASSERT_EQ(RET_SUCCESS, InitCliToolTokenRet(initInfo, fullTokenId, kernelPermIdlList));
    AccessTokenID tokenId = GetTokenIdFromFullTokenId(fullTokenId);
    ASSERT_NE(INVALID_TOKENID, tokenId);
    EXPECT_EQ(RET_SUCCESS, ToolTokenInfoManager::GetInstance().DeleteToolTokenByPid(getpid()));
}

/**
 * @tc.name: InitCliToken_005
 * @tc.desc: Test repeated creation in the same pid returns already-exist.
 * @tc.type: FUNC
 */
HWTEST_F(ToolTokenMockTest, InitCliToken_005, TestSize.Level1)
{
    AccessTokenID hostTokenId = INVALID_TOKENID;
    TokenCleaner cleaner;
    uint64_t hostFullTokenId = CreateServiceTestToken(
        "tooltoken_init_005_host", true, { BuildGrantedStatus(ACCESS_SYSTEM_SETTINGS) });
    ASSERT_NE(0, hostFullTokenId);
    hostTokenId = GetTokenIdFromFullTokenId(hostFullTokenId);
    cleaner.Add(hostTokenId);

    PrepareMockEnvironment();
    MockVerifiedCliInfoForInit(hostTokenId, BuildCliInfo("settings", "set"), {ACCESS_SYSTEM_SETTINGS});
    const std::string firstChallenge = "init_012_first_challenge";
    CliInitInfo firstInitInfo = {
        .hostTokenId = hostTokenId,
        .challenge = "tooltoken_mock_first_challenge",
        .cliInfo = BuildCliInfo("settings", "set"),
    };
    uint64_t firstFullTokenId = 0;
    std::vector<PermissionWithValueIdl> firstKernelPermIdlList;
    ASSERT_EQ(RET_SUCCESS, InitCliToolTokenRet(firstInitInfo, firstFullTokenId, firstKernelPermIdlList));
    AccessTokenID tokenId = GetTokenIdFromFullTokenId(firstFullTokenId);
    ASSERT_NE(INVALID_TOKENID, tokenId);

    MockVerifiedCliInfoForInit(hostTokenId, BuildCliInfo("settings", "set"), { ACCESS_SYSTEM_SETTINGS });
    CliInitInfo secondInitInfo = {
        .hostTokenId = hostTokenId,
        .challenge = "tooltoken_mock_second_challenge",
        .cliInfo = BuildCliInfo("settings", "set"),
    };
    uint64_t secondFullTokenId = 0;
    std::vector<PermissionWithValueIdl> secondKernelPermIdlList;
    EXPECT_EQ(AccessTokenError::ERR_TOOL_TOKEN_ALREADY_EXIST,
        InitCliToolTokenRet(secondInitInfo, secondFullTokenId, secondKernelPermIdlList));
    EXPECT_EQ(RET_SUCCESS, ToolTokenInfoManager::GetInstance().DeleteToolTokenByPid(getpid()));
}

/**
 * @tc.name: InitCliToken_006
 * @tc.desc: Test token can be rebuilt after deletion.
 * @tc.type: FUNC
 */
HWTEST_F(ToolTokenMockTest, InitCliToken_006, TestSize.Level1)
{
    AccessTokenID hostTokenId = INVALID_TOKENID;
    TokenCleaner cleaner;
    uint64_t hostFullTokenId = CreateServiceTestToken(
        "tooltoken_init_0063_host", true, { BuildGrantedStatus(ACCESS_SYSTEM_SETTINGS) });
    ASSERT_NE(0, hostFullTokenId);
    hostTokenId = GetTokenIdFromFullTokenId(hostFullTokenId);
    cleaner.Add(hostTokenId);

    PrepareMockEnvironment();
    MockVerifiedCliInfoForInit(hostTokenId, BuildCliInfo("settings", "set"), {ACCESS_SYSTEM_SETTINGS});
    const std::string firstChallenge = "init_013_first_challenge";
    CliInitInfo firstInitInfo = {
        .hostTokenId = hostTokenId,
        .challenge = "tooltoken_mock_first_challenge",
        .cliInfo = BuildCliInfo("settings", "set"),
    };
    uint64_t firstFullTokenId = 0;
    std::vector<PermissionWithValueIdl> firstKernelPermIdlList;
    ASSERT_EQ(RET_SUCCESS, InitCliToolTokenRet(firstInitInfo, firstFullTokenId, firstKernelPermIdlList));
    AccessTokenID firstTokenId = GetTokenIdFromFullTokenId(firstFullTokenId);
    ASSERT_NE(INVALID_TOKENID, firstTokenId);
    EXPECT_EQ(RET_SUCCESS, ToolTokenInfoManager::GetInstance().DeleteToolTokenByPid(getpid()));

    MockVerifiedCliInfoForInit(hostTokenId, BuildCliInfo("settings", "set"), { ACCESS_SYSTEM_SETTINGS });
    CliInitInfo secondInitInfo = {
        .hostTokenId = hostTokenId,
        .challenge = "tooltoken_mock_second_challenge",
        .cliInfo = BuildCliInfo("settings", "set"),
    };
    uint64_t secondFullTokenId = 0;
    std::vector<PermissionWithValueIdl> secondKernelPermIdlList;
    ASSERT_EQ(RET_SUCCESS, InitCliToolTokenRet(secondInitInfo, secondFullTokenId, secondKernelPermIdlList));
    AccessTokenID secondTokenId = GetTokenIdFromFullTokenId(secondFullTokenId);
    ASSERT_NE(INVALID_TOKENID, secondTokenId);
    EXPECT_EQ(RET_SUCCESS, ToolTokenInfoManager::GetInstance().DeleteToolTokenByPid(getpid()));
}

/**
 * @tc.name: InitCliToken_007
 * @tc.desc: Test empty permissionNames challenge creates a no-permission token.
 * @tc.type: FUNC
 */
HWTEST_F(ToolTokenMockTest, InitCliToken_007, TestSize.Level1)
{
    AccessTokenID hostTokenId = INVALID_TOKENID;
    TokenCleaner cleaner;
    uint64_t hostFullTokenId = CreateServiceTestToken("tooltoken_init_007_host", true, {});
    ASSERT_NE(0, hostFullTokenId);
    hostTokenId = GetTokenIdFromFullTokenId(hostFullTokenId);
    cleaner.Add(hostTokenId);

    PrepareMockEnvironment();
    MockVerifiedCliInfoForInit(hostTokenId, BuildCliInfo("camera", "capture"), {});

    CliInitInfo initInfo = {
        .hostTokenId = hostTokenId,
        .challenge = "tooltoken_mock_challenge",
        .cliInfo = BuildCliInfo("camera", "capture"),
    };
    uint64_t fullTokenId = 0;
    std::vector<PermissionWithValueIdl> kernelPermIdlList;
    ASSERT_EQ(RET_SUCCESS, InitCliToolTokenRet(initInfo, fullTokenId, kernelPermIdlList));
    AccessTokenID tokenId = GetTokenIdFromFullTokenId(fullTokenId);
    EXPECT_TRUE(kernelPermIdlList.empty());
    EXPECT_EQ(PERMISSION_DENIED, VerifyRuntimePermission(tokenId, LOCATION_PERMISSION));
    EXPECT_EQ(RET_SUCCESS, ToolTokenInfoManager::GetInstance().DeleteToolTokenByPid(getpid()));
}

/**
 * @tc.name: InitCliToken_008
 * @tc.desc: Test max-length legacy challenge passes input validation.
 * @tc.type: FUNC
 */
HWTEST_F(ToolTokenMockTest, InitCliToken_008, TestSize.Level1)
{
    AccessTokenID hostTokenId = INVALID_TOKENID;
    TokenCleaner cleaner;
    uint64_t hostFullTokenId = CreateServiceTestToken("tooltoken_init_008_host", true,
        { BuildGrantedStatus(ACCESS_SYSTEM_SETTINGS) });
    ASSERT_NE(0, hostFullTokenId);
    hostTokenId = GetTokenIdFromFullTokenId(hostFullTokenId);
    cleaner.Add(hostTokenId);

    PrepareMockEnvironment();
    MockVerifiedCliInfoForInit(hostTokenId, BuildCliInfo("settings", "set"), {ACCESS_SYSTEM_SETTINGS});
    const std::string challenge = std::string(MAX_CHALLENGE_LENGTH, 'a');

    CliInitInfo initInfo = {
        .hostTokenId = hostTokenId,
        .challenge = challenge,
        .cliInfo = BuildCliInfo("settings", "set"),
    };
    uint64_t fullTokenId = 0;
    std::vector<PermissionWithValueIdl> kernelPermIdlList;
    ASSERT_EQ(RET_SUCCESS, InitCliToolTokenRet(initInfo, fullTokenId, kernelPermIdlList));
    EXPECT_NE(INVALID_TOKENID, GetTokenIdFromFullTokenId(fullTokenId));
    EXPECT_EQ(RET_SUCCESS, ToolTokenInfoManager::GetInstance().DeleteToolTokenByPid(getpid()));
}

/**
 * @tc.name: InitCliToken_009
 * @tc.desc: Test overlong legacy challenge is rejected by input validation.
 * @tc.type: FUNC
 */
HWTEST_F(ToolTokenMockTest, InitCliToken_009, TestSize.Level1)
{
    AccessTokenID hostTokenId = INVALID_TOKENID;
    TokenCleaner cleaner;
    uint64_t hostFullTokenId = CreateServiceTestToken("tooltoken_init_009_host", true,
        { BuildGrantedStatus(ACCESS_SYSTEM_SETTINGS) });
    ASSERT_NE(0, hostFullTokenId);
    hostTokenId = GetTokenIdFromFullTokenId(hostFullTokenId);
    cleaner.Add(hostTokenId);

    PrepareMockEnvironment();
    MockVerifiedCliInfoForInit(hostTokenId, BuildCliInfo("settings", "set"), {ACCESS_SYSTEM_SETTINGS});
    const std::string challenge = std::string(MAX_CHALLENGE_LENGTH + 1, 'b');

    CliInitInfo initInfo = {
        .hostTokenId = hostTokenId,
        .challenge = challenge,
        .cliInfo = BuildCliInfo("settings", "set"),
    };
    uint64_t fullTokenId = 0;
    std::vector<PermissionWithValueIdl> kernelPermIdlList;
    EXPECT_EQ(ERR_PARAM_INVALID, InitCliToolTokenRet(initInfo, fullTokenId, kernelPermIdlList));
    EXPECT_EQ(0u, fullTokenId);
}

/**
 * @tc.name: InitCliToken_010
 * @tc.desc: Test overlong subCliName is rejected by input validation.
 * @tc.type: FUNC
 */
HWTEST_F(ToolTokenMockTest, InitCliToken_010, TestSize.Level1)
{
    CliInitInfo initInfo = {
        .hostTokenId = INVALID_TOKENID,
        .challenge = "",
        .cliInfo = BuildCliInfo("settings", std::string(MAX_CLAW_SUB_CLI_NAME_LEN + 1, 's')),
    };
    AccessTokenIDEx tokenIdEx = {0};
    std::vector<std::string> kernelPermList;
    EXPECT_EQ(ERR_PARAM_INVALID,
        ToolTokenInfoManager::GetInstance().InitCliToken(initInfo, getpid(), tokenIdEx, kernelPermList));
    EXPECT_EQ(INVALID_TOKENID, tokenIdEx.tokenIdExStruct.tokenID);
    EXPECT_TRUE(kernelPermList.empty());
}

/**
 * @tc.name: DeleteToolTokenByPid_001
 * @tc.desc: Test deleting the same pid twice returns token-not-exist on the second call.
 * @tc.type: FUNC
 */
HWTEST_F(ToolTokenMockTest, DeleteToolTokenByPid_001, TestSize.Level1)
{
    AccessTokenID hostTokenId = INVALID_TOKENID;
    TokenCleaner cleaner;
    uint64_t hostFullTokenId = CreateServiceTestToken("tooltoken_delete_001_host", true, {});
    ASSERT_NE(0, hostFullTokenId);
    hostTokenId = GetTokenIdFromFullTokenId(hostFullTokenId);
    cleaner.Add(hostTokenId);

    PrepareMockEnvironment();
    MockVerifiedCliInfoForInit(hostTokenId, BuildCliInfo("camera", "capture"), {});
    CliInitInfo initInfo = {
        .hostTokenId = hostTokenId,
        .challenge = "tooltoken_mock_challenge",
        .cliInfo = BuildCliInfo("camera", "capture"),
    };
    uint64_t fullTokenId = 0;
    std::vector<PermissionWithValueIdl> kernelPermIdlList;
    ASSERT_EQ(RET_SUCCESS, InitCliToolTokenRet(initInfo, fullTokenId, kernelPermIdlList));
    AccessTokenID tokenId = GetTokenIdFromFullTokenId(fullTokenId);
    ASSERT_NE(INVALID_TOKENID, tokenId);
    EXPECT_EQ(RET_SUCCESS, ToolTokenInfoManager::GetInstance().DeleteToolTokenByPid(getpid()));
    EXPECT_EQ(AccessTokenError::ERR_TOKENID_NOT_EXIST,
        ToolTokenInfoManager::GetInstance().DeleteToolTokenByPid(getpid()));
}

/**
 * @tc.name: GetHostTokenId_001
 * @tc.desc: Test deleted tool token returns token-not-exist when querying host token.
 * @tc.type: FUNC
 */
HWTEST_F(ToolTokenMockTest, GetHostTokenId_001, TestSize.Level1)
{
    AccessTokenID hostTokenId = INVALID_TOKENID;
    TokenCleaner cleaner;
    uint64_t hostFullTokenId = CreateServiceTestToken("tooltoken_gethost_001_host", true, {});
    ASSERT_NE(0, hostFullTokenId);
    hostTokenId = GetTokenIdFromFullTokenId(hostFullTokenId);
    cleaner.Add(hostTokenId);

    PrepareMockEnvironment();
    MockVerifiedCliInfoForInit(hostTokenId, BuildCliInfo("camera", "capture"), {});
    CliInitInfo initInfo = {
        .hostTokenId = hostTokenId,
        .challenge = "tooltoken_mock_challenge",
        .cliInfo = BuildCliInfo("camera", "capture"),
    };
    uint64_t fullTokenId = 0;
    std::vector<PermissionWithValueIdl> kernelPermIdlList;
    ASSERT_EQ(RET_SUCCESS, InitCliToolTokenRet(initInfo, fullTokenId, kernelPermIdlList));
    AccessTokenID tokenId = GetTokenIdFromFullTokenId(fullTokenId);
    ASSERT_NE(INVALID_TOKENID, tokenId);
    EXPECT_EQ(RET_SUCCESS, ToolTokenInfoManager::GetInstance().DeleteToolTokenByPid(getpid()));

    AccessTokenID queriedHostTokenId = INVALID_TOKENID;
    EXPECT_EQ(AccessTokenError::ERR_TOKENID_NOT_EXIST,
        ToolTokenInfoManager::GetInstance().GetHostTokenId(tokenId, queriedHostTokenId));
}

/**
 * @tc.name: GetHostTokenId_002
 * @tc.desc: Test existing non-tool token returns invalid-param when querying host token.
 * @tc.type: FUNC
 */
HWTEST_F(ToolTokenMockTest, GetHostTokenId_002, TestSize.Level1)
{
    AccessTokenID hostTokenId = INVALID_TOKENID;
    TokenCleaner cleaner;
    uint64_t hostFullTokenId = CreateServiceTestToken("tooltoken_gethost_002_host", true, {});
    ASSERT_NE(0, hostFullTokenId);
    hostTokenId = GetTokenIdFromFullTokenId(hostFullTokenId);
    cleaner.Add(hostTokenId);

    AccessTokenID queriedHostTokenId = INVALID_TOKENID;
    EXPECT_EQ(AccessTokenError::ERR_PARAM_INVALID,
        ToolTokenInfoManager::GetInstance().GetHostTokenId(hostTokenId, queriedHostTokenId));
}

/**
 * @tc.name: GetUserId_001
 * @tc.desc: Test querying user id validates token type and returns the user id of an existing tool token.
 * @tc.type: FUNC
 */
HWTEST_F(ToolTokenMockTest, GetUserId_001, TestSize.Level1)
{
    AccessTokenID hostTokenId = INVALID_TOKENID;
    TokenCleaner cleaner;
    uint64_t hostFullTokenId = CreateServiceTestToken("tooltoken_getuser_001_host", true, {});
    ASSERT_NE(0, hostFullTokenId);
    hostTokenId = GetTokenIdFromFullTokenId(hostFullTokenId);
    cleaner.Add(hostTokenId);

    int32_t userId = -1;
    EXPECT_EQ(AccessTokenError::ERR_PARAM_INVALID, ToolTokenInfoManager::GetInstance().GetUserId(hostTokenId, userId));

    PrepareMockEnvironment();
    MockVerifiedCliInfoForInit(hostTokenId, BuildCliInfo("camera", "capture"), {});
    CliInitInfo initInfo = {
        .hostTokenId = hostTokenId,
        .challenge = "tooltoken_mock_challenge",
        .cliInfo = BuildCliInfo("camera", "capture"),
    };
    uint64_t fullTokenId = 0;
    std::vector<PermissionWithValueIdl> kernelPermIdlList;
    ASSERT_EQ(RET_SUCCESS, InitCliToolTokenRet(initInfo, fullTokenId, kernelPermIdlList));
    AccessTokenID toolTokenId = GetTokenIdFromFullTokenId(fullTokenId);
    ASSERT_NE(INVALID_TOKENID, toolTokenId);

    EXPECT_EQ(RET_SUCCESS, ToolTokenInfoManager::GetInstance().GetUserId(toolTokenId, userId));
    EXPECT_EQ(USER_ID, userId);

    EXPECT_EQ(RET_SUCCESS, ToolTokenInfoManager::GetInstance().DeleteToolTokenByPid(getpid()));
    EXPECT_EQ(AccessTokenError::ERR_TOKENID_NOT_EXIST,
        ToolTokenInfoManager::GetInstance().GetUserId(toolTokenId, userId));
}

/**
 * @tc.name: UpdateRestrictedFlag_001
 * @tc.desc: Test UpdateRestrictedFlag returns token-not-exist when tool token is absent.
 * @tc.type: FUNC
 */
HWTEST_F(ToolTokenMockTest, UpdateRestrictedFlag_001, TestSize.Level1)
{
    uint32_t permCode = 0;
    ASSERT_TRUE(TransferPermissionToOpcode(CAMERA_PERMISSION, permCode));

    bool hasFlagChanged = true;
    EXPECT_EQ(AccessTokenError::ERR_TOKENID_NOT_EXIST,
        ToolTokenInfoManager::GetInstance().UpdateRestrictedFlag(INVALID_TOKENID, permCode, true, hasFlagChanged));
    EXPECT_FALSE(hasFlagChanged);
}

/**
 * @tc.name: UpdateRestrictedFlag_002
 * @tc.desc: Test UpdateRestrictedFlag updates an existing tool token and reports whether flag changed.
 * @tc.type: FUNC
 */
HWTEST_F(ToolTokenMockTest, UpdateRestrictedFlag_002, TestSize.Level1)
{
    AccessTokenID hostTokenId = INVALID_TOKENID;
    TokenCleaner cleaner;
    uint64_t hostFullTokenId = CreateServiceTestToken("tooltoken_restricted_flag_host", true,
        { BuildGrantedStatus(CAMERA_PERMISSION, PERMISSION_SYSTEM_FIXED) });
    ASSERT_NE(0, hostFullTokenId);
    hostTokenId = GetTokenIdFromFullTokenId(hostFullTokenId);
    cleaner.Add(hostTokenId);

    PrepareMockEnvironment();
    MockVerifiedCliInfoForInit(hostTokenId, BuildCliInfo("camera", "capture"), {CAMERA_PERMISSION});
    CliInitInfo initInfo = {
        .hostTokenId = hostTokenId,
        .challenge = "tooltoken_mock_challenge",
        .cliInfo = BuildCliInfo("camera", "capture"),
    };
    uint64_t fullTokenId = 0;
    std::vector<PermissionWithValueIdl> kernelPermIdlList;
    ASSERT_EQ(RET_SUCCESS, InitCliToolTokenRet(initInfo, fullTokenId, kernelPermIdlList));
    AccessTokenID tokenId = GetTokenIdFromFullTokenId(fullTokenId);
    ASSERT_NE(INVALID_TOKENID, tokenId);

    uint32_t permCode = 0;
    ASSERT_TRUE(TransferPermissionToOpcode(CAMERA_PERMISSION, permCode));
    bool hasFlagChanged = false;
    EXPECT_EQ(RET_SUCCESS,
        ToolTokenInfoManager::GetInstance().UpdateRestrictedFlag(tokenId, permCode, true, hasFlagChanged));
    EXPECT_TRUE(hasFlagChanged);
    EXPECT_EQ(PERMISSION_DENIED, VerifyRuntimePermission(tokenId, CAMERA_PERMISSION));

    hasFlagChanged = true;
    EXPECT_EQ(RET_SUCCESS,
        ToolTokenInfoManager::GetInstance().UpdateRestrictedFlag(tokenId, permCode, true, hasFlagChanged));
    EXPECT_FALSE(hasFlagChanged);

    hasFlagChanged = false;
    EXPECT_EQ(RET_SUCCESS,
        ToolTokenInfoManager::GetInstance().UpdateRestrictedFlag(tokenId, permCode, false, hasFlagChanged));
    EXPECT_TRUE(hasFlagChanged);
    EXPECT_EQ(PERMISSION_GRANTED, VerifyRuntimePermission(tokenId, CAMERA_PERMISSION));

    EXPECT_EQ(RET_SUCCESS, ToolTokenInfoManager::GetInstance().DeleteToolTokenByPid(getpid()));
}

/**
 * @tc.name: RefreshUserPolicyFlag_001
 * @tc.desc: Test RefreshUserPolicyFlag handles empty change list.
 * @tc.type: FUNC
 */
HWTEST_F(ToolTokenMockTest, RefreshUserPolicyFlag_001, TestSize.Level1)
{
    std::vector<UserPolicyRefreshSnapshot> appliedSnapshots;
    EXPECT_EQ(RET_SUCCESS, ToolTokenInfoManager::GetInstance().RefreshUserPolicyFlag({}, appliedSnapshots));
}

/**
 * @tc.name: VerifyToolAccessTokenNullInfo001
 * @tc.desc: VerifyToolAccessToken rejects a token map entry with null information.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(ToolTokenMockTest, VerifyToolAccessTokenNullInfo001, TestSize.Level1)
{
    constexpr AccessTokenID nullInfoTokenId = 123456;
    auto& manager = ToolTokenInfoManager::GetInstance();
    {
        std::unique_lock<std::shared_mutex> lock(manager.lock_);
        manager.toolTokenInfoMap_[nullInfoTokenId] = nullptr;
    }

    EXPECT_EQ(PERMISSION_DENIED, manager.VerifyToolAccessToken(nullInfoTokenId, CAMERA_PERMISSION));

    std::unique_lock<std::shared_mutex> lock(manager.lock_);
    manager.toolTokenInfoMap_.erase(nullInfoTokenId);
}

/**
 * @tc.name: RefreshUserPolicyFlag_002
 * @tc.desc: Test service user policy refresh covers tool token policy branches.
 * @tc.type: FUNC
 */
#ifdef SUPPORT_MANAGE_USER_POLICY
HWTEST_F(ToolTokenMockTest, RefreshUserPolicyFlag_002, TestSize.Level1)
{
    AccessTokenID hostTokenId = INVALID_TOKENID;
    TokenCleaner cleaner;
    uint64_t hostFullTokenId = CreateServiceTestToken("tooltoken_user_policy_host", true,
        { BuildGrantedStatus(ACCESS_SYSTEM_SETTINGS, PERMISSION_SYSTEM_FIXED) });
    ASSERT_NE(0, hostFullTokenId);
    hostTokenId = GetTokenIdFromFullTokenId(hostFullTokenId);
    cleaner.Add(hostTokenId);

    PrepareMockEnvironment();
    MockVerifiedCliInfoForInit(hostTokenId, BuildCliInfo("settings", "set"), { ACCESS_SYSTEM_SETTINGS });
    CliInitInfo initInfo = {
        .hostTokenId = hostTokenId,
        .challenge = "tooltoken_mock_challenge",
        .cliInfo = BuildCliInfo("settings", "set"),
    };
    uint64_t fullTokenId = 0;
    std::vector<PermissionWithValueIdl> kernelPermIdlList;
    ASSERT_EQ(RET_SUCCESS, InitCliToolTokenRet(initInfo, fullTokenId, kernelPermIdlList));
    AccessTokenID tokenId = GetTokenIdFromFullTokenId(fullTokenId);
    ASSERT_NE(INVALID_TOKENID, tokenId);
    EXPECT_EQ(PERMISSION_GRANTED,
        AccessTokenInfoManager::GetInstance().VerifyAccessToken(hostTokenId, ACCESS_SYSTEM_SETTINGS));
    EXPECT_EQ(PERMISSION_GRANTED, VerifyRuntimePermission(tokenId, ACCESS_SYSTEM_SETTINGS));

    UserPermissionPolicyIdl policy;
    policy.permissionName = ACCESS_SYSTEM_SETTINGS;
    policy.userPolicyList = {{ .userId = USER_ID, .isRestricted = true }};
    policy.isPersist = false;
    EXPECT_EQ(RET_SUCCESS, SetUserPolicyRet({ policy }));
    EXPECT_EQ(PERMISSION_DENIED,
        AccessTokenInfoManager::GetInstance().VerifyAccessToken(hostTokenId, ACCESS_SYSTEM_SETTINGS));
    EXPECT_EQ(PERMISSION_DENIED, VerifyRuntimePermission(tokenId, ACCESS_SYSTEM_SETTINGS));

    policy.userPolicyList = {{ .userId = USER_ID + 1, .isRestricted = true }};
    EXPECT_EQ(RET_SUCCESS, SetUserPolicyRet({ policy }));
    EXPECT_EQ(PERMISSION_DENIED,
        AccessTokenInfoManager::GetInstance().VerifyAccessToken(hostTokenId, ACCESS_SYSTEM_SETTINGS));
    EXPECT_EQ(PERMISSION_DENIED, VerifyRuntimePermission(tokenId, ACCESS_SYSTEM_SETTINGS));

    policy.userPolicyList = {{ .userId = USER_ID, .isRestricted = false }};
    EXPECT_EQ(RET_SUCCESS, SetUserPolicyRet({ policy }));
    EXPECT_EQ(PERMISSION_GRANTED,
        AccessTokenInfoManager::GetInstance().VerifyAccessToken(hostTokenId, ACCESS_SYSTEM_SETTINGS));
    EXPECT_EQ(PERMISSION_GRANTED, VerifyRuntimePermission(tokenId, ACCESS_SYSTEM_SETTINGS));

    policy.permissionName = CAMERA_PERMISSION;
    policy.userPolicyList = {{ .userId = USER_ID, .isRestricted = true }};
    EXPECT_EQ(RET_SUCCESS, SetUserPolicyRet({ policy }));
    EXPECT_EQ(PERMISSION_GRANTED,
        AccessTokenInfoManager::GetInstance().VerifyAccessToken(hostTokenId, ACCESS_SYSTEM_SETTINGS));
    EXPECT_EQ(PERMISSION_GRANTED, VerifyRuntimePermission(tokenId, ACCESS_SYSTEM_SETTINGS));

    policy.permissionName = ACCESS_SYSTEM_SETTINGS;
    policy.userPolicyList = {{ .userId = USER_ID, .isRestricted = true }};
    EXPECT_EQ(RET_SUCCESS, SetUserPolicyRet({ policy }));
    EXPECT_EQ(PERMISSION_DENIED,
        AccessTokenInfoManager::GetInstance().VerifyAccessToken(hostTokenId, ACCESS_SYSTEM_SETTINGS));
    EXPECT_EQ(PERMISSION_DENIED, VerifyRuntimePermission(tokenId, ACCESS_SYSTEM_SETTINGS));

    EXPECT_EQ(RET_SUCCESS, ToolTokenInfoManager::GetInstance().DeleteToolTokenByPid(getpid()));
    policy.userPolicyList = {{ .userId = USER_ID, .isRestricted = false }};
    EXPECT_EQ(RET_SUCCESS, SetUserPolicyRet({ policy }));
    EXPECT_EQ(PERMISSION_GRANTED,
        AccessTokenInfoManager::GetInstance().VerifyAccessToken(hostTokenId, ACCESS_SYSTEM_SETTINGS));

    EXPECT_EQ(RET_SUCCESS, ClearUserPolicyRet({ ACCESS_SYSTEM_SETTINGS }));
    EXPECT_EQ(RET_SUCCESS, ClearUserPolicyRet({ CAMERA_PERMISSION }));
}
#endif

/**
 * @tc.name: RefreshUserPolicyFlag_003
 * @tc.desc: Test RefreshUserPolicyFlag returns token-invalid when tool token brief permission data has been removed.
 * @tc.type: FUNC
 */
HWTEST_F(ToolTokenMockTest, RefreshUserPolicyFlag_003, TestSize.Level1)
{
    AccessTokenID hostTokenId = INVALID_TOKENID;
    TokenCleaner cleaner;
    uint64_t hostFullTokenId = CreateServiceTestToken("tooltoken_user_policy_no_brief_host", true,
        { BuildGrantedStatus(ACCESS_SYSTEM_SETTINGS, PERMISSION_SYSTEM_FIXED) });
    ASSERT_NE(0, hostFullTokenId);
    hostTokenId = GetTokenIdFromFullTokenId(hostFullTokenId);
    cleaner.Add(hostTokenId);

    PrepareMockEnvironment();
    MockVerifiedCliInfoForInit(hostTokenId, BuildCliInfo("settings", "set"), {ACCESS_SYSTEM_SETTINGS});
    CliInitInfo initInfo = {
        .hostTokenId = hostTokenId,
        .challenge = "tooltoken_mock_challenge",
        .cliInfo = BuildCliInfo("settings", "set"),
    };
    uint64_t fullTokenId = 0;
    std::vector<PermissionWithValueIdl> kernelPermIdlList;
    ASSERT_EQ(RET_SUCCESS, InitCliToolTokenRet(initInfo, fullTokenId, kernelPermIdlList));
    AccessTokenID tokenId = GetTokenIdFromFullTokenId(fullTokenId);
    ASSERT_NE(INVALID_TOKENID, tokenId);
    ASSERT_EQ(RET_SUCCESS, PermissionDataBrief::GetInstance().DeleteBriefPermDataByTokenId(tokenId));

    uint32_t permCode = 0;
    ASSERT_TRUE(TransferPermissionToOpcode(ACCESS_SYSTEM_SETTINGS, permCode));
    UserPolicyChange policy = { .permCode = permCode, .isPersist = false, .changedUserList = { USER_ID } };
    std::vector<UserPolicyRefreshSnapshot> appliedSnapshots;
    EXPECT_EQ(ERR_TOKEN_INVALID,
        ToolTokenInfoManager::GetInstance().RefreshUserPolicyFlag({ policy }, appliedSnapshots));

    EXPECT_EQ(RET_SUCCESS, ToolTokenInfoManager::GetInstance().DeleteToolTokenByPid(getpid()));
}

/**
 * @tc.name: RefreshUserPolicyFlag_004
 * @tc.desc: Test RefreshUserPolicyFlag rolls back earlier tool token changes when a later refresh fails.
 * @tc.type: FUNC
 */
HWTEST_F(ToolTokenMockTest, RefreshUserPolicyFlag_004, TestSize.Level1)
{
    AccessTokenID hostTokenId = INVALID_TOKENID;
    TokenCleaner cleaner;
    uint64_t hostFullTokenId = CreateServiceTestToken("tooltoken_user_policy_rollback_host", true,
        { BuildGrantedStatus(ACCESS_SYSTEM_SETTINGS, PERMISSION_SYSTEM_FIXED) });
    ASSERT_NE(0, hostFullTokenId);
    hostTokenId = GetTokenIdFromFullTokenId(hostFullTokenId);
    cleaner.Add(hostTokenId);

    PrepareMockEnvironment();
    MockVerifiedCliInfoForInit(hostTokenId, BuildCliInfo("settings", "set"), {ACCESS_SYSTEM_SETTINGS});
    CliInitInfo initInfo = {
        .hostTokenId = hostTokenId,
        .challenge = "tooltoken_mock_challenge",
        .cliInfo = BuildCliInfo("settings", "set"),
    };
    uint64_t fullTokenId = 0;
    std::vector<PermissionWithValueIdl> kernelPermIdlList;
    ASSERT_EQ(RET_SUCCESS, InitCliToolTokenRet(initInfo, fullTokenId, kernelPermIdlList));
    AccessTokenID tokenId = GetTokenIdFromFullTokenId(fullTokenId);
    ASSERT_NE(INVALID_TOKENID, tokenId);
    ASSERT_EQ(PERMISSION_GRANTED, VerifyRuntimePermission(tokenId, ACCESS_SYSTEM_SETTINGS));

    AccessTokenID failingTokenId = AccessTokenIDManager::GetInstance().CreateAndRegisterTokenId(TOKEN_SHELL, 0, 0, 1);
    ASSERT_NE(INVALID_TOKENID, failingTokenId);
    auto failingInner = std::make_shared<FailingCliTokenInfoInner>();
    ClawTokenBaseInfo baseInfo = {
        .toolType = ToolTokenType::CLI,
        .tokenId = failingTokenId,
        .hostTokenId = hostTokenId,
        .userId = USER_ID,
        .callerPid = getpid() + 1000,
    };
    ASSERT_EQ(RET_SUCCESS, failingInner->InitForTest(baseInfo));
    {
        std::unique_lock<std::shared_mutex> lock(ToolTokenInfoManager::GetInstance().lock_);
        ToolTokenInfoManager::GetInstance().toolTokenInfoMap_[failingTokenId] = failingInner;
        ToolTokenInfoManager::GetInstance().hostToolTokenMap_[hostTokenId].insert(failingTokenId);
        ToolTokenInfoManager::GetInstance().pidToolTokenMap_[baseInfo.callerPid] = failingTokenId;
    }

    uint32_t permCode = 0;
    ASSERT_TRUE(TransferPermissionToOpcode(ACCESS_SYSTEM_SETTINGS, permCode));
    UserPolicyChange policy = { .permCode = permCode, .isPersist = false, .changedUserList = { USER_ID } };
    std::vector<UserPolicyRefreshSnapshot> appliedSnapshots;
    EXPECT_NE(RET_SUCCESS, ToolTokenInfoManager::GetInstance().RefreshUserPolicyFlag({ policy }, appliedSnapshots));
    EXPECT_EQ(PERMISSION_GRANTED, VerifyRuntimePermission(tokenId, ACCESS_SYSTEM_SETTINGS));

    EXPECT_EQ(RET_SUCCESS, ToolTokenInfoManager::GetInstance().DeleteToolTokenByPid(baseInfo.callerPid));
    AccessTokenIDManager::GetInstance().ReleaseTokenId(failingTokenId);
    EXPECT_EQ(RET_SUCCESS, ToolTokenInfoManager::GetInstance().DeleteToolTokenByPid(getpid()));
}

/**
 * @tc.name: RefreshUserPolicyFlag_005
 * @tc.desc: Test tool rollback continues when one snapshot restore fails.
 * @tc.type: FUNC
 */
HWTEST_F(ToolTokenMockTest, RefreshUserPolicyFlag_005, TestSize.Level1)
{
    AccessTokenID hostTokenId = INVALID_TOKENID;
    TokenCleaner cleaner;
    uint64_t hostFullTokenId = CreateServiceTestToken("tooltoken_user_policy_rollback_continue_host", true,
        { BuildGrantedStatus(ACCESS_SYSTEM_SETTINGS, PERMISSION_SYSTEM_FIXED) });
    ASSERT_NE(0, hostFullTokenId);
    hostTokenId = GetTokenIdFromFullTokenId(hostFullTokenId);
    cleaner.Add(hostTokenId);

    PrepareMockEnvironment();
    MockVerifiedCliInfoForInit(hostTokenId, BuildCliInfo("settings", "set"), { ACCESS_SYSTEM_SETTINGS });
    CliInitInfo initInfo = {
        .hostTokenId = hostTokenId,
        .challenge = "tooltoken_mock_challenge",
        .cliInfo = BuildCliInfo("settings", "set"),
    };
    uint64_t fullTokenId = 0;
    std::vector<PermissionWithValueIdl> kernelPermIdlList;
    ASSERT_EQ(RET_SUCCESS, InitCliToolTokenRet(initInfo, fullTokenId, kernelPermIdlList));
    AccessTokenID tokenId = GetTokenIdFromFullTokenId(fullTokenId);
    ASSERT_NE(INVALID_TOKENID, tokenId);

    uint32_t permCode = 0;
    ASSERT_TRUE(TransferPermissionToOpcode(ACCESS_SYSTEM_SETTINGS, permCode));
    bool hasFlagChanged = false;
    ASSERT_EQ(RET_SUCCESS,
        ToolTokenInfoManager::GetInstance().UpdateRestrictedFlag(tokenId, permCode, true, hasFlagChanged));
    ASSERT_TRUE(hasFlagChanged);
    ASSERT_EQ(PERMISSION_DENIED, VerifyRuntimePermission(tokenId, ACCESS_SYSTEM_SETTINGS));

    std::vector<UserPolicyRefreshSnapshot> snapshots = {
        {
            .target = UserPolicyRefreshTarget::TOOL,
            .tokenId = tokenId,
            .permCode = permCode,
            .originalStatus = PERMISSION_GRANTED,
            .originalFlag = PERMISSION_SYSTEM_FIXED,
        },
        {
            .target = UserPolicyRefreshTarget::TOOL,
            .tokenId = INVALID_TOKENID,
            .permCode = permCode,
            .originalStatus = PERMISSION_GRANTED,
            .originalFlag = PERMISSION_SYSTEM_FIXED,
        }
    };

    ToolTokenInfoManager::GetInstance().RollbackUserPolicyFlag(snapshots);
    EXPECT_EQ(PERMISSION_GRANTED, VerifyRuntimePermission(tokenId, ACCESS_SYSTEM_SETTINGS));

    EXPECT_EQ(RET_SUCCESS, ToolTokenInfoManager::GetInstance().DeleteToolTokenByPid(getpid()));
}
}
}
}
