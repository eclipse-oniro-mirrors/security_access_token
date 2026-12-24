/*
 * Copyright (c) 2022-2026 Huawei Device Co., Ltd.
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

#include <cstdint>
#include <set>
#include <string>

#include <gtest/gtest.h>

#include "access_token.h"
#include "accesstoken_kit.h"
#include "active_change_response_info.h"
#include "audio_manager_adapter.h"
#include "constant.h"
#include "data_translator.h"
#include "permission_record.h"
#define private public
#include "active_status_callback_manager.h"
#include "disable_policy_cbk_manager.h"
#include "libraryloader.h"
#include "permission_record_manager.h"
#include "permission_used_record_db.h"
#include "privacy_manager_service.h"
#include "privacy_manager_proxy_death_param.h"
#include "proxy_death_callback_stub.h"
#ifdef REMOTE_PRIVACY_ENABLE
#include "remote_permission_used_record_db.h"
#endif
#undef private
#include "parameter.h"
#include "perm_active_status_change_callback_stub.h"
#include "perm_disable_policy_change_callback.h"
#include "perm_disable_policy_parcel.h"
#include "privacy_error.h"
#include "privacy_field_const.h"
#include "privacy_kit.h"
#include "privacy_test_common.h"
#include "state_change_callback.h"
#include "time_util.h"
#include "token_setproc.h"
#ifdef COMMON_EVENT_SERVICE_ENABLE
#include "common_event_subscribe_info.h"
#include "privacy_common_event_subscriber.h"
#include "want.h"
#endif
#ifdef ACCESS_TOKEN_SUPPORT_SUBPROFILE
#include "account_error_no.h"
#include "os_account_manager_lite.h"
#endif

using namespace testing;
using namespace testing::ext;
using namespace OHOS;

namespace OHOS {
namespace Security {
namespace AccessToken {
namespace {
static int32_t PID = -1;
static int32_t TEST_PID_1 = 1;
static int32_t TEST_PID_2 = 2;
static int32_t TEST_PID_3 = 3;
static constexpr int32_t CALLER_PID = 11;
static constexpr int32_t CALLER_PID2 = 12;
#ifdef REMOTE_PRIVACY_ENABLE
static constexpr int32_t USER_ID_100 = 100;
static constexpr int32_t USER_ID_INVALID = 12345;
static constexpr uint32_t USER_100_UID = 20000000;
#endif
static AccessTokenID g_selfTokenId = 0;
static AccessTokenID g_nativeToken = 0;
static bool g_isMicEdmMute = false;
static bool g_isMicMixMute = false;
static bool g_isMicMute = false;
static constexpr uint32_t MAX_CALLBACK_SIZE = 1024;
static constexpr uint32_t MAX_CALLBACK_SIZE_TEST = 20;
static constexpr uint32_t RANDOM_TOKENID = 123;
static constexpr int32_t FIRST_INDEX = 0;
static const int32_t NORMAL_TYPE_ADD_VALUE = 1;
static const int32_t PICKER_TYPE_ADD_VALUE = 2;
static const int32_t SEC_COMPONENT_TYPE_ADD_VALUE = 4;
static const std::string EMPTY_DEVICE_ID;
#ifdef ACCESS_TOKEN_SUPPORT_SUBPROFILE
static constexpr int32_t SUBPROFILE_TEST_ID = 10;
static constexpr int32_t SUBPROFILE_TEST_ID_2 = 11;
#endif
static const int32_t VALUE_MAX_LEN = 32;
static constexpr int32_t INVALID_RECEIVED_USER_ID = -999;
const static uint32_t TEST_MAX_PERMISSION_USED_TYPE_SIZE = 20;
static const char* EDM_MIC_MUTE_KEY = "persist.edm.mic_disable";
static const char* EDM_CAMERA_MUTE_KEY = "persist.edm.camera_disable";
static MockNativeToken* g_mock = nullptr;
static PermissionStateFull g_testState1 = {
    .permissionName = "ohos.permission.CAMERA",
    .isGeneral = true,
    .resDeviceID = {"local"},
    .grantStatus = {PermissionState::PERMISSION_GRANTED},
    .grantFlags = {1}
};

static PermissionStateFull g_testState2 = {
    .permissionName = "ohos.permission.MANAGE_CAMERA_CONFIG",
    .isGeneral = true,
    .resDeviceID = {"local"},
    .grantStatus = {PermissionState::PERMISSION_GRANTED},
    .grantFlags = {1}
};

static PermissionStateFull g_testState3 = {
    .permissionName = "ohos.permission.MANAGE_AUDIO_CONFIG",
    .isGeneral = true,
    .resDeviceID = {"local"},
    .grantStatus = {PermissionState::PERMISSION_GRANTED},
    .grantFlags = {1}
};

static PermissionStateFull g_testState4 = {
    .permissionName = "ohos.permission.CAMERA",
    .isGeneral = true,
    .resDeviceID = {"local"},
    .grantStatus = {PermissionState::PERMISSION_GRANTED},
    .grantFlags = {4}
};

static HapPolicyParams g_PolicyPrams1 = {
    .apl = APL_NORMAL,
    .domain = "test.domain.A",
    .permList = {},
    .permStateList = {g_testState1, g_testState2, g_testState3}
};

static HapInfoParams g_InfoParms1 = {
    .userID = 1,
    .bundleName = "ohos.privacy_test.bundleA",
    .instIndex = 0,
    .appIDDesc = "privacy_test.bundleA"
};

static HapPolicyParams g_PolicyPrams2 = {
    .apl = APL_NORMAL,
    .domain = "test.domain.B",
    .permList = {},
    .permStateList = {g_testState1}
};

static HapInfoParams g_InfoParms2 = {
    .userID = 1,
    .bundleName = "ohos.privacy_test.bundleB",
    .instIndex = 0,
    .appIDDesc = "privacy_test.bundleB"
};

static PreAuthorizationInfo g_preAuthInfo1 = {
    .permissionName = "ohos.permission.CAMERA",
    .userCancelable = false
};

static HapPolicyParams g_PolicyPrams3 = {
    .apl = APL_NORMAL,
    .domain = "test.domain.C",
    .permList = {},
    .permStateList = {g_testState4},
    .preAuthorizationInfo = {g_preAuthInfo1}
};

static HapInfoParams g_InfoParms3 = {
    .userID = 1,
    .bundleName = "ohos.privacy_test.bundleC",
    .instIndex = 0,
    .appIDDesc = "privacy_test.bundleC"
};

static HapPolicyParams g_PolicyPrams4 = {
    .apl = APL_NORMAL,
    .domain = "test.domain.D",
    .permList = {},
    .permStateList = {g_testState1},
};

static HapInfoParams g_InfoParms4 = {
    .userID = 1,
    .bundleName = "ohos.privacy_test.bundleD",
    .instIndex = 0,
    .appIDDesc = "privacy_test.bundleD"
};
}
class PermissionRecordManagerTest : public testing::Test {
public:
    static void SetUpTestCase();

    static void TearDownTestCase();

    void SetUp();

    void TearDown();

    std::shared_ptr<PrivacyAppStateObserver> appStateObserver_ = nullptr;
};

void PermissionRecordManagerTest::SetUpTestCase()
{
    g_selfTokenId = GetSelfTokenID();
    PrivacyTestCommon::SetTestEvironment(g_selfTokenId);
    g_mock = new (std::nothrow) MockNativeToken("privacy_service");

    PermissionRecordManager::GetInstance().Init();

    g_nativeToken = PrivacyTestCommon::GetNativeTokenIdFromProcess("privacy_service");
    g_isMicEdmMute = PermissionRecordManager::GetInstance().isMicEdmMute_;
    g_isMicMixMute = PermissionRecordManager::GetInstance().isMicMixMute_;
    PermissionRecordManager::GetInstance().isMicEdmMute_ = false;
    PermissionRecordManager::GetInstance().isMicMixMute_ = false;
    g_isMicMute = AudioManagerAdapter::GetInstance().GetPersistentMicMuteState();
}

void PermissionRecordManagerTest::TearDownTestCase()
{
    PermissionRecordManager::GetInstance().isMicEdmMute_ = g_isMicEdmMute;
    PermissionRecordManager::GetInstance().isMicMixMute_ = g_isMicMixMute;
    PrivacyTestCommon::ResetTestEvironment();
    if (g_mock != nullptr) {
        delete g_mock;
        g_mock = nullptr;
    }
    // To avoid calling pure virtual function during ffrt destruction
    DelayedSingleton<DisablePolicyCbkManager>::DestroyInstance();
}

void PermissionRecordManagerTest::SetUp()
{
    PermissionRecordManager::GetInstance().Init();
    PermissionRecordManager::GetInstance().Register();

    AccessTokenIDEx tokenIdEx = PrivacyTestCommon::AllocTestHapToken(g_InfoParms1, g_PolicyPrams1);
    ASSERT_NE(tokenIdEx.tokenIdExStruct.tokenID, INVALID_TOKENID);
    tokenIdEx = PrivacyTestCommon::AllocTestHapToken(g_InfoParms2, g_PolicyPrams2);
    ASSERT_NE(tokenIdEx.tokenIdExStruct.tokenID, INVALID_TOKENID);
    PermissionRecordManager::GetInstance().SetMutePolicy(PolicyType::PRIVACY, CallerType::MICROPHONE, false,
        RANDOM_TOKENID);
    if (appStateObserver_ != nullptr) {
        return;
    }
    appStateObserver_ = std::make_shared<PrivacyAppStateObserver>();
}

void PermissionRecordManagerTest::TearDown()
{
    PermissionRecordManager::GetInstance().SetMutePolicy(PolicyType::PRIVACY, CallerType::MICROPHONE, g_isMicMute,
        RANDOM_TOKENID);
    AccessTokenIDEx tokenIdEx = PrivacyTestCommon::GetHapTokenIdFromBundle(g_InfoParms1.userID, g_InfoParms1.bundleName,
        g_InfoParms1.instIndex);
    PrivacyTestCommon::DeleteTestHapToken(tokenIdEx.tokenIdExStruct.tokenID);
    PermissionRecordManager::GetInstance().RemovePermissionUsedRecords(tokenIdEx.tokenIdExStruct.tokenID);
    tokenIdEx = PrivacyTestCommon::GetHapTokenIdFromBundle(g_InfoParms2.userID, g_InfoParms2.bundleName,
        g_InfoParms2.instIndex);
    PrivacyTestCommon::DeleteTestHapToken(tokenIdEx.tokenIdExStruct.tokenID);
    PermissionRecordManager::GetInstance().RemovePermissionUsedRecords(tokenIdEx.tokenIdExStruct.tokenID);
    PermissionRecordManager::GetInstance().FlushPendingTasks();
    appStateObserver_ = nullptr;
}

class PermissionRecordManagerTestCb1 : public StateCustomizedCbk {
public:
    PermissionRecordManagerTestCb1() = default;
    ~PermissionRecordManagerTestCb1() = default;

    void StateChangeNotify(AccessTokenID tokenId, bool isShow)
    {
        GTEST_LOG_(INFO) << "PermissionRecordManagerTestCb1 isShow" << isShow;
        isShow_ = isShow;
        notifyCount_++;
    }

    void Stop() {}

    bool isShow_ = true;
    int32_t notifyCount_ = 0;
};

static PermissionUsedTypeInfo MakeInfo(AccessTokenID tokenId, int32_t pid, const std::string &permission,
    PermissionUsedType type = PermissionUsedType::NORMAL_TYPE, const std::string& enhancedIdentity = "")
{
    PermissionUsedTypeInfo info = {.tokenId = tokenId, .pid = pid, .permissionName = permission, .type = type};
    info.enhancedIdentity = enhancedIdentity;
    return info;
}

static AccessTokenID GetBundleATokenId()
{
    return PrivacyTestCommon::GetHapTokenIdFromBundle(
        g_InfoParms1.userID, g_InfoParms1.bundleName, g_InfoParms1.instIndex).tokenIdExStruct.tokenID;
}

static AddPermParamInfo MakeAddInfo(
    AccessTokenID tokenId, const std::string& permissionName, const std::string& enhancedIdentity)
{
    AddPermParamInfo info = {.tokenId = tokenId, .permissionName = permissionName, .successCount = 1};
    info.enhancedIdentity = enhancedIdentity;
    return info;
}

static void ClearToggleStatusMapByUserId(int32_t userID)
{
    std::lock_guard<std::mutex> lock(PermissionRecordManager::GetInstance().permUsedRecToggleStatusMutex_);
    const std::string legacyKey = std::to_string(userID);
    const std::string subProfileKeyPrefix = legacyKey + "_";
    auto iter = PermissionRecordManager::GetInstance().permUsedRecToggleStatusMap_.begin();
    while (iter != PermissionRecordManager::GetInstance().permUsedRecToggleStatusMap_.end()) {
        if (iter->first == legacyKey || iter->first.find(subProfileKeyPrefix) == 0) {
            iter = PermissionRecordManager::GetInstance().permUsedRecToggleStatusMap_.erase(iter);
        } else {
            ++iter;
        }
    }
}

static PermissionUsedResult QueryUsedRecords(AccessTokenID tokenId)
{
    PermissionUsedRequest request = {.tokenId = tokenId, .flag = FLAG_PERMISSION_USAGE_DETAIL};
    PermissionUsedResult result;
    EXPECT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().GetPermissionUsedRecords(request, result));
    return result;
}

static std::vector<CurrUsingPermInfo> QueryCurrUsingPermInfos()
{
    std::vector<CurrUsingPermInfo> infoList;
    PermissionRecordManager::GetInstance().GetCurrUsingPermInfo(infoList);
    return infoList;
}

static int32_t CountCurrUsingRecords(
    const std::vector<CurrUsingPermInfo>& infoList, AccessTokenID tokenId, const std::string& permissionName)
{
    int32_t matchedCount = 0;
    for (const auto& info : infoList) {
        matchedCount += (info.tokenID == tokenId && info.permissionName == permissionName);
    }
    return matchedCount;
}

static bool HasCurrUsingRecord(const std::vector<CurrUsingPermInfo>& infoList, AccessTokenID tokenId,
    const std::string& permissionName, const std::string& enhancedIdentity, int32_t pid = -1)
{
    for (const auto& info : infoList) {
        if (info.tokenID == tokenId && info.permissionName == permissionName &&
            info.enhancedIdentity == enhancedIdentity && (pid == -1 || info.pid == pid)) {
            return true;
        }
    }
    return false;
}
/**
 * @tc.name: RegisterPermActiveStatusCallback001
 * @tc.desc: RegisterPermActiveStatusCallback with invalid parameter.
 * @tc.type: FUNC
 * @tc.require: issueI5RWX8
 */
HWTEST_F(PermissionRecordManagerTest, RegisterPermActiveStatusCallback001, TestSize.Level0)
{
    std::vector<std::string> permList = {"ohos.permission.CAMERA"};
    ASSERT_EQ(PrivacyError::ERR_PARAM_INVALID, PermissionRecordManager::GetInstance().RegisterPermActiveStatusCallback(
        GetSelfTokenID(), permList, nullptr, static_cast<int32_t>(CallbackRegisterType::TOKEN_ONLY)));
}

class PermActiveStatusChangeCallback : public PermActiveStatusChangeCallbackStub {
public:
    PermActiveStatusChangeCallback() = default;
    virtual ~PermActiveStatusChangeCallback() = default;

    bool AddDeathRecipient(const sptr<IRemoteObject::DeathRecipient>& deathRecipient) override { return true; }

    void ActiveStatusChangeCallback(ActiveChangeResponse& result) override
    {
        type_ = result.type;
        tokenId_ = result.tokenID;
        usedType_ = result.usedType;
        extra_ = result.extra;
        enhancedIdentity_ = result.enhancedIdentity;
        GTEST_LOG_(INFO) << "ActiveStatusChange tokenid " << result.tokenID <<
            ", permission " << result.permissionName << ", type " << result.type;
    }

    ActiveChangeType type_ = PERM_INACTIVE;
    AccessTokenID tokenId_ = 0;
    PermissionUsedType usedType_ = NORMAL_TYPE;
    std::string extra_;
    std::string enhancedIdentity_;
};

static sptr<PermActiveStatusChangeCallback> RegisterCameraActiveStatusCallback()
{
    std::vector<std::string> permList = {"ohos.permission.CAMERA"};
    sptr<PermActiveStatusChangeCallback> callback = new (std::nothrow) PermActiveStatusChangeCallback();
    EXPECT_NE(nullptr, callback);
    EXPECT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().RegisterPermActiveStatusCallback(
        GetSelfTokenID(), permList, callback->AsObject(), static_cast<int32_t>(CallbackRegisterType::TOKEN_ONLY)));
    return callback;
}

/**
 * @tc.name: RegisterPermActiveStatusCallback002
 * @tc.desc: RegisterPermActiveStatusCallback with exceed limitation.
 * @tc.type: FUNC
 * @tc.require: issueI5RWX8
 */
HWTEST_F(PermissionRecordManagerTest, RegisterPermActiveStatusCallback002, TestSize.Level0)
{
    std::vector<std::string> permList = {"ohos.permission.CAMERA"};
    std::vector<sptr<PermActiveStatusChangeCallback>> callbacks;

    for (size_t i = 0; i < MAX_CALLBACK_SIZE; ++i) {
        sptr<PermActiveStatusChangeCallback> callback = new (std::nothrow) PermActiveStatusChangeCallback();
        ASSERT_NE(nullptr, callback);
        ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().RegisterPermActiveStatusCallback(
            GetSelfTokenID(), permList, callback->AsObject(),
            static_cast<int32_t>(CallbackRegisterType::TOKEN_ONLY)));
        callbacks.emplace_back(callback);
    }

    sptr<PermActiveStatusChangeCallback> callback = new (std::nothrow) PermActiveStatusChangeCallback();
    ASSERT_NE(nullptr, callback);
    ASSERT_EQ(PrivacyError::ERR_CALLBACKS_EXCEED_LIMITATION,
        PermissionRecordManager::GetInstance().RegisterPermActiveStatusCallback(
            GetSelfTokenID(), permList, callback->AsObject(),
            static_cast<int32_t>(CallbackRegisterType::TOKEN_ONLY)));

    for (size_t i = 0; i < callbacks.size(); ++i) {
        ASSERT_EQ(RET_SUCCESS,
            PermissionRecordManager::GetInstance().UnRegisterPermActiveStatusCallback(callbacks[i]->AsObject()));
    }
}

/**
 * @tc.name: UnRegisterPermActiveStatusCallback001
 * @tc.desc: UnRegisterPermActiveStatusCallback with invalid parameter.
 * @tc.type: FUNC
 * @tc.require: issueI5RWX8
 */
HWTEST_F(PermissionRecordManagerTest, UnRegisterPermActiveStatusCallback001, TestSize.Level0)
{
    std::vector<std::string> permList = {"ohos.permission.CAMERA"};
    ASSERT_EQ(PrivacyError::ERR_PARAM_INVALID, PermissionRecordManager::GetInstance().RegisterPermActiveStatusCallback(
        GetSelfTokenID(), permList, nullptr, static_cast<int32_t>(CallbackRegisterType::TOKEN_ONLY)));
}

/*
 * @tc.name: StartUsingPermissionTest001
 * @tc.desc: StartUsingPermission function test with invaild tokenId.
 * @tc.type: FUNC
 * @tc.require: issueI5RWX5 issueI5RWX3 issueI5RWXA
 */
HWTEST_F(PermissionRecordManagerTest, StartUsingPermissionTest001, TestSize.Level0)
{
    std::string permissionName = "ohos.permission.CAMERA";
    auto callbackPtr = std::make_shared<PermissionRecordManagerTestCb1>();
    auto callbackWrap = new (std::nothrow) StateChangeCallback(callbackPtr);
    ASSERT_NE(nullptr, callbackPtr);
    ASSERT_NE(nullptr, callbackWrap);
    ASSERT_EQ(ERR_PARAM_INVALID, PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(0, PID, permissionName), callbackWrap->AsObject(), CALLER_PID));
}

/*
 * @tc.name: StartUsingPermissionTest002
 * @tc.desc: StartUsingPermission function test with invaild permissionName.
 * @tc.type: FUNC
 * @tc.require: issueI5RWXF
 */
HWTEST_F(PermissionRecordManagerTest, StartUsingPermissionTest002, TestSize.Level0)
{
    auto callbackPtr = std::make_shared<PermissionRecordManagerTestCb1>();
    auto callbackWrap = new (std::nothrow) StateChangeCallback(callbackPtr);
    ASSERT_NE(nullptr, callbackPtr);
    ASSERT_NE(nullptr, callbackWrap);
    AccessTokenIDEx tokenIdEx = PrivacyTestCommon::GetHapTokenIdFromBundle(g_InfoParms1.userID, g_InfoParms1.bundleName,
        g_InfoParms1.instIndex);
    AccessTokenID tokenId = tokenIdEx.tokenIdExStruct.tokenID;
    ASSERT_NE(INVALID_TOKENID, tokenId);
    ASSERT_EQ(ERR_PARAM_INVALID, PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(tokenId, PID, "ohos.permission.LOCATION"), callbackWrap->AsObject(), CALLER_PID));

    // tokenId invaild
    ASSERT_EQ(PrivacyError::ERR_PARAM_INVALID, PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(g_nativeToken, PID, "ohos.permission.CAMERA"), nullptr, CALLER_PID));
    
    ASSERT_EQ(Constant::SUCCESS, PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(tokenId, PID, "ohos.permission.CAMERA"), nullptr, CALLER_PID));
    ASSERT_EQ(PrivacyError::ERR_PERMISSION_ALREADY_START_USING,
        PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(tokenId, PID, "ohos.permission.CAMERA"), nullptr, CALLER_PID));

    ASSERT_EQ(Constant::SUCCESS,
        PermissionRecordManager::GetInstance().StopUsingPermission(tokenId, PID, "ohos.permission.CAMERA", CALLER_PID));
}

/*
 * @tc.name: StartUsingPermissionTest003
 * @tc.desc:
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, StartUsingPermissionTest003, TestSize.Level0)
{
    char value[VALUE_MAX_LEN] = {0};
    GetParameter(EDM_MIC_MUTE_KEY, "", value, VALUE_MAX_LEN - 1);
    GTEST_LOG_(INFO) << "value:" << value;

    bool isMute = strncmp(value, "true", VALUE_MAX_LEN) == 0;
    SetParameter(EDM_MIC_MUTE_KEY, "true");

    AccessTokenIDEx tokenIdEx = PrivacyTestCommon::GetHapTokenIdFromBundle(g_InfoParms1.userID, g_InfoParms1.bundleName,
        g_InfoParms1.instIndex);
    AccessTokenID tokenId = tokenIdEx.tokenIdExStruct.tokenID;
    ASSERT_NE(INVALID_TOKENID, tokenId);
    std::string permissionName = "ohos.permission.MICROPHONE";
    ASSERT_EQ(PrivacyError::ERR_EDM_POLICY_CHECK_FAILED, PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(tokenId, PID, permissionName), CALLER_PID));
    std::string str = isMute ? "true" : "false";
    SetParameter(EDM_MIC_MUTE_KEY, str.c_str());
}

/*
 * @tc.name: StartUsingPermissionTest004
 * @tc.desc:
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, StartUsingPermissionTest004, TestSize.Level0)
{
    char value[VALUE_MAX_LEN] = {0};
    GetParameter(EDM_MIC_MUTE_KEY, "", value, VALUE_MAX_LEN - 1);
    GTEST_LOG_(INFO) << "value:" << value;

    bool isMute = strncmp(value, "true", VALUE_MAX_LEN) == 0;
    SetParameter(EDM_MIC_MUTE_KEY, "false");

    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().SetMutePolicy(
        PolicyType::PRIVACY, CallerType::MICROPHONE, true, RANDOM_TOKENID));

    std::vector<std::string> permList = {"ohos.permission.ACTIVITY_MOTION"};
    sptr<PermActiveStatusChangeCallback> callback = new (std::nothrow) PermActiveStatusChangeCallback();
    ASSERT_NE(nullptr, callback);
    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().RegisterPermActiveStatusCallback(
        GetSelfTokenID(), permList, callback->AsObject(), static_cast<int32_t>(CallbackRegisterType::TOKEN_ONLY)));

    AccessTokenIDEx tokenIdEx = PrivacyTestCommon::GetHapTokenIdFromBundle(g_InfoParms1.userID, g_InfoParms1.bundleName,
        g_InfoParms1.instIndex);
    AccessTokenID tokenId = tokenIdEx.tokenIdExStruct.tokenID;
    ASSERT_NE(INVALID_TOKENID, tokenId);
    std::string permissionName = "ohos.permission.ACTIVITY_MOTION";
    ASSERT_EQ(RET_SUCCESS,
        PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(tokenId, PID, permissionName), CALLER_PID));

    usleep(1000000); // 1000000us = 1s
    ASSERT_EQ(PERM_ACTIVE_IN_BACKGROUND, callback->type_);
    ASSERT_EQ(Constant::SUCCESS,
        PermissionRecordManager::GetInstance().StopUsingPermission(tokenId, PID, permissionName, CALLER_PID));
    std::string str = isMute ? "true" : "false";
    SetParameter(EDM_MIC_MUTE_KEY, str.c_str());
}

/*
 * @tc.name: StartUsingPermissionTest005
 * @tc.desc:
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, StartUsingPermissionTest005, TestSize.Level0)
{
    char value[VALUE_MAX_LEN] = {0};
    GetParameter(EDM_MIC_MUTE_KEY, "", value, VALUE_MAX_LEN - 1);
    GTEST_LOG_(INFO) << "value:" << value;

    bool isMute = strncmp(value, "true", VALUE_MAX_LEN) == 0;
    SetParameter(EDM_MIC_MUTE_KEY, "false");

    PermissionRecordManager::GetInstance().SetMutePolicy(PolicyType::PRIVACY, CallerType::MICROPHONE, false,
        RANDOM_TOKENID);
    std::vector<std::string> permList = {"ohos.permission.ACTIVITY_MOTION"};
    sptr<PermActiveStatusChangeCallback> callback = new (std::nothrow) PermActiveStatusChangeCallback();
    ASSERT_NE(nullptr, callback);
    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().RegisterPermActiveStatusCallback(
        GetSelfTokenID(), permList, callback->AsObject(), static_cast<int32_t>(CallbackRegisterType::TOKEN_ONLY)));

    AccessTokenIDEx tokenIdEx = PrivacyTestCommon::GetHapTokenIdFromBundle(g_InfoParms1.userID, g_InfoParms1.bundleName,
        g_InfoParms1.instIndex);
    AccessTokenID tokenId = tokenIdEx.tokenIdExStruct.tokenID;
    ASSERT_NE(INVALID_TOKENID, tokenId);
    std::string permissionName = "ohos.permission.ACTIVITY_MOTION";
    ASSERT_EQ(RET_SUCCESS,
        PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(tokenId, PID, permissionName), CALLER_PID));

    usleep(1000000); // 1000000us = 1s
    ASSERT_EQ(PERM_ACTIVE_IN_BACKGROUND, callback->type_);
    ASSERT_EQ(Constant::SUCCESS,
        PermissionRecordManager::GetInstance().StopUsingPermission(tokenId, PID, permissionName, CALLER_PID));

    std::string str = isMute ? "true" : "false";
    SetParameter(EDM_MIC_MUTE_KEY, str.c_str());
}

/*
 * @tc.name: StartUsingPermissionTest006
 * @tc.desc:
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, StartUsingPermissionTest006, TestSize.Level0)
{
    char value[VALUE_MAX_LEN] = {0};
    GetParameter(EDM_MIC_MUTE_KEY, "", value, VALUE_MAX_LEN - 1);
    GTEST_LOG_(INFO) << "value:" << value;

    bool isMute = strncmp(value, "true", VALUE_MAX_LEN) == 0;
    SetParameter(EDM_MIC_MUTE_KEY, "true");

    PermissionRecordManager::GetInstance().SetMutePolicy(PolicyType::PRIVACY, CallerType::MICROPHONE, true,
        RANDOM_TOKENID);
    std::vector<std::string> permList = {"ohos.permission.LOCATION"};
    sptr<PermActiveStatusChangeCallback> callback = new (std::nothrow) PermActiveStatusChangeCallback();
    EXPECT_NE(nullptr, callback);
    EXPECT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().RegisterPermActiveStatusCallback(
        GetSelfTokenID(), permList, callback->AsObject(), static_cast<int32_t>(CallbackRegisterType::TOKEN_ONLY)));

    AccessTokenIDEx tokenIdEx = PrivacyTestCommon::GetHapTokenIdFromBundle(g_InfoParms1.userID, g_InfoParms1.bundleName,
        g_InfoParms1.instIndex);
    AccessTokenID tokenId = tokenIdEx.tokenIdExStruct.tokenID;
    EXPECT_NE(INVALID_TOKENID, tokenId);
    std::string permissionName = "ohos.permission.LOCATION";
    EXPECT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(tokenId, PID, permissionName), CALLER_PID));

    usleep(500000); // 500000us = 0.5s
    EXPECT_EQ(PERM_ACTIVE_IN_BACKGROUND, callback->type_);
    EXPECT_EQ(Constant::SUCCESS,
        PermissionRecordManager::GetInstance().StopUsingPermission(tokenId, PID, permissionName, CALLER_PID));

    std::string str = isMute ? "true" : "false";
    SetParameter(EDM_MIC_MUTE_KEY, str.c_str());
}

/*
 * @tc.name: StartUsingPermissionTest007
 * @tc.desc: PermissionRecordManager::StartUsingPermission function test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, StartUsingPermissionTest007, TestSize.Level0)
{
    AccessTokenIDEx tokenIdEx = PrivacyTestCommon::GetHapTokenIdFromBundle(g_InfoParms1.userID, g_InfoParms1.bundleName,
        g_InfoParms1.instIndex);
    AccessTokenID tokenId = tokenIdEx.tokenIdExStruct.tokenID;
    ASSERT_NE(INVALID_TOKENID, tokenId);

    // tokenId invaild
    ASSERT_EQ(PrivacyError::ERR_PARAM_INVALID, PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(g_nativeToken, PID, "ohos.permission.ACTIVITY_MOTION"), CALLER_PID));

    ASSERT_EQ(Constant::SUCCESS, PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(tokenId, PID, "ohos.permission.ACTIVITY_MOTION"), CALLER_PID));
    ASSERT_EQ(PrivacyError::ERR_PERMISSION_ALREADY_START_USING,
        PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(tokenId, PID, "ohos.permission.ACTIVITY_MOTION"), CALLER_PID));

    ASSERT_EQ(Constant::SUCCESS,
        PermissionRecordManager::GetInstance().StopUsingPermission(
        tokenId, PID, "ohos.permission.ACTIVITY_MOTION", CALLER_PID));
}

/*
 * @tc.name: StartUsingPermissionTest008
 * @tc.desc: Test multiple process start using permission
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, StartUsingPermissionTest008, TestSize.Level0)
{
    std::vector<std::string> permList = {"ohos.permission.CAMERA"};
    sptr<PermActiveStatusChangeCallback> callback = new (std::nothrow) PermActiveStatusChangeCallback();
    ASSERT_NE(nullptr, callback);
    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().RegisterPermActiveStatusCallback(
        GetSelfTokenID(), permList, callback->AsObject(), static_cast<int32_t>(CallbackRegisterType::TOKEN_ONLY)));

    AccessTokenIDEx tokenIdEx = PrivacyTestCommon::GetHapTokenIdFromBundle(g_InfoParms1.userID, g_InfoParms1.bundleName,
        g_InfoParms1.instIndex);
    AccessTokenID tokenId = tokenIdEx.tokenIdExStruct.tokenID;
    ASSERT_NE(INVALID_TOKENID, tokenId);
    std::string permissionName = "ohos.permission.CAMERA";
    ASSERT_EQ(RET_SUCCESS,
        PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(tokenId, TEST_PID_1, permissionName), CALLER_PID));
    ASSERT_EQ(RET_SUCCESS,
        PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(tokenId, TEST_PID_3, permissionName), CALLER_PID));
    ProcessData processData;
    processData.accessTokenId = tokenId;
    processData.pid = TEST_PID_1;
    appStateObserver_->OnProcessDied(processData);
    usleep(500000); // 500000us = 0.5s
    ASSERT_EQ(PERM_ACTIVE_IN_BACKGROUND, callback->type_);

    processData.pid = TEST_PID_2;
    appStateObserver_->OnProcessDied(processData);
    usleep(500000); // 500000us = 0.5s
    ASSERT_EQ(PERM_ACTIVE_IN_BACKGROUND, callback->type_);

    processData.pid = TEST_PID_3;
    appStateObserver_->OnProcessDied(processData);
    usleep(500000); // 500000us = 0.5s
    ASSERT_EQ(PERM_INACTIVE, callback->type_);
}

#ifdef CAMERA_FRAMEWORK_ENABLE
/*
 * @tc.name: StartUsingPermissionTest009
 * @tc.desc: Test multiple process start using permission
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, StartUsingPermissionTest009, TestSize.Level0)
{
    auto cameraCallbackMap = PermissionRecordManager::GetInstance().cameraCallbackMap_; // backup
    PermissionRecordManager::GetInstance().cameraCallbackMap_.EnsureInsert(
        PermissionRecordManager::GetInstance().GetUniqueId(RANDOM_TOKENID, -1), nullptr);

    auto callbackPtr1 = std::make_shared<PermissionRecordManagerTestCb1>();
    auto callbackWrap1 = new (std::nothrow) StateChangeCallback(callbackPtr1);
    ASSERT_NE(nullptr, callbackPtr1);
    ASSERT_NE(nullptr, callbackWrap1);

    auto callbackPtr2 = std::make_shared<PermissionRecordManagerTestCb1>();
    auto callbackWrap2 = new (std::nothrow) StateChangeCallback(callbackPtr2);
    ASSERT_NE(nullptr, callbackPtr2);
    ASSERT_NE(nullptr, callbackWrap2);

    AccessTokenIDEx tokenIdEx = PrivacyTestCommon::GetHapTokenIdFromBundle(g_InfoParms1.userID, g_InfoParms1.bundleName,
        g_InfoParms1.instIndex);
    AccessTokenID tokenId = tokenIdEx.tokenIdExStruct.tokenID;
    ASSERT_NE(INVALID_TOKENID, tokenId);
    std::string permissionName = "ohos.permission.CAMERA";
    PermissionRecordManager::GetInstance().cameraCallbackMap_.EnsureInsert(
        PermissionRecordManager::GetInstance().GetUniqueId(tokenId, -1), nullptr);

    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(tokenId, TEST_PID_1, permissionName), callbackWrap1->AsObject(), CALLER_PID));
    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(tokenId, TEST_PID_2, permissionName), callbackWrap2->AsObject(), CALLER_PID));

#ifdef CAMERA_FLOAT_WINDOW_ENABLE
    AppStateData appStateData;
    appStateData.accessTokenId = tokenId;
    appStateData.state = static_cast<int32_t>(ApplicationState::APP_STATE_FOREGROUND);
    appStateData.pid = TEST_PID_1;
    appStateObserver_->OnAppStateChanged(appStateData);
    appStateData.pid = TEST_PID_2;
    appStateObserver_->OnAppStateChanged(appStateData);

    appStateData.state = static_cast<int32_t>(ApplicationState::APP_STATE_BACKGROUND);
    appStateData.pid = TEST_PID_1;
    appStateObserver_->OnAppStateChanged(appStateData);
    usleep(500000); // 500000us = 0.5s
    ASSERT_FALSE(callbackPtr1->isShow_);
    ASSERT_FALSE(callbackPtr2->isShow_);

    callbackPtr1->isShow_ = true;
    callbackPtr2->isShow_ = true;
    appStateData.pid = TEST_PID_2;
    appStateObserver_->OnAppStateChanged(appStateData);
    usleep(500000); // 500000us = 0.5s
    ASSERT_FALSE(callbackPtr1->isShow_);
    ASSERT_FALSE(callbackPtr2->isShow_);
#endif
    PermissionRecordManager::GetInstance().cameraCallbackMap_ = cameraCallbackMap; // recovery
}
#endif

/*
 * @tc.name: StartUsingPermissionTest010
 * @tc.desc: Test multiple process start using permission
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, StartUsingPermissionTest010, TestSize.Level0)
{
    std::vector<std::string> permList = {"ohos.permission.CAMERA"};
    sptr<PermActiveStatusChangeCallback> callback = new (std::nothrow) PermActiveStatusChangeCallback();
    ASSERT_NE(nullptr, callback);
    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().RegisterPermActiveStatusCallback(
        GetSelfTokenID(), permList, callback->AsObject(), static_cast<int32_t>(CallbackRegisterType::TOKEN_ONLY)));

    AccessTokenIDEx tokenIdEx = PrivacyTestCommon::GetHapTokenIdFromBundle(g_InfoParms1.userID, g_InfoParms1.bundleName,
        g_InfoParms1.instIndex);
    AccessTokenID tokenId = tokenIdEx.tokenIdExStruct.tokenID;
    ASSERT_NE(INVALID_TOKENID, tokenId);
    std::string permissionName = "ohos.permission.CAMERA";
    ASSERT_EQ(RET_SUCCESS,
        PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(tokenId, TEST_PID_1, permissionName), CALLER_PID));
    ASSERT_EQ(RET_SUCCESS,
        PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(tokenId, TEST_PID_2, permissionName), CALLER_PID));

    ASSERT_EQ(Constant::SUCCESS,
        PermissionRecordManager::GetInstance().StopUsingPermission(
        tokenId, TEST_PID_2, "ohos.permission.CAMERA", CALLER_PID));
    usleep(500000); // 500000us = 0.5s
    ASSERT_EQ(PERM_ACTIVE_IN_BACKGROUND, callback->type_);

    ASSERT_EQ(Constant::SUCCESS,
        PermissionRecordManager::GetInstance().StopUsingPermission(
        tokenId, TEST_PID_1, "ohos.permission.CAMERA", CALLER_PID));
    usleep(500000); // 500000us = 0.5s
    ASSERT_EQ(PERM_INACTIVE, callback->type_);
}

static void CheckResult(const int32_t startResult1, const int32_t startResult2, sptr<StateChangeCallback> wap,
    const AddPermParamInfo& info, const ActiveChangeType type)
{
    EXPECT_EQ(startResult1, PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(info.tokenId, PID, info.permissionName), CALLER_PID));
    EXPECT_EQ(startResult2, PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(info.tokenId, PID, info.permissionName), wap->AsObject(), CALLER_PID));

    PermissionRecord record;
    EXPECT_EQ(0, PermissionRecordManager::GetInstance().GetPermissionRecord(info, record));
    EXPECT_EQ(type, record.status);
}

/*
 * @tc.name: StartUsingPermissionTest011
 * @tc.desc: Test edm disallow
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, StartUsingPermissionTest011, TestSize.Level0)
{
    char value[VALUE_MAX_LEN] = {0};
    GetParameter(EDM_CAMERA_MUTE_KEY, "", value, VALUE_MAX_LEN - 1);
    GTEST_LOG_(INFO) << "value:" << value;
    bool isMute = strncmp(value, "true", VALUE_MAX_LEN) == 0;

    std::string permissionName = "ohos.permission.CAMERA";
    bool isMicDisable = false;
    ASSERT_EQ(0, PermissionRecordManager::GetInstance().GetDisablePolicy(permissionName, isMicDisable)); // backup

    AccessTokenIDEx tokenIdEx = PrivacyTestCommon::GetHapTokenIdFromBundle(g_InfoParms1.userID, g_InfoParms1.bundleName,
        g_InfoParms1.instIndex);
    AccessTokenID tokenId = tokenIdEx.tokenIdExStruct.tokenID;
    EXPECT_NE(INVALID_TOKENID, tokenId);
    auto callbackPtr = std::make_shared<PermissionRecordManagerTestCb1>();
    EXPECT_NE(nullptr, callbackPtr);
    sptr<StateChangeCallback> callbackWrap = new (std::nothrow) StateChangeCallback(callbackPtr);
    EXPECT_NE(nullptr, callbackWrap);
    AddPermParamInfo info;
    info.tokenId = tokenId;
    info.permissionName = permissionName;
    info.successCount = 1;
    info.failCount = 0;

    SetParameter(EDM_CAMERA_MUTE_KEY, "true"); // set camera mute
    EXPECT_EQ(0, PermissionRecordManager::GetInstance().SetDisablePolicy(permissionName, true)); // set camera disable
    // camera is disable and mute
    CheckResult(PrivacyError::ERR_EDM_POLICY_CHECK_FAILED, PrivacyError::ERR_EDM_POLICY_CHECK_FAILED, callbackWrap,
        info, PERM_INACTIVE);

    SetParameter(EDM_CAMERA_MUTE_KEY, "false"); // set camera not mute
    // camera is disable and not mute
    CheckResult(PrivacyError::ERR_EDM_POLICY_CHECK_FAILED, PrivacyError::ERR_EDM_POLICY_CHECK_FAILED, callbackWrap,
        info, PERM_INACTIVE);

    EXPECT_EQ(0, PermissionRecordManager::GetInstance().SetDisablePolicy(permissionName, false)); // set camera enable
    // camera is enable and not mute
    CheckResult(0, PrivacyError::ERR_PERMISSION_ALREADY_START_USING, callbackWrap, info, PERM_ACTIVE_IN_BACKGROUND);
    EXPECT_EQ(0, PermissionRecordManager::GetInstance().StopUsingPermission(
        tokenId, PID, permissionName, CALLER_PID));

    SetParameter(EDM_CAMERA_MUTE_KEY, "true"); // set camera mute
    // camera is enable and mute
    CheckResult(PrivacyError::ERR_EDM_POLICY_CHECK_FAILED, PrivacyError::ERR_EDM_POLICY_CHECK_FAILED, callbackWrap,
        info, PERM_INACTIVE);

    ASSERT_EQ(0, PermissionRecordManager::GetInstance().SetDisablePolicy(permissionName, isMicDisable)); // recovery
    std::string str = isMute ? "true" : "false";
    SetParameter(EDM_CAMERA_MUTE_KEY, str.c_str());
}

/*
 * @tc.name: StartUsingPermissionTest012
 * @tc.desc: Test default pid -1 start using permission and OnProcessDied
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, StartUsingPermissionTest012, TestSize.Level0)
{
    std::vector<std::string> permList = {"ohos.permission.CAMERA"};
    sptr<PermActiveStatusChangeCallback> callback = new (std::nothrow) PermActiveStatusChangeCallback();
    ASSERT_NE(nullptr, callback);
    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().RegisterPermActiveStatusCallback(
        GetSelfTokenID(), permList, callback->AsObject(), static_cast<int32_t>(CallbackRegisterType::TOKEN_ONLY)));
    AccessTokenIDEx tokenIdEx = PrivacyTestCommon::GetHapTokenIdFromBundle(g_InfoParms1.userID, g_InfoParms1.bundleName,
        g_InfoParms1.instIndex);
    AccessTokenID tokenId = tokenIdEx.tokenIdExStruct.tokenID;
    ASSERT_NE(INVALID_TOKENID, tokenId);
    std::string permissionName = "ohos.permission.CAMERA";
    ASSERT_EQ(RET_SUCCESS,
        PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(tokenId, PID, permissionName), CALLER_PID));
    ASSERT_EQ(PrivacyError::ERR_PERMISSION_ALREADY_START_USING,
        PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(tokenId, PID, permissionName), CALLER_PID));

    // makesure callback end
    usleep(500000); // 500000us = 0.5s
    callback->type_ = PERM_TEMPORARY_CALL;
    ProcessData processData;
    processData.accessTokenId = tokenId;
    processData.pid = 100; // random pid
    appStateObserver_->OnProcessDied(processData);
    usleep(500000);
    ASSERT_EQ(PERM_TEMPORARY_CALL, callback->type_);
}

#ifdef REMOTE_PRIVACY_ENABLE
/*
 * @tc.name: StartRemoteUsingPermissionTest001
 * @tc.desc: StartRemoteUsingPermission function test
 * @tc.type: FUNC
 * @tc.require: issues3049
 */
HWTEST_F(PermissionRecordManagerTest, StartRemoteUsingPermissionTest001, TestSize.Level0)
{
    RemotePermissionUsedInfo info;
    info.permissionName = "ohos.permission.CAMERA";
    info.remoteDeviceId = "ididid";
    info.remoteDeviceName = "namename";
    int32_t callerPid = CALLER_PID;

    info.permissionName = "";
    EXPECT_EQ(PrivacyError::ERR_PARAM_INVALID, PermissionRecordManager::GetInstance().StartRemoteUsingPermission(
        info, callerPid));
    info.permissionName = "ohos.permission.CAMERA";

    info.remoteDeviceId = "";
    EXPECT_EQ(PrivacyError::ERR_PARAM_INVALID, PermissionRecordManager::GetInstance().StartRemoteUsingPermission(
        info, callerPid));
    info.remoteDeviceId = "ididid";

    info.remoteDeviceName = "";
    EXPECT_EQ(PrivacyError::ERR_PARAM_INVALID, PermissionRecordManager::GetInstance().StartRemoteUsingPermission(
        info, callerPid));
    info.remoteDeviceName = "namename";

    std::string remoteDeviceId = "ididid";
    std::string remoteDeviceName = "namename";
    std::string permissionName = "ohos.permission.CAMERA";

    remoteDeviceId = "";
    EXPECT_EQ(PrivacyError::ERR_PARAM_INVALID, PermissionRecordManager::GetInstance().StopRemoteUsingPermission(
        remoteDeviceId, remoteDeviceName, permissionName, callerPid));
    remoteDeviceId = "ididid";

    remoteDeviceName = "";
    EXPECT_EQ(PrivacyError::ERR_PARAM_INVALID, PermissionRecordManager::GetInstance().StopRemoteUsingPermission(
        remoteDeviceId, remoteDeviceName, permissionName, callerPid));
    remoteDeviceName = "namename";

    permissionName = "";
    EXPECT_EQ(PrivacyError::ERR_PERMISSION_NOT_EXIST, PermissionRecordManager::GetInstance().StopRemoteUsingPermission(
        remoteDeviceId, remoteDeviceName, permissionName, callerPid));
    permissionName = "ohos.permission.CAMERA";
}

/*
 * @tc.name: StartRemoteUsingPermissionTest002
 * @tc.desc: Test edm disallow
 * @tc.type: FUNC
 * @tc.require: issues3049
 */
HWTEST_F(PermissionRecordManagerTest, StartRemoteUsingPermissionTest002, TestSize.Level0)
{
    char value[VALUE_MAX_LEN] = {0};
    GetParameter(EDM_MIC_MUTE_KEY, "", value, VALUE_MAX_LEN - 1);
    GTEST_LOG_(INFO) << "value:" << value;

    bool isMute = strncmp(value, "true", VALUE_MAX_LEN) == 0;
    SetParameter(EDM_MIC_MUTE_KEY, "true");

    RemotePermissionUsedInfo info;
    info.permissionName = "ohos.permission.MICROPHONE";
    info.remoteDeviceId = "ididid";
    info.remoteDeviceName = "namename";

    EXPECT_EQ(PrivacyError::ERR_EDM_POLICY_CHECK_FAILED,
        PermissionRecordManager::GetInstance().StartRemoteUsingPermission(info, CALLER_PID));

    std::string str = isMute ? "true" : "false";
    SetParameter(EDM_MIC_MUTE_KEY, str.c_str());
}

/*
 * @tc.name: AddRemotePermissionUsedRecordTest001
 * @tc.desc: AddRemotePermissionUsedRecord function test
 * @tc.type: FUNC
 * @tc.require: issues3049
 */
HWTEST_F(PermissionRecordManagerTest, AddRemotePermissionUsedRecordTest001, TestSize.Level0)
{
    uint32_t selfUid = getuid();
    setuid(USER_100_UID);

    RemoteAddPermParamInfo info;
    info.deviceId = "ididid";
    info.deviceName = "namename";
    info.permissionName = "ohos.permission.CAMERA";
    info.successCount = 1;
    info.failCount = 0;

    info.deviceId = "";
    EXPECT_EQ(PrivacyError::ERR_PARAM_INVALID,
        PermissionRecordManager::GetInstance().AddRemotePermissionUsedRecord(info));
    info.deviceId = "ididid";

    info.deviceName = "";
    EXPECT_EQ(PrivacyError::ERR_PARAM_INVALID,
        PermissionRecordManager::GetInstance().AddRemotePermissionUsedRecord(info));
    info.deviceName = "namename";

    info.permissionName = "";
    EXPECT_EQ(PrivacyError::ERR_PARAM_INVALID,
        PermissionRecordManager::GetInstance().AddRemotePermissionUsedRecord(info));
    info.permissionName = "ohos.permission.CAMERA";

    info.permissionName = "abcdefg";
    EXPECT_EQ(PrivacyError::ERR_PERMISSION_NOT_EXIST,
        PermissionRecordManager::GetInstance().AddRemotePermissionUsedRecord(info));
    info.permissionName = "ohos.permission.CAMERA";

    info.successCount = 0;
    info.failCount = 0;
    EXPECT_EQ(PrivacyError::ERR_PARAM_INVALID,
        PermissionRecordManager::GetInstance().AddRemotePermissionUsedRecord(info));

    info.successCount = -1;
    info.failCount = 0;
    EXPECT_EQ(PrivacyError::ERR_PARAM_INVALID,
        PermissionRecordManager::GetInstance().AddRemotePermissionUsedRecord(info));
    
    info.successCount = 0;
    info.failCount = -1;
    EXPECT_EQ(PrivacyError::ERR_PARAM_INVALID,
        PermissionRecordManager::GetInstance().AddRemotePermissionUsedRecord(info));

    PermissionRecordManager::GetInstance().remotePermUsedRecList_.clear();
    GenericValues conditions;
    RemotePermUsedRecordDbManager::GetInstance().Remove(USER_ID_100, conditions);
    setuid(selfUid);
}

/*
 * @tc.name: GetRemotePermissionUsedRecordsTest001
 * @tc.desc: GetRemotePermissionUsedRecords function test
 * @tc.type: FUNC
 * @tc.require: issues3049
 */
HWTEST_F(PermissionRecordManagerTest, GetRemotePermissionUsedRecordsTest001, TestSize.Level0)
{
    PermissionUsedRequest request;
    PermissionUsedResult result;
    request.isRemote = false;
    EXPECT_EQ(PrivacyError::ERR_PARAM_INVALID,
        PermissionRecordManager::GetInstance().GetRemotePermissionUsedRecords(request, USER_ID_100, result));

    request.isRemote = true;
    EXPECT_EQ(PrivacyError::ERR_PARAM_INVALID,
        PermissionRecordManager::GetInstance().GetRemotePermissionUsedRecords(request, USER_ID_INVALID, result));

    request.beginTimeMillis = -1;
    EXPECT_EQ(PrivacyError::ERR_PARAM_INVALID,
        PermissionRecordManager::GetInstance().GetRemotePermissionUsedRecords(request, USER_ID_100, result));
    request.beginTimeMillis = 0;

    PermissionRecordManager::GetInstance().remotePermUsedRecList_.clear();
    GenericValues conditions;
    RemotePermUsedRecordDbManager::GetInstance().Remove(USER_ID_100, conditions);

    request.flag = FLAG_PERMISSION_USAGE_SUMMARY_IN_SCREEN_LOCKED;
    EXPECT_EQ(PrivacyError::ERR_PARAM_INVALID,
        PermissionRecordManager::GetInstance().GetRemotePermissionUsedRecords(request, USER_ID_100, result));

    request.flag = FLAG_PERMISSION_USAGE_DETAIL;
    EXPECT_EQ(Constant::SUCCESS,
        PermissionRecordManager::GetInstance().GetRemotePermissionUsedRecords(request, USER_ID_100, result));

    request.flag = FLAG_PERMISSION_USAGE_SUMMARY;
    EXPECT_EQ(Constant::SUCCESS,
        PermissionRecordManager::GetInstance().GetRemotePermissionUsedRecords(request, USER_ID_100, result));

}

#ifdef ACCESS_TOKEN_SUPPORT_SUBPROFILE
/*
 * @tc.name: GetRemotePermissionUsedRecordsWithSubProfile001
 * @tc.desc: GetRemotePermissionUsedRecords queries records with foreground subProfileId of the calling user.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, GetRemotePermissionUsedRecordsWithSubProfile001, TestSize.Level0)
{
    PermissionRecordManager::GetInstance().remotePermUsedRecList_.clear();
    GenericValues conditions;
    RemotePermUsedRecordDbManager::GetInstance().Remove(USER_ID_100, conditions);

    RemotePermissionRecord targetRecord;
    targetRecord.deviceId = "ididid";
    targetRecord.deviceName = "namename";
    targetRecord.opCode = Constant::OP_CAMERA;
    targetRecord.timestamp = AccessToken::TimeUtil::GetCurrentTimestamp();
    targetRecord.accessCount = 1;
    targetRecord.rejectCount = 0;
    targetRecord.userId = USER_ID_100;
    targetRecord.subProfileId = SUBPROFILE_TEST_ID;

    RemotePermissionRecord otherRecord = targetRecord;
    otherRecord.deviceId = "ididid2";
    otherRecord.deviceName = "namename2";
    otherRecord.subProfileId = SUBPROFILE_TEST_ID_2;

    GenericValues targetValue;
    GenericValues otherValue;
    RemotePermissionRecord::TranslationIntoGenericValues(targetRecord, targetValue);
    RemotePermissionRecord::TranslationIntoGenericValues(otherRecord, otherValue);
    std::vector<GenericValues> values = { targetValue, otherValue };
    ASSERT_EQ(Constant::SUCCESS, RemotePermUsedRecordDbManager::GetInstance().Add(USER_ID_100, values));

    SetMockForegroundOsAccountLocalId(USER_ID_100, ERR_OK);
    SetMockOsAccountForegroundSubProfileId(SUBPROFILE_TEST_ID, ERR_OK);
    PermissionUsedRequest request;
    PermissionUsedResult result;
    request.isRemote = true;
    request.flag = FLAG_PERMISSION_USAGE_DETAIL;
    int32_t ret = PermissionRecordManager::GetInstance().GetRemotePermissionUsedRecords(request, USER_ID_100, result);
    int32_t accountUserId = GetMockForegroundOsAccountLocalId();
    size_t bundleRecordSize = result.bundleRecords.size();
    std::string deviceId = bundleRecordSize > 0 ? result.bundleRecords[0].deviceId : EMPTY_DEVICE_ID;

    RemotePermUsedRecordDbManager::GetInstance().Remove(USER_ID_100, conditions);
    PermissionRecordManager::GetInstance().remotePermUsedRecList_.clear();
    ResetMockOsAccountManagerLite();

    EXPECT_EQ(Constant::SUCCESS, ret);
    EXPECT_EQ(USER_ID_100, accountUserId);
    ASSERT_EQ(1U, bundleRecordSize);
    EXPECT_EQ(targetRecord.deviceId, deviceId);
}
#endif
#endif

#ifndef APP_SECURITY_PRIVACY_SERVICE
/*
 * @tc.name: ShowGlobalDialog001
 * @tc.desc: ShowGlobalDialog function test
 * @tc.type: FUNC
 * @tc.require: issueI5RWXF
 */
HWTEST_F(PermissionRecordManagerTest, ShowGlobalDialog001, TestSize.Level0)
{
    ASSERT_EQ(true, PermissionRecordManager::GetInstance().ShowGlobalDialog("ohos.permission.CAMERA"));
    sleep(3); // wait for dialog disappear
    ASSERT_EQ(true, PermissionRecordManager::GetInstance().ShowGlobalDialog("ohos.permission.MICROPHONE"));
    sleep(3); // wait for dialog disappear
    ASSERT_EQ(true, PermissionRecordManager::GetInstance().ShowGlobalDialog("ohos.permission.LOCATION")); // no dialog
}
#endif

/*
 * @tc.name: AppStateChangeListener001
 * @tc.desc: AppStateChange function test mic global switch is close
 * @tc.type: FUNC
 * @tc.require: issueI5RWXF
 */
HWTEST_F(PermissionRecordManagerTest, AppStateChangeListener001, TestSize.Level0)
{
    char value[VALUE_MAX_LEN] = {0};
    GetParameter(EDM_MIC_MUTE_KEY, "", value, VALUE_MAX_LEN - 1);
    GTEST_LOG_(INFO) << "value:" << value;

    bool isMute = strncmp(value, "true", VALUE_MAX_LEN) == 0;
    SetParameter(EDM_MIC_MUTE_KEY, std::to_string(false).c_str());

    bool isMuteMic = AudioManagerAdapter::GetInstance().GetPersistentMicMuteState();
    PermissionRecordManager::GetInstance().SetMutePolicy(PolicyType::PRIVACY, CallerType::MICROPHONE, true,
        RANDOM_TOKENID);
    AccessTokenIDEx tokenIdEx = PrivacyTestCommon::GetHapTokenIdFromBundle(g_InfoParms1.userID, g_InfoParms1.bundleName,
        g_InfoParms1.instIndex);
    AccessTokenID tokenId = tokenIdEx.tokenIdExStruct.tokenID;
    ASSERT_NE(INVALID_TOKENID, tokenId);
    // status is inactive
    ASSERT_EQ(RET_SUCCESS,
        PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(tokenId, PID, "ohos.permission.MICROPHONE"), CALLER_PID));
    sleep(3); // wait for dialog disappear
    PermissionRecordManager::GetInstance().NotifyAppStateChange(tokenId, PID, PERM_ACTIVE_IN_BACKGROUND);
    ASSERT_EQ(RET_SUCCESS,
        PermissionRecordManager::GetInstance().StopUsingPermission(tokenId, PID,
        "ohos.permission.MICROPHONE", CALLER_PID));
    PermissionRecordManager::GetInstance().SetMutePolicy(PolicyType::PRIVACY, CallerType::MICROPHONE, isMuteMic,
        RANDOM_TOKENID);
    std::string str = isMute ? "true" : "false";
    SetParameter(EDM_MIC_MUTE_KEY, str.c_str());
}

/*
 * @tc.name: TransferOpcodeToPermission001
 * @tc.desc: Constant::TransferOpcodeToPermission function test return false
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, TransferOpcodeToPermission001, TestSize.Level0)
{
    int32_t opCode = static_cast<int32_t>(Constant::OpCode::OP_INVALID);
    std::string permissionName;
    ASSERT_EQ(false, Constant::TransferOpcodeToPermission(opCode, permissionName));
}

/*
 * @tc.name: AddPermissionUsedRecord001
 * @tc.desc: PermissionRecordManager::AddPermissionUsedRecord function test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, AddPermissionUsedRecord001, TestSize.Level0)
{
    MockNativeToken mock("audio_server"); // native process with have add permission
    AccessTokenIDEx tokenIdEx = PrivacyTestCommon::GetHapTokenIdFromBundle(g_InfoParms1.userID, g_InfoParms1.bundleName,
        g_InfoParms1.instIndex);
    AccessTokenID tokenId = tokenIdEx.tokenIdExStruct.tokenID;
    ASSERT_NE(INVALID_TOKENID, tokenId);

    AddPermParamInfo info;
    info.tokenId = tokenId;
    info.permissionName = "com.ohos.test";
    info.successCount = 1;
    info.failCount = 0;

    ASSERT_EQ(PrivacyError::ERR_PERMISSION_NOT_EXIST, PermissionRecordManager::GetInstance().AddPermissionUsedRecord(
        info)); // invaild permission error

    info.type = PermissionUsedType::PICKER_TYPE;
    ASSERT_EQ(PrivacyError::ERR_PERMISSION_NOT_EXIST, PermissionRecordManager::GetInstance().AddPermissionUsedRecord(
        info)); // invaild permission error

    info.type = PermissionUsedType::SECURITY_COMPONENT_TYPE;
    ASSERT_EQ(PrivacyError::ERR_PERMISSION_NOT_EXIST, PermissionRecordManager::GetInstance().AddPermissionUsedRecord(
        info)); // invaild permission error
}

/*
 * @tc.name: AddPermissionUsedRecord002
 * @tc.desc: PermissionRecordManager::AddPermissionUsedRecord function test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, AddPermissionUsedRecord002, TestSize.Level0)
{
    MockNativeToken mock("audio_server"); // native process with have permission
    AccessTokenIDEx tokenIdEx = PrivacyTestCommon::GetHapTokenIdFromBundle(g_InfoParms1.userID, g_InfoParms1.bundleName,
        g_InfoParms1.instIndex);
    AccessTokenID tokenId = tokenIdEx.tokenIdExStruct.tokenID;
    ASSERT_NE(INVALID_TOKENID, tokenId);

    AddPermParamInfo info;
    info.tokenId = tokenId;
    info.permissionName = "com.permission.ACTIVITY_MOTION";
    info.successCount = 0;
    info.failCount = 0;
    ASSERT_EQ(PrivacyError::ERR_PARAM_INVALID, PermissionRecordManager::GetInstance().AddPermissionUsedRecord(info));
}

/*
 * @tc.name: AddPermissionUsedRecord003
 * @tc.desc: PermissionRecordManager::AddPermissionUsedRecord function test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, AddPermissionUsedRecord003, TestSize.Level0)
{
    MockNativeToken mock("audio_server"); // native process with have add permission
    AccessTokenIDEx tokenIdEx = PrivacyTestCommon::GetHapTokenIdFromBundle(g_InfoParms1.userID, g_InfoParms1.bundleName,
        g_InfoParms1.instIndex);
    AccessTokenID tokenId = tokenIdEx.tokenIdExStruct.tokenID;
    ASSERT_NE(INVALID_TOKENID, tokenId);

    AddPermParamInfo info;
    info.tokenId = tokenId;
    info.permissionName = "com.ohos.test";
    info.successCount = -1;
    info.failCount = 0;

    EXPECT_EQ(PrivacyError::ERR_PARAM_INVALID,
        PermissionRecordManager::GetInstance().AddPermissionUsedRecord(info));
    
    info.successCount = 0;
    info.failCount = -1;

    EXPECT_EQ(PrivacyError::ERR_PARAM_INVALID,
        PermissionRecordManager::GetInstance().AddPermissionUsedRecord(info));
}

#ifdef ACCESS_TOKEN_SUPPORT_SUBPROFILE
/*
 * @tc.name: AddPermissionUsedRecordWithSubProfile001
 * @tc.desc: AddPermissionUsedRecord uses account lite subProfileId resolved by userId and appIndex.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, AddPermissionUsedRecordWithSubProfile001, TestSize.Level0)
{
    MockNativeToken mock("audio_server");
    AccessTokenIDEx tokenIdEx = PrivacyTestCommon::GetHapTokenIdFromBundle(g_InfoParms1.userID, g_InfoParms1.bundleName,
        g_InfoParms1.instIndex);
    AccessTokenID tokenId = tokenIdEx.tokenIdExStruct.tokenID;
    ASSERT_NE(INVALID_TOKENID, tokenId);

    ClearToggleStatusMapByUserId(g_InfoParms1.userID);
    SetMockOsAccountSubProfileId(SUBPROFILE_TEST_ID, ERR_OK);
    const std::string toggleKey = std::to_string(g_InfoParms1.userID) + "_" + std::to_string(SUBPROFILE_TEST_ID);
    PermissionRecordManager::GetInstance().permUsedRecToggleStatusMap_[toggleKey] = false;

    AddPermParamInfo info;
    info.tokenId = tokenId;
    info.permissionName = "ohos.permission.CAMERA";
    info.successCount = 1;
    info.failCount = 0;
    EXPECT_EQ(PrivacyError::ERR_PRIVACY_TOGGELE_RESTRICTED,
        PermissionRecordManager::GetInstance().AddPermissionUsedRecord(info));

    ClearToggleStatusMapByUserId(g_InfoParms1.userID);
    ResetMockOsAccountManagerLite();
}

/*
 * @tc.name: AddPermissionUsedRecordWithSubProfile002
 * @tc.desc: AddPermissionUsedRecord uses legacy toggle when there is no subProfile toggle status.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, AddPermissionUsedRecordWithSubProfile002, TestSize.Level0)
{
    MockNativeToken mock("audio_server");
    AccessTokenIDEx tokenIdEx = PrivacyTestCommon::GetHapTokenIdFromBundle(g_InfoParms1.userID, g_InfoParms1.bundleName,
        g_InfoParms1.instIndex);
    AccessTokenID tokenId = tokenIdEx.tokenIdExStruct.tokenID;
    ASSERT_NE(INVALID_TOKENID, tokenId);

    ClearToggleStatusMapByUserId(g_InfoParms1.userID);
    SetMockOsAccountSubProfileId(SUBPROFILE_TEST_ID, ERR_INVALID_VALUE);

    AddPermParamInfo info;
    info.tokenId = tokenId;
    info.permissionName = "ohos.permission.CAMERA";
    info.successCount = 1;
    info.failCount = 0;
    EXPECT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().AddPermissionUsedRecord(info));

    ClearToggleStatusMapByUserId(g_InfoParms1.userID);
    ResetMockOsAccountManagerLite();
}

/*
 * @tc.name: AddPermissionUsedRecordWithSubProfile003
 * @tc.desc: AddPermissionUsedRecord returns service abnormal when subProfile mode exists and account lite fails.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, AddPermissionUsedRecordWithSubProfile003, TestSize.Level0)
{
    MockNativeToken mock("audio_server");
    AccessTokenIDEx tokenIdEx = PrivacyTestCommon::GetHapTokenIdFromBundle(g_InfoParms1.userID, g_InfoParms1.bundleName,
        g_InfoParms1.instIndex);
    AccessTokenID tokenId = tokenIdEx.tokenIdExStruct.tokenID;
    ASSERT_NE(INVALID_TOKENID, tokenId);

    ClearToggleStatusMapByUserId(g_InfoParms1.userID);
    const std::string toggleKey = std::to_string(g_InfoParms1.userID) + "_" + std::to_string(SUBPROFILE_TEST_ID);
    PermissionRecordManager::GetInstance().permUsedRecToggleStatusMap_[toggleKey] = false;
    SetMockOsAccountSubProfileId(SUBPROFILE_TEST_ID, ERR_INVALID_VALUE);

    AddPermParamInfo info;
    info.tokenId = tokenId;
    info.permissionName = "ohos.permission.CAMERA";
    info.successCount = 1;
    info.failCount = 0;
    EXPECT_EQ(PrivacyError::ERR_SERVICE_ABNORMAL,
        PermissionRecordManager::GetInstance().AddPermissionUsedRecord(info));

    ClearToggleStatusMapByUserId(g_InfoParms1.userID);
    ResetMockOsAccountManagerLite();
}

/*
 * @tc.name: AddPermissionUsedRecordWithSubProfile004
 * @tc.desc: AddPermissionUsedRecord returns param invalid when token cannot resolve to a subProfile.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, AddPermissionUsedRecordWithSubProfile004, TestSize.Level0)
{
    MockNativeToken mock("audio_server");
    AccessTokenIDEx tokenIdEx = PrivacyTestCommon::GetHapTokenIdFromBundle(g_InfoParms1.userID, g_InfoParms1.bundleName,
        g_InfoParms1.instIndex);
    AccessTokenID tokenId = tokenIdEx.tokenIdExStruct.tokenID;
    ASSERT_NE(INVALID_TOKENID, tokenId);

    ClearToggleStatusMapByUserId(g_InfoParms1.userID);
    const std::string toggleKey = std::to_string(g_InfoParms1.userID) + "_" + std::to_string(SUBPROFILE_TEST_ID);
    PermissionRecordManager::GetInstance().permUsedRecToggleStatusMap_[toggleKey] = false;
    SetMockOsAccountSubProfileId(SUBPROFILE_TEST_ID, ERR_OS_ACCOUNT_SUBPROFILE_NOT_FOUND);

    AddPermParamInfo info;
    info.tokenId = tokenId;
    info.permissionName = "ohos.permission.CAMERA";
    info.successCount = 1;
    info.failCount = 0;
    EXPECT_EQ(PrivacyError::ERR_PARAM_INVALID, PermissionRecordManager::GetInstance().AddPermissionUsedRecord(info));

    ClearToggleStatusMapByUserId(g_InfoParms1.userID);
    ResetMockOsAccountManagerLite();
}
#endif

/*
 * @tc.name: StopUsingPermission001
 * @tc.desc: PermissionRecordManager::StopUsingPermission function test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, StopUsingPermission001, TestSize.Level0)
{
    AccessTokenIDEx tokenIdEx = PrivacyTestCommon::GetHapTokenIdFromBundle(g_InfoParms1.userID, g_InfoParms1.bundleName,
        g_InfoParms1.instIndex);
    AccessTokenID tokenId = tokenIdEx.tokenIdExStruct.tokenID;
    ASSERT_NE(INVALID_TOKENID, tokenId);

    // tokenId invaild
    ASSERT_EQ(PrivacyError::ERR_PARAM_INVALID, PermissionRecordManager::GetInstance().StopUsingPermission(
        static_cast<AccessTokenID>(0), PID, "ohos.permission.ACTIVITY_MOTION", CALLER_PID));

    // permission invaild
    ASSERT_EQ(PrivacyError::ERR_PERMISSION_NOT_EXIST, PermissionRecordManager::GetInstance().StopUsingPermission(
        tokenId, PID, "ohos.permission.test", CALLER_PID));

    // not start using
    ASSERT_EQ(PrivacyError::ERR_PERMISSION_NOT_START_USING,
        PermissionRecordManager::GetInstance().StopUsingPermission(
        tokenId, PID, "ohos.permission.ACTIVITY_MOTION", CALLER_PID));
}

/*
 * @tc.name: RegisterPermActiveStatusCallback003
 * @tc.desc: PermissionRecordManager::RegisterPermActiveStatusCallback function test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, RegisterPermActiveStatusCallback003, TestSize.Level0)
{
    std::vector<std::string> permList;

    permList.emplace_back("com.ohos.TEST");
    // GetDefPermission != Constant::SUCCESS && listRes is empty && listSrc is not empty
    ASSERT_EQ(PrivacyError::ERR_PARAM_INVALID, PermissionRecordManager::GetInstance().RegisterPermActiveStatusCallback(
        GetSelfTokenID(), permList, nullptr, static_cast<int32_t>(CallbackRegisterType::TOKEN_ONLY)));
}

/*
 * @tc.name: GetPermissionUsedTypeInfos001
 * @tc.desc: PermissionRecordManager::GetPermissionUsedTypeInfos function test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, GetPermissionUsedTypeInfos001, TestSize.Level0)
{
    uint32_t tokenId = RANDOM_TOKENID;
    std::string permissionName = "ohos.permission.PERMISSION_RECORD_MANAGER_TEST";
    std::vector<PermissionUsedTypeInfo> results;
    // tokenId is not exsit
    ASSERT_EQ(PrivacyError::ERR_TOKENID_NOT_EXIST,
        PermissionRecordManager::GetInstance().GetPermissionUsedTypeInfos(tokenId, permissionName, results));

    tokenId = 0;
    // permissionName is not exsit
    ASSERT_EQ(PrivacyError::ERR_PERMISSION_NOT_EXIST,
        PermissionRecordManager::GetInstance().GetPermissionUsedTypeInfos(tokenId, permissionName, results));

    permissionName = "ohos.permission.READ_IMAGEVIDEO";
    ASSERT_EQ(0, PermissionRecordManager::GetInstance().GetPermissionUsedTypeInfos(tokenId, permissionName, results));
}

/*
 * @tc.name: GetPermissionUsedTypeInfos002
 * @tc.desc: GetPermissionUsedTypeInfos function test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, GetPermissionUsedType002, TestSize.Level0)
{
    MockNativeToken mock("audio_server"); // set self tokenID to audio_service with PERMISSION_USED_STATS
    // add 21 permission used type record
    std::vector<AccessTokenID> tokenIdList;
    for (uint32_t i = 0; i <= TEST_MAX_PERMISSION_USED_TYPE_SIZE; i++) {
        HapInfoParams infoParms = g_InfoParms1;
        HapPolicyParams policyPrams = g_PolicyPrams1;
        infoParms.bundleName = infoParms.bundleName + std::to_string(i);

        AccessTokenIDEx tokenIdEx = PrivacyTestCommon::AllocTestHapToken(infoParms, policyPrams);
        AccessTokenID tokenId = tokenIdEx.tokenIdExStruct.tokenID;
        EXPECT_NE(INVALID_TOKENID, tokenId);
        tokenIdList.emplace_back(tokenId);

        AddPermParamInfo info;
        info.tokenId = tokenId;
        info.permissionName = "ohos.permission.READ_MESSAGES";
        info.successCount = 1;
        info.failCount = 0;
        EXPECT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().AddPermissionUsedRecord(info));
    }

    AccessTokenID tokenId = 0;
    std::string permissionName = "ohos.permission.READ_MESSAGES";
    std::vector<PermissionUsedTypeInfo> results;
    // record over size
    EXPECT_EQ(PrivacyError::ERR_OVERSIZE,
        PermissionRecordManager::GetInstance().GetPermissionUsedTypeInfos(tokenId, permissionName, results));

    for (const auto& id : tokenIdList) {
        EXPECT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().RemovePermissionUsedRecords(id));
        EXPECT_EQ(RET_SUCCESS, PrivacyTestCommon::DeleteTestHapToken(id));
    }
}

/*
 * @tc.name: AddTypeInfoToResults001
 * @tc.desc: PermissionRecordManager::AddTypeInfoToResults function test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, AddTypeInfoToResults001, TestSize.Level0)
{
    std::vector<PermissionUsedTypeInfo> results;
    PermissionRecordManager::GetInstance().AddTypeInfoToResults(
        RANDOM_TOKENID, 0, NORMAL_TYPE_ADD_VALUE, results);
    ASSERT_EQ(PermissionUsedType::NORMAL_TYPE, results[FIRST_INDEX].type);
}

/*
 * @tc.name: AddTypeInfoToResults002
 * @tc.desc: PermissionRecordManager::AddTypeInfoToResults function test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, AddTypeInfoToResults002, TestSize.Level0)
{
    std::vector<PermissionUsedTypeInfo> results;
    PermissionRecordManager::GetInstance().AddTypeInfoToResults(
        RANDOM_TOKENID, 0, PICKER_TYPE_ADD_VALUE, results);
    ASSERT_EQ(PermissionUsedType::PICKER_TYPE, results[FIRST_INDEX].type);
}

/*
 * @tc.name: AddTypeInfoToResults003
 * @tc.desc: PermissionRecordManager::AddTypeInfoToResults function test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, AddTypeInfoToResults003, TestSize.Level0)
{
    std::vector<PermissionUsedTypeInfo> results;
    PermissionRecordManager::GetInstance().AddTypeInfoToResults(
        RANDOM_TOKENID, 0, SEC_COMPONENT_TYPE_ADD_VALUE, results);
    ASSERT_EQ(PermissionUsedType::SECURITY_COMPONENT_TYPE, results[FIRST_INDEX].type);
    ASSERT_EQ(0, GetFirstCallerTokenID());
}

/*
 * @tc.name: ConvertRecordToUsedRecord001
 * @tc.desc: PermissionRecordManager::ConvertRecordToUsedRecord function test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, ConvertRecordToUsedRecord001, TestSize.Level0)
{
    PermissionRecord permRecord;
    permRecord.opCode = static_cast<int32_t>(Constant::OpCode::OP_INVALID);
    PermissionUsedRecord usedRecord;
    EXPECT_FALSE(PermissionRecordManager::GetInstance().ConvertRecordToUsedRecord(
        permRecord, FLAG_PERMISSION_USAGE_SUMMARY, usedRecord));

    permRecord.opCode = Constant::OP_CAMERA;
    permRecord.timestamp = 10;
    permRecord.accessCount = 1;
    permRecord.rejectCount = 1;
    permRecord.type = PermissionUsedType::NORMAL_TYPE;
    EXPECT_TRUE(PermissionRecordManager::GetInstance().ConvertRecordToUsedRecord(
        permRecord, FLAG_PERMISSION_USAGE_DETAIL, usedRecord));
    EXPECT_EQ(usedRecord.lastAccessTime, 10);
    EXPECT_EQ(usedRecord.lastRejectTime, 10);
    EXPECT_FALSE(usedRecord.accessRecords.empty());
    EXPECT_FALSE(usedRecord.rejectRecords.empty());
}

#ifdef REMOTE_PRIVACY_ENABLE
/*
 * @tc.name: ConvertRemoteRecordToUsedRecord001
 * @tc.desc: PermissionRecordManager::ConvertRemoteRecordToUsedRecord function test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, ConvertRemoteRecordToUsedRecord001, TestSize.Level0)
{
    RemotePermissionRecord remoteRecord;
    remoteRecord.opCode = static_cast<int32_t>(Constant::OpCode::OP_INVALID);
    PermissionUsedRecord usedRecord;
    EXPECT_FALSE(PermissionRecordManager::GetInstance().ConvertRemoteRecordToUsedRecord(
        remoteRecord, FLAG_PERMISSION_USAGE_SUMMARY, usedRecord));

    remoteRecord.opCode = Constant::OP_CAMERA;
    remoteRecord.timestamp = 10;
    remoteRecord.accessCount = 0;
    remoteRecord.rejectCount = 0;
    EXPECT_TRUE(PermissionRecordManager::GetInstance().ConvertRemoteRecordToUsedRecord(
        remoteRecord, FLAG_PERMISSION_USAGE_DETAIL, usedRecord));

    remoteRecord.rejectCount = 1;
    EXPECT_TRUE(PermissionRecordManager::GetInstance().ConvertRemoteRecordToUsedRecord(
        remoteRecord, FLAG_PERMISSION_USAGE_DETAIL, usedRecord));
    EXPECT_EQ(usedRecord.lastRejectTime, 10);
}
#endif

/*
 * @tc.name: IsMatchRequestFlagAndRecordFilter001
 * @tc.desc: Test IsMatchRequestFlag case branches and IsMatchedRecordWithRequest filter logic
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, IsMatchRequestFlagAndRecordFilter001, TestSize.Level0)
{
    int64_t now = AccessToken::TimeUtil::GetCurrentTimestamp();
    std::vector<PermissionRecordCache>& cache = PermissionRecordManager::GetInstance().permUsedRecList_;
    cache.clear();

    PermissionRecordCache entryLocked;
    entryLocked.record.tokenId = RANDOM_TOKENID;
    entryLocked.record.opCode = Constant::OP_CAMERA;
    entryLocked.record.status = PERM_ACTIVE_IN_FOREGROUND;
    entryLocked.record.timestamp = now;
    entryLocked.record.type = PermissionUsedType::NORMAL_TYPE;
    entryLocked.record.lockScreenStatus = PERM_ACTIVE_IN_LOCKED;
    entryLocked.needWriteToDb = true;
    entryLocked.taskPosted = true;

    PermissionRecordCache entryUnlocked;
    entryUnlocked.record = entryLocked.record;
    entryUnlocked.record.status = PERM_ACTIVE_IN_BACKGROUND;
    entryUnlocked.record.lockScreenStatus = PERM_ACTIVE_IN_UNLOCKED;
    entryUnlocked.record.type = PermissionUsedType::PICKER_TYPE;
    entryUnlocked.needWriteToDb = true;
    entryUnlocked.taskPosted = true;

    PermissionRecordCache entryDiffOpCode;
    entryDiffOpCode.record = entryLocked.record;
    entryDiffOpCode.record.opCode = Constant::OP_MICROPHONE;
    entryDiffOpCode.needWriteToDb = true;
    entryDiffOpCode.taskPosted = true;

    PermissionRecordCache entryOldTimestamp;
    entryOldTimestamp.record = entryLocked.record;
    entryOldTimestamp.record.timestamp = 1;
    entryOldTimestamp.needWriteToDb = true;
    entryOldTimestamp.taskPosted = true;

    cache.push_back(entryLocked);
    cache.push_back(entryUnlocked);
    cache.push_back(entryDiffOpCode);
    cache.push_back(entryOldTimestamp);

    std::set<int32_t> allOpCodes;
    std::set<int32_t> cameraOnly = {Constant::OP_CAMERA};
    PermissionUsedRequest request;
    request.tokenId = 0;
    request.beginTimeMillis = 0;
    request.endTimeMillis = 0;

    request.flag = FLAG_PERMISSION_USAGE_SUMMARY_IN_SCREEN_LOCKED;
    std::vector<PermissionRecord> result;
    PermissionRecordManager::GetInstance().GetMergedRecordsFromCache(request, allOpCodes, result);
    EXPECT_EQ(2, static_cast<int32_t>(result.size()));

    request.flag = FLAG_PERMISSION_USAGE_SUMMARY_IN_SCREEN_UNLOCKED;
    result.clear();
    PermissionRecordManager::GetInstance().GetMergedRecordsFromCache(request, allOpCodes, result);
    EXPECT_EQ(1, static_cast<int32_t>(result.size()));

    request.flag = FLAG_PERMISSION_USAGE_SUMMARY_IN_APP_BACKGROUND;
    result.clear();
    PermissionRecordManager::GetInstance().GetMergedRecordsFromCache(request, allOpCodes, result);
    EXPECT_EQ(1, static_cast<int32_t>(result.size()));

    request.flag = FLAG_PERMISSION_USAGE_SUMMARY_IN_APP_FOREGROUND;
    result.clear();
    PermissionRecordManager::GetInstance().GetMergedRecordsFromCache(request, allOpCodes, result);
    EXPECT_EQ(2, static_cast<int32_t>(result.size()));

    request.flag = FLAG_PERMISSION_SECURITY_ACCESS_DETAIL;
    result.clear();
    PermissionRecordManager::GetInstance().GetMergedRecordsFromCache(request, allOpCodes, result);
    EXPECT_EQ(1, static_cast<int32_t>(result.size()));

    request.flag = FLAG_PERMISSION_USAGE_SUMMARY;
    result.clear();
    PermissionRecordManager::GetInstance().GetMergedRecordsFromCache(request, allOpCodes, result);
    EXPECT_EQ(3, static_cast<int32_t>(result.size()));

    request.flag = FLAG_PERMISSION_USAGE_SUMMARY;
    result.clear();
    PermissionRecordManager::GetInstance().GetMergedRecordsFromCache(request, cameraOnly, result);
    EXPECT_EQ(2, static_cast<int32_t>(result.size()));

    request.flag = FLAG_PERMISSION_USAGE_SUMMARY;
    request.beginTimeMillis = now - 1000;
    request.endTimeMillis = now + 1000;
    result.clear();
    PermissionRecordManager::GetInstance().GetMergedRecordsFromCache(request, allOpCodes, result);
    EXPECT_EQ(3, static_cast<int32_t>(result.size()));

    cache.clear();
}

/*
 * @tc.name: SetMutePolicyTest001
 * @tc.desc:
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, SetMutePolicyTest001, TestSize.Level0)
{
    uint32_t tokenID = PrivacyTestCommon::GetNativeTokenIdFromProcess("edm");
    PermissionRecordManager::GetInstance().SetMutePolicy(PolicyType::EDM, CallerType::MICROPHONE, true, tokenID);
    PermissionRecordManager::GetInstance().SetMutePolicy(PolicyType::PRIVACY, CallerType::MICROPHONE, true,
        RANDOM_TOKENID);
    EXPECT_EQ(RET_SUCCESS,
        PermissionRecordManager::GetInstance().SetMutePolicy(PolicyType::EDM, CallerType::MICROPHONE, true, tokenID));

    PermissionRecordManager::GetInstance().SetMutePolicy(PolicyType::EDM, CallerType::MICROPHONE, true, tokenID);
    PermissionRecordManager::GetInstance().SetMutePolicy(PolicyType::PRIVACY, CallerType::MICROPHONE, true,
        RANDOM_TOKENID);
    EXPECT_EQ(ERR_PRIVACY_POLICY_CHECK_FAILED,
        PermissionRecordManager::GetInstance().SetMutePolicy(PolicyType::EDM, CallerType::MICROPHONE, false, tokenID));
}

/*
 * @tc.name: SetMutePolicyTest002
 * @tc.desc:
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, SetMutePolicyTest002, TestSize.Level0)
{
    uint32_t tokenID = PrivacyTestCommon::GetNativeTokenIdFromProcess("edm");
    PermissionRecordManager::GetInstance().SetMutePolicy(PolicyType::EDM, CallerType::MICROPHONE, false, tokenID);
    PermissionRecordManager::GetInstance().SetMutePolicy(PolicyType::PRIVACY, CallerType::MICROPHONE, true,
        RANDOM_TOKENID);
    EXPECT_EQ(RET_SUCCESS,
        PermissionRecordManager::GetInstance().SetMutePolicy(PolicyType::EDM, CallerType::MICROPHONE, true, tokenID));

    PermissionRecordManager::GetInstance().SetMutePolicy(PolicyType::EDM, CallerType::MICROPHONE, false, tokenID);
    PermissionRecordManager::GetInstance().SetMutePolicy(PolicyType::PRIVACY, CallerType::MICROPHONE, true,
        RANDOM_TOKENID);
    EXPECT_EQ(ERR_PRIVACY_POLICY_CHECK_FAILED,
        PermissionRecordManager::GetInstance().SetMutePolicy(PolicyType::EDM, CallerType::MICROPHONE, false, tokenID));
}

/*
 * @tc.name: SetMutePolicyTest003
 * @tc.desc:
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, SetMutePolicyTest003, TestSize.Level0)
{
    uint32_t tokenID = PrivacyTestCommon::GetNativeTokenIdFromProcess("edm");
    PermissionRecordManager::GetInstance().SetMutePolicy(PolicyType::EDM, CallerType::MICROPHONE, false, tokenID);
    PermissionRecordManager::GetInstance().SetMutePolicy(PolicyType::PRIVACY, CallerType::MICROPHONE, false,
        RANDOM_TOKENID);
    EXPECT_EQ(RET_SUCCESS,
        PermissionRecordManager::GetInstance().SetMutePolicy(PolicyType::EDM, CallerType::MICROPHONE, true, tokenID));

    PermissionRecordManager::GetInstance().SetMutePolicy(PolicyType::EDM, CallerType::MICROPHONE, false, tokenID);
    PermissionRecordManager::GetInstance().SetMutePolicy(PolicyType::PRIVACY, CallerType::MICROPHONE, false,
        RANDOM_TOKENID);
    EXPECT_EQ(RET_SUCCESS,
        PermissionRecordManager::GetInstance().SetMutePolicy(PolicyType::EDM, CallerType::MICROPHONE, false, tokenID));
}

/*
 * @tc.name: SetMutePolicyTest004
 * @tc.desc:
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, SetMutePolicyTest004, TestSize.Level0)
{
    uint32_t tokenID = PrivacyTestCommon::GetNativeTokenIdFromProcess("edm");
    PermissionRecordManager::GetInstance().SetMutePolicy(PolicyType::EDM, CallerType::MICROPHONE, true, tokenID);
    PermissionRecordManager::GetInstance().SetMutePolicy(PolicyType::PRIVACY, CallerType::MICROPHONE, true,
        RANDOM_TOKENID);
    EXPECT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().SetMutePolicy(
        PolicyType::PRIVACY, CallerType::MICROPHONE, true, RANDOM_TOKENID));

    PermissionRecordManager::GetInstance().SetMutePolicy(PolicyType::EDM, CallerType::MICROPHONE, true, tokenID);
    PermissionRecordManager::GetInstance().SetMutePolicy(PolicyType::PRIVACY, CallerType::MICROPHONE, true,
        RANDOM_TOKENID);
    EXPECT_EQ(ERR_EDM_POLICY_CHECK_FAILED,
        PermissionRecordManager::GetInstance().SetMutePolicy(PolicyType::PRIVACY, CallerType::MICROPHONE, false,
        RANDOM_TOKENID));
}

/*
 * @tc.name: SetMutePolicyTest005
 * @tc.desc:
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, SetMutePolicyTest005, TestSize.Level0)
{
    uint32_t tokenID = PrivacyTestCommon::GetNativeTokenIdFromProcess("edm");
    PermissionRecordManager::GetInstance().SetMutePolicy(PolicyType::EDM, CallerType::MICROPHONE, false, tokenID);
    PermissionRecordManager::GetInstance().SetMutePolicy(PolicyType::PRIVACY, CallerType::MICROPHONE, true,
        RANDOM_TOKENID);
    EXPECT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().SetMutePolicy(
        PolicyType::PRIVACY, CallerType::MICROPHONE, true, RANDOM_TOKENID));

    PermissionRecordManager::GetInstance().SetMutePolicy(PolicyType::EDM, CallerType::MICROPHONE, false, tokenID);
    PermissionRecordManager::GetInstance().SetMutePolicy(PolicyType::PRIVACY, CallerType::MICROPHONE, true,
        RANDOM_TOKENID);
    EXPECT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().SetMutePolicy(
        PolicyType::PRIVACY, CallerType::MICROPHONE, false, RANDOM_TOKENID));
}

/*
 * @tc.name: SetMutePolicyTest006
 * @tc.desc:
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, SetMutePolicyTest006, TestSize.Level0)
{
    uint32_t tokenID = PrivacyTestCommon::GetNativeTokenIdFromProcess("edm");
    PermissionRecordManager::GetInstance().SetMutePolicy(PolicyType::EDM, CallerType::MICROPHONE, false, tokenID);
    PermissionRecordManager::GetInstance().SetMutePolicy(PolicyType::PRIVACY, CallerType::MICROPHONE, false,
        RANDOM_TOKENID);
    EXPECT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().SetMutePolicy(
        PolicyType::PRIVACY, CallerType::MICROPHONE, true, RANDOM_TOKENID));

    PermissionRecordManager::GetInstance().SetMutePolicy(PolicyType::EDM, CallerType::MICROPHONE, false, tokenID);
    PermissionRecordManager::GetInstance().SetMutePolicy(PolicyType::PRIVACY, CallerType::MICROPHONE, false,
        RANDOM_TOKENID);
    EXPECT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().SetMutePolicy(
        PolicyType::PRIVACY, CallerType::MICROPHONE, false, RANDOM_TOKENID));
}

/*
 * @tc.name: SetMutePolicyTest007
 * @tc.desc:
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, SetMutePolicyTest007, TestSize.Level0)
{
    uint32_t tokenID = PrivacyTestCommon::GetNativeTokenIdFromProcess("edm");
    PermissionRecordManager::GetInstance().SetMutePolicy(PolicyType::EDM, CallerType::MICROPHONE, true, tokenID);
    PermissionRecordManager::GetInstance().SetMutePolicy(PolicyType::PRIVACY, CallerType::MICROPHONE, true,
        RANDOM_TOKENID);
    EXPECT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().SetMutePolicy(
        PolicyType::TEMPORARY, CallerType::MICROPHONE, true, RANDOM_TOKENID));

    PermissionRecordManager::GetInstance().SetMutePolicy(PolicyType::EDM, CallerType::MICROPHONE, true, tokenID);
    PermissionRecordManager::GetInstance().SetMutePolicy(PolicyType::PRIVACY, CallerType::MICROPHONE, true,
        RANDOM_TOKENID);
    EXPECT_EQ(ERR_EDM_POLICY_CHECK_FAILED, PermissionRecordManager::GetInstance().SetMutePolicy(
        PolicyType::TEMPORARY, CallerType::MICROPHONE, false, RANDOM_TOKENID));
}

#ifndef APP_SECURITY_PRIVACY_SERVICE
/*
 * @tc.name: SetMutePolicyTest008
 * @tc.desc:
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, SetMutePolicyTest008, TestSize.Level0)
{
    uint32_t tokenID = PrivacyTestCommon::GetNativeTokenIdFromProcess("edm");
    PermissionRecordManager::GetInstance().SetMutePolicy(PolicyType::EDM, CallerType::MICROPHONE, false, tokenID);
    PermissionRecordManager::GetInstance().SetMutePolicy(PolicyType::PRIVACY, CallerType::MICROPHONE, true,
        RANDOM_TOKENID);
    EXPECT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().SetMutePolicy(
        PolicyType::TEMPORARY, CallerType::MICROPHONE, true, RANDOM_TOKENID));

    PermissionRecordManager::GetInstance().SetMutePolicy(PolicyType::EDM, CallerType::MICROPHONE, false, tokenID);
    PermissionRecordManager::GetInstance().SetMutePolicy(PolicyType::PRIVACY, CallerType::MICROPHONE, true,
        RANDOM_TOKENID);
    EXPECT_EQ(ERR_PRIVACY_POLICY_CHECK_FAILED, PermissionRecordManager::GetInstance().SetMutePolicy(
        PolicyType::TEMPORARY, CallerType::MICROPHONE, false, RANDOM_TOKENID));
}
#endif

/*
 * @tc.name: SetMutePolicyTest009
 * @tc.desc:
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, SetMutePolicyTest009, TestSize.Level0)
{
    uint32_t tokenID = PrivacyTestCommon::GetNativeTokenIdFromProcess("edm");
    PermissionRecordManager::GetInstance().SetMutePolicy(PolicyType::EDM, CallerType::MICROPHONE, false, tokenID);
    PermissionRecordManager::GetInstance().SetMutePolicy(PolicyType::PRIVACY, CallerType::MICROPHONE, false,
        RANDOM_TOKENID);
    EXPECT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().SetMutePolicy(
        PolicyType::TEMPORARY, CallerType::MICROPHONE, true, RANDOM_TOKENID));

    PermissionRecordManager::GetInstance().SetMutePolicy(PolicyType::EDM, CallerType::MICROPHONE, false, tokenID);
    PermissionRecordManager::GetInstance().SetMutePolicy(PolicyType::PRIVACY, CallerType::MICROPHONE, false,
        RANDOM_TOKENID);
    EXPECT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().SetMutePolicy(
        PolicyType::TEMPORARY, CallerType::MICROPHONE, false, RANDOM_TOKENID));
}

class DiedProxyMaker {
public:
    DiedProxyMaker()
    {
        handler_ = std::make_shared<ProxyDeathHandler>();
    }

    void AddRecipient(int callerPid)
    {
        std::shared_ptr<ProxyDeathParam> param = std::make_shared<PrivacyManagerProxyDeathParam>(callerPid);
        auto anonyStub = sptr<ProxyDeathCallBackStub>::MakeSptr();
        handler_->AddProxyStub(anonyStub, param);
    }

    void TestDie(int32_t callerPid)
    {
        auto map = handler_->proxyStubAndRecipientMap_;
        auto param = reinterpret_cast<ProxyDeathParam*>(new (std::nothrow) PrivacyManagerProxyDeathParam(callerPid));
        for (auto iter = map.begin(); iter != map.end(); ++iter) {
            if (iter->second.second->IsEqual(param)) {
                iter->second.first->OnRemoteDied(iter->first);
            }
        }
    }

    std::shared_ptr<ProxyDeathHandler> handler_ = nullptr;
};

/*
 * @tc.name: PermissionRecordManagerTest
 * @tc.desc: ProxyDeathTest test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, ProxyDeathTest001, TestSize.Level0)
{
    DiedProxyMaker init;
    init.AddRecipient(CALLER_PID);
    init.TestDie(CALLER_PID);
    ASSERT_EQ(0, PermissionRecordManager::GetInstance().startRecordList_.size());

    AccessTokenIDEx tokenIdEx = PrivacyTestCommon::GetHapTokenIdFromBundle(g_InfoParms1.userID, g_InfoParms1.bundleName,
        g_InfoParms1.instIndex);
    AccessTokenID tokenId1 = tokenIdEx.tokenIdExStruct.tokenID;
    ASSERT_NE(INVALID_TOKENID, tokenId1);
    std::string permissionName = "ohos.permission.CAMERA";
    ASSERT_EQ(RET_SUCCESS,
        PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(tokenId1, TEST_PID_1, permissionName), CALLER_PID));

    tokenIdEx = PrivacyTestCommon::GetHapTokenIdFromBundle(g_InfoParms1.userID, g_InfoParms1.bundleName,
        g_InfoParms1.instIndex);
    AccessTokenID tokenId2 = tokenIdEx.tokenIdExStruct.tokenID;
    ASSERT_NE(INVALID_TOKENID, tokenId2);
    ASSERT_EQ(RET_SUCCESS,
        PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(tokenId2, TEST_PID_2, permissionName), CALLER_PID));
    ASSERT_EQ(2, PermissionRecordManager::GetInstance().startRecordList_.size());

    DiedProxyMaker maker;
    maker.AddRecipient(CALLER_PID);
    maker.TestDie(CALLER_PID);
    ASSERT_EQ(0, PermissionRecordManager::GetInstance().startRecordList_.size());
}

/*
 * @tc.name: PermissionRecordManagerTest
 * @tc.desc: ProxyDeathTest test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, ProxyDeathTest002, TestSize.Level0)
{
    DiedProxyMaker init;
    init.AddRecipient(CALLER_PID);
    init.TestDie(CALLER_PID);
    AccessTokenIDEx tokenIdEx = PrivacyTestCommon::GetHapTokenIdFromBundle(g_InfoParms1.userID, g_InfoParms1.bundleName,
        g_InfoParms1.instIndex);
    AccessTokenID tokenId1 = tokenIdEx.tokenIdExStruct.tokenID;
    ASSERT_NE(INVALID_TOKENID, tokenId1);
    std::string permissionName = "ohos.permission.CAMERA";
    ASSERT_EQ(RET_SUCCESS,
        PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(tokenId1, TEST_PID_1, permissionName), CALLER_PID));

    tokenIdEx = PrivacyTestCommon::GetHapTokenIdFromBundle(g_InfoParms1.userID, g_InfoParms1.bundleName,
        g_InfoParms1.instIndex);
    AccessTokenID tokenId2 = tokenIdEx.tokenIdExStruct.tokenID;
    ASSERT_NE(INVALID_TOKENID, tokenId2);
    ASSERT_EQ(RET_SUCCESS,
        PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(tokenId2, TEST_PID_2, permissionName), CALLER_PID2));
    ASSERT_EQ(2, PermissionRecordManager::GetInstance().startRecordList_.size());

    DiedProxyMaker maker;
    maker.AddRecipient(CALLER_PID);
    maker.TestDie(CALLER_PID);
    ASSERT_EQ(1, PermissionRecordManager::GetInstance().startRecordList_.size());

    ASSERT_EQ(RET_SUCCESS,
        PermissionRecordManager::GetInstance().StopUsingPermission(tokenId2, TEST_PID_2, permissionName, CALLER_PID2));
}

/*
 * @tc.name: HasCallerInStartList001
 * @tc.desc: HasCallerInStartList test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, HasCallerInStartList001, TestSize.Level0)
{
    DiedProxyMaker init;
    init.AddRecipient(CALLER_PID);
    init.TestDie(CALLER_PID);
    AccessTokenIDEx tokenIdEx = PrivacyTestCommon::GetHapTokenIdFromBundle(g_InfoParms1.userID, g_InfoParms1.bundleName,
        g_InfoParms1.instIndex);
    AccessTokenID tokenId1 = tokenIdEx.tokenIdExStruct.tokenID;
    ASSERT_NE(INVALID_TOKENID, tokenId1);
    std::string permissionName = "ohos.permission.CAMERA";
    ASSERT_EQ(RET_SUCCESS,
        PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(tokenId1, TEST_PID_1, permissionName), CALLER_PID));
    ASSERT_TRUE(PermissionRecordManager::GetInstance().HasCallerInStartList(CALLER_PID));
    ASSERT_FALSE(PermissionRecordManager::GetInstance().HasCallerInStartList(CALLER_PID2));
    ASSERT_EQ(RET_SUCCESS,
        PermissionRecordManager::GetInstance().StopUsingPermission(tokenId1, TEST_PID_1, permissionName, CALLER_PID));
    ASSERT_FALSE(PermissionRecordManager::GetInstance().HasCallerInStartList(CALLER_PID));
}

#ifdef PRIVACY_BUNDLE_START_STOP_ENABLE
/*
 * @tc.name: StartUsingPermissionBundle001
 * @tc.desc: StartUsingPermission bundle function test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, StartUsingPermissionBundle001, TestSize.Level0)
{
    const std::string bundleName = g_InfoParms1.bundleName;
    const std::string permissionName = "ohos.permission.CAMERA";

    auto& manager = PermissionRecordManager::GetInstance();
    manager.bundleStartRecordMap_.clear();

    ASSERT_EQ(RET_SUCCESS, manager.StartUsingPermission(bundleName, permissionName, CALLER_PID));
    ASSERT_EQ(1, manager.bundleStartRecordMap_.size());
    ASSERT_TRUE(manager.HasCallerInStartList(CALLER_PID));

    ASSERT_EQ(PrivacyError::ERR_PERMISSION_ALREADY_START_USING,
        manager.StartUsingPermission(bundleName, permissionName, CALLER_PID));
    ASSERT_EQ(1, manager.bundleStartRecordMap_[bundleName].size());

    ASSERT_EQ(RET_SUCCESS, manager.StopUsingPermission(bundleName, permissionName, CALLER_PID));
    ASSERT_TRUE(manager.bundleStartRecordMap_.empty());
    ASSERT_FALSE(manager.HasCallerInStartList(CALLER_PID));
}

/*
 * @tc.name: StartUsingPermissionBundle002
 * @tc.desc: StartUsingPermission bundle validates bundle and permission parameters
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, StartUsingPermissionBundle002, TestSize.Level0)
{
    auto& manager = PermissionRecordManager::GetInstance();
    manager.bundleStartRecordMap_.clear();

    ASSERT_EQ(PrivacyError::ERR_PARAM_INVALID, manager.StartUsingPermission("", "ohos.permission.CAMERA", CALLER_PID));
    ASSERT_EQ(PrivacyError::ERR_PARAM_INVALID, manager.StartUsingPermission(g_InfoParms1.bundleName, "", CALLER_PID));
    ASSERT_TRUE(manager.bundleStartRecordMap_.empty());
}

/*
 * @tc.name: StartUsingPermissionBundle003
 * @tc.desc: StartUsingPermission bundle returns ERR_PERMISSION_NOT_EXIST for unsupported permission
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, StartUsingPermissionBundle003, TestSize.Level0)
{
    auto& manager = PermissionRecordManager::GetInstance();
    manager.bundleStartRecordMap_.clear();

    ASSERT_EQ(PrivacyError::ERR_PERMISSION_NOT_EXIST,
        manager.StartUsingPermission(g_InfoParms1.bundleName, "ohos.permission.TEST", CALLER_PID));
    ASSERT_TRUE(manager.bundleStartRecordMap_.empty());
}

/*
 * @tc.name: StartUsingPermissionBundle004
 * @tc.desc: StartUsingPermission bundle returns EDM policy error when camera is muted by EDM policy
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, StartUsingPermissionBundle004, TestSize.Level0)
{
    auto& manager = PermissionRecordManager::GetInstance();
    manager.bundleStartRecordMap_.clear();

    char value[VALUE_MAX_LEN] = {0};
    GetParameter(EDM_CAMERA_MUTE_KEY, "", value, VALUE_MAX_LEN - 1);
    std::string muteState(value);

    ASSERT_EQ(0, SetParameter(EDM_CAMERA_MUTE_KEY, "true"));
    ASSERT_EQ(PrivacyError::ERR_EDM_POLICY_CHECK_FAILED,
        manager.StartUsingPermission(g_InfoParms1.bundleName, "ohos.permission.CAMERA", CALLER_PID));
    ASSERT_TRUE(manager.bundleStartRecordMap_.empty());

    ASSERT_EQ(0, SetParameter(EDM_CAMERA_MUTE_KEY, muteState.c_str()));
}

/*
 * @tc.name: StartUsingPermissionBundle005
 * @tc.desc: StartUsingPermission bundle appends a new record when the bundle bucket already exists
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, StartUsingPermissionBundle005, TestSize.Level0)
{
    auto& manager = PermissionRecordManager::GetInstance();
    manager.bundleStartRecordMap_.clear();

    ASSERT_EQ(RET_SUCCESS, manager.StartUsingPermission(g_InfoParms1.bundleName, "ohos.permission.CAMERA", CALLER_PID));
    ASSERT_EQ(1, manager.bundleStartRecordMap_.size());
    ASSERT_EQ(1, manager.bundleStartRecordMap_[g_InfoParms1.bundleName].size());

    ASSERT_EQ(RET_SUCCESS,
        manager.StartUsingPermission(g_InfoParms1.bundleName, "ohos.permission.CAMERA", CALLER_PID2));
    ASSERT_EQ(1, manager.bundleStartRecordMap_.size());
    ASSERT_EQ(2, manager.bundleStartRecordMap_[g_InfoParms1.bundleName].size());
    ASSERT_TRUE(manager.HasCallerInStartList(CALLER_PID));
    ASSERT_TRUE(manager.HasCallerInStartList(CALLER_PID2));

    ASSERT_EQ(RET_SUCCESS, manager.StopUsingPermission(g_InfoParms1.bundleName, "ohos.permission.CAMERA", CALLER_PID));
    ASSERT_EQ(RET_SUCCESS, manager.StopUsingPermission(g_InfoParms1.bundleName, "ohos.permission.CAMERA", CALLER_PID2));
    ASSERT_TRUE(manager.bundleStartRecordMap_.empty());
}

/*
 * @tc.name: StopUsingPermissionBundle001
 * @tc.desc: StopUsingPermission bundle returns ERR_PERMISSION_NOT_START_USING when bundle was never started
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, StopUsingPermissionBundle001, TestSize.Level0)
{
    auto& manager = PermissionRecordManager::GetInstance();
    manager.bundleStartRecordMap_.clear();

    ASSERT_EQ(PrivacyError::ERR_PERMISSION_NOT_START_USING,
        manager.StopUsingPermission(g_InfoParms1.bundleName, "ohos.permission.CAMERA", CALLER_PID));
    ASSERT_TRUE(manager.bundleStartRecordMap_.empty());
}

/*
 * @tc.name: StopUsingPermissionBundle002
 * @tc.desc: StopUsingPermission bundle validates bundle and permission parameters
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, StopUsingPermissionBundle002, TestSize.Level0)
{
    auto& manager = PermissionRecordManager::GetInstance();
    manager.bundleStartRecordMap_.clear();

    ASSERT_EQ(PrivacyError::ERR_PARAM_INVALID, manager.StopUsingPermission("", "ohos.permission.CAMERA", CALLER_PID));
    ASSERT_EQ(PrivacyError::ERR_PARAM_INVALID, manager.StopUsingPermission(g_InfoParms1.bundleName, "", CALLER_PID));
    ASSERT_TRUE(manager.bundleStartRecordMap_.empty());
}

/*
 * @tc.name: StopUsingPermissionBundle003
 * @tc.desc: StopUsingPermission bundle returns ERR_PERMISSION_NOT_EXIST for unsupported permission
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, StopUsingPermissionBundle003, TestSize.Level0)
{
    auto& manager = PermissionRecordManager::GetInstance();
    manager.bundleStartRecordMap_.clear();

    ASSERT_EQ(PrivacyError::ERR_PERMISSION_NOT_EXIST,
        manager.StopUsingPermission(g_InfoParms1.bundleName, "ohos.permission.TEST", CALLER_PID));
    ASSERT_TRUE(manager.bundleStartRecordMap_.empty());
}

/*
 * @tc.name: StopUsingPermissionBundle004
 * @tc.desc: StopUsingPermission bundle keeps record when permission does not match
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, StopUsingPermissionBundle004, TestSize.Level0)
{
    const std::string bundleName = g_InfoParms1.bundleName;
    auto& manager = PermissionRecordManager::GetInstance();
    manager.bundleStartRecordMap_.clear();

    ASSERT_EQ(RET_SUCCESS, manager.StartUsingPermission(bundleName, "ohos.permission.CAMERA", CALLER_PID));
    ASSERT_EQ(PrivacyError::ERR_PERMISSION_NOT_START_USING,
        manager.StopUsingPermission(bundleName, "ohos.permission.MICROPHONE", CALLER_PID));
    ASSERT_EQ(1, manager.bundleStartRecordMap_.size());
    ASSERT_EQ(1, manager.bundleStartRecordMap_[bundleName].size());
    ASSERT_TRUE(manager.HasCallerInStartList(CALLER_PID));

    ASSERT_EQ(RET_SUCCESS, manager.StopUsingPermission(bundleName, "ohos.permission.CAMERA", CALLER_PID));
    ASSERT_TRUE(manager.bundleStartRecordMap_.empty());
    ASSERT_FALSE(manager.HasCallerInStartList(CALLER_PID));
}

/*
 * @tc.name: StopUsingPermissionBundle005
 * @tc.desc: StopUsingPermission bundle retains other caller records in the same bundle bucket
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, StopUsingPermissionBundle005, TestSize.Level0)
{
    const std::string bundleName = g_InfoParms1.bundleName;
    const std::string permissionName = "ohos.permission.CAMERA";
    auto& manager = PermissionRecordManager::GetInstance();
    manager.bundleStartRecordMap_.clear();

    ASSERT_EQ(RET_SUCCESS, manager.StartUsingPermission(bundleName, permissionName, CALLER_PID));
    ASSERT_EQ(RET_SUCCESS, manager.StartUsingPermission(bundleName, permissionName, CALLER_PID2));
    ASSERT_EQ(2, manager.bundleStartRecordMap_[bundleName].size());
    ASSERT_TRUE(manager.HasCallerInStartList(CALLER_PID));
    ASSERT_TRUE(manager.HasCallerInStartList(CALLER_PID2));

    ASSERT_EQ(RET_SUCCESS, manager.StopUsingPermission(bundleName, permissionName, CALLER_PID));
    ASSERT_EQ(1, manager.bundleStartRecordMap_.size());
    ASSERT_EQ(1, manager.bundleStartRecordMap_[bundleName].size());
    ASSERT_FALSE(manager.HasCallerInStartList(CALLER_PID));
    ASSERT_TRUE(manager.HasCallerInStartList(CALLER_PID2));

    ASSERT_EQ(RET_SUCCESS, manager.StopUsingPermission(bundleName, permissionName, CALLER_PID2));
    ASSERT_TRUE(manager.bundleStartRecordMap_.empty());
    ASSERT_FALSE(manager.HasCallerInStartList(CALLER_PID2));
}

/*
 * @tc.name: CallerPidCleanup001
 * @tc.desc: RemoveRecordFromStartListByCallerPid clears bundle records for the specified caller only
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, CallerPidCleanup001, TestSize.Level0)
{
    const std::string permissionName = "ohos.permission.CAMERA";
    auto& manager = PermissionRecordManager::GetInstance();
    manager.bundleStartRecordMap_.clear();

    ASSERT_EQ(RET_SUCCESS, manager.StartUsingPermission(g_InfoParms1.bundleName, permissionName, CALLER_PID));
    ASSERT_EQ(RET_SUCCESS, manager.StartUsingPermission(g_InfoParms1.bundleName, permissionName, CALLER_PID2));
    ASSERT_EQ(RET_SUCCESS, manager.StartUsingPermission("ohos.privacy_test.bundleB", permissionName, CALLER_PID));
    ASSERT_TRUE(manager.HasCallerInStartList(CALLER_PID));
    ASSERT_TRUE(manager.HasCallerInStartList(CALLER_PID2));

    manager.RemoveRecordFromStartListByCallerPid(CALLER_PID);
    ASSERT_FALSE(manager.HasCallerInStartList(CALLER_PID));
    ASSERT_TRUE(manager.HasCallerInStartList(CALLER_PID2));
    ASSERT_EQ(1, manager.bundleStartRecordMap_.size());
    ASSERT_EQ(1, manager.bundleStartRecordMap_[g_InfoParms1.bundleName].size());

    ASSERT_EQ(RET_SUCCESS, manager.StopUsingPermission(g_InfoParms1.bundleName, permissionName, CALLER_PID2));
    ASSERT_TRUE(manager.bundleStartRecordMap_.empty());
}
#endif

/*
 * @tc.name: AddPermissionUsedRecordTest001
 * @tc.desc: AddPermissionUsedRecord function test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, AddPermissionUsedRecordTest001, TestSize.Level0)
{
    AccessTokenIDEx tokenIdEx = PrivacyTestCommon::GetHapTokenIdFromBundle(g_InfoParms1.userID, g_InfoParms1.bundleName,
        g_InfoParms1.instIndex);
    AccessTokenID tokenId = tokenIdEx.tokenIdExStruct.tokenID;
    ASSERT_NE(INVALID_TOKENID, tokenId);
    
    AddPermParamInfo info;
    info.tokenId = tokenId;
    info.permissionName = "ohos.permission.CAMERA";
    info.successCount = 0;
    info.failCount = 1;
    info.type = NORMAL_TYPE;
    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().AddPermissionUsedRecord(info));

    info.tokenId = RANDOM_TOKENID;
    ASSERT_NE(RET_SUCCESS, PermissionRecordManager::GetInstance().AddPermissionUsedRecord(info));
}

/*
 * @tc.name: AddPermissionUsedRecordTest002
 * @tc.desc: AddPermissionUsedRecord then query; async write uses snapshot-first
 *           (cache snapshot merged with DB), so record is always visible
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, AddPermissionUsedRecordTest002, TestSize.Level0)
{
    AccessTokenIDEx tokenIdEx = PrivacyTestCommon::AllocTestHapToken(g_InfoParms3, g_PolicyPrams3);
    AccessTokenID tokenId = tokenIdEx.tokenIdExStruct.tokenID;
    ASSERT_NE(INVALID_TOKENID, tokenId);

    AddPermParamInfo info;
    info.tokenId = tokenId;
    info.permissionName = "ohos.permission.CAMERA";
    info.successCount = 1;
    info.failCount = 0;
    info.type = NORMAL_TYPE;
    EXPECT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().AddPermissionUsedRecord(info));

    std::vector<std::string> permissionList;
    permissionList.push_back("ohos.permission.CAMERA");
    PermissionUsedRequest request;
    request.tokenId = tokenId;
    request.isRemote = false;
    request.deviceId = "";
    request.bundleName = g_InfoParms3.bundleName;
    request.permissionList = permissionList;
    request.beginTimeMillis = 0;
    request.endTimeMillis = 0;
    request.flag = FLAG_PERMISSION_USAGE_SUMMARY;

    PermissionUsedResult result;
    EXPECT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().GetPermissionUsedRecords(request, result));
    // async write: record in cache (needWriteToDb=true), snapshot-first query
    // merges cache + DB, so record is always visible even before DB flush
    EXPECT_EQ(1, result.bundleRecords.size());

    EXPECT_EQ(RET_SUCCESS, PrivacyTestCommon::DeleteTestHapToken(tokenId));
}

/*
 * @tc.name: AddPermissionUsedRecordTest003
 * @tc.desc: PermissionRecordManager::AddPermissionUsedRecord function test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, AddPermissionUsedRecordTest003, TestSize.Level0)
{
    AccessTokenIDEx tokenIdEx = PrivacyTestCommon::AllocTestHapToken(g_InfoParms4, g_PolicyPrams4);
    AccessTokenID tokenId = tokenIdEx.tokenIdExStruct.tokenID;
    ASSERT_NE(INVALID_TOKENID, tokenId);

    {
        MockNativeToken mock("edm");
        std::vector<std::string> permList = {"ohos.permission.CAMERA"};
        EXPECT_EQ(RET_SUCCESS, AccessTokenKit::SetPermissionStatusWithPolicy(
            tokenId, permList, PERMISSION_GRANTED, PERMISSION_FIXED_BY_ADMIN_POLICY));
        uint32_t flag = 0;
        EXPECT_EQ(RET_SUCCESS, AccessTokenKit::GetPermissionFlag(tokenId, "ohos.permission.CAMERA", flag));
        EXPECT_EQ(PERMISSION_FIXED_BY_ADMIN_POLICY, flag);
    }

    AddPermParamInfo info;
    info.tokenId = tokenId;
    info.permissionName = "ohos.permission.CAMERA";
    info.successCount = 1;
    info.failCount = 0;
    info.type = NORMAL_TYPE;
    EXPECT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().AddPermissionUsedRecord(info));

    std::vector<std::string> permissionList;
    permissionList.push_back("ohos.permission.CAMERA");
    PermissionUsedRequest request;
    request.tokenId = tokenId;
    request.isRemote = false;
    request.deviceId = "";
    request.bundleName = g_InfoParms4.bundleName;
    request.permissionList = permissionList;
    request.beginTimeMillis = 0;
    request.endTimeMillis = 0;
    request.flag = FLAG_PERMISSION_USAGE_SUMMARY;

    PermissionUsedResult result;
    EXPECT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().GetPermissionUsedRecords(request, result));
    EXPECT_EQ(0, result.bundleRecords.size());

    EXPECT_EQ(RET_SUCCESS, PrivacyTestCommon::DeleteTestHapToken(tokenId));
}

/*
 * @tc.name: AddPermissionUsedRecordTest004
 * @tc.desc: Verify AddPermissionUsedRecord triggers PERM_ADD callback when extra is not empty.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, AddPermissionUsedRecordTest004, TestSize.Level0)
{
    PermissionStateFull testState = {
        .permissionName = "ohos.permission.READ_IMAGEVIDEO",
        .isGeneral = true,
        .resDeviceID = {"local"},
        .grantStatus = {PermissionState::PERMISSION_GRANTED},
        .grantFlags = {1}
    };
    HapInfoParams infoParms = g_InfoParms1;
    HapPolicyParams policyPrams = g_PolicyPrams1;
    infoParms.bundleName = "ohos.privacy_test.bundle_perm_add_media";
    policyPrams.permStateList.emplace_back(testState);

    AccessTokenIDEx tokenIdEx = PrivacyTestCommon::AllocTestHapToken(infoParms, policyPrams);
    AccessTokenID tokenId = tokenIdEx.tokenIdExStruct.tokenID;
    ASSERT_NE(INVALID_TOKENID, tokenId);

    std::vector<std::string> permList = {"ohos.permission.READ_IMAGEVIDEO"};
    sptr<PermActiveStatusChangeCallback> callback = new (std::nothrow) PermActiveStatusChangeCallback();
    ASSERT_NE(nullptr, callback);
    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().RegisterPermActiveStatusCallback(
        GetSelfTokenID(), permList, callback->AsObject(), static_cast<int32_t>(CallbackRegisterType::TOKEN_ONLY)));

    AddPermParamInfo info;
    info.tokenId = tokenId;
    info.permissionName = "ohos.permission.READ_IMAGEVIDEO";
    info.successCount = 1;
    info.failCount = 0;
    info.type = PICKER_TYPE;
    info.extra = "perm_add_extra";

    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().AddPermissionUsedRecord(info));
    usleep(500000); // 500000us = 0.5s
    EXPECT_EQ(PERM_ADD, callback->type_);
    EXPECT_EQ(tokenId, callback->tokenId_);
    EXPECT_EQ(PICKER_TYPE, callback->usedType_);
    EXPECT_EQ("perm_add_extra", callback->extra_);

    EXPECT_EQ(RET_SUCCESS,
        PermissionRecordManager::GetInstance().UnRegisterPermActiveStatusCallback(callback->AsObject()));
    EXPECT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().RemovePermissionUsedRecords(tokenId));
    EXPECT_EQ(RET_SUCCESS, PrivacyTestCommon::DeleteTestHapToken(tokenId));
}

/*
 * @tc.name: AddPermissionUsedRecordTest005
 * @tc.desc: Verify AddPermissionUsedRecord does not trigger PERM_ADD callback for permissions out of config list.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, AddPermissionUsedRecordTest005, TestSize.Level0)
{
    AccessTokenIDEx tokenIdEx = PrivacyTestCommon::GetHapTokenIdFromBundle(g_InfoParms1.userID, g_InfoParms1.bundleName,
        g_InfoParms1.instIndex);
    AccessTokenID tokenId = tokenIdEx.tokenIdExStruct.tokenID;
    ASSERT_NE(INVALID_TOKENID, tokenId);

    std::vector<std::string> permList = {"ohos.permission.LOCATION"};
    sptr<PermActiveStatusChangeCallback> callback = new (std::nothrow) PermActiveStatusChangeCallback();
    ASSERT_NE(nullptr, callback);
    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().RegisterPermActiveStatusCallback(
        GetSelfTokenID(), permList, callback->AsObject(), static_cast<int32_t>(CallbackRegisterType::TOKEN_ONLY)));

    AddPermParamInfo info;
    info.tokenId = tokenId;
    info.permissionName = "ohos.permission.LOCATION";
    info.successCount = 1;
    info.failCount = 0;
    info.type = NORMAL_TYPE;
    info.extra = "perm_add_extra";

    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().AddPermissionUsedRecord(info));
    usleep(500000); // 500000us = 0.5s
    EXPECT_EQ(PERM_INACTIVE, callback->type_);
    EXPECT_TRUE(callback->extra_.empty());

    EXPECT_EQ(RET_SUCCESS,
        PermissionRecordManager::GetInstance().UnRegisterPermActiveStatusCallback(callback->AsObject()));
}

/*
 * @tc.name: AddPermissionUsedRecordTest006
 * @tc.desc: Verify AddPermissionUsedRecord rejects oversized extra.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, AddPermissionUsedRecordTest006, TestSize.Level0)
{
    MockNativeToken mock("audio_server"); // native process with have permission
    AccessTokenIDEx tokenIdEx = PrivacyTestCommon::GetHapTokenIdFromBundle(g_InfoParms1.userID, g_InfoParms1.bundleName,
        g_InfoParms1.instIndex);
    AccessTokenID tokenId = tokenIdEx.tokenIdExStruct.tokenID;
    ASSERT_NE(INVALID_TOKENID, tokenId);

    AddPermParamInfo info;
    info.tokenId = tokenId;
    info.permissionName = "ohos.permission.READ_CONTACTS";
    info.successCount = 1;
    info.failCount = 0;

    info.extra.assign(MAX_PERMISSION_USED_RECORD_EXTRA_LENGTH - 1, 'a');
    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().AddPermissionUsedRecord(info));

    info.extra.assign(MAX_PERMISSION_USED_RECORD_EXTRA_LENGTH, 'a');
    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().AddPermissionUsedRecord(info));

    info.extra.assign(MAX_PERMISSION_USED_RECORD_EXTRA_LENGTH + 1, 'a');

    ASSERT_EQ(PrivacyError::ERR_PARAM_INVALID, PermissionRecordManager::GetInstance().AddPermissionUsedRecord(info));
    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().RemovePermissionUsedRecords(info.tokenId));
}

/**
 * @tc.name: EnhancedIdentityHistoryRecord001
 * @tc.desc: Verify records are queried separately by enhanced identity.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, EnhancedIdentityHistoryRecord001, TestSize.Level0)
{
    AccessTokenID tokenId = GetBundleATokenId();
    ASSERT_NE(INVALID_TOKENID, tokenId);

    AddPermParamInfo agentInfo = MakeAddInfo(tokenId, "ohos.permission.READ_CONTACTS", "agentA");
    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().AddPermissionUsedRecord(agentInfo));

    AddPermParamInfo hostInfo = MakeAddInfo(tokenId, "ohos.permission.READ_CONTACTS", "");
    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().AddPermissionUsedRecord(hostInfo));

    PermissionUsedResult result = QueryUsedRecords(tokenId);
    ASSERT_EQ(2, static_cast<int32_t>(result.bundleRecords.size()));

    std::set<std::string> identities;
    for (const auto& bundleRecord : result.bundleRecords) {
        ASSERT_EQ(1, static_cast<int32_t>(bundleRecord.permissionRecords.size()));
        identities.insert(bundleRecord.permissionRecords[0].enhancedIdentity);
    }
    EXPECT_TRUE(identities.count("") > 0);
    EXPECT_TRUE(identities.count("agentA") > 0);
}

/**
 * @tc.name: EnhancedIdentityHistoryRecord002
 * @tc.desc: Verify RemovePermissionUsedRecords removes only the specified enhanced identity.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, EnhancedIdentityHistoryRecord002, TestSize.Level0)
{
    AccessTokenID tokenId = GetBundleATokenId();
    ASSERT_NE(INVALID_TOKENID, tokenId);

    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().AddPermissionUsedRecord(
        MakeAddInfo(tokenId, "ohos.permission.READ_CONTACTS", "")));
    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().AddPermissionUsedRecord(
        MakeAddInfo(tokenId, "ohos.permission.READ_CONTACTS", "agentA")));
    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(tokenId, PID, "ohos.permission.CAMERA", PermissionUsedType::NORMAL_TYPE, ""), CALLER_PID));
    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(tokenId, PID, "ohos.permission.CAMERA", PermissionUsedType::NORMAL_TYPE, "agentA"), CALLER_PID));

    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().RemovePermissionUsedRecords(tokenId, "agentA"));
    PermissionRecordManager::GetInstance().FlushPendingTasks();

    PermissionUsedResult result = QueryUsedRecords(tokenId);
    ASSERT_EQ(1, static_cast<int32_t>(result.bundleRecords.size()));
    ASSERT_EQ(1, static_cast<int32_t>(result.bundleRecords[0].permissionRecords.size()));
    EXPECT_TRUE(result.bundleRecords[0].permissionRecords[0].enhancedIdentity.empty());

    std::vector<CurrUsingPermInfo> infoList = QueryCurrUsingPermInfos();
    EXPECT_EQ(1, CountCurrUsingRecords(infoList, tokenId, "ohos.permission.CAMERA"));
    EXPECT_TRUE(HasCurrUsingRecord(infoList, tokenId, "ohos.permission.CAMERA", ""));
    EXPECT_FALSE(HasCurrUsingRecord(infoList, tokenId, "ohos.permission.CAMERA", "agentA"));

    PermissionRecordManager::GetInstance().RemovePermissionUsedRecords(tokenId);
}

/**
 * @tc.name: EnhancedIdentityStartStop001
 * @tc.desc: Verify host and agent can use the same permission concurrently and stop independently.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, EnhancedIdentityStartStop001, TestSize.Level0)
{
    AccessTokenID tokenId = GetBundleATokenId();
    ASSERT_NE(INVALID_TOKENID, tokenId);

    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(tokenId, PID, "ohos.permission.CAMERA", PermissionUsedType::NORMAL_TYPE, ""), CALLER_PID));
    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(tokenId, PID, "ohos.permission.CAMERA", PermissionUsedType::NORMAL_TYPE, "agentA"), CALLER_PID));

    std::vector<CurrUsingPermInfo> infoList = QueryCurrUsingPermInfos();
    EXPECT_EQ(2, CountCurrUsingRecords(infoList, tokenId, "ohos.permission.CAMERA"));
    EXPECT_TRUE(HasCurrUsingRecord(infoList, tokenId, "ohos.permission.CAMERA", ""));
    EXPECT_TRUE(HasCurrUsingRecord(infoList, tokenId, "ohos.permission.CAMERA", "agentA"));

    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StopUsingPermission(
        tokenId, PID, "ohos.permission.CAMERA", CALLER_PID, ""));

    infoList = QueryCurrUsingPermInfos();
    EXPECT_EQ(1, CountCurrUsingRecords(infoList, tokenId, "ohos.permission.CAMERA"));
    EXPECT_FALSE(HasCurrUsingRecord(infoList, tokenId, "ohos.permission.CAMERA", ""));
    EXPECT_TRUE(HasCurrUsingRecord(infoList, tokenId, "ohos.permission.CAMERA", "agentA"));

    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StopUsingPermission(
        tokenId, PID, "ohos.permission.CAMERA", CALLER_PID, "agentA"));
}

/**
 * @tc.name: EnhancedIdentityValidation001
 * @tc.desc: Verify enhanced identity length validation in add/start interfaces.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, EnhancedIdentityValidation001, TestSize.Level0)
{
    AccessTokenID tokenId = GetBundleATokenId();
    ASSERT_NE(INVALID_TOKENID, tokenId);

    std::string maxIdentity(48, 'a'), invalidIdentity(49, 'b');

    AddPermParamInfo addInfo;
    addInfo.tokenId = tokenId;
    addInfo.permissionName = "ohos.permission.READ_CONTACTS";
    addInfo.successCount = 1;
    addInfo.enhancedIdentity = maxIdentity;
    EXPECT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().AddPermissionUsedRecord(addInfo));

    addInfo.enhancedIdentity = invalidIdentity;
    EXPECT_EQ(PrivacyError::ERR_PARAM_INVALID, PermissionRecordManager::GetInstance().AddPermissionUsedRecord(addInfo));

    EXPECT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(tokenId, PID, "ohos.permission.CAMERA", PermissionUsedType::NORMAL_TYPE, maxIdentity), CALLER_PID));
    EXPECT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StopUsingPermission(
        tokenId, PID, "ohos.permission.CAMERA", CALLER_PID, maxIdentity));
    EXPECT_EQ(PrivacyError::ERR_PARAM_INVALID, PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(tokenId, PID, "ohos.permission.CAMERA", PermissionUsedType::NORMAL_TYPE, invalidIdentity),
        CALLER_PID));
    EXPECT_EQ(PrivacyError::ERR_PARAM_INVALID, PermissionRecordManager::GetInstance().StopUsingPermission(
        tokenId, PID, "ohos.permission.CAMERA", CALLER_PID, invalidIdentity));

    PermissionRecordManager::GetInstance().RemovePermissionUsedRecords(tokenId);
}

/**
 * @tc.name: EnhancedIdentityStartStop002
 * @tc.desc: Verify agent stop does not affect host while both are using the same permission.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, EnhancedIdentityStartStop002, TestSize.Level0)
{
    AccessTokenID tokenId = GetBundleATokenId();
    ASSERT_NE(INVALID_TOKENID, tokenId);

    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(tokenId, PID, "ohos.permission.CAMERA", PermissionUsedType::NORMAL_TYPE, ""), CALLER_PID));
    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(tokenId, PID, "ohos.permission.CAMERA", PermissionUsedType::NORMAL_TYPE, "agentA"), CALLER_PID));

    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StopUsingPermission(
        tokenId, PID, "ohos.permission.CAMERA", CALLER_PID, "agentA"));

    std::vector<CurrUsingPermInfo> infoList = QueryCurrUsingPermInfos();
    EXPECT_EQ(1, CountCurrUsingRecords(infoList, tokenId, "ohos.permission.CAMERA"));
    EXPECT_TRUE(HasCurrUsingRecord(infoList, tokenId, "ohos.permission.CAMERA", ""));
    EXPECT_FALSE(HasCurrUsingRecord(infoList, tokenId, "ohos.permission.CAMERA", "agentA"));

    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StopUsingPermission(
        tokenId, PID, "ohos.permission.CAMERA", CALLER_PID, ""));
}

/**
 * @tc.name: EnhancedIdentityCallback001
 * @tc.desc: Verify active status callback carries the correct enhanced identity.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, EnhancedIdentityCallback001, TestSize.Level0)
{
    sptr<PermActiveStatusChangeCallback> callback = RegisterCameraActiveStatusCallback();
    AccessTokenID tokenId = GetBundleATokenId();
    ASSERT_NE(INVALID_TOKENID, tokenId);

    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(tokenId, PID, "ohos.permission.CAMERA", PermissionUsedType::NORMAL_TYPE, "agentA"), CALLER_PID));
    usleep(500000); // 500000us = 0.5s
    EXPECT_EQ(PERM_ACTIVE_IN_BACKGROUND, callback->type_);
    EXPECT_EQ(tokenId, callback->tokenId_);
    EXPECT_EQ("agentA", callback->enhancedIdentity_);

    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StopUsingPermission(
        tokenId, PID, "ohos.permission.CAMERA", CALLER_PID, "agentA"));
    usleep(500000); // 500000us = 0.5s
    EXPECT_EQ(PERM_INACTIVE, callback->type_);
    EXPECT_EQ("agentA", callback->enhancedIdentity_);

    EXPECT_EQ(RET_SUCCESS,
        PermissionRecordManager::GetInstance().UnRegisterPermActiveStatusCallback(callback->AsObject()));
}

/**
 * @tc.name: EnhancedIdentityCallback002
 * @tc.desc: Verify active status callback returns empty enhanced identity for host.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, EnhancedIdentityCallback002, TestSize.Level0)
{
    sptr<PermActiveStatusChangeCallback> callback = RegisterCameraActiveStatusCallback();
    AccessTokenID tokenId = GetBundleATokenId();
    ASSERT_NE(INVALID_TOKENID, tokenId);

    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(tokenId, PID, "ohos.permission.CAMERA", PermissionUsedType::NORMAL_TYPE, ""), CALLER_PID));
    usleep(500000); // 500000us = 0.5s
    EXPECT_EQ(PERM_ACTIVE_IN_BACKGROUND, callback->type_);
    EXPECT_TRUE(callback->enhancedIdentity_.empty());

    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StopUsingPermission(
        tokenId, PID, "ohos.permission.CAMERA", CALLER_PID, ""));
    usleep(500000); // 500000us = 0.5s
    EXPECT_EQ(PERM_INACTIVE, callback->type_);
    EXPECT_TRUE(callback->enhancedIdentity_.empty());

    EXPECT_EQ(RET_SUCCESS,
        PermissionRecordManager::GetInstance().UnRegisterPermActiveStatusCallback(callback->AsObject()));
}

/**
 * @tc.name: StartRecordCleanupCallback001
 * @tc.desc: Verify token-based cleanup keeps legacy inactive callback behavior without enhanced identity.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, StartRecordCleanupCallback001, TestSize.Level0)
{
    sptr<PermActiveStatusChangeCallback> callback = RegisterCameraActiveStatusCallback();
    AccessTokenID tokenId = GetBundleATokenId();
    ASSERT_NE(INVALID_TOKENID, tokenId);

    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(tokenId, PID, "ohos.permission.CAMERA", PermissionUsedType::NORMAL_TYPE, ""), CALLER_PID));
    usleep(500000); // 500000us = 0.5s
    ASSERT_EQ(PERM_ACTIVE_IN_BACKGROUND, callback->type_);

    PermissionRecordManager::GetInstance().RemoveRecordFromStartListByTokenAndIdentity(tokenId);
    usleep(500000); // 500000us = 0.5s
    EXPECT_EQ(PERM_INACTIVE, callback->type_);
    EXPECT_TRUE(callback->enhancedIdentity_.empty());

    std::vector<CurrUsingPermInfo> infoList = QueryCurrUsingPermInfos();
    EXPECT_FALSE(HasCurrUsingRecord(infoList, tokenId, "ohos.permission.CAMERA", ""));

    EXPECT_EQ(RET_SUCCESS,
        PermissionRecordManager::GetInstance().UnRegisterPermActiveStatusCallback(callback->AsObject()));
}

/**
 * @tc.name: EnhancedIdentityStartStop003
 * @tc.desc: Verify duplicated start with the same enhanced identity is rejected.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, EnhancedIdentityStartStop003, TestSize.Level0)
{
    AccessTokenID tokenId = GetBundleATokenId();
    ASSERT_NE(INVALID_TOKENID, tokenId);

    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(tokenId, PID, "ohos.permission.CAMERA", PermissionUsedType::NORMAL_TYPE, "agentA"), CALLER_PID));
    ASSERT_EQ(PrivacyError::ERR_PERMISSION_ALREADY_START_USING,
        PermissionRecordManager::GetInstance().StartUsingPermission(
            MakeInfo(tokenId, PID, "ohos.permission.CAMERA", PermissionUsedType::NORMAL_TYPE, "agentA"),
            CALLER_PID));
    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(tokenId, PID, "ohos.permission.CAMERA", PermissionUsedType::NORMAL_TYPE, "agentB"), CALLER_PID));

    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StopUsingPermission(
        tokenId, PID, "ohos.permission.CAMERA", CALLER_PID, "agentA"));
    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StopUsingPermission(
        tokenId, PID, "ohos.permission.CAMERA", CALLER_PID, "agentB"));
}

/**
 * @tc.name: EnhancedIdentityStartStop004
 * @tc.desc: Verify stopping a non-existent enhanced identity returns not start using.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, EnhancedIdentityStartStop004, TestSize.Level0)
{
    AccessTokenID tokenId = GetBundleATokenId();
    ASSERT_NE(INVALID_TOKENID, tokenId);

    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(tokenId, PID, "ohos.permission.CAMERA", PermissionUsedType::NORMAL_TYPE, "agentA"), CALLER_PID));
    ASSERT_EQ(PrivacyError::ERR_PERMISSION_NOT_START_USING,
        PermissionRecordManager::GetInstance().StopUsingPermission(
            tokenId, PID, "ohos.permission.CAMERA", CALLER_PID, ""));
    ASSERT_EQ(PrivacyError::ERR_PERMISSION_NOT_START_USING,
        PermissionRecordManager::GetInstance().StopUsingPermission(
            tokenId, PID, "ohos.permission.CAMERA", CALLER_PID, "agentB"));

    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StopUsingPermission(
        tokenId, PID, "ohos.permission.CAMERA", CALLER_PID, "agentA"));
}

/**
 * @tc.name: EnhancedIdentityHistoryRecord005
 * @tc.desc: Verify records in the same minute are not merged across different enhanced identities.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, EnhancedIdentityHistoryRecord005, TestSize.Level0)
{
    AccessTokenID tokenId = GetBundleATokenId();
    ASSERT_NE(INVALID_TOKENID, tokenId);

    AddPermParamInfo info = MakeAddInfo(tokenId, "ohos.permission.READ_CONTACTS", "agentA");
    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().AddPermissionUsedRecord(info));
    info.enhancedIdentity = "agentB";
    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().AddPermissionUsedRecord(info));

    PermissionUsedResult result = QueryUsedRecords(tokenId);
    ASSERT_EQ(2, static_cast<int32_t>(result.bundleRecords.size()));

    std::set<std::string> identities;
    for (const auto& bundleRecord : result.bundleRecords) {
        ASSERT_EQ(1, static_cast<int32_t>(bundleRecord.permissionRecords.size()));
        identities.insert(bundleRecord.permissionRecords[0].enhancedIdentity);
        EXPECT_EQ(1, bundleRecord.permissionRecords[0].accessCount);
    }
    EXPECT_TRUE(identities.count("agentA") > 0);
    EXPECT_TRUE(identities.count("agentB") > 0);
}

/**
 * @tc.name: EnhancedIdentityHistoryRecord007
 * @tc.desc: Verify BuildLocalRecordResults skips records when bundle creation fails.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, EnhancedIdentityHistoryRecord007, TestSize.Level0)
{
    GenericValues value;
    value.Put(PrivacyFiledConst::FIELD_TOKEN_ID, static_cast<int32_t>(INVALID_TOKENID));
    value.Put(PrivacyFiledConst::FIELD_OP_CODE, Constant::OP_MICROPHONE);
    value.Put(PrivacyFiledConst::FIELD_STATUS, PERM_ACTIVE_IN_FOREGROUND);
    value.Put(PrivacyFiledConst::FIELD_TIMESTAMP, 1000);
    value.Put(PrivacyFiledConst::FIELD_ACCESS_DURATION, 1);
    value.Put(PrivacyFiledConst::FIELD_ACCESS_COUNT, 1);
    value.Put(PrivacyFiledConst::FIELD_REJECT_COUNT, 0);
    value.Put(PrivacyFiledConst::FIELD_LOCKSCREEN_STATUS, PERM_ACTIVE_IN_UNLOCKED);
    value.Put(PrivacyFiledConst::FIELD_USED_TYPE, static_cast<int32_t>(PermissionUsedType::NORMAL_TYPE));
    value.Put(PrivacyFiledConst::FIELD_ENHANCED_IDENTITY, "agentA");
    BundleUsedRecord bundleRecord;
    EXPECT_FALSE(PermissionRecordManager::GetInstance().CreateBundleUsedRecord(INVALID_TOKENID, bundleRecord));
}

/**
 * @tc.name: EnhancedIdentityHistoryRecord008
 * @tc.desc: Verify BuildLocalRecordResults keeps bundle but skips invalid permission record details.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, EnhancedIdentityHistoryRecord008, TestSize.Level0)
{
    AccessTokenID tokenId = GetBundleATokenId();
    ASSERT_NE(INVALID_TOKENID, tokenId);

    PermissionRecord record;
    record.tokenId = tokenId;
    record.opCode = -1;
    record.status = PERM_ACTIVE_IN_FOREGROUND;
    record.timestamp = 1001;
    record.accessDuration = 1;
    record.accessCount = 1;
    record.rejectCount = 0;
    record.lockScreenStatus = PERM_ACTIVE_IN_UNLOCKED;
    record.type = PermissionUsedType::NORMAL_TYPE;
    record.enhancedIdentity = "agentA";
    record.targetTokenId = 0;
    record.targetBundleName = "";
    PermissionUsedRequest request = {.flag = FLAG_PERMISSION_USAGE_DETAIL};
    PermissionUsedResult result;
    std::map<std::string, BundleUsedRecord> tokenIdToBundleMap;
    std::map<std::string, int32_t> tokenIdToCountMap;
    const std::string bundleKey = std::to_string(tokenId) + "_agentA_0";

    BundleUsedRecord bundleRecord;
    ASSERT_TRUE(PermissionRecordManager::GetInstance().CreateBundleUsedRecord(tokenId, bundleRecord));
    tokenIdToBundleMap[bundleKey] = bundleRecord;
    tokenIdToCountMap[bundleKey] = 0;

    PermissionRecordManager::GetInstance().FillBundleUsedRecord(
        record, request.flag, tokenIdToBundleMap, tokenIdToCountMap, result);
    ASSERT_EQ(1, static_cast<int32_t>(tokenIdToBundleMap.size()));
    EXPECT_TRUE(tokenIdToBundleMap[bundleKey].permissionRecords.empty());
}

/**
 * @tc.name: EnhancedIdentityHistoryRecord009
 * @tc.desc: Verify BuildLocalRecordResults reuses bundle for repeated bundleKey records.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, EnhancedIdentityHistoryRecord009, TestSize.Level0)
{
    AccessTokenID tokenId = GetBundleATokenId();
    ASSERT_NE(INVALID_TOKENID, tokenId);

    PermissionRecord record1;
    record1.tokenId = tokenId;
    record1.opCode = Constant::OP_CAMERA;
    record1.status = PERM_ACTIVE_IN_FOREGROUND;
    record1.timestamp = 1002;
    record1.accessDuration = 1;
    record1.accessCount = 1;
    record1.rejectCount = 0;
    record1.lockScreenStatus = PERM_ACTIVE_IN_UNLOCKED;
    record1.type = PermissionUsedType::NORMAL_TYPE;
    record1.enhancedIdentity = "agentA";
    record1.targetTokenId = 0;
    record1.targetBundleName = "";

    PermissionRecord record2 = record1;
    record2.opCode = Constant::OP_MICROPHONE;
    record2.timestamp = 1003;

    PermissionUsedRequest request = {.flag = FLAG_PERMISSION_USAGE_DETAIL};
    PermissionUsedResult result;
    std::map<std::string, BundleUsedRecord> tokenIdToBundleMap;
    std::map<std::string, int32_t> tokenIdToCountMap;
    const std::string bundleKey = std::to_string(tokenId) + "_agentA_0";

    BundleUsedRecord bundleRecord;
    ASSERT_TRUE(PermissionRecordManager::GetInstance().CreateBundleUsedRecord(tokenId, bundleRecord));
    tokenIdToBundleMap[bundleKey] = bundleRecord;
    tokenIdToCountMap[bundleKey] = 0;

    PermissionRecordManager::GetInstance().FillBundleUsedRecord(
        record1, request.flag, tokenIdToBundleMap, tokenIdToCountMap, result);
    PermissionRecordManager::GetInstance().FillBundleUsedRecord(
        record2, request.flag, tokenIdToBundleMap, tokenIdToCountMap, result);

    ASSERT_EQ(1, static_cast<int32_t>(tokenIdToBundleMap.size()));
    EXPECT_EQ(2, tokenIdToCountMap[bundleKey]);
    EXPECT_FALSE(tokenIdToBundleMap[bundleKey].permissionRecords.empty());
}

/**
 * @tc.name: EnhancedIdentityStartStop005
 * @tc.desc: Verify the same enhanced identity can be tracked independently across different pids.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, EnhancedIdentityStartStop005, TestSize.Level0)
{
    AccessTokenID tokenId = GetBundleATokenId();
    ASSERT_NE(INVALID_TOKENID, tokenId);

    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(tokenId, TEST_PID_1, "ohos.permission.CAMERA", PermissionUsedType::NORMAL_TYPE, "agentA"),
        CALLER_PID));
    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(tokenId, TEST_PID_2, "ohos.permission.CAMERA", PermissionUsedType::NORMAL_TYPE, "agentA"),
        CALLER_PID));

    std::vector<CurrUsingPermInfo> infoList = QueryCurrUsingPermInfos();
    EXPECT_EQ(2, CountCurrUsingRecords(infoList, tokenId, "ohos.permission.CAMERA"));
    EXPECT_TRUE(HasCurrUsingRecord(infoList, tokenId, "ohos.permission.CAMERA", "agentA", TEST_PID_1));
    EXPECT_TRUE(HasCurrUsingRecord(infoList, tokenId, "ohos.permission.CAMERA", "agentA", TEST_PID_2));

    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StopUsingPermission(
        tokenId, TEST_PID_1, "ohos.permission.CAMERA", CALLER_PID, "agentA"));
    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StopUsingPermission(
        tokenId, TEST_PID_2, "ohos.permission.CAMERA", CALLER_PID, "agentA"));
}

/**
 * @tc.name: EnhancedIdentityStartStop006
 * @tc.desc: Verify host identity can be appended after an agent record already exists.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, EnhancedIdentityStartStop006, TestSize.Level0)
{
    AccessTokenID tokenId = GetBundleATokenId();
    ASSERT_NE(INVALID_TOKENID, tokenId);

    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(tokenId, PID, "ohos.permission.CAMERA", PermissionUsedType::NORMAL_TYPE, "agentA"), CALLER_PID));
    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(tokenId, PID, "ohos.permission.CAMERA", PermissionUsedType::NORMAL_TYPE, ""), CALLER_PID));

    std::vector<CurrUsingPermInfo> infoList = QueryCurrUsingPermInfos();
    EXPECT_EQ(2, CountCurrUsingRecords(infoList, tokenId, "ohos.permission.CAMERA"));
    EXPECT_TRUE(HasCurrUsingRecord(infoList, tokenId, "ohos.permission.CAMERA", "agentA"));
    EXPECT_TRUE(HasCurrUsingRecord(infoList, tokenId, "ohos.permission.CAMERA", ""));

    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StopUsingPermission(
        tokenId, PID, "ohos.permission.CAMERA", CALLER_PID, ""));

    infoList = QueryCurrUsingPermInfos();
    EXPECT_EQ(1, CountCurrUsingRecords(infoList, tokenId, "ohos.permission.CAMERA"));
    EXPECT_TRUE(HasCurrUsingRecord(infoList, tokenId, "ohos.permission.CAMERA", "agentA"));
    EXPECT_FALSE(HasCurrUsingRecord(infoList, tokenId, "ohos.permission.CAMERA", ""));

    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StopUsingPermission(
        tokenId, PID, "ohos.permission.CAMERA", CALLER_PID, "agentA"));
}

/**
 * @tc.name: EnhancedIdentityStartStop007
 * @tc.desc: Verify duplicated host identity in the same identity group is rejected.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, EnhancedIdentityStartStop007, TestSize.Level0)
{
    AccessTokenID tokenId = GetBundleATokenId();
    ASSERT_NE(INVALID_TOKENID, tokenId);

    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(tokenId, PID, "ohos.permission.CAMERA", PermissionUsedType::NORMAL_TYPE, "agentA"), CALLER_PID));
    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(tokenId, PID, "ohos.permission.CAMERA", PermissionUsedType::NORMAL_TYPE, ""), CALLER_PID));
    ASSERT_EQ(PrivacyError::ERR_PERMISSION_ALREADY_START_USING,
        PermissionRecordManager::GetInstance().StartUsingPermission(
            MakeInfo(tokenId, PID, "ohos.permission.CAMERA", PermissionUsedType::NORMAL_TYPE, ""), CALLER_PID));

    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StopUsingPermission(
        tokenId, PID, "ohos.permission.CAMERA", CALLER_PID, ""));
    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StopUsingPermission(
        tokenId, PID, "ohos.permission.CAMERA", CALLER_PID, "agentA"));
}

/**
 * @tc.name: EnhancedIdentityCleanup001
 * @tc.desc: Verify token-based cleanup removes host and agent identities together.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, EnhancedIdentityCleanup001, TestSize.Level0)
{
    AccessTokenID tokenId = GetBundleATokenId();
    ASSERT_NE(INVALID_TOKENID, tokenId);

    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(tokenId, PID, "ohos.permission.CAMERA", PermissionUsedType::NORMAL_TYPE, ""), CALLER_PID));
    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(tokenId, PID, "ohos.permission.CAMERA", PermissionUsedType::NORMAL_TYPE, "agentA"), CALLER_PID));

    PermissionRecordManager::GetInstance().RemoveRecordFromStartListByTokenAndIdentity(tokenId);

    std::vector<CurrUsingPermInfo> infoList = QueryCurrUsingPermInfos();
    EXPECT_EQ(0, CountCurrUsingRecords(infoList, tokenId, "ohos.permission.CAMERA"));
    EXPECT_FALSE(HasCurrUsingRecord(infoList, tokenId, "ohos.permission.CAMERA", ""));
    EXPECT_FALSE(HasCurrUsingRecord(infoList, tokenId, "ohos.permission.CAMERA", "agentA"));
}

/**
 * @tc.name: EnhancedIdentityCleanup002
 * @tc.desc: Verify pid-based cleanup only removes identities started by the target pid.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, EnhancedIdentityCleanup002, TestSize.Level0)
{
    AccessTokenID tokenId = GetBundleATokenId();
    ASSERT_NE(INVALID_TOKENID, tokenId);

    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(tokenId, TEST_PID_1, "ohos.permission.CAMERA", PermissionUsedType::NORMAL_TYPE, ""),
        CALLER_PID));
    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(tokenId, TEST_PID_1, "ohos.permission.CAMERA", PermissionUsedType::NORMAL_TYPE, "agentA"),
        CALLER_PID));
    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(tokenId, TEST_PID_2, "ohos.permission.CAMERA", PermissionUsedType::NORMAL_TYPE, "agentB"),
        CALLER_PID));

    PermissionRecordManager::GetInstance().RemoveRecordFromStartListByPid(tokenId, TEST_PID_1);

    std::vector<CurrUsingPermInfo> infoList = QueryCurrUsingPermInfos();
    EXPECT_EQ(1, CountCurrUsingRecords(infoList, tokenId, "ohos.permission.CAMERA"));
    EXPECT_FALSE(HasCurrUsingRecord(infoList, tokenId, "ohos.permission.CAMERA", "", TEST_PID_1));
    EXPECT_FALSE(HasCurrUsingRecord(infoList, tokenId, "ohos.permission.CAMERA", "agentA", TEST_PID_1));
    EXPECT_TRUE(HasCurrUsingRecord(infoList, tokenId, "ohos.permission.CAMERA", "agentB", TEST_PID_2));

    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StopUsingPermission(
        tokenId, TEST_PID_2, "ohos.permission.CAMERA", CALLER_PID, "agentB"));
}

/**
 * @tc.name: EnhancedIdentityCleanup003
 * @tc.desc: Verify callerPid cleanup removes all enhanced identities started by the same caller only.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, EnhancedIdentityCleanup003, TestSize.Level0)
{
    AccessTokenID tokenId = GetBundleATokenId();
    ASSERT_NE(INVALID_TOKENID, tokenId);

    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(tokenId, TEST_PID_1, "ohos.permission.CAMERA", PermissionUsedType::NORMAL_TYPE, ""),
        CALLER_PID));
    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(tokenId, TEST_PID_1, "ohos.permission.CAMERA", PermissionUsedType::NORMAL_TYPE, "agentA"),
        CALLER_PID));
    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(tokenId, TEST_PID_2, "ohos.permission.CAMERA", PermissionUsedType::NORMAL_TYPE, "agentB"),
        CALLER_PID2));

    PermissionRecordManager::GetInstance().RemoveRecordFromStartListByCallerPid(CALLER_PID);

    std::vector<CurrUsingPermInfo> infoList = QueryCurrUsingPermInfos();
    EXPECT_EQ(1, CountCurrUsingRecords(infoList, tokenId, "ohos.permission.CAMERA"));
    EXPECT_FALSE(HasCurrUsingRecord(infoList, tokenId, "ohos.permission.CAMERA", "", TEST_PID_1));
    EXPECT_FALSE(HasCurrUsingRecord(infoList, tokenId, "ohos.permission.CAMERA", "agentA", TEST_PID_1));
    EXPECT_TRUE(HasCurrUsingRecord(infoList, tokenId, "ohos.permission.CAMERA", "agentB", TEST_PID_2));

    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StopUsingPermission(
        tokenId, TEST_PID_2, "ohos.permission.CAMERA", CALLER_PID2, "agentB"));
}

/**
 * @tc.name: CheckPermissionInUse001
 * @tc.desc: Test CheckPermissionInUse with permission being used.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, CheckPermissionInUse001, TestSize.Level1)
{
    // Get HAP token from bundle
    AccessTokenIDEx tokenIdEx = PrivacyTestCommon::GetHapTokenIdFromBundle(g_InfoParms1.userID,
        g_InfoParms1.bundleName, g_InfoParms1.instIndex);
    AccessTokenID tokenId = tokenIdEx.tokenIdExStruct.tokenID;
    ASSERT_NE(INVALID_TOKENID, tokenId);

    // Start using CAMERA permission
    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(tokenId, PID, "ohos.permission.CAMERA"), CALLER_PID));

    // Check if permission is being used
    bool isUsing = false;
    EXPECT_EQ(RET_SUCCESS,
        PermissionRecordManager::GetInstance().CheckPermissionInUse("ohos.permission.CAMERA", isUsing));
    EXPECT_TRUE(isUsing);

    // Clean up
    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StopUsingPermission(
        tokenId, PID, "ohos.permission.CAMERA", CALLER_PID));
}

/**
 * @tc.name: CheckPermissionInUse002
 * @tc.desc: Test CheckPermissionInUse with permission not being used.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, CheckPermissionInUse002, TestSize.Level1)
{
    // Check permission without any record - should return false
    bool isUsing = false;
    EXPECT_EQ(RET_SUCCESS,
        PermissionRecordManager::GetInstance().CheckPermissionInUse("ohos.permission.CAMERA", isUsing));
    EXPECT_FALSE(isUsing);
}

/**
 * @tc.name: CheckPermissionInUse003
 * @tc.desc: Test CheckPermissionInUse with invalid permission name.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, CheckPermissionInUse003, TestSize.Level1)
{
    // Invalid permission name should return error code
    bool isUsing = false;
    EXPECT_EQ(PrivacyError::ERR_PERMISSION_NOT_EXIST, PermissionRecordManager::GetInstance().CheckPermissionInUse(
        "ohos.permission.INVALID_PERM", isUsing));
}

/**
 * @tc.name: CheckPermissionInUse004
 * @tc.desc: Test CheckPermissionInUse with non-existent permission.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, CheckPermissionInUse004, TestSize.Level1)
{
    // Non-existent permission should return ERR_PERMISSION_NOT_EXIST
    bool isUsing = false;
    EXPECT_EQ(PrivacyError::ERR_PERMISSION_NOT_EXIST, PermissionRecordManager::GetInstance().CheckPermissionInUse(
        "ohos.permission.NOT_EXIST_PERMISSION", isUsing));
}

/**
 * @tc.name: CheckPermissionInUse005
 * @tc.desc: Test CheckPermissionInUse with multiple permissions.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, CheckPermissionInUse005, TestSize.Level1)
{
    // Get HAP token from bundle
    AccessTokenIDEx tokenIdEx = PrivacyTestCommon::GetHapTokenIdFromBundle(g_InfoParms1.userID,
        g_InfoParms1.bundleName, g_InfoParms1.instIndex);
    AccessTokenID tokenId = tokenIdEx.tokenIdExStruct.tokenID;
    ASSERT_NE(INVALID_TOKENID, tokenId);

    // Start using permissions
    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(tokenId, PID, "ohos.permission.CAMERA"), CALLER_PID));

    // Check CAMERA permission - should be in use
    bool isUsing = false;
    EXPECT_EQ(RET_SUCCESS,
        PermissionRecordManager::GetInstance().CheckPermissionInUse("ohos.permission.CAMERA", isUsing));
    EXPECT_TRUE(isUsing);

    // Check MICROPHONE permission - should not be in use
    isUsing = false;
    EXPECT_EQ(RET_SUCCESS,
        PermissionRecordManager::GetInstance().CheckPermissionInUse("ohos.permission.MICROPHONE", isUsing));
    EXPECT_FALSE(isUsing);

    // Check LOCATION permission - should not be in use
    isUsing = false;
    EXPECT_EQ(RET_SUCCESS,
        PermissionRecordManager::GetInstance().CheckPermissionInUse("ohos.permission.LOCATION", isUsing));
    EXPECT_FALSE(isUsing);

    // Clean up
    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StopUsingPermission(
        tokenId, PID, "ohos.permission.CAMERA", CALLER_PID));
}

/**
 * @tc.name: CheckPermissionInUse006
 * @tc.desc: Test CheckPermissionInUse with target permission not started while another permission is in use.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, CheckPermissionInUse006, TestSize.Level1)
{
    AccessTokenIDEx tokenIdEx = PrivacyTestCommon::GetHapTokenIdFromBundle(g_InfoParms1.userID,
        g_InfoParms1.bundleName, g_InfoParms1.instIndex);
    AccessTokenID tokenId = tokenIdEx.tokenIdExStruct.tokenID;
    ASSERT_NE(INVALID_TOKENID, tokenId);

    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(tokenId, PID, "ohos.permission.CAMERA"), CALLER_PID));

    bool isUsing = true;
    EXPECT_EQ(RET_SUCCESS,
        PermissionRecordManager::GetInstance().CheckPermissionInUse("ohos.permission.MICROPHONE", isUsing));
    EXPECT_FALSE(isUsing);

    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StopUsingPermission(
        tokenId, PID, "ohos.permission.CAMERA", CALLER_PID));
}

#ifdef PRIVACY_BUNDLE_START_STOP_ENABLE
/**
 * @tc.name: CheckPermissionInUse007
 * @tc.desc: Test CheckPermissionInUse with bundle start and stop.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, CheckPermissionInUse007, TestSize.Level1)
{
    const std::string bundleName = "ohos.permission.record.bundle";

    ASSERT_EQ(RET_SUCCESS,
        PermissionRecordManager::GetInstance().StartUsingPermission(bundleName, "ohos.permission.CAMERA", CALLER_PID));

    bool isUsing = false;
    EXPECT_EQ(RET_SUCCESS,
        PermissionRecordManager::GetInstance().CheckPermissionInUse("ohos.permission.CAMERA", isUsing));
    EXPECT_TRUE(isUsing);

    ASSERT_EQ(RET_SUCCESS,
        PermissionRecordManager::GetInstance().StopUsingPermission(bundleName, "ohos.permission.CAMERA", CALLER_PID));
}
#endif

/**
 * @tc.name: CheckPermissionInUse008
 * @tc.desc: Test CheckPermissionInUse after removing permission record.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, CheckPermissionInUse008, TestSize.Level1)
{
    // Get HAP token from bundle
    AccessTokenIDEx tokenIdEx = PrivacyTestCommon::GetHapTokenIdFromBundle(g_InfoParms1.userID,
        g_InfoParms1.bundleName, g_InfoParms1.instIndex);
    AccessTokenID tokenId = tokenIdEx.tokenIdExStruct.tokenID;
    ASSERT_NE(INVALID_TOKENID, tokenId);

    // Start using CAMERA permission
    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(tokenId, PID, "ohos.permission.CAMERA"), CALLER_PID));

    // Verify permission is in use
    bool isUsing = false;
    EXPECT_EQ(RET_SUCCESS,
        PermissionRecordManager::GetInstance().CheckPermissionInUse("ohos.permission.CAMERA", isUsing));
    EXPECT_TRUE(isUsing);

    // Stop using permission
    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StopUsingPermission(
        tokenId, PID, "ohos.permission.CAMERA", CALLER_PID));

    // Verify permission is no longer in use
    isUsing = false;
    EXPECT_EQ(RET_SUCCESS,
        PermissionRecordManager::GetInstance().CheckPermissionInUse("ohos.permission.CAMERA", isUsing));
    EXPECT_FALSE(isUsing);
}

/**
 * @tc.name: CheckPermissionInUse009
 * @tc.desc: Test CheckPermissionInUse with different permission types.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, CheckPermissionInUse009, TestSize.Level1)
{
    // Get HAP token from bundle
    AccessTokenIDEx tokenIdEx = PrivacyTestCommon::GetHapTokenIdFromBundle(g_InfoParms1.userID,
        g_InfoParms1.bundleName, g_InfoParms1.instIndex);
    AccessTokenID tokenId = tokenIdEx.tokenIdExStruct.tokenID;
    ASSERT_NE(INVALID_TOKENID, tokenId);

    // Test with NORMAL_TYPE
    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(tokenId, PID, "ohos.permission.CAMERA", PermissionUsedType::NORMAL_TYPE), CALLER_PID));
    bool isUsing = false;
    EXPECT_EQ(RET_SUCCESS,
        PermissionRecordManager::GetInstance().CheckPermissionInUse("ohos.permission.CAMERA", isUsing));
    EXPECT_TRUE(isUsing);
    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StopUsingPermission(
        tokenId, PID, "ohos.permission.CAMERA", CALLER_PID));

    // Test with PICKER_TYPE
    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(tokenId, PID, "ohos.permission.CAMERA", PermissionUsedType::PICKER_TYPE), CALLER_PID));
    isUsing = false;
    EXPECT_EQ(RET_SUCCESS,
        PermissionRecordManager::GetInstance().CheckPermissionInUse("ohos.permission.CAMERA", isUsing));
    EXPECT_TRUE(isUsing);
    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StopUsingPermission(
        tokenId, PID, "ohos.permission.CAMERA", CALLER_PID));

    // Test with SECURITY_COMPONENT_TYPE
    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(tokenId, PID, "ohos.permission.CAMERA", PermissionUsedType::SECURITY_COMPONENT_TYPE), CALLER_PID));
    isUsing = false;
    EXPECT_EQ(RET_SUCCESS,
        PermissionRecordManager::GetInstance().CheckPermissionInUse("ohos.permission.CAMERA", isUsing));
    EXPECT_TRUE(isUsing);
    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StopUsingPermission(
        tokenId, PID, "ohos.permission.CAMERA", CALLER_PID));
}

#ifdef REMOTE_PRIVACY_ENABLE
/**
 * @tc.name: CheckPermissionInUse010
 * @tc.desc: Test CheckPermissionInUse with remote permission start and stop.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, CheckPermissionInUse010, TestSize.Level1)
{
    RemotePermissionUsedInfo info;
    info.permissionName = "ohos.permission.CAMERA";
    info.remoteDeviceId = "ididid";
    info.remoteDeviceName = "namename";

    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StartRemoteUsingPermission(info, CALLER_PID));

    bool isUsing = false;
    EXPECT_EQ(RET_SUCCESS,
        PermissionRecordManager::GetInstance().CheckPermissionInUse("ohos.permission.CAMERA", isUsing));
    EXPECT_TRUE(isUsing);

    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StopRemoteUsingPermission(
        info.remoteDeviceId, info.remoteDeviceName, info.permissionName, CALLER_PID));

    isUsing = false;
    EXPECT_EQ(RET_SUCCESS,
        PermissionRecordManager::GetInstance().CheckPermissionInUse("ohos.permission.CAMERA", isUsing));
    EXPECT_FALSE(isUsing);
}
#endif

class UserCameraMuteCallbackTest : public DisablePolicyChangeCallback {
public:
    explicit UserCameraMuteCallbackTest(const std::vector<std::string>& permList)
        : DisablePolicyChangeCallback(permList) {}
    ~UserCameraMuteCallbackTest() {}

    void PermDisablePolicyCallback(const PermDisablePolicyInfo& info) override
    {
        receivedPermissionName = info.permissionName;
        receivedIsDisable = info.isDisable;
        receivedUserId = info.userId;
        callbackCount++;
    }

    std::string receivedPermissionName;
    bool receivedIsDisable = false;
    int32_t receivedUserId = INVALID_RECEIVED_USER_ID;
    int32_t callbackCount = 0;

    void Reset()
    {
        receivedPermissionName.clear();
        receivedIsDisable = false;
        receivedUserId = INVALID_RECEIVED_USER_ID;
        callbackCount = 0;
    }
};

/*
 * @tc.name: SetDisablePolicy_UserLevel_Success
 * @tc.desc: Set user-level camera disable policy with valid userId
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, SetDisablePolicy_UserLevel_Success, TestSize.Level1)
{
    int32_t userId = 100;
    EXPECT_EQ(Constant::SUCCESS,
        PermissionRecordManager::GetInstance().SetDisablePolicy("ohos.permission.CAMERA", true, userId));
    EXPECT_TRUE(PermissionRecordManager::GetInstance().GetCacheDisablePolicy("ohos.permission.CAMERA", userId));
    PermissionRecordManager::GetInstance().SetDisablePolicy("ohos.permission.CAMERA", false, userId);
}

/*
 * @tc.name: GetDisablePolicy_UserLevel_Success
 * @tc.desc: Get user-level camera disable policy after set
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, GetDisablePolicy_UserLevel_Success, TestSize.Level1)
{
    int32_t userId = 101;
    PermissionRecordManager::GetInstance().SetDisablePolicy("ohos.permission.CAMERA", true, userId);
    bool isDisable = false;
    EXPECT_EQ(Constant::SUCCESS,
        PermissionRecordManager::GetInstance().GetDisablePolicy("ohos.permission.CAMERA", isDisable, userId));
    EXPECT_TRUE(isDisable);
    PermissionRecordManager::GetInstance().SetDisablePolicy("ohos.permission.CAMERA", false, userId);
}

/*
 * @tc.name: SetDisablePolicy_InvalidUserId
 * @tc.desc: Set with invalid userId (< -1)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, SetDisablePolicy_InvalidUserId, TestSize.Level1)
{
    EXPECT_EQ(PrivacyError::ERR_PARAM_INVALID,
        PermissionRecordManager::GetInstance().SetDisablePolicy("ohos.permission.CAMERA", true, -2));
}

/*
 * @tc.name: SetDisablePolicy_UserLevel_Microphone_Support
 * @tc.desc: User level supports both camera and microphone
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, SetDisablePolicy_UserLevel_Microphone_Support, TestSize.Level1)
{
    int32_t userId = 105;
    EXPECT_EQ(Constant::SUCCESS,
        PermissionRecordManager::GetInstance().SetDisablePolicy("ohos.permission.MICROPHONE", true, userId));
    EXPECT_TRUE(PermissionRecordManager::GetInstance().GetCacheDisablePolicy("ohos.permission.MICROPHONE", userId));
    EXPECT_EQ(Constant::SUCCESS,
        PermissionRecordManager::GetInstance().SetDisablePolicy("ohos.permission.MICROPHONE", false, userId));
    EXPECT_FALSE(PermissionRecordManager::GetInstance().GetCacheDisablePolicy("ohos.permission.MICROPHONE", userId));
}

/*
 * @tc.name: SetDisablePolicy_DeviceLevel_BackwardCompat
 * @tc.desc: userId=-1 (default) behaves identically to existing device-level path
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, SetDisablePolicy_DeviceLevel_BackwardCompat, TestSize.Level1)
{
    EXPECT_EQ(Constant::SUCCESS,
        PermissionRecordManager::GetInstance().SetDisablePolicy("ohos.permission.CAMERA", true));
    EXPECT_EQ(Constant::SUCCESS,
        PermissionRecordManager::GetInstance().SetDisablePolicy("ohos.permission.CAMERA", false));
}

/*
 * @tc.name: SetDisablePolicy_DeviceLevelDisabled_UserLevelSetSuccess
 * @tc.desc: Setting user-level policy (both mute and unmute) succeeds regardless of device-level state (AC-3.3)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, SetDisablePolicy_DeviceLevelDisabled_UserLevelSetSuccess, TestSize.Level1)
{
    int32_t userId = 105;
    PermissionRecordManager::GetInstance().SetDisablePolicy("ohos.permission.CAMERA", true);
    // Device level disabled, user level set disable should succeed
    EXPECT_EQ(Constant::SUCCESS,
        PermissionRecordManager::GetInstance().SetDisablePolicy("ohos.permission.CAMERA", true, userId));
    EXPECT_TRUE(PermissionRecordManager::GetInstance().GetCacheDisablePolicy("ohos.permission.CAMERA", userId));
    // Device level disabled, user level set enable should also succeed (no device level check)
    EXPECT_EQ(Constant::SUCCESS,
        PermissionRecordManager::GetInstance().SetDisablePolicy("ohos.permission.CAMERA", false, userId));
    // Device level still disabled, so GetCacheDisablePolicy returns true (device overrides user)
    EXPECT_TRUE(PermissionRecordManager::GetInstance().GetCacheDisablePolicy("ohos.permission.CAMERA", userId));
    // Cleanup
    PermissionRecordManager::GetInstance().SetDisablePolicy("ohos.permission.CAMERA", false);
}

/*
 * @tc.name: GetDisablePolicy_DeviceLevelOverrides
 * @tc.desc: Device-level disabled overrides user-level query result
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, GetDisablePolicy_DeviceLevelOverrides, TestSize.Level1)
{
    PermissionRecordManager::GetInstance().SetDisablePolicy("ohos.permission.CAMERA", true);
    bool isDisable = false;
    EXPECT_EQ(Constant::SUCCESS,
        PermissionRecordManager::GetInstance().GetDisablePolicy("ohos.permission.CAMERA", isDisable, 100));
    EXPECT_TRUE(isDisable);
    PermissionRecordManager::GetInstance().SetDisablePolicy("ohos.permission.CAMERA", false);
}

/*
 * @tc.name: GetDisablePolicy_NeverSet_DefaultFalse
 * @tc.desc: User never set policy returns default false
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, GetDisablePolicy_NeverSet_DefaultFalse, TestSize.Level1)
{
    bool isDisable = true;
    EXPECT_EQ(Constant::SUCCESS,
        PermissionRecordManager::GetInstance().GetDisablePolicy("ohos.permission.CAMERA", isDisable, 999));
    EXPECT_FALSE(isDisable);
}

/*
 * @tc.name: SetDisablePolicy_DbFail_CacheNotCorrupted
 * @tc.desc: DB failure does not corrupt in-memory cache
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, SetDisablePolicy_DbFail_CacheNotCorrupted, TestSize.Level2)
{
    int32_t userId = 102;
    PermissionRecordManager::GetInstance().SetDisablePolicy("ohos.permission.CAMERA", true, userId);
    auto backup = PermissionUsedRecordDb::GetInstance().dataTypeToSqlTable_;
    PermissionUsedRecordDb::GetInstance().dataTypeToSqlTable_.clear();
    EXPECT_EQ(PrivacyError::ERR_DATABASE_OPERATE_FAILED,
        PermissionRecordManager::GetInstance().SetDisablePolicy("ohos.permission.CAMERA", false, userId));
    EXPECT_TRUE(PermissionRecordManager::GetInstance().GetCacheDisablePolicy("ohos.permission.CAMERA", userId));
    PermissionUsedRecordDb::GetInstance().dataTypeToSqlTable_ = backup;
    PermissionRecordManager::GetInstance().SetDisablePolicy("ohos.permission.CAMERA", false, userId);
}

/*
 * @tc.name: Callback_UserLevel_WithUserId
 * @tc.desc: Callback receives PermDisablePolicyInfo with userId
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, Callback_UserLevel_WithUserId, TestSize.Level1)
{
    int32_t userId = 103;
    PermissionRecordManager::GetInstance().SetDisablePolicy("ohos.permission.CAMERA", false, -1);
    std::vector<std::string> permList = {"ohos.permission.CAMERA"};
    auto callback = std::make_shared<UserCameraMuteCallbackTest>(permList);
    sptr<PermDisablePolicyChangeCallback> callbackWrap =
        new (std::nothrow) PermDisablePolicyChangeCallback(callback);
    ASSERT_NE(nullptr, callbackWrap);
    EXPECT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().RegisterPermDisablePolicyCallback(
        GetSelfTokenID(), permList, callbackWrap->AsObject()));

    PermissionRecordManager::GetInstance().SetDisablePolicy("ohos.permission.CAMERA", true, userId);
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    EXPECT_EQ(1, callback->callbackCount);
    EXPECT_EQ(userId, callback->receivedUserId);
    EXPECT_TRUE(callback->receivedIsDisable);

    PermissionRecordManager::GetInstance().SetDisablePolicy("ohos.permission.CAMERA", false, userId);
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    PermissionRecordManager::GetInstance().UnRegisterPermDisablePolicyCallback(callbackWrap->AsObject());
}

/*
 * @tc.name: Callback_NoChange_NoCallback
 * @tc.desc: Repeated set same value does not trigger callback
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, Callback_NoChange_NoCallback, TestSize.Level2)
{
    int32_t userId = 104;
    PermissionRecordManager::GetInstance().SetDisablePolicy("ohos.permission.CAMERA", false, -1);
    std::vector<std::string> permList = {"ohos.permission.CAMERA"};
    auto callback = std::make_shared<UserCameraMuteCallbackTest>(permList);
    sptr<PermDisablePolicyChangeCallback> callbackWrap =
        new (std::nothrow) PermDisablePolicyChangeCallback(callback);
    ASSERT_NE(nullptr, callbackWrap);
    EXPECT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().RegisterPermDisablePolicyCallback(
        GetSelfTokenID(), permList, callbackWrap->AsObject()));

    PermissionRecordManager::GetInstance().SetDisablePolicy("ohos.permission.CAMERA", true, userId);
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    int32_t countAfterFirst = callback->callbackCount;

    PermissionRecordManager::GetInstance().SetDisablePolicy("ohos.permission.CAMERA", true, userId);
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    EXPECT_EQ(countAfterFirst, callback->callbackCount);

    PermissionRecordManager::GetInstance().SetDisablePolicy("ohos.permission.CAMERA", false, userId);
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    PermissionRecordManager::GetInstance().UnRegisterPermDisablePolicyCallback(callbackWrap->AsObject());
}

/*
 * @tc.name: Callback_DeviceLevel_UserIdMinus1
 * @tc.desc: Device-level change callback has userId=-1
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, Callback_DeviceLevel_UserIdMinus1, TestSize.Level2)
{
    PermissionRecordManager::GetInstance().SetDisablePolicy("ohos.permission.CAMERA", false, -1);
    std::vector<std::string> permList = {"ohos.permission.CAMERA"};
    auto callback = std::make_shared<UserCameraMuteCallbackTest>(permList);
    sptr<PermDisablePolicyChangeCallback> callbackWrap =
        new (std::nothrow) PermDisablePolicyChangeCallback(callback);
    ASSERT_NE(nullptr, callbackWrap);
    EXPECT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().RegisterPermDisablePolicyCallback(
        GetSelfTokenID(), permList, callbackWrap->AsObject()));

    PermissionRecordManager::GetInstance().SetDisablePolicy("ohos.permission.CAMERA", true);
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    EXPECT_EQ(-1, callback->receivedUserId);

    PermissionRecordManager::GetInstance().SetDisablePolicy("ohos.permission.CAMERA", false);
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    PermissionRecordManager::GetInstance().UnRegisterPermDisablePolicyCallback(callbackWrap->AsObject());
}

/*
 * @tc.name: Callback_Parcel_UserId001
 * @tc.desc: PermDisablePolicyParcel marshalling includes userId field
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, Callback_Parcel_UserId001, TestSize.Level1)
{
    PermDisablePolicyInfo info("ohos.permission.CAMERA", true, 105);
    EXPECT_EQ(105, info.userId);

    Parcel parcelOut;
    PermDisablePolicyParcel srcParcel;
    srcParcel.info = info;
    EXPECT_TRUE(srcParcel.Marshalling(parcelOut));

    parcelOut.RewindRead(0);
    PermDisablePolicyParcel* dstParcel = PermDisablePolicyParcel::Unmarshalling(parcelOut);
    ASSERT_NE(nullptr, dstParcel);
    EXPECT_EQ(105, dstParcel->info.userId);
    EXPECT_EQ("ohos.permission.CAMERA", dstParcel->info.permissionName);
    EXPECT_TRUE(dstParcel->info.isDisable);
    delete dstParcel;
}

/*
 * @tc.name: RemoveUserLevelDisablePolicy_OnUserRemoved
 * @tc.desc: User removal clears policy from DB and cache (AC-4.3)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, RemoveUserLevelDisablePolicy_OnUserRemoved, TestSize.Level1)
{
    int32_t userId = 106;
    PermissionRecordManager::GetInstance().SetDisablePolicy("ohos.permission.CAMERA", false, -1);
    PermissionRecordManager::GetInstance().SetDisablePolicy("ohos.permission.CAMERA", true, userId);
    EXPECT_TRUE(PermissionRecordManager::GetInstance().GetCacheDisablePolicy("ohos.permission.CAMERA", userId));
    PermissionRecordManager::GetInstance().RemoveUserLevelDisablePolicy(userId);
    EXPECT_FALSE(PermissionRecordManager::GetInstance().GetCacheDisablePolicy("ohos.permission.CAMERA", userId));
}

/*
 * @tc.name: RemoveUserLevelDisablePolicy_InvalidUserId
 * @tc.desc: RemoveUserLevelDisablePolicy with invalid userId (< 0) should not clear device-level policy
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, RemoveUserLevelDisablePolicy_InvalidUserId, TestSize.Level1)
{
    // Set device-level disable policy
    PermissionRecordManager::GetInstance().SetDisablePolicy("ohos.permission.CAMERA", true);
    EXPECT_TRUE(PermissionRecordManager::GetInstance().GetCacheDisablePolicy("ohos.permission.CAMERA", -1));
    // Invalid userId (-1 = device level) should be rejected by RemoveUserLevelDisablePolicy
    PermissionRecordManager::GetInstance().RemoveUserLevelDisablePolicy(-1);
    // Device-level policy must still be present
    EXPECT_TRUE(PermissionRecordManager::GetInstance().GetCacheDisablePolicy("ohos.permission.CAMERA", -1));
    // Cleanup
    PermissionRecordManager::GetInstance().SetDisablePolicy("ohos.permission.CAMERA", false);
}

/*
 * @tc.name: SetDisablePolicy_FullLifecycle_SetQueryUnsetQuery
 * @tc.desc: Full lifecycle: set disable -> query true -> unset -> query false
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, SetDisablePolicy_FullLifecycle_SetQueryUnsetQuery, TestSize.Level1)
{
    int32_t userId = 107;
    PermissionRecordManager::GetInstance().SetDisablePolicy("ohos.permission.CAMERA", false, -1);
    PermissionRecordManager::GetInstance().SetDisablePolicy("ohos.permission.CAMERA", false, userId);
    EXPECT_EQ(Constant::SUCCESS,
        PermissionRecordManager::GetInstance().SetDisablePolicy("ohos.permission.CAMERA", true, userId));
    bool isDisable = false;
    EXPECT_EQ(Constant::SUCCESS,
        PermissionRecordManager::GetInstance().GetDisablePolicy("ohos.permission.CAMERA", isDisable, -1));
    EXPECT_FALSE(isDisable);
    EXPECT_EQ(Constant::SUCCESS,
        PermissionRecordManager::GetInstance().GetDisablePolicy("ohos.permission.CAMERA", isDisable, userId));
    EXPECT_TRUE(isDisable);
    EXPECT_EQ(Constant::SUCCESS,
        PermissionRecordManager::GetInstance().SetDisablePolicy("ohos.permission.CAMERA", false, userId));
    EXPECT_EQ(Constant::SUCCESS,
        PermissionRecordManager::GetInstance().GetDisablePolicy("ohos.permission.CAMERA", isDisable, userId));
    EXPECT_FALSE(isDisable);
}

/*
 * @tc.name: GetDisablePolicy_DeviceDisabled_UserUnset_StillDisabled
 * @tc.desc: Device disabled + user unset -> query user returns true (device overrides)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, GetDisablePolicy_DeviceDisabled_UserUnset_StillDisabled, TestSize.Level1)
{
    int32_t userId = 108;
    PermissionRecordManager::GetInstance().SetDisablePolicy("ohos.permission.CAMERA", true);
    EXPECT_EQ(Constant::SUCCESS,
        PermissionRecordManager::GetInstance().SetDisablePolicy("ohos.permission.CAMERA", false, userId));
    bool isDisable = false;
    EXPECT_EQ(Constant::SUCCESS,
        PermissionRecordManager::GetInstance().GetDisablePolicy("ohos.permission.CAMERA", isDisable, userId));
    EXPECT_TRUE(isDisable);
    PermissionRecordManager::GetInstance().SetDisablePolicy("ohos.permission.CAMERA", false);
}

/*
 * @tc.name: GetDisablePolicy_GlobalUnset_DoesNotCascadeToUser
 * @tc.desc: Global un-disable does not cascade to user level; user policy remains
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, GetDisablePolicy_GlobalUnset_DoesNotCascadeToUser, TestSize.Level1)
{
    int32_t userId = 109;
    PermissionRecordManager::GetInstance().SetDisablePolicy("ohos.permission.CAMERA", false, -1);
    PermissionRecordManager::GetInstance().SetDisablePolicy("ohos.permission.CAMERA", false, userId);
    EXPECT_EQ(Constant::SUCCESS,
        PermissionRecordManager::GetInstance().SetDisablePolicy("ohos.permission.CAMERA", true, userId));
    bool isDisable = false;
    EXPECT_EQ(Constant::SUCCESS,
        PermissionRecordManager::GetInstance().GetDisablePolicy("ohos.permission.CAMERA", isDisable, userId));
    EXPECT_TRUE(isDisable);
    EXPECT_EQ(Constant::SUCCESS,
        PermissionRecordManager::GetInstance().SetDisablePolicy("ohos.permission.CAMERA", true, -1));
    EXPECT_EQ(Constant::SUCCESS,
        PermissionRecordManager::GetInstance().GetDisablePolicy("ohos.permission.CAMERA", isDisable, userId));
    EXPECT_TRUE(isDisable);
    EXPECT_EQ(Constant::SUCCESS,
        PermissionRecordManager::GetInstance().SetDisablePolicy("ohos.permission.CAMERA", false, -1));
    EXPECT_EQ(Constant::SUCCESS,
        PermissionRecordManager::GetInstance().GetDisablePolicy("ohos.permission.CAMERA", isDisable, userId));
    EXPECT_TRUE(isDisable);
    PermissionRecordManager::GetInstance().SetDisablePolicy("ohos.permission.CAMERA", false, userId);
}

/*
 * @tc.name: SetDisablePolicy_UnsupportedPermission
 * @tc.desc: SetDisablePolicy with a valid but unsupported permission (LOCATION) returns ERR_PERMISSION_NOT_SUPPORT
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, SetDisablePolicy_UnsupportedPermission, TestSize.Level1)
{
    EXPECT_EQ(PrivacyError::ERR_PERMISSION_NOT_SUPPORT,
        PermissionRecordManager::GetInstance().SetDisablePolicy("ohos.permission.LOCATION", true, 100));
    EXPECT_EQ(PrivacyError::ERR_PERMISSION_NOT_SUPPORT,
        PermissionRecordManager::GetInstance().SetDisablePolicy("ohos.permission.LOCATION", true, -1));
}

/*
 * @tc.name: SetDisablePolicy_InvalidPermissionName
 * @tc.desc: SetDisablePolicy with a non-existent permission name returns ERR_PERMISSION_NOT_EXIST
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, SetDisablePolicy_InvalidPermissionName, TestSize.Level1)
{
    EXPECT_EQ(PrivacyError::ERR_PERMISSION_NOT_EXIST,
        PermissionRecordManager::GetInstance().SetDisablePolicy("ohos.permission.NON_EXISTENT", true, 100));
    EXPECT_EQ(PrivacyError::ERR_PERMISSION_NOT_EXIST,
        PermissionRecordManager::GetInstance().SetDisablePolicy("", true, -1));
}

/*
 * @tc.name: GetDisablePolicy_UnsupportedPermission
 * @tc.desc: GetDisablePolicy with a valid but unsupported permission returns ERR_PERMISSION_NOT_SUPPORT
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, GetDisablePolicy_UnsupportedPermission, TestSize.Level1)
{
    bool isDisable = false;
    EXPECT_EQ(PrivacyError::ERR_PERMISSION_NOT_SUPPORT,
        PermissionRecordManager::GetInstance().GetDisablePolicy("ohos.permission.LOCATION", isDisable, 100));
}

/*
 * @tc.name: GetDisablePolicy_InvalidUserId
 * @tc.desc: GetDisablePolicy with invalid userId (< -1) returns ERR_PARAM_INVALID
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, GetDisablePolicy_InvalidUserId, TestSize.Level1)
{
    bool isDisable = false;
    EXPECT_EQ(PrivacyError::ERR_PARAM_INVALID,
        PermissionRecordManager::GetInstance().GetDisablePolicy("ohos.permission.CAMERA", isDisable, -2));
}

/*
 * @tc.name: GetCacheDisablePolicy_InvalidPermissionName
 * @tc.desc: GetCacheDisablePolicy(string) with invalid permission name returns false
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, GetCacheDisablePolicy_InvalidPermissionName, TestSize.Level1)
{
    EXPECT_FALSE(PermissionRecordManager::GetInstance().GetCacheDisablePolicy("ohos.permission.NON_EXISTENT", 100));
    EXPECT_FALSE(PermissionRecordManager::GetInstance().GetCacheDisablePolicy("", -1));
}

/*
 * @tc.name: SetDisablePolicy_AddOrReplaceDbFail
 * @tc.desc: DB AddOrReplace failure (isDisable=true) returns ERR_DATABASE_OPERATE_FAILED and cache not updated
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, SetDisablePolicy_AddOrReplaceDbFail, TestSize.Level2)
{
    int32_t userId = 200;
    PermissionRecordManager::GetInstance().SetDisablePolicy("ohos.permission.CAMERA", false, userId);
    EXPECT_FALSE(PermissionRecordManager::GetInstance().GetCacheDisablePolicy("ohos.permission.CAMERA", userId));

    auto backup = PermissionUsedRecordDb::GetInstance().dataTypeToSqlTable_;
    PermissionUsedRecordDb::GetInstance().dataTypeToSqlTable_.clear();
    EXPECT_EQ(PrivacyError::ERR_DATABASE_OPERATE_FAILED,
        PermissionRecordManager::GetInstance().SetDisablePolicy("ohos.permission.CAMERA", true, userId));
    EXPECT_FALSE(PermissionRecordManager::GetInstance().GetCacheDisablePolicy("ohos.permission.CAMERA", userId));
    PermissionUsedRecordDb::GetInstance().dataTypeToSqlTable_ = backup;
    PermissionRecordManager::GetInstance().SetDisablePolicy("ohos.permission.CAMERA", false, userId);
}

/*
 * @tc.name: RemoveUserLevelDisablePolicy_DbFail
 * @tc.desc: DB Remove failure in RemoveUserLevelDisablePolicy does not clear cache
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, RemoveUserLevelDisablePolicy_DbFail, TestSize.Level2)
{
    int32_t userId = 201;
    PermissionRecordManager::GetInstance().SetDisablePolicy("ohos.permission.CAMERA", true, userId);
    EXPECT_TRUE(PermissionRecordManager::GetInstance().GetCacheDisablePolicy("ohos.permission.CAMERA", userId));

    auto backup = PermissionUsedRecordDb::GetInstance().dataTypeToSqlTable_;
    PermissionUsedRecordDb::GetInstance().dataTypeToSqlTable_.clear();
    PermissionRecordManager::GetInstance().RemoveUserLevelDisablePolicy(userId);
    EXPECT_TRUE(PermissionRecordManager::GetInstance().GetCacheDisablePolicy("ohos.permission.CAMERA", userId));
    PermissionUsedRecordDb::GetInstance().dataTypeToSqlTable_ = backup;
    PermissionRecordManager::GetInstance().SetDisablePolicy("ohos.permission.CAMERA", false, userId);
}

#ifdef MAX_COUNT_TEST
class DisablePolicyChangeCallbackTest : public DisablePolicyChangeCallback {
public:
    explicit DisablePolicyChangeCallbackTest(const std::vector<std::string> &permList)
        : DisablePolicyChangeCallback(permList) {}

    ~DisablePolicyChangeCallbackTest() {}

    virtual void PermDisablePolicyCallback(const PermDisablePolicyInfo& info)
    {
        permissionName = info.permissionName;
        isDisable = info.isDisable;

        GTEST_LOG_(INFO) << "Receive callback: " << permissionName << " set to " << (isDisable? "true" : "false");
    }

    std::string permissionName = "ohos.permission.INVALID";
    bool isDisable = false;
};

/**
 * @tc.name: RegisterPermDisablePolicyCallback001
 * @tc.desc: RegisterPermDisablePolicyCallback with exceed limitation.
 * @tc.type: FUNC
 * @tc.require: issueI5RWX8
 */
HWTEST_F(PermissionRecordManagerTest, RegisterPermDisablePolicyCallback001, TestSize.Level0)
{
    std::vector<std::string> permList = { "ohos.permission.CAMERA" };
    std::vector<sptr<PermDisablePolicyChangeCallback>> callbacks;

    for (size_t i = 0; i < MAX_CALLBACK_SIZE_TEST; ++i) {
        auto callback = std::make_shared<DisablePolicyChangeCallbackTest>(permList);
        EXPECT_NE(nullptr, callback);

        sptr<PermDisablePolicyChangeCallback> callbackWrap =
            new (std::nothrow) PermDisablePolicyChangeCallback(callback);
        EXPECT_NE(nullptr, callbackWrap);

        EXPECT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().RegisterPermDisablePolicyCallback(
            GetSelfTokenID(), permList, callbackWrap->AsObject()));
        callbacks.emplace_back(callbackWrap);
    }

    auto callback = std::make_shared<DisablePolicyChangeCallbackTest>(permList);
    EXPECT_NE(nullptr, callback);
    sptr<PermDisablePolicyChangeCallback> callbackWrap = new (std::nothrow) PermDisablePolicyChangeCallback(callback);
    EXPECT_NE(nullptr, callbackWrap);
    EXPECT_EQ(PrivacyError::ERR_CALLBACKS_EXCEED_LIMITATION,
        PermissionRecordManager::GetInstance().RegisterPermDisablePolicyCallback(
            GetSelfTokenID(), permList, callbackWrap->AsObject()));

    for (size_t i = 0; i < callbacks.size(); ++i) {
        EXPECT_EQ(RET_SUCCESS,
            PermissionRecordManager::GetInstance().UnRegisterPermDisablePolicyCallback(callbacks[i]->AsObject()));
    }
}
#endif

namespace {
static const std::string CAMERA_PERMISSION_NAME = "ohos.permission.CAMERA";
static const std::string DVR_CAMERA_PERMISSION_NAME = "ohos.permission.DVRCAMERA";
static const std::string CAMERA_BACKGROUND_PERMISSION_NAME = "ohos.permission.CAMERA_BACKGROUND";

static PermissionStateFull g_cameraBackgroundState = {
    .permissionName = "ohos.permission.CAMERA_BACKGROUND",
    .isGeneral = true,
    .resDeviceID = {"local"},
    .grantStatus = {PermissionState::PERMISSION_GRANTED},
    .grantFlags = {1}
};

static HapPolicyParams g_PolicyPramsCameraBackground = {
    .apl = APL_SYSTEM_CORE,
    .domain = "test.domain.camera.background",
    .permList = {},
    .permStateList = {g_cameraBackgroundState}
};

static HapInfoParams g_InfoParmsCameraBackground = {
    .userID = 1,
    .bundleName = "ohos.privacy_test.camerabackground",
    .instIndex = 0,
    .appIDDesc = "privacy_test.camerabackground"
};

static AppStateData MakeAppStateData(AccessTokenID tokenId, int32_t pid, ApplicationState state)
{
    AppStateData appStateData;
    appStateData.accessTokenId = tokenId;
    appStateData.pid = pid;
    appStateData.state = static_cast<int32_t>(state);
    return appStateData;
}

static int32_t GetStartRecordStatus(AccessTokenID tokenId, int32_t pid, int32_t opCode)
{
    for (const auto& record : PermissionRecordManager::GetInstance().startRecordList_) {
        if ((record.tokenId == tokenId) && (record.pid == pid) && (record.opCode == opCode)) {
            return record.status;
        }
    }
    return PERM_INACTIVE;
}

static bool HasStartRecord(AccessTokenID tokenId, int32_t pid, int32_t opCode)
{
    for (const auto& record : PermissionRecordManager::GetInstance().startRecordList_) {
        if ((record.tokenId == tokenId) && (record.pid == pid) && (record.opCode == opCode)) {
            return true;
        }
    }
    return false;
}
}

/**
 * @tc.name: DvrOpcodeRegistered001
 * @tc.desc: DVRCAMERA is registered in the permission opcode map bidirectionally.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, DvrOpcodeRegistered001, TestSize.Level0)
{
    int32_t opCode = Constant::OP_INVALID;
    ASSERT_TRUE(Constant::TransferPermissionToOpcode(DVR_CAMERA_PERMISSION_NAME, opCode));
    EXPECT_EQ(Constant::OP_DVRCAMERA, opCode);

    std::string permissionName;
    ASSERT_TRUE(Constant::TransferOpcodeToPermission(Constant::OP_DVRCAMERA, permissionName));
    EXPECT_EQ(DVR_CAMERA_PERMISSION_NAME, permissionName);

    EXPECT_TRUE(Constant::IsPrivacyPermission(DVR_CAMERA_PERMISSION_NAME));
}

/**
 * @tc.name: IsCameraPermissionGroup001
 * @tc.desc: only CAMERA and DVRCAMERA belong to camera type permission.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, IsCameraPermissionGroup001, TestSize.Level0)
{
    EXPECT_TRUE(Constant::IsCameraPermissionGroup(CAMERA_PERMISSION_NAME));
    EXPECT_TRUE(Constant::IsCameraPermissionGroup(DVR_CAMERA_PERMISSION_NAME));
    EXPECT_FALSE(Constant::IsCameraPermissionGroup("ohos.permission.MICROPHONE"));
    EXPECT_FALSE(Constant::IsCameraPermissionGroup("ohos.permission.READ_CALENDAR"));
    EXPECT_FALSE(Constant::IsCameraPermissionGroup(""));
}

/**
 * @tc.name: DvrBackgroundNoPermDenied001
 * @tc.desc: hap without CAMERA_BACKGROUND is denied to use dvr camera in background.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, DvrBackgroundNoPermDenied001, TestSize.Level0)
{
    AccessTokenID tokenId = GetBundleATokenId();
    ASSERT_NE(INVALID_TOKENID, tokenId);
    // test hap is never in foreground, GetAppStatus returns background by default
    EXPECT_FALSE(PermissionRecordManager::GetInstance().IsAllowedUsingPermission(
        tokenId, DVR_CAMERA_PERMISSION_NAME, TEST_PID_1));
}

/**
 * @tc.name: DvrBackgroundWithPermAllowed001
 * @tc.desc: hap granted CAMERA_BACKGROUND is allowed to use dvr camera in background,
 *           same rule as CAMERA.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, DvrBackgroundWithPermAllowed001, TestSize.Level0)
{
    AccessTokenIDEx tokenIdEx = PrivacyTestCommon::AllocTestHapToken(
        g_InfoParmsCameraBackground, g_PolicyPramsCameraBackground);
    ASSERT_NE(INVALID_TOKENID, tokenIdEx.tokenIdExStruct.tokenID);
    AccessTokenID tokenId = tokenIdEx.tokenIdExStruct.tokenID;

    EXPECT_EQ(PERMISSION_GRANTED, AccessTokenKit::VerifyAccessToken(tokenId, CAMERA_BACKGROUND_PERMISSION_NAME));
    EXPECT_TRUE(PermissionRecordManager::GetInstance().IsAllowedUsingPermission(
        tokenId, DVR_CAMERA_PERMISSION_NAME, TEST_PID_1));
    EXPECT_TRUE(PermissionRecordManager::GetInstance().IsAllowedUsingPermission(
        tokenId, CAMERA_PERMISSION_NAME, TEST_PID_1));

    PrivacyTestCommon::DeleteTestHapToken(tokenId);
    PermissionRecordManager::GetInstance().RemovePermissionUsedRecords(tokenId);
}

/**
 * @tc.name: CameraPrivacyControlEnhance001
 * @tc.desc: camera usage is denied when off-screen privacy control is enabled and screen
 *           is off, allowed when switch off or screen on. Lock status does not affect it.
 * @tc.type: FUNC
 * @tc.require: TDD coverage
 */
HWTEST_F(PermissionRecordManagerTest, CameraPrivacyControlEnhance001, TestSize.Level0)
{
    AccessTokenIDEx tokenIdEx = PrivacyTestCommon::AllocTestHapToken(
        g_InfoParmsCameraBackground, g_PolicyPramsCameraBackground);
    ASSERT_NE(INVALID_TOKENID, tokenIdEx.tokenIdExStruct.tokenID);
    AccessTokenID tokenId = tokenIdEx.tokenIdExStruct.tokenID;
    auto& recordManager = PermissionRecordManager::GetInstance();

    // keep original lock/screen state to restore after test
    int32_t originLockStatus = recordManager.GetLockScreenStatus();
    bool originScreenOn = recordManager.IsScreenOn();

    // switch off: camera allowed even when screen locked and off
    recordManager.cameraPrivacyControlEnhanceEnable_ = false;
    recordManager.SetLockScreenStatus(LockScreenStatusChangeType::PERM_ACTIVE_IN_LOCKED);
    recordManager.SetScreenOn(false);
    EXPECT_TRUE(recordManager.IsAllowedUsingPermission(tokenId, CAMERA_PERMISSION_NAME, TEST_PID_1));

    // switch on, screen locked but on: camera allowed, lock status alone does not deny
    recordManager.cameraPrivacyControlEnhanceEnable_ = true;
    recordManager.SetScreenOn(true);
    EXPECT_TRUE(recordManager.IsAllowedUsingPermission(tokenId, CAMERA_PERMISSION_NAME, TEST_PID_1));

    // switch on, screen locked and off: denied
    recordManager.SetScreenOn(false);
    EXPECT_FALSE(recordManager.IsAllowedUsingPermission(tokenId, CAMERA_PERMISSION_NAME, TEST_PID_1));

    // switch on, screen off but unlocked: denied
    recordManager.SetLockScreenStatus(LockScreenStatusChangeType::PERM_ACTIVE_IN_UNLOCKED);
    EXPECT_FALSE(recordManager.IsAllowedUsingPermission(tokenId, CAMERA_PERMISSION_NAME, TEST_PID_1));

    // switch on, screen unlocked and on: allowed
    recordManager.SetScreenOn(true);
    EXPECT_TRUE(recordManager.IsAllowedUsingPermission(tokenId, CAMERA_PERMISSION_NAME, TEST_PID_1));

    // restore states
    recordManager.cameraPrivacyControlEnhanceEnable_ = false;
    recordManager.SetLockScreenStatus(originLockStatus);
    recordManager.SetScreenOn(originScreenOn);

    PrivacyTestCommon::DeleteTestHapToken(tokenId);
    PermissionRecordManager::GetInstance().RemovePermissionUsedRecords(tokenId);
}

/**
 * @tc.name: CameraPrivacyControlEnhance002
 * @tc.desc: SetScreenOn/IsScreenOn cache and direct query work as expected.
 * @tc.type: FUNC
 * @tc.require: TDD coverage
 */
HWTEST_F(PermissionRecordManagerTest, CameraPrivacyControlEnhance002, TestSize.Level0)
{
    auto& recordManager = PermissionRecordManager::GetInstance();
    bool originScreenOn = recordManager.IsScreenOn();
    bool originSwitch = recordManager.cameraPrivacyControlEnhanceEnable_;

    recordManager.SetScreenOn(false);
    EXPECT_FALSE(recordManager.IsScreenOn());
    recordManager.SetScreenOn(true);
    EXPECT_TRUE(recordManager.IsScreenOn());

    // direct query branch, power manager IPC on device
    bool ipcScreenOn = recordManager.IsScreenOn(true);
    GTEST_LOG_(INFO) << "IsScreenOn(true) result: " << ipcScreenOn;

    // no customized config file deployed, reload keeps current switch value
    recordManager.cameraPrivacyControlEnhanceEnable_ = true;
    recordManager.GetConfigValue();
    EXPECT_TRUE(recordManager.cameraPrivacyControlEnhanceEnable_);

    recordManager.cameraPrivacyControlEnhanceEnable_ = originSwitch;
    recordManager.SetScreenOn(originScreenOn);
}

#ifdef COMMON_EVENT_SERVICE_ENABLE
/**
 * @tc.name: CameraPrivacyControlEnhance003
 * @tc.desc: SCREEN_OFF/SCREEN_ON events update screen cache, camera stream cut
 *           callback is executed only when enhancement switch is on.
 * @tc.type: FUNC
 * @tc.require: TDD coverage
 */
HWTEST_F(PermissionRecordManagerTest, CameraPrivacyControlEnhance003, TestSize.Level0)
{
    auto& recordManager = PermissionRecordManager::GetInstance();
    int32_t originLockStatus = recordManager.GetLockScreenStatus();
    bool originScreenOn = recordManager.IsScreenOn();
    bool originSwitch = recordManager.cameraPrivacyControlEnhanceEnable_;

    EventFwk::MatchingSkills skills;
    skills.AddEvent(EventFwk::CommonEventSupport::COMMON_EVENT_SCREEN_OFF);
    skills.AddEvent(EventFwk::CommonEventSupport::COMMON_EVENT_SCREEN_ON);
    EventFwk::CommonEventSubscribeInfo info(skills);
    PrivacyCommonEventSubscriber subscriber(info);

    EventFwk::CommonEventData dataOff;
    AAFwk::Want wantOff;
    wantOff.SetAction(EventFwk::CommonEventSupport::COMMON_EVENT_SCREEN_OFF);
    dataOff.SetWant(wantOff);
    EventFwk::CommonEventData dataOn;
    AAFwk::Want wantOn;
    wantOn.SetAction(EventFwk::CommonEventSupport::COMMON_EVENT_SCREEN_ON);
    dataOn.SetWant(wantOn);

    // switch off: SCREEN_OFF only updates cache, no camera callback
    auto cameraCallbackMap = recordManager.cameraCallbackMap_; // backup
    auto callbackPtr = std::make_shared<PermissionRecordManagerTestCb1>();
    auto callbackWrap = new (std::nothrow) StateChangeCallback(callbackPtr);
    ASSERT_NE(nullptr, callbackPtr);
    ASSERT_NE(nullptr, callbackWrap);
    recordManager.cameraCallbackMap_.EnsureInsert(
        recordManager.GetUniqueId(RANDOM_TOKENID, -1), callbackWrap->AsObject());

    recordManager.cameraPrivacyControlEnhanceEnable_ = false;
    recordManager.SetScreenOn(true);
    subscriber.OnReceiveEvent(dataOff);
    EXPECT_FALSE(recordManager.IsScreenOn());
    EXPECT_EQ(0, callbackPtr->notifyCount_);

    // SCREEN_ON restores cache
    subscriber.OnReceiveEvent(dataOn);
    EXPECT_TRUE(recordManager.IsScreenOn());

    // switch on: SCREEN_OFF cuts camera stream
    recordManager.cameraPrivacyControlEnhanceEnable_ = true;
    subscriber.OnReceiveEvent(dataOff);
    EXPECT_FALSE(recordManager.IsScreenOn());
    EXPECT_EQ(1, callbackPtr->notifyCount_);
    EXPECT_FALSE(callbackPtr->isShow_);

    // restore
    recordManager.cameraCallbackMap_ = cameraCallbackMap; // recovery
    recordManager.cameraPrivacyControlEnhanceEnable_ = originSwitch;
    recordManager.SetLockScreenStatus(originLockStatus);
    recordManager.SetScreenOn(originScreenOn);
}
#endif

/**
 * @tc.name: DvrNativeDenied001
 * @tc.desc: native target is denied for dvr camera permission.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, DvrNativeDenied001, TestSize.Level0)
{
    EXPECT_FALSE(PermissionRecordManager::GetInstance().IsAllowedUsingPermission(
        g_nativeToken, DVR_CAMERA_PERMISSION_NAME, TEST_PID_1));
}

/**
 * @tc.name: DvrStartStopRecord001
 * @tc.desc: start and stop using dvr camera records active state correctly.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, DvrStartStopRecord001, TestSize.Level0)
{
    AccessTokenID tokenId = GetBundleATokenId();
    ASSERT_NE(INVALID_TOKENID, tokenId);
    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(tokenId, TEST_PID_1, DVR_CAMERA_PERMISSION_NAME), CALLER_PID));
    EXPECT_TRUE(HasStartRecord(tokenId, TEST_PID_1, Constant::OP_DVRCAMERA));

    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StopUsingPermission(
        tokenId, TEST_PID_1, DVR_CAMERA_PERMISSION_NAME, CALLER_PID));
    EXPECT_FALSE(HasStartRecord(tokenId, TEST_PID_1, Constant::OP_DVRCAMERA));
}

/**
 * @tc.name: DvrUsedType001
 * @tc.desc: add used record with security component type persists used type by opCode.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, DvrUsedType001, TestSize.Level0)
{
    AccessTokenID tokenId = GetBundleATokenId();
    ASSERT_NE(INVALID_TOKENID, tokenId);
    // used type is persisted on the AddPermissionUsedRecord path, StartUsingPermission only registers active state
    AddPermParamInfo info = {
        .tokenId = tokenId,
        .permissionName = DVR_CAMERA_PERMISSION_NAME,
        .successCount = 1,
        .type = PermissionUsedType::SECURITY_COMPONENT_TYPE,
    };
    ASSERT_EQ(Constant::SUCCESS, PermissionRecordManager::GetInstance().AddPermissionUsedRecord(info));
    sleep(1); // wait for async DB write to complete

    GenericValues conditionValue;
    conditionValue.Put(PrivacyFiledConst::FIELD_TOKEN_ID, static_cast<int32_t>(tokenId));
    conditionValue.Put(PrivacyFiledConst::FIELD_PERMISSION_CODE, static_cast<int32_t>(Constant::OP_DVRCAMERA));
    std::vector<GenericValues> results;
    EXPECT_EQ(PermissionUsedRecordDb::SUCCESS, PermissionUsedRecordDb::GetInstance().Query(
        PermissionUsedRecordDb::DataType::PERMISSION_USED_TYPE, conditionValue, results));
    EXPECT_FALSE(results.empty());
}

/**
 * @tc.name: DvrCallbackNoOverwrite001
 * @tc.desc: callbacks of CAMERA and DVRCAMERA for same token+pid are registered independently
 *           and both receive the lock screen notification.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, DvrCallbackNoOverwrite001, TestSize.Level0)
{
    AccessTokenID tokenId = GetBundleATokenId();
    ASSERT_NE(INVALID_TOKENID, tokenId);

    auto cameraCb = std::make_shared<PermissionRecordManagerTestCb1>();
    auto cameraWrap = new (std::nothrow) StateChangeCallback(cameraCb);
    ASSERT_NE(nullptr, cameraWrap);
    auto dvrCb = std::make_shared<PermissionRecordManagerTestCb1>();
    auto dvrWrap = new (std::nothrow) StateChangeCallback(dvrCb);
    ASSERT_NE(nullptr, dvrWrap);

    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(tokenId, TEST_PID_1, CAMERA_PERMISSION_NAME), cameraWrap->AsObject(), CALLER_PID));
    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(tokenId, TEST_PID_1, DVR_CAMERA_PERMISSION_NAME), dvrWrap->AsObject(), CALLER_PID));

    PermissionRecordManager::GetInstance().ExecuteAllCameraExecuteCallback();
    EXPECT_FALSE(cameraCb->isShow_);
    EXPECT_FALSE(dvrCb->isShow_);
    EXPECT_EQ(1, cameraCb->notifyCount_);
    EXPECT_EQ(1, dvrCb->notifyCount_);

    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StopUsingPermission(
        tokenId, TEST_PID_1, CAMERA_PERMISSION_NAME, CALLER_PID));
    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StopUsingPermission(
        tokenId, TEST_PID_1, DVR_CAMERA_PERMISSION_NAME, CALLER_PID));
}

/**
 * @tc.name: DvrStopCameraKeepsDvrCallback001
 * @tc.desc: stopping CAMERA does not erase the DVRCAMERA callback of the same token+pid.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, DvrStopCameraKeepsDvrCallback001, TestSize.Level0)
{
    AccessTokenID tokenId = GetBundleATokenId();
    ASSERT_NE(INVALID_TOKENID, tokenId);

    auto cameraCb = std::make_shared<PermissionRecordManagerTestCb1>();
    auto cameraWrap = new (std::nothrow) StateChangeCallback(cameraCb);
    ASSERT_NE(nullptr, cameraWrap);
    auto dvrCb = std::make_shared<PermissionRecordManagerTestCb1>();
    auto dvrWrap = new (std::nothrow) StateChangeCallback(dvrCb);
    ASSERT_NE(nullptr, dvrWrap);

    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(tokenId, TEST_PID_1, CAMERA_PERMISSION_NAME), cameraWrap->AsObject(), CALLER_PID));
    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(tokenId, TEST_PID_1, DVR_CAMERA_PERMISSION_NAME), dvrWrap->AsObject(), CALLER_PID));

    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StopUsingPermission(
        tokenId, TEST_PID_1, CAMERA_PERMISSION_NAME, CALLER_PID));

    cameraCb->isShow_ = true;
    dvrCb->isShow_ = true;
    PermissionRecordManager::GetInstance().ExecuteAllCameraExecuteCallback();
    EXPECT_TRUE(cameraCb->isShow_); // camera callback is erased, no more notification
    EXPECT_FALSE(dvrCb->isShow_);   // dvr callback is kept and still notified

    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StopUsingPermission(
        tokenId, TEST_PID_1, DVR_CAMERA_PERMISSION_NAME, CALLER_PID));
}

/**
 * @tc.name: DvrStopCleansOwnCallback001
 * @tc.desc: stopping DVRCAMERA erases its own callback registration.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, DvrStopCleansOwnCallback001, TestSize.Level0)
{
    AccessTokenID tokenId = GetBundleATokenId();
    ASSERT_NE(INVALID_TOKENID, tokenId);

    auto dvrCb = std::make_shared<PermissionRecordManagerTestCb1>();
    auto dvrWrap = new (std::nothrow) StateChangeCallback(dvrCb);
    ASSERT_NE(nullptr, dvrWrap);

    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(tokenId, TEST_PID_1, DVR_CAMERA_PERMISSION_NAME), dvrWrap->AsObject(), CALLER_PID));
    PermissionRecordManager::GetInstance().ExecuteAllCameraExecuteCallback();
    EXPECT_FALSE(dvrCb->isShow_);

    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StopUsingPermission(
        tokenId, TEST_PID_1, DVR_CAMERA_PERMISSION_NAME, CALLER_PID));

    dvrCb->isShow_ = true;
    PermissionRecordManager::GetInstance().ExecuteAllCameraExecuteCallback();
    EXPECT_TRUE(dvrCb->isShow_); // no more notification after stop
}

/**
 * @tc.name: DvrBackgroundExempt001
 * @tc.desc: hap granted CAMERA_BACKGROUND keeps using dvr camera after switching to background:
 *           record transits to background status and no stop notification is sent.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, DvrBackgroundExempt001, TestSize.Level0)
{
    AccessTokenIDEx tokenIdEx = PrivacyTestCommon::AllocTestHapToken(
        g_InfoParmsCameraBackground, g_PolicyPramsCameraBackground);
    ASSERT_NE(INVALID_TOKENID, tokenIdEx.tokenIdExStruct.tokenID);
    AccessTokenID tokenId = tokenIdEx.tokenIdExStruct.tokenID;

    auto dvrCb = std::make_shared<PermissionRecordManagerTestCb1>();
    auto dvrWrap = new (std::nothrow) StateChangeCallback(dvrCb);
    ASSERT_NE(nullptr, dvrWrap);

    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(tokenId, TEST_PID_1, DVR_CAMERA_PERMISSION_NAME), dvrWrap->AsObject(), CALLER_PID));
    appStateObserver_->OnAppStateChanged(
        MakeAppStateData(tokenId, TEST_PID_1, ApplicationState::APP_STATE_FOREGROUND));
    usleep(500000); // 500000us = 0.5s
    ASSERT_EQ(PERM_ACTIVE_IN_FOREGROUND, GetStartRecordStatus(tokenId, TEST_PID_1, Constant::OP_DVRCAMERA));

    appStateObserver_->OnAppStateChanged(
        MakeAppStateData(tokenId, TEST_PID_1, ApplicationState::APP_STATE_BACKGROUND));
    usleep(500000); // 500000us = 0.5s
    EXPECT_EQ(PERM_ACTIVE_IN_BACKGROUND, GetStartRecordStatus(tokenId, TEST_PID_1, Constant::OP_DVRCAMERA));
    EXPECT_TRUE(dvrCb->isShow_); // no stop notification with CAMERA_BACKGROUND granted
    EXPECT_EQ(0, dvrCb->notifyCount_);

    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StopUsingPermission(
        tokenId, TEST_PID_1, DVR_CAMERA_PERMISSION_NAME, CALLER_PID));
    PrivacyTestCommon::DeleteTestHapToken(tokenId);
    PermissionRecordManager::GetInstance().RemovePermissionUsedRecords(tokenId);
}

#ifdef CAMERA_FLOAT_WINDOW_ENABLE
/**
 * @tc.name: DvrBackgroundStopNotify001
 * @tc.desc: hap without CAMERA_BACKGROUND receives stop notification when switching to background.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, DvrBackgroundStopNotify001, TestSize.Level0)
{
    AccessTokenID tokenId = GetBundleATokenId();
    ASSERT_NE(INVALID_TOKENID, tokenId);

    auto dvrCb = std::make_shared<PermissionRecordManagerTestCb1>();
    auto dvrWrap = new (std::nothrow) StateChangeCallback(dvrCb);
    ASSERT_NE(nullptr, dvrWrap);

    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(tokenId, TEST_PID_1, DVR_CAMERA_PERMISSION_NAME), dvrWrap->AsObject(), CALLER_PID));
    appStateObserver_->OnAppStateChanged(
        MakeAppStateData(tokenId, TEST_PID_1, ApplicationState::APP_STATE_FOREGROUND));
    usleep(500000); // 500000us = 0.5s
    ASSERT_EQ(PERM_ACTIVE_IN_FOREGROUND, GetStartRecordStatus(tokenId, TEST_PID_1, Constant::OP_DVRCAMERA));

    appStateObserver_->OnAppStateChanged(
        MakeAppStateData(tokenId, TEST_PID_1, ApplicationState::APP_STATE_BACKGROUND));
    usleep(500000); // 500000us = 0.5s
    EXPECT_FALSE(dvrCb->isShow_); // stop notification sent
    EXPECT_EQ(1, dvrCb->notifyCount_);
    EXPECT_NE(PERM_ACTIVE_IN_BACKGROUND, GetStartRecordStatus(tokenId, TEST_PID_1, Constant::OP_DVRCAMERA));

    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StopUsingPermission(
        tokenId, TEST_PID_1, DVR_CAMERA_PERMISSION_NAME, CALLER_PID));
}
#endif

/**
 * @tc.name: CameraBackgroundExemptRegression001
 * @tc.desc: hap granted CAMERA_BACKGROUND keeps using CAMERA after switching to background,
 *           regression of the exemption removed by 7f338e159 and restored.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, CameraBackgroundExemptRegression001, TestSize.Level0)
{
    AccessTokenIDEx tokenIdEx = PrivacyTestCommon::AllocTestHapToken(
        g_InfoParmsCameraBackground, g_PolicyPramsCameraBackground);
    ASSERT_NE(INVALID_TOKENID, tokenIdEx.tokenIdExStruct.tokenID);
    AccessTokenID tokenId = tokenIdEx.tokenIdExStruct.tokenID;

    auto cameraCb = std::make_shared<PermissionRecordManagerTestCb1>();
    auto cameraWrap = new (std::nothrow) StateChangeCallback(cameraCb);
    ASSERT_NE(nullptr, cameraWrap);

    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(tokenId, TEST_PID_1, CAMERA_PERMISSION_NAME), cameraWrap->AsObject(), CALLER_PID));
    appStateObserver_->OnAppStateChanged(
        MakeAppStateData(tokenId, TEST_PID_1, ApplicationState::APP_STATE_FOREGROUND));
    usleep(500000); // 500000us = 0.5s

    appStateObserver_->OnAppStateChanged(
        MakeAppStateData(tokenId, TEST_PID_1, ApplicationState::APP_STATE_BACKGROUND));
    usleep(500000); // 500000us = 0.5s
    EXPECT_EQ(PERM_ACTIVE_IN_BACKGROUND, GetStartRecordStatus(tokenId, TEST_PID_1, Constant::OP_CAMERA));
    EXPECT_TRUE(cameraCb->isShow_); // no stop notification with CAMERA_BACKGROUND granted
    EXPECT_EQ(0, cameraCb->notifyCount_);

    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StopUsingPermission(
        tokenId, TEST_PID_1, CAMERA_PERMISSION_NAME, CALLER_PID));
    PrivacyTestCommon::DeleteTestHapToken(tokenId);
    PermissionRecordManager::GetInstance().RemovePermissionUsedRecords(tokenId);
}

/**
 * @tc.name: DvrMuteSwitchNotAffect001
 * @tc.desc: camera global switch off does not affect dvr camera start.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, DvrMuteSwitchNotAffect001, TestSize.Level0)
{
    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().SetMutePolicy(
        PolicyType::PRIVACY, CallerType::CAMERA, true, RANDOM_TOKENID));

    AccessTokenID tokenId = GetBundleATokenId();
    ASSERT_NE(INVALID_TOKENID, tokenId);
    // dvr camera is not controlled by the camera switch
    EXPECT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StartUsingPermission(
        MakeInfo(tokenId, TEST_PID_1, DVR_CAMERA_PERMISSION_NAME), CALLER_PID));
    EXPECT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().StopUsingPermission(
        tokenId, TEST_PID_1, DVR_CAMERA_PERMISSION_NAME, CALLER_PID));

    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().SetMutePolicy(
        PolicyType::PRIVACY, CallerType::CAMERA, false, RANDOM_TOKENID));
}

/**
 * @tc.name: DvrDisablePolicyRejected001
 * @tc.desc: edm disable policy can not be set on dvr camera permission.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, DvrDisablePolicyRejected001, TestSize.Level0)
{
    EXPECT_EQ(PrivacyError::ERR_PERMISSION_NOT_SUPPORT,
        PermissionRecordManager::GetInstance().SetDisablePolicy(DVR_CAMERA_PERMISSION_NAME, true));
}

#ifdef ENABLE_AUTOMATION_CONTROL
/**
 * @tc.name: AddPermissionUsedRecord_AutomationControl_TargetTokenIdZero
 * @tc.desc: Add AUTOMATION_CONTROL record with targetTokenId=0, verify DB stores default values.
 * @tc.type: FUNC
 * @tc.require: AC-1.1
 */
HWTEST_F(PermissionRecordManagerTest, AddPermissionUsedRecord_AutomationControl_TargetTokenIdZero, TestSize.Level0)
{
    AccessTokenID tokenId = GetBundleATokenId();
    ASSERT_NE(INVALID_TOKENID, tokenId);

    AddPermParamInfo info;
    info.tokenId = tokenId;
    info.permissionName = "ohos.permission.AUTOMATION_CONTROL";
    info.successCount = 1;
    info.failCount = 0;
    info.targetTokenId = 0;
    EXPECT_EQ(PrivacyError::ERR_PARAM_INVALID,
        PermissionRecordManager::GetInstance().AddPermissionUsedRecord(info));
}

/**
 * @tc.name: AddPermissionUsedRecord_AutomationControl_ValidTargetTokenId
 * @tc.desc: Add AUTOMATION_CONTROL record with valid targetTokenId, verify server queries and stores bundle name.
 * @tc.type: FUNC
 * @tc.require: AC-1.2
 */
HWTEST_F(PermissionRecordManagerTest, AddPermissionUsedRecord_AutomationControl_ValidTargetTokenId, TestSize.Level0)
{
    AccessTokenID tokenId = GetBundleATokenId();
    ASSERT_NE(INVALID_TOKENID, tokenId);
    AccessTokenID targetTokenId = GetBundleATokenId();
    ASSERT_NE(INVALID_TOKENID, targetTokenId);

    AddPermParamInfo info;
    info.tokenId = tokenId;
    info.permissionName = "ohos.permission.AUTOMATION_CONTROL";
    info.successCount = 1;
    info.failCount = 0;
    info.targetTokenId = targetTokenId;
    EXPECT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().AddPermissionUsedRecord(info));

    PermissionUsedResult result = QueryUsedRecords(tokenId);
    ASSERT_EQ(1, static_cast<int32_t>(result.bundleRecords.size()));
    EXPECT_EQ(targetTokenId, result.bundleRecords[0].permissionRecords[0].targetTokenId);
    EXPECT_FALSE(result.bundleRecords[0].permissionRecords[0].targetBundleName.empty());
}

/**
 * @tc.name: AddPermissionUsedRecord_AutomationControl_InvalidTargetTokenId
 * @tc.desc: Add AUTOMATION_CONTROL record with invalid targetTokenId, verify returns ERR_PARAM_INVALID.
 * @tc.type: FUNC
 * @tc.require: AC-1.3
 */
HWTEST_F(PermissionRecordManagerTest, AddPermissionUsedRecord_AutomationControl_InvalidTargetTokenId, TestSize.Level0)
{
    AccessTokenID tokenId = GetBundleATokenId();
    ASSERT_NE(INVALID_TOKENID, tokenId);

    AddPermParamInfo info;
    info.tokenId = tokenId;
    info.permissionName = "ohos.permission.AUTOMATION_CONTROL";
    info.successCount = 1;
    info.failCount = 0;
    info.targetTokenId = RANDOM_TOKENID;
    EXPECT_EQ(PrivacyError::ERR_PARAM_INVALID,
        PermissionRecordManager::GetInstance().AddPermissionUsedRecord(info));
}

/**
 * @tc.name: AddPermissionUsedRecord_NonAutomationControl_TargetTokenIdIgnore
 * @tc.desc: Add non-AUTOMATION_CONTROL record with targetTokenId>0, verify targetTokenId is ignored.
 * @tc.type: FUNC
 * @tc.require: AC-1.4
 */
HWTEST_F(PermissionRecordManagerTest, AddPermissionUsedRecord_NonAutomationControl_TargetTokenIdIgnore, TestSize.Level0)
{
    AccessTokenID tokenId = GetBundleATokenId();
    ASSERT_NE(INVALID_TOKENID, tokenId);

    AddPermParamInfo info;
    info.tokenId = tokenId;
    info.permissionName = "ohos.permission.CAMERA";
    info.successCount = 1;
    info.failCount = 0;
    info.targetTokenId = 9999;
    EXPECT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().AddPermissionUsedRecord(info));

    PermissionUsedResult result = QueryUsedRecords(tokenId);
    ASSERT_EQ(1, static_cast<int32_t>(result.bundleRecords.size()));
    EXPECT_EQ(0, static_cast<int32_t>(result.bundleRecords[0].permissionRecords[0].targetTokenId));
    EXPECT_EQ("", result.bundleRecords[0].permissionRecords[0].targetBundleName);
}

/**
 * @tc.name: AddPermissionUsedRecord_DifferentTargetTokenId_NotMerged
 * @tc.desc: Add two records with same tokenId but different targetTokenId in same minute, verify not merged.
 * @tc.type: FUNC
 * @tc.require: AC-1.6
 */
HWTEST_F(PermissionRecordManagerTest, AddPermissionUsedRecord_DifferentTargetTokenId_NotMerged, TestSize.Level0)
{
    AccessTokenID tokenId = GetBundleATokenId();
    ASSERT_NE(INVALID_TOKENID, tokenId);
    AccessTokenID targetTokenIdB = GetBundleATokenId();
    AccessTokenID targetTokenIdC = PrivacyTestCommon::GetHapTokenIdFromBundle(
        g_InfoParms2.userID, g_InfoParms2.bundleName, g_InfoParms2.instIndex).tokenIdExStruct.tokenID;
    ASSERT_NE(INVALID_TOKENID, targetTokenIdB);
    ASSERT_NE(INVALID_TOKENID, targetTokenIdC);

    AddPermParamInfo info1;
    info1.tokenId = tokenId;
    info1.permissionName = "ohos.permission.AUTOMATION_CONTROL";
    info1.successCount = 1;
    info1.targetTokenId = targetTokenIdB;
    EXPECT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().AddPermissionUsedRecord(info1));

    AddPermParamInfo info2;
    info2.tokenId = tokenId;
    info2.permissionName = "ohos.permission.AUTOMATION_CONTROL";
    info2.successCount = 1;
    info2.targetTokenId = targetTokenIdC;
    EXPECT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().AddPermissionUsedRecord(info2));

    PermissionUsedResult result = QueryUsedRecords(tokenId);
    int32_t autoCount = 0;
    for (const auto& bundleRecord : result.bundleRecords) {
        for (const auto& permRecord : bundleRecord.permissionRecords) {
            if (permRecord.permissionName == "ohos.permission.AUTOMATION_CONTROL") {
                autoCount++;
                EXPECT_EQ(1, permRecord.accessCount);
            }
        }
    }
    EXPECT_EQ(2, autoCount);
}

/**
 * @tc.name: AddPermissionUsedRecord_SameTargetTokenId_Merged
 * @tc.desc: Add two records with same tokenId and same targetTokenId in same minute, verify merged.
 * @tc.type: FUNC
 * @tc.require: AC-1.7
 */
HWTEST_F(PermissionRecordManagerTest, AddPermissionUsedRecord_SameTargetTokenId_Merged, TestSize.Level0)
{
    AccessTokenID tokenId = GetBundleATokenId();
    ASSERT_NE(INVALID_TOKENID, tokenId);
    AccessTokenID targetTokenId = GetBundleATokenId();
    ASSERT_NE(INVALID_TOKENID, targetTokenId);

    AddPermParamInfo info1;
    info1.tokenId = tokenId;
    info1.permissionName = "ohos.permission.AUTOMATION_CONTROL";
    info1.successCount = 1;
    info1.targetTokenId = targetTokenId;
    EXPECT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().AddPermissionUsedRecord(info1));

    AddPermParamInfo info2;
    info2.tokenId = tokenId;
    info2.permissionName = "ohos.permission.AUTOMATION_CONTROL";
    info2.successCount = 1;
    info2.targetTokenId = targetTokenId;
    EXPECT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().AddPermissionUsedRecord(info2));

    PermissionUsedResult result = QueryUsedRecords(tokenId);
    ASSERT_EQ(1, static_cast<int32_t>(result.bundleRecords.size()));
    auto& permRecords = result.bundleRecords[0].permissionRecords;
    ASSERT_EQ(1, static_cast<int32_t>(permRecords.size()));
    EXPECT_EQ(2, permRecords[0].accessCount);
    EXPECT_EQ(targetTokenId, result.bundleRecords[0].permissionRecords[0].targetTokenId);
    EXPECT_FALSE(result.bundleRecords[0].permissionRecords[0].targetBundleName.empty());
}

/**
 * @tc.name: GetPermissionUsedRecords_AutomationControl_TargetFields
 * @tc.desc: Get AUTOMATION_CONTROL records, verify BundleUsedRecord contains target fields.
 * @tc.type: FUNC
 * @tc.require: AC-2.1, AC-2.2
 */
HWTEST_F(PermissionRecordManagerTest, GetPermissionUsedRecords_AutomationControl_TargetFields, TestSize.Level0)
{
    AccessTokenID tokenId = GetBundleATokenId();
    ASSERT_NE(INVALID_TOKENID, tokenId);
    AccessTokenID targetTokenId = GetBundleATokenId();
    ASSERT_NE(INVALID_TOKENID, targetTokenId);

    AddPermParamInfo info;
    info.tokenId = tokenId;
    info.permissionName = "ohos.permission.AUTOMATION_CONTROL";
    info.successCount = 1;
    info.targetTokenId = targetTokenId;
    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().AddPermissionUsedRecord(info));

    PermissionUsedResult result = QueryUsedRecords(tokenId);
    ASSERT_EQ(1, static_cast<int32_t>(result.bundleRecords.size()));
    EXPECT_EQ(targetTokenId, result.bundleRecords[0].permissionRecords[0].targetTokenId);
    EXPECT_FALSE(result.bundleRecords[0].permissionRecords[0].targetBundleName.empty());
}

/**
 * @tc.name: RemovePermissionUsedRecords_AlsoCleanTargetTokenId
 * @tc.desc: Remove records by tokenId, verify target_token_id matching records are also deleted.
 * @tc.type: FUNC
 * @tc.require: AC-3.1
 */
HWTEST_F(PermissionRecordManagerTest, RemovePermissionUsedRecords_AlsoCleanTargetTokenId, TestSize.Level0)
{
    AccessTokenID tokenId = GetBundleATokenId();
    ASSERT_NE(INVALID_TOKENID, tokenId);
    AccessTokenID targetTokenId = PrivacyTestCommon::GetHapTokenIdFromBundle(
        g_InfoParms2.userID, g_InfoParms2.bundleName, g_InfoParms2.instIndex).tokenIdExStruct.tokenID;
    ASSERT_NE(INVALID_TOKENID, targetTokenId);
    ASSERT_NE(tokenId, targetTokenId);

    AddPermParamInfo info;
    info.tokenId = tokenId;
    info.permissionName = "ohos.permission.AUTOMATION_CONTROL";
    info.successCount = 1;
    info.targetTokenId = targetTokenId;
    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().AddPermissionUsedRecord(info));

    PermissionUsedResult resultBefore = QueryUsedRecords(tokenId);
    ASSERT_EQ(1, static_cast<int32_t>(resultBefore.bundleRecords.size()));

    EXPECT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().RemovePermissionUsedRecords(targetTokenId));
    PermissionRecordManager::GetInstance().FlushPendingTasks();

    PermissionUsedResult resultAfter = QueryUsedRecords(tokenId);
    EXPECT_EQ(0, static_cast<int32_t>(resultAfter.bundleRecords.size()));
}

/**
 * @tc.name: RemovePermissionUsedRecords_WithEnhancedIdentity_TargetTokenId
 * @tc.desc: Remove with enhancedIdentity non-empty, verify target_token_id cleanup is skipped
 * @tc.type: FUNC
 * @tc.require: AC-3.5
 */
HWTEST_F(PermissionRecordManagerTest, RemovePermissionUsedRecords_WithEnhancedIdentity_TargetTokenId, TestSize.Level0)
{
    AccessTokenID tokenId = GetBundleATokenId();
    ASSERT_NE(INVALID_TOKENID, tokenId);
    AccessTokenID targetTokenId = PrivacyTestCommon::GetHapTokenIdFromBundle(
        g_InfoParms2.userID, g_InfoParms2.bundleName, g_InfoParms2.instIndex).tokenIdExStruct.tokenID;
    ASSERT_NE(INVALID_TOKENID, targetTokenId);
    ASSERT_NE(tokenId, targetTokenId);

    AddPermParamInfo infoA;
    infoA.tokenId = tokenId;
    infoA.permissionName = "ohos.permission.AUTOMATION_CONTROL";
    infoA.successCount = 1;
    infoA.targetTokenId = targetTokenId;
    infoA.enhancedIdentity = "identityA";
    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().AddPermissionUsedRecord(infoA));

    AddPermParamInfo infoB;
    infoB.tokenId = tokenId;
    infoB.permissionName = "ohos.permission.AUTOMATION_CONTROL";
    infoB.successCount = 1;
    infoB.targetTokenId = targetTokenId;
    infoB.enhancedIdentity = "identityB";
    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().AddPermissionUsedRecord(infoB));

    EXPECT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().RemovePermissionUsedRecords(targetTokenId,
        "identityA"));
    PermissionRecordManager::GetInstance().FlushPendingTasks();

    PermissionUsedResult result = QueryUsedRecords(tokenId);
    bool hasIdentityB = false;
    bool hasIdentityA = false;
    for (const auto& bundleRecord : result.bundleRecords) {
        for (const auto& permRecord : bundleRecord.permissionRecords) {
            if (permRecord.enhancedIdentity == "identityA") {
                hasIdentityA = true;
            }
            if (permRecord.enhancedIdentity == "identityB") {
                hasIdentityB = true;
            }
        }
    }
    EXPECT_TRUE(hasIdentityA);
    EXPECT_TRUE(hasIdentityB);

    PermissionRecordManager::GetInstance().RemovePermissionUsedRecords(tokenId);
    PermissionRecordManager::GetInstance().FlushPendingTasks();
}

/**
 * @tc.name: RemoveHistoryPermissionUsedRecords_AlsoCleanTargetCache
 * @tc.desc: RemoveHistoryPermissionUsedRecords cleans cache entries where targetTokenId matches.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, RemoveHistoryPermissionUsedRecords_AlsoCleanTargetCache, TestSize.Level0)
{
    AccessTokenID tokenId = GetBundleATokenId();
    ASSERT_NE(INVALID_TOKENID, tokenId);
    AccessTokenID targetTokenId = PrivacyTestCommon::GetHapTokenIdFromBundle(
        g_InfoParms2.userID, g_InfoParms2.bundleName, g_InfoParms2.instIndex).tokenIdExStruct.tokenID;
    ASSERT_NE(INVALID_TOKENID, targetTokenId);
    ASSERT_NE(tokenId, targetTokenId);

    AddPermParamInfo info;
    info.tokenId = tokenId;
    info.permissionName = "ohos.permission.AUTOMATION_CONTROL";
    info.successCount = 1;
    info.targetTokenId = targetTokenId;
    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().AddPermissionUsedRecord(info));

    PermissionUsedResult resultBefore = QueryUsedRecords(tokenId);
    ASSERT_GE(static_cast<int32_t>(resultBefore.bundleRecords.size()), 1);

    std::unordered_set<AccessTokenID> tokenIDList = {targetTokenId};
    PermissionRecordManager::GetInstance().RemoveHistoryPermissionUsedRecords(tokenIDList);
    PermissionRecordManager::GetInstance().FlushPendingTasks();

    PermissionUsedResult resultAfter = QueryUsedRecords(tokenId);
    EXPECT_EQ(0, static_cast<int32_t>(resultAfter.bundleRecords.size()));
}

/**
 * @tc.name: UpdatePermRecImmediately_FlushTargetFields
 * @tc.desc: Verify UpdatePermRecImmediately flushes merged cache entries with target fields to DB.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, UpdatePermRecImmediately_FlushTargetFields, TestSize.Level0)
{
    AccessTokenID tokenId = GetBundleATokenId();
    ASSERT_NE(INVALID_TOKENID, tokenId);
    AccessTokenID targetTokenId = GetBundleATokenId();
    ASSERT_NE(INVALID_TOKENID, targetTokenId);

    AddPermParamInfo info;
    info.tokenId = tokenId;
    info.permissionName = "ohos.permission.AUTOMATION_CONTROL";
    info.successCount = 1;
    info.targetTokenId = targetTokenId;
    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().AddPermissionUsedRecord(info));
    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().AddPermissionUsedRecord(info));

    PermissionRecordManager::GetInstance().UpdatePermRecImmediately();

    PermissionUsedResult result = QueryUsedRecords(tokenId);
    ASSERT_GE(static_cast<int32_t>(result.bundleRecords.size()), 1);
    for (const auto& bundleRecord : result.bundleRecords) {
        for (const auto& permRecord : bundleRecord.permissionRecords) {
            if (permRecord.permissionName == "ohos.permission.AUTOMATION_CONTROL") {
                EXPECT_EQ(2, permRecord.accessCount);
                EXPECT_EQ(targetTokenId, permRecord.targetTokenId);
                EXPECT_FALSE(permRecord.targetBundleName.empty());
            }
        }
    }
}

/**
 * @tc.name: AddPermissionUsedRecord_AutomationControl_SelfControl
 * @tc.desc: Add AUTOMATION_CONTROL record where targetTokenId equals tokenId (self-control).
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, AddPermissionUsedRecord_AutomationControl_SelfControl, TestSize.Level0)
{
    AccessTokenID tokenId = GetBundleATokenId();
    ASSERT_NE(INVALID_TOKENID, tokenId);

    AddPermParamInfo info;
    info.tokenId = tokenId;
    info.permissionName = "ohos.permission.AUTOMATION_CONTROL";
    info.successCount = 1;
    info.targetTokenId = tokenId;
    ASSERT_EQ(RET_SUCCESS, PermissionRecordManager::GetInstance().AddPermissionUsedRecord(info));

    PermissionUsedResult result = QueryUsedRecords(tokenId);
    ASSERT_GE(static_cast<int32_t>(result.bundleRecords.size()), 1);
    for (const auto& bundleRecord : result.bundleRecords) {
        for (const auto& permRecord : bundleRecord.permissionRecords) {
            if (permRecord.permissionName == "ohos.permission.AUTOMATION_CONTROL") {
                EXPECT_EQ(tokenId, permRecord.targetTokenId);
                EXPECT_FALSE(permRecord.targetBundleName.empty());
            }
        }
    }
}
#else
/**
 * @tc.name: AddPermissionUsedRecord_AutomationControl_NotSupported
 * @tc.desc: Add AUTOMATION_CONTROL record when feature is disabled, verify returns ERR_CAPABILITY_NOT_SUPPORT.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(PermissionRecordManagerTest, AddPermissionUsedRecord_AutomationControl_NotSupported, TestSize.Level0)
{
    AccessTokenID tokenId = GetBundleATokenId();
    ASSERT_NE(INVALID_TOKENID, tokenId);

    AddPermParamInfo info;
    info.tokenId = tokenId;
    info.permissionName = "ohos.permission.AUTOMATION_CONTROL";
    info.successCount = 1;
    info.failCount = 0;
    info.targetTokenId = 0;
    EXPECT_EQ(PrivacyError::ERR_CAPABILITY_NOT_SUPPORT,
        PermissionRecordManager::GetInstance().AddPermissionUsedRecord(info));
}
#endif
} // namespace AccessToken
} // namespace Security
} // namespace OHOS
