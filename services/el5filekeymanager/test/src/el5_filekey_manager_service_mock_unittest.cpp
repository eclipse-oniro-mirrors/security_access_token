/*
 * Copyright (c) 2024-2025 Huawei Device Co., Ltd.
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

#include "el5_filekey_manager_service_mock_unittest.h"

#include <condition_variable>
#include <mutex>

#include "accesstoken_kit.h"
#include "el5_filekey_callback_interface_stub.h"
#include "el5_filekey_manager_error.h"
#include "el5_filekey_user_access_result_interface_stub.h"
#include "el5_test_common.h"
#include "mock_ipc.h"
#include "sys_binder.h"
#include "token_setproc.h"

using namespace testing::ext;
using namespace OHOS::Security::AccessToken;
namespace {
constexpr uint32_t SCREEN_ON_DELAY_TIME = 30;
constexpr uint32_t WAIT_RESULT_TIMEOUT_MS = 5000;
} // namespace

void El5FilekeyManagerServiceMockTest::SetUpTestCase()
{
}

void El5FilekeyManagerServiceMockTest::TearDownTestCase()
{
    sleep(SCREEN_ON_DELAY_TIME);
}

void El5FilekeyManagerServiceMockTest::SetUp()
{
    el5FilekeyManagerService_ = DelayedSingleton<El5FilekeyManagerService>::GetInstance();
    el5FilekeyManagerService_->Init();
    el5FilekeyManagerService_->service_ = nullptr;
}

void El5FilekeyManagerServiceMockTest::TearDown()
{
}

class TestEl5FilekeyCallback : public El5FilekeyCallbackInterfaceStub {
public:
    OHOS::ErrCode OnRegenerateAppKey(std::vector<AppKeyInfo> &infos)
    {
        GTEST_LOG_(INFO) << "OnRegenerateAppKey.";
        return OHOS::ERR_OK;
    }
};

// Ext mock that keeps the interface default (empty) implementations of LoadUserAppKey
// and UnloadUserAppKey, simulating an ext library recompiled with the new header but
// without real overrides.
class TestEl5FilekeyServiceExtDefaults : public El5FilekeyServiceExtInterface {
public:
    int32_t AcquireAccess(DataLockType type, bool isApp)
    {
        return EFM_SUCCESS;
    }

    int32_t ReleaseAccess(DataLockType type, bool isApp)
    {
        return EFM_SUCCESS;
    }

    int32_t GenerateAppKey(uint32_t uid, const std::string& bundleName, std::string& keyId)
    {
        return EFM_SUCCESS;
    }

    int32_t DeleteAppKey(const std::string& bundleName, int32_t userId)
    {
        return EFM_SUCCESS;
    }

    int32_t SetFilePathPolicy(int32_t userId)
    {
        return EFM_SUCCESS;
    }

    int32_t RegisterCallback(const OHOS::sptr<El5FilekeyCallbackInterface> &callback)
    {
        return EFM_SUCCESS;
    }

    int32_t GenerateGroupIDKey(uint32_t uid, const std::string &groupID, std::string &keyId)
    {
        return EFM_SUCCESS;
    }

    int32_t DeleteGroupIDKey(uint32_t uid, const std::string &groupID)
    {
        return EFM_SUCCESS;
    }

    int32_t QueryAppKeyState(DataLockType type, bool isApp)
    {
        return EFM_SUCCESS;
    }

    int32_t AcquireUserAccess(int32_t userId)
    {
        return userAccessRet_;
    }

    int32_t ReleaseUserAccess(int32_t userId)
    {
        return userAccessRet_;
    }

    void SetUserAccessRet(int32_t ret)
    {
        userAccessRet_ = ret;
    }

    int32_t HandleUserCommonEvent(const std::string &eventName, int32_t userId)
    {
        return EFM_SUCCESS;
    }

    int32_t SetPolicyScreenLocked()
    {
        return EFM_SUCCESS;
    }

    int32_t DumpData(int fd, const std::vector<std::u16string>& args)
    {
        return EFM_SUCCESS;
    }

    void OnAddSystemAbility(int32_t systemAbilityId, const std::string& deviceId)
    {
        GTEST_LOG_(INFO) << "OnAddSystemAbility.";
    }

    void UnInit()
    {
        GTEST_LOG_(INFO) << "UnInit.";
    }

    void SetStartReason(const std::string& reason)
    {
        GTEST_LOG_(INFO) << "SetStartReason.";
    }

private:
    int32_t userAccessRet_ = EFM_SUCCESS;
};

// Ext mock that additionally overrides LoadUserAppKey like a real ext library does,
// while keeping the interface default implementation of UnloadUserAppKey.
class TestEl5FilekeyServiceExtBase : public TestEl5FilekeyServiceExtDefaults {
public:
    int32_t LoadUserAppKey(int32_t userId, const LoadOption &option)
    {
        return EFM_SUCCESS;
    }
};

// Derived ext mock that overrides UnloadUserAppKey like a real ext library does,
// and records the forwarded parameters so tests can assert them.
class TestEl5FilekeyServiceExt : public TestEl5FilekeyServiceExtBase {
public:
    int32_t UnloadUserAppKey(int32_t userId, const UnloadOption &option)
    {
        unloadUserId_ = userId;
        unloadOption_ = option;
        return unloadRet_;
    }

    void SetUnloadRet(int32_t ret)
    {
        unloadRet_ = ret;
    }

    int32_t GetUnloadUserId() const
    {
        return unloadUserId_;
    }

    const UnloadOption &GetUnloadOption() const
    {
        return unloadOption_;
    }

private:
    int32_t unloadRet_ = EFM_SUCCESS;
    int32_t unloadUserId_ = -1;
    UnloadOption unloadOption_ = {};
};

class TestUserAccessCallback : public El5FilekeyUserAccessResultInterfaceStub {
public:
    OHOS::ErrCode OnResult(int32_t resultCode) override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        invokeCount_++;
        lastResult_ = resultCode;
        cv_.notify_all();
        return OHOS::ERR_OK;
    }

    int32_t GetInvokeCount()
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return invokeCount_;
    }

    int32_t GetLastResult()
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return lastResult_;
    }

    bool WaitResult(int32_t expectCount, uint32_t timeoutMs)
    {
        std::unique_lock<std::mutex> lock(mutex_);
        return cv_.wait_for(lock, std::chrono::milliseconds(timeoutMs),
            [this, expectCount]() { return invokeCount_ >= expectCount; });
    }

private:
    std::mutex mutex_;
    std::condition_variable cv_;
    int32_t invokeCount_ = 0;
    int32_t lastResult_ = -1;
};

/**
 * @tc.name: AcquireAccess001
 * @tc.desc: Acquire default type data access.
 * @tc.type: FUNC
 * @tc.require: issueIAD2MD
 */
HWTEST_F(El5FilekeyManagerServiceMockTest, AcquireAccess001, TestSize.Level0)
{
    el5FilekeyManagerService_->service_ = nullptr;

    MockIpc::SetCallingUid(20020025);
    uint64_t tokenId = GetTokenIdFromBundleName("com.ohos.medialibrary.medialibrarydata");
    // if medialibrarydata not exist, try contactsdataability
    if (tokenId == INVALID_TOKENID) {
        tokenId = GetTokenIdFromBundleName("com.ohos.contactsdataability");
    }
    ASSERT_NE(tokenId, INVALID_TOKENID);
    MockIpc::SetCallingTokenID(static_cast<uint32_t>(tokenId));

    ASSERT_EQ(el5FilekeyManagerService_->AcquireAccess(DataLockType::DEFAULT_DATA), EFM_SUCCESS);
}

/**
 * @tc.name: AcquireAccess002
 * @tc.desc: Acquire default type data access.
 * @tc.type: FUNC
 * @tc.require: issueIAD2MD
 */
HWTEST_F(El5FilekeyManagerServiceMockTest, AcquireAccess002, TestSize.Level0)
{
    el5FilekeyManagerService_->service_ = new TestEl5FilekeyServiceExt();

    MockIpc::SetCallingUid(20020025);
    uint64_t tokenId = GetTokenIdFromBundleName("com.ohos.medialibrary.medialibrarydata");
    // if medialibrarydata not exist, try contactsdataability
    if (tokenId == INVALID_TOKENID) {
        tokenId = GetTokenIdFromBundleName("com.ohos.contactsdataability");
    }
    ASSERT_NE(tokenId, INVALID_TOKENID);
    MockIpc::SetCallingTokenID(static_cast<uint32_t>(tokenId));

    ASSERT_EQ(el5FilekeyManagerService_->AcquireAccess(DataLockType::DEFAULT_DATA), EFM_SUCCESS);
}

/**
 * @tc.name: ReleaseAccess001
 * @tc.desc: Release default type data access.
 * @tc.type: FUNC
 * @tc.require: issueIAD2MD
 */
HWTEST_F(El5FilekeyManagerServiceMockTest, ReleaseAccess001, TestSize.Level0)
{
    el5FilekeyManagerService_->service_ = nullptr;

    MockIpc::SetCallingUid(20020025);
    uint64_t tokenId = GetTokenIdFromBundleName("com.ohos.medialibrary.medialibrarydata");
    // if medialibrarydata not exist, try contactsdataability
    if (tokenId == INVALID_TOKENID) {
        tokenId = GetTokenIdFromBundleName("com.ohos.contactsdataability");
    }
    ASSERT_NE(tokenId, INVALID_TOKENID);
    MockIpc::SetCallingTokenID(static_cast<uint32_t>(tokenId));

    ASSERT_EQ(el5FilekeyManagerService_->ReleaseAccess(DataLockType::DEFAULT_DATA), EFM_SUCCESS);
}

/**
 * @tc.name: ReleaseAccess002
 * @tc.desc: Release default type data access.
 * @tc.type: FUNC
 * @tc.require: issueIAD2MD
 */
HWTEST_F(El5FilekeyManagerServiceMockTest, ReleaseAccess002, TestSize.Level0)
{
    el5FilekeyManagerService_->service_ = new TestEl5FilekeyServiceExt();

    MockIpc::SetCallingUid(20020025);
    uint64_t tokenId = GetTokenIdFromBundleName("com.ohos.medialibrary.medialibrarydata");
    // if medialibrarydata not exist, try contactsdataability
    if (tokenId == INVALID_TOKENID) {
        tokenId = GetTokenIdFromBundleName("com.ohos.contactsdataability");
    }
    ASSERT_NE(tokenId, INVALID_TOKENID);
    MockIpc::SetCallingTokenID(static_cast<uint32_t>(tokenId));

    ASSERT_EQ(el5FilekeyManagerService_->ReleaseAccess(DataLockType::DEFAULT_DATA), EFM_SUCCESS);
}

/**
 * @tc.name: GenerateAppKey001
 * @tc.desc: Generate app key by uid and bundle name.
 * @tc.type: FUNC
 * @tc.require: issueIAD2MD
 */
HWTEST_F(El5FilekeyManagerServiceMockTest, GenerateAppKey001, TestSize.Level0)
{
    el5FilekeyManagerService_->service_ = nullptr;

    int32_t uid = 12345;
    std::string bundleName = "com.ohos.el5_test";
    std::string keyId;

    MockIpc::SetCallingUid(3060);

    ASSERT_EQ(el5FilekeyManagerService_->GenerateAppKey(uid, bundleName, keyId), EFM_SUCCESS);
}

/**
 * @tc.name: GenerateAppKey002
 * @tc.desc: Generate app key by uid and bundle name.
 * @tc.type: FUNC
 * @tc.require: issueIAD2MD
 */
HWTEST_F(El5FilekeyManagerServiceMockTest, GenerateAppKey002, TestSize.Level0)
{
    el5FilekeyManagerService_->service_ = new TestEl5FilekeyServiceExt();

    int32_t uid = 12345;
    std::string bundleName = "com.ohos.el5_test";
    std::string keyId;

    MockIpc::SetCallingUid(3060);

    ASSERT_EQ(el5FilekeyManagerService_->GenerateAppKey(uid, bundleName, keyId), EFM_SUCCESS);
}

/**
 * @tc.name: DeleteAppKey001
 * @tc.desc: Delete app key by bundle name and user id.
 * @tc.type: FUNC
 * @tc.require: issueIAD2MD
 */
HWTEST_F(El5FilekeyManagerServiceMockTest, DeleteAppKey001, TestSize.Level1)
{
    el5FilekeyManagerService_->service_ = nullptr;

    std::string bundleName = "";
    int32_t userId = 100;

    MockIpc::SetCallingUid(3060);

    ASSERT_EQ(el5FilekeyManagerService_->DeleteAppKey(bundleName, userId), EFM_SUCCESS);
    ASSERT_EQ(el5FilekeyManagerService_->DeleteAppKey(bundleName, -1), EFM_ERR_INVALID_PARAMETER);
}

/**
 * @tc.name: DeleteAppKey002
 * @tc.desc: Delete app key by bundle name and user id.
 * @tc.type: FUNC
 * @tc.require: issueIAD2MD
 */
HWTEST_F(El5FilekeyManagerServiceMockTest, DeleteAppKey002, TestSize.Level0)
{
    el5FilekeyManagerService_->service_ = new TestEl5FilekeyServiceExt();

    std::string bundleName = "";
    int32_t userId = 100;

    MockIpc::SetCallingUid(3060);

    ASSERT_EQ(el5FilekeyManagerService_->DeleteAppKey(bundleName, userId), EFM_SUCCESS);
}

/**
 * @tc.name: SetFilePathPolicy001
 * @tc.desc: Set path policy.
 * @tc.type: FUNC
 * @tc.require: issueIAD2MD
 */
HWTEST_F(El5FilekeyManagerServiceMockTest, SetFilePathPolicy001, TestSize.Level0)
{
    el5FilekeyManagerService_->service_ = nullptr;

    MockIpc::SetCallingUid(20020025);
    AccessTokenID tokenId = AccessTokenKit::GetHapTokenID(100, "com.ohos.medialibrary.medialibrarydata", 0);
    MockIpc::SetCallingTokenID(static_cast<uint32_t>(tokenId));

    ASSERT_EQ(el5FilekeyManagerService_->SetFilePathPolicy(), EFM_SUCCESS);
}

/**
 * @tc.name: SetFilePathPolicy002
 * @tc.desc: Set path policy.
 * @tc.type: FUNC
 * @tc.require: issueIAD2MD
 */
HWTEST_F(El5FilekeyManagerServiceMockTest, SetFilePathPolicy002, TestSize.Level0)
{
    el5FilekeyManagerService_->service_ = new TestEl5FilekeyServiceExt();

    MockIpc::SetCallingUid(20020025);
    AccessTokenID tokenId = AccessTokenKit::GetHapTokenID(100, "com.ohos.medialibrary.medialibrarydata", 0);
    MockIpc::SetCallingTokenID(static_cast<uint32_t>(tokenId));

    ASSERT_EQ(el5FilekeyManagerService_->SetFilePathPolicy(), EFM_SUCCESS);
}

/**
 * @tc.name: RegisterCallback001
 * @tc.desc: Register app key generation callback.
 * @tc.type: FUNC
 * @tc.require: issueIAD2MD
 */
HWTEST_F(El5FilekeyManagerServiceMockTest, RegisterCallback001, TestSize.Level0)
{
    el5FilekeyManagerService_->service_ = nullptr;

    AccessTokenID tokenId = AccessTokenKit::GetNativeTokenId("foundation");
    MockIpc::SetCallingTokenID(static_cast<uint32_t>(tokenId));

    ASSERT_EQ(el5FilekeyManagerService_->RegisterCallback((new TestEl5FilekeyCallback())), EFM_SUCCESS);
}

/**
 * @tc.name: RegisterCallback002
 * @tc.desc: Register app key generation callback.
 * @tc.type: FUNC
 * @tc.require: issueIAD2MD
 */
HWTEST_F(El5FilekeyManagerServiceMockTest, RegisterCallback002, TestSize.Level0)
{
    el5FilekeyManagerService_->service_ = new TestEl5FilekeyServiceExt();

    AccessTokenID tokenId = AccessTokenKit::GetNativeTokenId("foundation");
    MockIpc::SetCallingTokenID(static_cast<uint32_t>(tokenId));

    ASSERT_EQ(el5FilekeyManagerService_->RegisterCallback((new TestEl5FilekeyCallback())), EFM_SUCCESS);
}

/**
 * @tc.name: GenerateGroupIDKey001
 * @tc.desc: Generate data group key by user id and group id.
 * @tc.type: FUNC
 * @tc.require: issueIAD2MD
 */
HWTEST_F(El5FilekeyManagerServiceMockTest, GenerateGroupIDKey001, TestSize.Level0)
{
    el5FilekeyManagerService_->service_ = nullptr;

    uint32_t uid = 100;
    std::string groupID = "abcdefghijklmn";
    std::string keyId;

    MockIpc::SetCallingUid(3060);

    ASSERT_EQ(el5FilekeyManagerService_->GenerateGroupIDKey(uid, groupID, keyId), EFM_SUCCESS);
}

/**
 * @tc.name: GenerateGroupIDKey002
 * @tc.desc: Generate data group key by user id and group id.
 * @tc.type: FUNC
 * @tc.require: issueIAD2MD
 */
HWTEST_F(El5FilekeyManagerServiceMockTest, GenerateGroupIDKey002, TestSize.Level0)
{
    el5FilekeyManagerService_->service_ = new TestEl5FilekeyServiceExt();

    uint32_t uid = 100;
    std::string groupID = "abcdefghijklmn";
    std::string keyId;

    MockIpc::SetCallingUid(3060);

    ASSERT_EQ(el5FilekeyManagerService_->GenerateGroupIDKey(uid, groupID, keyId), EFM_SUCCESS);
}

/**
 * @tc.name: DeleteGroupIDKey001
 * @tc.desc: Delete data group key by user id and group id.
 * @tc.type: FUNC
 * @tc.require: issueIAD2MD
 */
HWTEST_F(El5FilekeyManagerServiceMockTest, DeleteGroupIDKey001, TestSize.Level0)
{
    el5FilekeyManagerService_->service_ = nullptr;

    uint32_t uid = 100;
    std::string groupID = "";

    MockIpc::SetCallingUid(3060);

    ASSERT_EQ(el5FilekeyManagerService_->DeleteGroupIDKey(uid, groupID), EFM_SUCCESS);
}

/**
 * @tc.name: DeleteGroupIDKey002
 * @tc.desc: Delete data group key by user id and group id.
 * @tc.type: FUNC
 * @tc.require: issueIAD2MD
 */
HWTEST_F(El5FilekeyManagerServiceMockTest, DeleteGroupIDKey002, TestSize.Level0)
{
    el5FilekeyManagerService_->service_ = new TestEl5FilekeyServiceExt();

    uint32_t uid = 100;
    std::string groupID = "";

    MockIpc::SetCallingUid(3060);

    ASSERT_EQ(el5FilekeyManagerService_->DeleteGroupIDKey(uid, groupID), EFM_SUCCESS);
}

/**
 * @tc.name: QueryAppKeyState001
 * @tc.desc: Query default type app key.
 * @tc.type: FUNC
 * @tc.require: issueIAD2MD
 */
HWTEST_F(El5FilekeyManagerServiceMockTest, QueryAppKeyState001, TestSize.Level0)
{
    el5FilekeyManagerService_->service_ = nullptr;

    MockIpc::SetCallingUid(20020025);
    uint64_t tokenId = GetTokenIdFromBundleName("com.ohos.medialibrary.medialibrarydata");
    // if medialibrarydata not exist, try contactsdataability
    if (tokenId == INVALID_TOKENID) {
        tokenId = GetTokenIdFromBundleName("com.ohos.contactsdataability");
    }
    ASSERT_NE(tokenId, INVALID_TOKENID);
    MockIpc::SetCallingTokenID(static_cast<uint32_t>(tokenId));

    ASSERT_EQ(el5FilekeyManagerService_->QueryAppKeyState(DataLockType::DEFAULT_DATA), EFM_SUCCESS);
}

/**
 * @tc.name: QueryAppKeyState002
 * @tc.desc: Query default type app key.
 * @tc.type: FUNC
 * @tc.require: issueIAD2MD
 */
HWTEST_F(El5FilekeyManagerServiceMockTest, QueryAppKeyState002, TestSize.Level0)
{
    el5FilekeyManagerService_->service_ = new TestEl5FilekeyServiceExt();

    MockIpc::SetCallingUid(20020025);
    uint64_t tokenId = GetTokenIdFromBundleName("com.ohos.medialibrary.medialibrarydata");
    // if medialibrarydata not exist, try contactsdataability
    if (tokenId == INVALID_TOKENID) {
        tokenId = GetTokenIdFromBundleName("com.ohos.contactsdataability");
    }
    ASSERT_NE(tokenId, INVALID_TOKENID);
    MockIpc::SetCallingTokenID(static_cast<uint32_t>(tokenId));

    ASSERT_EQ(el5FilekeyManagerService_->QueryAppKeyState(DataLockType::DEFAULT_DATA), EFM_SUCCESS);
}

/**
 * @tc.name: SetPolicyScreenLocked001
 * @tc.desc: SetPolicyScreenLocked
 * @tc.type: FUNC
 * @tc.require: issueIAD2MD
 */
HWTEST_F(El5FilekeyManagerServiceMockTest, SetPolicyScreenLocked001, TestSize.Level0)
{
    el5FilekeyManagerService_->service_ = nullptr;

    ASSERT_EQ(el5FilekeyManagerService_->SetPolicyScreenLocked(), EFM_SUCCESS);
}

/**
 * @tc.name: SetPolicyScreenLocked002
 * @tc.desc: SetPolicyScreenLocked
 * @tc.type: FUNC
 * @tc.require: issueIAD2MD
 */
HWTEST_F(El5FilekeyManagerServiceMockTest, SetPolicyScreenLocked002, TestSize.Level0)
{
    el5FilekeyManagerService_->service_ = new TestEl5FilekeyServiceExt();

    ASSERT_EQ(el5FilekeyManagerService_->SetPolicyScreenLocked(), EFM_SUCCESS);
}

/**
 * @tc.name: Dump001
 * @tc.desc: Dump fd > 0
 * @tc.type: FUNC
 * @tc.require: issueIAD2MD
 */
HWTEST_F(El5FilekeyManagerServiceMockTest, Dump001, TestSize.Level0)
{
    el5FilekeyManagerService_->service_ = nullptr;

    int fd = 1;
    std::vector<std::u16string> args = {};
    ASSERT_EQ(el5FilekeyManagerService_->Dump(fd, args), EFM_SUCCESS);
}

/**
 * @tc.name: Dump002
 * @tc.desc: Dump fd > 0
 * @tc.type: FUNC
 * @tc.require: issueIAD2MD
 */
HWTEST_F(El5FilekeyManagerServiceMockTest, Dump002, TestSize.Level0)
{
    el5FilekeyManagerService_->service_ = new TestEl5FilekeyServiceExt();

    int fd = 1;
    std::vector<std::u16string> args = {};
    ASSERT_EQ(el5FilekeyManagerService_->Dump(fd, args), EFM_SUCCESS);
}

/**
 * @tc.name: HandleUserCommonEvent001
 * @tc.desc: HandleUserCommonEvent func test, service_ == null.
 * @tc.type: FUNC
 * @tc.require: issueIAD2MD
 */
HWTEST_F(El5FilekeyManagerServiceMockTest, HandleUserCommonEvent001, TestSize.Level0)
{
    el5FilekeyManagerService_->service_ = nullptr;
    std::string eventName = "abc";
    int userId = 1;
    ASSERT_EQ(el5FilekeyManagerService_->HandleUserCommonEvent(eventName, userId), EFM_SUCCESS);
}

/**
 * @tc.name: HandleUserCommonEvent002
 * @tc.desc: HandleUserCommonEvent func test, service_ != null.
 * @tc.type: FUNC
 * @tc.require: issueIAD2MD
 */
HWTEST_F(El5FilekeyManagerServiceMockTest, HandleUserCommonEvent002, TestSize.Level0)
{
    el5FilekeyManagerService_->service_ = new TestEl5FilekeyServiceExt();
    std::string eventName = "abc";
    int userId = 1;
    ASSERT_EQ(el5FilekeyManagerService_->HandleUserCommonEvent(eventName, userId), EFM_SUCCESS);
}

/**
 * @tc.name: OnRemoteRequest001
 * @tc.desc: El5FilekeyCallbackStub function test OnRemoteRequest001.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(El5FilekeyManagerServiceMockTest, OnRemoteRequest001, TestSize.Level0)
{
    TestEl5FilekeyCallback testEl5FilekeyCallback;
    OHOS::MessageParcel data;
    OHOS::MessageParcel reply;
    OHOS::MessageOption option;
    uint32_t code = static_cast<uint32_t>(El5FilekeyCallbackInterfaceIpcCode::COMMAND_ON_REGENERATE_APP_KEY);

    ASSERT_EQ(data.WriteInterfaceToken(El5FilekeyCallbackInterface::GetDescriptor()), true);
    data.WriteUint32(1); // infosSize
    data.WriteInt32(1);  // AppKeyInfo size
    data.WriteUint32(static_cast<uint32_t>(AppKeyType::APP));
    data.WriteUint32(1000);
    std::string bundleName = "ohos.permission.test";
    data.WriteString(bundleName);
    data.WriteInt32(100);
    data.WriteString("testGroupId");
    ASSERT_EQ(testEl5FilekeyCallback.OnRemoteRequest(code, data, reply, option), OHOS::NO_ERROR);
}

/**
 * @tc.name: Marshalling001
 * @tc.desc: AppKeyInfo function test Marshalling.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(El5FilekeyManagerServiceMockTest, Marshalling001, TestSize.Level1)
{
    AppKeyInfo appKeyInfo;
    appKeyInfo.uid = 1000;
    appKeyInfo.bundleName = "test";
    appKeyInfo.userId = 200;
    appKeyInfo.groupID = "testGroupId";
    OHOS::Parcel parcel;
    ASSERT_EQ(appKeyInfo.Marshalling(parcel), true);
}

/**
 * @tc.name: Unmarshalling001
 * @tc.desc: AppKeyInfo function test Marshalling.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(El5FilekeyManagerServiceMockTest, Unmarshalling001, TestSize.Level1)
{
    AppKeyInfo appKeyInfo;
    OHOS::Parcel parcel;
    parcel.WriteUint32(static_cast<uint32_t>(AppKeyType::GROUPID));
    parcel.WriteUint32(1000);
    parcel.WriteString("ohos.permission.test");
    parcel.WriteInt32(100);
    parcel.WriteString("testGroupId");
    auto info = appKeyInfo.Unmarshalling(parcel);
    ASSERT_EQ(info != nullptr, true);
    ASSERT_EQ(info->bundleName, "ohos.permission.test");
}

/**
 * @tc.name: LoadUserAppKey001
 * @tc.desc: Load user app key, service_ is null.
 * @tc.type: FUNC
 * @tc.require: issueI9JGMV
 */
HWTEST_F(El5FilekeyManagerServiceMockTest, LoadUserAppKey001, TestSize.Level0)
{
    el5FilekeyManagerService_->service_ = nullptr;

    AccessTokenID tokenId = AccessTokenKit::GetNativeTokenId("storage_daemon");
    MockIpc::SetCallingTokenID(static_cast<uint32_t>(tokenId));

    int32_t userId = 100;
    LoadOptionIdl option;
    option.isLoadAllKeys = true;
    ASSERT_EQ(el5FilekeyManagerService_->LoadUserAppKey(userId, option), EFM_SUCCESS);
}

/**
 * @tc.name: LoadUserAppKey002
 * @tc.desc: Load user app key, service_ is not null.
 * @tc.type: FUNC
 * @tc.require: issueI9JGMV
 */
HWTEST_F(El5FilekeyManagerServiceMockTest, LoadUserAppKey002, TestSize.Level0)
{
    el5FilekeyManagerService_->service_ = new TestEl5FilekeyServiceExt();

    AccessTokenID tokenId = AccessTokenKit::GetNativeTokenId("storage_daemon");
    MockIpc::SetCallingTokenID(static_cast<uint32_t>(tokenId));

    int32_t userId = 100;
    LoadOptionIdl option;
    option.isLoadAllKeys = true;
    ASSERT_EQ(el5FilekeyManagerService_->LoadUserAppKey(userId, option), EFM_SUCCESS);
}

/**
 * @tc.name: LoadUserAppKey003
 * @tc.desc: Load user app key without permission.
 * @tc.type: FUNC
 * @tc.require: issueI9JGMV
 */
HWTEST_F(El5FilekeyManagerServiceMockTest, LoadUserAppKey003, TestSize.Level0)
{
    el5FilekeyManagerService_->service_ = new TestEl5FilekeyServiceExt();

    MockIpc::SetCallingTokenID(0xFFFFFFFF);

    int32_t userId = 100;
    LoadOptionIdl option;
    option.isLoadAllKeys = true;
    ASSERT_EQ(el5FilekeyManagerService_->LoadUserAppKey(userId, option), EFM_ERR_NO_PERMISSION);
}

/**
 * @tc.name: LoadUserAppKey004
 * @tc.desc: Load user app key with invalid userId.
 * @tc.type: FUNC
 * @tc.require: issueI9JGMV
 */
HWTEST_F(El5FilekeyManagerServiceMockTest, LoadUserAppKey004, TestSize.Level0)
{
    el5FilekeyManagerService_->service_ = new TestEl5FilekeyServiceExt();

    AccessTokenID tokenId = AccessTokenKit::GetNativeTokenId("storage_daemon");
    MockIpc::SetCallingTokenID(static_cast<uint32_t>(tokenId));

    int32_t userId = -1;
    LoadOptionIdl option;
    option.isLoadAllKeys = false;
    ASSERT_EQ(el5FilekeyManagerService_->LoadUserAppKey(userId, option), EFM_ERR_INVALID_PARAMETER);
}

/**
 * @tc.name: LoadUserAppKey005
 * @tc.desc: Load user app key, ext does not override it, interface default is used.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(El5FilekeyManagerServiceMockTest, LoadUserAppKey005, TestSize.Level0)
{
    el5FilekeyManagerService_->service_ = new TestEl5FilekeyServiceExtDefaults();

    AccessTokenID tokenId = AccessTokenKit::GetNativeTokenId("storage_daemon");
    MockIpc::SetCallingTokenID(static_cast<uint32_t>(tokenId));

    int32_t userId = 100;
    LoadOptionIdl option;
    option.isLoadAllKeys = true;
    ASSERT_EQ(el5FilekeyManagerService_->LoadUserAppKey(userId, option), EFM_ERR_CALL_POLICY_FAILED);
}

/**
 * @tc.name: UnloadUserAppKey001
 * @tc.desc: Unload user app key, service_ is null.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(El5FilekeyManagerServiceMockTest, UnloadUserAppKey001, TestSize.Level0)
{
    el5FilekeyManagerService_->service_ = nullptr;

    AccessTokenID tokenId = AccessTokenKit::GetNativeTokenId("storage_daemon");
    MockIpc::SetCallingTokenID(static_cast<uint32_t>(tokenId));

    int32_t userId = 100;
    UnloadOptionIdl option;
    option.isUnloadImmediately = true;
    ASSERT_EQ(el5FilekeyManagerService_->UnloadUserAppKey(userId, option), EFM_SUCCESS);
}

/**
 * @tc.name: UnloadUserAppKey002
 * @tc.desc: Unload user app key, service_ is not null.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(El5FilekeyManagerServiceMockTest, UnloadUserAppKey002, TestSize.Level0)
{
    TestEl5FilekeyServiceExt* ext = new TestEl5FilekeyServiceExt();
    el5FilekeyManagerService_->service_ = ext;

    AccessTokenID tokenId = AccessTokenKit::GetNativeTokenId("storage_daemon");
    MockIpc::SetCallingTokenID(static_cast<uint32_t>(tokenId));

    int32_t userId = 100;
    UnloadOptionIdl option;
    option.isUnloadImmediately = true;
    ASSERT_EQ(el5FilekeyManagerService_->UnloadUserAppKey(userId, option), EFM_SUCCESS);
    ASSERT_EQ(ext->GetUnloadUserId(), userId);
    ASSERT_EQ(ext->GetUnloadOption().isUnloadImmediately, option.isUnloadImmediately);
}

/**
 * @tc.name: UnloadUserAppKey003
 * @tc.desc: Unload user app key without permission.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(El5FilekeyManagerServiceMockTest, UnloadUserAppKey003, TestSize.Level0)
{
    el5FilekeyManagerService_->service_ = new TestEl5FilekeyServiceExt();

    MockIpc::SetCallingTokenID(0xFFFFFFFF);

    int32_t userId = 100;
    UnloadOptionIdl option;
    option.isUnloadImmediately = true;
    ASSERT_EQ(el5FilekeyManagerService_->UnloadUserAppKey(userId, option), EFM_ERR_NO_PERMISSION);
}

/**
 * @tc.name: UnloadUserAppKey004
 * @tc.desc: Unload user app key with invalid userId.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(El5FilekeyManagerServiceMockTest, UnloadUserAppKey004, TestSize.Level0)
{
    el5FilekeyManagerService_->service_ = new TestEl5FilekeyServiceExt();

    AccessTokenID tokenId = AccessTokenKit::GetNativeTokenId("storage_daemon");
    MockIpc::SetCallingTokenID(static_cast<uint32_t>(tokenId));

    int32_t userId = -1;
    UnloadOptionIdl option;
    option.isUnloadImmediately = false;
    ASSERT_EQ(el5FilekeyManagerService_->UnloadUserAppKey(userId, option), EFM_ERR_INVALID_PARAMETER);
}

/**
 * @tc.name: UnloadUserAppKey005
 * @tc.desc: Unload user app key, ext policy returns an error which is passed through.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(El5FilekeyManagerServiceMockTest, UnloadUserAppKey005, TestSize.Level0)
{
    TestEl5FilekeyServiceExt* ext = new TestEl5FilekeyServiceExt();
    ext->SetUnloadRet(EFM_ERR_DATABASE_FAILED);
    el5FilekeyManagerService_->service_ = ext;

    AccessTokenID tokenId = AccessTokenKit::GetNativeTokenId("storage_daemon");
    MockIpc::SetCallingTokenID(static_cast<uint32_t>(tokenId));

    int32_t userId = 100;
    UnloadOptionIdl option;
    option.isUnloadImmediately = false;
    ASSERT_EQ(el5FilekeyManagerService_->UnloadUserAppKey(userId, option), EFM_ERR_DATABASE_FAILED);
    ASSERT_EQ(ext->GetUnloadUserId(), userId);
    ASSERT_EQ(ext->GetUnloadOption().isUnloadImmediately, option.isUnloadImmediately);
}

/**
 * @tc.name: UnloadUserAppKey006
 * @tc.desc: Unload user app key, ext does not override it, interface default is used.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(El5FilekeyManagerServiceMockTest, UnloadUserAppKey006, TestSize.Level0)
{
    el5FilekeyManagerService_->service_ = new TestEl5FilekeyServiceExtBase();

    AccessTokenID tokenId = AccessTokenKit::GetNativeTokenId("storage_daemon");
    MockIpc::SetCallingTokenID(static_cast<uint32_t>(tokenId));

    int32_t userId = 100;
    UnloadOptionIdl option;
    option.isUnloadImmediately = true;
    ASSERT_EQ(el5FilekeyManagerService_->UnloadUserAppKey(userId, option), EFM_ERR_CALL_POLICY_FAILED);
}

/**
 * @tc.name: AcquireUserAccess001
 * @tc.desc: Acquire user access, service_ is null, result is delivered by callback.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(El5FilekeyManagerServiceMockTest, AcquireUserAccess001, TestSize.Level0)
{
    el5FilekeyManagerService_->service_ = nullptr;

    AccessTokenID tokenId = AccessTokenKit::GetNativeTokenId("foundation");
    MockIpc::SetCallingTokenID(static_cast<uint32_t>(tokenId));

    int32_t userId = 100;
    OHOS::sptr<TestUserAccessCallback> callback = new TestUserAccessCallback();
    ASSERT_EQ(el5FilekeyManagerService_->AcquireUserAccess(userId, callback), EFM_SUCCESS);
    ASSERT_TRUE(callback->WaitResult(1, WAIT_RESULT_TIMEOUT_MS));
    ASSERT_EQ(callback->GetLastResult(), EFM_SUCCESS);
}

/**
 * @tc.name: AcquireUserAccess002
 * @tc.desc: Acquire user access, service_ is not null, result is delivered by callback.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(El5FilekeyManagerServiceMockTest, AcquireUserAccess002, TestSize.Level0)
{
    el5FilekeyManagerService_->service_ = new TestEl5FilekeyServiceExt();

    AccessTokenID tokenId = AccessTokenKit::GetNativeTokenId("foundation");
    MockIpc::SetCallingTokenID(static_cast<uint32_t>(tokenId));

    int32_t userId = 100;
    OHOS::sptr<TestUserAccessCallback> callback = new TestUserAccessCallback();
    ASSERT_EQ(el5FilekeyManagerService_->AcquireUserAccess(userId, callback), EFM_SUCCESS);
    ASSERT_TRUE(callback->WaitResult(1, WAIT_RESULT_TIMEOUT_MS));
    ASSERT_EQ(callback->GetLastResult(), EFM_SUCCESS);
}

/**
 * @tc.name: AcquireUserAccess003
 * @tc.desc: Acquire user access without permission, rejection delivered by callback.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(El5FilekeyManagerServiceMockTest, AcquireUserAccess003, TestSize.Level0)
{
    el5FilekeyManagerService_->service_ = new TestEl5FilekeyServiceExt();

    MockIpc::SetCallingTokenID(0xFFFFFFFF);

    int32_t userId = 100;
    OHOS::sptr<TestUserAccessCallback> callback = new TestUserAccessCallback();
    ASSERT_EQ(el5FilekeyManagerService_->AcquireUserAccess(userId, callback), EFM_ERR_NO_PERMISSION);
    ASSERT_TRUE(callback->WaitResult(1, WAIT_RESULT_TIMEOUT_MS));
    ASSERT_EQ(callback->GetLastResult(), EFM_ERR_NO_PERMISSION);
}

/**
 * @tc.name: AcquireUserAccess004
 * @tc.desc: Acquire user access with invalid userId, rejection delivered by callback.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(El5FilekeyManagerServiceMockTest, AcquireUserAccess004, TestSize.Level0)
{
    el5FilekeyManagerService_->service_ = new TestEl5FilekeyServiceExt();

    AccessTokenID tokenId = AccessTokenKit::GetNativeTokenId("foundation");
    MockIpc::SetCallingTokenID(static_cast<uint32_t>(tokenId));

    int32_t userId = -1;
    OHOS::sptr<TestUserAccessCallback> callback = new TestUserAccessCallback();
    ASSERT_EQ(el5FilekeyManagerService_->AcquireUserAccess(userId, callback), EFM_ERR_INVALID_PARAMETER);
    ASSERT_TRUE(callback->WaitResult(1, WAIT_RESULT_TIMEOUT_MS));
    ASSERT_EQ(callback->GetLastResult(), EFM_ERR_INVALID_PARAMETER);
}

/**
 * @tc.name: AcquireUserAccess005
 * @tc.desc: Acquire user access without permission and with invalid userId,
 *           permission check takes precedence over parameter check.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(El5FilekeyManagerServiceMockTest, AcquireUserAccess005, TestSize.Level0)
{
    el5FilekeyManagerService_->service_ = new TestEl5FilekeyServiceExt();

    MockIpc::SetCallingTokenID(0xFFFFFFFF);

    int32_t userId = -1;
    OHOS::sptr<TestUserAccessCallback> callback = new TestUserAccessCallback();
    ASSERT_EQ(el5FilekeyManagerService_->AcquireUserAccess(userId, callback), EFM_ERR_NO_PERMISSION);
    ASSERT_TRUE(callback->WaitResult(1, WAIT_RESULT_TIMEOUT_MS));
    ASSERT_EQ(callback->GetLastResult(), EFM_ERR_NO_PERMISSION);
}

/**
 * @tc.name: AcquireUserAccess006
 * @tc.desc: Acquire user access with null callback, rejected synchronously.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(El5FilekeyManagerServiceMockTest, AcquireUserAccess006, TestSize.Level0)
{
    el5FilekeyManagerService_->service_ = new TestEl5FilekeyServiceExt();

    AccessTokenID tokenId = AccessTokenKit::GetNativeTokenId("foundation");
    MockIpc::SetCallingTokenID(static_cast<uint32_t>(tokenId));

    int32_t userId = 100;
    OHOS::sptr<TestUserAccessCallback> callback = nullptr;
    ASSERT_EQ(el5FilekeyManagerService_->AcquireUserAccess(userId, callback), EFM_ERR_INVALID_PARAMETER);
}

/**
 * @tc.name: AcquireUserAccess007
 * @tc.desc: Acquire user access, ext policy fails, failure code is delivered by callback.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(El5FilekeyManagerServiceMockTest, AcquireUserAccess007, TestSize.Level0)
{
    TestEl5FilekeyServiceExt *ext = new TestEl5FilekeyServiceExt();
    ext->SetUserAccessRet(EFM_ERR_CALL_POLICY_FAILED);
    el5FilekeyManagerService_->service_ = ext;

    AccessTokenID tokenId = AccessTokenKit::GetNativeTokenId("foundation");
    MockIpc::SetCallingTokenID(static_cast<uint32_t>(tokenId));

    int32_t userId = 100;
    OHOS::sptr<TestUserAccessCallback> callback = new TestUserAccessCallback();
    ASSERT_EQ(el5FilekeyManagerService_->AcquireUserAccess(userId, callback), EFM_SUCCESS);
    ASSERT_TRUE(callback->WaitResult(1, WAIT_RESULT_TIMEOUT_MS));
    ASSERT_EQ(callback->GetLastResult(), EFM_ERR_CALL_POLICY_FAILED);
}

/**
 * @tc.name: ReleaseUserAccess001
 * @tc.desc: Release user access, service_ is null, result is delivered by callback.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(El5FilekeyManagerServiceMockTest, ReleaseUserAccess001, TestSize.Level0)
{
    el5FilekeyManagerService_->service_ = nullptr;

    AccessTokenID tokenId = AccessTokenKit::GetNativeTokenId("foundation");
    MockIpc::SetCallingTokenID(static_cast<uint32_t>(tokenId));

    int32_t userId = 100;
    OHOS::sptr<TestUserAccessCallback> callback = new TestUserAccessCallback();
    ASSERT_EQ(el5FilekeyManagerService_->ReleaseUserAccess(userId, callback), EFM_SUCCESS);
    ASSERT_TRUE(callback->WaitResult(1, WAIT_RESULT_TIMEOUT_MS));
    ASSERT_EQ(callback->GetLastResult(), EFM_SUCCESS);
}
/**
 * @tc.name: ReleaseUserAccess002
 * @tc.desc: Release user access, ext policy succeeds, result is delivered by callback.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(El5FilekeyManagerServiceMockTest, ReleaseUserAccess002, TestSize.Level0)
{
    el5FilekeyManagerService_->service_ = new TestEl5FilekeyServiceExt();

    AccessTokenID tokenId = AccessTokenKit::GetNativeTokenId("foundation");
    MockIpc::SetCallingTokenID(static_cast<uint32_t>(tokenId));

    int32_t userId = 100;
    OHOS::sptr<TestUserAccessCallback> callback = new TestUserAccessCallback();
    ASSERT_EQ(el5FilekeyManagerService_->ReleaseUserAccess(userId, callback), EFM_SUCCESS);
    ASSERT_TRUE(callback->WaitResult(1, WAIT_RESULT_TIMEOUT_MS));
    ASSERT_EQ(callback->GetLastResult(), EFM_SUCCESS);
}
/**
 * @tc.name: ReleaseUserAccess003
 * @tc.desc: Release user access without permission, rejection delivered by callback.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(El5FilekeyManagerServiceMockTest, ReleaseUserAccess003, TestSize.Level0)
{
    el5FilekeyManagerService_->service_ = new TestEl5FilekeyServiceExt();

    MockIpc::SetCallingTokenID(0xFFFFFFFF);

    int32_t userId = 100;
    OHOS::sptr<TestUserAccessCallback> callback = new TestUserAccessCallback();
    ASSERT_EQ(el5FilekeyManagerService_->ReleaseUserAccess(userId, callback), EFM_ERR_NO_PERMISSION);
    ASSERT_TRUE(callback->WaitResult(1, WAIT_RESULT_TIMEOUT_MS));
    ASSERT_EQ(callback->GetLastResult(), EFM_ERR_NO_PERMISSION);
}
/**
 * @tc.name: ReleaseUserAccess004
 * @tc.desc: Release user access, ext policy fails, failure code is delivered by callback.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(El5FilekeyManagerServiceMockTest, ReleaseUserAccess004, TestSize.Level0)
{
    TestEl5FilekeyServiceExt *ext = new TestEl5FilekeyServiceExt();
    ext->SetUserAccessRet(EFM_ERR_CALL_POLICY_FAILED);
    el5FilekeyManagerService_->service_ = ext;

    AccessTokenID tokenId = AccessTokenKit::GetNativeTokenId("foundation");
    MockIpc::SetCallingTokenID(static_cast<uint32_t>(tokenId));

    int32_t userId = 100;
    OHOS::sptr<TestUserAccessCallback> callback = new TestUserAccessCallback();
    ASSERT_EQ(el5FilekeyManagerService_->ReleaseUserAccess(userId, callback), EFM_SUCCESS);
    ASSERT_TRUE(callback->WaitResult(1, WAIT_RESULT_TIMEOUT_MS));
    ASSERT_EQ(callback->GetLastResult(), EFM_ERR_CALL_POLICY_FAILED);
}
/**
 * @tc.name: ReleaseUserAccess005
 * @tc.desc: Release user access with invalid userId, rejection delivered by callback.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(El5FilekeyManagerServiceMockTest, ReleaseUserAccess005, TestSize.Level0)
{
    el5FilekeyManagerService_->service_ = new TestEl5FilekeyServiceExt();

    AccessTokenID tokenId = AccessTokenKit::GetNativeTokenId("foundation");
    MockIpc::SetCallingTokenID(static_cast<uint32_t>(tokenId));

    int32_t userId = -1;
    OHOS::sptr<TestUserAccessCallback> callback = new TestUserAccessCallback();
    ASSERT_EQ(el5FilekeyManagerService_->ReleaseUserAccess(userId, callback), EFM_ERR_INVALID_PARAMETER);
    ASSERT_TRUE(callback->WaitResult(1, WAIT_RESULT_TIMEOUT_MS));
    ASSERT_EQ(callback->GetLastResult(), EFM_ERR_INVALID_PARAMETER);
}
/**
 * @tc.name: ReleaseUserAccess006
 * @tc.desc: Release user access with null callback, rejected synchronously.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(El5FilekeyManagerServiceMockTest, ReleaseUserAccess006, TestSize.Level0)
{
    el5FilekeyManagerService_->service_ = new TestEl5FilekeyServiceExt();

    AccessTokenID tokenId = AccessTokenKit::GetNativeTokenId("foundation");
    MockIpc::SetCallingTokenID(static_cast<uint32_t>(tokenId));

    int32_t userId = 100;
    OHOS::sptr<TestUserAccessCallback> callback = nullptr;
    ASSERT_EQ(el5FilekeyManagerService_->ReleaseUserAccess(userId, callback), EFM_ERR_INVALID_PARAMETER);
}

