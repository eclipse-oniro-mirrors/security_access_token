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

#include "el5_filekey_manager_kit_unittest.h"

#include "accesstoken_kit.h"
#include "el5_filekey_callback_interface_stub.h"
#include "el5_filekey_manager_client.h"
#include "el5_filekey_manager_error.h"
#include "el5_filekey_manager_kit.h"
#include "token_setproc.h"

using namespace testing::ext;
using namespace OHOS::Security::AccessToken;

void El5FilekeyManagerKitTest::SetUpTestCase()
{
}

void El5FilekeyManagerKitTest::TearDownTestCase()
{
}

void El5FilekeyManagerKitTest::SetUp()
{
}

void El5FilekeyManagerKitTest::TearDown()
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

class TestKitUserAccessCallback : public El5FilekeyUserAccessCallback {
public:
    void OnAcquireResult(int32_t userId, int32_t resultCode) override
    {
        acquireCount_++;
        lastAcquireResult_ = resultCode;
        lastUserId_ = userId;
    }

    void OnReleaseResult(int32_t userId, int32_t resultCode) override
    {
        releaseCount_++;
        lastReleaseResult_ = resultCode;
    }

    int32_t acquireCount_ = 0;
    int32_t releaseCount_ = 0;
    int32_t lastAcquireResult_ = -1;
    int32_t lastReleaseResult_ = -1;
    int32_t lastUserId_ = -1;
};

/**
 * @tc.name: AcquireAccess001
 * @tc.desc: Acquire media type data access without permission.
 * @tc.type: FUNC
 * @tc.require: issueI9JGMV
 */
HWTEST_F(El5FilekeyManagerKitTest, AcquireAccess001, TestSize.Level1)
{
    DataLockType type = DataLockType::MEDIA_DATA;
    ASSERT_EQ(El5FilekeyManagerKit::AcquireAccess(static_cast<DataLockType>(type)), EFM_ERR_NO_PERMISSION);
}

/**
 * @tc.name: AcquireAccess002
 * @tc.desc: Acquire all type data access without permission.
 * @tc.type: FUNC
 * @tc.require: issueI9JGMV
 */
HWTEST_F(El5FilekeyManagerKitTest, AcquireAccess002, TestSize.Level1)
{
    DataLockType type = DataLockType::ALL_DATA;
    ASSERT_EQ(El5FilekeyManagerKit::AcquireAccess(static_cast<DataLockType>(type)), EFM_ERR_NO_PERMISSION);
}

/**
 * @tc.name: ReleaseAccess001
 * @tc.desc: Release media type data access without permission.
 * @tc.type: FUNC
 * @tc.require: issueI9JGMV
 */
HWTEST_F(El5FilekeyManagerKitTest, ReleaseAccess001, TestSize.Level1)
{
    DataLockType type = DataLockType::MEDIA_DATA;
    ASSERT_EQ(El5FilekeyManagerKit::ReleaseAccess(static_cast<DataLockType>(type)), EFM_ERR_NO_PERMISSION);
}

/**
 * @tc.name: ReleaseAccess002
 * @tc.desc: Release all type data access without permission.
 * @tc.type: FUNC
 * @tc.require: issueI9JGMV
 */
HWTEST_F(El5FilekeyManagerKitTest, ReleaseAccess002, TestSize.Level1)
{
    DataLockType type = DataLockType::ALL_DATA;
    ASSERT_EQ(El5FilekeyManagerKit::ReleaseAccess(static_cast<DataLockType>(type)), EFM_ERR_NO_PERMISSION);
}

/**
 * @tc.name: GenerateAppKey001
 * @tc.desc: Generate app key by uid and bundle name without permission.
 * @tc.type: FUNC
 * @tc.require: issueI9JGMV
 */
HWTEST_F(El5FilekeyManagerKitTest, GenerateAppKey001, TestSize.Level1)
{
    int32_t uid = 10010;
    std::string bundleName = "com.ohos.systemui";
    std::string keyId;
    ASSERT_EQ(El5FilekeyManagerKit::GenerateAppKey(uid, bundleName, keyId), EFM_ERR_NO_PERMISSION);
}

/**
 * @tc.name: DeleteAppKey001
 * @tc.desc: Delete app key by bundle name and user id without permission.
 * @tc.type: FUNC
 * @tc.require: issueI9JGMV
 */
HWTEST_F(El5FilekeyManagerKitTest, DeleteAppKey001, TestSize.Level1)
{
    std::string bundleName = "";
    int32_t userId = 100;
    ASSERT_EQ(El5FilekeyManagerKit::DeleteAppKey(bundleName, userId), EFM_ERR_NO_PERMISSION);
}

/**
 * @tc.name: SetFilePathPolicy001
 * @tc.desc: Set path policy without permission.
 * @tc.type: FUNC
 * @tc.require: issueI9Q6K2
 */
HWTEST_F(El5FilekeyManagerKitTest, SetFilePathPolicy001, TestSize.Level1)
{
    ASSERT_EQ(El5FilekeyManagerKit::SetFilePathPolicy(), EFM_ERR_NO_PERMISSION);
}

/**
 * @tc.name: RegisterCallback001
 * @tc.desc: Register app key generation callback without permission.
 * @tc.type: FUNC
 * @tc.require: issueI9Q6K2
 */
HWTEST_F(El5FilekeyManagerKitTest, RegisterCallback001, TestSize.Level1)
{
    ASSERT_NE(El5FilekeyManagerKit::RegisterCallback((new (std::nothrow) TestEl5FilekeyCallback())), EFM_SUCCESS);
}

/**
 * @tc.name: GenerateGroupIDKey001
 * @tc.desc: Generate data group key by userId and group id without permission.
 * @tc.type: FUNC
 * @tc.require: issueI9JGMV
 */
HWTEST_F(El5FilekeyManagerKitTest, GenerateGroupIDKey001, TestSize.Level1)
{
    uint32_t uid = 100;
    std::string groupID = "abcdefghijklmn";
    std::string keyId;
    ASSERT_EQ(El5FilekeyManagerKit::GenerateGroupIDKey(uid, groupID, keyId), EFM_ERR_NO_PERMISSION);
}

/**
 * @tc.name: DeleteGroupIDKey001
 * @tc.desc: Delete data group key by user id and group id without permission.
 * @tc.type: FUNC
 * @tc.require: issueI9JGMV
 */
HWTEST_F(El5FilekeyManagerKitTest, DeleteGroupIDKey001, TestSize.Level1)
{
    uint32_t uid = 100;
    std::string groupID = "";
    ASSERT_EQ(El5FilekeyManagerKit::DeleteGroupIDKey(uid, groupID), EFM_ERR_NO_PERMISSION);
}

/**
 * @tc.name: QueryAppKeyState001
 * @tc.desc: Query media type app key without permission.
 * @tc.type: FUNC
 * @tc.require: issueI9JGMV
 */
HWTEST_F(El5FilekeyManagerKitTest, QueryAppKeyState001, TestSize.Level1)
{
    DataLockType type = DataLockType::MEDIA_DATA;
    ASSERT_EQ(El5FilekeyManagerKit::QueryAppKeyState(static_cast<DataLockType>(type)), EFM_ERR_NO_PERMISSION);
}

/**
 * @tc.name: QueryAppKeyState002
 * @tc.desc: Query all type app key without permission.
 * @tc.type: FUNC
 * @tc.require: issueI9JGMV
 */
HWTEST_F(El5FilekeyManagerKitTest, QueryAppKeyState002, TestSize.Level1)
{
    DataLockType type = DataLockType::ALL_DATA;
    ASSERT_EQ(El5FilekeyManagerKit::QueryAppKeyState(static_cast<DataLockType>(type)), EFM_ERR_NO_PERMISSION);
}

/**
 * @tc.name: LoadUserAppKey001
 * @tc.desc: Load user app key without permission.
 * @tc.type: FUNC
 * @tc.require: issueI9JGMV
 */
HWTEST_F(El5FilekeyManagerKitTest, LoadUserAppKey001, TestSize.Level1)
{
    int32_t userId = 100;
    LoadOption option;
    option.isLoadAllKeys = true;
    ASSERT_NE(El5FilekeyManagerKit::LoadUserAppKey(userId, option), EFM_SUCCESS);
}

/**
 * @tc.name: LoadUserAppKey002
 * @tc.desc: Load user app key with invalid userId.
 * @tc.type: FUNC
 * @tc.require: issueI9JGMV
 */
HWTEST_F(El5FilekeyManagerKitTest, LoadUserAppKey002, TestSize.Level1)
{
    int32_t userId = -1;
    LoadOption option;
    option.isLoadAllKeys = false;
    ASSERT_NE(El5FilekeyManagerKit::LoadUserAppKey(userId, option), EFM_SUCCESS);
}

/**
 * @tc.name: AcquireUserAccess001
 * @tc.desc: Acquire user access without permission.
 * @tc.type: FUNC
 * @tc.require: issueI9JGMV
 */
HWTEST_F(El5FilekeyManagerKitTest, AcquireUserAccess001, TestSize.Level1)
{
    int32_t userId = 100;
    OHOS::sptr<TestKitUserAccessCallback> callback = new TestKitUserAccessCallback();
    ASSERT_EQ(El5FilekeyManagerKit::AcquireUserAccess(userId, callback), EFM_ERR_REMOTE_CONNECTION);
}

/**
 * @tc.name: AcquireUserAccess002
 * @tc.desc: Acquire user access with invalid userId, rejected before success.
 * @tc.type: FUNC
 * @tc.require: issueI9JGMV
 */
HWTEST_F(El5FilekeyManagerKitTest, AcquireUserAccess002, TestSize.Level1)
{
    int32_t userId = -1;
    OHOS::sptr<TestKitUserAccessCallback> callback = new TestKitUserAccessCallback();
    ASSERT_EQ(El5FilekeyManagerKit::AcquireUserAccess(userId, callback), EFM_ERR_REMOTE_CONNECTION);
}

/**
 * @tc.name: AcquireUserAccess003
 * @tc.desc: Acquire user access with null callback, rejected synchronously.
 * @tc.type: FUNC
 * @tc.require: issueI9JGMV
 */
HWTEST_F(El5FilekeyManagerKitTest, AcquireUserAccess003, TestSize.Level1)
{
    int32_t userId = 100;
    OHOS::sptr<TestKitUserAccessCallback> callback = nullptr;
    ASSERT_EQ(El5FilekeyManagerKit::AcquireUserAccess(userId, callback), EFM_ERR_INVALID_PARAMETER);
}

/**
 * @tc.name: ReleaseUserAccess001
 * @tc.desc: Release user access without permission.
 * @tc.type: FUNC
 * @tc.require: issueI9JGMV
 */
HWTEST_F(El5FilekeyManagerKitTest, ReleaseUserAccess001, TestSize.Level1)
{
    int32_t userId = 100;
    OHOS::sptr<TestKitUserAccessCallback> callback = new TestKitUserAccessCallback();
    ASSERT_EQ(El5FilekeyManagerKit::ReleaseUserAccess(userId, callback), EFM_ERR_REMOTE_CONNECTION);
}

/**
 * @tc.name: ReleaseUserAccess002
 * @tc.desc: Release user access with invalid userId, rejected before success.
 * @tc.type: FUNC
 * @tc.require: issueI9JGMV
 */
HWTEST_F(El5FilekeyManagerKitTest, ReleaseUserAccess002, TestSize.Level1)
{
    int32_t userId = -1;
    OHOS::sptr<TestKitUserAccessCallback> callback = new TestKitUserAccessCallback();
    ASSERT_EQ(El5FilekeyManagerKit::ReleaseUserAccess(userId, callback), EFM_ERR_REMOTE_CONNECTION);
}

/**
 * @tc.name: ReleaseUserAccess003
 * @tc.desc: Release user access with null callback, rejected synchronously.
 * @tc.type: FUNC
 * @tc.require: issueI9JGMV
 */
HWTEST_F(El5FilekeyManagerKitTest, ReleaseUserAccess003, TestSize.Level1)
{
    int32_t userId = 100;
    OHOS::sptr<TestKitUserAccessCallback> callback = nullptr;
    ASSERT_EQ(El5FilekeyManagerKit::ReleaseUserAccess(userId, callback), EFM_ERR_INVALID_PARAMETER);
}

/**
 * @tc.name: KitUserAccessCallback001
 * @tc.desc: SA dies with pending async requests, pending callbacks are notified with
 *           EFM_ERR_REMOTE_CONNECTION and records are cleared.
 * @tc.type: FUNC
 * @tc.require: issueI9JGMV
 */
HWTEST_F(El5FilekeyManagerKitTest, KitUserAccessCallback001, TestSize.Level1)
{
    OHOS::sptr<TestKitUserAccessCallback> callback = new TestKitUserAccessCallback();
    AddPendingUserAccess(100, true, callback);
    AddPendingUserAccess(101, false, callback);
    ASSERT_EQ(GetPendingUserAccessCount(), 2);

    TriggerSaDied();
    ASSERT_EQ(GetPendingUserAccessCount(), 0);
    ASSERT_EQ(callback->acquireCount_, 1);
    ASSERT_EQ(callback->releaseCount_, 1);
    ASSERT_EQ(callback->lastAcquireResult_, EFM_ERR_REMOTE_CONNECTION);
    ASSERT_EQ(callback->lastReleaseResult_, EFM_ERR_REMOTE_CONNECTION);
}

/**
 * @tc.name: KitUserAccessCallback002
 * @tc.desc: Pending records are added with dedup and removed by exact (callback, userId, isAcquire).
 * @tc.type: FUNC
 * @tc.require: issueI9JGMV
 */
HWTEST_F(El5FilekeyManagerKitTest, KitUserAccessCallback002, TestSize.Level1)
{
    OHOS::sptr<TestKitUserAccessCallback> callback = new TestKitUserAccessCallback();
    AddPendingUserAccess(100, true, callback);
    AddPendingUserAccess(100, true, callback); // dedup
    AddPendingUserAccess(101, true, callback);
    ASSERT_EQ(GetPendingUserAccessCount(), 2);

    GetClient().RemovePendingUserAccessCallback(callback, 100, true);
    ASSERT_EQ(GetPendingUserAccessCount(), 1);
    GetClient().RemovePendingUserAccessCallback(callback, 101, true);
    ASSERT_EQ(GetPendingUserAccessCount(), 0);
}

/**
 * @tc.name: KitUserAccessCallback003
 * @tc.desc: Adapter dispatches result, removes the pending record and returns ERR_NONE.
 * @tc.type: FUNC
 * @tc.require: issueI9JGMV
 */
HWTEST_F(El5FilekeyManagerKitTest, KitUserAccessCallback003, TestSize.Level1)
{
    OHOS::sptr<TestKitUserAccessCallback> callback = new TestKitUserAccessCallback();
    AddPendingUserAccess(100, true, callback);
    ASSERT_EQ(GetPendingUserAccessCount(), 1);

    OHOS::ErrCode ret = callback->OnAcquireUserAccessResult(100, EFM_SUCCESS);
    ASSERT_EQ(ret, OHOS::ERR_NONE);
    ASSERT_EQ(callback->acquireCount_, 1);
    ASSERT_EQ(callback->lastAcquireResult_, EFM_SUCCESS);
    ASSERT_EQ(callback->lastUserId_, 100);
    ASSERT_EQ(GetPendingUserAccessCount(), 0);
}

/**
 * @tc.name: KitUserAccessCallback004
 * @tc.desc: RemoveAllPendingUserAccessCallback removes all pending records of the callback
 *           object (invoked by the adapter destructor).
 * @tc.type: FUNC
 * @tc.require: issueI9JGMV
 */
HWTEST_F(El5FilekeyManagerKitTest, KitUserAccessCallback004, TestSize.Level1)
{
    OHOS::sptr<TestKitUserAccessCallback> callback = new TestKitUserAccessCallback();
    AddPendingUserAccess(100, true, callback);
    AddPendingUserAccess(101, false, callback);
    ASSERT_EQ(GetPendingUserAccessCount(), 2);

    GetClient().RemoveAllPendingUserAccessCallback(callback.GetRefPtr());
    ASSERT_EQ(GetPendingUserAccessCount(), 0);
}
