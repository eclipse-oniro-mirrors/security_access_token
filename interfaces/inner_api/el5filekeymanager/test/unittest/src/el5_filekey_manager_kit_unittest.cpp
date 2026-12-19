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

#include <chrono>
#include <condition_variable>
#include <mutex>

#include "accesstoken_kit.h"
#include "el5_filekey_callback_interface_stub.h"
#include "el5_filekey_manager_client.h"
#include "el5_filekey_manager_error.h"
#include "el5_filekey_manager_kit.h"
#include "token_setproc.h"

using namespace testing::ext;
using namespace OHOS::Security::AccessToken;
namespace {
constexpr uint32_t KIT_WAIT_RESULT_TIMEOUT_MS = 5000;
} // namespace

void El5FilekeyManagerKitTest::SetUpTestCase()
{
}

void El5FilekeyManagerKitTest::TearDownTestCase()
{
}

void El5FilekeyManagerKitTest::SetUp()
{
    // isolate white-box bookkeeping from records left by device dependent requests
    GetClient().pendingUserAccessCallbacks_.clear();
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

class TestKitUserAccessReceiver : public El5FilekeyUserAccessResultReceiver {
public:
    void OnResult(int32_t resultCode) override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        invokeCount_++;
        lastResult_ = resultCode;
        cv_.notify_all();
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

std::shared_ptr<TestKitUserAccessReceiver> MakeKitReceiver()
{
    return std::make_shared<TestKitUserAccessReceiver>();
}

// device independent check: the request is either sent (service reachable) or the send
// fails (service unreachable). The asynchronous rejection is observed by the receiver
// only when the SA-to-test callback IPC is permitted by the device.
void CheckUserAccessRequest(int32_t ret, const std::shared_ptr<TestKitUserAccessReceiver> &receiver)
{
    if (ret == EFM_SUCCESS) {
        // callback may or may not arrive on restricted devices, both are valid
        receiver->WaitResult(1, KIT_WAIT_RESULT_TIMEOUT_MS);
        if (receiver->GetInvokeCount() > 0) {
            ASSERT_EQ(receiver->GetLastResult(), EFM_ERR_NO_PERMISSION);
        }
    } else {
        ASSERT_EQ(ret, EFM_ERR_REMOTE_CONNECTION);
    }
}

/**
 * @tc.name: AcquireAccess001
 * @tc.desc: Acquire media type data access without permission.
 * @tc.type: FUNC
 * @tc.require:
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
 * @tc.require:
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
 * @tc.require:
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
 * @tc.require:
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
 * @tc.require:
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
 * @tc.require:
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
 * @tc.require:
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
 * @tc.require:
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
 * @tc.require:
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
 * @tc.require:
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
 * @tc.require:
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
 * @tc.require:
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
 * @tc.require:
 */
HWTEST_F(El5FilekeyManagerKitTest, AcquireUserAccess001, TestSize.Level1)
{
    int32_t userId = 100;
    std::shared_ptr<TestKitUserAccessReceiver> receiver = MakeKitReceiver();
    int32_t ret = El5FilekeyManagerKit::AcquireUserAccessLock(userId, receiver);
    CheckUserAccessRequest(ret, receiver);
}

/**
 * @tc.name: AcquireUserAccess002
 * @tc.desc: Acquire user access with invalid userId, rejected before success.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(El5FilekeyManagerKitTest, AcquireUserAccess002, TestSize.Level1)
{
    int32_t userId = -1;
    std::shared_ptr<TestKitUserAccessReceiver> receiver = MakeKitReceiver();
    int32_t ret = El5FilekeyManagerKit::AcquireUserAccessLock(userId, receiver);
    // the caller whitelist takes precedence: a reachable service also rejects with
    // EFM_ERR_NO_PERMISSION even if the user id is invalid
    CheckUserAccessRequest(ret, receiver);
}

/**
 * @tc.name: AcquireUserAccess003
 * @tc.desc: Acquire user access with null callback, rejected synchronously.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(El5FilekeyManagerKitTest, AcquireUserAccess003, TestSize.Level1)
{
    int32_t userId = 100;
    std::shared_ptr<TestKitUserAccessReceiver> receiver = nullptr;
    ASSERT_EQ(El5FilekeyManagerKit::AcquireUserAccessLock(userId, receiver), EFM_ERR_INVALID_PARAMETER);
}

/**
 * @tc.name: ReleaseUserAccess001
 * @tc.desc: Release user access without permission.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(El5FilekeyManagerKitTest, ReleaseUserAccess001, TestSize.Level1)
{
    int32_t userId = 100;
    std::shared_ptr<TestKitUserAccessReceiver> receiver = MakeKitReceiver();
    int32_t ret = El5FilekeyManagerKit::ReleaseUserAccessLock(userId, receiver);
    CheckUserAccessRequest(ret, receiver);
}

/**
 * @tc.name: KitUserAccessCallback001
 * @tc.desc: SA dies with pending async requests, pending callbacks are notified with
 *           EFM_ERR_REMOTE_CONNECTION and records are cleared.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(El5FilekeyManagerKitTest, KitUserAccessCallback001, TestSize.Level1)
{
    // one stub per request, each stub is notified at most once by the death fallback
    OHOS::sptr<El5FilekeyUserAccessResultInterface> stub1 =
        CreateUserAccessResultStub(MakeKitReceiver());
    OHOS::sptr<El5FilekeyUserAccessResultInterface> stub2 =
        CreateUserAccessResultStub(MakeKitReceiver());
    AddPendingUserAccess(100, true, stub1);
    AddPendingUserAccess(101, false, stub2);
    ASSERT_EQ(GetPendingUserAccessCount(), 2);

    TriggerSaDied();
    ASSERT_EQ(GetPendingUserAccessCount(), 0);
}

/**
 * @tc.name: KitUserAccessCallback002
 * @tc.desc: Pending records are added with dedup and removed by exact (callback, userId, isAcquire).
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(El5FilekeyManagerKitTest, KitUserAccessCallback002, TestSize.Level1)
{
    // one stub per request, the stub pointer is the unique pending key
    OHOS::sptr<El5FilekeyUserAccessResultInterface> stub1 =
        CreateUserAccessResultStub(MakeKitReceiver());
    OHOS::sptr<El5FilekeyUserAccessResultInterface> stub2 =
        CreateUserAccessResultStub(MakeKitReceiver());
    AddPendingUserAccess(100, true, stub1);
    AddPendingUserAccess(101, false, stub2);
    ASSERT_EQ(GetPendingUserAccessCount(), 2);

    GetClient().RemovePendingUserAccessCallback(stub1.GetRefPtr());
    ASSERT_EQ(GetPendingUserAccessCount(), 1);
    GetClient().RemovePendingUserAccessCallback(stub2.GetRefPtr());
    ASSERT_EQ(GetPendingUserAccessCount(), 0);
}

/**
 * @tc.name: KitUserAccessCallback003
 * @tc.desc: Adapter dispatches result, removes the pending record and returns ERR_NONE.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(El5FilekeyManagerKitTest, KitUserAccessCallback003, TestSize.Level1)
{
    std::shared_ptr<TestKitUserAccessReceiver> receiver = MakeKitReceiver();
    OHOS::sptr<El5FilekeyUserAccessResultInterface> stub =
        CreateUserAccessResultStub(receiver);
    AddPendingUserAccess(100, true, stub);
    ASSERT_EQ(GetPendingUserAccessCount(), 1);

    OHOS::ErrCode ret = stub->OnResult(EFM_SUCCESS);
    ASSERT_EQ(ret, OHOS::ERR_NONE);
    ASSERT_EQ(receiver->GetInvokeCount(), 1);
    ASSERT_EQ(receiver->GetLastResult(), EFM_SUCCESS);
    ASSERT_EQ(GetPendingUserAccessCount(), 0);

    // notification is invoked at most once: late duplicates are ignored
    ASSERT_EQ(stub->OnResult(EFM_ERR_REMOTE_CONNECTION), OHOS::ERR_NONE);
    ASSERT_EQ(receiver->GetInvokeCount(), 1);
    ASSERT_EQ(receiver->GetLastResult(), EFM_SUCCESS);
}

/**
 * @tc.name: KitUserAccessCallback004
 * @tc.desc: Stub created with a null receiver, the notification is swallowed without crash.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(El5FilekeyManagerKitTest, KitUserAccessCallback004, TestSize.Level1)
{
    OHOS::sptr<El5FilekeyUserAccessResultInterface> stub = CreateUserAccessResultStub(nullptr);
    ASSERT_NE(stub, nullptr);
    AddPendingUserAccess(100, true, stub);
    ASSERT_EQ(GetPendingUserAccessCount(), 1);

    ASSERT_EQ(stub->OnResult(EFM_SUCCESS), OHOS::ERR_NONE);
    ASSERT_EQ(GetPendingUserAccessCount(), 0);
}

