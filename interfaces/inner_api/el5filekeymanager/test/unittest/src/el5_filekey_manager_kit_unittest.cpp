/*
 * Copyright (c) 2024-2026 Huawei Device Co., Ltd.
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

/**
 * @tc.name: AcquireUserAccess001
 * @tc.desc: Acquire user access, device independent check.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(El5FilekeyManagerKitTest, AcquireUserAccess001, TestSize.Level1)
{
    int32_t userId = 100;
    std::shared_ptr<TestKitUserAccessReceiver> receiver = MakeKitReceiver();
    int32_t ret = El5FilekeyManagerKit::AcquireUserAccessLock(userId, receiver);
    if (ret == EFM_SUCCESS) {
        // service reachable: callback may or may not arrive on restricted devices
        receiver->WaitResult(1, 5000);
        if (receiver->GetInvokeCount() > 0) {
            ASSERT_EQ(receiver->GetLastResult(), EFM_ERR_NO_PERMISSION);
        }
    } else {
        ASSERT_EQ(ret, EFM_ERR_REMOTE_CONNECTION);
    }
}

/**
 * @tc.name: AcquireUserAccess002
 * @tc.desc: Acquire user access with invalid userId, device independent check.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(El5FilekeyManagerKitTest, AcquireUserAccess002, TestSize.Level1)
{
    int32_t userId = -1;
    std::shared_ptr<TestKitUserAccessReceiver> receiver = MakeKitReceiver();
    int32_t ret = El5FilekeyManagerKit::AcquireUserAccessLock(userId, receiver);
    if (ret == EFM_SUCCESS) {
        receiver->WaitResult(1, 5000);
        if (receiver->GetInvokeCount() > 0) {
            ASSERT_EQ(receiver->GetLastResult(), EFM_ERR_NO_PERMISSION);
        }
    } else {
        ASSERT_EQ(ret, EFM_ERR_REMOTE_CONNECTION);
    }
}

/**
 * @tc.name: AcquireUserAccess003
 * @tc.desc: Acquire user access with null receiver.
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
 * @tc.desc: Release user access, device independent check.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(El5FilekeyManagerKitTest, ReleaseUserAccess001, TestSize.Level1)
{
    int32_t userId = 100;
    std::shared_ptr<TestKitUserAccessReceiver> receiver = MakeKitReceiver();
    int32_t ret = El5FilekeyManagerKit::ReleaseUserAccessLock(userId, receiver);
    if (ret == EFM_SUCCESS) {
        receiver->WaitResult(1, 5000);
        if (receiver->GetInvokeCount() > 0) {
            ASSERT_EQ(receiver->GetLastResult(), EFM_ERR_NO_PERMISSION);
        }
    } else {
        ASSERT_EQ(ret, EFM_ERR_REMOTE_CONNECTION);
    }
}

/**
 * @tc.name: ReleaseUserAccess002
 * @tc.desc: Release user access with null receiver.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(El5FilekeyManagerKitTest, ReleaseUserAccess002, TestSize.Level1)
{
    int32_t userId = 100;
    std::shared_ptr<TestKitUserAccessReceiver> receiver = nullptr;
    ASSERT_EQ(El5FilekeyManagerKit::ReleaseUserAccessLock(userId, receiver), EFM_ERR_INVALID_PARAMETER);
}
