/*
 * Copyright (c) 2024 Huawei Device Co., Ltd.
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

#ifndef EL5_FILEKEY_MANAGER_KIT_UNITTEST_H
#define EL5_FILEKEY_MANAGER_KIT_UNITTEST_H

#include <cstdint>
#include <gtest/gtest.h>

#include "el5_filekey_manager_client.h"

namespace OHOS {
namespace Security {
namespace AccessToken {
class El5FilekeyManagerKitTest : public testing::Test {
public:
    static void SetUpTestCase();

    static void TearDownTestCase();

    void SetUp();

    void TearDown();

    // white-box helpers: El5FilekeyManagerClient declares this fixture as friend,
    // derived HWTEST_F classes access private state through these fixture methods
    El5FilekeyManagerClient &GetClient()
    {
        return El5FilekeyManagerClient::GetInstance();
    }

    void AddPendingUserAccess(int32_t userId, bool isAcquire,
        const sptr<El5FilekeyUserAccessCallbackInterface> &callback)
    {
        GetClient().AddPendingUserAccessCallback(userId, isAcquire, callback);
    }

    int32_t GetPendingUserAccessCount()
    {
        return static_cast<int32_t>(GetClient().pendingUserAccessCallbacks_.size());
    }

    void TriggerSaDied()
    {
        GetClient().OnSaDied();
    }
};
} // namespace AccessToken
} // namespace Security
} // namespace OHOS
#endif // EL5_FILEKEY_MANAGER_KIT_UNITTEST_H
