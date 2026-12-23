/*
 * Copyright (c) 2023-2026 Huawei Device Co., Ltd.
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
#ifndef PERMISSION_SEC_COMP_ENHANCE_AGENT_H
#define PERMISSION_SEC_COMP_ENHANCE_AGENT_H

#include <mutex>
#include <vector>
#include "app_manager_death_callback.h"
#include "app_status_change_callback.h"
#include "nocopyable.h"
#include "sec_comp_enhance_data.h"

namespace OHOS {
namespace Security {
namespace AccessToken {
#ifdef SECURITY_COMPONENT_ENHANCE_ENABLE
class SecCompUsageObserver : public ApplicationStateObserverStub {
public:
    SecCompUsageObserver() = default;
    ~SecCompUsageObserver() = default;

    void OnProcessDied(const ProcessData &processData) override;
    DISALLOW_COPY_AND_MOVE(SecCompUsageObserver);
};

class SecCompAppManagerDeathCallback : public AppManagerDeathCallback {
public:
    SecCompAppManagerDeathCallback() = default;
    ~SecCompAppManagerDeathCallback() = default;

    void NotifyAppManagerDeath() override;
    DISALLOW_COPY_AND_MOVE(SecCompAppManagerDeathCallback);
};

class SecCompEnhanceAgent final {
public:
    static SecCompEnhanceAgent& GetInstance();
    virtual ~SecCompEnhanceAgent();

    int32_t RegisterSecCompEnhance(const SecCompEnhanceData& enhanceData);
    int32_t UpdateSecCompEnhance(int32_t pid, uint32_t seqNum);
    int32_t GetSecCompEnhance(int32_t pid, uint32_t tokenId, SecCompEnhanceData& enhanceData);
    int32_t StoreSecCompEnhanceKey(const SecCompEnhanceKey& enhanceKey);
    int32_t GetSecCompEnhanceKey(SecCompEnhanceKey& enhanceKey);
    int32_t SetSecCompEnhanceStatus(bool isEnable);
    void RemoveSecCompEnhance(int pid, uint32_t tokenId);
    void OnAppMgrRemoteDiedHandle();

private:
    SecCompEnhanceAgent();
    void InitAppObserver();
    DISALLOW_COPY_AND_MOVE(SecCompEnhanceAgent);

private:
    sptr<SecCompUsageObserver> observer_ = nullptr;
    std::shared_ptr<SecCompAppManagerDeathCallback> appManagerDeathCallback_ = nullptr;
    std::mutex secCompEnhanceMutex_;
    std::vector<SecCompEnhanceData> secCompEnhanceData_;
    std::mutex secCompEnhanceKeyMutex_;
    SecCompEnhanceKey secCompEnhanceKey_;
    bool hasSecCompEnhanceKey_ = false;
};
#endif
} // namespace AccessToken
} // namespace Security
} // namespace OHOS
#endif // PERMISSION_SEC_COMP_ENHANCE_AGENT_H
