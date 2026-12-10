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

#ifndef CLAW_TICKET_MANAGER_H
#define CLAW_TICKET_MANAGER_H

#include <string>
#include <vector>

#ifdef SAF_AGENT_FENCE_ENABLE
#include "saf_agent_fence.h"
#endif
#include "access_token.h"
#include "claw_permission_info.h"
#include "nocopyable.h"
#include "permission_status.h"

namespace OHOS {
namespace Security {
namespace AccessToken {

int32_t TransferErrorCode(int32_t ret);

class ClawTicketManager {
public:
    static ClawTicketManager& GetInstance();

    int32_t VerifyCliClawTicket(AccessTokenID hostTokenId, const std::string& challenge,
        const CliInfo& cliInfo, std::vector<PermissionStatus>& permList);

private:
    ClawTicketManager() = default;
    ~ClawTicketManager() = default;
    DISALLOW_COPY_AND_MOVE(ClawTicketManager);

#ifdef SAF_AGENT_FENCE_ENABLE
    int32_t VerifyCliClawTicketByVerifyInfo(AccessTokenID hostTokenId, const std::string& challenge,
        const CliInfo& cliInfo, std::vector<PermissionStatus>& permList);
#endif
};
} // namespace AccessToken
} // namespace Security
} // namespace OHOS
#endif // CLAW_TICKET_MANAGER_H
