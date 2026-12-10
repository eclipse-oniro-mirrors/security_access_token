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

#include "claw_ticket_manager.h"

#include <mutex>
#include <unordered_set>

#include "access_token_error.h"
#include "accesstoken_common_log.h"
#include "accesstoken_info_utils.h"
#include "permission_map.h"
#ifdef SAF_AGENT_FENCE_ENABLE
#include "saf_agent_fence.h"
#include "saf_result_code.h"
#endif

namespace OHOS {
namespace Security {
namespace AccessToken {
namespace {
std::recursive_mutex g_instanceMutex;

#ifdef SAF_AGENT_FENCE_ENABLE
void StableUnique(std::vector<std::string>& values)
{
    std::unordered_set<std::string> seen;
    std::vector<std::string> uniqueValues;
    uniqueValues.reserve(values.size());
    for (const auto& value : values) {
        if (seen.insert(value).second) {
            uniqueValues.emplace_back(value);
        }
    }
    values = std::move(uniqueValues);
}

int32_t GetUsedPermissionsForCliPermission(
    const std::string& requiredCliPermission, std::vector<std::string>& usedPermissions)
{
    usedPermissions.clear();
    if (requiredCliPermission.empty()) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Get used permissions failed, cli permission is empty.");
        return AccessTokenError::ERR_PARAM_INVALID;
    }
    if (!QueryRequredPermissions(requiredCliPermission, usedPermissions)) {
        if (!IsDefinedPermissionInner(requiredCliPermission)) {
            LOGE(ATM_DOMAIN, ATM_TAG,
                "Get used permissions failed, permission=%{public}s has no mapping and no definition.",
                requiredCliPermission.c_str());
            return AccessTokenError::ERR_PERMISSION_NOT_EXIST;
        }
        usedPermissions.emplace_back(requiredCliPermission);
        return RET_SUCCESS;
    }
    StableUnique(usedPermissions);
    return RET_SUCCESS;
}

bool IsReturnedCliInfoMatched(
    const SAF::CliInfo& verifyCliInfo, AccessTokenID hostTokenId, const CliInfo& cliInfo)
{
    if (verifyCliInfo.callerTokenId != std::to_string(hostTokenId)) {
        return false;
    }
    return verifyCliInfo.cliCmdName == cliInfo.cliName && verifyCliInfo.subCliCmdName == cliInfo.subCliName;
}

int32_t AppendPermissionsForCliPermission(
    const std::string& requiredCliPermission, std::unordered_set<std::string>& grantedPermissionSet,
    std::vector<PermissionStatus>& permList)
{
    std::vector<std::string> usedPermissions;
    int32_t ret = GetUsedPermissionsForCliPermission(requiredCliPermission, usedPermissions);
    if (ret != RET_SUCCESS) {
        return ret;
    }
    for (const auto& permissionName : usedPermissions) {
        if (!grantedPermissionSet.insert(permissionName).second) {
            continue;
        }
        PermissionStatus status = {};
        status.permissionName = permissionName;
        status.grantStatus = PERMISSION_GRANTED;
        status.grantFlag = PERMISSION_DEFAULT_FLAG;
        permList.emplace_back(status);
    }
    return RET_SUCCESS;
}
#endif
}

ClawTicketManager& ClawTicketManager::GetInstance()
{
    static ClawTicketManager* instance = nullptr;
    if (instance == nullptr) {
        std::lock_guard<std::recursive_mutex> lock(g_instanceMutex);
        if (instance == nullptr) {
            ClawTicketManager* tmp = new ClawTicketManager();
            instance = std::move(tmp);
        }
    }
    return *instance;
}

int32_t ClawTicketManager::VerifyCliClawTicket(AccessTokenID hostTokenId, const std::string& challenge,
    const CliInfo& cliInfo, std::vector<PermissionStatus>& permList)
{
#ifndef ENHANCE_CAPABILITY
    if (challenge.empty()) {
        return RET_SUCCESS;
    }
#endif
#ifdef SAF_AGENT_FENCE_ENABLE
    return VerifyCliClawTicketByVerifyInfo(hostTokenId, challenge, cliInfo, permList);
#else
    return RET_SUCCESS;
#endif
}

#ifdef SAF_AGENT_FENCE_ENABLE
int32_t ClawTicketManager::VerifyCliClawTicketByVerifyInfo(AccessTokenID hostTokenId,
    const std::string& challenge, const CliInfo& cliInfo, std::vector<PermissionStatus>& permList)
{
    int32_t userId = -1;
    if (AccessTokenInfoUtils::GetUserIdByTokenId(hostTokenId, userId) != RET_SUCCESS) {
        return AccessTokenError::ERR_TOKENID_NOT_EXIST;
    }

    SAF::SafAgentFence safAgentFence;
    std::vector<SAF::CliInfo> verifiedCliInfos;
    int32_t ret = safAgentFence.VerifyTicket(userId, std::to_string(hostTokenId), challenge, verifiedCliInfos);
    if (ret != RET_SUCCESS) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Verify cli ticket by verifyInfo failed, ret=%{public}d", ret);
        return TransferErrorCode(ret);
    }

    std::vector<std::string> grantedCliPermissions;
    bool hasMatchedCliInfo = false;
    for (const auto& verifyCliInfo : verifiedCliInfos) {
        if (!IsReturnedCliInfoMatched(verifyCliInfo, hostTokenId, cliInfo)) {
            continue;
        }
        hasMatchedCliInfo = true;
        grantedCliPermissions.insert(grantedCliPermissions.end(),
            verifyCliInfo.permissionList.begin(), verifyCliInfo.permissionList.end());
    }
    if (!hasMatchedCliInfo) {
        LOGE(ATM_DOMAIN, ATM_TAG,
            "Verify cli ticket by verifyInfo failed, no matched cli info, hostTokenId=%{public}u, "
            "cliName=%{public}s, subCliName=%{public}s.", hostTokenId, cliInfo.cliName.c_str(),
            cliInfo.subCliName.c_str());
        return AccessTokenError::ERR_PARAM_INVALID;
    }

    StableUnique(grantedCliPermissions);
    std::unordered_set<std::string> grantedPermissionSet;
    for (const auto& requiredCliPermission : grantedCliPermissions) {
        ret = AppendPermissionsForCliPermission(requiredCliPermission, grantedPermissionSet, permList);
        if (ret != RET_SUCCESS) {
            LOGE(ATM_DOMAIN, ATM_TAG,
                "Resolve cli permission mapping failed, cliPermission=%{public}s, ret=%{public}d.",
                requiredCliPermission.c_str(), ret);
            return ret;
        }
    }
    return RET_SUCCESS;
}
#endif

int32_t TransferErrorCode(int32_t ret)
{
    switch (ret) {
        case ERR_TICKET_NOT_LOGGED_IN:
            return ERR_NOT_LOGGED_IN;
        case ERR_TICKET_NETWORK_DISCONNECTED:
            return ERR_NETWORK_DISCONNECTED;
#ifdef SAF_AGENT_FENCE_ENABLE
        case SAF_ERR_IPC_WRITE_DATA_FAIL:
            return ERR_WRITE_PARCEL_FAILED;
        case SAF_ERR_IPC_READ_DATA_FAIL:
            return ERR_READ_PARCEL_FAILED;
        case SAF_ERR_IPC_SEND_REQUEST_FAIL:
        case SAF_ERR_IPC_PROXY_FAIL:
        case SAF_ERR_IPC_ERROR:
        case SAF_ERR_IPC_INVALID_IPC_CODE:
            return ERROR_IPC_REQUEST_FAIL;
        case SAF_ERR_SERVICE_UNAVAILABLE:
        case SAF_ERR_SERVICE_IS_STOPPING:
            return ERR_SERVICE_ABNORMAL;
#endif
        default:
            break;
    }
    return ret;
}
} // namespace AccessToken
} // namespace Security
} // namespace OHOS
