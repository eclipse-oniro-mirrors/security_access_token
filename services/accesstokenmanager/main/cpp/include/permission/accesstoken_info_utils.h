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

#ifndef ACCESS_TOKEN_INFO_UTILS_H
#define ACCESS_TOKEN_INFO_UTILS_H

#include <memory>
#include <string>
#include <vector>

#include "access_token.h"
#include "atm_data_type.h"
#include "hap_data_structure.h"
#include "hap_token_info.h"
#include "hap_token_info_inner.h"
#include "multiple_mode_utils.h"
#include "permission_status.h"

namespace OHOS {
namespace Security {
namespace AccessToken {
static const char* ACCESS_TOKEN_SERVICE_APP_VERIFY_KEY = "accesstoken.permission.appverified";
static const char* ACCESS_TOKEN_SERVICE_SPM_ENFORCING_KEY = "accesstoken.permission.spm.enforcing";
// spm kernel data struct version that introduces the appUid/uid separation switch.
constexpr uint32_t SPM_MIN_VERSION_SUPPORT_APPUID = 2;

class AccessTokenInfoUtils final {
public:
    static bool IsSystemResource(const std::string& bundleName);
    static bool CheckSpecifiedFlag(uint32_t tokenAttr, uint32_t flag);
    static std::string GetHapUniqueStr(int32_t userID, const std::string& bundleName, int32_t instIndex);
    static std::string GetHapUniqueStr(const std::shared_ptr<HapTokenInfoInner>& info);
    static void GenerateAddInfoToVec(
        AtmDataType type, const std::vector<GenericValues>& addValues, std::vector<AddInfo>& addInfoVec);
    static void GenerateDelInfoToVec(AtmDataType type, const GenericValues& delValue, std::vector<DelInfo>& delInfoVec);
    static void AddTokenIdToUndefValues(AccessTokenID tokenId, std::vector<GenericValues>& undefValues);
    static void BuildHapTokenInfo(const Identity& id, const BundleParam& param, HapTokenInfo& info);
    static void BuildBundleFullInfo(const BundleParam& param, const HapPolicy& policy,
        std::shared_ptr<BundleInfoInner>& innerInfo, BundleNoCachedInfo& noCached);
    static void AccessTokenServiceAppVerifyParamSet();
    static bool IsSystemAppVerified();
    static bool IsSystemSpmEnforcing();
    // Whether the bms bundle manager database files exist: feeds the empty-device migration
    // completion decision and the boot rebuild entry.
    static bool IsBmsDbExisted();
    static ReservedType GetReservedTokenTypeDBValue(const GenericValues& values);
    static bool IsPlaceholderModuleName(const std::string& moduleName);
    static int32_t CheckAndResolveHapPath(const std::string& filePath, std::string& resolvedPath);
    // Decides whether the runtime uid switches from appUid to userId. Two build features
    // gate it: access_token_support_shareduid enables the uid=userId spec, while the
    // temporary access_token_enable_shareduid isolates the db and related functionality
    // from other modules. Switching applies only when both are on; otherwise it always
    // returns false so uid stays appUid. With both on, the criterion is hasCustomSandboxPerm,
    // or sharedUID with deviceTypes holding exactly one entry "2in1".
    static bool IsSharedUid(bool sharedUID, const std::vector<std::string>& deviceTypes,
        bool hasCustomSandboxPerm);
    // Resolves the runtime uid from appUid: INVALID_UID short-circuits; a failing kernel SPM
    // version query or a version below SPM_MIN_VERSION_SUPPORT_APPUID falls back to appUid; otherwise
    // ExtractUserId(appUid) is returned only when isSharedUid is true.
    static int32_t ResolveHapUid(int32_t appUid, bool isSharedUid);
    // Reports whether CUSTOM_SANDBOX is present in permStateList. Returns false when
    // CUSTOM_SANDBOX is not defined-and-enabled on this device (IsDefinedPermissionInner),
    // otherwise true when the permission appears in the list.
    static bool HasCustomSandboxPermission(const std::vector<PermissionStatus>& permStateList);
    // Resolves the userId owning the hap tokenId. Returns the error code of
    // AccessTokenInfoManager::GetHapTokenInfo on failure, RET_SUCCESS on success.
    static int32_t GetUserIdByTokenId(AccessTokenID tokenId, int32_t& userId);

private:
    AccessTokenInfoUtils() = delete;
    ~AccessTokenInfoUtils() = delete;
};
} // namespace AccessToken
} // namespace Security
} // namespace OHOS
#endif // ACCESS_TOKEN_INFO_UTILS_H
