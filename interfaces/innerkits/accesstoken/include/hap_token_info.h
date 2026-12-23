/*
 * Copyright (c) 2021-2026 Huawei Device Co., Ltd.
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

/**
 * @addtogroup AccessToken
 * @{
 *
 * @brief Provides permission management interfaces.
 *
 * Provides tokenID-based application permission verification mechanism.
 * When an application accesses sensitive data or APIs, this module can check
 * whether the application has the corresponding permission. Allows applications
 * to query their access token information or APL levcels based on token IDs.
 *
 * @since 7.0
 * @version 7.0
 */

/**
 * @file hap_token_info.h
 *
 * @brief Declares hap token infos.
 *
 * @since 7.0
 * @version 7.0
 */

#ifndef ACCESSTOKEN_HAP_TOKEN_INFO_H
#define ACCESSTOKEN_HAP_TOKEN_INFO_H

#include <cstdint>
#include <map>
#include <string>
#include <vector>

#include "access_token.h"
#include "permission_def.h"
#include "permission_state_full.h"
#include "permission_status.h"

namespace OHOS {
namespace Security {
namespace AccessToken {
/**
 * @brief Declares multiple mode type.
 */
enum class MultipleMode : int32_t {
    /** Current mode for query only, resolved at runtime; not allowed for install */
    CURRENT_MODE = -1,
    /** Default mode or main mode */
    DEFAULT_OR_MAIN_MODE = 0,
    /** Non-main mode */
    SUB_MODE = 1,
    /** Max mode value */
    MAX_MODE = SUB_MODE,
};


/**
 * @brief Declares hap info params class
 */
class HapInfoParams final {
public:
    int userID;
    std::string bundleName;
    /** instance index */
    int instIndex;
    /**
     * dlp type, for details about the valid values,
     * see the definition of HapDlpType in the access_token.h file.
     */
    int dlpType;
    std::string appIDDesc;
    /** which version of the SDK is used to develop the hap */
    int32_t apiVersion;
    /** indicates whether the hap is a system app */
    bool isSystemApp;
    /* app type */
    std::string appDistributionType;
    bool isRestore = false;
    AccessTokenID tokenID = INVALID_TOKENID;
    /** Whether hap is a atomic-service */
    bool isAtomicService = false;
    /* Whether app is debug or release hap */
    std::string appProvisionType = "release";
    /** Whether hap is a skill */
    bool isSkillHap = false;
    /** Whether hap is a sideload app, set by bundle manager per install source */
    bool isSideloadApp = false;
};

/**
 * @brief Declares hap info params class
 */
class UpdateHapInfoParams final {
public:
    std::string appIDDesc;
    /** which version of the SDK is used to develop the hap */
    int32_t apiVersion;
    /** indicates whether the hap is a system app */
    bool isSystemApp;
    /* app type */
    std::string appDistributionType;
    /** Whether hap is a atomic-service */
    bool isAtomicService = false;
    /** ota refresh app */
    bool dataRefresh = false;
    /* Whether app is debug or release hap */
    std::string appProvisionType = "release";
    /** Whether hap is a skill */
    bool isSkillHap = false;
    /** Whether hap is a sideload app, set by bundle manager per install source */
    bool isSideloadApp = false;
};

/**
 * @brief Declares hap token info class
 */
class HapTokenInfo final {
public:
    char ver;
    int userID = 0;
    std::string bundleName;
    /**
     * Major version of the target API version of the hap.
     * Only the major version is kept by ATM (for example, 26 for "26.0.0");
     * minor and patch versions are neither stored nor distinguished.
     * Do NOT use this field to derive the full API version. When the full
     * version info is needed (minor/patch version, compileSdkVersion, etc.),
     * query the bundle manager (BundleManagerKit for apps, IBundleMgr for
     * native system callers) instead.
     */
    int32_t apiVersion;
    /** instance index */
    int instIndex = 0;
    /**
     * dlp type, for details about the valid values,
     * see the definition of HapDlpType in the access_token.h file.
     */
    int dlpType;
    AccessTokenID tokenID;
    /** token attribute */
    AccessTokenAttr tokenAttr;
    /** uid of hap, carries the app-level identity (stable across reinstalls);
        the runtime uid is derived via ResolveHapUid(uid, isSharedUid) at the
        consumption points and is never stored. **/
    int32_t uid = -1;
};

/**
 * @brief Declares hap token info for distributed synchronize class
 */
class HapTokenInfoForSync final {
public:
    /** hap token info */
    HapTokenInfo baseInfo;
    /** permission state list */
    std::vector<PermissionStatus> permStateList;
};

class HapTokenInfoExt final {
public:
    /** hap token info */
    HapTokenInfo baseInfo;
    /** hap app id */
    std::string appID;
};

/**
 * @brief Declares hap base token info class
 */
class HapBaseInfo final {
public:
    int32_t userID;
    std::string bundleName = "";
    /** instance index */
    int32_t instIndex = 0;
};

/**
 * @brief Identity information for a token and its corresponding uid.
 */
struct Identity final {
    FullTokenID tokenId = 0;
    int32_t uid = 0;
    int32_t appUid = 0;
};

/**
 * @brief App reserved status
 */
enum class ReservedType : int32_t {
    /** normal data */
    NONE = 0,
    /** reserve identity, tokenId is reserved but app data is uninstalled */
    RESERVED_IDENTITY = 1,
    /** reserve data, app is uninstalled but data is preserved */
    RESERVED_DATA = 2,
};

/**
 * @brief Pre-authorization token info class
 */
class PreAuthorizationInfo final {
public:
    std::string permissionName;
    /** Whether the pre-authorization is non-cancelable */
    bool userCancelable = false;
};

/**
 * @brief Declares hap policy params class
 */
class HapPolicyParams final {
public:
    /**
     * apl level, for details about the valid values,
     * see the definition of ATokenAplEnum in the access_token.h file.
     */
    ATokenAplEnum apl;
    std::string domain;
    std::vector<PermissionDef> permList;
    std::vector<PermissionStateFull> permStateList;
    std::vector<std::string> aclRequestedList;
    std::vector<PreAuthorizationInfo> preAuthorizationInfo;
    HapPolicyCheckIgnore checkIgnore = HapPolicyCheckIgnore::NONE;
    std::map<std::string, std::string> aclExtendedMap;
    bool isDebugGrant = false;
};

/**
 * @brief Declares the result after failing to update or install hap
 */
class PermissionInfoCheckResult final {
public:
    std::string permissionName;
    PermissionRulesEnum rule;
};

class HapInfoCheckResult final {
public:
    /**
     * permission detail after failing to install or update hap
     */
    PermissionInfoCheckResult permCheckResult;
};

/**
 * @brief Declares the result of signed profile data
 */
struct ProfileData {
    std::string provisionRaw;
    int32_t profileBlockLength = 0;
    std::vector<uint8_t> profileBlock;
    std::string appId;
    std::string fingerprint;
    std::string organization;
    bool isOpenHarmony = false;
    bool isEnterpriseResigned = false;
};

/**
 * @brief Declares the result of trusted bundle info
 */
struct TrustedBundleInfo {
    ProfileData profileData;
    std::string moduleInfo;
    std::string sharedFiles;
};

/**
 * @brief Declares which parts of sign info should be returned,
 * callers get only the requested fields
 */
enum SignInfoQueryFlag : uint32_t {
    QUERY_PROFILE = 1 << 0, // return ProfileData only
    QUERY_MODULE_INFO = 1 << 1, // return module.json only
    QUERY_SHARED_FILES = 1 << 2, // return sharedfiles.json only
};

/**
 * @brief Declares hap policy params class
 */
class HapPolicy final {
public:
    /**
     * apl level, for details about the valid values,
     * see the definition of ATokenAplEnum in the access_token.h file.
     */
    ATokenAplEnum apl;
    std::string domain;
    std::vector<PermissionDef> permList;
    std::vector<PermissionStatus> permStateList;
    std::vector<std::string> aclRequestedList;
    std::vector<PreAuthorizationInfo> preAuthorizationInfo;
    HapPolicyCheckIgnore checkIgnore = HapPolicyCheckIgnore::NONE;
    std::map<std::string, std::string> aclExtendedMap;
    DlpType dlpType = DlpType::DLP_COMMON;
    bool isDebugGrant = false;
};

/**
 * @brief Bundle policy data used when installing or updating a hap.
 */
struct BundlePolicy {
    std::vector<PreAuthorizationInfo> preAuthorizationInfo;
    DlpType dlpType;
    bool isDebugGrant;
};

/**
 * @brief Declares permission with value
 */
class PermissionWithValue final {
public:
    std::string permissionName;
    std::string value;
};

/**
 * @brief Declares the result of bundle policy info
 */
struct BundlePolicyInfo {
    std::vector<std::string> reqPermissions;
};

/**
 * @brief Declares the result of hap verify result info
 */
struct HapVerifyResultInfo {
    uint32_t index = 0;
    int32_t errorCode = 0;
};

/**
 * @brief Declares install type
 */
enum InstallTypeEnum {
    TYPE_INSTALL = 0,
    TYPE_REPLACE,
    TYPE_MERGE
};

/**
 * @brief Declares bundle hap list
 */
struct BundleHapList final {
    std::vector<std::string> hapPaths;
    bool isPreInstalled = false;
    /** user id used by enterprise sign verification */
    int32_t userIdForEnterpriseSign;
};

struct MigratedInfo final {
    std::string bundleName;
    BundleHapList pathList;
    MultipleMode mode = MultipleMode::DEFAULT_OR_MAIN_MODE;
    std::vector<HapBaseInfo> hapBaseInfoList;
    std::vector<int32_t> uidList;
    std::vector<ReservedType> reservedTypeList;
};

struct BundleMigrateResult final {
    std::vector<AccessTokenIDEx> tokenIdList;
    std::vector<ReservedType> reservedTypeList;
    int32_t errcode = 0;
};

/**
 * @brief Declares hap token identity pair for reconcile: the base info and
 * the identity of one hap token.
 */
struct HapTokenIdentity final {
    /** hap base info: bundleName / userID / instIndex */
    HapBaseInfo baseInfo;
    /** hap identity: full tokenId (64 bits) / uid / appUid */
    Identity identity;
};

/**
 * @brief Declares reconcile info for one app, used by the caller to reconcile
 * hap path and pre-authorization info with ATM on boot recovery.
 */
struct HapReconcileInfo final {
    std::string bundleName;
    MultipleMode mode = MultipleMode::DEFAULT_OR_MAIN_MODE;
    std::vector<std::string> hapPaths;
    std::vector<PreAuthorizationInfo> preAuthorizationInfo;
    bool isPreinstalled = false;
};

/**
 * @brief Bundle pre-authorization info pushed by config system (CCM):
 * grants the listed user_grant permissions of the bundle without user consent.
 */
struct BundlePreAuthorization final {
    std::string bundleName;
    std::vector<PreAuthorizationInfo> preAuthorizationInfo;
};
} // namespace AccessToken
} // namespace Security
} // namespace OHOS
#endif // ACCESSTOKEN_HAP_TOKEN_INFO_H
