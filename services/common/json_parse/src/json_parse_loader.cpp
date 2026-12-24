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
#include "json_parse_loader.h"

#include <cstdio>
#include <fcntl.h>
#include <memory>
#include <set>
#include <sstream>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "access_token_error.h"
#include "accesstoken_common_log.h"
#include "cjson_utils.h"
#ifdef CUSTOMIZATION_CONFIG_POLICY_ENABLE
#include "config_policy_utils.h"
#endif
#include "accesstoken_file_util.h"
#include "data_validator.h"
#include "permission_map.h"

namespace OHOS {
namespace Security {
namespace AccessToken {
namespace {
constexpr int32_t MAX_NATIVE_CONFIG_FILE_SIZE = 5 * 1024 * 1024; // 5M
constexpr size_t BUFFER_SIZE = 1024;
constexpr uint64_t FD_TAG = 0xD005A01;

#ifdef CUSTOMIZATION_CONFIG_POLICY_ENABLE
static constexpr const char* ACCESSTOKEN_CONFIG_FILE = "/etc/access_token/accesstoken_config.json";
static constexpr const char* PERMISSION_MANAGER_BUNDLE_NAME_KEY = "permission_manager_bundle_name";
static constexpr const char* GRANT_ABILITY_NAME_KEY = "grant_ability_name";
static constexpr const char* GRANT_SERVICE_ABILITY_NAME_KEY = "grant_service_ability_name";
static constexpr const char* PERMISSION_STATE_SHEET_ABILITY_NAME_KEY = "permission_state_sheet_ability_name";
static constexpr const char* GLOBAL_SWITCH_SHEET_ABILITY_NAME_KEY = "global_switch_sheet_ability_name";
static constexpr const char* TEMP_PERM_CANCLE_TIME_KEY = "temp_perm_cencle_time";
static constexpr const char* APPLICATION_SETTING_ABILITY_NAME_KEY = "application_setting_ability_name";
static constexpr const char* OPEN_SETTING_ABILITY_NAME_KEY = "open_setting_ability_name";
static constexpr const char* AUTOMATION_CONTROL_ABILITY_NAME_KEY = "automation_control_ability_name";
static constexpr const char* VERIFY_PRIORITY_BUNDLES_KEY = "verify_priority_bundles";

static constexpr const char* RECORD_SIZE_MAXIMUM_KEY = "permission_used_record_size_maximum";
static constexpr const char* RECORD_AGING_TIME_KEY = "permission_used_record_aging_time";
static constexpr const char* GLOBAL_DIALOG_BUNDLE_NAME_KEY = "global_dialog_bundle_name";
static constexpr const char* GLOBAL_DIALOG_ABILITY_NAME_KEY = "global_dialog_ability_name";

static constexpr const char* CUSTOMIZED_CONFIG_FILE = "/etc/access_token/accesstoken_customized_config.json";
static constexpr const char* CAMERA_PRIVACY_CONTROL_ENHANCE_KEY = "camera_privacy_control_enhance";

static constexpr const char* SEND_REQUEST_REPEAT_TIMES_KEY = "send_request_repeat_times";

static constexpr const char* PERMISSION_FEATURES_CONFIG_FILE = "/etc/access_token/accesstoken_permission_features.json";
static constexpr const char* PERMISSION_DEFINITION_EXT_FILE =
    "/etc/access_token/accesstoken_permission_definition_ext.txt";
static constexpr const char* FEATURES_KEY = "features";
static constexpr const char* FEATURE_NAME_KEY = "name";
constexpr int32_t MAX_FEATURE_SIZE = 64;
#endif // CUSTOMIZATION_CONFIG_POLICY_ENABLE

// native_token.json
static const char* NATIVE_TOKEN_CONFIG_FILE = "/data/service/el0/access_token/nativetoken.json";
static const char* JSON_PROCESS_NAME = "processName";
static const char* JSON_APL = "APL";
static const char* JSON_VERSION = "version";
static const char* JSON_TOKEN_ID = "tokenId";
static const char* JSON_UID = "uid";
static const char* JSON_TOKEN_ATTR = "tokenAttr";
static const char* JSON_DCAPS = "dcaps";
static const char* JSON_PERMS = "permissions";
static const char* JSON_ACLS = "nativeAcls";
static const int32_t MAX_DCAPS_NUM = 10 * 1024;
static const int32_t MAX_REQ_PERM_NUM = 10 * 1024;

// dlp json
static const char* CLONE_PERMISSION_CONFIG_FILE = "/system/etc/dlp_permission/clone_app_permission.json";

static void TrimString(std::string& value)
{
    auto begin = value.find_first_not_of(" \t\r\n");
    if (begin == std::string::npos) {
        value.clear();
        return;
    }
    auto end = value.find_last_not_of(" \t\r\n");
    value = value.substr(begin, end - begin + 1);
}

// install_list_permissions.json
constexpr const char* KEY_BUNDLE_NAME = "bundleName";
constexpr const char* KEY_APP_SIGNATURE = "app_signature";
constexpr const char* KEY_PERMISSIONS = "permissions";
constexpr const char* KEY_NAME = "name";
constexpr const char* KEY_USER_CANCELLABLE = "userCancellable";
}

int32_t ConfigPolicyLoaderInterface::GetPermissionDefinitionExt(std::vector<std::string>& permissions)
{
    permissions.clear();
    return RET_SUCCESS;
}

bool ConfigPolicyLoaderInterface::ParseInstallListPermissions(const std::string& fileContent,
    std::vector<PreAuthBundleInfo>& bundleInfos)
{
    bundleInfos.clear();
    return false;
}

int32_t ConfigPolicyLoaderInterface::GetReservedBundleIdList(
    const std::string& value, std::set<int32_t>& bundleList)
{
    bundleList.clear();
    return RET_SUCCESS;
}

std::string ConfigPolicyLoaderInterface::BuildReservedBundleIdList(const std::set<int32_t>& bundleList)
{
    return std::string();
}

int32_t ConfigPolicLoader::ReadCfgFile(const std::string& file, std::string& rawData)
{
    char filePath[PATH_MAX] = {0};
    if (realpath(file.c_str(), filePath) == nullptr) {
        return ERR_FILE_OPERATE_FAILED;
    }
    int32_t fd = open(filePath, O_RDONLY);
    if (fd < 0) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Open failed errno %{public}d.", errno);
        return ERR_FILE_OPERATE_FAILED;
    }
    fdsan_exchange_owner_tag(fd, 0, FD_TAG);
    struct stat statBuffer;

    if (fstat(fd, &statBuffer) != 0) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Fstat failed.");
        (void)fdsan_close_with_tag(fd, FD_TAG);
        return ERR_FILE_OPERATE_FAILED;
    }

    if (statBuffer.st_size == 0) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Config file size is invalid.");
        (void)fdsan_close_with_tag(fd, FD_TAG);
        return ERR_PARAM_INVALID;
    }
    if (statBuffer.st_size > MAX_NATIVE_CONFIG_FILE_SIZE) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Config file size is too large.");
        (void)fdsan_close_with_tag(fd, FD_TAG);
        return ERR_OVERSIZE;
    }
    rawData.reserve(statBuffer.st_size);

    char buff[BUFFER_SIZE] = { 0 };
    ssize_t readLen = 0;
    while ((readLen = read(fd, buff, BUFFER_SIZE)) > 0) {
        rawData.append(buff, readLen);
    }
    (void)fdsan_close_with_tag(fd, FD_TAG);
    if (readLen == 0) {
        return RET_SUCCESS;
    }
    return ERR_FILE_OPERATE_FAILED;
}

bool ConfigPolicLoader::IsDirExsit(const std::string& file)
{
    if (file.empty()) {
        LOGE(ATM_DOMAIN, ATM_TAG, "File path is empty");
        return false;
    }

    struct stat buf;
    if (stat(file.c_str(), &buf) != 0) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Get file attributes failed, errno %{public}d.", errno);
        return false;
    }

    if (!S_ISDIR(buf.st_mode)) {
        LOGE(ATM_DOMAIN, ATM_TAG, "File mode is not directory.");
        return false;
    }

    return true;
}

#ifdef CUSTOMIZATION_CONFIG_POLICY_ENABLE
void ConfigPolicLoader::GetConfigFilePathList(std::vector<std::string>& pathList)
{
    CfgDir* dirs = GetCfgDirList(); // malloc a CfgDir point, need to free later
    if (dirs == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Can't get cfg file path.");
        return;
    }

    for (const auto& path : dirs->paths) {
        if ((path == nullptr) || (!IsDirExsit(path))) {
            continue;
        }

        LOGI(ATM_DOMAIN, ATM_TAG, "Accesstoken cfg dir: %{public}s.", path);
        pathList.emplace_back(path);
    }

    FreeCfgDirList(dirs); // free
}

bool GetAtCfgFromJson(const CJson* j, AccessTokenServiceConfig& a)
{
    if (!GetStringFromJson(j, PERMISSION_MANAGER_BUNDLE_NAME_KEY, a.grantBundleName)) {
        return false;
    }

    if (!GetStringFromJson(j, GRANT_ABILITY_NAME_KEY, a.grantAbilityName)) {
        return false;
    }

    if (!GetStringFromJson(j, GRANT_SERVICE_ABILITY_NAME_KEY, a.grantServiceAbilityName)) {
        return false;
    }

    if (!GetStringFromJson(j, PERMISSION_STATE_SHEET_ABILITY_NAME_KEY, a.permStateAbilityName)) {
        return false;
    }

    if (!GetStringFromJson(j, GLOBAL_SWITCH_SHEET_ABILITY_NAME_KEY, a.globalSwitchAbilityName)) {
        return false;
    }

    if (!GetIntFromJson(j, TEMP_PERM_CANCLE_TIME_KEY, a.cancelTime)) {
        return false;
    }

    GetStringFromJson(j, APPLICATION_SETTING_ABILITY_NAME_KEY, a.applicationSettingAbilityName);
    GetStringFromJson(j, OPEN_SETTING_ABILITY_NAME_KEY, a.openSettingAbilityName);
    GetStringFromJson(j, AUTOMATION_CONTROL_ABILITY_NAME_KEY, a.automationControlAbilityName);
    GetArrayFromJson(j, VERIFY_PRIORITY_BUNDLES_KEY, a.verifyPriorityBundles);
    return true;
}

bool GetPrivacyCfgFromJson(const CJson* j, PrivacyServiceConfig& p)
{
    if (!GetIntFromJson(j, RECORD_SIZE_MAXIMUM_KEY, p.sizeMaxImum)) {
        return false;
    }

    if (!GetIntFromJson(j, RECORD_AGING_TIME_KEY, p.agingTime)) {
        return false;
    }

    if (!GetStringFromJson(j, GLOBAL_DIALOG_BUNDLE_NAME_KEY, p.globalDialogBundleName)) {
        return false;
    }

    if (!GetStringFromJson(j, GLOBAL_DIALOG_ABILITY_NAME_KEY, p.globalDialogAbilityName)) {
        return false;
    }
    return true;
}

bool GetCustomizedCfgFromJson(const CJson* j, CustomizedServiceConfig& c)
{
    // section is required to count as a hit, keys inside are optional
    CJson* privacyJson = GetObjFromJson(j, "privacy");
    if (privacyJson == nullptr) {
        return false;
    }
    c.pCustomConfig.cameraPrivacyControlEnhanceEnable = false;
    GetBoolFromJson(privacyJson, CAMERA_PRIVACY_CONTROL_ENHANCE_KEY,
        c.pCustomConfig.cameraPrivacyControlEnhanceEnable);
    return true;
}

bool GetTokenSyncCfgFromJson(const CJson* j, TokenSyncServiceConfig& t)
{
    if (!GetIntFromJson(j, SEND_REQUEST_REPEAT_TIMES_KEY, t.sendRequestRepeatTimes)) {
        return false;
    }
    return true;
}

bool GetPermissionFeaturesFromJson(CJsonUnique& json, std::unordered_set<std::string>& features)
{
    CJson* featuresArray = GetArrayFromJson(json, FEATURES_KEY);
    if (featuresArray == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Parse permission features json failed, features array not found.");
        return false;
    }

    int32_t len = cJSON_GetArraySize(featuresArray);
    if (len == 0) {
        LOGI(ATM_DOMAIN, ATM_TAG, "Permission features array is empty.");
        return true;
    }

    for (int32_t i = 0; i < len; i++) {
        CJson* featureItem = cJSON_GetArrayItem(featuresArray, i);
        if (featureItem == nullptr) {
            continue;
        }

        std::string featureName;
        if (GetStringFromJson(featureItem, FEATURE_NAME_KEY, featureName) && featureName.size() <= MAX_FEATURE_SIZE) {
            features.insert(featureName);
            LOGD(ATM_DOMAIN, ATM_TAG, "Add permission feature: %{public}s", featureName.c_str());
        }
    }

    LOGI(ATM_DOMAIN, ATM_TAG, "Parse permission features success, total %{public}d features.",
        static_cast<int32_t>(features.size()));
    return true;
}

bool ConfigPolicLoader::GetConfigValueFromFile(const ConfigType& type, const std::string& fileContent,
    AccessTokenConfigValue& config)
{
    CJsonUnique jsonRes = CreateJsonFromString(fileContent);
    if (jsonRes == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "JsonRes is invalid.");
        return false;
    }

    if (type == ConfigType::ACCESSTOKEN_SERVICE) {
        CJson* atJson = GetObjFromJson(jsonRes, "accesstoken");
        return GetAtCfgFromJson(atJson, config.atConfig);
    } else if (type == ConfigType::PRIVACY_SERVICE) {
        CJson* prJson = GetObjFromJson(jsonRes, "privacy");
        return GetPrivacyCfgFromJson(prJson, config.pConfig);
    } else if (type == ConfigType::TOKENSYNC_SERVICE) {
        CJson* toSyncJson = GetObjFromJson(jsonRes, "tokensync");
        return GetTokenSyncCfgFromJson(toSyncJson, config.tsConfig);
    } else if (type == ConfigType::PERMISSION_FEATURES) {
        return GetPermissionFeaturesFromJson(jsonRes, config.permissionFeatures);
    } else if (type == ConfigType::CUSTOMIZED_CONFIG) {
        return GetCustomizedCfgFromJson(jsonRes.get(), config.customConfig);
    }
    return false;
}
#endif // CUSTOMIZATION_CONFIG_POLICY_ENABLE

bool ConfigPolicLoader::GetConfigValue(const ConfigType& type, AccessTokenConfigValue& config)
{
    bool successFlag = false;
#ifdef CUSTOMIZATION_CONFIG_POLICY_ENABLE
    std::vector<std::string> pathList;
    GetConfigFilePathList(pathList);

    const char* configFile = nullptr;
    if (type == ConfigType::PERMISSION_FEATURES) {
        configFile = PERMISSION_FEATURES_CONFIG_FILE;
    } else if (type == ConfigType::CUSTOMIZED_CONFIG) {
        configFile = CUSTOMIZED_CONFIG_FILE;
    } else {
        configFile = ACCESSTOKEN_CONFIG_FILE;
    }

    for (const auto& path : pathList) {
        std::string filePath = path + configFile;
        std::string fileContent;
        int32_t res = ReadCfgFile(filePath, fileContent);
        if (res != 0) {
            continue;
        }

        if (GetConfigValueFromFile(type, fileContent, config)) {
            LOGI(ATM_DOMAIN, ATM_TAG, "Get valid config value from file [%{public}s]!", filePath.c_str());
            successFlag = true;
            if ((type != ConfigType::PERMISSION_FEATURES) && (type != ConfigType::CUSTOMIZED_CONFIG)) {
                break; // once get the config value, break the loop, except feature and customized
            }
        }
    }
#endif // CUSTOMIZATION_CONFIG_POLICY_ENABLE
    return successFlag;
}

int32_t ConfigPolicLoader::GetPermissionDefinitionExt(std::vector<std::string>& permissions)
{
    permissions.clear();
#ifdef CUSTOMIZATION_CONFIG_POLICY_ENABLE
    std::vector<std::string> pathList;
    GetConfigFilePathList(pathList);
    for (const auto& path : pathList) {
        std::string fileContent;
        std::string filePath = path + PERMISSION_DEFINITION_EXT_FILE;
        int32_t res = ReadCfgFile(filePath, fileContent);
        if (res != RET_SUCCESS) {
            LOGI(ATM_DOMAIN, ATM_TAG,
                "Failed to read configuration file: %{public}s, return code: %{public}d.",
                (filePath).c_str(), res);
            continue;
        }

        std::stringstream ss(fileContent);
        std::string permissionName;
        while (std::getline(ss, permissionName)) {
            TrimString(permissionName);
            if (!permissionName.empty()) {
                permissions.emplace_back(permissionName);
            }
        }
    }
#endif
    return RET_SUCCESS;
}

static int32_t NativeReqPermsGet(const CJson* j, std::vector<PermissionStatus>& permStateList)
{
    CJson* permJson = GetArrayFromJson(j, JSON_PERMS);
    if (permJson == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "JSON_PERMS is invalid.");
        return ERR_PARAM_INVALID;
    }
    int32_t len = cJSON_GetArraySize(permJson);
    if (len > MAX_REQ_PERM_NUM) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Permission num oversize.");
        return ERR_OVERSIZE;
    }
    std::set<std::string> permRes;
    for (int32_t i = 0; i < len; i++) {
        const char* perm = cJSON_GetStringValue(cJSON_GetArrayItem(permJson, i));
        if (perm == nullptr) {
            LOGE(ATM_DOMAIN, ATM_TAG, "Permission is invalid.");
            return ERR_PARAM_INVALID;
        }
        std::string permReq = perm;
        PermissionStatus permState;
        if (permRes.count(permReq) != 0) {
            continue;
        }
        permState.permissionName = permReq;
        permState.grantStatus = PERMISSION_GRANTED;
        permState.grantFlag = PERMISSION_SYSTEM_FIXED;
        permStateList.push_back(permState);
        permRes.insert(permReq);
    }
    return RET_SUCCESS;
}

static ATokenTypeEnum GetTokenIdTypeEnum(AccessTokenID id)
{
    AccessTokenIDInner* idInner = reinterpret_cast<AccessTokenIDInner* >(&id);
    return static_cast<ATokenTypeEnum>(idInner->type);
}

static bool ParseNativeTokenBaseInfo(const CJson* j, NativeTokenInfoBase& info)
{
    int32_t aplNum = 0;
    if (!GetIntFromJson(j, JSON_APL, aplNum) || !DataValidator::IsAplNumValid(aplNum)) {
        return false;
    }
    info.apl = static_cast<ATokenAplEnum>(aplNum);
    int32_t ver = 0;
    GetIntFromJson(j, JSON_VERSION, ver);
    info.ver = static_cast<uint8_t>(ver);
    GetUnsignedIntFromJson(j, JSON_TOKEN_ID, info.tokenID);
    if ((info.ver != DEFAULT_TOKEN_VERSION) || (info.tokenID == 0)) {
        return false;
    }
    ATokenTypeEnum type = GetTokenIdTypeEnum(info.tokenID);
    if ((type != TOKEN_NATIVE) && (type != TOKEN_SHELL)) {
        return false;
    }
    return GetUnsignedIntFromJson(j, JSON_TOKEN_ATTR, info.tokenAttr);
}

static bool ParseNativeTokenArrays(const CJson* j, NativeTokenInfoBase& info)
{
    CJson* dcapsJson = GetArrayFromJson(j, JSON_DCAPS);
    CJson* aclsJson = GetArrayFromJson(j, JSON_ACLS);
    if ((dcapsJson == nullptr) || (aclsJson == nullptr)) {
        return false;
    }
    int32_t dcapLen = cJSON_GetArraySize(dcapsJson);
    int32_t aclLen = cJSON_GetArraySize(aclsJson);
    if ((dcapLen > MAX_DCAPS_NUM) || (aclLen > MAX_REQ_PERM_NUM)) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Native dcap oversize.");
        return false;
    }
    for (int32_t i = 0; i < dcapLen; i++) {
        const char* dcap = cJSON_GetStringValue(cJSON_GetArrayItem(dcapsJson, i));
        if (dcap == nullptr) {
            LOGE(ATM_DOMAIN, ATM_TAG, "Dcap is invalid.");
            return false;
        }
        info.dcap.emplace_back(dcap);
    }
    for (int32_t i = 0; i < aclLen; i++) {
        const char* acl = cJSON_GetStringValue(cJSON_GetArrayItem(aclsJson, i));
        if (acl == nullptr) {
            LOGE(ATM_DOMAIN, ATM_TAG, "Acl is invalid.");
            return false;
        }
        info.nativeAcls.emplace_back(acl);
    }
    return true;
}

static void GetSingleNativeTokenFromJson(const CJson* j,  std::vector<NativeTokenInfoBase>& tokenInfos)
{
    NativeTokenInfoBase info;
    if (!ParseNativeTokenBaseInfo(j, info) || !ParseNativeTokenArrays(j, info)) {
        return;
    }
    if ((NativeReqPermsGet(j, info.permStateList) != RET_SUCCESS) ||
        !GetStringFromJson(j, JSON_PROCESS_NAME, info.processName) ||
        !DataValidator::IsProcessNameValid(info.processName) || info.processName.empty()) {
        return;
    }
    int32_t uid = 0;
    if (GetIntFromJson(j, JSON_UID, uid)) {
        info.uid = uid;
    }
    tokenInfos.emplace_back(info);
}

bool ConfigPolicLoader::ParserNativeRawData(
    const std::string& nativeRawData, std::vector<NativeTokenInfoBase>& tokenInfos)
{
    CJsonUnique jsonRes = CreateJsonFromString(nativeRawData);
    if (jsonRes == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "JsonRes is invalid.");
        return false;
    }
    int32_t len = cJSON_GetArraySize(jsonRes.get());
    for (int32_t i = 0; i < len; i++) {
        CJson* item = cJSON_GetArrayItem(jsonRes.get(), i);
        GetSingleNativeTokenFromJson(item, tokenInfos);
    }
    return true;
}

int32_t ConfigPolicLoader::GetAllNativeTokenInfo(std::vector<NativeTokenInfoBase>& tokenInfos)
{
    auto ReadAndParse = [this, &tokenInfos](const std::string& path) -> int32_t {
        std::string rawData;
        int32_t ret = ReadCfgFile(path, rawData);
        if (ret != RET_SUCCESS) {
            LOGE(ATM_DOMAIN, ATM_TAG, "Read native token file failed, err = %{public}d.", ret);
            return ret;
        }
        if (!ParserNativeRawData(rawData, tokenInfos)) {
            LOGE(ATM_DOMAIN, ATM_TAG, "ParserNativeRawData failed.");
            return ERR_PARSE_RAW_DATA_FAILED;
        }
        return RET_SUCCESS;
    };

    int32_t ret = ReadAndParse(NATIVE_TOKEN_CONFIG_FILE);
    if (ret == RET_SUCCESS) {
        return RET_SUCCESS;
    }
    // backup fallback (read-only, no restore — service has no write permission)
    char bakPath[PATH_MAX] = {0};
    if (GetBakFilePath(NATIVE_TOKEN_CONFIG_FILE, bakPath, sizeof(bakPath)) != 0) {
        return ERR_FILE_OPERATE_FAILED;
    }
    return ReadAndParse(bakPath);
}

static void JsonFromPermissionDlpMode(const CJson* j, PermissionDlpMode& p)
{
    if (!GetStringFromJson(j, "name", p.permissionName)) {
        return;
    }
    if (!DataValidator::IsProcessNameValid(p.permissionName)) {
        return;
    }

    std::string dlpModeStr;
    if (!GetStringFromJson(j, "dlpGrantRange", dlpModeStr)) {
        return;
    }
    if (dlpModeStr == "all") {
        p.dlpMode = DLP_PERM_ALL;
        return;
    }
    if (dlpModeStr == "full_control") {
        p.dlpMode = DLP_PERM_FULL_CONTROL;
        return;
    }
    p.dlpMode = DLP_PERM_NONE;
    return;
}

bool ConfigPolicLoader::ParserDlpPermsRawData(
    const std::string& dlpPermsRawData, std::vector<PermissionDlpMode>& dlpPerms)
{
    CJsonUnique jsonRes = CreateJsonFromString(dlpPermsRawData);
    if (jsonRes == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "JsonRes is invalid.");
        return false;
    }

    CJson* dlpPermTokenJson = GetArrayFromJson(jsonRes.get(), "dlpPermissions");
    if ((dlpPermTokenJson != nullptr)) {
        CJson* j = nullptr;
        std::vector<PermissionDlpMode> dlpPermissions;
        cJSON_ArrayForEach(j, dlpPermTokenJson) {
            PermissionDlpMode p;
            JsonFromPermissionDlpMode(j, p);
            dlpPerms.emplace_back(p);
        }
    }
    return true;
}

int32_t ConfigPolicLoader::GetDlpPermissions(std::vector<PermissionDlpMode>& dlpPerms)
{
    std::string dlpPermsRawData;
    int32_t ret = ReadCfgFile(CLONE_PERMISSION_CONFIG_FILE, dlpPermsRawData);
    if (ret != RET_SUCCESS) {
        LOGE(ATM_DOMAIN, ATM_TAG,
            "Read(%{public}s) failed, err = %{public}d.", CLONE_PERMISSION_CONFIG_FILE, ret);
        return ret;
    }
    if (!ParserDlpPermsRawData(dlpPermsRawData, dlpPerms)) {
        LOGE(ATM_DOMAIN, ATM_TAG, "ParserDlpPermsRawData failed.");
        return ERR_PARSE_RAW_DATA_FAILED;
    }
    return RET_SUCCESS;
}

std::string ConfigPolicLoader::DumpHapTokenInfo(const HapTokenInfo& hapInfo, bool isRemote, bool isPermDialogForbidden,
    const std::vector<PermissionStatus>& permStateList)
{
    CJsonUnique j = CreateJson();
    (void)AddUnsignedIntToJson(j, "tokenID", hapInfo.tokenID);
    (void)AddUnsignedIntToJson(j, "tokenAttr", hapInfo.tokenAttr);
    (void)AddIntToJson(j, "ver", static_cast<int>(hapInfo.ver));
    (void)AddIntToJson(j, "userId", hapInfo.userID);
#ifdef SPM_DATA_ENABLE
    (void)AddIntToJson(j, "appUid", hapInfo.uid);
#endif
    (void)AddStringToJson(j, "bundleName", hapInfo.bundleName);
    (void)AddIntToJson(j, "instIndex", hapInfo.instIndex);
    (void)AddIntToJson(j, "dlpType", hapInfo.dlpType);
    (void)AddBoolToJson(j, "isRemote", isRemote);
    (void)AddBoolToJson(j, "isPermDialogForbidden", isPermDialogForbidden);

    CJsonUnique permStateListJson = CreateJsonArray();
    for (auto iter = permStateList.begin(); iter != permStateList.end(); ++iter) {
        CJsonUnique permStateJson = CreateJson();
        (void)AddStringToJson(permStateJson, "permissionName", iter->permissionName);
        (void)AddIntToJson(permStateJson, "grantStatus", iter->grantStatus);
        (void)AddUnsignedIntToJson(permStateJson, "grantFlag", iter->grantFlag);
        (void)AddObjToArray(permStateListJson, permStateJson);
    }
    (void)AddObjToJson(j, "permStateList", permStateListJson);
    return JsonToStringFormatted(j.get());
}

static void AddNativeTokenInfo(CJsonUnique& j, const NativeTokenInfoBase& native)
{
    (void)AddUnsignedIntToJson(j, "tokenID", native.tokenID);
    (void)AddStringToJson(j, "processName", native.processName);
    (void)AddIntToJson(j, "apl", native.apl);
    (void)AddIntToJson(j, "uid", native.uid);
}

static void AddPermStateListInNativeTokenInfo(const NativeTokenInfoBase& native,
    CJsonUnique& permStateListJson, CJsonUnique& invalidPermStringJson)
{
    for (auto iter = native.permStateList.begin(); iter != native.permStateList.end(); ++iter) {
        std::string permissionName = iter->permissionName;
        PermissionBriefDef briefDef;
        if (!GetPermissionBriefDef(permissionName, briefDef) || !briefDef.isEnable) {
            continue;
        }
        if ((native.apl < briefDef.availableLevel) &&
            std::find(native.nativeAcls.begin(), native.nativeAcls.end(), permissionName) == native.nativeAcls.end()) {
            CJsonUnique tmpJson = CreateJsonString(iter->permissionName);
            (void)AddObjToArray(invalidPermStringJson, tmpJson);
            continue;
        }
        CJsonUnique permStateJson = CreateJson();
        (void)AddStringToJson(permStateJson, "permissionName", iter->permissionName);
        (void)AddIntToJson(permStateJson, "grantStatus", iter->grantStatus);
        (void)AddUnsignedIntToJson(permStateJson, "grantFlag", iter->grantFlag);
        (void)AddObjToArray(permStateListJson, permStateJson);
    }
}

std::string ConfigPolicLoader::DumpNativeTokenInfo(const NativeTokenInfoBase& native)
{
    CJsonUnique j = CreateJson();
    AddNativeTokenInfo(j, native);

    CJsonUnique permStateListJson = CreateJsonArray();
    CJsonUnique invalidPermStringJson = CreateJsonArray();
    AddPermStateListInNativeTokenInfo(native, permStateListJson, invalidPermStringJson);

    (void)AddObjToJson(j, "permStateList", permStateListJson);
    (void)AddObjToJson(j, "invalidPermList", invalidPermStringJson);
    return JsonToStringFormatted(j.get());
}

int32_t ConfigPolicLoader::GetReservedBundleIdList(const std::string& value, std::set<int32_t>& bundleList)
{
    bundleList.clear();
    if (value.empty()) {
        return RET_SUCCESS;
    }

    CJsonUnique json = CreateJsonFromString(value);
    if (json == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Parse reserved bundle id list failed.");
        return ERR_PARAM_INVALID;
    }
    CJson* listJson = GetArrayFromJson(json, "list");
    if (listJson == nullptr) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Reserved bundle id list json missing list.");
        return ERR_PARAM_INVALID;
    }

    int32_t size = cJSON_GetArraySize(listJson);
    for (int32_t i = 0; i < size; ++i) {
        CJson* item = cJSON_GetArrayItem(listJson, i);
        if ((item == nullptr) || !cJSON_IsNumber(item)) {
            LOGE(ATM_DOMAIN, ATM_TAG, "Reserved bundle id item invalid.");
            return ERR_PARAM_INVALID;
        }
        bundleList.insert(static_cast<int>(cJSON_GetNumberValue(item)));
    }
    return RET_SUCCESS;
}

std::string ConfigPolicLoader::BuildReservedBundleIdList(const std::set<int32_t>& bundleList)
{
    CJsonUnique json = CreateJson();
    CJsonUnique listJson = CreateJsonArray();
    if ((json == nullptr) || (listJson == nullptr)) {
        return std::string();
    }
    for (int32_t bundleId : bundleList) {
        CJsonUnique item(cJSON_CreateNumber(bundleId), FreeJson);
        if ((item == nullptr) || !AddObjToArray(listJson, item)) {
            return std::string();
        }
    }
    if (!AddObjToJson(json, "list", listJson)) {
        return std::string();
    }
    return PackJsonToString(json);
}

static void ParseInstallListPermItem(CJson* permsJson, std::map<std::string, bool>& permissions)
{
    int32_t permLen = cJSON_GetArraySize(permsJson);
    for (int32_t j = 0; j < permLen; j++) {
        CJson* permItem = cJSON_GetArrayItem(permsJson, j);
        if (permItem == nullptr || !cJSON_IsObject(permItem)) {
            continue;
        }
        std::string name;
        if (!GetStringFromJson(permItem, KEY_NAME, name) || name.empty()) {
            continue;
        }
        bool userCancellable = false;
        (void)GetBoolFromJson(permItem, KEY_USER_CANCELLABLE, userCancellable);
        permissions[name] = userCancellable;
    }
}

bool ConfigPolicLoader::ParseInstallListPermissions(const std::string& fileContent,
    std::vector<PreAuthBundleInfo>& bundleInfos)
{
    bundleInfos.clear();
    CJsonUnique json = CreateJsonFromString(fileContent);
    if (json == nullptr || !cJSON_IsArray(json.get())) {
        LOGE(ATM_DOMAIN, ATM_TAG, "Parse install list permissions failed, not a json array.");
        return false;
    }
    int32_t len = cJSON_GetArraySize(json.get());
    for (int32_t i = 0; i < len; i++) {
        CJson* item = cJSON_GetArrayItem(json.get(), i);
        if (item == nullptr || !cJSON_IsObject(item)) {
            continue;
        }
        PreAuthBundleInfo bundleInfo;
        if (!GetStringFromJson(item, KEY_BUNDLE_NAME, bundleInfo.bundleName) || bundleInfo.bundleName.empty()) {
            continue;
        }
        (void)GetArrayFromJson(item, KEY_APP_SIGNATURE, bundleInfo.appSignature);
        CJson* permsJson = GetArrayFromJson(item, KEY_PERMISSIONS);
        if (permsJson != nullptr) {
            ParseInstallListPermItem(permsJson, bundleInfo.permissions);
        }
        bundleInfos.emplace_back(bundleInfo);
    }
    return true;
}

extern "C" {
void* CreateConfigPolicLoader()
{
    return reinterpret_cast<void*>(new ConfigPolicLoader);
}

void DestroyConfigPolicLoader(void* loaderPtr)
{
    ConfigPolicyLoaderInterface* loader = reinterpret_cast<ConfigPolicyLoaderInterface*>(loaderPtr);
    if (loader != nullptr) {
        delete loader;
    }
}
}
} // namespace AccessToken
} // namespace Security
} // namespace OHOS
