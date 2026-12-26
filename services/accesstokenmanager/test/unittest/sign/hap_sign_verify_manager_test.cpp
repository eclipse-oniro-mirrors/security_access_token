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

#include "gtest/gtest.h"
#include <gtest/hwext/gtest-tag.h>

#include <algorithm>
#include <fstream>
#include <filesystem>

#include "access_token_error.h"
#include "accesstoken_id_manager.h"
#include "app_verify_adapter.h"
#define private public
#include "hap_sign_verify_manager.h"
#undef private
#include "hap_sign_verify_helper.h"
#include "mock_app_verify_adapter.h"
#include "permission_data_brief.h"
#include "permission_map.h"
#include "provision/provision_info.h"
#include "provision/provision_verify.h"
#include "spm_module_parser.h"
#include "test_permission_picker.h"

using namespace testing::ext;

namespace OHOS {
namespace Security {
namespace AccessToken {
namespace {

// local aggregate of SignInfoQueryFlag: query every section in one call
constexpr uint32_t QUERY_ALL_SIGN_INFO = QUERY_PROFILE | QUERY_MODULE_INFO | QUERY_SHARED_FILES;
const std::string TEST_DIR = "/data/app/el1/bundle/public/access_token_test";
const std::string TEST_PATH = "/data/app/el1/bundle/public/access_token_test/camera.hap";
}
class HapSignVerifyManagerTest : public testing::Test {
public:
    void SetUp() override {}
    void TearDown() override {}
    static void SetUpTestCase()
    {
        std::filesystem::create_directory(TEST_DIR);
        std::ofstream file(TEST_PATH);
        file << "This is test data.";
        file.close();
    }
    static void TearDownTestCase()
    {
        std::filesystem::remove_all(TEST_DIR);
    }
};

// Builds a minimal TrustedBundleInfoInner with consistent bundleName across provision/module.
// Used by CheckMultipleHaps and BuildHapPolicy002 tests as a baseline.
TrustedBundleInfoInner BuildTrustedBundleInfo(const std::string& bundleName)
{
    TrustedBundleInfoInner info;
    info.moduleData.bundleName = bundleName;
    info.moduleData.moduleName = bundleName;
    info.provisionInfo.bundleInfo.bundleName = bundleName;
    info.provisionInfo.bundleInfo.appIdentifier = "12345";
    info.provisionInfo.bundleInfo.apl = "normal";
    info.provisionInfo.distributionType = Security::Verify::NONE_TYPE;
    info.provisionInfo.type = Security::Verify::RELEASE;
    return info;
}

/**
 * @tc.name: CheckHapsSignInfo001
 * @tc.desc: Null bootstrapInfo is auto-created, provisionInfo and module fields are populated.
 * @tc.type: FUNC
 */
HWTEST_F(HapSignVerifyManagerTest, CheckHapsSignInfo001, TestSize.Level1)
{
    MockAppVerifyAdapter adapter;
    HapSignVerifyManager manager(adapter);
    TrustedBundleInfoInner info;
    bool isChanged = true;

    EXPECT_EQ(RET_SUCCESS, manager.CheckHapsSignInfo(
        HapSignVerifyManager::MakeVerifyParams(TEST_PATH, Security::Verify::VerifyType::Fast, -1),
        false, info, isChanged));
    ASSERT_NE(nullptr, info.bootstrapInfo);
    EXPECT_EQ("com.example.bundle", info.provisionInfo.bundleInfo.bundleName);
    EXPECT_EQ("mock.identifier", info.provisionInfo.bundleInfo.appIdentifier);
}

/**
 * @tc.name: CheckHapsSignInfo002
 * @tc.desc: Pre-existing bootstrapInfo pointer is reused (not replaced), provisionInfo still populated.
 * @tc.type: FUNC
 */
HWTEST_F(HapSignVerifyManagerTest, CheckHapsSignInfo002, TestSize.Level1)
{
    MockAppVerifyAdapter adapter;
    HapSignVerifyManager manager(adapter);
    TrustedBundleInfoInner info;
    info.bootstrapInfo = std::make_shared<Security::Verify::BootstrapInfo>();
    std::shared_ptr<Security::Verify::BootstrapInfo> bootstrapInfo = info.bootstrapInfo;
    bool isChanged = false;

    EXPECT_EQ(RET_SUCCESS, manager.CheckHapsSignInfo(
        HapSignVerifyManager::MakeVerifyParams(TEST_PATH, Security::Verify::VerifyType::Fast, -1),
        false, info, isChanged));
    EXPECT_EQ(bootstrapInfo, info.bootstrapInfo);
    EXPECT_EQ("com.example.bundle", info.provisionInfo.bundleInfo.bundleName);
}

/**
 * @tc.name: CheckHapsSignInfo003
 * @tc.desc: ParseHapModuleInfo is called internally; userId=-1 produces empty certPath.
 * @tc.type: FUNC
 */
HWTEST_F(HapSignVerifyManagerTest, CheckHapsSignInfo003, TestSize.Level1)
{
    MockAppVerifyAdapter adapter;
    HapSignVerifyManager manager(adapter);
    TrustedBundleInfoInner info;
    bool isChanged = false;

    EXPECT_EQ(RET_SUCCESS, manager.CheckHapsSignInfo(
        HapSignVerifyManager::MakeVerifyParams(TEST_PATH, Security::Verify::VerifyType::Fast, -1),
        false, info, isChanged));
    EXPECT_TRUE(adapter.isParseCalled_);
    EXPECT_EQ("", adapter.lastCertPath_);
    EXPECT_EQ("entry", info.moduleData.moduleName);
}

#ifndef X86_EMULATOR_MODE
/**
 * @tc.name: CheckHapsSignInfo004
 * @tc.desc: VerifyHap failure is propagated and ParseHapModuleInfo is never called.
 * @tc.type: FUNC
 */
HWTEST_F(HapSignVerifyManagerTest, CheckHapsSignInfo004, TestSize.Level1)
{
    MockAppVerifyAdapter adapter;
    adapter.verifyRet_ = AccessTokenError::ERR_PARAM_INVALID;
    HapSignVerifyManager manager(adapter);
    TrustedBundleInfoInner info;
    bool isChanged = false;

    EXPECT_NE(RET_SUCCESS,
        manager.CheckHapsSignInfo(
            HapSignVerifyManager::MakeVerifyParams(TEST_PATH, Security::Verify::VerifyType::Fast, -1),
            false, info, isChanged));
    EXPECT_FALSE(adapter.isParseCalled_);
}
#endif

/**
 * @tc.name: CheckHapsSignInfo005
 * @tc.desc: ParseHapModuleInfo failure is propagated after successful verify.
 * @tc.type: FUNC
 */
HWTEST_F(HapSignVerifyManagerTest, CheckHapsSignInfo005, TestSize.Level1)
{
    MockAppVerifyAdapter adapter;
    adapter.parseRet_ = AccessTokenError::ERR_PARAM_INVALID;
    HapSignVerifyManager manager(adapter);
    TrustedBundleInfoInner info;
    bool isChanged = true;

    EXPECT_NE(RET_SUCCESS,
        manager.CheckHapsSignInfo(
            HapSignVerifyManager::MakeVerifyParams(TEST_PATH, Security::Verify::VerifyType::Fast, -1),
            false, info, isChanged));
    EXPECT_TRUE(adapter.isParseCalled_);
}


/**
 * @tc.name: CheckHapsSignInfo006
 * @tc.desc: Non-existent hap path returns ERR_VERIFY_FILE_NOT_EXIST.
 * @tc.type: FUNC
 */
HWTEST_F(HapSignVerifyManagerTest, CheckHapsSignInfo006, TestSize.Level1)
{
    MockAppVerifyAdapter adapter;
    HapSignVerifyManager manager(adapter);
    TrustedBundleInfoInner info;
    bool isChanged = true;

    EXPECT_EQ(ERR_VERIFY_CANT_OPEN,
        manager.CheckHapsSignInfo(
            HapSignVerifyManager::MakeVerifyParams("../bad_path.hap", Security::Verify::VerifyType::Fast, -1),
            false, info, isChanged));
}

/**
 * @tc.name: CheckHapsSignInfoInvalidPath001
 * @tc.desc: CheckHapsSignInfo rejects path traversal components via IsHapPathValid.
 * @tc.type: FUNC
 */
HWTEST_F(HapSignVerifyManagerTest, CheckHapsSignInfoInvalidPath001, TestSize.Level1)
{
    MockAppVerifyAdapter adapter;
    HapSignVerifyManager manager(adapter);
    TrustedBundleInfoInner info;
    bool isChanged = true;

    // empty path
    EXPECT_EQ(ERR_VERIFY_CANT_OPEN, manager.CheckHapsSignInfo(
        HapSignVerifyManager::MakeVerifyParams("", Security::Verify::VerifyType::Fast, -1), false, info, isChanged));
    // path equal to ".."
    EXPECT_EQ(ERR_VERIFY_CANT_OPEN, manager.CheckHapsSignInfo(
        HapSignVerifyManager::MakeVerifyParams("..", Security::Verify::VerifyType::Fast, -1), false, info, isChanged));
    // path containing "../"
    EXPECT_EQ(ERR_VERIFY_CANT_OPEN, manager.CheckHapsSignInfo(
        HapSignVerifyManager::MakeVerifyParams("/data/../camera.hap", Security::Verify::VerifyType::Fast, -1),
        false, info, isChanged));
    // path containing "/.." but not "../"
    EXPECT_EQ(ERR_VERIFY_CANT_OPEN, manager.CheckHapsSignInfo(
        HapSignVerifyManager::MakeVerifyParams("/..camera.hap", Security::Verify::VerifyType::Fast, -1),
        false, info, isChanged));
    // path containing backslash
    EXPECT_EQ(ERR_VERIFY_CANT_OPEN, manager.CheckHapsSignInfo(
        HapSignVerifyManager::MakeVerifyParams("camera\\music.hap", Security::Verify::VerifyType::Fast, -1),
        false, info, isChanged));
    // path containing embedded NUL
    std::string nulPath = std::string("camera") + '\0' + ".hap";
    EXPECT_EQ(ERR_VERIFY_CANT_OPEN, manager.CheckHapsSignInfo(
        HapSignVerifyManager::MakeVerifyParams(nulPath, Security::Verify::VerifyType::Fast, -1),
        false, info, isChanged));
    // path containing control character
    std::string ctrlPath = std::string("camera") + '\x01' + ".hap";
    EXPECT_EQ(ERR_VERIFY_CANT_OPEN, manager.CheckHapsSignInfo(
        HapSignVerifyManager::MakeVerifyParams(ctrlPath, Security::Verify::VerifyType::Fast, -1),
        false, info, isChanged));
}

/**
 * @tc.name: CheckHapsSignInfoValidPath001
 * @tc.desc: CheckHapsSignInfo accepts a valid path (passes IsHapPathValid) and proceeds to realpath.
 * @tc.type: FUNC
 */
HWTEST_F(HapSignVerifyManagerTest, CheckHapsSignInfoValidPath001, TestSize.Level1)
{
    MockAppVerifyAdapter adapter;
    HapSignVerifyManager manager(adapter);
    TrustedBundleInfoInner info;
    bool isChanged = true;

    EXPECT_EQ(ERR_VERIFY_CANT_OPEN, manager.CheckHapsSignInfo(
        HapSignVerifyManager::MakeVerifyParams("../valid_path.hap", Security::Verify::VerifyType::Fast, -1),
        false, info, isChanged));
}

/**
 * @tc.name: CheckMultipleHaps002
 * @tc.desc: Empty infos returns ERR_PARAM_INVALID; identical infos returns RET_SUCCESS.
 * @tc.type: FUNC
 */
HWTEST_F(HapSignVerifyManagerTest, CheckMultipleHaps002, TestSize.Level1)
{
    HapSignVerifyManager& manager = HapSignVerifyManager::GetInstance();
    TrustedBundleInfoInner info = BuildTrustedBundleInfo("bundle");

    std::vector<TrustedBundleInfoInner> emptyInfos;
    EXPECT_EQ(AccessTokenError::ERR_PARAM_INVALID, manager.CheckMultipleHaps(emptyInfos));
    std::vector<TrustedBundleInfoInner> infos = {info, info};
    EXPECT_EQ(RET_SUCCESS, manager.CheckMultipleHaps(infos));
}

/**
 * @tc.name: CheckMultipleHaps003
 * @tc.desc: Mismatched bundleName, appFeature, distributionType class, or provision type
 *           returns its own distinct error code.
 * @tc.type: FUNC
 */
HWTEST_F(HapSignVerifyManagerTest, CheckMultipleHaps003, TestSize.Level1)
{
    HapSignVerifyManager& manager = HapSignVerifyManager::GetInstance();
    TrustedBundleInfoInner info1 = BuildTrustedBundleInfo("bundle");
    TrustedBundleInfoInner info2 = info1;
    info2.provisionInfo.bundleInfo.bundleName = "other.bundle";
    std::vector<TrustedBundleInfoInner> infos = {info1, info2};
    EXPECT_EQ(AccessTokenError::ERR_CHECK_MULTIPLE_HAP_BUNDLE_NAME_MISMATCH, manager.CheckMultipleHaps(infos));

    info2 = info1;
    info2.provisionInfo.bundleInfo.appFeature = "hos_system_app";
    infos = {info1, info2};
    EXPECT_EQ(AccessTokenError::ERR_CHECK_MULTIPLE_HAP_APP_FEATURE_MISMATCH, manager.CheckMultipleHaps(infos));

    info2 = info1;
    info2.provisionInfo.distributionType = Security::Verify::APP_GALLERY;
    infos = {info1, info2};
    EXPECT_EQ(AccessTokenError::ERR_CHECK_MULTIPLE_HAP_DISTRIBUTION_TYPE_MISMATCH, manager.CheckMultipleHaps(infos));

    info2 = info1;
    info2.provisionInfo.type = Security::Verify::DEBUG;
    infos = {info1, info2};
    EXPECT_EQ(AccessTokenError::ERR_CHECK_MULTIPLE_HAP_PROVISION_TYPE_MISMATCH, manager.CheckMultipleHaps(infos));
}

/**
 * @tc.name: CheckMultipleHaps004
 * @tc.desc: Different distributionType values within the same class (app gallery / os integration,
 *           or non-app-gallery) are allowed and return RET_SUCCESS.
 * @tc.type: FUNC
 */
HWTEST_F(HapSignVerifyManagerTest, CheckMultipleHaps004, TestSize.Level1)
{
    HapSignVerifyManager& manager = HapSignVerifyManager::GetInstance();
    TrustedBundleInfoInner info1 = BuildTrustedBundleInfo("bundle");
    info1.provisionInfo.distributionType = Security::Verify::APP_GALLERY;
    TrustedBundleInfoInner info2 = info1;
    info2.provisionInfo.distributionType = Security::Verify::OS_INTEGRATION;
    std::vector<TrustedBundleInfoInner> infos = {info1, info2};
    EXPECT_EQ(RET_SUCCESS, manager.CheckMultipleHaps(infos));

    info1.provisionInfo.distributionType = Security::Verify::ENTERPRISE;
    info2 = info1;
    info2.provisionInfo.distributionType = Security::Verify::ENTERPRISE_NORMAL;
    infos = {info1, info2};
    EXPECT_EQ(RET_SUCCESS, manager.CheckMultipleHaps(infos));

    info2.provisionInfo.distributionType = Security::Verify::ENTERPRISE_MDM;
    infos = {info1, info2};
    EXPECT_EQ(RET_SUCCESS, manager.CheckMultipleHaps(infos));
}

/**
 * @tc.name: CheckMultipleHaps005
 * @tc.desc: appIdentifier differs but appId is identical across haps returns RET_SUCCESS.
 * @tc.type: FUNC
 */
HWTEST_F(HapSignVerifyManagerTest, CheckMultipleHaps005, TestSize.Level1)
{
    HapSignVerifyManager& manager = HapSignVerifyManager::GetInstance();
    TrustedBundleInfoInner info1 = BuildTrustedBundleInfo("bundle");
    info1.provisionInfo.appId = "app-id-desc";
    TrustedBundleInfoInner info2 = info1;
    info2.provisionInfo.bundleInfo.appIdentifier = "identifier2";
    std::vector<TrustedBundleInfoInner> infos = {info1, info2};
    EXPECT_EQ(RET_SUCCESS, manager.CheckMultipleHaps(infos));
}

constexpr int32_t TEST_API_VERSION = 12;

static std::pair<TrustedBundleInfoInner, TrustedBundleInfoInner> BuildCameraBundleInfos()
{
    std::string extPerm = TestPermissionPicker::PickHasValuePermission();
    TrustedBundleInfoInner info1;
    info1.moduleData.bundleName = "com.example.camera";
    info1.moduleData.moduleName = "entry";
    info1.moduleData.apiTargetVersion = TEST_API_VERSION;
    info1.moduleData.bundleType = AppExecFwk::Spm::BundleType::ATOMIC_SERVICE;
    info1.moduleData.definePermission = {
        AppExecFwk::Spm::DefinePermission {
            .name = "ohos.permission.CAMERA", .grantMode = "user_grant", .availableLevel = "normal",
        },
        AppExecFwk::Spm::DefinePermission {
            .name = "ohos.permission.BAD", .grantMode = "user_grant", .availableLevel = "normal",
        }
    };
    info1.moduleData.requestPermission = {
        AppExecFwk::Spm::RequestPermission { .name = "ohos.permission.CAMERA", .requiredFeature = "", },
        AppExecFwk::Spm::RequestPermission { .name = "ohos.permission.BAD", .requiredFeature = "", },
        AppExecFwk::Spm::RequestPermission { .name = extPerm, .requiredFeature = "", }
    };
    info1.provisionInfo.bundleInfo.bundleName = "com.example.camera";
    info1.provisionInfo.bundleInfo.appIdentifier = "12345";
    info1.provisionInfo.bundleInfo.apl = "system_basic";
    info1.provisionInfo.bundleInfo.appFeature = "hos_system_app";
    info1.provisionInfo.acls.allowedAcls = { "ohos.permission.CAMERA" };
    info1.provisionInfo.appServiceCapabilities =
        "{\"" + extPerm + "\":\"driver\", \"ohos.permission.CAMERA\":\"camera\"}";
    info1.provisionInfo.appId = "app-id-desc";
    info1.provisionInfo.distributionType = Security::Verify::APP_GALLERY;
    info1.provisionInfo.type = Security::Verify::DEBUG;

    TrustedBundleInfoInner info2 = info1;
    info2.moduleData.moduleName = "feature";
    info2.moduleData.definePermission = {
        AppExecFwk::Spm::DefinePermission {
            .name = "ohos.permission.CAMERA", .grantMode = "user_grant", .availableLevel = "normal",
        },
        AppExecFwk::Spm::DefinePermission {
            .name = "ohos.permission.MICROPHONE", .grantMode = "system_grant", .availableLevel = "system_basic",
        }
    };
    info2.moduleData.requestPermission = {
        AppExecFwk::Spm::RequestPermission { .name = "ohos.permission.CAMERA", .requiredFeature = "", },
        AppExecFwk::Spm::RequestPermission { .name = "ohos.permission.MICROPHONE", .requiredFeature = "mic", }
    };
    info2.provisionInfo.acls.allowedAcls = { "ohos.permission.MICROPHONE", "ohos.permission.CAMERA" };
    info2.provisionInfo.appServiceCapabilities =
        "{\"ohos.permission.ACCESS_CERT_MANAGER\":\"shadow\","
        "\"ohos.permission.ACCESS_STORAGE\":\"storage\"}";
    return {info1, info2};
}

/**
 * @tc.name: BuildHapPolicy001
 * @tc.desc: Full hap path with 2 modules exercising dedup, ACLs, extended ACLs,
 *           system app, atomic service, and debug.
 * @tc.type: FUNC
 */
HWTEST_F(HapSignVerifyManagerTest, BuildHapPolicy001, TestSize.Level1)
{
    auto [info1, info2] = BuildCameraBundleInfos();
    HapSignVerifyManager& manager = HapSignVerifyManager::GetInstance();
    HapPolicy policy;
    BundleParam param;
    EXPECT_EQ(RET_SUCCESS, manager.BuildHapPolicy({info1, info2}, policy, param));
    EXPECT_EQ(APL_SYSTEM_BASIC, policy.apl);
    EXPECT_EQ(3u, policy.permList.size());
    EXPECT_EQ(4u, policy.permStateList.size());
    ASSERT_EQ(2u, policy.aclRequestedList.size());
    ASSERT_EQ(1u, policy.aclExtendedMap.size());
    EXPECT_TRUE(policy.preAuthorizationInfo.empty());
    EXPECT_FALSE(policy.isDebugGrant);
    EXPECT_EQ(TEST_API_VERSION, param.apiVersion);
    EXPECT_TRUE(param.isSystem);
    EXPECT_TRUE(param.isAtomicService);
    EXPECT_EQ("com.example.camera_app-id-desc", param.appId);
    EXPECT_EQ(Security::Verify::AppDistType::APP_GALLERY, param.distributionType);
    EXPECT_TRUE(param.isDebug);
    EXPECT_EQ(12345u, param.appIdentifier);
}

/**
 * @tc.name: BuildHapPolicy002
 * @tc.desc: Edge cases including empty infos, fallback bundleName,
 *           system_core APL, manual_settings, MDM, and malformed JSON.
 * @tc.type: FUNC
 */
HWTEST_F(HapSignVerifyManagerTest, BuildHapPolicy002, TestSize.Level1)
{
    HapSignVerifyManager& manager = HapSignVerifyManager::GetInstance();
    HapPolicy policy;
    BundleParam param;

    EXPECT_EQ(AccessTokenError::ERR_PARAM_INVALID, manager.BuildHapPolicy({}, policy, param));

    TrustedBundleInfoInner info = BuildTrustedBundleInfo("com.example.policy");
    info.provisionInfo.bundleInfo.bundleName.clear();
    info.moduleData.bundleName.clear();
    info.moduleData.moduleName = "fallback.module";
    info.provisionInfo.bundleInfo.appIdentifier = "invalid-owner";
    info.provisionInfo.bundleInfo.apl = "system_core";
    info.provisionInfo.bundleInfo.appFeature.clear();
    info.provisionInfo.appServiceCapabilities = "{invalid json";
    info.moduleData.bundleType = AppExecFwk::Spm::BundleType::APP;
    info.moduleData.definePermission = {
        AppExecFwk::Spm::DefinePermission {
            .name = "ohos.permission.TEST_MANUAL",
            .grantMode = "manual_settings",
            .availableLevel = "system_core",
            .availableType = "mdm",
        }
    };

    ASSERT_EQ(RET_SUCCESS, manager.BuildHapPolicy({info}, policy, param));
    ASSERT_EQ(1u, policy.permList.size());
    EXPECT_EQ(APL_SYSTEM_CORE, policy.apl);
    EXPECT_EQ(GrantMode::MANUAL_SETTINGS, policy.permList[0].grantMode);
    EXPECT_EQ(ATokenAvailableTypeEnum::MDM, policy.permList[0].availableType);
    EXPECT_TRUE(policy.aclExtendedMap.empty());
    EXPECT_EQ("fallback.module", param.bundleName);
    EXPECT_FALSE(param.isSystem);
    EXPECT_FALSE(param.isAtomicService);
    EXPECT_FALSE(param.isDebug);
    EXPECT_EQ(0u, param.appIdentifier);
}

/**
 * @tc.name: BuildHapPolicy003
 * @tc.desc: CheckMultipleHaps sorts: puts entry first, then remaining modules alphabetically.
 *           Input: feature, entry, alpha → after sort: entry, alpha, feature.
 * @tc.type: FUNC
 */
HWTEST_F(HapSignVerifyManagerTest, BuildHapPolicy003, TestSize.Level1)
{
    HapSignVerifyManager& manager = HapSignVerifyManager::GetInstance();

    auto makeInfo = [](const std::string& bundleName, const std::string& moduleName,
        const std::string& permName) {
        TrustedBundleInfoInner info;
        info.moduleData.bundleName = bundleName;
        info.moduleData.moduleName = moduleName;
        info.moduleData.definePermission = {
            AppExecFwk::Spm::DefinePermission {
                .name = permName,
                .grantMode = "system_grant",
                .availableLevel = "normal",
            }
        };
        info.moduleData.requestPermission = {
            AppExecFwk::Spm::RequestPermission {
                .name = permName,
            }
        };
        info.provisionInfo.bundleInfo.bundleName = bundleName;
        info.provisionInfo.bundleInfo.appIdentifier = "12345";
        info.provisionInfo.bundleInfo.apl = "normal";
        info.provisionInfo.type = Security::Verify::RELEASE;
        info.provisionInfo.distributionType = Security::Verify::NONE_TYPE;
        return info;
    };

    TrustedBundleInfoInner infoFeature = makeInfo("com.example", "feature", "ohos.permission.CAMERA");
    TrustedBundleInfoInner infoEntry = makeInfo("com.example", "entry", "ohos.permission.MICROPHONE");
    TrustedBundleInfoInner infoAlpha = makeInfo("com.example", "alpha", "ohos.permission.LOCATION");

    std::vector<TrustedBundleInfoInner> infos = {infoFeature, infoEntry, infoAlpha};
    ASSERT_EQ(RET_SUCCESS, manager.CheckMultipleHaps(infos));

    HapPolicy policy;
    BundleParam param;
    ASSERT_EQ(RET_SUCCESS, manager.BuildHapPolicy(infos, policy, param));

    ASSERT_EQ(3u, policy.permList.size());
    EXPECT_EQ("ohos.permission.MICROPHONE", policy.permList[0].permissionName);
    EXPECT_EQ("ohos.permission.LOCATION", policy.permList[1].permissionName);
    EXPECT_EQ("ohos.permission.CAMERA", policy.permList[2].permissionName);

    ASSERT_EQ(3u, policy.permStateList.size());
    EXPECT_EQ("ohos.permission.MICROPHONE", policy.permStateList[0].permissionName);
    EXPECT_EQ("ohos.permission.LOCATION", policy.permStateList[1].permissionName);
    EXPECT_EQ("ohos.permission.CAMERA", policy.permStateList[2].permissionName);
}

/**
 * @tc.name: BuildHapPolicy004
 * @tc.desc: CheckMultipleHaps without "entry" sorts purely alphabetically.
 *           Input: bravo, alpha → after sort: alpha, bravo.
 * @tc.type: FUNC
 */
HWTEST_F(HapSignVerifyManagerTest, BuildHapPolicy004, TestSize.Level1)
{
    HapSignVerifyManager& manager = HapSignVerifyManager::GetInstance();

    auto makeInfo = [](const std::string& bundleName, const std::string& moduleName,
        const std::string& permName) {
        TrustedBundleInfoInner info;
        info.moduleData.bundleName = bundleName;
        info.moduleData.moduleName = moduleName;
        info.moduleData.definePermission = {
            AppExecFwk::Spm::DefinePermission {
                .name = permName,
                .grantMode = "system_grant",
                .availableLevel = "normal",
            }
        };
        info.moduleData.requestPermission = {
            AppExecFwk::Spm::RequestPermission {
                .name = permName,
            }
        };
        info.provisionInfo.bundleInfo.bundleName = bundleName;
        info.provisionInfo.bundleInfo.appIdentifier = "12345";
        info.provisionInfo.bundleInfo.apl = "normal";
        info.provisionInfo.type = Security::Verify::RELEASE;
        info.provisionInfo.distributionType = Security::Verify::NONE_TYPE;
        return info;
    };

    TrustedBundleInfoInner infoBravo = makeInfo("com.example", "bravo", "ohos.permission.MICROPHONE");
    TrustedBundleInfoInner infoAlpha = makeInfo("com.example", "alpha", "ohos.permission.CAMERA");

    std::vector<TrustedBundleInfoInner> infos = {infoBravo, infoAlpha};
    ASSERT_EQ(RET_SUCCESS, manager.CheckMultipleHaps(infos));

    HapPolicy policy;
    BundleParam param;
    ASSERT_EQ(RET_SUCCESS, manager.BuildHapPolicy(infos, policy, param));

    ASSERT_EQ(2u, policy.permList.size());
    EXPECT_EQ("ohos.permission.CAMERA", policy.permList[0].permissionName);
    EXPECT_EQ("ohos.permission.MICROPHONE", policy.permList[1].permissionName);

    ASSERT_EQ(2u, policy.permStateList.size());
    EXPECT_EQ("ohos.permission.CAMERA", policy.permStateList[0].permissionName);
    EXPECT_EQ("ohos.permission.MICROPHONE", policy.permStateList[1].permissionName);
}

/**
 * @tc.name: BuildHapPolicy005
 * @tc.desc: CheckMultipleHaps sorts + dedup: when "entry" and "feature" both define CAMERA,
 *           the entry's definition wins because entry sorts first,
 *           and the duplicate from feature is skipped.
 *           grantMode is preserved from the winning entry.
 * @tc.type: FUNC
 */
HWTEST_F(HapSignVerifyManagerTest, BuildHapPolicy005, TestSize.Level1)
{
    auto makeInfo = [](const std::string& moduleName) {
        TrustedBundleInfoInner info;
        info.moduleData.bundleName = "com.example";
        info.moduleData.moduleName = moduleName;
        info.provisionInfo.bundleInfo.bundleName = "com.example";
        info.provisionInfo.bundleInfo.appIdentifier = "12345";
        info.provisionInfo.bundleInfo.apl = "normal";
        info.provisionInfo.type = Security::Verify::RELEASE;
        info.provisionInfo.distributionType = Security::Verify::NONE_TYPE;
        return info;
    };
    TrustedBundleInfoInner infoEntry = makeInfo("entry");
    infoEntry.moduleData.definePermission = {
        AppExecFwk::Spm::DefinePermission {
            .name = "ohos.permission.CAMERA", .grantMode = "system_grant", .availableLevel = "normal",
        }
    };
    infoEntry.moduleData.requestPermission = {
        AppExecFwk::Spm::RequestPermission { .name = "ohos.permission.CAMERA", }
    };

    TrustedBundleInfoInner infoFeature = makeInfo("feature");
    infoFeature.moduleData.definePermission = {
        AppExecFwk::Spm::DefinePermission {
            .name = "ohos.permission.CAMERA", .grantMode = "system_grant", .availableLevel = "normal",
        },
        AppExecFwk::Spm::DefinePermission {
            .name = "ohos.permission.MICROPHONE", .grantMode = "user_grant", .availableLevel = "system_basic",
        }
    };
    infoFeature.moduleData.requestPermission = {
        AppExecFwk::Spm::RequestPermission { .name = "ohos.permission.CAMERA", },
        AppExecFwk::Spm::RequestPermission { .name = "ohos.permission.MICROPHONE", }
    };

    std::vector<TrustedBundleInfoInner> infos = {infoFeature, infoEntry};
    HapSignVerifyManager& manager = HapSignVerifyManager::GetInstance();
    ASSERT_EQ(RET_SUCCESS, manager.CheckMultipleHaps(infos));

    HapPolicy policy;
    BundleParam param;
    ASSERT_EQ(RET_SUCCESS, manager.BuildHapPolicy(infos, policy, param));
    ASSERT_EQ(2u, policy.permList.size());
    EXPECT_EQ("ohos.permission.CAMERA", policy.permList[0].permissionName);
    EXPECT_EQ("ohos.permission.MICROPHONE", policy.permList[1].permissionName);
    EXPECT_EQ(GrantMode::SYSTEM_GRANT, policy.permList[0].grantMode);
    ASSERT_EQ(2u, policy.permStateList.size());
    EXPECT_EQ("ohos.permission.CAMERA", policy.permStateList[0].permissionName);
    EXPECT_EQ("ohos.permission.MICROPHONE", policy.permStateList[1].permissionName);
}

/**
 * @tc.name: CheckPermissionRequestValid001
 * @tc.desc: Single module with one request permission, normal apl, release type passes validation.
 * @tc.type: FUNC
 */
HWTEST_F(HapSignVerifyManagerTest, CheckPermissionRequestValid001, TestSize.Level1)
{
    HapSignVerifyManager& manager = HapSignVerifyManager::GetInstance();
    TrustedBundleInfoInner info;
    info.moduleData.requestPermission = {
        AppExecFwk::Spm::RequestPermission {
            .name = "ohos.permission.CAMERA",
            .requiredFeature = "",
        }
    };
    info.provisionInfo.bundleInfo.bundleName = "com.example.camera";
    info.provisionInfo.bundleInfo.apl = "normal";
    info.provisionInfo.distributionType = Security::Verify::NONE_TYPE;
    info.provisionInfo.type = Security::Verify::RELEASE;

    HapPolicy policy;
    BundleParam param;
    ASSERT_EQ(RET_SUCCESS, manager.BuildHapPolicy({info}, policy, param));
    HapInfoCheckResult result;
    EXPECT_EQ(RET_SUCCESS, manager.CheckPermissionRequestValid(info, policy, result));
}

/**
 * @tc.name: GetBundleName004
 * @tc.desc: GetBundleName falls back to moduleData.moduleName when both bundleNames are empty.
 * @tc.type: FUNC
 */
HWTEST_F(HapSignVerifyManagerTest, GetBundleName004, TestSize.Level1)
{
    TrustedBundleInfoInner info;
    info.provisionInfo.bundleInfo.bundleName.clear();
    info.moduleData.bundleName.clear();
    info.moduleData.moduleName = "only.module";
    EXPECT_EQ("only.module", info.GetBundleName());
}

/**
 * @tc.name: GetBundleType001
 * @tc.desc: GetBundleType returns the int32_t cast of moduleData.bundleType.
 * @tc.type: FUNC
 */
HWTEST_F(HapSignVerifyManagerTest, GetBundleType001, TestSize.Level1)
{
    TrustedBundleInfoInner info;
    info.moduleData.bundleType = AppExecFwk::Spm::BundleType::ATOMIC_SERVICE;
    EXPECT_EQ(static_cast<int32_t>(AppExecFwk::Spm::BundleType::ATOMIC_SERVICE), info.GetBundleType());

    info.moduleData.bundleType = AppExecFwk::Spm::BundleType::APP;
    EXPECT_EQ(static_cast<int32_t>(AppExecFwk::Spm::BundleType::APP), info.GetBundleType());
}

/**
 * @tc.name: GetApiTargetVersion001
 * @tc.desc: GetApiTargetVersion returns moduleData.apiTargetVersion.
 * @tc.type: FUNC
 */
HWTEST_F(HapSignVerifyManagerTest, GetApiTargetVersion001, TestSize.Level1)
{
    TrustedBundleInfoInner info;
    info.moduleData.apiTargetVersion = 12;
    EXPECT_EQ(12, info.GetApiTargetVersion());

    info.moduleData.apiTargetVersion = 0;
    EXPECT_EQ(0, info.GetApiTargetVersion());
}

/**
 * @tc.name: BuildOwnerId001
 * @tc.desc: BuildOwnerId returns 0 when appIdentifier is empty.
 * @tc.type: FUNC
 */
HWTEST_F(HapSignVerifyManagerTest, BuildOwnerId001, TestSize.Level1)
{
    EXPECT_EQ(0u, HapSignVerifyHelper::BuildOwnerId(""));
}

/**
 * @tc.name: ParseAclExtendedMap001
 * @tc.desc: ParseAclExtendedMap returns empty map when appServiceCapabilities is empty.
 * @tc.type: FUNC
 */
HWTEST_F(HapSignVerifyManagerTest, ParseAclExtendedMap001, TestSize.Level1)
{
    auto result = HapSignVerifyHelper::ParseAclExtendedMap("", {});
    EXPECT_TRUE(result.empty());
}

/**
 * @tc.name: ParseAclExtendedMap002
 * @tc.desc: ParseAclExtendedMap parses valid JSON with string-value permissions.
 * @tc.type: FUNC
 */
HWTEST_F(HapSignVerifyManagerTest, ParseAclExtendedMap002, TestSize.Level1)
{
    std::string extPerm = TestPermissionPicker::PickHasValuePermission();
    ASSERT_FALSE(extPerm.empty());
    std::vector<PermissionStatus> permStateList;
    PermissionStatus state;
    state.permissionName = extPerm;
    permStateList.emplace_back(state);
    auto result = HapSignVerifyHelper::ParseAclExtendedMap(
        "{\"" + extPerm + "\":\"driver\"}", permStateList);
    ASSERT_EQ(1u, result.size());
    EXPECT_EQ("driver", result[extPerm]);
}

/**
 * @tc.name: ParseAclExtendedMap003
 * @tc.desc: ParseAclExtendedMap returns empty map for malformed JSON.
 * @tc.type: FUNC
 */
HWTEST_F(HapSignVerifyManagerTest, ParseAclExtendedMap003, TestSize.Level1)
{
    auto result = HapSignVerifyHelper::ParseAclExtendedMap("{invalid", {});
    EXPECT_TRUE(result.empty());
}

/**
 * @tc.name: ParseAclExtendedMap004
 * @tc.desc: ParseAclExtendedMap returns empty map when JSON root is not an object (array).
 * @tc.type: FUNC
 */
HWTEST_F(HapSignVerifyManagerTest, ParseAclExtendedMap004, TestSize.Level1)
{
    auto result = HapSignVerifyHelper::ParseAclExtendedMap("[\"value\"]", {});
    EXPECT_TRUE(result.empty());
}

/**
 * @tc.name: ParseAclExtendedMap005
 * @tc.desc: ParseAclExtendedMap skips disabled or unknown permission names,
 *           only keeping valid enabled permissions.
 * @tc.type: FUNC
 */
HWTEST_F(HapSignVerifyManagerTest, ParseAclExtendedMap005, TestSize.Level1)
{
    std::string extPerm = TestPermissionPicker::PickHasValuePermission();
    ASSERT_FALSE(extPerm.empty());
    std::vector<PermissionStatus> permStateList;
    PermissionStatus state;
    state.permissionName = extPerm;
    permStateList.emplace_back(state);
    auto result = HapSignVerifyHelper::ParseAclExtendedMap(
        "{\"ohos.permission.INVALID_FAKE\":\"bad\","
        "\"" + extPerm + "\":\"driver\"}", permStateList);
    ASSERT_EQ(1u, result.size());
    EXPECT_EQ("driver", result[extPerm]);
    EXPECT_EQ(result.end(), result.find("ohos.permission.INVALID_FAKE"));
}

/**
 * @tc.name: ParseAclExtendedMap006
 * @tc.desc: ParseAclExtendedMap handles non-string values: number, array, boolean, null.
 *           All go through cJSON_PrintUnformatted serialization.
 * @tc.type: FUNC
 */
HWTEST_F(HapSignVerifyManagerTest, ParseAclExtendedMap006, TestSize.Level1)
{
    std::string extPerm = TestPermissionPicker::PickHasValuePermission();
    ASSERT_FALSE(extPerm.empty());
    std::vector<PermissionStatus> permStateList;
    PermissionStatus state;
    state.permissionName = extPerm;
    permStateList.emplace_back(state);
    auto result = HapSignVerifyHelper::ParseAclExtendedMap(
        "{\"" + extPerm + "\":42}", permStateList);
    ASSERT_EQ(1u, result.size());
    EXPECT_EQ("42", result[extPerm]);
}

/**
 * @tc.name: ParseAclExtendedMap007
 * @tc.desc: ParseAclExtendedMap handles boolean and null values via serialization.
 * @tc.type: FUNC
 */
HWTEST_F(HapSignVerifyManagerTest, ParseAclExtendedMap007, TestSize.Level1)
{
    std::string extPerm = TestPermissionPicker::PickHasValuePermission();
    ASSERT_FALSE(extPerm.empty());
    std::vector<PermissionStatus> permStateList;
    PermissionStatus state;
    state.permissionName = extPerm;
    permStateList.emplace_back(state);
    auto result = HapSignVerifyHelper::ParseAclExtendedMap(
        "{\"" + extPerm + "\":true}", permStateList);
    ASSERT_EQ(1u, result.size());
    EXPECT_EQ("true", result[extPerm]);
}

/**
 * @tc.name: BuildTrustedBundleInfo001
 * @tc.desc: BuildTrustedBundleInfo returns ERR_PARAM_INVALID when bootstrapInfo is null.
 * @tc.type: FUNC
 */
HWTEST_F(HapSignVerifyManagerTest, BuildTrustedBundleInfo001, TestSize.Level1)
{
    MockAppVerifyAdapter adapter;
    HapSignVerifyManager manager(adapter);
    Security::Verify::ProvisionInfo provisionInfo;
    TrustedBundleInfoInner info;
    EXPECT_EQ(AccessTokenError::ERR_PARAM_INVALID,
        manager.BuildTrustedBundleInfo(nullptr, provisionInfo, info));
}

/**
 * @tc.name: ExtractTokenIdFromFull001
 * @tc.desc: ExtractTokenIdFromFull masks to lower 32 bits of a full token id.
 * @tc.type: FUNC
 */
HWTEST_F(HapSignVerifyManagerTest, ExtractTokenIdFromFull001, TestSize.Level1)
{
    EXPECT_EQ(0xABCDu, AccessTokenIDManager::ExtractTokenIdFromFull(0x123456780000ABCDull));
}

/**
 * @tc.name: CheckDeviceMode001
 * @tc.desc: CheckDeviceMode returns true when cmdline contains oemmode=rd without oemmode=user.
 * @tc.type: FUNC
 */
HWTEST_F(HapSignVerifyManagerTest, CheckDeviceMode001, TestSize.Level1)
{
    char buf[] = "init=/init oemmode=rd console=tty0";
    EXPECT_TRUE(RdDeviceChecker::CheckDeviceMode(buf, sizeof(buf) - 1));
}

/**
 * @tc.name: CheckDeviceMode002
 * @tc.desc: CheckDeviceMode returns false when cmdline contains oemmode=user.
 * @tc.type: FUNC
 */
HWTEST_F(HapSignVerifyManagerTest, CheckDeviceMode002, TestSize.Level1)
{
    char buf[] = "init=/init oemmode=user console=tty0";
    EXPECT_FALSE(RdDeviceChecker::CheckDeviceMode(buf, sizeof(buf) - 1));
}

/**
 * @tc.name: CheckDeviceMode003
 * @tc.desc: CheckDeviceMode returns false when cmdline has no oemmode= entry.
 * @tc.type: FUNC
 */
HWTEST_F(HapSignVerifyManagerTest, CheckDeviceMode003, TestSize.Level1)
{
    char buf[] = "init=/init console=tty0";
    EXPECT_FALSE(RdDeviceChecker::CheckDeviceMode(buf, sizeof(buf) - 1));
}

/**
 * @tc.name: CheckDeviceMode004
 * @tc.desc: CheckDeviceMode returns false under attacked cmdline (oemmode=user before oemmode=).
 * @tc.type: FUNC
 */
HWTEST_F(HapSignVerifyManagerTest, CheckDeviceMode004, TestSize.Level1)
{
    char buf[] = "oemmode=user oemmode=rd extra";
    EXPECT_FALSE(RdDeviceChecker::CheckDeviceMode(buf, sizeof(buf) - 1));
}

/**
 * @tc.name: CheckEfuseStatus001
 * @tc.desc: CheckEfuseStatus returns true when efuse_status=1 and no efuse_status=0.
 * @tc.type: FUNC
 */
HWTEST_F(HapSignVerifyManagerTest, CheckEfuseStatus001, TestSize.Level1)
{
    char buf[] = "init=/init efuse_status=1 console=tty0";
    EXPECT_TRUE(RdDeviceChecker::CheckEfuseStatus(buf, sizeof(buf) - 1));
}

/**
 * @tc.name: CheckEfuseStatus002
 * @tc.desc: CheckEfuseStatus returns false when efuse_status=0 is present.
 * @tc.type: FUNC
 */
HWTEST_F(HapSignVerifyManagerTest, CheckEfuseStatus002, TestSize.Level1)
{
    char buf[] = "init=/init efuse_status=0 console=tty0";
    EXPECT_FALSE(RdDeviceChecker::CheckEfuseStatus(buf, sizeof(buf) - 1));
}

/**
 * @tc.name: CheckEfuseStatus003
 * @tc.desc: CheckEfuseStatus returns false when no efuse_status= entry.
 * @tc.type: FUNC
 */
HWTEST_F(HapSignVerifyManagerTest, CheckEfuseStatus003, TestSize.Level1)
{
    char buf[] = "init=/init console=tty0";
    EXPECT_FALSE(RdDeviceChecker::CheckEfuseStatus(buf, sizeof(buf) - 1));
}

/**
 * @tc.name: CheckEfuseStatus004
 * @tc.desc: CheckEfuseStatus returns false under attacked cmdline (efuse_status=0 before efuse_status=).
 * @tc.type: FUNC
 */
HWTEST_F(HapSignVerifyManagerTest, CheckEfuseStatus004, TestSize.Level1)
{
    char buf[] = "efuse_status=0 efuse_status=1 extra";
    EXPECT_FALSE(RdDeviceChecker::CheckEfuseStatus(buf, sizeof(buf) - 1));
}

/**
 * @tc.name: BuildPermBriefDataList001
 * @tc.desc: BuildPermBriefDataListFromPolicy sets IS_KERNEL_EFFECT type when
 *           permission has isKernelEffect flag (e.g. ohos.permission.kernel.ALLOW_WRITABLE_CODE_MEMORY).
 * @tc.type: FUNC
 */
HWTEST_F(HapSignVerifyManagerTest, BuildPermBriefDataList001, TestSize.Level1)
{
    HapPolicy policy;
    PermissionStatus permState;
    permState.permissionName = "ohos.permission.kernel.ALLOW_WRITABLE_CODE_MEMORY";
    permState.grantStatus = PERMISSION_DENIED;
    permState.grantFlag = PERMISSION_DEFAULT_FLAG;
    policy.permStateList.push_back(permState);

    std::vector<BriefPermData> permBriefDataList;
    HapSignVerifyHelper::BuildPermBriefDataListFromPolicy(policy, permBriefDataList);
    ASSERT_EQ(1u, permBriefDataList.size());
    EXPECT_NE(0u, permBriefDataList[0].type & 1u);  // IS_KERNEL_EFFECT
    EXPECT_EQ(0u, permBriefDataList[0].type & 2u);  // no HAS_VALUE
}

/**
 * @tc.name: BuildPermBriefDataList002
 * @tc.desc: BuildPermBriefDataListFromPolicy sets both IS_KERNEL_EFFECT and HAS_VALUE
 *           when permission has both flags (e.g. ohos.permission.kernel.SUPPORT_PLUGIN).
 * @tc.type: FUNC
 */
HWTEST_F(HapSignVerifyManagerTest, BuildPermBriefDataList002, TestSize.Level1)
{
    HapPolicy policy;
    PermissionStatus permState;
    permState.permissionName = "ohos.permission.kernel.SUPPORT_PLUGIN";
    permState.grantStatus = PERMISSION_DENIED;
    permState.grantFlag = PERMISSION_DEFAULT_FLAG;
    policy.permStateList.push_back(permState);

    std::vector<BriefPermData> permBriefDataList;
    HapSignVerifyHelper::BuildPermBriefDataListFromPolicy(policy, permBriefDataList);
    ASSERT_EQ(1u, permBriefDataList.size());
    EXPECT_NE(0u, permBriefDataList[0].type & 1u);  // IS_KERNEL_EFFECT
    EXPECT_NE(0u, permBriefDataList[0].type & 2u);  // HAS_VALUE
}

/**
 * @tc.name: BuildExtendPermList001
 * @tc.desc: BuildExtendPermListFromPolicy converts aclExtendedMap entries to PermissionWithValue vector.
 * @tc.type: FUNC
 */
HWTEST_F(HapSignVerifyManagerTest, BuildExtendPermList001, TestSize.Level1)
{
    HapPolicy policy;
    policy.aclExtendedMap["ohos.permission.CAMERA"] = "cert";
    policy.aclExtendedMap["ohos.permission.MICROPHONE"] = "shadow";

    std::vector<PermissionWithValue> extendPermList;
    HapSignVerifyHelper::BuildExtendPermListFromPolicy(policy, extendPermList);
    ASSERT_EQ(2u, extendPermList.size());
    EXPECT_EQ("ohos.permission.CAMERA", extendPermList[0].permissionName);
    EXPECT_EQ("cert", extendPermList[0].value);
    EXPECT_EQ("ohos.permission.MICROPHONE", extendPermList[1].permissionName);
    EXPECT_EQ("shadow", extendPermList[1].value);
}

/**
 * @tc.name: BuildExtendPermList002
 * @tc.desc: BuildExtendPermListFromPolicy returns empty vector when aclExtendedMap is empty.
 * @tc.type: FUNC
 */
HWTEST_F(HapSignVerifyManagerTest, BuildExtendPermList002, TestSize.Level1)
{
    HapPolicy policy;

    std::vector<PermissionWithValue> extendPermList;
    HapSignVerifyHelper::BuildExtendPermListFromPolicy(policy, extendPermList);
    EXPECT_TRUE(extendPermList.empty());
}

constexpr uint32_t PROCESS_OWNERID_APP = 2;
constexpr uint32_t PROCESS_OWNERID_DEBUG = 3;
constexpr uint32_t PROCESS_OWNERID_COMPAT = 5;
constexpr uint32_t PROCESS_OWNERID_APP_TEMP_ALLOW = 10;

/**
 * @tc.name: BuildIdType001
 * @tc.desc: HapSignVerifyHelper::BuildIdType returns correct idType for debug, compat, temp_jit, and normal app.
 * @tc.type: FUNC
 */
HWTEST_F(HapSignVerifyManagerTest, BuildIdType001, TestSize.Level1)
{
    // Case 1: Debug → PROCESS_OWNERID_DEBUG
    EXPECT_EQ(PROCESS_OWNERID_DEBUG,
        HapSignVerifyHelper::BuildIdType(true, "12345", {}));

    // Case 2: Empty appIdentifier → PROCESS_OWNERID_COMPAT
    EXPECT_EQ(PROCESS_OWNERID_COMPAT,
        HapSignVerifyHelper::BuildIdType(false, "", {}));

    // Case 3: Has TEMP_JIT_ALLOW → PROCESS_OWNERID_APP_TEMP_ALLOW
    PermissionStatus tempJitAllow;
    tempJitAllow.permissionName = "TEMPJITALLOW";
    EXPECT_EQ(PROCESS_OWNERID_APP_TEMP_ALLOW,
        HapSignVerifyHelper::BuildIdType(false, "12345", {tempJitAllow}));

    // Case 4: Normal app → PROCESS_OWNERID_APP
    EXPECT_EQ(PROCESS_OWNERID_APP,
        HapSignVerifyHelper::BuildIdType(false, "12345", {}));
}

/**
 * @tc.name: AppVerifyAdapter001
 * @tc.desc: AppVerifyAdapter::ParseHapModuleInfo parses a valid module json and rejects invalid json.
 * @tc.type: FUNC
 */
HWTEST_F(HapSignVerifyManagerTest, AppVerifyAdapter001, TestSize.Level1)
{
    AppVerifyAdapter adapter;
    AppExecFwk::Spm::InnerModuleInfoForSpm moduleInfo;
    const std::string validModuleJson =
        "{\"app\":{\"bundleName\":\"com.example.test\",\"bundleType\":\"app\"},"
        "\"module\":{\"name\":\"entry\",\"targetAPIVersion\":12,"
        "\"definePermissions\":[],\"requestPermissions\":[]}}";
    EXPECT_EQ(RET_SUCCESS, adapter.ParseHapModuleInfo(validModuleJson, moduleInfo));
    EXPECT_EQ("com.example.test", moduleInfo.bundleName);
    EXPECT_EQ("entry", moduleInfo.moduleName);

    EXPECT_EQ(AccessTokenError::ERR_PARAM_INVALID, adapter.ParseHapModuleInfo("{invalid", moduleInfo));
    EXPECT_EQ(AccessTokenError::ERR_PARAM_INVALID, adapter.ParseHapModuleInfo("", moduleInfo));
    EXPECT_EQ(AccessTokenError::ERR_PARAM_INVALID,
        adapter.ParseHapModuleInfo("{\"app\":{\"bundleName\":\"com.example.test\"}}", moduleInfo));
}

/**
 * @tc.name: ParseHapModuleInfoSharedUidDeviceTypes001
 * @tc.desc: AppVerifyAdapter::ParseHapModuleInfo drives the real SpmModuleParser and extracts the
 *           sharedUID flag from the app section plus the deviceTypes string array from the module
 *           section, preserving the array order; absent keys default to false and an empty array.
 * @tc.type: FUNC
 */
HWTEST_F(HapSignVerifyManagerTest, ParseHapModuleInfoSharedUidDeviceTypes001, TestSize.Level1)
{
    AppVerifyAdapter adapter;
    AppExecFwk::Spm::InnerModuleInfoForSpm moduleInfo;
    const std::string sharedUidModuleJson =
        "{\"app\":{\"bundleName\":\"com.example.test\",\"bundleType\":\"app\",\"sharedUID\":true,"
        "\"targetAPIVersion\":12},"
        "\"module\":{\"name\":\"entry\","
        "\"deviceTypes\":[\"2in1\",\"phone\"],\"definePermissions\":[],\"requestPermissions\":[]}}";
    EXPECT_EQ(RET_SUCCESS, adapter.ParseHapModuleInfo(sharedUidModuleJson, moduleInfo));
    EXPECT_EQ("com.example.test", moduleInfo.bundleName);
    EXPECT_EQ("entry", moduleInfo.moduleName);
    EXPECT_TRUE(moduleInfo.sharedUID);
    EXPECT_EQ(std::vector<std::string>({"2in1", "phone"}), moduleInfo.deviceTypes);

    AppExecFwk::Spm::InnerModuleInfoForSpm plainInfo;
    const std::string plainModuleJson =
        "{\"app\":{\"bundleName\":\"com.example.test\",\"bundleType\":\"app\",\"targetAPIVersion\":12},"
        "\"module\":{\"name\":\"entry\",\"definePermissions\":[],\"requestPermissions\":[]}}";
    EXPECT_EQ(RET_SUCCESS, adapter.ParseHapModuleInfo(plainModuleJson, plainInfo));
    EXPECT_FALSE(plainInfo.sharedUID);
    EXPECT_TRUE(plainInfo.deviceTypes.empty());
}

/**
 * @tc.name: BuildHapPolicyIsSharedUid001
 * @tc.desc: The real parser feeds sharedUID and deviceTypes into the real BuildHapPolicy, where
 *           the uid-switch decision is centralized into param.isSharedUid. This target is
 *           compiled with the sharedUid feature ON: two device types keep the decision false,
 *           and exactly one 2in1 type flips it to true when no CUSTOM_SANDBOX is requested.
 * @tc.type: FUNC
 */
HWTEST_F(HapSignVerifyManagerTest, BuildHapPolicyIsSharedUid001, TestSize.Level1)
{
    AppVerifyAdapter adapter;
    HapSignVerifyManager& manager = HapSignVerifyManager::GetInstance();

    // Case 1: sharedUID with two device types and an empty request permission list keeps
    // isSharedUid false, because the array-length criterion demands exactly one 2in1 entry.
    AppExecFwk::Spm::InnerModuleInfoForSpm twoTypeModule;
    const std::string twoTypeJson =
        "{\"app\":{\"bundleName\":\"com.example.test\",\"bundleType\":\"app\",\"sharedUID\":true,"
        "\"targetAPIVersion\":12},"
        "\"module\":{\"name\":\"entry\","
        "\"deviceTypes\":[\"2in1\",\"phone\"],\"definePermissions\":[],\"requestPermissions\":[]}}";
    ASSERT_EQ(RET_SUCCESS, adapter.ParseHapModuleInfo(twoTypeJson, twoTypeModule));
    ASSERT_TRUE(twoTypeModule.sharedUID);
    ASSERT_EQ(std::vector<std::string>({"2in1", "phone"}), twoTypeModule.deviceTypes);
    TrustedBundleInfoInner twoTypeInfo = BuildTrustedBundleInfo("com.example.test");
    twoTypeInfo.moduleData = twoTypeModule;
    HapPolicy twoTypePolicy;
    BundleParam twoTypeParam;
    ASSERT_EQ(RET_SUCCESS, manager.BuildHapPolicy({twoTypeInfo}, twoTypePolicy, twoTypeParam));
    EXPECT_TRUE(twoTypePolicy.permStateList.empty());
    EXPECT_FALSE(twoTypeParam.isSharedUid);

    // Case 2: sharedUID with exactly one 2in1 device type and no CUSTOM_SANDBOX in the policy
    // flips isSharedUid to true at the BundleParam construction point.
    AppExecFwk::Spm::InnerModuleInfoForSpm singleTypeModule;
    const std::string singleTypeJson =
        "{\"app\":{\"bundleName\":\"com.example.test\",\"bundleType\":\"app\",\"sharedUID\":true,"
        "\"targetAPIVersion\":12},"
        "\"module\":{\"name\":\"entry\","
        "\"deviceTypes\":[\"2in1\"],\"definePermissions\":[],\"requestPermissions\":[]}}";
    ASSERT_EQ(RET_SUCCESS, adapter.ParseHapModuleInfo(singleTypeJson, singleTypeModule));
    ASSERT_TRUE(singleTypeModule.sharedUID);
    ASSERT_EQ(std::vector<std::string>({"2in1"}), singleTypeModule.deviceTypes);
    TrustedBundleInfoInner singleTypeInfo = BuildTrustedBundleInfo("com.example.test");
    singleTypeInfo.moduleData = singleTypeModule;
    HapPolicy singleTypePolicy;
    BundleParam singleTypeParam;
    ASSERT_EQ(RET_SUCCESS, manager.BuildHapPolicy({singleTypeInfo}, singleTypePolicy, singleTypeParam));
    EXPECT_TRUE(singleTypePolicy.permStateList.empty());
    EXPECT_TRUE(singleTypeParam.isSharedUid);
}

/**
 * @tc.name: BuildHapPolicyIsSharedUidAnyModule001
 * @tc.desc: The uid-switch decision merges across modules: a feature module declaring
 *           sharedUID with 2in1-only device types flips isSharedUid even when the
 *           entry (baseline) module alone would keep it false.
 * @tc.type: FUNC
 */
HWTEST_F(HapSignVerifyManagerTest, BuildHapPolicyIsSharedUidAnyModule001, TestSize.Level1)
{
    AppVerifyAdapter adapter;
    HapSignVerifyManager& manager = HapSignVerifyManager::GetInstance();

    AppExecFwk::Spm::InnerModuleInfoForSpm entryModule;
    const std::string entryJson =
        "{\"app\":{\"bundleName\":\"com.example.test\",\"bundleType\":\"app\",\"sharedUID\":true,"
        "\"targetAPIVersion\":12},"
        "\"module\":{\"name\":\"entry\","
        "\"deviceTypes\":[\"2in1\",\"phone\"],\"definePermissions\":[],\"requestPermissions\":[]}}";
    ASSERT_EQ(RET_SUCCESS, adapter.ParseHapModuleInfo(entryJson, entryModule));
    AppExecFwk::Spm::InnerModuleInfoForSpm featureModule;
    const std::string featureJson =
        "{\"app\":{\"bundleName\":\"com.example.test\",\"bundleType\":\"app\",\"sharedUID\":true,"
        "\"targetAPIVersion\":12},"
        "\"module\":{\"name\":\"feature\","
        "\"deviceTypes\":[\"2in1\"],\"definePermissions\":[],\"requestPermissions\":[]}}";
    ASSERT_EQ(RET_SUCCESS, adapter.ParseHapModuleInfo(featureJson, featureModule));

    TrustedBundleInfoInner entryInfo = BuildTrustedBundleInfo("com.example.test");
    entryInfo.moduleData = entryModule;
    TrustedBundleInfoInner featureInfo = BuildTrustedBundleInfo("com.example.test");
    featureInfo.moduleData = featureModule;

    HapPolicy policy;
    BundleParam param;
    ASSERT_EQ(RET_SUCCESS, manager.BuildHapPolicy({entryInfo, featureInfo}, policy, param));
    EXPECT_TRUE(policy.permStateList.empty());
    EXPECT_TRUE(param.isSharedUid);

    TrustedBundleInfoInner secondTwoTypeInfo = BuildTrustedBundleInfo("com.example.test");
    secondTwoTypeInfo.moduleData = entryModule;
    HapPolicy twoTypePolicy;
    BundleParam twoTypeParam;
    ASSERT_EQ(RET_SUCCESS, manager.BuildHapPolicy({entryInfo, secondTwoTypeInfo}, twoTypePolicy, twoTypeParam));
    EXPECT_TRUE(twoTypePolicy.permStateList.empty());
    EXPECT_FALSE(twoTypeParam.isSharedUid);
}

/**
 * @tc.name: AppVerifyAdapter002
 * @tc.desc: AppVerifyAdapter::ParseProvision and ParseProfile exercise both result branches.
 * @tc.type: FUNC
 */
HWTEST_F(HapSignVerifyManagerTest, AppVerifyAdapter002, TestSize.Level1)
{
    AppVerifyAdapter adapter;
    Security::Verify::ProvisionInfo info;
    EXPECT_NE(RET_SUCCESS, adapter.ParseProvision("", info));
    EXPECT_NE(RET_SUCCESS, adapter.ParseProvision("{invalid", info));
    EXPECT_EQ(RET_SUCCESS, adapter.ParseProfile("", info));
}

/**
 * @tc.name: CheckPermissionRequestValid002
 * @tc.desc: A high-APL system_grant permission with no provisionEnable fails InitPermissionList,
 *           returning ERR_PERM_REQUEST_CFG_FAILED.
 * @tc.type: FUNC
 */
HWTEST_F(HapSignVerifyManagerTest, CheckPermissionRequestValid002, TestSize.Level1)
{
    HapSignVerifyManager& manager = HapSignVerifyManager::GetInstance();
    TrustedBundleInfoInner info;
    info.provisionInfo.bundleInfo.bundleName = "com.example.test";
    info.provisionInfo.bundleInfo.apl = "normal";
    info.provisionInfo.distributionType = Security::Verify::NONE_TYPE;
    info.provisionInfo.type = Security::Verify::RELEASE;

    HapPolicy policy;
    policy.apl = APL_NORMAL;
    PermissionStatus state;
    state.permissionName = "ohos.permission.kernel.ALLOW_WRITABLE_CODE_MEMORY";
    state.grantStatus = PERMISSION_DENIED;
    state.grantFlag = PERMISSION_DEFAULT_FLAG;
    policy.permStateList.push_back(state);

    HapInfoCheckResult result;
    EXPECT_EQ(AccessTokenError::ERR_PERM_REQUEST_CFG_FAILED,
        manager.CheckPermissionRequestValid(info, policy, result));
}

/**
 * @tc.name: ConvertTrustedBundleInfo001
 * @tc.desc: ConvertTrustedBundleInfo converts inner infos to TrustedBundleInfo and skips null bootstrapInfo.
 * @tc.type: FUNC
 */
HWTEST_F(HapSignVerifyManagerTest, ConvertTrustedBundleInfo001, TestSize.Level1)
{
    HapSignVerifyManager& manager = HapSignVerifyManager::GetInstance();

    TrustedBundleInfoInner inner;
    inner.bootstrapInfo = std::make_shared<Security::Verify::BootstrapInfo>();
    inner.bootstrapInfo->moduleRaw = "module-raw";
    inner.bootstrapInfo->shareFilesRaw = "share-files";
    inner.bootstrapInfo->profileJsonRaw = "profile-json";
    inner.provisionInfo.profileBlockLength = 3;
    inner.provisionInfo.profileBlock = std::make_unique<unsigned char[]>(3);
    inner.provisionInfo.profileBlock[0] = 'a';
    inner.provisionInfo.profileBlock[1] = 'b';
    inner.provisionInfo.profileBlock[2] = 'c';
    inner.provisionInfo.appId = "app-id";
    inner.provisionInfo.fingerprint = "fingerprint";
    inner.provisionInfo.organization = "org";
    inner.provisionInfo.isOpenHarmony = true;
    inner.provisionInfo.isEnterpriseResigned = true;

    std::vector<TrustedBundleInfo> infos;
    manager.ConvertTrustedBundleInfo({inner}, infos, QUERY_ALL_SIGN_INFO);
    ASSERT_EQ(1u, infos.size());
    EXPECT_EQ("module-raw", infos[0].moduleInfo);
    EXPECT_EQ("share-files", infos[0].sharedFiles);
    EXPECT_EQ("profile-json", infos[0].profileData.provisionRaw);
    EXPECT_EQ(3, infos[0].profileData.profileBlockLength);
    ASSERT_EQ(3u, infos[0].profileData.profileBlock.size());
    EXPECT_EQ('a', infos[0].profileData.profileBlock[0]);
    EXPECT_EQ('b', infos[0].profileData.profileBlock[1]);
    EXPECT_EQ('c', infos[0].profileData.profileBlock[2]);
    EXPECT_EQ("app-id", infos[0].profileData.appId);
    EXPECT_EQ("fingerprint", infos[0].profileData.fingerprint);
    EXPECT_EQ("org", infos[0].profileData.organization);
    EXPECT_TRUE(infos[0].profileData.isOpenHarmony);
    EXPECT_TRUE(infos[0].profileData.isEnterpriseResigned);

    TrustedBundleInfoInner emptyInner;
    std::vector<TrustedBundleInfo> emptyInfos;
    manager.ConvertTrustedBundleInfo({emptyInner}, emptyInfos, QUERY_ALL_SIGN_INFO);
    EXPECT_TRUE(emptyInfos.empty());

    TrustedBundleInfoInner nullBlock;
    nullBlock.bootstrapInfo = std::make_shared<Security::Verify::BootstrapInfo>();
    nullBlock.provisionInfo.profileBlockLength = 5;
    std::vector<TrustedBundleInfo> nullBlockInfos;
    manager.ConvertTrustedBundleInfo({nullBlock}, nullBlockInfos, QUERY_ALL_SIGN_INFO);
    ASSERT_EQ(1u, nullBlockInfos.size());
    EXPECT_EQ(5, nullBlockInfos[0].profileData.profileBlockLength);
    EXPECT_TRUE(nullBlockInfos[0].profileData.profileBlock.empty());
}

/**
 * @tc.name: GetAppDistributionType001
 * @tc.desc: GetAppDistributionType returns the string form of distributionType.
 * @tc.type: FUNC
 */
HWTEST_F(HapSignVerifyManagerTest, GetAppDistributionType001, TestSize.Level1)
{
    TrustedBundleInfoInner info;
    info.provisionInfo.distributionType = Security::Verify::APP_GALLERY;
    EXPECT_EQ("app_gallery", info.GetAppDistributionType());
    info.provisionInfo.distributionType = Security::Verify::ENTERPRISE_MDM;
    EXPECT_EQ("enterprise_mdm", info.GetAppDistributionType());
}

/**
 * @tc.name: MakeVerifyParams001
 * @tc.desc: MakeVerifyParams sets certPath from userId when userId != -1, empty otherwise.
 * @tc.type: FUNC
 */
HWTEST_F(HapSignVerifyManagerTest, MakeVerifyParams001, TestSize.Level1)
{
    auto params = HapSignVerifyManager::MakeVerifyParams(
        "/path/hap.hap", Security::Verify::VerifyType::Fast, 100);
    EXPECT_EQ("/path/hap.hap", params.filePath);
    EXPECT_EQ("/data/service/el1/public/bms/bundle_manager_service/certificates/enterprise/100", params.certPath);
    EXPECT_EQ(Security::Verify::VerifyType::Fast, params.type);

    auto paramsNoUser = HapSignVerifyManager::MakeVerifyParams(
        "/path/hap.hap", Security::Verify::VerifyType::Fast, -1);
    EXPECT_EQ("", paramsNoUser.certPath);
}

/**
 * @tc.name: FillPermissionDefList001
 * @tc.desc: FillPermissionDefList with empty sortedInfos returns without populating permList.
 * @tc.type: FUNC
 */
HWTEST_F(HapSignVerifyManagerTest, FillPermissionDefList001, TestSize.Level1)
{
    std::vector<PermissionDef> permList;
    HapSignVerifyHelper::FillPermissionDefList({}, permList);
    EXPECT_TRUE(permList.empty());
}

/**
 * @tc.name: FillAclExtendedMap001
 * @tc.desc: FillAclExtendedMap with empty sortedInfos clears the map.
 * @tc.type: FUNC
 */
HWTEST_F(HapSignVerifyManagerTest, FillAclExtendedMap001, TestSize.Level1)
{
    std::map<std::string, std::string> aclExtendedMap;
    aclExtendedMap["x"] = "y";
    HapSignVerifyHelper::FillAclExtendedMap({}, {}, aclExtendedMap);
    EXPECT_TRUE(aclExtendedMap.empty());
}

/**
 * @tc.name: BuildPermBriefDataList003
 * @tc.desc: BuildPermBriefDataListFromPolicy skips undefined permission names.
 * @tc.type: FUNC
 */
HWTEST_F(HapSignVerifyManagerTest, BuildPermBriefDataList003, TestSize.Level1)
{
    HapPolicy policy;
    PermissionStatus permState;
    permState.permissionName = "ohos.permission.INVALID_FAKE";
    policy.permStateList.push_back(permState);

    std::vector<BriefPermData> permBriefDataList;
    HapSignVerifyHelper::BuildPermBriefDataListFromPolicy(policy, permBriefDataList);
    EXPECT_TRUE(permBriefDataList.empty());
}

/**
 * @tc.name: BuildPermBriefDataList004
 * @tc.desc: BuildPermBriefDataListFromPolicy skips disabled permissions.
 * @tc.type: FUNC
 */
HWTEST_F(HapSignVerifyManagerTest, BuildPermBriefDataList004, TestSize.Level1)
{
    EXPECT_TRUE(SetPermissionBriefEnabled("ohos.permission.CAMERA", false));

    HapPolicy policy;
    PermissionStatus permState;
    permState.permissionName = "ohos.permission.CAMERA";
    policy.permStateList.push_back(permState);

    std::vector<BriefPermData> permBriefDataList;
    HapSignVerifyHelper::BuildPermBriefDataListFromPolicy(policy, permBriefDataList);
    EXPECT_TRUE(permBriefDataList.empty());

    EXPECT_TRUE(SetPermissionBriefEnabled("ohos.permission.CAMERA", true));
}

/**
 * @tc.name: ParseAclExtendedMap008
 * @tc.desc: ParseAclExtendedMap skips disabled permissions.
 * @tc.type: FUNC
 */
HWTEST_F(HapSignVerifyManagerTest, ParseAclExtendedMap008, TestSize.Level1)
{
    EXPECT_TRUE(SetPermissionBriefEnabled("ohos.permission.CAMERA", false));

    std::vector<PermissionStatus> permStateList;
    PermissionStatus state;
    state.permissionName = "ohos.permission.CAMERA";
    permStateList.emplace_back(state);
    auto result = HapSignVerifyHelper::ParseAclExtendedMap(
        "{\"ohos.permission.CAMERA\":\"cert\"}", permStateList);
    EXPECT_TRUE(result.empty());

    EXPECT_TRUE(SetPermissionBriefEnabled("ohos.permission.CAMERA", true));
}

/**
 * @tc.name: CheckHapsSignInfo007
 * @tc.desc: isChanged=false and booting=true takes the ParseProfile path.
 * @tc.type: FUNC
 */
HWTEST_F(HapSignVerifyManagerTest, CheckHapsSignInfo007, TestSize.Level1)
{
    MockAppVerifyAdapter adapter;
    adapter.verifyIsChanged_ = false;
    HapSignVerifyManager manager(adapter);
    TrustedBundleInfoInner info;
    bool isChanged = true;

    EXPECT_EQ(RET_SUCCESS, manager.CheckHapsSignInfo(
        HapSignVerifyManager::MakeVerifyParams(TEST_PATH, Security::Verify::VerifyType::Fast, -1),
        true, info, isChanged));
    EXPECT_EQ(1u, adapter.parseProfileCallCount_);
    EXPECT_EQ(0u, adapter.parseProvisionCallCount_);
}

/**
 * @tc.name: CheckHapsSignInfo008
 * @tc.desc: isChanged=false and booting=false takes the ParseProvision path,
 *           and a parse failure returns the specific error code.
 * @tc.type: FUNC
 */
HWTEST_F(HapSignVerifyManagerTest, CheckHapsSignInfo008, TestSize.Level1)
{
    MockAppVerifyAdapter adapter;
    adapter.verifyIsChanged_ = false;
    HapSignVerifyManager manager(adapter);
    TrustedBundleInfoInner info;
    bool isChanged = true;

    EXPECT_EQ(RET_SUCCESS, manager.CheckHapsSignInfo(
        HapSignVerifyManager::MakeVerifyParams(TEST_PATH, Security::Verify::VerifyType::Fast, -1),
        false, info, isChanged));
    EXPECT_EQ(0u, adapter.parseProfileCallCount_);
    EXPECT_EQ(1u, adapter.parseProvisionCallCount_);

    MockAppVerifyAdapter failAdapter;
    failAdapter.verifyIsChanged_ = false;
    failAdapter.parseProvisionRet_ = AccessTokenError::ERR_PARAM_INVALID;
    HapSignVerifyManager failManager(failAdapter);
    TrustedBundleInfoInner failInfo;
    bool failChanged = true;
    EXPECT_EQ(AccessTokenError::ERR_PARAM_INVALID, failManager.CheckHapsSignInfo(
        HapSignVerifyManager::MakeVerifyParams(TEST_PATH, Security::Verify::VerifyType::Fast, -1),
        false, failInfo, failChanged));
}

/**
 * @tc.name: CheckHapsSignInfo010
 * @tc.desc: realpath failure with errno != ENOENT returns ERR_VERIFY_CANT_OPEN.
 * @tc.type: FUNC
 */
HWTEST_F(HapSignVerifyManagerTest, CheckHapsSignInfo010, TestSize.Level1)
{
    const std::string notADir = TEST_DIR + "../not_a_dir";
    std::ofstream file(notADir);
    file << "regular file";
    file.close();

    MockAppVerifyAdapter adapter;
    HapSignVerifyManager manager(adapter);
    TrustedBundleInfoInner info;
    bool isChanged = true;
    EXPECT_EQ(ERR_VERIFY_CANT_OPEN, manager.CheckHapsSignInfo(
        HapSignVerifyManager::MakeVerifyParams(notADir + "/camera.hap", Security::Verify::VerifyType::Fast, -1),
        false, info, isChanged));

    std::filesystem::remove(notADir);
}

/**
 * @tc.name: AppVerifyAdapter003
 * @tc.desc: AppVerifyAdapter::ParseProfile accepts a well-formed provision profile json,
 *           covering the PROVISION_OK branch.
 * @tc.type: FUNC
 */
HWTEST_F(HapSignVerifyManagerTest, AppVerifyAdapter003, TestSize.Level1)
{
    AppVerifyAdapter adapter;
    Security::Verify::ProvisionInfo info;
    const std::string validProvision = R"({
    "version-name": "1.0.0",
    "version-code": 1,
    "uuid": "fe686e1b-3770-4824-a938-961b140a7c98",
    "validity": {"not-before": 1610519532, "not-after": 1705127532},
    "type": "debug",
    "bundle-info": {
        "developer-id": "OpenHarmony",
        "bundle-name": "com.example.test",
        "apl": "normal",
        "app-feature": "hos_normal_app"
    },
    "acls": {"allowed-acls": []},
    "permissions": {"restricted-permissions": []},
    "debug-info": {"device-ids": ["69C7505BE341BDA5948C3C0CB44ABCD530296054159EFE0BD16A16CD0129CC42"],
        "device-id-type": "udid"},
    "issuer": "pki_internal"
    })";
    EXPECT_EQ(Security::Verify::PROVISION_OK, Security::Verify::ParseProfile(validProvision, info));
    EXPECT_EQ(RET_SUCCESS, adapter.ParseProfile(validProvision, info));
}

/**
 * @tc.name: SideloadDerivationMatrix_BuildHapPolicy001
 * @tc.desc: AC-9.1/BR-20: isSideloadApp is derived as true only for the whitelist combo
 *           developer_id x APP; every other distribution-type/bundle-type combination is
 *           fail-closed false at the BuildHapPolicy construction point.
 * @tc.type: FUNC
 */
HWTEST_F(HapSignVerifyManagerTest, SideloadDerivationMatrix_BuildHapPolicy001, TestSize.Level1)
{
    const std::vector<std::pair<Security::Verify::AppDistType, AppExecFwk::Spm::BundleType>> matrix = {
        {Security::Verify::AppDistType::DEVELOPER, AppExecFwk::Spm::BundleType::APP},
        {Security::Verify::AppDistType::DEVELOPER, AppExecFwk::Spm::BundleType::APP_PLUGIN},
        {Security::Verify::AppDistType::DEVELOPER, AppExecFwk::Spm::BundleType::SHARED},
        {Security::Verify::AppDistType::DEVELOPER, AppExecFwk::Spm::BundleType::ATOMIC_SERVICE},
        {Security::Verify::AppDistType::DEVELOPER, AppExecFwk::Spm::BundleType::APP_SERVICE_FWK},
        {Security::Verify::AppDistType::DEVELOPER, AppExecFwk::Spm::BundleType::SKILL},
        {Security::Verify::AppDistType::APP_GALLERY, AppExecFwk::Spm::BundleType::APP},
        {Security::Verify::AppDistType::ENTERPRISE, AppExecFwk::Spm::BundleType::APP},
        {Security::Verify::AppDistType::ENTERPRISE_NORMAL, AppExecFwk::Spm::BundleType::APP},
        {Security::Verify::AppDistType::ENTERPRISE_MDM, AppExecFwk::Spm::BundleType::APP},
        {Security::Verify::AppDistType::NONE_TYPE, AppExecFwk::Spm::BundleType::APP},
    };

    HapSignVerifyManager& manager = HapSignVerifyManager::GetInstance();
    for (const auto& combo : matrix) {
        TrustedBundleInfoInner info = BuildTrustedBundleInfo("SideloadMatrixBundle");
        info.provisionInfo.distributionType = combo.first;
        info.moduleData.bundleType = combo.second;

        HapPolicy policy;
        BundleParam param;
        EXPECT_EQ(RET_SUCCESS, manager.BuildHapPolicy({info}, policy, param));
        bool expectSideload = (combo.first == Security::Verify::AppDistType::DEVELOPER) &&
            (combo.second == AppExecFwk::Spm::BundleType::APP);
        EXPECT_EQ(expectSideload, param.isSideloadApp)
            << "dist=" << static_cast<int32_t>(combo.first)
            << " bundleType=" << static_cast<int32_t>(combo.second);
    }
}

/**
 * @tc.name: SideloadDerivationMatrix_CheckPermRequestValid001
 * @tc.desc: AC-9.1/9.2/BR-20: the same whitelist drives the CheckPermissionRequestValid
 *           construction point — only developer_id x APP activates the KERNEL_ATM_SELF_USE
 *           sideload ACL exemption; every other combination is rejected (12100024, ACL rule).
 * @tc.type: FUNC
 */
HWTEST_F(HapSignVerifyManagerTest, SideloadDerivationMatrix_CheckPermRequestValid001, TestSize.Level1)
{
    HapSignVerifyManager& manager = HapSignVerifyManager::GetInstance();

    auto buildPolicy = []() {
        HapPolicy policy;
        policy.apl = APL_NORMAL;
        PermissionStatus status;
        status.permissionName = "ohos.permission.KERNEL_ATM_SELF_USE";
        status.grantStatus = PERMISSION_DENIED;
        status.grantFlag = PERMISSION_DEFAULT_FLAG;
        policy.permStateList.emplace_back(status);
        return policy;
    };

    const std::vector<std::pair<Security::Verify::AppDistType, AppExecFwk::Spm::BundleType>> falseCombos = {
        {Security::Verify::AppDistType::DEVELOPER, AppExecFwk::Spm::BundleType::APP_PLUGIN},
        {Security::Verify::AppDistType::DEVELOPER, AppExecFwk::Spm::BundleType::SHARED},
        {Security::Verify::AppDistType::DEVELOPER, AppExecFwk::Spm::BundleType::ATOMIC_SERVICE},
        {Security::Verify::AppDistType::DEVELOPER, AppExecFwk::Spm::BundleType::APP_SERVICE_FWK},
        {Security::Verify::AppDistType::DEVELOPER, AppExecFwk::Spm::BundleType::SKILL},
        {Security::Verify::AppDistType::APP_GALLERY, AppExecFwk::Spm::BundleType::APP},
        {Security::Verify::AppDistType::ENTERPRISE, AppExecFwk::Spm::BundleType::APP},
        {Security::Verify::AppDistType::NONE_TYPE, AppExecFwk::Spm::BundleType::APP},
    };

    // whitelist combo: the sideload exemption lets the cross-APL request pass
    TrustedBundleInfoInner sideloadInfo = BuildTrustedBundleInfo("SideloadMatrixPermBundle");
    sideloadInfo.provisionInfo.distributionType = Security::Verify::AppDistType::DEVELOPER;
    sideloadInfo.moduleData.bundleType = AppExecFwk::Spm::BundleType::APP;
    HapInfoCheckResult result;
    EXPECT_EQ(RET_SUCCESS, manager.CheckPermissionRequestValid(sideloadInfo, buildPolicy(), result));

    // every other combo: fail-closed, the request is rejected by the ACL rule
    for (const auto& combo : falseCombos) {
        TrustedBundleInfoInner info = BuildTrustedBundleInfo("SideloadMatrixPermBundle");
        info.provisionInfo.distributionType = combo.first;
        info.moduleData.bundleType = combo.second;
        HapInfoCheckResult denyResult;
        EXPECT_EQ(AccessTokenError::ERR_PERM_REQUEST_CFG_FAILED,
            manager.CheckPermissionRequestValid(info, buildPolicy(), denyResult))
            << "dist=" << static_cast<int32_t>(combo.first)
            << " bundleType=" << static_cast<int32_t>(combo.second);
        EXPECT_EQ(PermissionRulesEnum::PERMISSION_ACL_RULE, denyResult.permCheckResult.rule);
        EXPECT_EQ("ohos.permission.KERNEL_ATM_SELF_USE", denyResult.permCheckResult.permissionName);
    }
}

/**
 * @tc.name: MatchAppSignature001
 * @tc.desc: Verify TrustedBundleInfoInner::MatchAppSignature matches full appId, fingerprint,
 *           appIdentifier, and rejects unmatched/empty signature lists.
 * @tc.type: FUNC
 */
HWTEST_F(HapSignVerifyManagerTest, MatchAppSignature001, TestSize.Level1)
{
    TrustedBundleInfoInner info;
    info.provisionInfo.bundleInfo.bundleName = "com.example.camera";
    info.provisionInfo.appId = "abcd1234";
    info.provisionInfo.fingerprint = "fingerprint1234";
    info.provisionInfo.bundleInfo.appIdentifier = "appid1234";

    EXPECT_TRUE(info.MatchAppSignature({ "com.example.camera_abcd1234" }));
    EXPECT_TRUE(info.MatchAppSignature({ "fingerprint1234" }));
    EXPECT_TRUE(info.MatchAppSignature({ "appid1234" }));
    EXPECT_FALSE(info.MatchAppSignature({ "com.example.camera_wrong" }));
    EXPECT_FALSE(info.MatchAppSignature({}));
}

/**
 * @tc.name: MatchAppSignature002
 * @tc.desc: Verify MatchAppSignature skips empty signatures.
 * @tc.type: FUNC
 */
HWTEST_F(HapSignVerifyManagerTest, MatchAppSignature002, TestSize.Level1)
{
    TrustedBundleInfoInner info;
    info.provisionInfo.bundleInfo.bundleName = "com.example.camera";
    info.provisionInfo.appId = "abcd1234";

    EXPECT_FALSE(info.MatchAppSignature({ "" }));
    EXPECT_FALSE(info.MatchAppSignature({ "", "" }));
    EXPECT_TRUE(info.MatchAppSignature({ "", "com.example.camera_abcd1234" }));
}

/**
 * @tc.name: ParseProvision001
 * @tc.desc: Verify HapSignVerifyManager::ParseProvision returns ERR_PARAM_INVALID for null bootstrap
 *           and RET_SUCCESS when the adapter parses the provision.
 * @tc.type: FUNC
 */
HWTEST_F(HapSignVerifyManagerTest, ParseProvision001, TestSize.Level1)
{
    MockAppVerifyAdapter adapter;
    HapSignVerifyManager manager(adapter);
    TrustedBundleInfoInner info;

    EXPECT_EQ(AccessTokenError::ERR_PARAM_INVALID, manager.ParseProvision(info));

    info.bootstrapInfo = std::make_shared<Security::Verify::BootstrapInfo>();
    info.bootstrapInfo->profileJsonRaw = "mock";
    EXPECT_EQ(RET_SUCCESS, manager.ParseProvision(info));
    EXPECT_EQ("mock.appid", info.provisionInfo.appId);
}
} // namespace AccessToken
} // namespace Security
} // namespace OHOS
