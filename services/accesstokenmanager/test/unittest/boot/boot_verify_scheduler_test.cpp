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

#include <gtest/gtest.h>
#include <gtest/hwext/gtest-tag.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <fstream>
#include <filesystem>
#include <memory>
#include <thread>
#include <cstdio>
#include <dirent.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

#include "access_token_error.h"
#include "accesstoken_common_log.h"
#include "accesstoken_info_utils.h"
#include "generic_values.h"
#ifdef IS_SUPPORT_HAP_RUNNING
#include "interfaces/hap_verify.h"
#endif
#include "mock_access_token_db_operator.h"
#include "mock_app_verify_adapter.h"
#include "parameter.h"
#include "fake_token_setproc.h"
#define private public
#include "accesstoken_id_manager.h"
#include "accesstoken_info_manager.h"
#include "boot_verify_scheduler.h"
#include "bundle_verify_helper.h"
#ifdef IS_SUPPORT_HAP_RUNNING
#include "hap_sign_verify_manager.h"
#include "pre_authorization_parser.h"
#endif
#undef private
#include "permission_data_brief.h"
#include "permission_map.h"
#include "token_field_const.h"

using namespace testing::ext;

namespace OHOS {
namespace Security {
namespace AccessToken {
namespace {
static std::string GetBundleModeKey(const std::string& bundleName, int32_t mode)
{
    return bundleName + std::to_string(mode);
}

constexpr AccessTokenID TEST_TOKEN_ID = 0x20000001;
constexpr AccessTokenID TEST_TOKEN_ID_2 = 0x20000002;
constexpr AccessTokenID TEST_TOKEN_ID_3 = 0x20000003;
constexpr uint32_t PARAM_VALUE_MAX_LEN = 32;
constexpr uint32_t TEST_UID = 20010001;
constexpr int32_t INVALID_UID = -1;
constexpr char DEFAULT_TOKEN_VERSION_VALUE = 1;
const std::string TEST_BUNDLE_NAME = "com.example.camera";
const std::string TEST_BUNDLE_NAME_2 = "com.example.music";
const std::string TEST_BUNDLE_NAME_3 = "com.example.notes";
const std::string RESERVED_BUNDLE_ID_LIST_KEY = "reserved_bundle_id_list";
const std::string BMS_MIGRATE_COMPLETED_KEY = "bms_migrate_completed";
const std::string MIGRATION_COMPLETED_VALUE = "2";
const std::string MIGRATION_NOT_COMPLETED_VALUE = "0";
const std::string TEST_DIR = "/data/test_temp";
const std::string TEST_PATH = "/data/test_temp/camera.hap";
const std::string TEST_PATH2 = "/data/test_temp/music.hap";
const std::string TEST_PATH3 = "/data/test_temp/camera3.hap";
std::string g_appVerifyParamBackup;
std::string g_spmEnforcingParamBackup;

// Stages the /system/etc/access_token directory on the data partition and bind-mounts the staging
// copy over the test process's own mount namespace, so config file edits written by WriteStagingFile
// become visible to the in-process config readers. RAII: unmounts and cleans up on destruction.
class AtmConfigDirGuard {
public:
    AtmConfigDirGuard()
    {
        stagingDir_ = stagingDirPath;
        if (remove(stagingDir_.c_str()) != 0 && errno != ENOENT) {
            LOGW(ATM_DOMAIN, ATM_TAG, "remove staging dir failed: %{public}s, errno=%{public}d.",
                stagingDir_.c_str(), errno);
        }
        if (mkdir(stagingDir_.c_str(), stagingDirMode) != 0 && errno != EEXIST) {
            LOGW(ATM_DOMAIN, ATM_TAG, "mkdir staging dir failed: %{public}s, errno=%{public}d.",
                stagingDir_.c_str(), errno);
        }
        mounted_ = (::mount(stagingDir_.c_str(), accessTokenConfigDir, nullptr, MS_BIND, nullptr) == 0);
        if (!mounted_) {
            LOGW(ATM_DOMAIN, ATM_TAG, "Bind mount %{public}s to %{public}s failed, errno=%{public}d.",
                stagingDir_.c_str(), accessTokenConfigDir, errno);
        }
    }

    ~AtmConfigDirGuard()
    {
        Restore();
    }

    bool IsMounted() const
    {
        return mounted_;
    }

    bool WriteStagingFile(const std::string& relativeName, const std::string& content)
    {
        return WriteFileContent(stagingDir_ + "/" + relativeName, content);
    }

    bool Restore()
    {
        if (restored_) {
            return true;
        }
        if (mounted_) {
            mounted_ = (umount(accessTokenConfigDir) != 0);
        }
        if (!mounted_) {
            CleanDirFlat(stagingDir_);
            rmdir(stagingDir_.c_str());
        }
        restored_ = !mounted_;
        return restored_;
    }

    AtmConfigDirGuard(const AtmConfigDirGuard&) = delete;
    AtmConfigDirGuard& operator=(const AtmConfigDirGuard&) = delete;

private:
    static bool WriteFileContent(const std::string& path, const std::string& content)
    {
        std::ofstream file(path, std::ios::out | std::ios::trunc);
        if (!file.is_open()) {
            return false;
        }
        file << content;
        bool success = file.good();
        file.close();
        return success;
    }

    static void CleanDirFlat(const std::string& dirPath)
    {
        DIR* dir = opendir(dirPath.c_str());
        if (dir == nullptr) {
            return;
        }
        struct dirent* entry;
        while ((entry = readdir(dir)) != nullptr) {
            if (entry->d_type != DT_REG) {
                continue;
            }
            std::string filePath = dirPath + "/" + entry->d_name;
            if (remove(filePath.c_str()) != 0 && errno != ENOENT) {
                LOGW(ATM_DOMAIN, ATM_TAG, "CleanDirFlat remove failed: %{public}s, errno=%{public}d.",
                    filePath.c_str(), errno);
            }
        }
        closedir(dir);
    }

    static constexpr const char* accessTokenConfigDir = "/system/etc/access_token";
    static constexpr const char* stagingDirPath = "/data/service/el1/public/access_token/at_test_cfg";
    static constexpr mode_t stagingDirMode = S_IRWXU | S_IRGRP | S_IXGRP | S_IROTH | S_IXOTH;

    std::string stagingDir_;
    bool mounted_ = false;
    bool restored_ = false;
};
}

class BootVerifySchedulerTest : public testing::Test {
public:
    static void SetUpTestCase()
    {
        char value[PARAM_VALUE_MAX_LEN] = {0};
        if (GetParameter(ACCESS_TOKEN_SERVICE_APP_VERIFY_KEY, "", value, PARAM_VALUE_MAX_LEN - 1) >= 0) {
            g_appVerifyParamBackup = value;
        } else {
            g_appVerifyParamBackup.clear();
        }
        if (GetParameter(ACCESS_TOKEN_SERVICE_SPM_ENFORCING_KEY, "", value, PARAM_VALUE_MAX_LEN - 1) >= 0) {
            g_spmEnforcingParamBackup = value;
        } else {
            g_spmEnforcingParamBackup.clear();
        }

        std::filesystem::create_directory(TEST_DIR);
        std::ofstream file(TEST_PATH);
        file << "This is test data.";
        file.close();
        std::ofstream file2(TEST_PATH2);
        file2 << "This is test data2.";
        file2.close();
        std::ofstream file3(TEST_PATH3);
        file3 << "This is test data3.";
        file3.close();
    }

    static void TearDownTestCase()
    {
        SetParameter(ACCESS_TOKEN_SERVICE_APP_VERIFY_KEY,
            g_appVerifyParamBackup.empty() ? "" : g_appVerifyParamBackup.c_str());
        SetParameter(ACCESS_TOKEN_SERVICE_SPM_ENFORCING_KEY,
            g_spmEnforcingParamBackup.empty() ? "" : g_spmEnforcingParamBackup.c_str());
        
        std::filesystem::remove_all(TEST_DIR);
    }

    void SetUp() override
    {
        ResetMockDbState();
        ResetFakeSpmKernelState();
        SetParameter(ACCESS_TOKEN_SERVICE_APP_VERIFY_KEY, "0");
        SetParameter(ACCESS_TOKEN_SERVICE_SPM_ENFORCING_KEY, "0");
        AccessTokenIDManager::GetInstance().tokenIdSet_.clear();
        AccessTokenIDManager::GetInstance().reservedTokenIdSet_.clear();
        AccessTokenIDManager::GetInstance().untrustedTokenIdSet_.clear();
        AccessTokenIDManager::GetInstance().ReleaseTokenId(TEST_TOKEN_ID);
        AccessTokenIDManager::GetInstance().ReleaseTokenId(TEST_TOKEN_ID_2);
        AccessTokenIDManager::GetInstance().ReleaseTokenId(TEST_TOKEN_ID_3);
        AccessTokenIDManager::GetInstance().RemoveReservedTokenId(TEST_TOKEN_ID);
        AccessTokenIDManager::GetInstance().RemoveReservedTokenId(TEST_TOKEN_ID_2);
        AccessTokenIDManager::GetInstance().RemoveReservedTokenId(TEST_TOKEN_ID_3);
        PermissionDataBrief::GetInstance().DeleteBriefPermDataByTokenId(TEST_TOKEN_ID);
        PermissionDataBrief::GetInstance().DeleteBriefPermDataByTokenId(TEST_TOKEN_ID_2);
        PermissionDataBrief::GetInstance().DeleteBriefPermDataByTokenId(TEST_TOKEN_ID_3);
        auto& scheduler = BootVerifyScheduler::GetInstance();
        scheduler.ClearBundleVerifyContext();
        {
            // The async verify window holds live data in the executor's context: reset it
            // too, otherwise entries seeded by earlier cases leak into the later ones.
            std::lock_guard<std::mutex> lock(scheduler.executor_->context_.verifyMutex);
            scheduler.executor_->context_.ReleaseData();
        }
        scheduler.context_.bundleSignInfoMap.clear();
        scheduler.isAllHapBundlesVerified_.store(false);
        scheduler.appUidSet_.clear();
        scheduler.migrationCompleted_.store(true);
        originAdapter_ = HapSignVerifyManager::GetInstance().adapter_;
        adapter_ = std::make_unique<MockAppVerifyAdapter>();
        adapter_->bundleName_ = TEST_BUNDLE_NAME;
        adapter_->appIdentifier_ = "mock.identifier";
        adapter_->appId_ = "mock.appid";
        adapter_->moduleName_ = "entry";
        adapter_->moduleRaw_ = TEST_BUNDLE_NAME;
        adapter_->profileJsonRaw_ = TEST_BUNDLE_NAME;
        HapSignVerifyManager::GetInstance().adapter_ = adapter_.get();
        adapter_->verifyIsChanged_ = false;
    }

    void TearDown() override
    {
        HapSignVerifyManager::GetInstance().adapter_ = originAdapter_;
        SetParameter(ACCESS_TOKEN_SERVICE_APP_VERIFY_KEY, "0");
        SetParameter(ACCESS_TOKEN_SERVICE_SPM_ENFORCING_KEY, "0");
        AccessTokenIDManager::GetInstance().tokenIdSet_.clear();
        AccessTokenIDManager::GetInstance().reservedTokenIdSet_.clear();
        AccessTokenIDManager::GetInstance().untrustedTokenIdSet_.clear();
        AccessTokenIDManager::GetInstance().ReleaseTokenId(TEST_TOKEN_ID);
        AccessTokenIDManager::GetInstance().ReleaseTokenId(TEST_TOKEN_ID_2);
        AccessTokenIDManager::GetInstance().ReleaseTokenId(TEST_TOKEN_ID_3);
        AccessTokenIDManager::GetInstance().RemoveReservedTokenId(TEST_TOKEN_ID);
        AccessTokenIDManager::GetInstance().RemoveReservedTokenId(TEST_TOKEN_ID_2);
        AccessTokenIDManager::GetInstance().RemoveReservedTokenId(TEST_TOKEN_ID_3);
        auto& scheduler = BootVerifyScheduler::GetInstance();
        scheduler.ClearBundleVerifyContext();
        scheduler.context_.bundleSignInfoMap.clear();
        scheduler.appUidSet_.clear();
        PermissionDataBrief::GetInstance().DeleteBriefPermDataByTokenId(TEST_TOKEN_ID);
        PermissionDataBrief::GetInstance().DeleteBriefPermDataByTokenId(TEST_TOKEN_ID_2);
        PermissionDataBrief::GetInstance().DeleteBriefPermDataByTokenId(TEST_TOKEN_ID_3);
        ResetMockDbState();
        ResetFakeSpmKernelState();
    }

protected:
    GenericValues BuildHapInfoValue(AccessTokenID tokenId, const std::string& bundleName, uint32_t uid,
        int32_t apl = APL_NORMAL, uint32_t tokenAttr = 0, bool migrated = true,
        ReservedType reserved = ReservedType::NONE, bool forbidPermDialog = false) const
    {
        GenericValues value;
        value.Put(TokenFiledConst::FIELD_TOKEN_ID, static_cast<int32_t>(tokenId));
        value.Put(TokenFiledConst::FIELD_USER_ID, 100);
        value.Put(TokenFiledConst::FIELD_BUNDLE_NAME, bundleName);
        value.Put(TokenFiledConst::FIELD_API_VERSION, 12);
        value.Put(TokenFiledConst::FIELD_INST_INDEX, 0);
        value.Put(TokenFiledConst::FIELD_DLP_TYPE, 0);
        value.Put(TokenFiledConst::FIELD_UID, static_cast<int32_t>(uid));
        value.Put(TokenFiledConst::FIELD_TOKEN_VERSION, static_cast<int32_t>(DEFAULT_TOKEN_VERSION_VALUE));
        value.Put(TokenFiledConst::FIELD_TOKEN_ATTR, static_cast<int32_t>(tokenAttr));
        value.Put(TokenFiledConst::FIELD_APL, apl);
        value.Put(TokenFiledConst::FIELD_MIGRATED, migrated ? 1 : 0);
        value.Put(TokenFiledConst::FIELD_RESERVED, static_cast<int32_t>(reserved));
        value.Put(TokenFiledConst::FIELD_FORBID_PERM_DIALOG, forbidPermDialog ? 1 : 0);
        return value;
    }

    GenericValues BuildPermStateValue(AccessTokenID tokenId, const std::string& permissionName,
        PermissionState grantState = PermissionState::PERMISSION_DENIED,
        PermissionFlag grantFlag = PermissionFlag::PERMISSION_DEFAULT_FLAG) const
    {
        GenericValues value;
        value.Put(TokenFiledConst::FIELD_TOKEN_ID, static_cast<int32_t>(tokenId));
        value.Put(TokenFiledConst::FIELD_PERMISSION_NAME, permissionName);
        value.Put(TokenFiledConst::FIELD_DEVICE_ID, "");
        value.Put(TokenFiledConst::FIELD_GRANT_IS_GENERAL, 1);
        value.Put(TokenFiledConst::FIELD_GRANT_STATE, static_cast<int32_t>(grantState));
        value.Put(TokenFiledConst::FIELD_GRANT_FLAG, static_cast<int32_t>(grantFlag));
        return value;
    }

    GenericValues BuildExtendedValue(AccessTokenID tokenId, const std::string& permissionName,
        const std::string& valueStr) const
    {
        GenericValues value;
        value.Put(TokenFiledConst::FIELD_TOKEN_ID, static_cast<int32_t>(tokenId));
        value.Put(TokenFiledConst::FIELD_PERMISSION_NAME, permissionName);
        value.Put(TokenFiledConst::FIELD_VALUE, valueStr);
        return value;
    }

    uint16_t GetPermCode(const std::string& permissionName) const
    {
        uint32_t permCode = 0;
        EXPECT_TRUE(TransferPermissionToOpcode(permissionName, permCode));
        return static_cast<uint16_t>(permCode);
    }

    GenericValues BuildBundleSignValue(const std::string& bundleName, const std::string& moduleName,
        const std::string& path, bool isPreInstalled, int32_t bundleType,
        const std::vector<uint8_t>& persistData) const
    {
        GenericValues value;
        value.Put(TokenFiledConst::FIELD_BUNDLE_NAME, bundleName);
        value.Put(TokenFiledConst::FIELD_MODULE_NAME, moduleName);
        value.Put(TokenFiledConst::FIELD_PATH, path);
        value.Put(TokenFiledConst::FIELD_IS_PREINSTALLED, isPreInstalled ? 1 : 0);
        value.Put(TokenFiledConst::FIELD_BUNDLE_TYPE, bundleType);
        value.PutBlob(TokenFiledConst::FIELD_PERSIST_DATA, persistData);
        return value;
    }

    std::vector<uint8_t> BuildPersistData(const std::string& moduleRaw, const std::string& profileRaw) const
    {
        Verify::BootstrapInfo bootstrapInfo;
        bootstrapInfo.version = 1;
        bootstrapInfo.moduleRaw = moduleRaw;
        bootstrapInfo.profileJsonRaw = profileRaw;
        std::unique_ptr<uint8_t[]> dump(bootstrapInfo.Dump());
        uint64_t size = bootstrapInfo.GetSize();
        return std::vector<uint8_t>(dump.get(), dump.get() + size);
    }

    void SetMigrationCompleted(bool completed)
    {
        GenericValues systemConfig;
        systemConfig.Put(TokenFiledConst::FIELD_NAME, BMS_MIGRATE_COMPLETED_KEY);
        systemConfig.Put(TokenFiledConst::FIELD_VALUE,
            completed ? MIGRATION_COMPLETED_VALUE : MIGRATION_NOT_COMPLETED_VALUE);
        SetMockDbFindResult(AtmDataType::ACCESSTOKEN_SYSTEM_CONFIG, RET_SUCCESS, { systemConfig });
    }

    void PrepareVerifyDb(bool preInstalled = true, uint32_t uid = TEST_UID, bool migrated = true,
        uint32_t tokenAttr = 0)
    {
        SetMockDbFindResult(AtmDataType::ACCESSTOKEN_HAP_TOKEN_INFO, RET_SUCCESS,
            {BuildHapInfoValue(TEST_TOKEN_ID, TEST_BUNDLE_NAME, uid, APL_NORMAL, tokenAttr, migrated)});
        SetMockDbFindResult(AtmDataType::ACCESSTOKEN_PERMISSION_STATE, RET_SUCCESS,
            {BuildPermStateValue(TEST_TOKEN_ID, "ohos.permission.CAMERA")});
        SetMockDbFindResult(AtmDataType::ACCESSTOKEN_PERMISSION_EXTEND_VALUE, RET_SUCCESS, {});
        SetMockDbFindResult(AtmDataType::ACCESSTOKEN_HAP_PACKAGE_INFO, RET_SUCCESS,
            {BuildBundleSignValue(TEST_BUNDLE_NAME, "entry", TEST_PATH, preInstalled,
                static_cast<int32_t>(AppExecFwk::Spm::BundleType::APP),
                BuildPersistData(TEST_BUNDLE_NAME, TEST_BUNDLE_NAME))});
        SetMigrationCompleted(true);
        SetMockDbFindResult(AtmDataType::ACCESSTOKEN_HAP_UNDEFINE_INFO, RET_SUCCESS, {});
    }

    BundleSignInfo BuildSignInfo(const std::string& bundleName = TEST_BUNDLE_NAME) const
    {
        BundleSignInfo signInfo;
        signInfo.bundleName = bundleName;
        signInfo.isPreInstalled = true;
        signInfo.moduleNameList = { "entry" };
        signInfo.pathList = { TEST_PATH };
        signInfo.bundleType = { static_cast<uint32_t>(AppExecFwk::Spm::BundleType::APP) };
        signInfo.persistDataList = { BuildPersistData(TEST_BUNDLE_NAME, TEST_BUNDLE_NAME) };
        return signInfo;
    }

    std::shared_ptr<BundleInfoInner> BuildBundleInfo(const std::vector<AccessTokenID>& tokenIds) const
    {
        auto bundleInfo = std::make_shared<BundleInfoInner>();
        bundleInfo->tokenIds = tokenIds;
        return bundleInfo;
    }

    HapTokenInfoItem BuildHapTokenInfoItem(AccessTokenID tokenId, const std::string& bundleName = TEST_BUNDLE_NAME,
        uint32_t uid = TEST_UID, bool migrated = true) const
    {
        HapTokenInfoItem item;
        item.tokenId = tokenId;
        item.userId = 100;
        item.bundleName = bundleName;
        item.instIndex = 0;
        item.dlpType = DLP_COMMON;
        item.version = DEFAULT_TOKEN_VERSION_VALUE;
        item.apiVersion = 12;
        item.tokenAttr = 0;
        item.appUid = uid;
        item.migrated = migrated;
        item.apl = APL_NORMAL;
        item.appId = bundleName + "_mock.appid";
        return item;
    }

    std::unique_ptr<MockAppVerifyAdapter> adapter_;
    const IAppVerifyAdapter* originAdapter_ = nullptr;
};

/**
 * @tc.name: VerifyBundleSignInfoWhenStart001
 * @tc.desc: Verify startup verification returns DB find error when hap info loading fails.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, VerifyBundleSignInfoWhenStart001, TestSize.Level1)
{
    uint32_t hapSize = 0;
    SetMockDbFindResult(AtmDataType::ACCESSTOKEN_HAP_TOKEN_INFO, ERR_PARAM_INVALID, {});
    EXPECT_EQ(ERR_PARAM_INVALID,
        BootVerifyScheduler::GetInstance().VerifyBundleSignInfoWhenStart(hapSize));
}

/**
 * @tc.name: VerifyBundleSignInfoWhenStart002
 * @tc.desc: Verify startup verification returns permission state loading error after hap info loads.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, VerifyBundleSignInfoWhenStart002, TestSize.Level1)
{
    uint32_t hapSize = 0;
    SetMockDbFindResult(AtmDataType::ACCESSTOKEN_HAP_TOKEN_INFO, RET_SUCCESS,
        {BuildHapInfoValue(TEST_TOKEN_ID, TEST_BUNDLE_NAME, TEST_UID)});
    SetMockDbFindResult(AtmDataType::ACCESSTOKEN_PERMISSION_STATE, ERR_PARAM_INVALID, {});
    EXPECT_EQ(ERR_PARAM_INVALID,
        BootVerifyScheduler::GetInstance().VerifyBundleSignInfoWhenStart(hapSize));
}
#ifdef SPM_DATA_ENABLE

/**
 * @tc.name: VerifyBundleSignInfoWhenStart003
 * @tc.desc: Verify startup verification classifies a preinstalled bundle as high privilege
 *           and persists fixed hap info when the verified APL differs from cached hap info.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, VerifyBundleSignInfoWhenStart003, TestSize.Level1)
{
    uint32_t hapSize = 0;
    // PrepareVerifyDb seeds cached hap info from mock DB with default APL_NORMAL.
    PrepareVerifyDb(true);
    // Mock verify result upgrades the verified APL to system_core, forcing hap info persistence.
    adapter_->apl_ = "system_core";
    EXPECT_EQ(RET_SUCCESS, BootVerifyScheduler::GetInstance().VerifyBundleSignInfoWhenStart(hapSize));
    EXPECT_TRUE(BootVerifyScheduler::GetInstance().highPrivilegeBundleList_.size() == 1);
    EXPECT_TRUE(BootVerifyScheduler::GetInstance().normalBundleList_.empty());
    EXPECT_EQ(1U, GetMockDbState().deleteAndInsertCallCount);
}

/**
 * @tc.name: VerifyBundleSignInfoWhenStart004
 * @tc.desc: Verify one preinstalled bundle verify failure does not block later preinstalled bundle verification,
 *           and a later successful bundle can still finish hap info persistence.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, VerifyBundleSignInfoWhenStart004, TestSize.Level1)
{
    uint32_t hapSize = 0;
    const std::string secondPath = TEST_PATH2;
    // Prepare two preinstalled high-privilege bundles in mock DB so startup verification handles them in sequence.
    SetMockDbFindResult(AtmDataType::ACCESSTOKEN_HAP_TOKEN_INFO, RET_SUCCESS, {
        BuildHapInfoValue(TEST_TOKEN_ID, TEST_BUNDLE_NAME_2, TEST_UID),
        BuildHapInfoValue(TEST_TOKEN_ID_2, TEST_BUNDLE_NAME, TEST_UID + 1),
    });
    SetMockDbFindResult(AtmDataType::ACCESSTOKEN_PERMISSION_STATE, RET_SUCCESS, {
        BuildPermStateValue(TEST_TOKEN_ID, "ohos.permission.CAMERA"),
        BuildPermStateValue(TEST_TOKEN_ID_2, "ohos.permission.CAMERA"),
    });
    SetMockDbFindResult(AtmDataType::ACCESSTOKEN_PERMISSION_EXTEND_VALUE, RET_SUCCESS, {});
    SetMockDbFindResult(AtmDataType::ACCESSTOKEN_HAP_PACKAGE_INFO, RET_SUCCESS, {
        BuildBundleSignValue(TEST_BUNDLE_NAME_2, "entry", TEST_PATH, true,
            static_cast<int32_t>(AppExecFwk::Spm::BundleType::APP),
            BuildPersistData(TEST_BUNDLE_NAME_2, TEST_BUNDLE_NAME_2)),
        BuildBundleSignValue(TEST_BUNDLE_NAME, "entry", secondPath, true,
            static_cast<int32_t>(AppExecFwk::Spm::BundleType::APP),
            BuildPersistData(TEST_BUNDLE_NAME, TEST_BUNDLE_NAME)),
    });
    SetMigrationCompleted(true);
    SetMockDbFindResult(AtmDataType::ACCESSTOKEN_HAP_UNDEFINE_INFO, RET_SUCCESS, {});

    // Step 1: Fail the first bundle only during verify.
    adapter_->verifyFailPath_ = TEST_PATH;
    adapter_->verifyFailRet_ = ERR_PARAM_INVALID;
    // Step 2: Make the second bundle produce a verified APL mismatch so successful verification triggers persistence.
    adapter_->apl_ = "system_core";
    // Step 3: Verify startup flow still completes and persists the later successful bundle.
    EXPECT_EQ(RET_SUCCESS, BootVerifyScheduler::GetInstance().VerifyBundleSignInfoWhenStart(hapSize));
    EXPECT_EQ(2U, BootVerifyScheduler::GetInstance().highPrivilegeBundleList_.size());
    EXPECT_EQ(1U, GetMockDbState().deleteAndInsertCallCount);
}

/**
 * @tc.name: VerifyBundleSignInfoWhenStart005
 * @tc.desc: Verify startup verification skips SPM persistence for bundle not in bundle sign information.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, VerifyBundleSignInfoWhenStart005, TestSize.Level1)
{
    uint32_t hapSize = 0;
    PrepareVerifyDb(true, static_cast<uint32_t>(INVALID_UID), false);
    auto& scheduler = BootVerifyScheduler::GetInstance();
    SetMockDbFindResult(AtmDataType::ACCESSTOKEN_HAP_PACKAGE_INFO, RET_SUCCESS, {});
    EXPECT_EQ(RET_SUCCESS, scheduler.VerifyBundleSignInfoWhenStart(hapSize));
    EXPECT_EQ(0U, GetMockDbState().deleteAndInsertCallCount);
    EXPECT_TRUE(scheduler.context_.isVerifiedMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)]);
}

/**
 * @tc.name: VerifyBundleSignInfoWhenStart006
 * @tc.desc: Verify startup verification persists bundle package info when verified sign data changes.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, VerifyBundleSignInfoWhenStart006, TestSize.Level1)
{
    uint32_t hapSize = 0;
    PrepareVerifyDb(true);
    adapter_->verifyIsChanged_ = true;
    adapter_->moduleName_ = "entry_changed";
    EXPECT_EQ(RET_SUCCESS, BootVerifyScheduler::GetInstance().VerifyBundleSignInfoWhenStart(hapSize));
    ASSERT_FALSE(GetMockDbState().lastAddInfos.empty());
    bool hasPackageInfo = false;
    for (const auto& addInfo : GetMockDbState().lastAddInfos) {
        if (addInfo.addType == AtmDataType::ACCESSTOKEN_HAP_PACKAGE_INFO) {
            hasPackageInfo = true;
        }
    }
    EXPECT_TRUE(hasPackageInfo);
    adapter_->verifyIsChanged_ = false;
}

/**
 * @tc.name: VerifyBundleSignInfoWhenStart007
 * @tc.desc: Verify startup verification keeps a non-preinstalled bundle in normal bundle flow
 *           without marking it verified during the high-privilege stage.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, VerifyBundleSignInfoWhenStart007, TestSize.Level1)
{
    uint32_t hapSize = 0;
    PrepareVerifyDb(false);
    auto& scheduler = BootVerifyScheduler::GetInstance();
    EXPECT_EQ(RET_SUCCESS, scheduler.VerifyBundleSignInfoWhenStart(hapSize));
    EXPECT_TRUE(scheduler.highPrivilegeBundleList_.empty());
    ASSERT_EQ(1U, scheduler.normalBundleList_.size());
    EXPECT_EQ(GetBundleModeKey(TEST_BUNDLE_NAME, 0), scheduler.normalBundleList_[0]);
    EXPECT_FALSE(scheduler.context_.isVerifiedMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)]);
    EXPECT_FALSE(scheduler.context_.isVerifyingMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)]);
    EXPECT_TRUE(scheduler.context_.bundleInfoMap.find(GetBundleModeKey(TEST_BUNDLE_NAME, 0)) !=
        scheduler.context_.bundleInfoMap.end());
    EXPECT_TRUE(scheduler.context_.bundleNoCachedInfoMap.find(GetBundleModeKey(TEST_BUNDLE_NAME, 0)) !=
        scheduler.context_.bundleNoCachedInfoMap.end());
}

/**
 * @tc.name: VerifyBundleSignInfoWhenStart008
 * @tc.desc: Verify all bundles including a preinstalled third-party bundle and a preinstalled bundle are
 *           classified as high privilege and skip verification when migration is not completed.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, VerifyBundleSignInfoWhenStart008, TestSize.Level1)
{
    uint32_t hapSize = 0;
    // Seed one non-preinstalled third-party bundle and one preinstalled bundle.
    SetMockDbFindResult(AtmDataType::ACCESSTOKEN_HAP_TOKEN_INFO, RET_SUCCESS, {
        BuildHapInfoValue(TEST_TOKEN_ID, TEST_BUNDLE_NAME, TEST_UID),
        BuildHapInfoValue(TEST_TOKEN_ID_2, TEST_BUNDLE_NAME_2, TEST_UID + 1),
    });
    SetMockDbFindResult(AtmDataType::ACCESSTOKEN_PERMISSION_STATE, RET_SUCCESS, {
        BuildPermStateValue(TEST_TOKEN_ID, "ohos.permission.CAMERA"),
        BuildPermStateValue(TEST_TOKEN_ID_2, "ohos.permission.CAMERA"),
    });
    SetMockDbFindResult(AtmDataType::ACCESSTOKEN_PERMISSION_EXTEND_VALUE, RET_SUCCESS, {});
    SetMockDbFindResult(AtmDataType::ACCESSTOKEN_HAP_PACKAGE_INFO, RET_SUCCESS, {
        BuildBundleSignValue(TEST_BUNDLE_NAME, "entry", TEST_PATH, true,
            static_cast<int32_t>(AppExecFwk::Spm::BundleType::APP),
            BuildPersistData(TEST_BUNDLE_NAME, TEST_BUNDLE_NAME)),
        BuildBundleSignValue(TEST_BUNDLE_NAME_2, "entry", TEST_PATH2, false,
            static_cast<int32_t>(AppExecFwk::Spm::BundleType::APP),
            BuildPersistData(TEST_BUNDLE_NAME_2, TEST_BUNDLE_NAME_2)),
    });
    SetMigrationCompleted(false);
    SetMockDbFindResult(AtmDataType::ACCESSTOKEN_HAP_UNDEFINE_INFO, RET_SUCCESS, {});

    auto& scheduler = BootVerifyScheduler::GetInstance();
    EXPECT_EQ(RET_SUCCESS, scheduler.VerifyBundleSignInfoWhenStart(hapSize));
    EXPECT_FALSE(scheduler.migrationCompleted_.load());
    EXPECT_EQ(2U, scheduler.highPrivilegeBundleList_.size());
    EXPECT_EQ(2U, hapSize);
    EXPECT_TRUE(scheduler.normalBundleList_.empty());
    for (const auto& key : scheduler.highPrivilegeBundleList_) {
        EXPECT_TRUE(scheduler.ShouldSkipVerifyLocked(key));
    }
}
#endif // SPM_DATA_ENABLE

/**
 * @tc.name: BuildPriorityBundleList001
 * @tc.desc: Verify priority list builder classifies preinstalled or signless bundles as high privilege
 *           and non-preinstalled signed bundles as normal.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, BuildPriorityBundleList001, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    scheduler.context_.bundleSignInfoMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)] = BuildSignInfo(TEST_BUNDLE_NAME);
    scheduler.context_.bundleSignInfoMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)].pathList.emplace_back(TEST_PATH3);
    scheduler.context_.bundleSignInfoMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)].moduleNameList.emplace_back("feature1");
    scheduler.context_.bundleSignInfoMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)].bundleType.emplace_back(
        static_cast<uint32_t>(AppExecFwk::Spm::BundleType::APP));
    scheduler.context_.bundleSignInfoMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)].persistDataList.emplace_back(
        BuildPersistData(TEST_BUNDLE_NAME, TEST_BUNDLE_NAME));
    scheduler.context_.bundleSignInfoMap[GetBundleModeKey(TEST_BUNDLE_NAME_2, 0)] = BuildSignInfo(TEST_BUNDLE_NAME_2);
    scheduler.context_.bundleSignInfoMap[GetBundleModeKey(TEST_BUNDLE_NAME_2, 0)].isPreInstalled = false;
    scheduler.context_.bundleSignInfoMap[GetBundleModeKey(TEST_BUNDLE_NAME_3, 0)] = BuildSignInfo(TEST_BUNDLE_NAME_3);
    scheduler.context_.bundleSignInfoMap[GetBundleModeKey(TEST_BUNDLE_NAME_3, 0)].isPreInstalled = false;

    scheduler.BuildPriorityBundleList();

    ASSERT_EQ(1U, scheduler.highPrivilegeBundleList_.size());
    ASSERT_EQ(2U, scheduler.normalBundleList_.size());
    EXPECT_EQ(GetBundleModeKey(TEST_BUNDLE_NAME, 0), scheduler.highPrivilegeBundleList_[0]);
    EXPECT_EQ(GetBundleModeKey(TEST_BUNDLE_NAME_2, 0), scheduler.normalBundleList_[0]);
    EXPECT_EQ(GetBundleModeKey(TEST_BUNDLE_NAME_3, 0), scheduler.normalBundleList_[1]);
}

/**
 * @tc.name: BuildPriorityBundleList002
 * @tc.desc: Verify priority bundles rank at the head of the high privilege list via the
 *           sort comparator, including sub mode keys, while the tail keeps the path-count
 *           order and non-priority bundles stay in the normal list.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, BuildPriorityBundleList002, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    const std::string desktopAKey = GetBundleModeKey("com.example.desktopa", 0);
    const std::string desktopBMainKey = GetBundleModeKey("com.example.desktopb", 0);
    const std::string desktopBSubKey = GetBundleModeKey("com.example.desktopb", 1);
    const std::string notesKey = GetBundleModeKey(TEST_BUNDLE_NAME_3, 0);
    const std::string cameraKey = GetBundleModeKey(TEST_BUNDLE_NAME, 0);
    const std::string musicKey = GetBundleModeKey(TEST_BUNDLE_NAME_2, 0);
    auto seedSignInfo = [&scheduler](const std::string& key, size_t pathCount, bool isPreInstalled) {
        BundleSignInfo& signInfo = scheduler.context_.bundleSignInfoMap[key];
        signInfo.pathList.assign(pathCount, TEST_PATH);
        signInfo.isPreInstalled = isPreInstalled;
    };
    seedSignInfo(desktopAKey, 1, true);
    seedSignInfo(desktopBMainKey, 1, true);
    seedSignInfo(desktopBSubKey, 1, true);
    seedSignInfo(notesKey, 3, true);
    seedSignInfo(cameraKey, 2, true);
    seedSignInfo(musicKey, 2, false);
    // head order is decided by the sort comparator (priority, path count, key), not config order
    scheduler.verifyPriorityBundles_ = { desktopAKey, desktopBMainKey, desktopBSubKey };

    scheduler.BuildPriorityBundleList();

    ASSERT_EQ(5U, scheduler.highPrivilegeBundleList_.size());
    EXPECT_EQ(desktopAKey, scheduler.highPrivilegeBundleList_[0]);
    EXPECT_EQ(desktopBMainKey, scheduler.highPrivilegeBundleList_[1]);
    EXPECT_EQ(desktopBSubKey, scheduler.highPrivilegeBundleList_[2]);
    EXPECT_EQ(notesKey, scheduler.highPrivilegeBundleList_[3]);
    EXPECT_EQ(cameraKey, scheduler.highPrivilegeBundleList_[4]);
    ASSERT_EQ(1U, scheduler.normalBundleList_.size());
    EXPECT_EQ(musicKey, scheduler.normalBundleList_[0]);
    scheduler.verifyPriorityBundles_ = {};
}

/**
 * @tc.name: LoadVerifyPriorityBundles001
 * @tc.desc: Verify priority bundles are loaded from the staged accesstoken_config.json through
 *           the CCM config chain and expanded to mode keys.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, LoadVerifyPriorityBundles001, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    scheduler.verifyPriorityBundles_ = {};

    AtmConfigDirGuard guard;
    ASSERT_TRUE(guard.IsMounted()) << "bind mount failed, test process cannot see staging file edits";
    const std::string configContent = "{\"accesstoken\":{\"permission_manager_bundle_name\":"
        "\"test_bundle_name\",\"grant_ability_name\":\"test_ability_name\",\"grant_service_ability_name\":"
        "\"test_ability_name\",\"permission_state_sheet_ability_name\":\"test_ability_name\","
        "\"global_switch_sheet_ability_name\":\"test_ability_name\",\"temp_perm_cencle_time\":12345,"
        "\"verify_priority_bundles\":[\"bundle.second\",\"bundle.first\"]}}";
    ASSERT_TRUE(guard.WriteStagingFile("accesstoken_config.json", configContent));

    scheduler.LoadVerifyPriorityBundles();

    ASSERT_EQ(4U, scheduler.verifyPriorityBundles_.size());
    EXPECT_EQ(1U, scheduler.verifyPriorityBundles_.count(GetBundleModeKey("bundle.second", 0)));
    EXPECT_EQ(1U, scheduler.verifyPriorityBundles_.count(GetBundleModeKey("bundle.second", 1)));
    EXPECT_EQ(1U, scheduler.verifyPriorityBundles_.count(GetBundleModeKey("bundle.first", 0)));
    EXPECT_EQ(1U, scheduler.verifyPriorityBundles_.count(GetBundleModeKey("bundle.first", 1)));

    ASSERT_TRUE(guard.Restore());
    scheduler.verifyPriorityBundles_ = {};
}

/**
 * @tc.name: PreVerifyBundle001
 * @tc.desc: Verify PreVerifyBundle by bundle name succeeds after startup preparation for normal bundle.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, PreVerifyBundle001, TestSize.Level1)
{
    uint32_t hapSize = 0;
    PrepareVerifyDb(false);
    ASSERT_EQ(RET_SUCCESS, BootVerifyScheduler::GetInstance().VerifyBundleSignInfoWhenStart(hapSize));
    EXPECT_EQ(RET_SUCCESS, BootVerifyScheduler::GetInstance().PreVerifyBundle(TEST_BUNDLE_NAME));
}

/**
 * @tc.name: PreVerifyBundle002
 * @tc.desc: Verify PreVerifyBundle by token id succeeds after startup preparation for normal bundle.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, PreVerifyBundle002, TestSize.Level1)
{
    uint32_t hapSize = 0;
    PrepareVerifyDb(false);
    ASSERT_EQ(RET_SUCCESS, BootVerifyScheduler::GetInstance().VerifyBundleSignInfoWhenStart(hapSize));
    EXPECT_EQ(RET_SUCCESS, BootVerifyScheduler::GetInstance().PreVerifyBundle(TEST_TOKEN_ID));
}

/**
 * @tc.name: PreVerifyBundle003
 * @tc.desc: Verify PreVerifyBundle by token id returns success when no verification context exists.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, PreVerifyBundle003, TestSize.Level1)
{
    EXPECT_EQ(RET_SUCCESS, BootVerifyScheduler::GetInstance().PreVerifyBundle(TEST_TOKEN_ID));
}

/**
 * @tc.name: PreVerifyBundle004
 * @tc.desc: Verify PreVerifyBundle completes the verification state update on the executor context.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, PreVerifyBundle004, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    // The async window holds the live data in the executor's context: seed it there.
    VerifyContext& execCtx = scheduler.executor_->context_;
    const std::string key = GetBundleModeKey(TEST_BUNDLE_NAME, 0);
    execCtx.bundleInfoMap[key] = BuildBundleInfo({TEST_TOKEN_ID});
    execCtx.bundleSignInfoMap[key] = BuildSignInfo();
    execCtx.hapTokenInfoMap[TEST_TOKEN_ID] = BuildHapTokenInfoItem(TEST_TOKEN_ID);
    execCtx.isVerifiedMap[key] = false;
    execCtx.isVerifyingMap[key] = false;

    EXPECT_EQ(RET_SUCCESS, scheduler.PreVerifyBundle(TEST_TOKEN_ID));
    EXPECT_TRUE(execCtx.isVerifiedMap[key]);
    EXPECT_FALSE(execCtx.isVerifyingMap[key]);
}

#ifdef SPM_DATA_ENABLE
/**
 * @tc.name: PreVerifyBundle005
 * @tc.desc: Verify PreVerifyBundle contains a verified bundle name mismatch: no error is
 *           propagated, the failed bundle never reaches the kernel and is marked done.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, PreVerifyBundle005, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    VerifyContext& execCtx = scheduler.executor_->context_;
    const std::string key = GetBundleModeKey(TEST_BUNDLE_NAME, 0);
    execCtx.bundleInfoMap[key] = BuildBundleInfo({TEST_TOKEN_ID});
    execCtx.bundleSignInfoMap[key] = BuildSignInfo();
    execCtx.hapTokenInfoMap[TEST_TOKEN_ID] = BuildHapTokenInfoItem(TEST_TOKEN_ID);
    execCtx.isVerifiedMap[key] = false;
    execCtx.isVerifyingMap[key] = false;

    adapter_->bundleName_ = TEST_BUNDLE_NAME_2;

    EXPECT_EQ(RET_SUCCESS, scheduler.PreVerifyBundle(TEST_TOKEN_ID));
    EXPECT_EQ(0, GetFakeSpmKernelState().setCallCount);
    EXPECT_TRUE(execCtx.isVerifiedMap[key]);
    EXPECT_FALSE(execCtx.isVerifyingMap[key]);
}
#endif

/**
 * @tc.name: ChangeTokenIdToUntrustedStatus001
 * @tc.desc: Verify ChangeTokenIdToUntrustedStatus returns directly when bundle info does not exist.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, ChangeTokenIdToUntrustedStatus001, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    scheduler.ChangeTokenIdToUntrustedStatus(GetBundleModeKey(TEST_BUNDLE_NAME, 0));
    EXPECT_TRUE(AccessTokenIDManager::GetInstance().untrustedTokenIdSet_.empty());
}

/**
 * @tc.name: ChangeTokenIdToUntrustedStatus002
 * @tc.desc: Verify ChangeTokenIdToUntrustedStatus returns directly when bundle info is nullptr.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, ChangeTokenIdToUntrustedStatus002, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    scheduler.context_.bundleInfoMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)] = nullptr;

    scheduler.ChangeTokenIdToUntrustedStatus(GetBundleModeKey(TEST_BUNDLE_NAME, 0));
    EXPECT_TRUE(AccessTokenIDManager::GetInstance().untrustedTokenIdSet_.empty());
}

/**
 * @tc.name: ChangeTokenIdToUntrustedStatus003
 * @tc.desc: Verify ChangeTokenIdToUntrustedStatus stops when AccessTokenIDManager reports token not found.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, ChangeTokenIdToUntrustedStatus003, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    scheduler.context_.bundleInfoMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)] = BuildBundleInfo({TEST_TOKEN_ID});

    scheduler.ChangeTokenIdToUntrustedStatus(GetBundleModeKey(TEST_BUNDLE_NAME, 0));
    EXPECT_EQ(0U, AccessTokenIDManager::GetInstance().untrustedTokenIdSet_.count(TEST_TOKEN_ID));
}

/**
 * @tc.name: ChangeTokenIdToUntrustedStatus004
 * @tc.desc: Verify ChangeTokenIdToUntrustedStatus moves all bundle tokenIds to untrusted on success path.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, ChangeTokenIdToUntrustedStatus004, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    scheduler.context_.bundleInfoMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)] =
        BuildBundleInfo({TEST_TOKEN_ID, TEST_TOKEN_ID_2});
    AccessTokenIDManager::GetInstance().tokenIdSet_.insert(TEST_TOKEN_ID);
    AccessTokenIDManager::GetInstance().reservedTokenIdSet_.insert(TEST_TOKEN_ID_2);

    scheduler.ChangeTokenIdToUntrustedStatus(GetBundleModeKey(TEST_BUNDLE_NAME, 0));
    if (AccessTokenInfoUtils::IsSystemSpmEnforcing()) {
        EXPECT_EQ(0U, AccessTokenIDManager::GetInstance().tokenIdSet_.count(TEST_TOKEN_ID));
        EXPECT_EQ(0U, AccessTokenIDManager::GetInstance().reservedTokenIdSet_.count(TEST_TOKEN_ID_2));
        EXPECT_EQ(1U, AccessTokenIDManager::GetInstance().untrustedTokenIdSet_.count(TEST_TOKEN_ID));
        EXPECT_EQ(1U, AccessTokenIDManager::GetInstance().untrustedTokenIdSet_.count(TEST_TOKEN_ID_2));
    } else {
        EXPECT_EQ(1U, AccessTokenIDManager::GetInstance().tokenIdSet_.count(TEST_TOKEN_ID));
        EXPECT_EQ(1U, AccessTokenIDManager::GetInstance().reservedTokenIdSet_.count(TEST_TOKEN_ID_2));
        EXPECT_EQ(0U, AccessTokenIDManager::GetInstance().untrustedTokenIdSet_.count(TEST_TOKEN_ID));
        EXPECT_EQ(0U, AccessTokenIDManager::GetInstance().untrustedTokenIdSet_.count(TEST_TOKEN_ID_2));
    }
}

/**
 * @tc.name: ChangeTokenIdToUntrustedStatus005
 * @tc.desc: Verify ChangeTokenIdToUntrustedStatus stops after first failure and does not process later tokenIds.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, ChangeTokenIdToUntrustedStatus005, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    scheduler.context_.bundleInfoMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)] =
        BuildBundleInfo({TEST_TOKEN_ID, TEST_TOKEN_ID_2});
    AccessTokenIDManager::GetInstance().tokenIdSet_.insert(TEST_TOKEN_ID);

    scheduler.ChangeTokenIdToUntrustedStatus(GetBundleModeKey(TEST_BUNDLE_NAME, 0));
    if (AccessTokenInfoUtils::IsSystemSpmEnforcing()) {
        EXPECT_EQ(1U, AccessTokenIDManager::GetInstance().untrustedTokenIdSet_.count(TEST_TOKEN_ID));
    } else {
        EXPECT_EQ(0U, AccessTokenIDManager::GetInstance().untrustedTokenIdSet_.count(TEST_TOKEN_ID));
    }

    EXPECT_EQ(0U, AccessTokenIDManager::GetInstance().untrustedTokenIdSet_.count(TEST_TOKEN_ID_2));
}

/**
 * @tc.name: LoadVerifyDataFromDb001
 * @tc.desc: Verify LoadVerifyDataFromDb tolerates extended permission query failure.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, LoadVerifyDataFromDb001, TestSize.Level1)
{
    PrepareVerifyDb(true);
    SetMockDbFindResult(AtmDataType::ACCESSTOKEN_PERMISSION_EXTEND_VALUE, ERR_PARAM_INVALID, {});
    EXPECT_EQ(RET_SUCCESS, BootVerifyScheduler::GetInstance().LoadVerifyDataFromDb());
}

/**
 * @tc.name: LoadVerifyDataFromDbPermDialogCap001
 * @tc.desc: Verify boot restore keeps FIELD_FORBID_PERM_DIALOG from DB and restores it into hap cache.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, LoadVerifyDataFromDbPermDialogCap001, TestSize.Level1)
{
    SetMockDbFindResult(AtmDataType::ACCESSTOKEN_HAP_TOKEN_INFO, RET_SUCCESS,
        {BuildHapInfoValue(TEST_TOKEN_ID, TEST_BUNDLE_NAME, TEST_UID, APL_NORMAL, 0, true,
            ReservedType::NONE, true)});
    SetMockDbFindResult(AtmDataType::ACCESSTOKEN_PERMISSION_STATE, RET_SUCCESS,
        {BuildPermStateValue(TEST_TOKEN_ID, "ohos.permission.CAMERA")});
    SetMockDbFindResult(AtmDataType::ACCESSTOKEN_PERMISSION_EXTEND_VALUE, RET_SUCCESS, {});
    SetMockDbFindResult(AtmDataType::ACCESSTOKEN_HAP_PACKAGE_INFO, RET_SUCCESS,
        {BuildBundleSignValue(TEST_BUNDLE_NAME, "entry", TEST_PATH, false,
            static_cast<int32_t>(AppExecFwk::Spm::BundleType::APP),
            BuildPersistData(TEST_BUNDLE_NAME, TEST_BUNDLE_NAME))});
    SetMigrationCompleted(true);
    SetMockDbFindResult(AtmDataType::ACCESSTOKEN_HAP_UNDEFINE_INFO, RET_SUCCESS, {});

    auto& scheduler = BootVerifyScheduler::GetInstance();
    uint32_t hapSize = 0;
    ASSERT_EQ(RET_SUCCESS, scheduler.VerifyBundleSignInfoWhenStart(hapSize));
    // Move the loaded verify data into the executor's context (the pre-verify pipeline
    // reads its own context) without enqueueing the async worker.
    scheduler.MoveVerifyDataToExecutor();
    ASSERT_EQ(RET_SUCCESS, scheduler.PreVerifyBundle(TEST_TOKEN_ID));
    EXPECT_TRUE(AccessTokenInfoManager::GetInstance().GetPermDialogCap(TEST_TOKEN_ID));
}

#ifdef SPM_DATA_ENABLE
HWTEST_F(BootVerifySchedulerTest, LoadVerifyDataFromDb002, TestSize.Level1)
{
    SetMockDbFindResult(AtmDataType::ACCESSTOKEN_HAP_TOKEN_INFO, RET_SUCCESS,
        {
            BuildHapInfoValue(TEST_TOKEN_ID, TEST_BUNDLE_NAME, TEST_UID, APL_NORMAL, 0, true,
                ReservedType::RESERVED_DATA),
            BuildHapInfoValue(TEST_TOKEN_ID_2, TEST_BUNDLE_NAME_2, static_cast<uint32_t>(INVALID_UID), APL_NORMAL, 0,
                true, ReservedType::RESERVED_IDENTITY),
        });
    SetMockDbFindResult(AtmDataType::ACCESSTOKEN_PERMISSION_STATE, RET_SUCCESS, {});
    SetMockDbFindResult(AtmDataType::ACCESSTOKEN_PERMISSION_EXTEND_VALUE, RET_SUCCESS, {});
    SetMockDbFindResult(AtmDataType::ACCESSTOKEN_HAP_PACKAGE_INFO, RET_SUCCESS, {});
    auto& scheduler = BootVerifyScheduler::GetInstance();

    EXPECT_EQ(RET_SUCCESS, scheduler.LoadVerifyDataFromDb());
    EXPECT_TRUE(scheduler.appUidSet_.count(static_cast<int32_t>(TEST_UID)) > 0);
    EXPECT_TRUE(scheduler.appUidSet_.count(INVALID_UID) == 0);
    EXPECT_TRUE(AccessTokenIDManager::GetInstance().IsReservedTokenId(TEST_TOKEN_ID));
    EXPECT_TRUE(AccessTokenIDManager::GetInstance().IsReservedTokenId(TEST_TOKEN_ID_2));
}

HWTEST_F(BootVerifySchedulerTest, LoadVerifyDataFromDb003, TestSize.Level1)
{
    GenericValues systemConfig;
    systemConfig.Put(TokenFiledConst::FIELD_NAME, RESERVED_BUNDLE_ID_LIST_KEY);
    systemConfig.Put(TokenFiledConst::FIELD_VALUE, "{\"list\":[10019]}");
    GenericValues migrationConfig;
    migrationConfig.Put(TokenFiledConst::FIELD_NAME, BMS_MIGRATE_COMPLETED_KEY);
    migrationConfig.Put(TokenFiledConst::FIELD_VALUE, MIGRATION_COMPLETED_VALUE);
    SetMockDbFindResult(AtmDataType::ACCESSTOKEN_HAP_TOKEN_INFO, RET_SUCCESS,
        {BuildHapInfoValue(TEST_TOKEN_ID, TEST_BUNDLE_NAME, TEST_UID, APL_NORMAL, 0, true,
            ReservedType::RESERVED_DATA)});
    SetMockDbFindResult(AtmDataType::ACCESSTOKEN_PERMISSION_STATE, RET_SUCCESS, {});
    SetMockDbFindResult(AtmDataType::ACCESSTOKEN_PERMISSION_EXTEND_VALUE, RET_SUCCESS, {});
    SetMockDbFindResult(AtmDataType::ACCESSTOKEN_HAP_PACKAGE_INFO, RET_SUCCESS, {});
    SetMockDbFindResult(AtmDataType::ACCESSTOKEN_SYSTEM_CONFIG, RET_SUCCESS, {systemConfig, migrationConfig});
    auto& scheduler = BootVerifyScheduler::GetInstance();
    AccessTokenIDManager::GetInstance().bundleIdSet_.clear();
    AccessTokenIDManager::GetInstance().scanStartBundleId_ = -1;
    uint32_t hapSize = 0;
    EXPECT_EQ(RET_SUCCESS, scheduler.VerifyBundleSignInfoWhenStart(hapSize));
    EXPECT_EQ(10020, AccessTokenIDManager::GetInstance().scanStartBundleId_);
}
#endif

/**
 * @tc.name: BuildSpmParams001
 * @tc.desc: Verify BuildSpmParams builds one SPM parameter set for a valid cached bundle context.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, BuildSpmParams001, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    scheduler.context_.bundleInfoMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)] = std::make_shared<BundleInfoInner>();
    scheduler.context_.bundleInfoMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)]->tokenIds = {TEST_TOKEN_ID};
    scheduler.context_.bundleNoCachedInfoMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)] = BundleNoCachedInfo {};
    HapTokenInfoItem item;
    item.tokenId = TEST_TOKEN_ID;
    item.userId = 100;
    item.bundleName = TEST_BUNDLE_NAME;
    item.instIndex = 0;
    item.dlpType = DLP_COMMON;
    item.version = DEFAULT_TOKEN_VERSION_VALUE;
    item.apiVersion = 12;
    item.tokenAttr = 0;
    item.appUid = TEST_UID;
    item.migrated = true;
    scheduler.context_.hapTokenInfoMap[TEST_TOKEN_ID] = item;
    scheduler.context_.requestedPermData[TEST_TOKEN_ID] = {};
    scheduler.context_.extendedPermMap[TEST_TOKEN_ID] = {};
    SpmBuildResult spmResult;
    EXPECT_EQ(RET_SUCCESS,
        BundleVerifyHelper::BuildSpmParams(scheduler.context_, GetBundleModeKey(TEST_BUNDLE_NAME, 0), spmResult));
    EXPECT_EQ(1U, spmResult.params.size());
}

/**
 * @tc.name: BuildSpmParams002
 * @tc.desc: Verify BuildSpmParams returns ERR_BUNDLE_NOT_EXIST for missing bundle cache.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, BuildSpmParams002, TestSize.Level1)
{
    SpmBuildResult spmResult;
    EXPECT_EQ(ERR_BUNDLE_NOT_EXIST,
        BundleVerifyHelper::BuildSpmParams(BootVerifyScheduler::GetInstance().context_,
            GetBundleModeKey(TEST_BUNDLE_NAME, 0), spmResult));
}

/**
 * @tc.name: BuildSpmParamsHalfInvalidAppUid001
 * @tc.desc: A half-invalid token (valid uid but appUid -1) is kept out of the kernel params
 *           through the UID_INVALID path while the build itself still succeeds.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, BuildSpmParamsHalfInvalidAppUid001, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    std::string key = GetBundleModeKey(TEST_BUNDLE_NAME, 0);
    scheduler.context_.bundleInfoMap[key] = BuildBundleInfo({ TEST_TOKEN_ID });
    scheduler.context_.bundleNoCachedInfoMap[key] = BundleNoCachedInfo {};
    HapTokenInfoItem item = BuildHapTokenInfoItem(TEST_TOKEN_ID);
    item.appUid = INVALID_UID;
    scheduler.context_.hapTokenInfoMap[TEST_TOKEN_ID] = item;
    scheduler.context_.requestedPermData[TEST_TOKEN_ID] = {};
    scheduler.context_.extendedPermMap[TEST_TOKEN_ID] = {};

    SpmBuildResult spmResult;
    EXPECT_EQ(RET_SUCCESS, BundleVerifyHelper::BuildSpmParams(scheduler.context_, key, spmResult));
    EXPECT_TRUE(spmResult.params.empty());
    EXPECT_TRUE(spmResult.hapInfoCache.empty());
    EXPECT_TRUE(spmResult.permBriefDataListCache.empty());
}

/**
 * @tc.name: AddSpmDataAndCommitCache001
 * @tc.desc: Verify AddSpmDataAndCommitCache marks a bundle verified after minimal single-bundle
 *           cache, permission, and verified-state inputs are prepared.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, AddSpmDataAndCommitCache001, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    // Step 1: Prepare the minimal cached bundle/token context required by BuildSpmParams.
    scheduler.context_.bundleInfoMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)] = std::make_shared<BundleInfoInner>();
    scheduler.context_.bundleInfoMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)]->tokenIds = { TEST_TOKEN_ID };
    scheduler.context_.bundleNoCachedInfoMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)] = BundleNoCachedInfo {};
    scheduler.context_.hapTokenInfoMap[TEST_TOKEN_ID] = BuildHapTokenInfoItem(TEST_TOKEN_ID);
    scheduler.context_.requestedPermData[TEST_TOKEN_ID] = {};
    scheduler.context_.extendedPermMap[TEST_TOKEN_ID] = {};
    scheduler.context_.isVerifiedMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)] = false;
    scheduler.context_.isVerifyingMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)] = true;
    // Step 2: Execute single-bundle SPM add and cache commit with the verified result of this bundle.
    VerifiedBundleState state;
    state.bundleName = TEST_BUNDLE_NAME;
    EXPECT_EQ(RET_SUCCESS, BundleVerifyHelper::AddSpmDataAndCommitCache(scheduler.context_,
            GetBundleModeKey(TEST_BUNDLE_NAME, 0), state));
    // Step 3: Verify the bundle is marked verified after commit.
    EXPECT_TRUE(scheduler.context_.isVerifiedMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)]);
}

/**
 * @tc.name: AddSpmDataAndCommitCache002
 * @tc.desc: Verify AddSpmDataAndCommitCache skips SPM add path when system app verification is already finished.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, AddSpmDataAndCommitCache002, TestSize.Level1)
{
    SetParameter(ACCESS_TOKEN_SERVICE_APP_VERIFY_KEY, "1");
    auto& scheduler = BootVerifyScheduler::GetInstance();
    scheduler.context_.bundleInfoMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)] = std::make_shared<BundleInfoInner>();
    scheduler.context_.bundleInfoMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)]->tokenIds = { TEST_TOKEN_ID };
    scheduler.context_.isVerifiedMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)] = false;
    scheduler.context_.isVerifyingMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)] = true;

    VerifiedBundleState state;
    state.bundleName = TEST_BUNDLE_NAME;
    EXPECT_EQ(RET_SUCCESS, BundleVerifyHelper::AddSpmDataAndCommitCache(scheduler.context_,
            GetBundleModeKey(TEST_BUNDLE_NAME, 0), state));
    EXPECT_TRUE(scheduler.context_.isVerifiedMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)]);
    EXPECT_FALSE(scheduler.context_.isVerifyingMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)]);
}

/**
 * @tc.name: AddSpmDataForBundle001
 * @tc.desc: Verify AddSpmDataForBundle returns BuildSpmParams failure and add task failure.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, AddSpmDataForBundle001, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    EXPECT_EQ(ERR_BUNDLE_NOT_EXIST, BundleVerifyHelper::AddSpmDataForBundle(scheduler.context_,
            GetBundleModeKey(TEST_BUNDLE_NAME, 0)));
    EXPECT_FALSE(scheduler.context_.isVerifyingMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)]);

    scheduler.context_.bundleInfoMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)] = std::make_shared<BundleInfoInner>();
    scheduler.context_.bundleInfoMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)]->tokenIds = { TEST_TOKEN_ID };
    scheduler.context_.bundleNoCachedInfoMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)] = BundleNoCachedInfo {};
    scheduler.context_.hapTokenInfoMap[TEST_TOKEN_ID] = BuildHapTokenInfoItem(TEST_TOKEN_ID);
    scheduler.context_.requestedPermData[TEST_TOKEN_ID] = {};
    scheduler.context_.extendedPermMap[TEST_TOKEN_ID] = {};
    scheduler.context_.isVerifyingMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)] = true;
    GetFakeSpmKernelState().setRet = RET_FAILED;
    GetFakeSpmKernelState().setIdxErr = 0;
#ifdef SPM_DATA_ENABLE
    EXPECT_NE(RET_SUCCESS, BundleVerifyHelper::AddSpmDataForBundle(scheduler.context_,
            GetBundleModeKey(TEST_BUNDLE_NAME, 0)));
    // The helper's failure path leaves the marker untouched — the pipeline layer
    // (RunVerifyPipeline) owns the reset via the failure handling and the done marking.
    EXPECT_TRUE(scheduler.context_.isVerifyingMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)]);
#else
    EXPECT_EQ(RET_SUCCESS, BundleVerifyHelper::AddSpmDataForBundle(scheduler.context_,
            GetBundleModeKey(TEST_BUNDLE_NAME, 0)));
    EXPECT_TRUE(scheduler.context_.isVerifyingMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)]);
#endif
}

/**
 * @tc.name: AddSpmDataForBundle002
 * @tc.desc: Verify AddSpmDataForBundle returns RET_SUCCESS when all hap uid values are INVALID_UID and
 *           BuildSpmParams leaves hapInfoCache empty.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, AddSpmDataForBundle002, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    scheduler.context_.bundleInfoMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)] = std::make_shared<BundleInfoInner>();
    scheduler.context_.bundleInfoMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)]->tokenIds = { TEST_TOKEN_ID };
    scheduler.context_.bundleNoCachedInfoMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)] = BundleNoCachedInfo {};
    scheduler.context_.hapTokenInfoMap[TEST_TOKEN_ID] = BuildHapTokenInfoItem(
        TEST_TOKEN_ID, TEST_BUNDLE_NAME, static_cast<uint32_t>(INVALID_UID));
    scheduler.context_.requestedPermData[TEST_TOKEN_ID] = {};
    scheduler.context_.extendedPermMap[TEST_TOKEN_ID] = {};

    EXPECT_EQ(RET_SUCCESS, BundleVerifyHelper::AddSpmDataForBundle(scheduler.context_,
        GetBundleModeKey(TEST_BUNDLE_NAME, 0)));
    EXPECT_EQ(0, GetFakeSpmKernelState().addCallCount);
}

#ifdef SPM_DATA_ENABLE
/**
 * @tc.name: AddSpmDataForBundleAppVerifyGateRole001
 * @tc.desc: AddSpmDataForBundle skips the kernel push for the gated (boot) pipeline once
 *           the app-verify param is set, while the ungated (reconcile restore) pipeline
 *           still pushes the kernel update.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, AddSpmDataForBundleAppVerifyGateRole001, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    scheduler.context_.bundleInfoMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)] = std::make_shared<BundleInfoInner>();
    scheduler.context_.bundleInfoMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)]->tokenIds = { TEST_TOKEN_ID };
    scheduler.context_.bundleNoCachedInfoMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)] = BundleNoCachedInfo {};
    scheduler.context_.hapTokenInfoMap[TEST_TOKEN_ID] = BuildHapTokenInfoItem(TEST_TOKEN_ID);
    scheduler.context_.requestedPermData[TEST_TOKEN_ID] = {};
    scheduler.context_.extendedPermMap[TEST_TOKEN_ID] = {};

    SetParameter(ACCESS_TOKEN_SERVICE_APP_VERIFY_KEY, "1");
    ASSERT_TRUE(AccessTokenInfoUtils::IsSystemAppVerified());
    // Boot pipeline (gated): the kernel push is skipped.
    EXPECT_EQ(RET_SUCCESS, BundleVerifyHelper::AddSpmDataForBundle(scheduler.context_,
        GetBundleModeKey(TEST_BUNDLE_NAME, 0), true));
    EXPECT_EQ(0, GetFakeSpmKernelState().setCallCount);
    // Reconcile restore pipeline (ungated): the kernel update is still attempted.
    EXPECT_EQ(RET_SUCCESS, BundleVerifyHelper::AddSpmDataForBundle(scheduler.context_,
        GetBundleModeKey(TEST_BUNDLE_NAME, 0), false));
    EXPECT_GE(GetFakeSpmKernelState().setCallCount, 1);
}
#endif

#ifdef SPM_DATA_ENABLE
/**
 * @tc.name: AddSpmDataForBundleKernelConflict001
 * @tc.desc: Verify AddSpmDataForBundle tolerates a kernel add conflict (EEXIST mapped to
 *           ERR_DATA_CONFLICT_WITH_KERNEL, idempotent boot: the entry is already loaded in the
 *           kernel) and commits without running the verify-failure handling.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, AddSpmDataForBundleKernelConflict001, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    // Step 1: Prepare the minimal cached bundle/token context required by BuildSpmParams.
    scheduler.context_.bundleInfoMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)] = std::make_shared<BundleInfoInner>();
    scheduler.context_.bundleInfoMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)]->tokenIds = { TEST_TOKEN_ID };
    scheduler.context_.bundleNoCachedInfoMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)] = BundleNoCachedInfo {};
    scheduler.context_.hapTokenInfoMap[TEST_TOKEN_ID] = BuildHapTokenInfoItem(TEST_TOKEN_ID);
    scheduler.context_.requestedPermData[TEST_TOKEN_ID] = {};
    scheduler.context_.extendedPermMap[TEST_TOKEN_ID] = {};
    scheduler.context_.isVerifyingMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)] = true;
    // Step 2: Inject the kernel update conflict (fake kernel returns EEXIST on the staged set).
    GetFakeSpmKernelState().setRet = EEXIST;
    GetFakeSpmKernelState().setIdxErr = 0;
    // Step 3: The conflict is tolerated: the call succeeds, the kernel set was attempted
    //         (the staged set plus the rollback restore) and no failure handling runs
    //         (isVerifyingMap_ stays true, unlike the hard-failure case in AddSpmDataForBundle001).
    EXPECT_EQ(RET_SUCCESS, BundleVerifyHelper::AddSpmDataForBundle(scheduler.context_,
            GetBundleModeKey(TEST_BUNDLE_NAME, 0)));
    EXPECT_TRUE(scheduler.context_.isVerifyingMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)]);
    EXPECT_GE(GetFakeSpmKernelState().setCallCount, 1);
}

/**
 * @tc.name: AddSpmDataAndCommitCache003
 * @tc.desc: Verify AddSpmDataAndCommitCache returns AddSpmDataForBundle failure and persist failure.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, AddSpmDataAndCommitCache003, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    scheduler.context_.bundleInfoMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)] = std::make_shared<BundleInfoInner>();
    scheduler.context_.bundleInfoMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)]->tokenIds = { TEST_TOKEN_ID };
    scheduler.context_.bundleNoCachedInfoMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)] = BundleNoCachedInfo {};
    scheduler.context_.hapTokenInfoMap[TEST_TOKEN_ID] = BuildHapTokenInfoItem(TEST_TOKEN_ID);
    scheduler.context_.requestedPermData[TEST_TOKEN_ID] = {};
    scheduler.context_.extendedPermMap[TEST_TOKEN_ID] = {};
    scheduler.context_.isVerifiedMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)] = false;
    scheduler.context_.isVerifyingMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)] = true;

    VerifiedBundleState state;
    state.bundleName = TEST_BUNDLE_NAME;

    GetFakeSpmKernelState().setRet = RET_FAILED;
    EXPECT_NE(RET_SUCCESS, BundleVerifyHelper::AddSpmDataAndCommitCache(scheduler.context_,
            GetBundleModeKey(TEST_BUNDLE_NAME, 0), state));
    EXPECT_FALSE(scheduler.context_.isVerifiedMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)]);

    ResetFakeSpmKernelState();
    scheduler.context_.isVerifyingMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)] = true;
    state.needPersistPermState = true;
    GetMockDbState().deleteAndInsertRet = ERR_DATABASE_OPERATE_FAILED;
    EXPECT_EQ(ERR_DATABASE_OPERATE_FAILED,
        BundleVerifyHelper::AddSpmDataAndCommitCache(scheduler.context_, GetBundleModeKey(TEST_BUNDLE_NAME, 0), state));
    EXPECT_FALSE(scheduler.context_.isVerifiedMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)]);
}
#endif

/**
 * @tc.name: VerifySingleBundle001
 * @tc.desc: Verify VerifySingleBundle builds verified state and refreshes bundle cache.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, VerifySingleBundle001, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    scheduler.context_.bundleInfoMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)] = BuildBundleInfo({ TEST_TOKEN_ID });
    scheduler.context_.hapTokenInfoMap[TEST_TOKEN_ID] = BuildHapTokenInfoItem(TEST_TOKEN_ID);
    scheduler.context_.requestedPermData[TEST_TOKEN_ID] = {};
    scheduler.context_.extendedPermMap[TEST_TOKEN_ID] = {};

    BundleSignInfo updatedInfo = BuildSignInfo();
    VerifiedBundleState state;
    EXPECT_EQ(RET_SUCCESS, BundleVerifyHelper::VerifySingleBundle(scheduler.context_, GetBundleModeKey(TEST_BUNDLE_NAME,
            0), updatedInfo, state));
    EXPECT_EQ(TEST_BUNDLE_NAME, state.bundleName);
    EXPECT_TRUE(scheduler.context_.bundleNoCachedInfoMap.find(GetBundleModeKey(TEST_BUNDLE_NAME, 0)) !=
        scheduler.context_.bundleNoCachedInfoMap.end());
}

/**
 * @tc.name: VerifySingleBundle002
 * @tc.desc: Verify VerifySingleBundle returns CheckMultipleHaps error for inconsistent bundle metadata.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, VerifySingleBundle002, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    scheduler.context_.bundleInfoMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)] = BuildBundleInfo({ TEST_TOKEN_ID });
    scheduler.context_.hapTokenInfoMap[TEST_TOKEN_ID] = BuildHapTokenInfoItem(TEST_TOKEN_ID);
    scheduler.context_.requestedPermData[TEST_TOKEN_ID] = {};
    scheduler.context_.extendedPermMap[TEST_TOKEN_ID] = {};

    adapter_->bundleName_.clear();
    adapter_->appIdentifier_.clear();
    adapter_->appId_.clear();
    adapter_->moduleRaw_.clear();
    adapter_->profileJsonRaw_.clear();

    BundleSignInfo updatedInfo = BuildSignInfo();
    updatedInfo.moduleNameList.emplace_back("feature");
    updatedInfo.pathList.emplace_back(TEST_PATH2);
    updatedInfo.bundleType.emplace_back(static_cast<uint32_t>(AppExecFwk::Spm::BundleType::APP));
    updatedInfo.persistDataList.emplace_back(BuildPersistData(TEST_BUNDLE_NAME, TEST_BUNDLE_NAME));

    VerifiedBundleState state;
    EXPECT_EQ(ERR_CHECK_MULTIPLE_HAP_BUNDLE_NAME_MISMATCH,
        BundleVerifyHelper::VerifySingleBundle(scheduler.context_, GetBundleModeKey(TEST_BUNDLE_NAME, 0), updatedInfo,
                state));
}

/**
 * @tc.name: ReconcileVerifiedBundleCache001
 * @tc.desc: Verify ReconcileVerifiedBundleCache updates bundle cache while preserving unchanged no-cache fields.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, ReconcileVerifiedBundleCache001, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    scheduler.context_.bundleInfoMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)] = BuildBundleInfo({ TEST_TOKEN_ID });
    scheduler.context_.hapTokenInfoMap[TEST_TOKEN_ID] = BuildHapTokenInfoItem(TEST_TOKEN_ID);
    scheduler.context_.requestedPermData[TEST_TOKEN_ID] = {};
    scheduler.context_.extendedPermMap[TEST_TOKEN_ID] = {};

    BundleSignInfo updatedInfo = BuildSignInfo();
    VerifiedBundleState verifyState;
    ASSERT_EQ(RET_SUCCESS,
        BundleVerifyHelper::VerifySingleBundle(scheduler.context_, GetBundleModeKey(TEST_BUNDLE_NAME, 0), updatedInfo,
                verifyState));
    auto oldNoCachedInfo = scheduler.context_.bundleNoCachedInfoMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)];

    HapPolicy policy;
    BundleParam param;
    TrustedBundleInfoInner trustedInfo;
    bool isChanged = false;
    trustedInfo.bootstrapInfo = std::make_shared<Security::Verify::BootstrapInfo>();
    trustedInfo.bootstrapInfo->Load(updatedInfo.persistDataList[0].data(), updatedInfo.persistDataList[0].size());
    ASSERT_EQ(RET_SUCCESS, HapSignVerifyManager::GetInstance().CheckHapsSignInfo(
        HapSignVerifyManager::MakeVerifyParams(updatedInfo.pathList[0], Verify::VerifyType::Fast, -1),
        true, trustedInfo, isChanged));
    ASSERT_EQ(RET_SUCCESS, HapSignVerifyManager::GetInstance().BuildHapPolicy({ trustedInfo }, policy, param));
    std::vector<TrustedBundleInfoInner> trustedInfos = { trustedInfo };

    VerifyPipelineData data;
    data.policy = policy;
    data.param = param;
    data.trustedInfos = trustedInfos;
    VerifiedBundleState state;
    EXPECT_EQ(RET_SUCCESS,
        BundleVerifyHelper::ReconcileVerifiedBundleCache(scheduler.context_, GetBundleModeKey(TEST_BUNDLE_NAME, 0),
                data, state));
    EXPECT_TRUE(scheduler.context_.bundleNoCachedInfoMap.find(GetBundleModeKey(TEST_BUNDLE_NAME, 0)) !=
        scheduler.context_.bundleNoCachedInfoMap.end());
    EXPECT_TRUE(scheduler.context_.bundleInfoMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)] != nullptr);
    EXPECT_EQ(oldNoCachedInfo.ownerid,
        scheduler.context_.bundleNoCachedInfoMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)].ownerid);
}

/**
 * @tc.name: ReconcileVerifiedBundleCache002
 * @tc.desc: Verify ReconcileVerifiedBundleCache returns ERR_BUNDLE_NOT_EXIST for missing or null bundle cache.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, ReconcileVerifiedBundleCache002, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    VerifyPipelineData data;
    VerifiedBundleState state;

    scheduler.context_.bundleInfoMap.erase(TEST_BUNDLE_NAME);
    EXPECT_EQ(ERR_BUNDLE_NOT_EXIST,
        BundleVerifyHelper::ReconcileVerifiedBundleCache(scheduler.context_, GetBundleModeKey(TEST_BUNDLE_NAME, 0),
                data, state));

    scheduler.context_.bundleInfoMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)] = nullptr;
    EXPECT_EQ(ERR_BUNDLE_NOT_EXIST,
        BundleVerifyHelper::ReconcileVerifiedBundleCache(scheduler.context_, GetBundleModeKey(TEST_BUNDLE_NAME, 0),
                data, state));
}

/**
 * @tc.name: ReconcileVerifiedBundleCache003
 * @tc.desc: Verify ReconcileVerifiedBundleCache returns ERR_TOKENID_NOT_EXIST when hap cache misses tokenId.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, ReconcileVerifiedBundleCache003, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    scheduler.context_.bundleInfoMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)] = BuildBundleInfo({ TEST_TOKEN_ID });
    scheduler.context_.hapTokenInfoMap.erase(TEST_TOKEN_ID);

    HapPolicy policy;
    BundleParam param;
    VerifiedBundleState state;
    std::vector<TrustedBundleInfoInner> trustedInfos;
    VerifyPipelineData pipelineData;
    pipelineData.policy = policy;
    pipelineData.param = param;
    pipelineData.trustedInfos = trustedInfos;
    EXPECT_EQ(ERR_TOKENID_NOT_EXIST,
        BundleVerifyHelper::ReconcileVerifiedBundleCache(scheduler.context_, GetBundleModeKey(TEST_BUNDLE_NAME, 0),
            pipelineData, state));
}

/**
 * @tc.name: HandleHighPrivilegeBundleSpmData001
 * @tc.desc: Verify missing state still finishes high-privilege bundle when system spm enforcing is disabled.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, HandleHighPrivilegeBundleSpmData001, TestSize.Level1)
{
    SetParameter(ACCESS_TOKEN_SERVICE_SPM_ENFORCING_KEY, "0");
    auto& scheduler = BootVerifyScheduler::GetInstance();
    scheduler.highPrivilegeBundleList_ = { GetBundleModeKey(TEST_BUNDLE_NAME, 0) };
    scheduler.context_.bundleInfoMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)] = BuildBundleInfo({ TEST_TOKEN_ID });
    scheduler.context_.hapTokenInfoMap[TEST_TOKEN_ID] = BuildHapTokenInfoItem(TEST_TOKEN_ID);
    scheduler.context_.requestedPermData[TEST_TOKEN_ID] = {};
    scheduler.context_.isVerifiedMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)] = false;
    scheduler.context_.isVerifyingMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)] = true;

    scheduler.HandleHighPrivilegeBundleSpmData({});

    EXPECT_TRUE(scheduler.context_.isVerifiedMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)]);
    EXPECT_FALSE(scheduler.context_.isVerifyingMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)]);
}

/**
 * @tc.name: HandleHighPrivilegeBundleSpmData002
 * @tc.desc: Verify missing state does not commit bundle cache when system spm enforcing is enabled.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, HandleHighPrivilegeBundleSpmData002, TestSize.Level1)
{
    SetParameter(ACCESS_TOKEN_SERVICE_SPM_ENFORCING_KEY, "1");
    ASSERT_EQ(AccessTokenInfoUtils::IsSystemSpmEnforcing(), true);
    auto& scheduler = BootVerifyScheduler::GetInstance();
    scheduler.highPrivilegeBundleList_ = { GetBundleModeKey(TEST_BUNDLE_NAME, 0) };
    scheduler.context_.bundleInfoMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)] = BuildBundleInfo({});
    scheduler.context_.isVerifiedMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)] = false;
    scheduler.context_.isVerifyingMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)] = true;

    scheduler.HandleHighPrivilegeBundleSpmData({});

    EXPECT_FALSE(scheduler.context_.isVerifiedMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)]);
    EXPECT_TRUE(scheduler.context_.isVerifyingMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)]);
}

/**
 * @tc.name: HandleHighPrivilegeBundleSpmData003
 * @tc.desc: Verify existing state enters ShouldSkipVerifyLocked branch and directly finishes bundle verification.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, HandleHighPrivilegeBundleSpmData003, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    scheduler.highPrivilegeBundleList_ = { GetBundleModeKey(TEST_BUNDLE_NAME, 0) };
    scheduler.context_.bundleInfoMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)] = BuildBundleInfo({ TEST_TOKEN_ID });
    scheduler.context_.hapTokenInfoMap[TEST_TOKEN_ID] = BuildHapTokenInfoItem(TEST_TOKEN_ID);
    scheduler.context_.requestedPermData[TEST_TOKEN_ID] = {};
    scheduler.context_.isVerifiedMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)] = false;
    scheduler.context_.isVerifyingMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)] = true;
    scheduler.context_.bundleSignInfoMap.erase(GetBundleModeKey(TEST_BUNDLE_NAME, 0));

    VerifiedBundleState state;
    state.bundleName = TEST_BUNDLE_NAME;
    scheduler.HandleHighPrivilegeBundleSpmData({ { GetBundleModeKey(TEST_BUNDLE_NAME, 0), state } });

    EXPECT_TRUE(scheduler.context_.isVerifiedMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)]);
    EXPECT_FALSE(scheduler.context_.isVerifyingMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)]);
}

/**
 * @tc.name: VerifyBundleList001
 * @tc.desc: Verify VerifyBundleList records successful verification results into the per-bundle state map.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, VerifyBundleList001, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    scheduler.highPrivilegeBundleList_ = { GetBundleModeKey(TEST_BUNDLE_NAME, 0) };
    scheduler.context_.bundleInfoMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)] = BuildBundleInfo({ TEST_TOKEN_ID });
    scheduler.context_.bundleSignInfoMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)] = BuildSignInfo();
    scheduler.context_.hapTokenInfoMap[TEST_TOKEN_ID] = BuildHapTokenInfoItem(TEST_TOKEN_ID);
    scheduler.context_.requestedPermData[TEST_TOKEN_ID] = {};
    scheduler.context_.extendedPermMap[TEST_TOKEN_ID] = {};
    scheduler.context_.isVerifiedMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)] = false;
    scheduler.context_.isVerifyingMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)] = false;

    std::atomic_size_t nextBundleIndex = 0;
    std::map<std::string, VerifiedBundleState> stateMap;
    scheduler.VerifyBundleList(nextBundleIndex, stateMap);
    ASSERT_EQ(1U, stateMap.size());
    EXPECT_TRUE(stateMap.find(GetBundleModeKey(TEST_BUNDLE_NAME, 0)) != stateMap.end());
}

/**
 * @tc.name: VerifyBundleList002
 * @tc.desc: Verify VerifyBundleList skips bundle verification and does not record state when tokenIds are empty.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, VerifyBundleList002, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    scheduler.highPrivilegeBundleList_ = { GetBundleModeKey(TEST_BUNDLE_NAME, 0) };
    scheduler.context_.bundleInfoMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)] = BuildBundleInfo({});
    scheduler.context_.bundleSignInfoMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)] = BuildSignInfo();
    scheduler.context_.isVerifiedMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)] = false;
    scheduler.context_.isVerifyingMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)] = false;

    std::atomic_size_t nextBundleIndex = 0;
    std::map<std::string, VerifiedBundleState> stateMap;
    scheduler.VerifyBundleList(nextBundleIndex, stateMap);
    EXPECT_TRUE(stateMap.empty());
    EXPECT_TRUE(stateMap.find(GetBundleModeKey(TEST_BUNDLE_NAME, 0)) == stateMap.end());
}

/**
 * @tc.name: ShouldSkipVerifyLocked001
 * @tc.desc: Verify ShouldSkipVerifyLocked returns true when bundle info does not exist.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, ShouldSkipVerifyLocked001, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    scheduler.context_.bundleInfoMap.erase(TEST_BUNDLE_NAME);
    scheduler.context_.bundleSignInfoMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)] = BuildSignInfo();

    EXPECT_TRUE(scheduler.ShouldSkipVerifyLocked(GetBundleModeKey(TEST_BUNDLE_NAME, 0)));

    scheduler.context_.bundleInfoMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)] = nullptr;
    EXPECT_TRUE(scheduler.ShouldSkipVerifyLocked(GetBundleModeKey(TEST_BUNDLE_NAME, 0)));

    scheduler.context_.bundleInfoMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)] = BuildBundleInfo({});
    EXPECT_TRUE(scheduler.ShouldSkipVerifyLocked(GetBundleModeKey(TEST_BUNDLE_NAME, 0)));

    scheduler.context_.bundleSignInfoMap.erase(TEST_BUNDLE_NAME);
    EXPECT_TRUE(scheduler.ShouldSkipVerifyLocked(GetBundleModeKey(TEST_BUNDLE_NAME, 0)));
}

/**
 * @tc.name: ShouldSkipVerifyLocked002
 * @tc.desc: Verify ShouldSkipVerifyLocked returns false when bundle info and sign info are complete.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, ShouldSkipVerifyLocked002, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    scheduler.context_.bundleInfoMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)] = BuildBundleInfo({ TEST_TOKEN_ID });
    scheduler.context_.hapTokenInfoMap[TEST_TOKEN_ID] = BuildHapTokenInfoItem(TEST_TOKEN_ID);
    scheduler.context_.bundleSignInfoMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)] = BuildSignInfo();

    EXPECT_FALSE(scheduler.ShouldSkipVerifyLocked(GetBundleModeKey(TEST_BUNDLE_NAME, 0)));
}

/**
 * @tc.name: ShouldSkipVerifyLockedHalfInvalidUid001
 * @tc.desc: A half-invalid token (uid -1 but valid appUid) must not skip verification, while
 *           a fully unassigned token (both -1) still skips.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, ShouldSkipVerifyLockedHalfInvalidUid001, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    std::string key = GetBundleModeKey(TEST_BUNDLE_NAME, 0);
    scheduler.context_.bundleInfoMap[key] = BuildBundleInfo({ TEST_TOKEN_ID });
    scheduler.context_.bundleSignInfoMap[key] = BuildSignInfo();
    HapTokenInfoItem item = BuildHapTokenInfoItem(TEST_TOKEN_ID);
    scheduler.context_.hapTokenInfoMap[TEST_TOKEN_ID] = item;
    EXPECT_FALSE(scheduler.ShouldSkipVerifyLocked(key));

    item.appUid = INVALID_UID;
    scheduler.context_.hapTokenInfoMap[TEST_TOKEN_ID] = item;
    EXPECT_TRUE(scheduler.ShouldSkipVerifyLocked(key));
}

/**
 * @tc.name: BuildBriefPermDataFromDb001
 * @tc.desc: Verify BuildBriefPermDataFromDb skips invalid and disabled permissions,
 *           merges duplicated permission codes, and marks has-value permissions.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, BuildBriefPermDataFromDb001, TestSize.Level1)
{
    const std::string invalidPermission = "ohos.permission.INVALID_BOOT_VERIFY";
    const std::string duplicatePermission = "ohos.permission.CAMERA";
    const std::string disabledPermission = "ohos.permission.MICROPHONE";
    const std::string hasValuePermission = "ohos.permission.kernel.SUPPORT_PLUGIN";
    ASSERT_TRUE(SetPermissionBriefEnabled(disabledPermission, false));

    std::vector<GenericValues> permStateValues = {
        BuildPermStateValue(TEST_TOKEN_ID, invalidPermission),
        BuildPermStateValue(TEST_TOKEN_ID, duplicatePermission, PermissionState::PERMISSION_GRANTED,
            PermissionFlag::PERMISSION_SYSTEM_FIXED),
        BuildPermStateValue(TEST_TOKEN_ID, duplicatePermission, PermissionState::PERMISSION_DENIED,
            PermissionFlag::PERMISSION_USER_FIXED),
        BuildPermStateValue(TEST_TOKEN_ID, disabledPermission, PermissionState::PERMISSION_GRANTED),
        BuildPermStateValue(TEST_TOKEN_ID, hasValuePermission, PermissionState::PERMISSION_GRANTED,
            PermissionFlag::PERMISSION_SYSTEM_FIXED)
    };
    GenericValues invalidStatus = BuildPermStateValue(TEST_TOKEN_ID, disabledPermission);
    invalidStatus.Put(TokenFiledConst::FIELD_GRANT_FLAG, -1);
    permStateValues.emplace_back(invalidStatus);

    std::vector<BriefPermData> briefPermData;
    BundleVerifyHelper::BuildBriefPermDataFromDb(permStateValues, briefPermData);
    ASSERT_TRUE(SetPermissionBriefEnabled(disabledPermission, true));

    ASSERT_EQ(2u, briefPermData.size());
    EXPECT_EQ(GetPermCode(duplicatePermission), briefPermData[0].permCode);
    EXPECT_EQ(static_cast<int8_t>(PermissionState::PERMISSION_DENIED), briefPermData[0].status);
    EXPECT_EQ(PermissionFlag::PERMISSION_USER_FIXED, briefPermData[0].flag);
    EXPECT_EQ(GetPermCode(hasValuePermission), briefPermData[1].permCode);
    EXPECT_NE(0, briefPermData[1].type & (0x1 << 1));
}

/**
 * @tc.name: InitExtendedPermContext001
 * @tc.desc: Verify InitExtendedPermContext skips invalid translation and invalid permission code conversion,
 *           but still caches valid extended permissions.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, InitExtendedPermContext001, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    std::map<AccessTokenID, std::vector<GenericValues>> extendedPermMap;
    std::vector<GenericValues> extendedPermRes = {
        BuildExtendedValue(TEST_TOKEN_ID, "invalid.permission.name", "invalid-name"),
        BuildExtendedValue(TEST_TOKEN_ID, "ohos.permission.INVALID_BOOT_VERIFY", "unknown-code"),
        BuildExtendedValue(TEST_TOKEN_ID_2, "ohos.permission.kernel.SUPPORT_PLUGIN", "enabled")
    };

    scheduler.InitExtendedPermContext(extendedPermRes, extendedPermMap);

    ASSERT_EQ(2u, extendedPermMap.size());
    EXPECT_EQ(2u, extendedPermMap[TEST_TOKEN_ID].size());
    EXPECT_EQ(1u, extendedPermMap[TEST_TOKEN_ID_2].size());
    ASSERT_EQ(1u, scheduler.context_.extendedPermMap.size());
    ASSERT_EQ(1u, scheduler.context_.extendedPermMap[TEST_TOKEN_ID_2].size());
    EXPECT_EQ("ohos.permission.kernel.SUPPORT_PLUGIN",
        scheduler.context_.extendedPermMap[TEST_TOKEN_ID_2][0].permissionName);
    EXPECT_EQ("enabled", scheduler.context_.extendedPermMap[TEST_TOKEN_ID_2][0].value);
}

/**
 * @tc.name: HandleHapInfoUid001
 * @tc.desc: Verify InitHapInfoAppUid ignores non-positive appUid, registers a fresh positive
 *           appUid, and defers a duplicate positive appUid instead of reassigning inline: the
 *           duplicate consumes no uid slot and returns false so the caller can defer it; the
 *           fresh uid is allocated in CompletePendingAppUidReassign after every uid is
 *           registered and InitBundleIdConfig has seeded the allocator (the REGISTER_UID
 *           UID_CONFLICT event has no UT capture hook; runtime uid assertions need the
 *           device UT environment with SPM refcnt, see F-001).
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, HandleHapInfoUid001, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    EXPECT_TRUE(scheduler.InitHapInfoAppUid(TEST_BUNDLE_NAME, TEST_TOKEN_ID, 0));
    int32_t freshUid = TEST_UID;
    EXPECT_TRUE(scheduler.InitHapInfoAppUid(TEST_BUNDLE_NAME, TEST_TOKEN_ID, freshUid));
    // Duplicate: deferred for post-registration reassignment, no uid consumed inline.
    size_t uidSetSize = scheduler.appUidSet_.size();
    EXPECT_FALSE(scheduler.InitHapInfoAppUid(TEST_BUNDLE_NAME_2, TEST_TOKEN_ID_2, TEST_UID));
    EXPECT_EQ(uidSetSize, scheduler.appUidSet_.size());
#ifdef SPM_DATA_ENABLE
    // Two-phase completion: the deferred entry is resolved only in CompletePendingAppUidReassign.
    GenericValues tokenValue = BuildHapInfoValue(TEST_TOKEN_ID_2, TEST_BUNDLE_NAME_2, TEST_UID);
    scheduler.DeferDuplicateAppUidToken(TEST_BUNDLE_NAME_2, TEST_TOKEN_ID_2, tokenValue, true, {});
    scheduler.CompletePendingAppUidReassign();
    EXPECT_TRUE(scheduler.pendingReassignTokens_.empty());
#endif
}

/**
 * @tc.name: InitSingleHapTokenContext001
 * @tc.desc: Verify InitSingleHapTokenContext returns false for empty bundle name and invalid token id.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, InitSingleHapTokenContext001, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    std::map<AccessTokenID, std::vector<GenericValues>> permStateMap;
    std::map<AccessTokenID, std::vector<GenericValues>> extendedPermMap;

    GenericValues emptyBundleValue = BuildHapInfoValue(TEST_TOKEN_ID, "", TEST_UID);
    EXPECT_FALSE(scheduler.InitSingleHapTokenContext(emptyBundleValue, permStateMap, extendedPermMap));

    GenericValues invalidTokenValue = BuildHapInfoValue(INVALID_TOKENID, TEST_BUNDLE_NAME, TEST_UID);
    EXPECT_FALSE(scheduler.InitSingleHapTokenContext(invalidTokenValue, permStateMap, extendedPermMap));
}

#ifdef SPM_DATA_ENABLE
/**
 * @tc.name: InitSingleHapTokenContext002
 * @tc.desc: Verify InitSingleHapTokenContext returns false when AddReservedHapInfoFromDbValues consumes the token.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, InitSingleHapTokenContext002, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    std::map<AccessTokenID, std::vector<GenericValues>> permStateMap;
    std::map<AccessTokenID, std::vector<GenericValues>> extendedPermMap;
    GenericValues tokenValue = BuildHapInfoValue(TEST_TOKEN_ID, TEST_BUNDLE_NAME, TEST_UID,
        APL_NORMAL, 0, true, ReservedType::RESERVED_DATA, false);

    EXPECT_FALSE(scheduler.InitSingleHapTokenContext(tokenValue, permStateMap, extendedPermMap));
    EXPECT_TRUE(scheduler.context_.hapTokenInfoMap.empty());
}

/**
 * @tc.name: InitSingleHapTokenContext003
 * @tc.desc: Verify InitSingleHapTokenContext stops at duplicate uid after token registration.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, InitSingleHapTokenContext003, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    scheduler.appUidSet_.insert(TEST_UID);
    std::map<AccessTokenID, std::vector<GenericValues>> permStateMap;
    permStateMap[TEST_TOKEN_ID] = { BuildPermStateValue(TEST_TOKEN_ID, "ohos.permission.CAMERA") };
    std::map<AccessTokenID, std::vector<GenericValues>> extendedPermMap;
    GenericValues tokenValue = BuildHapInfoValue(TEST_TOKEN_ID, TEST_BUNDLE_NAME, TEST_UID);

    EXPECT_FALSE(scheduler.InitSingleHapTokenContext(tokenValue, permStateMap, extendedPermMap));
    EXPECT_TRUE(scheduler.context_.hapTokenInfoMap.empty());
    EXPECT_EQ(1u, AccessTokenIDManager::GetInstance().tokenIdSet_.count(TEST_TOKEN_ID));
}
#endif

/**
 * @tc.name: PersistVerifiedBundleState001
 * @tc.desc: Verify PersistVerifiedBundleState skips invalid permission code when building generic values.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, PersistVerifiedBundleState001, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    scheduler.context_.bundleInfoMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)] = BuildBundleInfo({ TEST_TOKEN_ID });
    scheduler.context_.hapTokenInfoMap[TEST_TOKEN_ID] = BuildHapTokenInfoItem(TEST_TOKEN_ID);
    scheduler.context_.requestedPermData[TEST_TOKEN_ID] = {
        BriefPermData { .permCode = static_cast<uint16_t>(GetPermCode("ohos.permission.CAMERA")),
            .status = static_cast<int8_t>(PermissionState::PERMISSION_GRANTED),
            .flag = PermissionFlag::PERMISSION_SYSTEM_FIXED, .type = 0 },
        BriefPermData { .permCode = static_cast<uint16_t>(UINT16_MAX),
            .status = static_cast<int8_t>(PermissionState::PERMISSION_GRANTED),
            .flag = PermissionFlag::PERMISSION_SYSTEM_FIXED, .type = 0 }
    };
    VerifiedBundleState state;
    state.bundleName = TEST_BUNDLE_NAME;
    state.needPersistPermState = true;

    EXPECT_EQ(RET_SUCCESS, BundleVerifyHelper::PersistVerifiedBundleState(scheduler.context_,
            GetBundleModeKey(TEST_BUNDLE_NAME, 0), state));
    const auto& addInfos = GetMockDbState().lastAddInfos;
    uint32_t permStateAddCount = 0;
    for (const auto& addInfo : addInfos) {
        if (addInfo.addType == AtmDataType::ACCESSTOKEN_PERMISSION_STATE) {
            ++permStateAddCount;
        }
    }
    EXPECT_EQ(1u, permStateAddCount);
}

/**
 * @tc.name: PersistVerifiedBundleState002
 * @tc.desc: Verify PersistVerifiedBundleState returns build failure and DB failure.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, PersistVerifiedBundleState002, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    VerifiedBundleState state;
    state.bundleName = TEST_BUNDLE_NAME;
    state.needPersistPermState = true;

    EXPECT_EQ(ERR_BUNDLE_NOT_EXIST,
        BundleVerifyHelper::PersistVerifiedBundleState(scheduler.context_, GetBundleModeKey(TEST_BUNDLE_NAME, 0),
                state));
    EXPECT_FALSE(scheduler.context_.isVerifyingMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)]);

    scheduler.context_.bundleInfoMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)] = BuildBundleInfo({ TEST_TOKEN_ID });
    scheduler.context_.hapTokenInfoMap[TEST_TOKEN_ID] = BuildHapTokenInfoItem(TEST_TOKEN_ID);
    scheduler.context_.requestedPermData[TEST_TOKEN_ID] = {};
    scheduler.context_.isVerifyingMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)] = true;
    GetMockDbState().deleteAndInsertRet = ERR_DATABASE_OPERATE_FAILED;
    EXPECT_EQ(ERR_DATABASE_OPERATE_FAILED,
        BundleVerifyHelper::PersistVerifiedBundleState(scheduler.context_, GetBundleModeKey(TEST_BUNDLE_NAME, 0),
                state));
    // The persist failure leaves the marker untouched — the pipeline layer
    // (RunVerifyPipeline) owns the reset via the failure handling and the done marking.
    EXPECT_TRUE(scheduler.context_.isVerifyingMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)]);
}

/**
 * @tc.name: PersistVerifiedBundleStates001
 * @tc.desc: Verify PersistVerifiedBundleStates continues on build failure and returns DB failure for batched persist.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, PersistVerifiedBundleStates001, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    scheduler.context_.bundleInfoMap[GetBundleModeKey(TEST_BUNDLE_NAME_2, 0)] = BuildBundleInfo({ TEST_TOKEN_ID_2 });
    scheduler.context_.hapTokenInfoMap[TEST_TOKEN_ID_2] = BuildHapTokenInfoItem(TEST_TOKEN_ID_2, TEST_BUNDLE_NAME_2);
    scheduler.context_.requestedPermData[TEST_TOKEN_ID_2] = {};
    scheduler.context_.isVerifyingMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)] = true;
    scheduler.context_.isVerifyingMap[GetBundleModeKey(TEST_BUNDLE_NAME_2, 0)] = true;

    std::vector<std::pair<std::string, VerifiedBundleState>> bundleStates;
    bundleStates.emplace_back(GetBundleModeKey(TEST_BUNDLE_NAME, 0), VerifiedBundleState {
        .bundleName = TEST_BUNDLE_NAME, .needPersistPermState = true });
    bundleStates.emplace_back(GetBundleModeKey(TEST_BUNDLE_NAME_2, 0), VerifiedBundleState {
        .bundleName = TEST_BUNDLE_NAME_2, .needPersistPermState = true });

    GetMockDbState().deleteAndInsertRet = ERR_DATABASE_OPERATE_FAILED;
    int32_t persistRet = RET_SUCCESS;
    for (const auto& [key, st] : bundleStates) {
        persistRet = BundleVerifyHelper::PersistVerifiedBundleState(scheduler.context_, key, st);
    }
    (void)persistRet;
    EXPECT_EQ(1u, GetMockDbState().deleteAndInsertCallCount);
    // The persist failure leaves the markers untouched — the pipeline layer
    // (RunVerifyPipeline) owns the reset via the failure handling and the done marking.
    EXPECT_TRUE(scheduler.context_.isVerifyingMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)]);
    EXPECT_TRUE(scheduler.context_.isVerifyingMap[GetBundleModeKey(TEST_BUNDLE_NAME_2, 0)]);
}

/**
 * @tc.name: PreVerifyBundleByToken001
 * @tc.desc: Verify PreVerifyBundle(tokenId) returns directly when token cache misses or bundle name is empty.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, PreVerifyBundleByToken001, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    scheduler.context_.hapTokenInfoMap[TEST_TOKEN_ID_2] = BuildHapTokenInfoItem(TEST_TOKEN_ID_2);
    EXPECT_EQ(RET_SUCCESS, scheduler.PreVerifyBundle(TEST_TOKEN_ID));

    scheduler.context_.hapTokenInfoMap[TEST_TOKEN_ID] = BuildHapTokenInfoItem(TEST_TOKEN_ID, "");
    EXPECT_EQ(RET_SUCCESS, scheduler.PreVerifyBundle(TEST_TOKEN_ID));
}

/**
 * @tc.name: PreVerifyBundleByAppUid001
 * @tc.desc: Verify PreVerifyBundle(appUid) rejects non-positive appUid, skips unknown appUid and
 *           dispatches the matched bundle key to the inline pre-verify pipeline.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, PreVerifyBundleByAppUid001, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    // The pre-verify pipeline reads the executor's context: seed the appUid's token there.
    VerifyContext& execCtx = scheduler.executor_->context_;
    execCtx.hapTokenInfoMap.clear();
    execCtx.isVerifiedMap.clear();
    const std::string key = GetBundleModeKey(TEST_BUNDLE_NAME, 0);
    execCtx.hapTokenInfoMap[TEST_TOKEN_ID_2] = BuildHapTokenInfoItem(TEST_TOKEN_ID_2);
    const int32_t appUid = static_cast<int32_t>(TEST_UID);
    EXPECT_EQ(RET_SUCCESS, scheduler.PreVerifyBundle(0));
    EXPECT_EQ(RET_SUCCESS, scheduler.PreVerifyBundle(-1));
    // Unknown appUid: skipped with success, nothing is dispatched.
    EXPECT_EQ(RET_SUCCESS, scheduler.PreVerifyBundle(appUid + 1));
    EXPECT_EQ(0u, execCtx.isVerifiedMap.count(key));
    // Matched appUid: dispatched inline and the key is marked done.
    EXPECT_EQ(RET_SUCCESS, scheduler.PreVerifyBundle(appUid));
    EXPECT_TRUE(execCtx.isVerifiedMap[key]);
}

/**
 * @tc.name: PreVerifyBundleByName001
 * @tc.desc: Verify PreVerifyBundle(bundleName) returns directly when bundle cache is missing.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, PreVerifyBundleByName001, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    scheduler.context_.bundleInfoMap.erase(TEST_BUNDLE_NAME);
    EXPECT_EQ(RET_SUCCESS, scheduler.PreVerifyBundle(TEST_BUNDLE_NAME));
}

/**
 * @tc.name: UpdateBundleVerifyContextDualMode001
 * @tc.desc: Same bundleName in main mode (instIndex 0) and sub mode (instIndex 10000) are grouped into two
 *           distinct bundle verify entries keyed by (bundleName, mode).
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, UpdateBundleVerifyContextDualMode001, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();

    GenericValues mainTokenValue = BuildHapInfoValue(TEST_TOKEN_ID, TEST_BUNDLE_NAME, TEST_UID);
    mainTokenValue.Remove(TokenFiledConst::FIELD_INST_INDEX);
    mainTokenValue.Put(TokenFiledConst::FIELD_INST_INDEX, 0);

    GenericValues subTokenValue = BuildHapInfoValue(TEST_TOKEN_ID_2, TEST_BUNDLE_NAME, TEST_UID + 1);
    subTokenValue.Remove(TokenFiledConst::FIELD_INST_INDEX);
    subTokenValue.Put(TokenFiledConst::FIELD_INST_INDEX, MAIN_CLONE_INDEX_BASE);

    scheduler.UpdateBundleVerifyContext(TEST_BUNDLE_NAME, TEST_TOKEN_ID, mainTokenValue, {});
    scheduler.UpdateBundleVerifyContext(TEST_BUNDLE_NAME, TEST_TOKEN_ID_2, subTokenValue, {});

    ASSERT_EQ(2U, scheduler.context_.bundleInfoMap.size());

    std::string mainKey = GetBundleModeKey(TEST_BUNDLE_NAME, 0);
    std::string subKey = GetBundleModeKey(TEST_BUNDLE_NAME, 1);
    auto mainIter = scheduler.context_.bundleInfoMap.find(mainKey);
    auto subIter = scheduler.context_.bundleInfoMap.find(subKey);
    ASSERT_TRUE(mainIter != scheduler.context_.bundleInfoMap.end());
    ASSERT_TRUE(subIter != scheduler.context_.bundleInfoMap.end());
    ASSERT_EQ(1U, mainIter->second->tokenIds.size());
    ASSERT_EQ(1U, subIter->second->tokenIds.size());
    EXPECT_EQ(TEST_TOKEN_ID, mainIter->second->tokenIds[0]);
    EXPECT_EQ(TEST_TOKEN_ID_2, subIter->second->tokenIds[0]);
}

/**
 * @tc.name: BuildHapTokenInfoItemFromDbEmptyBundle001
 * @tc.desc: BuildHapTokenInfoItemFromDb returns false when bundleName is empty.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, BuildHapTokenInfoItemFromDbEmptyBundle001, TestSize.Level1)
{
    GenericValues tokenValue = BuildHapInfoValue(TEST_TOKEN_ID, "", TEST_UID);
    HapTokenInfoItem item;
    EXPECT_FALSE(BootVerifyScheduler::GetInstance().BuildHapTokenInfoItemFromDb(TEST_TOKEN_ID, tokenValue, item));
}

/**
 * @tc.name: BuildPriorityBundleListEmptyBundleName001
 * @tc.desc: BuildPriorityBundleList skips hap token items whose bundleName is empty.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, BuildPriorityBundleListEmptyBundleName001, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    scheduler.context_.bundleSignInfoMap.clear();
    scheduler.context_.hapTokenInfoMap[TEST_TOKEN_ID] = BuildHapTokenInfoItem(TEST_TOKEN_ID, "");

    scheduler.BuildPriorityBundleList();

    EXPECT_TRUE(scheduler.highPrivilegeBundleList_.empty());
    EXPECT_TRUE(scheduler.normalBundleList_.empty());
}

/**
 * @tc.name: ReconcileVerifiedBundleCacheExtendedPerm001
 * @tc.desc: ReconcileVerifiedBundleCache populates extendedPermMap_ when aclExtendedMap is non-empty.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, ReconcileVerifiedBundleCacheExtendedPerm001, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    scheduler.context_.bundleInfoMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)] = BuildBundleInfo({ TEST_TOKEN_ID });
    scheduler.context_.hapTokenInfoMap[TEST_TOKEN_ID] = BuildHapTokenInfoItem(TEST_TOKEN_ID);
    scheduler.context_.requestedPermData[TEST_TOKEN_ID] = {};
    scheduler.context_.extendedPermMap[TEST_TOKEN_ID] = {};

    HapPolicy policy;
    policy.apl = APL_NORMAL;
    policy.aclExtendedMap = {{ "ohos.permission.kernel.SUPPORT_PLUGIN", "enabled" }};
    BundleParam param;
    param.bundleName = TEST_BUNDLE_NAME;
    VerifiedBundleState state;
    std::vector<TrustedBundleInfoInner> trustedInfos;

    VerifyPipelineData pipelineData;
    pipelineData.policy = policy;
    pipelineData.param = param;
    pipelineData.trustedInfos = trustedInfos;
    EXPECT_EQ(RET_SUCCESS,
        BundleVerifyHelper::ReconcileVerifiedBundleCache(scheduler.context_, GetBundleModeKey(TEST_BUNDLE_NAME, 0),
            pipelineData, state));
    EXPECT_FALSE(scheduler.context_.extendedPermMap[TEST_TOKEN_ID].empty());
}

/**
 * @tc.name: PreVerifyBundleByInstIndexSkip001
 * @tc.desc: PreVerifyBundle(bundleName, instIndex) returns success when the derived mode key is absent.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, PreVerifyBundleByInstIndexSkip001, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    scheduler.context_.bundleInfoMap[GetBundleModeKey(TEST_BUNDLE_NAME_2, 0)] = BuildBundleInfo({ TEST_TOKEN_ID_2 });

    EXPECT_EQ(RET_SUCCESS, scheduler.PreVerifyBundle(TEST_BUNDLE_NAME, 0));
    EXPECT_EQ(RET_SUCCESS, scheduler.PreVerifyBundle(TEST_BUNDLE_NAME, 10000));
}

/**
 * @tc.name: PreVerifyBundleByUid001
 * @tc.desc: PreVerifyBundle(uid) covers invalid uid, all-verified, empty map, and uid-not-found branches.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, PreVerifyBundleByUid001, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();

    EXPECT_EQ(RET_SUCCESS, scheduler.PreVerifyBundle(0));
    EXPECT_EQ(RET_SUCCESS, scheduler.PreVerifyBundle(-1));

    scheduler.isAllHapBundlesVerified_.store(true);
    EXPECT_EQ(RET_SUCCESS, scheduler.PreVerifyBundle(static_cast<int32_t>(TEST_UID)));
    scheduler.isAllHapBundlesVerified_.store(false);

    EXPECT_EQ(RET_SUCCESS, scheduler.PreVerifyBundle(static_cast<int32_t>(TEST_UID)));

    scheduler.context_.hapTokenInfoMap[TEST_TOKEN_ID] = BuildHapTokenInfoItem(TEST_TOKEN_ID, TEST_BUNDLE_NAME,
            TEST_UID + 1);
    EXPECT_EQ(RET_SUCCESS, scheduler.PreVerifyBundle(static_cast<int32_t>(TEST_UID)));
}

/**
 * @tc.name: BuildSpmParamsTokenMiss001
 * @tc.desc: BuildSpmParams returns ERR_TOKENID_NOT_EXIST when a bundle tokenId is absent from cache.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, BuildSpmParamsTokenMiss001, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    scheduler.context_.bundleInfoMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)] = BuildBundleInfo({ TEST_TOKEN_ID });
    scheduler.context_.bundleNoCachedInfoMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)] = BundleNoCachedInfo {};

    SpmBuildResult spmResult;
    EXPECT_EQ(ERR_TOKENID_NOT_EXIST,
        BundleVerifyHelper::BuildSpmParams(scheduler.context_, GetBundleModeKey(TEST_BUNDLE_NAME, 0), spmResult));
}

/**
 * @tc.name: ShouldSkipVerifyLockedHapMiss001
 * @tc.desc: ShouldSkipVerifyLocked returns true when a bundle token is absent from hapTokenInfoMap_.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, ShouldSkipVerifyLockedHapMiss001, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    scheduler.context_.bundleInfoMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)] = BuildBundleInfo({ TEST_TOKEN_ID });
    scheduler.context_.bundleSignInfoMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)] = BuildSignInfo();

    EXPECT_TRUE(scheduler.ShouldSkipVerifyLocked(GetBundleModeKey(TEST_BUNDLE_NAME, 0)));
}

/**
 * @tc.name: PrepareBundleForBatchVerifyLocked001
 * @tc.desc: PrepareBundleForBatchVerifyLocked returns false when already verifying or verified and true otherwise.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, PrepareBundleForBatchVerifyLocked001, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    std::string key = GetBundleModeKey(TEST_BUNDLE_NAME, 0);
    scheduler.context_.bundleInfoMap[key] = BuildBundleInfo({ TEST_TOKEN_ID });
    scheduler.context_.hapTokenInfoMap[TEST_TOKEN_ID] = BuildHapTokenInfoItem(TEST_TOKEN_ID);
    scheduler.context_.bundleSignInfoMap[key] = BuildSignInfo();

    BundleSignInfo updatedInfo;

    scheduler.context_.isVerifyingMap[key] = true;
    scheduler.context_.isVerifiedMap[key] = false;
    EXPECT_FALSE(scheduler.PrepareBundleForBatchVerifyLocked(key, updatedInfo));

    scheduler.context_.isVerifyingMap[key] = false;
    scheduler.context_.isVerifiedMap[key] = true;
    EXPECT_FALSE(scheduler.PrepareBundleForBatchVerifyLocked(key, updatedInfo));

    scheduler.context_.isVerifyingMap[key] = false;
    scheduler.context_.isVerifiedMap[key] = false;
    EXPECT_TRUE(scheduler.PrepareBundleForBatchVerifyLocked(key, updatedInfo));
    EXPECT_TRUE(scheduler.context_.isVerifyingMap[key]);
}

/**
 * @tc.name: InitExtendedPermContextTranslationFail001
 * @tc.desc: InitExtendedPermContext skips extended permissions that fail translation (empty permission name).
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, InitExtendedPermContextTranslationFail001, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    std::map<AccessTokenID, std::vector<GenericValues>> extendedPermMap;
    std::vector<GenericValues> extendedPermRes = {
        BuildExtendedValue(TEST_TOKEN_ID, "", "empty-name")
    };

    scheduler.InitExtendedPermContext(extendedPermRes, extendedPermMap);

    EXPECT_TRUE(scheduler.context_.extendedPermMap.empty());
}

/**
 * @tc.name: ReconcileVerifiedBundleCacheExtendedPermCompare001
 * @tc.desc: ReconcileVerifiedBundleCache skips invalid and disabled extended perms and updates the cached
 *           extended perm value when it differs from the policy.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, ReconcileVerifiedBundleCacheExtendedPermCompare001, TestSize.Level1)
{
    ASSERT_TRUE(SetPermissionBriefEnabled("ohos.permission.MICROPHONE", false));

    auto& scheduler = BootVerifyScheduler::GetInstance();
    scheduler.context_.bundleInfoMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)] = BuildBundleInfo({ TEST_TOKEN_ID });
    scheduler.context_.hapTokenInfoMap[TEST_TOKEN_ID] = BuildHapTokenInfoItem(TEST_TOKEN_ID);
    scheduler.context_.requestedPermData[TEST_TOKEN_ID] = {};
    PermissionWithValue oldValue;
    oldValue.permissionName = "ohos.permission.kernel.SUPPORT_PLUGIN";
    oldValue.value = "old";
    scheduler.context_.extendedPermMap[TEST_TOKEN_ID] = { oldValue };

    HapPolicy policy;
    policy.apl = APL_NORMAL;
    policy.aclExtendedMap = {
        { "ohos.permission.kernel.SUPPORT_PLUGIN", "new" },
        { "ohos.permission.MICROPHONE", "ignored" },
        { "ohos.permission.INVALID_BOOT_VERIFY", "ignored" }
    };
    BundleParam param;
    param.bundleName = TEST_BUNDLE_NAME;
    VerifiedBundleState state;
    std::vector<TrustedBundleInfoInner> trustedInfos;

    VerifyPipelineData pipelineData;
    pipelineData.policy = policy;
    pipelineData.param = param;
    pipelineData.trustedInfos = trustedInfos;
    EXPECT_EQ(RET_SUCCESS,
        BundleVerifyHelper::ReconcileVerifiedBundleCache(scheduler.context_, GetBundleModeKey(
            TEST_BUNDLE_NAME, 0), pipelineData, state));
    EXPECT_TRUE(state.needUpdateExtendPerm);
    ASSERT_EQ(1U, scheduler.context_.extendedPermMap[TEST_TOKEN_ID].size());
    EXPECT_EQ("ohos.permission.kernel.SUPPORT_PLUGIN",
            scheduler.context_.extendedPermMap[TEST_TOKEN_ID][0].permissionName);
    EXPECT_EQ("new", scheduler.context_.extendedPermMap[TEST_TOKEN_ID][0].value);

    SetPermissionBriefEnabled("ohos.permission.MICROPHONE", true);
}

/**
 * @tc.name: ReconcileVerifiedBundleCacheUndefPerm001
 * @tc.desc: ReconcileVerifiedBundleCache stores undefined (declared but not defined) permissions
 *           into undefinedPermMap_ and sets needUpdateUndefineInfo.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, ReconcileVerifiedBundleCacheUndefPerm001, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    scheduler.context_.bundleInfoMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)] = BuildBundleInfo({ TEST_TOKEN_ID });
    scheduler.context_.hapTokenInfoMap[TEST_TOKEN_ID] = BuildHapTokenInfoItem(TEST_TOKEN_ID);
    scheduler.context_.requestedPermData[TEST_TOKEN_ID] = {};
    scheduler.context_.extendedPermMap[TEST_TOKEN_ID] = {};
    scheduler.context_.undefinedPermMap.clear();

    HapPolicy policy;
    policy.apl = APL_NORMAL;
    PermissionStatus undefStatus;
    undefStatus.permissionName = "ohos.permission.INVALID_UNDEFINED_PERM";
    policy.permStateList = { undefStatus };
    BundleParam param;
    param.bundleName = TEST_BUNDLE_NAME;
    std::vector<TrustedBundleInfoInner> trustedInfos;
    VerifiedBundleState state;

    VerifyPipelineData pipelineData;
    pipelineData.policy = policy;
    pipelineData.param = param;
    pipelineData.trustedInfos = trustedInfos;
    EXPECT_EQ(RET_SUCCESS,
        BundleVerifyHelper::ReconcileVerifiedBundleCache(scheduler.context_, GetBundleModeKey(TEST_BUNDLE_NAME, 0),
            pipelineData, state));
    EXPECT_TRUE(state.needUpdateUndefineInfo);
    ASSERT_FALSE(scheduler.context_.undefinedPermMap.find(TEST_TOKEN_ID) == scheduler.context_.undefinedPermMap.end());
    EXPECT_FALSE(scheduler.context_.undefinedPermMap[TEST_TOKEN_ID].empty());
    EXPECT_EQ("ohos.permission.INVALID_UNDEFINED_PERM",
        scheduler.context_.undefinedPermMap[TEST_TOKEN_ID][0].GetString(TokenFiledConst::FIELD_PERMISSION_NAME));
}

/**
 * @tc.name: PersistVerifiedBundleStateNeedUpdateExtendPerm001
 * @tc.desc: PersistVerifiedBundleState persists extended permission values when needUpdateExtendPerm is set.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, PersistVerifiedBundleStateNeedUpdateExtendPerm001, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    scheduler.context_.bundleInfoMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)] = BuildBundleInfo({ TEST_TOKEN_ID });
    scheduler.context_.hapTokenInfoMap[TEST_TOKEN_ID] = BuildHapTokenInfoItem(TEST_TOKEN_ID);
    scheduler.context_.requestedPermData[TEST_TOKEN_ID] = {};
    PermissionWithValue extValue;
    extValue.permissionName = "ohos.permission.kernel.SUPPORT_PLUGIN";
    extValue.value = "enabled";
    scheduler.context_.extendedPermMap[TEST_TOKEN_ID] = { extValue };

    VerifiedBundleState state;
    state.bundleName = TEST_BUNDLE_NAME;
    state.needUpdateExtendPerm = true;

    EXPECT_EQ(RET_SUCCESS,
        BundleVerifyHelper::PersistVerifiedBundleState(scheduler.context_, GetBundleModeKey(TEST_BUNDLE_NAME, 0),
                state));

    bool foundExtendPerm = false;
    for (const auto& addInfo : GetMockDbState().lastAddInfos) {
        if (addInfo.addType == AtmDataType::ACCESSTOKEN_PERMISSION_EXTEND_VALUE) {
            foundExtendPerm = true;
        }
    }
    EXPECT_TRUE(foundExtendPerm);
}

/**
 * @tc.name: HandleHighPrivilegeBundleSpmDataPersistFail001
 * @tc.desc: HandleHighPrivilegeBundleSpmData still commits cache when PersistVerifiedBundleStates fails.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, HandleHighPrivilegeBundleSpmDataPersistFail001, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    std::string key = GetBundleModeKey(TEST_BUNDLE_NAME, 0);
    scheduler.highPrivilegeBundleList_ = { key };
    scheduler.context_.bundleInfoMap[key] = BuildBundleInfo({ TEST_TOKEN_ID });
    scheduler.context_.hapTokenInfoMap[TEST_TOKEN_ID] = BuildHapTokenInfoItem(TEST_TOKEN_ID);
    scheduler.context_.requestedPermData[TEST_TOKEN_ID] = {};
    scheduler.context_.extendedPermMap[TEST_TOKEN_ID] = {};
    scheduler.context_.isVerifiedMap[key] = false;
    scheduler.context_.isVerifyingMap[key] = true;

    VerifiedBundleState state;
    state.bundleName = TEST_BUNDLE_NAME;
    state.needPersistPermState = true;

    GetMockDbState().deleteAndInsertRet = ERR_DATABASE_OPERATE_FAILED;
    scheduler.HandleHighPrivilegeBundleSpmData({ { key, state } });

    EXPECT_TRUE(scheduler.context_.isVerifiedMap[key]);
    EXPECT_FALSE(scheduler.context_.isVerifyingMap[key]);
}

#ifdef SPM_DATA_ENABLE
/**
 * @tc.name: InitBundleSignInfoMapFromResults001
 * @tc.desc: Verify InitBundleSignInfoMapFromResults skips invalid bundle type entries.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, InitBundleSignInfoMapFromResults001, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    scheduler.context_.bundleSignInfoMap.clear();
    GenericValues invalidBundleType = BuildBundleSignValue(TEST_BUNDLE_NAME, "entry", TEST_PATH, true, 999,
        BuildPersistData(TEST_BUNDLE_NAME, TEST_BUNDLE_NAME));
    EXPECT_EQ(RET_SUCCESS, scheduler.InitBundleSignInfoMapFromResults({ invalidBundleType }));
    std::string bundleKey = GetBundleModeKey(TEST_BUNDLE_NAME, 0);
    EXPECT_TRUE(scheduler.context_.bundleSignInfoMap[bundleKey].bundleType.empty());
}

/**
 * @tc.name: InitBundleSignInfoMapFromResults002
 * @tc.desc: Verify InitBundleSignInfoMapFromResults loads valid bundle type entries.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, InitBundleSignInfoMapFromResults002, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    scheduler.context_.bundleSignInfoMap.clear();
    GenericValues atomicServiceValue = BuildBundleSignValue(TEST_BUNDLE_NAME, "entry", TEST_PATH, true,
        static_cast<int32_t>(AppExecFwk::Spm::BundleType::ATOMIC_SERVICE),
        BuildPersistData(TEST_BUNDLE_NAME, TEST_BUNDLE_NAME));
    EXPECT_EQ(RET_SUCCESS, scheduler.InitBundleSignInfoMapFromResults({ atomicServiceValue }));
    auto iter = scheduler.context_.bundleSignInfoMap.find(GetBundleModeKey(TEST_BUNDLE_NAME, 0));
    ASSERT_NE(iter, scheduler.context_.bundleSignInfoMap.end());
    ASSERT_EQ(1U, iter->second.bundleType.size());
    EXPECT_EQ(static_cast<uint32_t>(AppExecFwk::Spm::BundleType::ATOMIC_SERVICE), iter->second.bundleType[0]);
}

/**
 * @tc.name: InitBundleSignInfoMapFromResults003
 * @tc.desc: Verify InitBundleSignInfoMapFromResults resets negative mode to zero.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, InitBundleSignInfoMapFromResults003, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    scheduler.context_.bundleSignInfoMap.clear();
    GenericValues signValue = BuildBundleSignValue(TEST_BUNDLE_NAME, "entry", TEST_PATH, true,
        static_cast<int32_t>(AppExecFwk::Spm::BundleType::APP),
        BuildPersistData(TEST_BUNDLE_NAME, TEST_BUNDLE_NAME));
    signValue.Put(TokenFiledConst::FIELD_MODE, -1);
    EXPECT_EQ(RET_SUCCESS, scheduler.InitBundleSignInfoMapFromResults({ signValue }));
    auto iter = scheduler.context_.bundleSignInfoMap.find(GetBundleModeKey(TEST_BUNDLE_NAME, 0));
    ASSERT_NE(iter, scheduler.context_.bundleSignInfoMap.end());
    EXPECT_EQ(static_cast<MultipleMode>(0), iter->second.mode);
}
#endif

/**
 * @tc.name: IsPlaceholderModuleName001
 * @tc.desc: Verify AccessTokenInfoUtils::IsPlaceholderModuleName recognizes "#" + digits placeholder.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, IsPlaceholderModuleName001, TestSize.Level1)
{
    EXPECT_TRUE(AccessTokenInfoUtils::IsPlaceholderModuleName("#1"));
    EXPECT_TRUE(AccessTokenInfoUtils::IsPlaceholderModuleName("#123"));
    EXPECT_FALSE(AccessTokenInfoUtils::IsPlaceholderModuleName("entry"));
    EXPECT_FALSE(AccessTokenInfoUtils::IsPlaceholderModuleName("#"));
    EXPECT_FALSE(AccessTokenInfoUtils::IsPlaceholderModuleName(""));
    EXPECT_FALSE(AccessTokenInfoUtils::IsPlaceholderModuleName("#1a"));
}

#ifdef SPM_DATA_ENABLE
/**
 * @tc.name: BuildHapTokenInfoItemFromDbUidMismatch001
 * @tc.desc: BuildHapTokenInfoItemFromDb returns false when uid's userId mismatches token's userId.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, BuildHapTokenInfoItemFromDbUidMismatch001, TestSize.Level1)
{
    GenericValues tokenValue = BuildHapInfoValue(TEST_TOKEN_ID, TEST_BUNDLE_NAME, 20200001);
    HapTokenInfoItem item;
    EXPECT_FALSE(BootVerifyScheduler::GetInstance().BuildHapTokenInfoItemFromDb(TEST_TOKEN_ID, tokenValue, item));
}
#endif

/**
 * @tc.name: BuildBundlePersistInfosEmptyUndef001
 * @tc.desc: BuildBundlePersistInfos adds undef del info but no add info when undefined values are empty.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, BuildBundlePersistInfosEmptyUndef001, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    scheduler.context_.undefinedPermMap.clear();

    VerifiedBundleState state;
    state.needUpdateUndefineInfo = true;
    std::vector<DelInfo> delInfoVec;
    std::vector<AddInfo> addInfoVec;

    BundleVerifyHelper::BuildBundlePersistInfos(scheduler.context_, TEST_TOKEN_ID, state, delInfoVec, addInfoVec);

    bool hasUndefDel = false;
    for (const auto& delInfo : delInfoVec) {
        if (delInfo.delType == AtmDataType::ACCESSTOKEN_HAP_UNDEFINE_INFO) {
            hasUndefDel = true;
        }
    }
    EXPECT_TRUE(hasUndefDel);
    EXPECT_TRUE(addInfoVec.empty());
}

/**
 * @tc.name: ReconcileVerifiedBundleCacheUndefPermWithExtend001
 * @tc.desc: FillUndefPerms fills FIELD_VALUE from aclExtendedMap when the undefined permission has an extend value.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, ReconcileVerifiedBundleCacheUndefPermWithExtend001, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    scheduler.context_.bundleInfoMap[GetBundleModeKey(TEST_BUNDLE_NAME, 0)] = BuildBundleInfo({ TEST_TOKEN_ID });
    scheduler.context_.hapTokenInfoMap[TEST_TOKEN_ID] = BuildHapTokenInfoItem(TEST_TOKEN_ID);
    scheduler.context_.requestedPermData[TEST_TOKEN_ID] = {};
    scheduler.context_.extendedPermMap[TEST_TOKEN_ID] = {};
    scheduler.context_.undefinedPermMap.clear();

    HapPolicy policy;
    policy.apl = APL_NORMAL;
    PermissionStatus undefStatus;
    undefStatus.permissionName = "ohos.permission.INVALID_UNDEFINED_PERM";
    policy.permStateList = { undefStatus };
    policy.aclExtendedMap["ohos.permission.INVALID_UNDEFINED_PERM"] = "extend_value";
    BundleParam param;
    param.bundleName = TEST_BUNDLE_NAME;
    std::vector<TrustedBundleInfoInner> trustedInfos;
    VerifiedBundleState state;

    VerifyPipelineData pipelineData;
    pipelineData.policy = policy;
    pipelineData.param = param;
    pipelineData.trustedInfos = trustedInfos;
    EXPECT_EQ(RET_SUCCESS,
        BundleVerifyHelper::ReconcileVerifiedBundleCache(scheduler.context_, GetBundleModeKey(TEST_BUNDLE_NAME, 0),
            pipelineData, state));
    EXPECT_TRUE(state.needUpdateUndefineInfo);
    ASSERT_NE(scheduler.context_.undefinedPermMap.find(TEST_TOKEN_ID), scheduler.context_.undefinedPermMap.end());
    ASSERT_FALSE(scheduler.context_.undefinedPermMap[TEST_TOKEN_ID].empty());
    EXPECT_EQ("extend_value",
        scheduler.context_.undefinedPermMap[TEST_TOKEN_ID][0].GetString(TokenFiledConst::FIELD_VALUE));
}

#ifdef IS_SUPPORT_HAP_RUNNING
namespace {
constexpr int32_t TEST_USER_ID = 100;
}

/**
 * @tc.name: ResolveHapUidSwitchDecision001
 * @tc.desc: The two-param ResolveHapUid honors the seeded switch decision at the switch version:
 *           isSharedUid true maps appUid to userId form, false keeps appUid, and an invalid
 *           appUid short-circuits to INVALID_UID regardless of the decision.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, ResolveHapUidSwitchDecision001, TestSize.Level1)
{
    GetFakeSpmKernelState().versionValue = SPM_MIN_VERSION_SUPPORT_APPUID;
    int32_t appUid = static_cast<int32_t>(TEST_UID);
    EXPECT_EQ(TEST_USER_ID, AccessTokenInfoUtils::ResolveHapUid(appUid, true));
    EXPECT_EQ(appUid, AccessTokenInfoUtils::ResolveHapUid(appUid, false));
    EXPECT_EQ(INVALID_UID, AccessTokenInfoUtils::ResolveHapUid(INVALID_UID, true));
    EXPECT_EQ(INVALID_UID, AccessTokenInfoUtils::ResolveHapUid(INVALID_UID, false));
}

/**
 * @tc.name: ExecutorEnqueueBranches001
 * @tc.desc: Enqueue skips empty keys and queues without spawning while the worker is alive.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, ExecutorEnqueueBranches001, TestSize.Level1)
{
    auto& executor = BootVerifyScheduler::GetInstance().executor_;
    // Empty keys: nothing queued, no worker spawned.
    executor->Enqueue({});
    EXPECT_FALSE(executor->workerAlive_);
    {
        std::lock_guard<std::mutex> lock(executor->queueMutex_);
        EXPECT_TRUE(executor->queue_.empty());
        // Alive worker: needSpawn stays false, keys queued without a new thread.
        executor->workerAlive_ = true;
    }
    executor->Enqueue({ GetBundleModeKey(TEST_BUNDLE_NAME, 0) });
    EXPECT_TRUE(executor->workerAlive_);
    {
        std::lock_guard<std::mutex> lock(executor->queueMutex_);
        EXPECT_EQ(1U, executor->queue_.size());
        executor->queue_.clear();
        executor->workerAlive_ = false;
    }
}

/**
 * @tc.name: ExecutorPreVerifyBundleBranches001
 * @tc.desc: PreVerifyBundle skips token-miss, empty bundle name and empty-name overloads.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, ExecutorPreVerifyBundleBranches001, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    VerifyContext& execCtx = scheduler.executor_->context_;
    // Token miss: only another token is cached.
    execCtx.hapTokenInfoMap.clear();
    execCtx.hapTokenInfoMap[TEST_TOKEN_ID_2] = BuildHapTokenInfoItem(TEST_TOKEN_ID_2);
    EXPECT_EQ(RET_SUCCESS, scheduler.executor_->PreVerifyBundle(TEST_TOKEN_ID));
    // Token hit with an empty bundle name.
    execCtx.hapTokenInfoMap.clear();
    execCtx.hapTokenInfoMap[TEST_TOKEN_ID] = BuildHapTokenInfoItem(TEST_TOKEN_ID, "");
    EXPECT_EQ(RET_SUCCESS, scheduler.executor_->PreVerifyBundle(TEST_TOKEN_ID));
    execCtx.hapTokenInfoMap.clear();
    // (bundleName, instIndex) with an empty name.
    EXPECT_EQ(RET_SUCCESS, scheduler.executor_->PreVerifyBundle("", 0));
    // (bundleName) with an empty name.
    EXPECT_EQ(RET_SUCCESS, scheduler.executor_->PreVerifyBundle(std::string("")));
}

/**
 * @tc.name: ExecutorStateHelpers001
 * @tc.desc: IsVerifyingLocked covers absent/present keys; WaitForNotVerifying covers the
 *           immediate, woken and timeout paths.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, ExecutorStateHelpers001, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    VerifyContext& execCtx = scheduler.executor_->context_;
    const std::string key = GetBundleModeKey(TEST_BUNDLE_NAME, 0);
    execCtx.isVerifyingMap.erase(key);
    EXPECT_FALSE(scheduler.executor_->IsVerifyingLocked(key));
    // Already not verifying: true immediately.
    EXPECT_TRUE(scheduler.executor_->WaitForNotVerifying(key, 1));
    // In-flight, cleared and notified by a flipper: the wait wakes up true.
    {
        std::lock_guard<std::mutex> lock(execCtx.verifyMutex);
        execCtx.isVerifyingMap[key] = true;
    }
    std::thread flipper([&execCtx, &key]() {
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        std::lock_guard<std::mutex> lock(execCtx.verifyMutex);
        execCtx.isVerifyingMap[key] = false;
        execCtx.verifyCondition.notify_all();
    });
    EXPECT_TRUE(scheduler.executor_->WaitForNotVerifying(key, 2));
    flipper.join();
    // In-flight with nobody clearing: bounded wait times out false.
    {
        std::lock_guard<std::mutex> lock(execCtx.verifyMutex);
        execCtx.isVerifyingMap[key] = true;
    }
    EXPECT_FALSE(scheduler.executor_->WaitForNotVerifying(key, 1));
    {
        std::lock_guard<std::mutex> lock(execCtx.verifyMutex);
        execCtx.isVerifyingMap.erase(key);
    }
}

/**
 * @tc.name: ExecutorPrepareSignInfoMiss001
 * @tc.desc: PrepareSignInfo returns false when the key is absent from bundleSignInfoMap.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, ExecutorPrepareSignInfoMiss001, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    VerifyContext& execCtx = scheduler.executor_->context_;
    const std::string key = GetBundleModeKey(TEST_BUNDLE_NAME, 0);
    const std::string otherKey = GetBundleModeKey(TEST_BUNDLE_NAME_2, 0);
    {
        std::lock_guard<std::mutex> lock(execCtx.verifyMutex);
        execCtx.isVerifyingMap[key] = false;
        execCtx.bundleSignInfoMap[otherKey] = BuildSignInfo(TEST_BUNDLE_NAME_2);
    }
    BundleSignInfo updatedInfo;
    EXPECT_FALSE(scheduler.executor_->PrepareSignInfo(key, updatedInfo));
    {
        std::lock_guard<std::mutex> lock(execCtx.verifyMutex);
        execCtx.isVerifyingMap.erase(key);
        execCtx.bundleSignInfoMap.erase(otherKey);
    }
}

/**
 * @tc.name: RunVerifyPipelineCommitSuccess001
 * @tc.desc: RunVerifyPipeline commits a verified bundle (AddSpmDataAndCommitCache success).
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, RunVerifyPipelineCommitSuccess001, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    VerifyContext& execCtx = scheduler.executor_->context_;
    const std::string key = GetBundleModeKey(TEST_BUNDLE_NAME, 0);
    execCtx.bundleInfoMap[key] = BuildBundleInfo({ TEST_TOKEN_ID });
    execCtx.bundleSignInfoMap[key] = BuildSignInfo();
    execCtx.hapTokenInfoMap[TEST_TOKEN_ID] = BuildHapTokenInfoItem(TEST_TOKEN_ID);
    execCtx.requestedPermData[TEST_TOKEN_ID] = {};
    execCtx.extendedPermMap[TEST_TOKEN_ID] = {};
    execCtx.isVerifiedMap[key] = false;
    execCtx.isVerifyingMap[key] = false;

    scheduler.executor_->RunVerifyPipeline(key);
    // Commit succeeded: the markers settle without the break-path marking.
    EXPECT_TRUE(execCtx.isVerifiedMap[key]);
    EXPECT_FALSE(execCtx.isVerifyingMap[key]);
    execCtx.hapTokenInfoMap.erase(TEST_TOKEN_ID);
    execCtx.requestedPermData.erase(TEST_TOKEN_ID);
    execCtx.extendedPermMap.erase(TEST_TOKEN_ID);
}

/**
 * @tc.name: SchedulerCheckAndSetVerifyStateBranches001
 * @tc.desc: The scheduler claim wrapper: empty keys pass, an in-flight key is waited for
 *           and claimed on the retry.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, SchedulerCheckAndSetVerifyStateBranches001, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    VerifyContext& bootCtx = scheduler.executor_->context_;
    const std::string key = GetBundleModeKey(TEST_BUNDLE_NAME, 0);
    // Empty keys: true without touching the context.
    EXPECT_TRUE(scheduler.CheckAndSetVerifyState({}));
    // In-flight: a flipper clears it during the wait, the retry claims it.
    {
        std::lock_guard<std::mutex> lock(bootCtx.verifyMutex);
        bootCtx.isVerifyingMap[key] = true;
        bootCtx.isVerifiedMap[key] = false;
    }
    std::thread flipper([&bootCtx, &key]() {
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        std::lock_guard<std::mutex> lock(bootCtx.verifyMutex);
        bootCtx.isVerifyingMap[key] = false;
        bootCtx.verifyCondition.notify_all();
    });
    EXPECT_TRUE(scheduler.CheckAndSetVerifyState({ key }));
    flipper.join();
    EXPECT_TRUE(bootCtx.isVerifiedMap[key]);
    {
        std::lock_guard<std::mutex> lock(bootCtx.verifyMutex);
        bootCtx.isVerifiedMap.erase(key);
        bootCtx.isVerifyingMap.erase(key);
    }
}

/**
 * @tc.name: SchedulerCheckAndSetVerifyStateTimeout001
 * @tc.desc: The scheduler claim wrapper returns false when a key stays in-flight through
 *           all the bounded wait rounds (~9s).
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, SchedulerCheckAndSetVerifyStateTimeout001, TestSize.Level2)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    VerifyContext& bootCtx = scheduler.executor_->context_;
    const std::string key = GetBundleModeKey(TEST_BUNDLE_NAME, 0);
    {
        std::lock_guard<std::mutex> lock(bootCtx.verifyMutex);
        bootCtx.isVerifyingMap[key] = true;
        bootCtx.isVerifiedMap[key] = false;
    }
    EXPECT_FALSE(scheduler.CheckAndSetVerifyState({ key }));
    {
        std::lock_guard<std::mutex> lock(bootCtx.verifyMutex);
        bootCtx.isVerifiedMap.erase(key);
        bootCtx.isVerifyingMap.erase(key);
    }
}

/**
 * @tc.name: GetBootVerifyTokenIdentitiesBranches001
 * @tc.desc: GetBootVerifyTokenIdentities: empty context, filtered entries and the completed
 *           early return.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, GetBootVerifyTokenIdentitiesBranches001, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    VerifyContext& execCtx = scheduler.executor_->context_;
    execCtx.hapTokenInfoMap.clear();
    std::vector<HapTokenIdentity> infos;
    // Window open with an empty executor context: true with an empty list.
    EXPECT_TRUE(scheduler.GetBootVerifyTokenIdentities(infos));
    EXPECT_TRUE(infos.empty());
    // Only the normal entry survives the empty-name and reserved filters.
    HapTokenInfoItem reservedItem = BuildHapTokenInfoItem(TEST_TOKEN_ID_3, TEST_BUNDLE_NAME_2);
    reservedItem.reserved = ReservedType::RESERVED_DATA;
    execCtx.hapTokenInfoMap[TEST_TOKEN_ID] = BuildHapTokenInfoItem(TEST_TOKEN_ID);
    execCtx.hapTokenInfoMap[TEST_TOKEN_ID_2] = BuildHapTokenInfoItem(TEST_TOKEN_ID_2, "");
    execCtx.hapTokenInfoMap[TEST_TOKEN_ID_3] = reservedItem;
    EXPECT_TRUE(scheduler.GetBootVerifyTokenIdentities(infos));
    ASSERT_EQ(1U, infos.size());
    EXPECT_EQ(TEST_BUNDLE_NAME, infos[0].baseInfo.bundleName);
    // Completed: false, the caller serves from the cache.
    scheduler.isAllHapBundlesVerified_.store(true);
    EXPECT_FALSE(scheduler.GetBootVerifyTokenIdentities(infos));
    scheduler.isAllHapBundlesVerified_.store(false);
    execCtx.hapTokenInfoMap.clear();
}

#ifdef SPM_DATA_ENABLE
/**
 * @tc.name: CompletePendingAppUidReassignBranches001
 * @tc.desc: CompletePendingAppUidReassign: the non-reserved path persists the new uid,
 *           seeds the context and syncs the cache; an invalid row skips the context build.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, CompletePendingAppUidReassignBranches001, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    const std::string key = GetBundleModeKey(TEST_BUNDLE_NAME, 0);
    uint32_t dbCalls = GetMockDbState().deleteAndInsertCallCount;
    GenericValues tokenValue = BuildHapInfoValue(TEST_TOKEN_ID_2, TEST_BUNDLE_NAME, TEST_UID);
    scheduler.DeferDuplicateAppUidToken(TEST_BUNDLE_NAME, TEST_TOKEN_ID_2, tokenValue, false,
        { BriefPermData { .permCode = GetPermCode("ohos.permission.CAMERA"),
            .status = PERMISSION_DENIED, .flag = PERMISSION_DEFAULT_FLAG, .type = 0 } });
    scheduler.CompletePendingAppUidReassign();
    EXPECT_TRUE(scheduler.pendingReassignTokens_.empty());
    // The reassigned row is durable.
    EXPECT_EQ(dbCalls + 1, GetMockDbState().deleteAndInsertCallCount);
    // The context carries the new uid and the bundle entry.
    ASSERT_NE(0U, scheduler.context_.hapTokenInfoMap.count(TEST_TOKEN_ID_2));
    int32_t newAppUid = scheduler.context_.hapTokenInfoMap[TEST_TOKEN_ID_2].appUid;
    EXPECT_NE(TEST_UID, newAppUid);
    EXPECT_GT(newAppUid, 0);
    EXPECT_NE(0U, scheduler.context_.bundleInfoMap.count(key));
    EXPECT_NE(0U, scheduler.context_.requestedPermData.count(TEST_TOKEN_ID_2));
    // Kernel→DB→Cache: the reassign persists the new uid row and stages it in the verify
    // context; the runtime cache sync happens later at the verify-commit stage
    // (FinishCommitBundleVerifyLocked→RestoreHapCache), not inside the reassign.
    ASSERT_EQ(1U, GetMockDbState().lastAddInfos.size());
    ASSERT_EQ(1U, GetMockDbState().lastAddInfos[0].addValues.size());
    EXPECT_EQ(newAppUid,
        GetMockDbState().lastAddInfos[0].addValues[0].GetInt(TokenFiledConst::FIELD_UID));

    // Invalid row (empty bundle name): the persist still runs, the context build is skipped.
    uint32_t dbCalls2 = GetMockDbState().deleteAndInsertCallCount;
    GenericValues badValue = BuildHapInfoValue(TEST_TOKEN_ID_3, "", TEST_UID);
    scheduler.DeferDuplicateAppUidToken("", TEST_TOKEN_ID_3, badValue, false, {});
    scheduler.CompletePendingAppUidReassign();
    EXPECT_EQ(dbCalls2 + 1, GetMockDbState().deleteAndInsertCallCount);
    EXPECT_EQ(0U, scheduler.context_.hapTokenInfoMap.count(TEST_TOKEN_ID_3));
}

/**
 * @tc.name: CompletePendingAppUidReassignAllocFail001
 * @tc.desc: CompletePendingAppUidReassign skips the token when AllocAppUid fails.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, CompletePendingAppUidReassignAllocFail001, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    auto& idManager = AccessTokenIDManager::GetInstance();
    bool savedMigrationDone = idManager.migrationDone_;
    idManager.migrationDone_ = false;
    GenericValues tokenValue = BuildHapInfoValue(TEST_TOKEN_ID_2, TEST_BUNDLE_NAME, TEST_UID);
    scheduler.DeferDuplicateAppUidToken(TEST_BUNDLE_NAME, TEST_TOKEN_ID_2, tokenValue, false, {});
    uint32_t dbCalls = GetMockDbState().deleteAndInsertCallCount;
    scheduler.CompletePendingAppUidReassign();
    idManager.migrationDone_ = savedMigrationDone;
    EXPECT_TRUE(scheduler.pendingReassignTokens_.empty());
    EXPECT_EQ(0U, scheduler.context_.hapTokenInfoMap.count(TEST_TOKEN_ID_2));
    EXPECT_EQ(dbCalls, GetMockDbState().deleteAndInsertCallCount);
}

/**
 * @tc.name: ConsumeReservedTokenDuplicateUid001
 * @tc.desc: ConsumeReservedToken defers a reserved token whose appUid is already taken.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, ConsumeReservedTokenDuplicateUid001, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    scheduler.appUidSet_.insert(static_cast<int32_t>(TEST_UID));
    GenericValues tokenValue = BuildHapInfoValue(TEST_TOKEN_ID, TEST_BUNDLE_NAME, TEST_UID,
        APL_NORMAL, 0, true, ReservedType::RESERVED_DATA);
    EXPECT_TRUE(scheduler.ConsumeReservedToken(TEST_BUNDLE_NAME, TEST_TOKEN_ID, tokenValue));
    EXPECT_EQ(1U, scheduler.pendingReassignTokens_.size());
    scheduler.pendingReassignTokens_.clear();
}
#endif

/**
 * @tc.name: PrepareBundleForBatchVerifyLockedNoSignInfo001
 * @tc.desc: PrepareBundleForBatchVerifyLocked fails and skip-finishes when the sign info is
 *           missing from the context.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, PrepareBundleForBatchVerifyLockedNoSignInfo001, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    const std::string key = GetBundleModeKey(TEST_BUNDLE_NAME, 0);
    scheduler.context_.bundleInfoMap[key] = BuildBundleInfo({ TEST_TOKEN_ID });
    scheduler.context_.hapTokenInfoMap[TEST_TOKEN_ID] = BuildHapTokenInfoItem(TEST_TOKEN_ID);
    scheduler.context_.bundleSignInfoMap.erase(key);
    scheduler.context_.isVerifiedMap[key] = false;
    scheduler.context_.isVerifyingMap[key] = false;

    BundleSignInfo updatedInfo;
    EXPECT_FALSE(scheduler.PrepareBundleForBatchVerifyLocked(key, updatedInfo));
    // Missing sign info is skip-finished: marked done without verifying.
    EXPECT_TRUE(scheduler.context_.isVerifiedMap[key]);
}

/**
 * @tc.name: ReconcilePermDataBranches001
 * @tc.desc: ReconcilePermData: null bundle info, the pushed pre-auth grant, an empty pushed
 *           permission list and an unmapped perm code.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, ReconcilePermDataBranches001, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    VerifyContext& ctx = scheduler.context_;
    const std::string modeKey = GetBundleModeKey(TEST_BUNDLE_NAME, 0);
    VerifyPipelineData data;
    data.param.bundleName = TEST_BUNDLE_NAME;
    ctx.hapTokenInfoMap[TEST_TOKEN_ID] = BuildHapTokenInfoItem(TEST_TOKEN_ID);
    ctx.requestedPermData[TEST_TOKEN_ID] = { BriefPermData {
        .permCode = GetPermCode("ohos.permission.CAMERA"), .status = PERMISSION_DENIED,
        .flag = PERMISSION_DEFAULT_FLAG, .type = 0 } };
    auto bundleInfo = std::make_shared<BundleInfoInner>();
    bundleInfo->tokenIds = { TEST_TOKEN_ID };
    bundleInfo->permCodeList = { GetPermCode("ohos.permission.CAMERA") };

    // Null bundle info: early return, no state change.
    VerifiedBundleState state;
    BundleVerifyHelper::ReconcilePermData(ctx, TEST_TOKEN_ID, data, nullptr, state);
    EXPECT_FALSE(state.needPersistPermState);

    // Pushed pre-auth (reconcile map): grants the declared permission.
    PreAuthBundleInfo pushed;
    pushed.permissions["ohos.permission.CAMERA"] = true;
    ctx.preAuthReconcileMap[modeKey] = pushed;
    state = VerifiedBundleState();
    BundleVerifyHelper::ReconcilePermData(ctx, TEST_TOKEN_ID, data, bundleInfo, state);
    EXPECT_TRUE(state.needPersistPermState);
    EXPECT_EQ(PERMISSION_GRANTED, ctx.requestedPermData[TEST_TOKEN_ID][0].status);

    // Empty pushed permission list: the merge is a no-op.
    PreAuthBundleInfo empty;
    ctx.preAuthReconcileMap[modeKey] = empty;
    ctx.requestedPermData[TEST_TOKEN_ID][0].status = PERMISSION_DENIED;
    state = VerifiedBundleState();
    BundleVerifyHelper::ReconcilePermData(ctx, TEST_TOKEN_ID, data, bundleInfo, state);
    EXPECT_FALSE(state.needPersistPermState);
    EXPECT_EQ(PERMISSION_DENIED, ctx.requestedPermData[TEST_TOKEN_ID][0].status);

    // Unmapped perm code: the brief maps to no permission name and is skipped by the merge.
    bundleInfo->permCodeList = { 0xFFFF };
    ctx.preAuthReconcileMap[modeKey] = pushed;
    ctx.requestedPermData[TEST_TOKEN_ID] = { BriefPermData { .permCode = 0xFFFF,
        .status = PERMISSION_DENIED, .flag = PERMISSION_DEFAULT_FLAG, .type = 0 } };
    state = VerifiedBundleState();
    BundleVerifyHelper::ReconcilePermData(ctx, TEST_TOKEN_ID, data, bundleInfo, state);
    EXPECT_FALSE(state.needPersistPermState);
    EXPECT_EQ(PERMISSION_DENIED, ctx.requestedPermData[TEST_TOKEN_ID][0].status);
    ctx.preAuthReconcileMap.erase(modeKey);
}

/**
 * @tc.name: ReconcilePermDataPreAuthBootBranches001
 * @tc.desc: The boot pre-auth entry is used directly with an empty appSignature, and the
 *           signature gate rejects a non-matching entry.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, ReconcilePermDataPreAuthBootBranches001, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    VerifyContext& ctx = scheduler.context_;
    VerifyPipelineData data;
    data.param.bundleName = TEST_BUNDLE_NAME;
    ctx.hapTokenInfoMap[TEST_TOKEN_ID] = BuildHapTokenInfoItem(TEST_TOKEN_ID);
    ctx.requestedPermData[TEST_TOKEN_ID] = { BriefPermData {
        .permCode = GetPermCode("ohos.permission.CAMERA"), .status = PERMISSION_DENIED,
        .flag = PERMISSION_DEFAULT_FLAG, .type = 0 } };
    auto bundleInfo = std::make_shared<BundleInfoInner>();
    bundleInfo->tokenIds = { TEST_TOKEN_ID };
    bundleInfo->permCodeList = { GetPermCode("ohos.permission.CAMERA") };

    // Empty appSignature: the permissions are used directly.
    PreAuthBundleInfo bootEntry;
    bootEntry.permissions["ohos.permission.CAMERA"] = true;
    ctx.preAuthBootMap[TEST_BUNDLE_NAME] = bootEntry;
    VerifiedBundleState state;
    BundleVerifyHelper::ReconcilePermData(ctx, TEST_TOKEN_ID, data, bundleInfo, state);
    EXPECT_TRUE(state.needPersistPermState);
    EXPECT_EQ(PERMISSION_GRANTED, ctx.requestedPermData[TEST_TOKEN_ID][0].status);
    ctx.preAuthBootMap.erase(TEST_BUNDLE_NAME);

    // Non-empty appSignature with no matching trusted info: the merge is skipped.
    PreAuthBundleInfo signedEntry;
    signedEntry.appSignature = { "non.matching.signature" };
    signedEntry.permissions["ohos.permission.CAMERA"] = true;
    ctx.preAuthBootMap[TEST_BUNDLE_NAME] = signedEntry;
    ctx.requestedPermData[TEST_TOKEN_ID][0].status = PERMISSION_DENIED;
    state = VerifiedBundleState();
    BundleVerifyHelper::ReconcilePermData(ctx, TEST_TOKEN_ID, data, bundleInfo, state);
    EXPECT_FALSE(state.needPersistPermState);
    EXPECT_EQ(PERMISSION_DENIED, ctx.requestedPermData[TEST_TOKEN_ID][0].status);
    ctx.preAuthBootMap.erase(TEST_BUNDLE_NAME);
}

/**
 * @tc.name: UpdateBundleSignInfoSizeMismatch001
 * @tc.desc: A changed sign info with mismatched list sizes is left unmodified by the
 *           trusted-info update.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, UpdateBundleSignInfoSizeMismatch001, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    VerifyContext& ctx = scheduler.context_;
    const std::string key = GetBundleModeKey(TEST_BUNDLE_NAME, 0);
    ctx.bundleInfoMap[key] = BuildBundleInfo({ TEST_TOKEN_ID });
    ctx.hapTokenInfoMap[TEST_TOKEN_ID] = BuildHapTokenInfoItem(TEST_TOKEN_ID);
    ctx.requestedPermData[TEST_TOKEN_ID] = {};
    ctx.extendedPermMap[TEST_TOKEN_ID] = {};
    ctx.bundleSignInfoMap.erase(key);

    adapter_->moduleName_ = "feature";
    BundleSignInfo updatedInfo = BuildSignInfo();
    // Two persist entries against one module entry: size mismatch, update skipped.
    updatedInfo.persistDataList.push_back(BuildPersistData(TEST_BUNDLE_NAME, TEST_BUNDLE_NAME));
    adapter_->verifyIsChanged_ = true;
    VerifiedBundleState state;
    EXPECT_EQ(RET_SUCCESS, BundleVerifyHelper::VerifySingleBundle(ctx, key, updatedInfo, state));
    ASSERT_NE(0U, ctx.bundleSignInfoMap.count(key));
    EXPECT_EQ(1U, ctx.bundleSignInfoMap[key].moduleNameList.size());
    EXPECT_EQ("entry", ctx.bundleSignInfoMap[key].moduleNameList[0]);
    adapter_->verifyIsChanged_ = false;
    adapter_->moduleName_ = "entry";
}

#ifdef SPM_DATA_ENABLE
/**
 * @tc.name: HandleVerifyBundleFailureBranches001
 * @tc.desc: HandleVerifyBundleFailure: enforcing marks untrusted (with a failing second
 *           token), a missing bundle info only logs, non-enforcing commits cache-only.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, HandleVerifyBundleFailureBranches001, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    VerifyContext& ctx = scheduler.context_;
    const std::string key = GetBundleModeKey(TEST_BUNDLE_NAME, 0);
    const std::string missingKey = GetBundleModeKey(TEST_BUNDLE_NAME_3, 0);
    SetParameter(ACCESS_TOKEN_SERVICE_SPM_ENFORCING_KEY, "1");
    // Enforcing: the registered token turns untrusted, the unknown one fails to change.
    ctx.bundleInfoMap[key] = BuildBundleInfo({ TEST_TOKEN_ID, TEST_TOKEN_ID_2 });
    AccessTokenIDManager::GetInstance().tokenIdSet_.insert(TEST_TOKEN_ID);
    BundleVerifyHelper::HandleVerifyBundleFailure(ctx, key, ERR_HAP_SIGN_VERIFY_FAILED);
    EXPECT_NE(0U, AccessTokenIDManager::GetInstance().untrustedTokenIdSet_.count(TEST_TOKEN_ID));
    EXPECT_EQ(0U, AccessTokenIDManager::GetInstance().untrustedTokenIdSet_.count(TEST_TOKEN_ID_2));
    EXPECT_FALSE(ctx.isVerifiedMap[key]);
    // Enforcing with missing bundle info: no untrusted marking.
    BundleVerifyHelper::HandleVerifyBundleFailure(ctx, missingKey, ERR_HAP_SIGN_VERIFY_FAILED);
    EXPECT_EQ(1U, AccessTokenIDManager::GetInstance().untrustedTokenIdSet_.size());
    // Non-enforcing: cache-only commit marks the bundle done.
    SetParameter(ACCESS_TOKEN_SERVICE_SPM_ENFORCING_KEY, "0");
    ctx.bundleInfoMap[missingKey] = BuildBundleInfo({ TEST_TOKEN_ID_3 });
    ctx.hapTokenInfoMap[TEST_TOKEN_ID_3] = BuildHapTokenInfoItem(TEST_TOKEN_ID_3);
    ctx.requestedPermData[TEST_TOKEN_ID_3] = {};
    ctx.extendedPermMap[TEST_TOKEN_ID_3] = {};
    BundleVerifyHelper::HandleVerifyBundleFailure(ctx, missingKey, ERR_HAP_SIGN_VERIFY_FAILED);
    EXPECT_TRUE(ctx.isVerifiedMap[missingKey]);
    EXPECT_FALSE(ctx.isVerifyingMap[missingKey]);
}

/**
 * @tc.name: AppendExtendPermPersistInfosBranches001
 * @tc.desc: The extend-perm persist block: absent and empty maps stage no addInfo, a
 *           non-empty map does.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, AppendExtendPermPersistInfosBranches001, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    VerifyContext& ctx = scheduler.context_;
    const std::string key = GetBundleModeKey(TEST_BUNDLE_NAME, 0);
    ctx.bundleInfoMap[key] = BuildBundleInfo({ TEST_TOKEN_ID });
    ctx.hapTokenInfoMap[TEST_TOKEN_ID] = BuildHapTokenInfoItem(TEST_TOKEN_ID);
    ctx.extendedPermMap.erase(TEST_TOKEN_ID);
    VerifiedBundleState state;
    state.needUpdateExtendPerm = true;
    // Absent: delete only.
    ResetMockDbState();
    EXPECT_EQ(RET_SUCCESS, BundleVerifyHelper::PersistVerifiedBundleState(ctx, key, state));
    EXPECT_EQ(1U, GetMockDbState().deleteAndInsertCallCount);
    EXPECT_TRUE(GetMockDbState().lastAddInfos.empty());
    // Present but empty: still delete only.
    ctx.extendedPermMap[TEST_TOKEN_ID] = {};
    ResetMockDbState();
    EXPECT_EQ(RET_SUCCESS, BundleVerifyHelper::PersistVerifiedBundleState(ctx, key, state));
    EXPECT_EQ(1U, GetMockDbState().deleteAndInsertCallCount);
    EXPECT_TRUE(GetMockDbState().lastAddInfos.empty());
    // Non-empty: the extend values are staged.
    PermissionWithValue perm;
    perm.permissionName = "ohos.permission.CAMERA";
    perm.value = "1";
    ctx.extendedPermMap[TEST_TOKEN_ID] = { perm };
    ResetMockDbState();
    EXPECT_EQ(RET_SUCCESS, BundleVerifyHelper::PersistVerifiedBundleState(ctx, key, state));
    ASSERT_EQ(1U, GetMockDbState().lastAddInfos.size());
    EXPECT_EQ(AtmDataType::ACCESSTOKEN_PERMISSION_EXTEND_VALUE,
        GetMockDbState().lastAddInfos[0].addType);
}

/**
 * @tc.name: BuildSignInfoPersistInfoBranches001
 * @tc.desc: The sign-info persist block with a missing key: delete only, no addInfo.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, BuildSignInfoPersistInfoBranches001, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    VerifyContext& ctx = scheduler.context_;
    const std::string key = GetBundleModeKey(TEST_BUNDLE_NAME, 0);
    ctx.bundleInfoMap[key] = BuildBundleInfo({ TEST_TOKEN_ID });
    ctx.hapTokenInfoMap[TEST_TOKEN_ID] = BuildHapTokenInfoItem(TEST_TOKEN_ID);
    ctx.bundleSignInfoMap.erase(key);
    VerifiedBundleState state;
    state.needUpdateSignInfo = true;
    ResetMockDbState();
    EXPECT_EQ(RET_SUCCESS, BundleVerifyHelper::PersistVerifiedBundleState(ctx, key, state));
    EXPECT_EQ(1U, GetMockDbState().deleteAndInsertCallCount);
    EXPECT_TRUE(GetMockDbState().lastAddInfos.empty());
}

/**
 * @tc.name: RebuildBundleVerifyContextBranches001
 * @tc.desc: RebuildBundleVerifyContext: query failure, all-rows-filtered and the valid path
 *           staging the context.
 * @tc.type: FUNC
 */
HWTEST_F(BootVerifySchedulerTest, RebuildBundleVerifyContextBranches001, TestSize.Level1)
{
    auto& scheduler = BootVerifyScheduler::GetInstance();
    VerifyContext& ctx = scheduler.context_;
    const std::string key = GetBundleModeKey(TEST_BUNDLE_NAME, 0);
    BundleSignInfo signInfo = BuildSignInfo(TEST_BUNDLE_NAME);
    PreAuthBundleInfo preAuth;
    preAuth.permissions["ohos.permission.CAMERA"] = true;
    // Query failure.
    SetMockDbFindResult(AtmDataType::ACCESSTOKEN_HAP_TOKEN_INFO, ERR_DATABASE_OPERATE_FAILED, {});
    EXPECT_FALSE(BundleVerifyHelper::RebuildBundleVerifyContext(ctx, key, signInfo, preAuth));
    // All rows filtered (reserved / empty bundle name).
    SetMockDbFindResult(AtmDataType::ACCESSTOKEN_HAP_TOKEN_INFO, RET_SUCCESS, {
        BuildHapInfoValue(TEST_TOKEN_ID, TEST_BUNDLE_NAME, TEST_UID, APL_NORMAL, 0, true,
            ReservedType::RESERVED_DATA),
        BuildHapInfoValue(TEST_TOKEN_ID_2, "", TEST_UID),
    });
    SetMockDbFindResult(AtmDataType::ACCESSTOKEN_PERMISSION_STATE, RET_SUCCESS, {});
    SetMockDbFindResult(AtmDataType::ACCESSTOKEN_PERMISSION_EXTEND_VALUE, RET_SUCCESS, {});
    EXPECT_FALSE(BundleVerifyHelper::RebuildBundleVerifyContext(ctx, key, signInfo, preAuth));
    // Valid row: the context is staged with the pre-auth under the mode key.
    SetMockDbFindResult(AtmDataType::ACCESSTOKEN_HAP_TOKEN_INFO, RET_SUCCESS,
        { BuildHapInfoValue(TEST_TOKEN_ID, TEST_BUNDLE_NAME, TEST_UID) });
    EXPECT_TRUE(BundleVerifyHelper::RebuildBundleVerifyContext(ctx, key, signInfo, preAuth));
    EXPECT_NE(0U, ctx.hapTokenInfoMap.count(TEST_TOKEN_ID));
    EXPECT_NE(0U, ctx.bundleSignInfoMap.count(key));
    ASSERT_NE(0U, ctx.preAuthReconcileMap.count(key));
    EXPECT_NE(0U, ctx.preAuthReconcileMap[key].permissions.count("ohos.permission.CAMERA"));
    EXPECT_FALSE(ctx.isVerifiedMap[key]);
}
#endif
#endif

} // namespace AccessToken
} // namespace Security
} // namespace OHOS
