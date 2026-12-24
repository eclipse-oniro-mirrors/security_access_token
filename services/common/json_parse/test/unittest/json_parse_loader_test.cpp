/*
 * Copyright (c) 2025-2026 Huawei Device Co., Ltd.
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
#include <fcntl.h>
#include <memory>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include "securec.h"
#include "accesstoken_file_util.h"

#ifdef WITH_SELINUX
#include <policycoreutils.h>
#endif

#define private public
#include "json_parse_loader.h"
#undef private

using namespace testing::ext;

namespace OHOS {
namespace Security {
namespace AccessToken {
namespace {
constexpr const char* TEST_FILE_PATH = "/data/test/abcdefg.txt";
constexpr const char* PERMISSION_DEFINITION_EXT_FILE =
    "/etc/access_token/accesstoken_permission_definition_ext.txt";
constexpr const char* NATIVE_TOKEN_FILE = "/data/service/el0/access_token/nativetoken.json";
constexpr const char* NATIVE_TOKEN_DIR = "/data/service/el0/access_token";
}

class JsonParseLoaderTest : public testing::Test  {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();

    void SetUp();
    void TearDown();
};

static void BackupAndRestoreHelper(const char* filePath, const char* backupPath, bool isBackup)
{
    if (isBackup) {
        int srcFd = open(filePath, O_RDONLY);
        if (srcFd < 0) {
            return;
        }
        struct stat srcStat;
        fstat(srcFd, &srcStat);
        int dstFd = open(backupPath, O_WRONLY | O_CREAT | O_TRUNC, srcStat.st_mode & 0777);
        if (dstFd >= 0) {
            char buf[4096];
            ssize_t n;
            while ((n = read(srcFd, buf, sizeof(buf))) > 0) {
                write(dstFd, buf, n);
            }
            close(dstFd);
        }
        close(srcFd);
    } else {
        int srcFd = open(backupPath, O_RDONLY);
        if (srcFd < 0) {
            return;
        }
        int dstFd = open(filePath, O_WRONLY | O_TRUNC);
        if (dstFd < 0) {
            dstFd = open(filePath, O_WRONLY | O_CREAT | O_TRUNC, S_IRUSR | S_IWUSR | S_IRGRP);
        }
        if (dstFd >= 0) {
            char buf[4096];
            ssize_t n;
            while ((n = read(srcFd, buf, sizeof(buf))) > 0) {
                write(dstFd, buf, n);
            }
            close(dstFd);
        }
        close(srcFd);
        struct stat dirStat;
        if (stat(NATIVE_TOKEN_DIR, &dirStat) == 0) {
            chown(filePath, dirStat.st_uid, dirStat.st_gid);
            chmod(filePath, S_IRUSR | S_IWUSR | S_IRGRP);
        }
#ifdef WITH_SELINUX
        Restorecon(filePath);
#endif
    }
}

void JsonParseLoaderTest::SetUpTestCase()
{
    std::string backupPath = std::string(NATIVE_TOKEN_FILE) + ".testbak";
    BackupAndRestoreHelper(NATIVE_TOKEN_FILE, backupPath.c_str(), true);
    char bakPath[PATH_MAX] = {0};
    if (GetBakFilePath(NATIVE_TOKEN_FILE, bakPath, sizeof(bakPath)) == 0) {
        std::string bakBackup = std::string(bakPath) + ".testbak";
        BackupAndRestoreHelper(bakPath, bakBackup.c_str(), true);
    }
}

void JsonParseLoaderTest::TearDownTestCase()
{
    char bakPath[PATH_MAX] = {0};
    if (GetBakFilePath(NATIVE_TOKEN_FILE, bakPath, sizeof(bakPath)) == 0) {
        std::string bakBackup = std::string(bakPath) + ".testbak";
        BackupAndRestoreHelper(bakBackup.c_str(), bakPath, false);
        unlink(bakBackup.c_str());
    }
    std::string backupPath = std::string(NATIVE_TOKEN_FILE) + ".testbak";
    BackupAndRestoreHelper(backupPath.c_str(), NATIVE_TOKEN_FILE, false);
    unlink(backupPath.c_str());
}

void JsonParseLoaderTest::SetUp() {}

void JsonParseLoaderTest::TearDown()
{
    std::string backupPath = std::string(NATIVE_TOKEN_FILE) + ".testbak";
    BackupAndRestoreHelper(NATIVE_TOKEN_FILE, backupPath.c_str(), false);
}

/*
 * @tc.name: IsDirExsit
 * @tc.desc: IsDirExsit
 * @tc.type: FUNC
 * @tc.require: TDD coverage
 */
HWTEST_F(JsonParseLoaderTest, IsDirExsitTest001, TestSize.Level4)
{
    ConfigPolicLoader loader;
    EXPECT_FALSE(loader.IsDirExsit(""));
    int32_t fd = open(TEST_FILE_PATH, O_RDWR | O_CREAT);
    EXPECT_NE(-1, fd);

    EXPECT_FALSE(loader.IsDirExsit(TEST_FILE_PATH));
}

#ifdef CUSTOMIZATION_CONFIG_POLICY_ENABLE
/*
 * @tc.name: GetConfigValueFromFile
 * @tc.desc: GetConfigValueFromFile
 * @tc.type: FUNC
 * @tc.require: TDD coverage
 */
HWTEST_F(JsonParseLoaderTest, GetConfigValueFromFileTest001, TestSize.Level4)
{
    ConfigPolicLoader loader;
    AccessTokenConfigValue config;
    EXPECT_FALSE(loader.GetConfigValueFromFile(ConfigType::ACCESSTOKEN_SERVICE, "", config));
}

/*
 * @tc.name: GetAtCfgFromJson
 * @tc.desc: GetAtCfgFromJson without permission_manager_bundle_name
 * @tc.type: FUNC
 * @tc.require: TDD coverage
 */
HWTEST_F(JsonParseLoaderTest, GetAtCfgFromJsonTest001, TestSize.Level4)
{
    ConfigPolicLoader loader;
    AccessTokenConfigValue config;
    std::string testJson = "{\"privacy\":{\"permission_used_record_size_maximum\":10,"
        "\"permission_used_record_aging_time\":1,\"global_dialog_bundle_name\":\"test_bundle_name\","
        "\"global_dialog_ability_name\":\"test_ability_name\"},\"accesstoken\":{"
        "\"grant_ability_name\":\"test_ability_name\",\"grant_service_ability_name\":"
        "\"test_ability_name\",\"permission_state_sheet_ability_name\":\"test_ability_name\","
        "\"global_switch_sheet_ability_name\":\"test_ability_name\",\"temp_perm_cencle_time\":12345,"
        "\"application_setting_ability_name\":\"test_ability_name\",\"open_setting_ability_name\":"
        "\"test_ability_name\"},\"tokensync\":{\"send_request_repeat_times\":1}}";
    EXPECT_FALSE(loader.GetConfigValueFromFile(ConfigType::ACCESSTOKEN_SERVICE, testJson, config));
}

/*
 * @tc.name: GetAtCfgFromJson
 * @tc.desc: GetAtCfgFromJson without grant_ability_name
 * @tc.type: FUNC
 * @tc.require: TDD coverage
 */
HWTEST_F(JsonParseLoaderTest, GetAtCfgFromJsonTest002, TestSize.Level4)
{
    ConfigPolicLoader loader;
    AccessTokenConfigValue config;
    std::string testJson = "{\"privacy\":{\"permission_used_record_size_maximum\":10,"
        "\"permission_used_record_aging_time\":1,\"global_dialog_bundle_name\":\"test_bundle_name\","
        "\"global_dialog_ability_name\":\"test_ability_name\"},\"accesstoken\":{\"permission_manager_bundle_name\":"
        "\"test_bundle_name\",\"grant_service_ability_name\":"
        "\"test_ability_name\",\"permission_state_sheet_ability_name\":\"test_ability_name\","
        "\"global_switch_sheet_ability_name\":\"test_ability_name\",\"temp_perm_cencle_time\":12345,"
        "\"application_setting_ability_name\":\"test_ability_name\",\"open_setting_ability_name\":"
        "\"test_ability_name\"},\"tokensync\":{\"send_request_repeat_times\":1}}";
    EXPECT_FALSE(loader.GetConfigValueFromFile(ConfigType::ACCESSTOKEN_SERVICE, testJson, config));
}

/*
 * @tc.name: GetAtCfgFromJson
 * @tc.desc: GetAtCfgFromJson without grant_service_ability_name
 * @tc.type: FUNC
 * @tc.require: TDD coverage
 */
HWTEST_F(JsonParseLoaderTest, GetAtCfgFromJsonTest003, TestSize.Level4)
{
    ConfigPolicLoader loader;
    AccessTokenConfigValue config;
    std::string testJson = "{\"privacy\":{\"permission_used_record_size_maximum\":10,"
        "\"permission_used_record_aging_time\":1,\"global_dialog_bundle_name\":\"test_bundle_name\","
        "\"global_dialog_ability_name\":\"test_ability_name\"},\"accesstoken\":{\"permission_manager_bundle_name\":"
        "\"test_bundle_name\",\"grant_ability_name\":\"test_ability_name\","
        "\"permission_state_sheet_ability_name\":\"test_ability_name\","
        "\"global_switch_sheet_ability_name\":\"test_ability_name\",\"temp_perm_cencle_time\":12345,"
        "\"application_setting_ability_name\":\"test_ability_name\",\"open_setting_ability_name\":"
        "\"test_ability_name\"},\"tokensync\":{\"send_request_repeat_times\":1}}";
    EXPECT_FALSE(loader.GetConfigValueFromFile(ConfigType::ACCESSTOKEN_SERVICE, testJson, config));
}

/*
 * @tc.name: GetAtCfgFromJson
 * @tc.desc: GetAtCfgFromJson without permission_state_sheet_ability_name
 * @tc.type: FUNC
 * @tc.require: TDD coverage
 */
HWTEST_F(JsonParseLoaderTest, GetAtCfgFromJsonTest004, TestSize.Level4)
{
    ConfigPolicLoader loader;
    AccessTokenConfigValue config;
    std::string testJson = "{\"privacy\":{\"permission_used_record_size_maximum\":10,"
        "\"permission_used_record_aging_time\":1,\"global_dialog_bundle_name\":\"test_bundle_name\","
        "\"global_dialog_ability_name\":\"test_ability_name\"},\"accesstoken\":{\"permission_manager_bundle_name\":"
        "\"test_bundle_name\",\"grant_ability_name\":\"test_ability_name\",\"grant_service_ability_name\":"
        "\"test_ability_name\","
        "\"global_switch_sheet_ability_name\":\"test_ability_name\",\"temp_perm_cencle_time\":12345,"
        "\"application_setting_ability_name\":\"test_ability_name\",\"open_setting_ability_name\":"
        "\"test_ability_name\"},\"tokensync\":{\"send_request_repeat_times\":1}}";
    EXPECT_FALSE(loader.GetConfigValueFromFile(ConfigType::ACCESSTOKEN_SERVICE, testJson, config));
}

/*
 * @tc.name: GetAtCfgFromJson
 * @tc.desc: GetAtCfgFromJson without global_switch_sheet_ability_name
 * @tc.type: FUNC
 * @tc.require: TDD coverage
 */
HWTEST_F(JsonParseLoaderTest, GetAtCfgFromJsonTest005, TestSize.Level4)
{
    ConfigPolicLoader loader;
    AccessTokenConfigValue config;
    std::string testJson = "{\"privacy\":{\"permission_used_record_size_maximum\":10,"
        "\"permission_used_record_aging_time\":1,\"global_dialog_bundle_name\":\"test_bundle_name\","
        "\"global_dialog_ability_name\":\"test_ability_name\"},\"accesstoken\":{\"permission_manager_bundle_name\":"
        "\"test_bundle_name\",\"grant_ability_name\":\"test_ability_name\",\"grant_service_ability_name\":"
        "\"test_ability_name\",\"permission_state_sheet_ability_name\":\"test_ability_name\","
        "\"temp_perm_cencle_time\":12345,"
        "\"application_setting_ability_name\":\"test_ability_name\",\"open_setting_ability_name\":"
        "\"test_ability_name\"},\"tokensync\":{\"send_request_repeat_times\":1}}";
    EXPECT_FALSE(loader.GetConfigValueFromFile(ConfigType::ACCESSTOKEN_SERVICE, testJson, config));
}

/*
 * @tc.name: GetAtCfgFromJson
 * @tc.desc: GetAtCfgFromJson without temp_perm_cencle_time
 * @tc.type: FUNC
 * @tc.require: TDD coverage
 */
HWTEST_F(JsonParseLoaderTest, GetAtCfgFromJsonTest006, TestSize.Level4)
{
    ConfigPolicLoader loader;
    AccessTokenConfigValue config;
    std::string testJson = "{\"privacy\":{\"permission_used_record_size_maximum\":10,"
        "\"permission_used_record_aging_time\":1,\"global_dialog_bundle_name\":\"test_bundle_name\","
        "\"global_dialog_ability_name\":\"test_ability_name\"},\"accesstoken\":{\"permission_manager_bundle_name\":"
        "\"test_bundle_name\",\"grant_ability_name\":\"test_ability_name\",\"grant_service_ability_name\":"
        "\"test_ability_name\",\"permission_state_sheet_ability_name\":\"test_ability_name\","
        "\"global_switch_sheet_ability_name\":\"test_ability_name\","
        "\"application_setting_ability_name\":\"test_ability_name\",\"open_setting_ability_name\":"
        "\"test_ability_name\"},\"tokensync\":{\"send_request_repeat_times\":1}}";
    EXPECT_FALSE(loader.GetConfigValueFromFile(ConfigType::ACCESSTOKEN_SERVICE, testJson, config));
}

/*
 * @tc.name: GetPrivacyCfgFromJson
 * @tc.desc: GetPrivacyCfgFromJson without permission_used_record_size_maximum
 * @tc.type: FUNC
 * @tc.require: TDD coverage
 */
HWTEST_F(JsonParseLoaderTest, GetPrivacyCfgFromJsonTest001, TestSize.Level4)
{
    ConfigPolicLoader loader;
    AccessTokenConfigValue config;
    std::string testJson = "{\"privacy\":{"
        "\"permission_used_record_aging_time\":1,\"global_dialog_bundle_name\":\"test_bundle_name\","
        "\"global_dialog_ability_name\":\"test_ability_name\"},\"accesstoken\":{\"permission_manager_bundle_name\":"
        "\"test_bundle_name\",\"grant_ability_name\":\"test_ability_name\",\"grant_service_ability_name\":"
        "\"test_ability_name\",\"permission_state_sheet_ability_name\":\"test_ability_name\","
        "\"global_switch_sheet_ability_name\":\"test_ability_name\",\"temp_perm_cencle_time\":12345,"
        "\"application_setting_ability_name\":\"test_ability_name\",\"open_setting_ability_name\":"
        "\"test_ability_name\"},\"tokensync\":{\"send_request_repeat_times\":1}}";
    EXPECT_FALSE(loader.GetConfigValueFromFile(ConfigType::PRIVACY_SERVICE, testJson, config));
}

/*
 * @tc.name: GetPrivacyCfgFromJson
 * @tc.desc: GetPrivacyCfgFromJson without permission_used_record_aging_time
 * @tc.type: FUNC
 * @tc.require: TDD coverage
 */
HWTEST_F(JsonParseLoaderTest, GetPrivacyCfgFromJsonTest002, TestSize.Level4)
{
    ConfigPolicLoader loader;
    AccessTokenConfigValue config;
    std::string testJson = "{\"privacy\":{\"permission_used_record_size_maximum\":10,"
        "\"global_dialog_bundle_name\":\"test_bundle_name\","
        "\"global_dialog_ability_name\":\"test_ability_name\"},\"accesstoken\":{\"permission_manager_bundle_name\":"
        "\"test_bundle_name\",\"grant_ability_name\":\"test_ability_name\",\"grant_service_ability_name\":"
        "\"test_ability_name\",\"permission_state_sheet_ability_name\":\"test_ability_name\","
        "\"global_switch_sheet_ability_name\":\"test_ability_name\",\"temp_perm_cencle_time\":12345,"
        "\"application_setting_ability_name\":\"test_ability_name\",\"open_setting_ability_name\":"
        "\"test_ability_name\"},\"tokensync\":{\"send_request_repeat_times\":1}}";
    EXPECT_FALSE(loader.GetConfigValueFromFile(ConfigType::PRIVACY_SERVICE, testJson, config));
}

/*
 * @tc.name: GetPrivacyCfgFromJson
 * @tc.desc: GetPrivacyCfgFromJson without global_dialog_bundle_name
 * @tc.type: FUNC
 * @tc.require: TDD coverage
 */
HWTEST_F(JsonParseLoaderTest, GetPrivacyCfgFromJsonTest003, TestSize.Level4)
{
    ConfigPolicLoader loader;
    AccessTokenConfigValue config;
    std::string testJson = "{\"privacy\":{\"permission_used_record_size_maximum\":10,"
        "\"permission_used_record_aging_time\":1,"
        "\"global_dialog_ability_name\":\"test_ability_name\"},\"accesstoken\":{\"permission_manager_bundle_name\":"
        "\"test_bundle_name\",\"grant_ability_name\":\"test_ability_name\",\"grant_service_ability_name\":"
        "\"test_ability_name\",\"permission_state_sheet_ability_name\":\"test_ability_name\","
        "\"global_switch_sheet_ability_name\":\"test_ability_name\",\"temp_perm_cencle_time\":12345,"
        "\"application_setting_ability_name\":\"test_ability_name\",\"open_setting_ability_name\":"
        "\"test_ability_name\"},\"tokensync\":{\"send_request_repeat_times\":1}}";
    EXPECT_FALSE(loader.GetConfigValueFromFile(ConfigType::PRIVACY_SERVICE, testJson, config));
}

/*
 * @tc.name: GetPrivacyCfgFromJson
 * @tc.desc: GetPrivacyCfgFromJson without global_dialog_ability_name
 * @tc.type: FUNC
 * @tc.require: TDD coverage
 */
HWTEST_F(JsonParseLoaderTest, GetPrivacyCfgFromJsonTest004, TestSize.Level4)
{
    ConfigPolicLoader loader;
    AccessTokenConfigValue config;
    std::string testJson = "{\"privacy\":{\"permission_used_record_size_maximum\":10,"
        "\"permission_used_record_aging_time\":1,\"global_dialog_bundle_name\":\"test_bundle_name\""
        "},\"accesstoken\":{\"permission_manager_bundle_name\":"
        "\"test_bundle_name\",\"grant_ability_name\":\"test_ability_name\",\"grant_service_ability_name\":"
        "\"test_ability_name\",\"permission_state_sheet_ability_name\":\"test_ability_name\","
        "\"global_switch_sheet_ability_name\":\"test_ability_name\",\"temp_perm_cencle_time\":12345,"
        "\"application_setting_ability_name\":\"test_ability_name\",\"open_setting_ability_name\":"
        "\"test_ability_name\"},\"tokensync\":{\"send_request_repeat_times\":1}}";
    EXPECT_FALSE(loader.GetConfigValueFromFile(ConfigType::PRIVACY_SERVICE, testJson, config));
}

/*
 * @tc.name: GetCustomizedCfgFromJson
 * @tc.desc: GetCustomizedCfgFromJson with privacy camera_privacy_control_enhance true
 * @tc.type: FUNC
 * @tc.require: TDD coverage
 */
HWTEST_F(JsonParseLoaderTest, GetCustomizedCfgFromJsonTest001, TestSize.Level4)
{
    ConfigPolicLoader loader;
    AccessTokenConfigValue config;
    std::string testJson = "{\"accesstoken\":{},\"privacy\":{"
        "\"camera_privacy_control_enhance\":true}}";
    EXPECT_TRUE(loader.GetConfigValueFromFile(ConfigType::CUSTOMIZED_CONFIG, testJson, config));
    EXPECT_TRUE(config.customConfig.pCustomConfig.cameraPrivacyControlEnhanceEnable);
}

/*
 * @tc.name: GetCustomizedCfgFromJson
 * @tc.desc: GetCustomizedCfgFromJson with privacy section but without the switch, default false
 * @tc.type: FUNC
 * @tc.require: TDD coverage
 */
HWTEST_F(JsonParseLoaderTest, GetCustomizedCfgFromJsonTest002, TestSize.Level4)
{
    ConfigPolicLoader loader;
    AccessTokenConfigValue config;
    config.customConfig.pCustomConfig.cameraPrivacyControlEnhanceEnable = true;
    std::string testJson = "{\"accesstoken\":{},\"privacy\":{}}";
    EXPECT_TRUE(loader.GetConfigValueFromFile(ConfigType::CUSTOMIZED_CONFIG, testJson, config));
    EXPECT_FALSE(config.customConfig.pCustomConfig.cameraPrivacyControlEnhanceEnable);
}

/*
 * @tc.name: GetCustomizedCfgFromJson
 * @tc.desc: GetCustomizedCfgFromJson without privacy section, layer not hit
 * @tc.type: FUNC
 * @tc.require: TDD coverage
 */
HWTEST_F(JsonParseLoaderTest, GetCustomizedCfgFromJsonTest003, TestSize.Level4)
{
    ConfigPolicLoader loader;
    AccessTokenConfigValue config;
    config.customConfig.pCustomConfig.cameraPrivacyControlEnhanceEnable = true;
    std::string testJson = "{\"accesstoken\":{}}";
    EXPECT_FALSE(loader.GetConfigValueFromFile(ConfigType::CUSTOMIZED_CONFIG, testJson, config));
    EXPECT_TRUE(config.customConfig.pCustomConfig.cameraPrivacyControlEnhanceEnable);
}

/*
 * @tc.name: GetCustomizedCfgFromJson
 * @tc.desc: GetCustomizedCfgFromJson with non-bool switch value, hit with default false
 * @tc.type: FUNC
 * @tc.require: TDD coverage
 */
HWTEST_F(JsonParseLoaderTest, GetCustomizedCfgFromJsonTest004, TestSize.Level4)
{
    ConfigPolicLoader loader;
    AccessTokenConfigValue config;
    config.customConfig.pCustomConfig.cameraPrivacyControlEnhanceEnable = true;
    std::string testJson = "{\"privacy\":{\"camera_privacy_control_enhance\":\"true\"}}";
    EXPECT_TRUE(loader.GetConfigValueFromFile(ConfigType::CUSTOMIZED_CONFIG, testJson, config));
    EXPECT_FALSE(config.customConfig.pCustomConfig.cameraPrivacyControlEnhanceEnable);
}

/*
 * @tc.name: GetTokenSyncCfgFromJson
 * @tc.desc: GetTokenSyncCfgFromJson without send_request_repeat_times
 * @tc.type: FUNC
 * @tc.require: TDD coverage
 */
HWTEST_F(JsonParseLoaderTest, GetTokenSyncCfgFromJsonTest001, TestSize.Level4)
{
    ConfigPolicLoader loader;
    AccessTokenConfigValue config;
        std::string testJson = "{\"privacy\":{\"permission_used_record_size_maximum\":10,"
        "\"permission_used_record_aging_time\":1,\"global_dialog_bundle_name\":\"test_bundle_name\","
        "\"global_dialog_ability_name\":\"test_ability_name\"},\"accesstoken\":{\"permission_manager_bundle_name\":"
        "\"test_bundle_name\",\"grant_ability_name\":\"test_ability_name\",\"grant_service_ability_name\":"
        "\"test_ability_name\",\"permission_state_sheet_ability_name\":\"test_ability_name\","
        "\"global_switch_sheet_ability_name\":\"test_ability_name\",\"temp_perm_cencle_time\":12345,"
        "\"application_setting_ability_name\":\"test_ability_name\",\"open_setting_ability_name\":"
        "\"test_ability_name\"},\"tokensync\":{}}";
    EXPECT_FALSE(loader.GetConfigValueFromFile(ConfigType::TOKENSYNC_SERVICE, testJson, config));
}

/*
 * @tc.name: GetAtCfgFromJson
 * @tc.desc: GetAtCfgFromJson with automation_control_ability_name present
 * @tc.type: FUNC
 * @tc.require: TDD coverage
 */
HWTEST_F(JsonParseLoaderTest, GetAtCfgFromJsonTest009, TestSize.Level4)
{
    ConfigPolicLoader loader;
    AccessTokenConfigValue config;
    std::string testJson = "{\"accesstoken\":{\"permission_manager_bundle_name\":"
        "\"test_bundle_name\",\"grant_ability_name\":\"test_ability_name\",\"grant_service_ability_name\":"
        "\"test_ability_name\",\"permission_state_sheet_ability_name\":\"test_ability_name\","
        "\"global_switch_sheet_ability_name\":\"test_ability_name\",\"temp_perm_cencle_time\":12345,"
        "\"application_setting_ability_name\":\"test_ability_name\",\"open_setting_ability_name\":"
        "\"test_ability_name\",\"automation_control_ability_name\":\"test_ability_name\"}}";
    EXPECT_TRUE(loader.GetConfigValueFromFile(ConfigType::ACCESSTOKEN_SERVICE, testJson, config));
    EXPECT_EQ("test_ability_name", config.atConfig.automationControlAbilityName);
}

/*
 * @tc.name: GetAtCfgFromJson
 * @tc.desc: GetAtCfgFromJson without automation_control_ability_name, field stays empty
 * @tc.type: FUNC
 * @tc.require: TDD coverage
 */
HWTEST_F(JsonParseLoaderTest, GetAtCfgFromJsonTest010, TestSize.Level4)
{
    ConfigPolicLoader loader;
    AccessTokenConfigValue config;
    std::string testJson = "{\"accesstoken\":{\"permission_manager_bundle_name\":"
        "\"test_bundle_name\",\"grant_ability_name\":\"test_ability_name\",\"grant_service_ability_name\":"
        "\"test_ability_name\",\"permission_state_sheet_ability_name\":\"test_ability_name\","
        "\"global_switch_sheet_ability_name\":\"test_ability_name\",\"temp_perm_cencle_time\":12345,"
        "\"application_setting_ability_name\":\"test_ability_name\",\"open_setting_ability_name\":"
        "\"test_ability_name\"}}";
    EXPECT_TRUE(loader.GetConfigValueFromFile(ConfigType::ACCESSTOKEN_SERVICE, testJson, config));
    EXPECT_TRUE(config.atConfig.automationControlAbilityName.empty());
}

/*
 * @tc.name: GetAtCfgFromJson
 * @tc.desc: GetAtCfgFromJson with verify_priority_bundles present, array order preserved
 * @tc.type: FUNC
 * @tc.require: TDD coverage
 */
HWTEST_F(JsonParseLoaderTest, GetAtCfgFromJsonTest011, TestSize.Level4)
{
    ConfigPolicLoader loader;
    AccessTokenConfigValue config;
    std::string testJson = "{\"accesstoken\":{\"permission_manager_bundle_name\":"
        "\"test_bundle_name\",\"grant_ability_name\":\"test_ability_name\",\"grant_service_ability_name\":"
        "\"test_ability_name\",\"permission_state_sheet_ability_name\":\"test_ability_name\","
        "\"global_switch_sheet_ability_name\":\"test_ability_name\",\"temp_perm_cencle_time\":12345,"
        "\"application_setting_ability_name\":\"test_ability_name\",\"open_setting_ability_name\":"
        "\"test_ability_name\",\"verify_priority_bundles\":"
        "[\"bundle.second\",\"bundle.first\",\"bundle.third\"]}}";
    EXPECT_TRUE(loader.GetConfigValueFromFile(ConfigType::ACCESSTOKEN_SERVICE, testJson, config));
    ASSERT_EQ(3U, config.atConfig.verifyPriorityBundles.size());
    EXPECT_EQ("bundle.second", config.atConfig.verifyPriorityBundles[0]);
    EXPECT_EQ("bundle.first", config.atConfig.verifyPriorityBundles[1]);
    EXPECT_EQ("bundle.third", config.atConfig.verifyPriorityBundles[2]);
}

/*
 * @tc.name: GetAtCfgFromJson
 * @tc.desc: GetAtCfgFromJson without verify_priority_bundles, vector stays empty
 * @tc.type: FUNC
 * @tc.require: TDD coverage
 */
HWTEST_F(JsonParseLoaderTest, GetAtCfgFromJsonTest012, TestSize.Level4)
{
    ConfigPolicLoader loader;
    AccessTokenConfigValue config;
    std::string testJson = "{\"accesstoken\":{\"permission_manager_bundle_name\":"
        "\"test_bundle_name\",\"grant_ability_name\":\"test_ability_name\",\"grant_service_ability_name\":"
        "\"test_ability_name\",\"permission_state_sheet_ability_name\":\"test_ability_name\","
        "\"global_switch_sheet_ability_name\":\"test_ability_name\",\"temp_perm_cencle_time\":12345,"
        "\"application_setting_ability_name\":\"test_ability_name\",\"open_setting_ability_name\":"
        "\"test_ability_name\"}}";
    EXPECT_TRUE(loader.GetConfigValueFromFile(ConfigType::ACCESSTOKEN_SERVICE, testJson, config));
    EXPECT_TRUE(config.atConfig.verifyPriorityBundles.empty());
}
#endif // CUSTOMIZATION_CONFIG_POLICY_ENABLE
/*
 * @tc.name: ParserDlpPermsRawData
 * @tc.desc: ParserDlpPermsRawData
 * @tc.type: FUNC
 * @tc.require: TDD coverage
 */
HWTEST_F(JsonParseLoaderTest, ParserDlpPermsRawDataTest001, TestSize.Level4)
{
    ConfigPolicLoader loader;
    std::vector<PermissionDlpMode> dlpPerms;
    EXPECT_FALSE(loader.ParserDlpPermsRawData("", dlpPerms));
}

/*
 * @tc.name: ParserDlpPermsRawData
 * @tc.desc: ParserDlpPermsRawData without dlpPermissions
 * @tc.type: FUNC
 * @tc.require: TDD coverage
 */
HWTEST_F(JsonParseLoaderTest, ParserDlpPermsRawDataTest002, TestSize.Level4)
{
    ConfigPolicLoader loader;
    std::vector<PermissionDlpMode> dlpPerms;
    std::string testJson = "{\"invalid\":[{\"name\":\"123\",\"dlpGrantRange\":\"all\"}]}";
    EXPECT_TRUE(loader.ParserDlpPermsRawData(testJson, dlpPerms));
}

/*
 * @tc.name: ParserDlpPermsRawData
 * @tc.desc: ParserDlpPermsRawData without name
 * @tc.type: FUNC
 * @tc.require: TDD coverage
 */
HWTEST_F(JsonParseLoaderTest, ParserDlpPermsRawDataTest003, TestSize.Level4)
{
    ConfigPolicLoader loader;
    std::vector<PermissionDlpMode> dlpPerms;
    std::string testJson = "{\"dlpPermissions\":[{\"invalid\":\"123\",\"dlpGrantRange\":\"all\"}]}";
    EXPECT_TRUE(loader.ParserDlpPermsRawData(testJson, dlpPerms));
}

/*
 * @tc.name: ParserDlpPermsRawData
 * @tc.desc: ParserDlpPermsRawData with invalid name
 * @tc.type: FUNC
 * @tc.require: TDD coverage
 */
HWTEST_F(JsonParseLoaderTest, ParserDlpPermsRawDataTest004, TestSize.Level4)
{
    ConfigPolicLoader loader;
    std::vector<PermissionDlpMode> dlpPerms;
    std::string testJson = "{\"dlpPermissions\":[{\"name\":\"\",\"dlpGrantRange\":\"all\"}]}";
    EXPECT_TRUE(loader.ParserDlpPermsRawData(testJson, dlpPerms));
}

/*
 * @tc.name: ParserDlpPermsRawData
 * @tc.desc: ParserDlpPermsRawData without dlpGrantRange
 * @tc.type: FUNC
 * @tc.require: TDD coverage
 */
HWTEST_F(JsonParseLoaderTest, ParserDlpPermsRawDataTest005, TestSize.Level4)
{
    ConfigPolicLoader loader;
    std::vector<PermissionDlpMode> dlpPerms;
    std::string testJson = "{\"dlpPermissions\":[{\"name\":\"123\",\"invalid\":\"all\"}]}";
    EXPECT_TRUE(loader.ParserDlpPermsRawData(testJson, dlpPerms));
}

/*
 * @tc.name: ParserDlpPermsRawData
 * @tc.desc: ParserDlpPermsRawData with dlpGrantRange all
 * @tc.type: FUNC
 * @tc.require: TDD coverage
 */
HWTEST_F(JsonParseLoaderTest, ParserDlpPermsRawDataTest006, TestSize.Level4)
{
    ConfigPolicLoader loader;
    std::vector<PermissionDlpMode> dlpPerms;
    std::string testJson = "{\"dlpPermissions\":[{\"name\":\"123\",\"dlpGrantRange\":\"all\"}]}";
    EXPECT_TRUE(loader.ParserDlpPermsRawData(testJson, dlpPerms));
}

/*
 * @tc.name: ParserDlpPermsRawData
 * @tc.desc: ParserDlpPermsRawData with dlpGrantRange full_control
 * @tc.type: FUNC
 * @tc.require: TDD coverage
 */
HWTEST_F(JsonParseLoaderTest, ParserDlpPermsRawDataTest007, TestSize.Level4)
{
    ConfigPolicLoader loader;
    std::vector<PermissionDlpMode> dlpPerms;
    std::string testJson = "{\"dlpPermissions\":[{\"name\":\"123\",\"dlpGrantRange\":\"full_control\"}]}";
    EXPECT_TRUE(loader.ParserDlpPermsRawData(testJson, dlpPerms));
}

/*
 * @tc.name: ParserNativeRawData
 * @tc.desc: ParserNativeRawData
 * @tc.type: FUNC
 * @tc.require: TDD coverage
 */
HWTEST_F(JsonParseLoaderTest, ParserNativeRawDataTest001, TestSize.Level4)
{
    ConfigPolicLoader loader;
    std::vector<NativeTokenInfoBase> tokenInfos;
    EXPECT_FALSE(loader.ParserNativeRawData("", tokenInfos));
}

/*
 * @tc.name: ParserNativeRawData
 * @tc.desc: ParserNativeRawData without apl
 * @tc.type: FUNC
 * @tc.require: TDD coverage
 */
HWTEST_F(JsonParseLoaderTest, ParserNativeRawDataTest002, TestSize.Level4)
{
    ConfigPolicLoader loader;
    std::vector<NativeTokenInfoBase> tokenInfos;
    std::string testJson = "[{\"processName\":\"abc\",\"version\":1,\"tokenId\":672000000,\"tokenAttr\":0,"
        "\"dcaps\":[\"abc\"],\"nativeAcls\":[\"abc\"],\"permissions\":[\"perm1\",\"perm2\"]}]";
    EXPECT_TRUE(loader.ParserNativeRawData(testJson, tokenInfos));
}

/*
 * @tc.name: ParserNativeRawData
 * @tc.desc: ParserNativeRawData with invalid apl
 * @tc.type: FUNC
 * @tc.require: TDD coverage
 */
HWTEST_F(JsonParseLoaderTest, ParserNativeRawDataTest003, TestSize.Level4)
{
    ConfigPolicLoader loader;
    std::vector<NativeTokenInfoBase> tokenInfos;
    std::string testJson = "[{\"processName\":\"abc\",\"APL\":0,\"version\":1,\"tokenId\":672000000,\"tokenAttr\":0,"
        "\"dcaps\":[\"abc\"],\"nativeAcls\":[\"abc\"],\"permissions\":[\"perm1\",\"perm2\"]}]";
    EXPECT_TRUE(loader.ParserNativeRawData(testJson, tokenInfos));
}

/*
 * @tc.name: ParserNativeRawData
 * @tc.desc: ParserNativeRawData with hap token
 * @tc.type: FUNC
 * @tc.require: TDD coverage
 */
HWTEST_F(JsonParseLoaderTest, ParserNativeRawDataTest004, TestSize.Level4)
{
    ConfigPolicLoader loader;
    std::vector<NativeTokenInfoBase> tokenInfos;
    std::string testJson = "[{\"processName\":\"abc\",\"APL\":3,\"version\":1,\"tokenId\":537000000,\"tokenAttr\":0,"
        "\"dcaps\":[\"abc\"],\"nativeAcls\":[\"abc\"],\"permissions\":[\"perm1\",\"perm2\"]}]";
    EXPECT_TRUE(loader.ParserNativeRawData(testJson, tokenInfos));
}

/*
 * @tc.name: ParserNativeRawData
 * @tc.desc: ParserNativeRawData with hap token
 * @tc.type: FUNC
 * @tc.require: TDD coverage
 */
HWTEST_F(JsonParseLoaderTest, ParserNativeRawDataTest005, TestSize.Level4)
{
    ConfigPolicLoader loader;
    std::vector<NativeTokenInfoBase> tokenInfos;
    std::string testJson = "[{\"processName\":\"abc\",\"APL\":3,\"version\":1,\"tokenId\":537000000,\"tokenAttr\":0,"
        "\"dcaps\":[\"abc\"],\"nativeAcls\":[\"abc\"],\"permissions\":[\"perm1\",\"perm2\"]}]";
    EXPECT_TRUE(loader.ParserNativeRawData(testJson, tokenInfos));
}

/*
 * @tc.name: ParserNativeRawData
 * @tc.desc: ParserNativeRawData without attr
 * @tc.type: FUNC
 * @tc.require: TDD coverage
 */
HWTEST_F(JsonParseLoaderTest, ParserNativeRawDataTest006, TestSize.Level4)
{
    ConfigPolicLoader loader;
    std::vector<NativeTokenInfoBase> tokenInfos;
    std::string testJson = "[{\"processName\":\"abc\",\"APL\":3,\"version\":1,\"tokenId\":672000000,"
        "\"dcaps\":[\"abc\"],\"nativeAcls\":[\"abc\"],\"permissions\":[\"perm1\",\"perm2\"]}]";
    EXPECT_TRUE(loader.ParserNativeRawData(testJson, tokenInfos));
}

/*
 * @tc.name: ParserNativeRawData
 * @tc.desc: ParserNativeRawData without perm
 * @tc.type: FUNC
 * @tc.require: TDD coverage
 */
HWTEST_F(JsonParseLoaderTest, ParserNativeRawDataTest007, TestSize.Level4)
{
    ConfigPolicLoader loader;
    std::vector<NativeTokenInfoBase> tokenInfos;
    std::string testJson = "[{\"processName\":\"abc\",\"APL\":3,\"version\":1,\"tokenId\":672000000,\"tokenAttr\":0,"
        "\"dcaps\":[\"abc\"],\"nativeAcls\":[\"abc\"]}]";
    EXPECT_TRUE(loader.ParserNativeRawData(testJson, tokenInfos));
}

/*
 * @tc.name: ParserNativeRawData
 * @tc.desc: ParserNativeRawData without name
 * @tc.type: FUNC
 * @tc.require: TDD coverage
 */
HWTEST_F(JsonParseLoaderTest, ParserNativeRawDataTest008, TestSize.Level4)
{
    ConfigPolicLoader loader;
    std::vector<NativeTokenInfoBase> tokenInfos;
    std::string testJson = "[{\"APL\":3,\"version\":1,\"tokenId\":672000000,\"tokenAttr\":0,"
        "\"dcaps\":[\"abc\"],\"nativeAcls\":[\"abc\"],\"permissions\":[\"perm1\",\"perm2\"]}]";
    EXPECT_TRUE(loader.ParserNativeRawData(testJson, tokenInfos));
}

/*
 * @tc.name: ParserNativeRawData
 * @tc.desc: ParserNativeRawData with invalid name
 * @tc.type: FUNC
 * @tc.require: TDD coverage
 */
HWTEST_F(JsonParseLoaderTest, ParserNativeRawDataTest009, TestSize.Level4)
{
    ConfigPolicLoader loader;
    std::vector<NativeTokenInfoBase> tokenInfos;
    std::string testJson = "[{\"processName\":\"\",\"APL\":3,\"version\":1,\"tokenId\":672000000,\"tokenAttr\":0,"
        "\"dcaps\":[\"abc\"],\"nativeAcls\":[\"abc\"],\"permissions\":[\"perm1\",\"perm2\"]}]";
    EXPECT_TRUE(loader.ParserNativeRawData(testJson, tokenInfos));
}
#ifdef CUSTOMIZATION_CONFIG_POLICY_ENABLE
/*
 * @tc.name: GetConfigValueTest001
 * @tc.desc: GetConfigValue with PERMISSION_FEATURES
 * @tc.type: FUNC
 * @tc.require: TDD
 */
HWTEST_F(JsonParseLoaderTest, GetConfigValueTest001, TestSize.Level4)
{
    ConfigPolicLoader loader;
    AccessTokenConfigValue config;
    loader.GetConfigValue(PERMISSION_FEATURES, config);
    AccessTokenConfigValue config2;
    loader.GetConfigValue(TOKENSYNC_SERVICE, config2);

    AccessTokenConfigValue config3;
    std::string testJson3 = "{}";
    EXPECT_FALSE(loader.GetConfigValueFromFile(INVALID_AT_CONFIG_TYPE, testJson3, config3));

    AccessTokenConfigValue config4;
    std::string testJson4 = "{\"tokensync\": {\"send_request_repeat_times\":5}}";
    EXPECT_TRUE(loader.GetConfigValueFromFile(TOKENSYNC_SERVICE, testJson4, config4));

    AccessTokenConfigValue config5;
    std::string testJson5 = "{\"features\": [{\"name\":\"feature.name.1\"}]}";
    EXPECT_TRUE(loader.GetConfigValueFromFile(PERMISSION_FEATURES, testJson5, config5));

    AccessTokenConfigValue config6;
    std::string testJson6 = "{}";
    EXPECT_FALSE(loader.GetConfigValueFromFile(PERMISSION_FEATURES, testJson6, config6));

    AccessTokenConfigValue config7;
    std::string testJson7 = "{\"features\": []}";
    EXPECT_TRUE(loader.GetConfigValueFromFile(PERMISSION_FEATURES, testJson7, config7));

    AccessTokenConfigValue config8;
    std::string testJson8 = "{\"features\": [{\"name\": \"01234567980123456798012345679801234567980123456798"
    "012345679801234567980123456798012345679801234567980123456798012345679801234567980123456798\"}]}";
    EXPECT_TRUE(loader.GetConfigValueFromFile(PERMISSION_FEATURES, testJson8, config8));
}
#endif // CUSTOMIZATION_CONFIG_POLICY_ENABLE

/*
 * @tc.name: GetPermissionDefinitionExt001
 * @tc.desc: GetPermissionDefinitionExt always returns RET_SUCCESS
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(JsonParseLoaderTest, GetPermissionDefinitionExt001, TestSize.Level4)
{
    ConfigPolicLoader loader;
    std::vector<std::string> permissions;
    int32_t res = loader.GetPermissionDefinitionExt(permissions);
    EXPECT_EQ(RET_SUCCESS, res);
}

/*
 * @tc.name: GetPermissionDefinitionExt002
 * @tc.desc: GetPermissionDefinitionExt is only enabled to generate permissionName under isolation condition.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(JsonParseLoaderTest, GetPermissionDefinitionExt002, TestSize.Level4)
{
    ConfigPolicLoader loader;
    std::vector<std::string> permissions;
    int32_t res1 = loader.GetPermissionDefinitionExt(permissions);
    EXPECT_EQ(RET_SUCCESS, res1);
    bool fileExists = false;
#ifdef CUSTOMIZATION_CONFIG_POLICY_ENABLE
    std::vector<std::string> pathList;
    loader.GetConfigFilePathList(pathList);
    for (const auto& path : pathList) {
        std::string fileContent;
        std::string filePath = path + PERMISSION_DEFINITION_EXT_FILE;
        int32_t res = loader.ReadCfgFile(filePath, fileContent);
        if (res == RET_SUCCESS) {
            fileExists = true;
            continue;
        }
    }
    if (fileExists) {
        EXPECT_FALSE(permissions.empty());
    } else {
        EXPECT_TRUE(permissions.empty());
    }
#else
    EXPECT_TRUE(permissions.empty());
#endif
}

/*
 * @tc.name: GetAllNativeTokenInfoTest001
 * @tc.desc: GetAllNativeTokenInfo with valid main file → success
 * @tc.type: FUNC
 * @tc.require: TDD coverage
 */
HWTEST_F(JsonParseLoaderTest, GetAllNativeTokenInfoTest001, TestSize.Level4)
{
    // Write valid JSON to NATIVE_TOKEN_CONFIG_FILE
    const char* validJson = "[{\"processName\":\"test_proc\",\"APL\":3,\"version\":1,"
        "\"tokenId\":672000000,\"tokenAttr\":0,\"dcaps\":[],\"nativeAcls\":[],\"permissions\":[]}]";
    int32_t fd = open("/data/service/el0/access_token/nativetoken.json",
        O_WRONLY | O_CREAT | O_TRUNC, S_IRUSR | S_IWUSR);
    ASSERT_GE(fd, 0);
    write(fd, validJson, strlen(validJson));
    close(fd);

    ConfigPolicLoader loader;
    std::vector<NativeTokenInfoBase> tokenInfos;
    int32_t ret = loader.GetAllNativeTokenInfo(tokenInfos);
    EXPECT_EQ(ret, RET_SUCCESS);
    EXPECT_FALSE(tokenInfos.empty());
}

/*
 * @tc.name: GetAllNativeTokenInfoTest002
 * @tc.desc: GetAllNativeTokenInfo main file missing → backup fallback → success
 * @tc.type: FUNC
 * @tc.require: TDD coverage
 */
HWTEST_F(JsonParseLoaderTest, GetAllNativeTokenInfoTest002, TestSize.Level4)
{
    unlink("/data/service/el0/access_token/nativetoken.json");
    char bakPath[PATH_MAX] = {0};
    GetBakFilePath("/data/service/el0/access_token/nativetoken.json", bakPath, sizeof(bakPath));
    const char* validJson = "[{\"processName\":\"bak_proc\",\"APL\":3,\"version\":1,"
        "\"tokenId\":672000001,\"tokenAttr\":0,\"dcaps\":[],\"nativeAcls\":[],\"permissions\":[]}]";
    int32_t fd = open(bakPath, O_WRONLY | O_CREAT | O_TRUNC, S_IRUSR | S_IWUSR);
    ASSERT_GE(fd, 0);
    write(fd, validJson, strlen(validJson));
    close(fd);

    ConfigPolicLoader loader;
    std::vector<NativeTokenInfoBase> tokenInfos;
    int32_t ret = loader.GetAllNativeTokenInfo(tokenInfos);
    EXPECT_EQ(ret, RET_SUCCESS);
    EXPECT_FALSE(tokenInfos.empty());
}

/*
 * @tc.name: GetAllNativeTokenInfoTest003
 * @tc.desc: GetAllNativeTokenInfo both files missing → error
 * @tc.type: FUNC
 * @tc.require: TDD coverage
 */
HWTEST_F(JsonParseLoaderTest, GetAllNativeTokenInfoTest003, TestSize.Level4)
{
    unlink("/data/service/el0/access_token/nativetoken.json");
    char bakPath[PATH_MAX] = {0};
    GetBakFilePath("/data/service/el0/access_token/nativetoken.json", bakPath, sizeof(bakPath));
    unlink(bakPath);

    ConfigPolicLoader loader;
    std::vector<NativeTokenInfoBase> tokenInfos;
    int32_t ret = loader.GetAllNativeTokenInfo(tokenInfos);
    EXPECT_NE(ret, RET_SUCCESS);
}

/*
 * @tc.name: GetAllNativeTokenInfoTest004
 * @tc.desc: GetAllNativeTokenInfo main file invalid JSON → backup fallback → success
 * @tc.type: FUNC
 * @tc.require: TDD coverage
 */
HWTEST_F(JsonParseLoaderTest, GetAllNativeTokenInfoTest004, TestSize.Level4)
{
    int32_t fd = open("/data/service/el0/access_token/nativetoken.json", O_WRONLY | O_CREAT | O_TRUNC,
        S_IRUSR | S_IWUSR);
    ASSERT_GE(fd, 0);
    write(fd, "invalid_json", 12);
    close(fd);

    char bakPath[PATH_MAX] = {0};
    GetBakFilePath("/data/service/el0/access_token/nativetoken.json", bakPath, sizeof(bakPath));
    const char* validJson = "[{\"processName\":\"bak_proc2\",\"APL\":3,\"version\":1,"
        "\"tokenId\":672000002,\"tokenAttr\":0,\"dcaps\":[],\"nativeAcls\":[],\"permissions\":[]}]";
    fd = open(bakPath, O_WRONLY | O_CREAT | O_TRUNC, S_IRUSR | S_IWUSR);
    ASSERT_GE(fd, 0);
    write(fd, validJson, strlen(validJson));
    close(fd);

    ConfigPolicLoader loader;
    std::vector<NativeTokenInfoBase> tokenInfos;
    int32_t ret = loader.GetAllNativeTokenInfo(tokenInfos);
    EXPECT_EQ(ret, RET_SUCCESS);
    EXPECT_FALSE(tokenInfos.empty());
}

/*
 * @tc.name: GetAllNativeTokenInfoTest005
 * @tc.desc: GetAllNativeTokenInfo main empty → backup fallback → success
 * @tc.type: FUNC
 * @tc.require: TDD coverage
 */
HWTEST_F(JsonParseLoaderTest, GetAllNativeTokenInfoTest005, TestSize.Level4)
{
    int32_t fd = open("/data/service/el0/access_token/nativetoken.json", O_WRONLY | O_CREAT | O_TRUNC,
        S_IRUSR | S_IWUSR);
    ASSERT_GE(fd, 0);
    close(fd);

    char bakPath[PATH_MAX] = {0};
    GetBakFilePath("/data/service/el0/access_token/nativetoken.json", bakPath, sizeof(bakPath));
    const char* validJson = "[{\"processName\":\"bak_proc3\",\"APL\":3,\"version\":1,"
        "\"tokenId\":672000003,\"tokenAttr\":0,\"dcaps\":[],\"nativeAcls\":[],\"permissions\":[]}]";
    fd = open(bakPath, O_WRONLY | O_CREAT | O_TRUNC, S_IRUSR | S_IWUSR);
    ASSERT_GE(fd, 0);
    write(fd, validJson, strlen(validJson));
    close(fd);

    ConfigPolicLoader loader;
    std::vector<NativeTokenInfoBase> tokenInfos;
    int32_t ret = loader.GetAllNativeTokenInfo(tokenInfos);
    EXPECT_EQ(ret, RET_SUCCESS);
    EXPECT_FALSE(tokenInfos.empty());
}

/*
 * @tc.name: ParseInstallListPermissionsTest001
 * @tc.desc: ParseInstallListPermissions skips non-object array items.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(JsonParseLoaderTest, ParseInstallListPermissionsTest001, TestSize.Level4)
{
    ConfigPolicLoader loader;
    std::vector<PreAuthBundleInfo> bundleInfos;
    std::string testJson = "[123, {\"bundleName\":\"com.example.a\",\"permissions\":"
        "[{\"name\":\"ohos.permission.A\",\"userCancellable\":true}]}]";
    EXPECT_TRUE(loader.ParseInstallListPermissions(testJson, bundleInfos));
    ASSERT_EQ(1U, bundleInfos.size());
    EXPECT_EQ("com.example.a", bundleInfos[0].bundleName);
}

/*
 * @tc.name: ParseInstallListPermissionsTest002
 * @tc.desc: ParseInstallListPermissions skips non-object permission items.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(JsonParseLoaderTest, ParseInstallListPermissionsTest002, TestSize.Level4)
{
    ConfigPolicLoader loader;
    std::vector<PreAuthBundleInfo> bundleInfos;
    std::string testJson = "[{\"bundleName\":\"com.example.a\",\"permissions\":"
        "[123, {\"name\":\"ohos.permission.A\",\"userCancellable\":true}]}]";
    EXPECT_TRUE(loader.ParseInstallListPermissions(testJson, bundleInfos));
    ASSERT_EQ(1U, bundleInfos.size());
    ASSERT_EQ(1U, bundleInfos[0].permissions.size());
    EXPECT_NE(bundleInfos[0].permissions.end(), bundleInfos[0].permissions.find("ohos.permission.A"));
}
} // namespace AccessToken
} // namespace Security
} // namespace OHOS
