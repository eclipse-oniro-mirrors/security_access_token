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
#include <fstream>
#include <filesystem>

#include "access_token_db.h"
#include "access_token_db_operator.h"
#include "access_token_error.h"
#include "accesstoken_kit.h"
#include "accesstoken_info_utils.h"

#define private public
#include "accesstoken_id_manager.h"
#include "accesstoken_info_manager.h"
#ifdef IS_SUPPORT_HAP_RUNNING
#include "hap_sign_verify_manager.h"
#endif
#include "accesstoken_migration_manager.h"
#undef private

#include "accesstoken_manager_service.h"
#ifdef IS_SUPPORT_HAP_RUNNING
#include "migration_verify_helper.h"
#include "mock_app_verify_adapter.h"
#endif
#include "data_validator.h"
#include "parameter.h"
#include "permission_kernel_utils.h"
#include "spm_setproc.h"
#include "table_item.h"
#include "test_common.h"
#include "token_setproc.h"
#include "token_field_const.h"
#include "tokenid_attributes.h"
#include <unistd.h>

using namespace testing::ext;

namespace OHOS {
namespace Security {
namespace AccessToken {
namespace {

// RAII guard that temporarily switches to a non-root UID so that
// IsPrivilegedCalling() returns false and permission checks are enforced.
struct UidGuard {
    uid_t origUid;
    explicit UidGuard(uid_t newUid)
    {
        setuid(newUid);
    }
    ~UidGuard()
    {
        setuid(0);
    }
    UidGuard(const UidGuard&) = delete;
    UidGuard& operator=(const UidGuard&) = delete;
};

constexpr const char* BMS_MIGRATE_COMPLETED = "bms_migrate_completed";
constexpr const char* NEXT_BUNDLE_ID_KEY = "next_bundle_id";
constexpr const char* RESERVED_BUNDLE_ID_LIST_KEY = "reserved_bundle_id_list";
const std::string TEST_DIR = "/data/test_temp";
const std::string TEST_PATH = "/data/test_temp/camera.hap";
constexpr int32_t BUNDLE_ID_MAX = 65535;
constexpr int32_t UID_TRANSFORM_DIVISOR = 200000;
std::vector<GenericValues> g_systemConfigBackupRows;
#ifdef IS_SUPPORT_HAP_RUNNING
MockAppVerifyAdapter mockAdapter_;
AppVerifyAdapter resetAdapter_;
#endif

void ResetMigrationRuntimeState()
{
    // Reset the migration done flag in ID manager for test isolation
    {
        std::unique_lock<std::shared_mutex> lock(AccessTokenIDManager::GetInstance().migrationLock_);
        AccessTokenIDManager::GetInstance().migrationDone_ = false;
    }

    // Reset lazy caches so each test starts fresh
    auto& manager = AccessTokenMigrationManager::GetInstance();
    manager.dbRowCache_.clear();
    manager.appUidOwnerBundles_.clear();
    manager.bundleIdOwnerBundles_.clear();
    manager.cacheLoaded_ = false;
}

std::vector<GenericValues> QueryAllSystemConfigRows()
{
    std::vector<GenericValues> results;
    EXPECT_EQ(RET_SUCCESS, AccessTokenDbOperator::Find(
        AtmDataType::ACCESSTOKEN_SYSTEM_CONFIG, GenericValues(), results));
    return results;
}

void BackupSystemConfigRows()
{
    g_systemConfigBackupRows = QueryAllSystemConfigRows();
}

void ReplaceSystemConfigRows(const std::vector<GenericValues>& rows)
{
    std::vector<DelInfo> delInfoVec;
    for (const auto& row : QueryAllSystemConfigRows()) {
        GenericValues delValue;
        delValue.Put(TokenFiledConst::FIELD_NAME, row.GetString(TokenFiledConst::FIELD_NAME));
        DelInfo delInfo;
        delInfo.delType = AtmDataType::ACCESSTOKEN_SYSTEM_CONFIG;
        delInfo.delValue = delValue;
        delInfoVec.emplace_back(delInfo);
    }

    std::vector<AddInfo> addInfoVec;
    for (const auto& row : rows) {
        GenericValues addValue;
        addValue.Put(TokenFiledConst::FIELD_NAME, row.GetString(TokenFiledConst::FIELD_NAME));
        addValue.Put(TokenFiledConst::FIELD_VALUE, row.GetString(TokenFiledConst::FIELD_VALUE));
        AddInfo addInfo;
        addInfo.addType = AtmDataType::ACCESSTOKEN_SYSTEM_CONFIG;
        addInfo.addValues.emplace_back(addValue);
        addInfoVec.emplace_back(addInfo);
    }
    ASSERT_EQ(RET_SUCCESS, AccessTokenDbOperator::DeleteAndInsertValues(delInfoVec, addInfoVec));
    ResetMigrationRuntimeState();
}

void ClearNextBundleIdRecord()
{
    GenericValues delValue;
    delValue.Put(TokenFiledConst::FIELD_NAME, NEXT_BUNDLE_ID_KEY);
    DelInfo delInfo;
    delInfo.delType = AtmDataType::ACCESSTOKEN_SYSTEM_CONFIG;
    delInfo.delValue = delValue;
    ASSERT_EQ(RET_SUCCESS, AccessTokenDbOperator::DeleteAndInsertValues({ delInfo }, {}));
    AccessTokenIDManager::GetInstance().scanStartBundleId_ = -1;
}

void ClearReservedBundleIdRecord()
{
    GenericValues delValue;
    delValue.Put(TokenFiledConst::FIELD_NAME, RESERVED_BUNDLE_ID_LIST_KEY);
    DelInfo delInfo;
    delInfo.delType = AtmDataType::ACCESSTOKEN_SYSTEM_CONFIG;
    delInfo.delValue = delValue;
    ASSERT_EQ(RET_SUCCESS, AccessTokenDbOperator::DeleteAndInsertValues({ delInfo }, {}));
    AccessTokenIDManager::GetInstance().reservedBundleIdSet_.clear();
}

std::vector<GenericValues> QueryReservedBundleIdRecord()
{
    GenericValues conditionValue;
    conditionValue.Put(TokenFiledConst::FIELD_NAME, RESERVED_BUNDLE_ID_LIST_KEY);
    std::vector<GenericValues> results;
    EXPECT_EQ(RET_SUCCESS, AccessTokenDbOperator::Find(
        AtmDataType::ACCESSTOKEN_SYSTEM_CONFIG, conditionValue, results));
    return results;
}

void ClearMigrationCompletedRecord()
{
    GenericValues delValue;
    delValue.Put(TokenFiledConst::FIELD_NAME, BMS_MIGRATE_COMPLETED);
    DelInfo delInfo;
    delInfo.delType = AtmDataType::ACCESSTOKEN_SYSTEM_CONFIG;
    delInfo.delValue = delValue;
    std::vector<DelInfo> delInfoVec = { delInfo };
    std::vector<AddInfo> addInfoVec;
    ASSERT_EQ(RET_SUCCESS, AccessTokenDb::GetInstance()->DeleteAndInsertValues(delInfoVec, addInfoVec));
    ResetMigrationRuntimeState();
}

void CleanupTestDbArtifacts()
{
    // Find all hap info rows — empty condition returns all rows from the table
    GenericValues emptyCondition;
    std::vector<GenericValues> hapResults;
    int32_t ret = AccessTokenDbOperator::Find(AtmDataType::ACCESSTOKEN_HAP_TOKEN_INFO, emptyCondition, hapResults);
    if (ret != RET_SUCCESS) {
        return;
    }

    std::vector<DelInfo> delInfoVec;
    for (const auto& row : hapResults) {
        std::string bundleName = row.GetString(TokenFiledConst::FIELD_BUNDLE_NAME);
        if (bundleName.find("com.example.") == 0) {
            GenericValues delValue;
            delValue.Put(TokenFiledConst::FIELD_TOKEN_ID, row.GetInt(TokenFiledConst::FIELD_TOKEN_ID));
            DelInfo delInfo;
            delInfo.delType = AtmDataType::ACCESSTOKEN_HAP_TOKEN_INFO;
            delInfo.delValue = delValue;
            delInfoVec.emplace_back(delInfo);

            // Also clean up sign info for this bundle
            GenericValues signDelValue;
            signDelValue.Put(TokenFiledConst::FIELD_BUNDLE_NAME, bundleName);
            DelInfo signDelInfo;
            signDelInfo.delType = AtmDataType::ACCESSTOKEN_HAP_PACKAGE_INFO;
            signDelInfo.delValue = signDelValue;
            delInfoVec.emplace_back(signDelInfo);

            // Clean up kernel and cache for stale tokens
            AccessTokenID tokenId = static_cast<AccessTokenID>(row.GetInt(TokenFiledConst::FIELD_TOKEN_ID));
            (void)SpmRemoveEntry(tokenId);
            (void)AccessTokenInfoManager::GetInstance().RemoveHapTokenInfo(tokenId);
        }
    }

    // Also scan HAP_PACKAGE_INFO directly for orphaned sign info rows
    // (e.g. placeholder rows written by PersistMigratedBundles for new tokens).
    std::vector<GenericValues> signResults;
    ret = AccessTokenDbOperator::Find(AtmDataType::ACCESSTOKEN_HAP_PACKAGE_INFO, emptyCondition, signResults);
    if (ret == RET_SUCCESS) {
        for (const auto& row : signResults) {
            std::string bundleName = row.GetString(TokenFiledConst::FIELD_BUNDLE_NAME);
            if (bundleName.find("com.example.") == 0) {
                GenericValues signDelValue;
                signDelValue.Put(TokenFiledConst::FIELD_BUNDLE_NAME, bundleName);
                DelInfo signDelInfo;
                signDelInfo.delType = AtmDataType::ACCESSTOKEN_HAP_PACKAGE_INFO;
                signDelInfo.delValue = signDelValue;
                delInfoVec.emplace_back(signDelInfo);
            }
        }
        std::vector<AddInfo> emptyAdd;
        (void)AccessTokenDbOperator::DeleteAndInsertValues(delInfoVec, emptyAdd);
    }
}

int32_t AllocHapTokenLocally(const HapInfoParams& info, HapPolicyParams& policyParams, AccessTokenIDEx& tokenIdEx)
{
    HapPolicy policy;
    policy.apl = policyParams.apl;
    policy.domain = policyParams.domain;
    policy.permList.assign(policyParams.permList.begin(), policyParams.permList.end());
    policy.aclRequestedList.assign(policyParams.aclRequestedList.begin(), policyParams.aclRequestedList.end());
    for (const auto& perm : policyParams.permStateList) {
        PermissionStatus tmp;
        tmp.permissionName = perm.permissionName;
        tmp.grantStatus = perm.grantStatus.empty() ? PERMISSION_DENIED : perm.grantStatus[0];
        tmp.grantFlag = perm.grantFlags.empty() ? PERMISSION_DEFAULT_FLAG : perm.grantFlags[0];
        tmp.feature = perm.feature;
        policy.permStateList.emplace_back(tmp);
    }
    policy.aclExtendedMap = policyParams.aclExtendedMap;
    std::vector<GenericValues> undefValues;
    return AccessTokenInfoManager::GetInstance().CreateHapTokenInfo(info, policy, tokenIdEx, undefValues);
}

void BuildMigratedInfo(const HapInfoParams& info, uint64_t tokenIdEx, int32_t uid, MigratedInfoIdl& migratedInfo,
    int32_t mode = 0)
{
    migratedInfo.bundleName = info.bundleName;
    migratedInfo.pathList.hapPaths = { TEST_PATH };
    migratedInfo.pathList.isPreInstalled = false;
    migratedInfo.mode = static_cast<MultipleModeEnumIdl>(mode);
    HapBaseInfoIdl baseInfo;
    baseInfo.bundleName = info.bundleName;
    baseInfo.userID = info.userID;
    baseInfo.instIndex = 0;
    migratedInfo.hapBaseInfoList = { baseInfo };
    migratedInfo.uidList = { uid };
    migratedInfo.reservedTypeList = { ReservedTypeIdl::NONE };
}

void BuildDualModeMigratedInfo(const HapBaseInfoIdl& baseInfo, MultipleModeEnumIdl mode, int32_t uid,
    MigratedInfoIdl& migratedInfo)
{
    migratedInfo.bundleName = baseInfo.bundleName;
    migratedInfo.pathList.hapPaths = { baseInfo.bundleName };
    migratedInfo.pathList.isPreInstalled = false;
    migratedInfo.mode = mode;
    migratedInfo.hapBaseInfoList = { baseInfo };
    migratedInfo.uidList = { uid };
    migratedInfo.reservedTypeList = { ReservedTypeIdl::NONE };
}

void CleanupMigratedToken(AccessTokenID tokenId)
{
    (void)SpmRemoveEntry(tokenId);
    GenericValues delValue;
    delValue.Put(TokenFiledConst::FIELD_TOKEN_ID, static_cast<int32_t>(tokenId));
    DelInfo delInfo;
    delInfo.delType = AtmDataType::ACCESSTOKEN_HAP_TOKEN_INFO;
    delInfo.delValue = delValue;
    (void)AccessTokenDbOperator::DeleteAndInsertValues({ delInfo }, {});
    (void)AccessTokenInfoManager::GetInstance().RemoveHapTokenInfo(tokenId);
}

void ModifyHapUid(AccessTokenID tokenId, int32_t newUid)
{
    GenericValues value;
    value.Put(TokenFiledConst::FIELD_UID, newUid);
    GenericValues condition;
    condition.Put(TokenFiledConst::FIELD_TOKEN_ID, static_cast<int32_t>(tokenId));
    ASSERT_EQ(RET_SUCCESS, AccessTokenDbOperator::Modify(
        AtmDataType::ACCESSTOKEN_HAP_TOKEN_INFO, value, condition));
}

void ExpectMigratedDbState(AccessTokenID tokenId, const std::string& bundleName, int32_t uid,
    ReservedType reserved = ReservedType::NONE, bool checkSignInfo = false)
{
#ifdef IS_SUPPORT_HAP_RUNNING
    // Ensure all pending verify tasks are completed before checking DB
    MigrationVerifyHelper::GetInstance().PostVerifyMigratedBundlesTask();
#endif

    GenericValues hapCondition;
    hapCondition.Put(TokenFiledConst::FIELD_TOKEN_ID, static_cast<int32_t>(tokenId));
    std::vector<GenericValues> hapResults;
    ASSERT_EQ(RET_SUCCESS, AccessTokenDbOperator::Find(
        AtmDataType::ACCESSTOKEN_HAP_TOKEN_INFO, hapCondition, hapResults));
    ASSERT_EQ(1u, hapResults.size());
    EXPECT_EQ(uid, hapResults[0].GetInt(TokenFiledConst::FIELD_UID));
    EXPECT_EQ(static_cast<int32_t>(reserved), hapResults[0].GetInt(TokenFiledConst::FIELD_RESERVED));

#ifdef IS_SUPPORT_HAP_RUNNING
    if (checkSignInfo) {
        GenericValues signCondition;
        signCondition.Put(TokenFiledConst::FIELD_BUNDLE_NAME, bundleName);
        std::vector<GenericValues> signResults;
        ASSERT_EQ(RET_SUCCESS, AccessTokenDbOperator::Find(
            AtmDataType::ACCESSTOKEN_HAP_PACKAGE_INFO, signCondition, signResults));
        ASSERT_FALSE(signResults.empty());
        for (const auto& row : signResults) {
            std::string moduleName = row.GetString(TokenFiledConst::FIELD_MODULE_NAME);
            EXPECT_EQ(moduleName, mockAdapter_.moduleName_);
        }
    }
#endif
}
} // namespace

class MigrateInstalledBundlesServiceTest : public testing::Test {
public:
    static void SetUpTestCase()
    {
        std::filesystem::create_directory(TEST_DIR);
        std::ofstream file(TEST_PATH);
        file << "This is test data.";
        file.close();

        TestCommon::SetTestEvironment(GetSelfTokenID());
        CleanupTestDbArtifacts();
        BackupSystemConfigRows();
        ClearMigrationCompletedRecord();
        ClearNextBundleIdRecord();
        ClearReservedBundleIdRecord();
#ifdef IS_SUPPORT_HAP_RUNNING
        HapSignVerifyManager::GetInstance().adapter_ = &mockAdapter_;
#endif
    }

    static void TearDownTestCase()
    {
#ifdef IS_SUPPORT_HAP_RUNNING
        HapSignVerifyManager::GetInstance().adapter_ = &resetAdapter_;
#endif
        CleanupTestDbArtifacts();
        ReplaceSystemConfigRows(g_systemConfigBackupRows);
        TestCommon::ResetTestEvironment();

        std::filesystem::remove_all(TEST_DIR);
    }

    void SetUp() override
    {
        CleanupTestDbArtifacts();
        ClearMigrationCompletedRecord();
        ClearNextBundleIdRecord();
        ClearReservedBundleIdRecord();
#ifdef IS_SUPPORT_HAP_RUNNING
#endif
    }

    void TearDown() override
    {
        ClearMigrationCompletedRecord();
        ClearNextBundleIdRecord();
        ClearReservedBundleIdRecord();
        AccessTokenIDManager::GetInstance().bundleIdSet_.clear();
    }
};

// =============================================================================
// MigrateInstalledBundles — top-level checks (return value)
// =============================================================================

/**
 * @tc.name: MigrateInstalledBundles_ExceedsMaxSize
 * @tc.desc: List exceeding MAX_MIGRATED_INFO_SIZE (50) returns ERR_PARAM_INVALID from MigrateInstalledBundles.
 * @tc.type: FUNC
 */
HWTEST_F(MigrateInstalledBundlesServiceTest, MigrateInstalledBundles_ExceedsMaxSize, TestSize.Level1)
{
    MockNativeToken mock("foundation");
    auto service = DelayedSingleton<AccessTokenManagerService>::GetInstance();
    ASSERT_NE(nullptr, service);

    MigratedInfoIdl item;
    item.bundleName = "com.example.test";
    std::vector<MigratedInfoIdl> largeList(51, item);
    std::vector<BundleMigrateResultIdl> results;
    EXPECT_EQ(AccessTokenError::ERR_PARAM_INVALID,
        service->MigrateInstalledBundles(largeList, results));
    EXPECT_TRUE(results.empty());
}

/**
 * @tc.name: MigrateInstalledBundles_AfterFinishMigration
 * @tc.desc: MigrateInstalledBundles returns ERR_MIGRATION_COMPLETED after FinishMigration.
 * @tc.type: FUNC
 */
HWTEST_F(MigrateInstalledBundlesServiceTest, MigrateInstalledBundles_AfterFinishMigration, TestSize.Level1)
{
    MockNativeToken mock("foundation");
    auto service = DelayedSingleton<AccessTokenManagerService>::GetInstance();
    ASSERT_NE(nullptr, service);
    ASSERT_EQ(RET_SUCCESS, service->FinishMigration());

    MigratedInfoIdl migratedInfo;
    migratedInfo.bundleName = "com.example.test";
    std::vector<BundleMigrateResultIdl> results;
    EXPECT_EQ(AccessTokenError::ERR_MIGRATION_COMPLETED,
        service->MigrateInstalledBundles({ migratedInfo }, results));
    EXPECT_TRUE(results.empty());
}


// =============================================================================
// MigrateInstalledBundles — per-item validation: invalid shape (errParamInvalid)
// =============================================================================

/**
 * @tc.name: MigrateInstalledBundles_InvalidBundleName
 * @tc.desc: Bundle name too long fails IsBundleNameValid, per-item ERR_PARAM_INVALID.
 * @tc.type: FUNC
 */
HWTEST_F(MigrateInstalledBundlesServiceTest, MigrateInstalledBundles_InvalidBundleName, TestSize.Level1)
{
    MockNativeToken mock("foundation");
    auto service = DelayedSingleton<AccessTokenManagerService>::GetInstance();
    ASSERT_NE(nullptr, service);
    std::string nameTooLong(300, 'x');
    MigratedInfoIdl migratedInfo;
    migratedInfo.bundleName = nameTooLong;
    std::vector<BundleMigrateResultIdl> results;
    EXPECT_EQ(RET_SUCCESS, service->MigrateInstalledBundles({ migratedInfo }, results));
    ASSERT_EQ(1u, results.size());
    EXPECT_EQ(AccessTokenError::ERR_PARAM_INVALID, results[0].errcode);
}

/**
 * @tc.name: MigrateInstalledBundles_UidListSizeMismatch
 * @tc.desc: uidList.size() != hapBaseInfoList.size() fails IsMigratedInfoShapeValid.
 * @tc.type: FUNC
 */
HWTEST_F(MigrateInstalledBundlesServiceTest, MigrateInstalledBundles_UidListSizeMismatch, TestSize.Level1)
{
    MockNativeToken mock("foundation");

    HapInfoParams info = TestCommon::GetInfoManagerTestSystemInfoParms();
    info.bundleName = "com.example.uidmismatch";
    info.appIDDesc = info.bundleName;

    HapBaseInfoIdl baseInfo;
    baseInfo.bundleName = info.bundleName;
    baseInfo.userID = info.userID;
    baseInfo.instIndex = 0;

    MigratedInfoIdl migratedInfo;
    migratedInfo.bundleName = info.bundleName;
    migratedInfo.pathList.hapPaths = { info.bundleName };
    migratedInfo.hapBaseInfoList = { baseInfo, baseInfo }; // size 2
    migratedInfo.uidList = { 20022201 };                     // size 1 — mismatch
    migratedInfo.reservedTypeList = { ReservedTypeIdl::NONE, ReservedTypeIdl::NONE };

    auto service = DelayedSingleton<AccessTokenManagerService>::GetInstance();
    ASSERT_NE(nullptr, service);
    std::vector<BundleMigrateResultIdl> results;
    EXPECT_EQ(RET_SUCCESS, service->MigrateInstalledBundles({ migratedInfo }, results));
    ASSERT_EQ(1u, results.size());
    EXPECT_EQ(AccessTokenError::ERR_PARAM_INVALID, results[0].errcode);
}

/**
 * @tc.name: MigrateInstalledBundles_ReservedTypeListSizeMismatch
 * @tc.desc: reservedTypeList.size() != hapBaseInfoList.size() fails IsMigratedInfoShapeValid.
 * @tc.type: FUNC
 */
HWTEST_F(MigrateInstalledBundlesServiceTest, MigrateInstalledBundles_ReservedTypeListSizeMismatch, TestSize.Level1)
{
    MockNativeToken mock("foundation");

    HapInfoParams info = TestCommon::GetInfoManagerTestSystemInfoParms();
    info.bundleName = "com.example.rsvmismatch";
    info.appIDDesc = info.bundleName;

    HapBaseInfoIdl baseInfo;
    baseInfo.bundleName = info.bundleName;
    baseInfo.userID = info.userID;
    baseInfo.instIndex = 0;
    HapBaseInfoIdl baseInfo1 = baseInfo;
    baseInfo1.bundleName = "com.example.rsvmismatch";
    baseInfo1.instIndex = 1;

    MigratedInfoIdl migratedInfo;
    migratedInfo.bundleName = info.bundleName;
    migratedInfo.pathList.hapPaths = { info.bundleName };
    migratedInfo.hapBaseInfoList = { baseInfo, baseInfo1 }; // size 2
    migratedInfo.uidList = { 20020301, 20020302 };             // size 2
    migratedInfo.reservedTypeList = { ReservedTypeIdl::NONE }; // size 1 — mismatch

    auto service = DelayedSingleton<AccessTokenManagerService>::GetInstance();
    ASSERT_NE(nullptr, service);
    std::vector<BundleMigrateResultIdl> results;
    EXPECT_EQ(RET_SUCCESS, service->MigrateInstalledBundles({ migratedInfo }, results));
    ASSERT_EQ(1u, results.size());
    EXPECT_EQ(AccessTokenError::ERR_PARAM_INVALID, results[0].errcode);
}

// =============================================================================
// MigrateInstalledBundles — per-item validation: HapBaseInfo basic fields
// =============================================================================

/**
 * @tc.name: MigrateInstalledBundles_NegativeUserID
 * @tc.desc: hapBaseInfo.userID < 0 fails CheckHapBaseInfoBasic.
 * @tc.type: FUNC
 */
HWTEST_F(MigrateInstalledBundlesServiceTest, MigrateInstalledBundles_NegativeUserID, TestSize.Level1)
{
    MockNativeToken mock("foundation");

    HapInfoParams info = TestCommon::GetInfoManagerTestSystemInfoParms();
    info.bundleName = "com.example.neguser";
    info.appIDDesc = info.bundleName;

    HapBaseInfoIdl baseInfo;
    baseInfo.bundleName = info.bundleName;
    baseInfo.userID = -1;
    baseInfo.instIndex = 0;

    MigratedInfoIdl migratedInfo;
    migratedInfo.bundleName = info.bundleName;
    migratedInfo.pathList.hapPaths = { info.bundleName };
    migratedInfo.hapBaseInfoList = { baseInfo };
    migratedInfo.uidList = { 20020501 };
    migratedInfo.reservedTypeList = { ReservedTypeIdl::NONE };

    auto service = DelayedSingleton<AccessTokenManagerService>::GetInstance();
    ASSERT_NE(nullptr, service);
    std::vector<BundleMigrateResultIdl> results;
    EXPECT_EQ(RET_SUCCESS, service->MigrateInstalledBundles({ migratedInfo }, results));
    ASSERT_EQ(1u, results.size());
    EXPECT_EQ(AccessTokenError::ERR_PARAM_INVALID, results[0].errcode);
}

/**
 * @tc.name: MigrateInstalledBundles_InvalidHapBundleName
 * @tc.desc: hapBaseInfo.bundleName too long fails CheckHapBaseInfoBasic.
 * @tc.type: FUNC
 */
HWTEST_F(MigrateInstalledBundlesServiceTest, MigrateInstalledBundles_InvalidHapBundleName, TestSize.Level1)
{
    MockNativeToken mock("foundation");

    HapInfoParams info = TestCommon::GetInfoManagerTestSystemInfoParms();
    info.bundleName = "com.example.parent";
    info.appIDDesc = info.bundleName;

    std::string nameTooLong(300, 'x');
    HapBaseInfoIdl baseInfo;
    baseInfo.bundleName = nameTooLong;
    baseInfo.userID = info.userID;
    baseInfo.instIndex = 0;

    MigratedInfoIdl migratedInfo;
    migratedInfo.bundleName = info.bundleName;
    migratedInfo.pathList.hapPaths = { info.bundleName };
    migratedInfo.hapBaseInfoList = { baseInfo };
    migratedInfo.uidList = { 20020601 };
    migratedInfo.reservedTypeList = { ReservedTypeIdl::NONE };

    auto service = DelayedSingleton<AccessTokenManagerService>::GetInstance();
    ASSERT_NE(nullptr, service);
    std::vector<BundleMigrateResultIdl> results;
    EXPECT_EQ(RET_SUCCESS, service->MigrateInstalledBundles({ migratedInfo }, results));
    ASSERT_EQ(1u, results.size());
    EXPECT_EQ(AccessTokenError::ERR_PARAM_INVALID, results[0].errcode);
}

/**
 * @tc.name: MigrateInstalledBundles_NegativeInstIndex
 * @tc.desc: hapBaseInfo.instIndex < 0 fails CheckHapBaseInfoBasic.
 * @tc.type: FUNC
 */
HWTEST_F(MigrateInstalledBundlesServiceTest, MigrateInstalledBundles_NegativeInstIndex, TestSize.Level1)
{
    MockNativeToken mock("foundation");

    HapInfoParams info = TestCommon::GetInfoManagerTestSystemInfoParms();
    info.bundleName = "com.example.negindex";
    info.appIDDesc = info.bundleName;

    HapBaseInfoIdl baseInfo;
    baseInfo.bundleName = info.bundleName;
    baseInfo.userID = info.userID;
    baseInfo.instIndex = -1;

    MigratedInfoIdl migratedInfo;
    migratedInfo.bundleName = info.bundleName;
    migratedInfo.pathList.hapPaths = { info.bundleName };
    migratedInfo.hapBaseInfoList = { baseInfo };
    migratedInfo.uidList = { 20020701 };
    migratedInfo.reservedTypeList = { ReservedTypeIdl::NONE };

    auto service = DelayedSingleton<AccessTokenManagerService>::GetInstance();
    ASSERT_NE(nullptr, service);
    std::vector<BundleMigrateResultIdl> results;
    EXPECT_EQ(RET_SUCCESS, service->MigrateInstalledBundles({ migratedInfo }, results));
    ASSERT_EQ(1u, results.size());
    EXPECT_EQ(AccessTokenError::ERR_PARAM_INVALID, results[0].errcode);
}

// =============================================================================
// MigrateInstalledBundles — per-item validation: identity collection
// =============================================================================

/**
 * @tc.name: MigrateInstalledBundles_HapBundleNameMismatch
 * @tc.desc: hapBaseInfo.bundleName != migratedInfo.bundleName fails ValidateAndCollectIdentityInfos.
 * @tc.type: FUNC
 */
HWTEST_F(MigrateInstalledBundlesServiceTest, MigrateInstalledBundles_HapBundleNameMismatch, TestSize.Level1)
{
    MockNativeToken mock("foundation");

    HapInfoParams info = TestCommon::GetInfoManagerTestSystemInfoParms();
    info.bundleName = "com.example.parentbundle";
    info.appIDDesc = info.bundleName;

    HapBaseInfoIdl baseInfo;
    baseInfo.bundleName = "com.example.different";
    baseInfo.userID = info.userID;
    baseInfo.instIndex = 0;

    MigratedInfoIdl migratedInfo;
    migratedInfo.bundleName = info.bundleName;
    migratedInfo.pathList.hapPaths = { info.bundleName };
    migratedInfo.hapBaseInfoList = { baseInfo };
    migratedInfo.uidList = { 20020801 };
    migratedInfo.reservedTypeList = { ReservedTypeIdl::NONE };

    auto service = DelayedSingleton<AccessTokenManagerService>::GetInstance();
    ASSERT_NE(nullptr, service);
    std::vector<BundleMigrateResultIdl> results;
    EXPECT_EQ(RET_SUCCESS, service->MigrateInstalledBundles({ migratedInfo }, results));
    ASSERT_EQ(1u, results.size());
    EXPECT_EQ(AccessTokenError::ERR_PARAM_INVALID, results[0].errcode);
}

/**
 * @tc.name: MigrateInstalledBundles_UidUserMismatch
 * @tc.desc: uid whose user part differs from hapBaseInfo.userID fails ValidateMigratedInfo
 *           with ERR_PARAM_INVALID.
 * @tc.type: FUNC
 */
HWTEST_F(MigrateInstalledBundlesServiceTest, MigrateInstalledBundles_UidUserMismatch, TestSize.Level1)
{
    MockNativeToken mock("foundation");

    HapInfoParams info = TestCommon::GetInfoManagerTestSystemInfoParms();
    info.bundleName = "com.example.uidusermismatch";
    info.appIDDesc = info.bundleName;

    HapBaseInfoIdl baseInfo;
    baseInfo.bundleName = info.bundleName;
    baseInfo.userID = info.userID;
    baseInfo.instIndex = 0;

    MigratedInfoIdl migratedInfo;
    migratedInfo.bundleName = info.bundleName;
    migratedInfo.pathList.hapPaths = { info.bundleName };
    migratedInfo.hapBaseInfoList = { baseInfo };
    migratedInfo.uidList = { UID_TRANSFORM_DIVISOR * 100 + 21201 };
    migratedInfo.reservedTypeList = { ReservedTypeIdl::NONE };

    auto service = DelayedSingleton<AccessTokenManagerService>::GetInstance();
    ASSERT_NE(nullptr, service);
    std::vector<BundleMigrateResultIdl> results;
    EXPECT_EQ(RET_SUCCESS, service->MigrateInstalledBundles({ migratedInfo }, results));
    ASSERT_EQ(1u, results.size());
    EXPECT_EQ(AccessTokenError::ERR_PARAM_INVALID, results[0].errcode);
}

/**
 * @tc.name: MigrateInstalledBundles_SingleBundleInvalidUid
 * @tc.desc: MigrateSingleBundle with a format-invalid uid or a uid owned by another user
 *           fails ValidateMigratedInfo with ERR_PARAM_INVALID.
 * @tc.type: FUNC
 */
HWTEST_F(MigrateInstalledBundlesServiceTest, MigrateInstalledBundles_SingleBundleInvalidUid, TestSize.Level1)
{
    MockNativeToken mock("foundation");

    HapInfoParams info = TestCommon::GetInfoManagerTestSystemInfoParms();
    info.bundleName = "com.example.invaliduidformat";
    info.appIDDesc = info.bundleName;

    HapBaseInfoIdl baseInfo;
    baseInfo.bundleName = info.bundleName;
    baseInfo.userID = info.userID;
    baseInfo.instIndex = 0;

    MigratedInfoIdl migratedInfo;
    migratedInfo.bundleName = info.bundleName;
    migratedInfo.pathList.hapPaths = { info.bundleName };
    migratedInfo.hapBaseInfoList = { baseInfo };
    migratedInfo.uidList = { UID_TRANSFORM_DIVISOR * 1 + 201 };
    migratedInfo.reservedTypeList = { ReservedTypeIdl::NONE };

    BundleMigrateResultIdl result;
    EXPECT_EQ(AccessTokenError::ERR_PARAM_INVALID,
        AccessTokenMigrationManager::GetInstance().MigrateSingleBundle(migratedInfo, result));
    EXPECT_EQ(AccessTokenError::ERR_PARAM_INVALID, result.errcode);

    migratedInfo.uidList = { UID_TRANSFORM_DIVISOR * 100 + 21201 };
    EXPECT_EQ(AccessTokenError::ERR_PARAM_INVALID,
        AccessTokenMigrationManager::GetInstance().MigrateSingleBundle(migratedInfo, result));
    EXPECT_EQ(AccessTokenError::ERR_PARAM_INVALID, result.errcode);
}

/**
 * @tc.name: MigrateInstalledBundles_DuplicateUidInBundle
 * @tc.desc: Duplicate UID within a single bundle request is caught by the migrated-set
 *           mechanism: first occurrence passes the check, second occurrence conflicts.
 * @tc.type: FUNC
 */
HWTEST_F(MigrateInstalledBundlesServiceTest, MigrateInstalledBundles_DuplicateUidInBundle, TestSize.Level1)
{
    MockNativeToken mock("foundation");

    HapInfoParams info = TestCommon::GetInfoManagerTestSystemInfoParms();
    info.bundleName = "com.example.dupuid";
    info.appIDDesc = info.bundleName;

    HapBaseInfoIdl baseInfo0;
    baseInfo0.bundleName = info.bundleName;
    baseInfo0.userID = info.userID;
    baseInfo0.instIndex = 0;

    HapBaseInfoIdl baseInfo1;
    baseInfo1.bundleName = info.bundleName;
    baseInfo1.userID = info.userID;
    baseInfo1.instIndex = 1;

    MigratedInfoIdl migratedInfo;
    migratedInfo.bundleName = info.bundleName;
    migratedInfo.pathList.hapPaths = { info.bundleName };
    migratedInfo.hapBaseInfoList = { baseInfo0, baseInfo1 };
    migratedInfo.uidList = { 20020901, 20020901 }; // duplicate
    migratedInfo.reservedTypeList = { ReservedTypeIdl::NONE, ReservedTypeIdl::NONE };

    auto service = DelayedSingleton<AccessTokenManagerService>::GetInstance();
    ASSERT_NE(nullptr, service);
    std::vector<BundleMigrateResultIdl> results;
    EXPECT_EQ(RET_SUCCESS, service->MigrateInstalledBundles({ migratedInfo }, results));
    ASSERT_EQ(1u, results.size());
    EXPECT_EQ(AccessTokenError::ERR_MIGRATION_UID_DUPLICATED, results[0].errcode);
}

/**
 * @tc.name: MigrateInstalledBundles_DuplicateHapBaseInfoInBundle
 * @tc.desc: Duplicate hapBaseInfo in one request returns ERR_MIGRATION_UID_DUPLICATED.
 * @tc.type: FUNC
 */
HWTEST_F(MigrateInstalledBundlesServiceTest, MigrateInstalledBundles_DuplicateHapBaseInfoInBundle, TestSize.Level1)
{
    MockNativeToken mock("foundation");

    HapInfoParams info = TestCommon::GetInfoManagerTestSystemInfoParms();
    info.bundleName = "com.example.duphapbase";
    info.appIDDesc = info.bundleName;

    HapBaseInfoIdl baseInfo0;
    baseInfo0.bundleName = info.bundleName;
    baseInfo0.userID = info.userID;
    baseInfo0.instIndex = 0;

    HapBaseInfoIdl baseInfo1 = baseInfo0;

    MigratedInfoIdl migratedInfo;
    migratedInfo.bundleName = info.bundleName;
    migratedInfo.pathList.hapPaths = { info.bundleName };
    migratedInfo.hapBaseInfoList = { baseInfo0, baseInfo1 };
    migratedInfo.uidList = { 20020021, 20020022 };
    migratedInfo.reservedTypeList = { ReservedTypeIdl::NONE, ReservedTypeIdl::NONE };

    auto service = DelayedSingleton<AccessTokenManagerService>::GetInstance();
    ASSERT_NE(nullptr, service);
    std::vector<BundleMigrateResultIdl> results;
    EXPECT_EQ(RET_SUCCESS, service->MigrateInstalledBundles({ migratedInfo }, results));
    ASSERT_EQ(1u, results.size());
    EXPECT_EQ(AccessTokenError::ERR_MIGRATION_UID_DUPLICATED, results[0].errcode);

    EXPECT_EQ(AccessTokenMigrationManager::GetInstance().CheckMigrationConflicts(migratedInfo),
        AccessTokenError::ERR_MIGRATION_UID_DUPLICATED);
}

/**
 * @tc.name: MigrateInstalledBundles_CheckMigrationConflictBranches
 * @tc.desc: Cover duplicate hapBaseInfo and bundleId conflict branches in CheckMigrationConflicts.
 * @tc.type: FUNC
 */
HWTEST_F(MigrateInstalledBundlesServiceTest, MigrateInstalledBundles_CheckMigrationConflictBranches, TestSize.Level1)
{
    MockNativeToken mock("foundation");

    HapBaseInfoIdl baseInfo;
    baseInfo.bundleName = "com.example.conflict.dup";
    baseInfo.userID = 100;
    baseInfo.instIndex = 0;
    MigratedInfoIdl dupInfo;
    dupInfo.bundleName = baseInfo.bundleName;
    dupInfo.pathList.hapPaths = {baseInfo.bundleName};
    dupInfo.hapBaseInfoList = {baseInfo, baseInfo};
    dupInfo.uidList = {20025001};
    dupInfo.uidList.push_back(20025002);
    dupInfo.reservedTypeList = {ReservedTypeIdl::NONE, ReservedTypeIdl::NONE};
    EXPECT_EQ(ERR_MIGRATION_UID_DUPLICATED,
        AccessTokenMigrationManager::GetInstance().CheckMigrationConflicts(dupInfo));

    baseInfo.bundleName = "com.example.conflict.invalid";
    MigratedInfoIdl invalidUidInfo;
    invalidUidInfo.bundleName = baseInfo.bundleName;
    invalidUidInfo.pathList.hapPaths = {"a"};
    invalidUidInfo.hapBaseInfoList = {baseInfo};
    invalidUidInfo.uidList = {-1};
    invalidUidInfo.reservedTypeList = {ReservedTypeIdl::NONE};
    EXPECT_EQ(ERR_INVALID_UID, AccessTokenMigrationManager::GetInstance().CheckMigrationConflicts(invalidUidInfo));

    baseInfo.bundleName = "com.example.conflict.same";
    HapBaseInfoIdl sameBaseInfo1;
    sameBaseInfo1.bundleName = baseInfo.bundleName;
    sameBaseInfo1.userID = 101;
    sameBaseInfo1.instIndex = 0;
    MigratedInfoIdl sameBundleIdInfo;
    sameBundleIdInfo.bundleName = baseInfo.bundleName;
    sameBundleIdInfo.pathList.hapPaths = {"b"};
    sameBundleIdInfo.hapBaseInfoList = {baseInfo, sameBaseInfo1};
    sameBundleIdInfo.uidList = {20020011, 20220011};
    sameBundleIdInfo.reservedTypeList = {ReservedTypeIdl::NONE, ReservedTypeIdl::NONE};
    EXPECT_EQ(RET_SUCCESS, AccessTokenMigrationManager::GetInstance().CheckMigrationConflicts(sameBundleIdInfo));

    baseInfo.bundleName = "com.example.conflict.diff";
    HapBaseInfoIdl diffBaseInfo1;
    diffBaseInfo1.bundleName = baseInfo.bundleName;
    diffBaseInfo1.userID = 101;
    diffBaseInfo1.instIndex = 0;
    MigratedInfoIdl diffBundleIdInfo;
    diffBundleIdInfo.bundleName = baseInfo.bundleName;
    diffBundleIdInfo.pathList.hapPaths = {"c"};
    diffBundleIdInfo.hapBaseInfoList = {baseInfo, diffBaseInfo1};
    diffBundleIdInfo.uidList = {20020123};
    diffBundleIdInfo.uidList.push_back(20020456);
    diffBundleIdInfo.reservedTypeList = {ReservedTypeIdl::NONE, ReservedTypeIdl::NONE};
    EXPECT_EQ(ERR_MIGRATION_UID_DUPLICATED,
        AccessTokenMigrationManager::GetInstance().CheckMigrationConflicts(diffBundleIdInfo));
}

/**
 * @tc.name: MigrateInstalledBundles_CachedUidDiffers
 * @tc.desc: Existing token with cached UID different from migration UID fails per-item.
 * @tc.type: FUNC
 */
HWTEST_F(MigrateInstalledBundlesServiceTest, MigrateInstalledBundles_CachedUidDiffers, TestSize.Level1)
{
    MockNativeToken mock("foundation");

    HapInfoParams info = TestCommon::GetInfoManagerTestSystemInfoParms();
    info.bundleName = "com.example.cacheduid";
    info.appIDDesc = info.bundleName;
    HapPolicyParams policy = TestCommon::GetTestPolicyParams();

    AccessTokenIDEx tokenIdEx = {0};
    ASSERT_EQ(RET_SUCCESS, AllocHapTokenLocally(info, policy, tokenIdEx));

    auto infoPtr = AccessTokenInfoManager::GetInstance().GetHapTokenInfoInner(tokenIdEx.tokenIdExStruct.tokenID);
    ASSERT_NE(nullptr, infoPtr);
    infoPtr->SetAppUid(221001); // set a valid appUid different from migration appUid

    MigratedInfoIdl migratedInfo;
    BuildMigratedInfo(info, tokenIdEx.tokenIDEx, 221002, migratedInfo);

    auto service = DelayedSingleton<AccessTokenManagerService>::GetInstance();
    ASSERT_NE(nullptr, service);
    std::vector<BundleMigrateResultIdl> results;
    EXPECT_EQ(RET_SUCCESS, service->MigrateInstalledBundles({ migratedInfo }, results));
    ASSERT_EQ(1u, results.size());
    EXPECT_EQ(AccessTokenError::ERR_MIGRATION_UID_EXISTED, results[0].errcode);
    // Original appUid must be preserved on failure
    EXPECT_EQ(221001, infoPtr->GetAppUid());

    EXPECT_EQ(RET_SUCCESS,
        AccessTokenInfoManager::GetInstance().RemoveHapTokenInfo(tokenIdEx.tokenIdExStruct.tokenID));
}

// =============================================================================
// MigrateInstalledBundles — successful migration paths
// =============================================================================

/**
 * @tc.name: MigrateInstalledBundles_BasicSuccess
 * @tc.desc: Basic migration succeeds: UID updated in cache, DB reflects migrated uid and ReservedType::NONE.
 * @tc.type: FUNC
 */
HWTEST_F(MigrateInstalledBundlesServiceTest, MigrateInstalledBundles_BasicSuccess, TestSize.Level1)
{
    MockNativeToken mock("foundation");

    HapInfoParams info = TestCommon::GetInfoManagerTestSystemInfoParms();
    info.bundleName = "com.example.basic";
    info.appIDDesc = info.bundleName;
    HapPolicyParams policy = TestCommon::GetTestPolicyParams();

    AccessTokenIDEx tokenIdEx = {0};
    ASSERT_EQ(RET_SUCCESS, AllocHapTokenLocally(info, policy, tokenIdEx));

    MigratedInfoIdl migratedInfo;
    BuildMigratedInfo(info, tokenIdEx.tokenIDEx, 221101, migratedInfo);

    auto service = DelayedSingleton<AccessTokenManagerService>::GetInstance();
    ASSERT_NE(nullptr, service);
    std::vector<BundleMigrateResultIdl> results;
    EXPECT_EQ(RET_SUCCESS, service->MigrateInstalledBundles({ migratedInfo }, results));
    ASSERT_EQ(1u, results.size());
    EXPECT_EQ(RET_SUCCESS, results[0].errcode);
    ASSERT_EQ(1u, results[0].tokenIdList.size());
    EXPECT_EQ(tokenIdEx.tokenIDEx, results[0].tokenIdList[0]);
    ASSERT_EQ(1u, results[0].reservedTypeList.size());
    EXPECT_EQ(ReservedTypeIdl::NONE, results[0].reservedTypeList[0]);

    // Verify cache reflects migrated UID
    auto infoPtr = AccessTokenInfoManager::GetInstance().GetHapTokenInfoInner(tokenIdEx.tokenIdExStruct.tokenID);
    ASSERT_NE(nullptr, infoPtr);
    EXPECT_EQ(static_cast<uint32_t>(migratedInfo.uidList[0]), infoPtr->GetAppUid());
    // Verify DB state
    ExpectMigratedDbState(tokenIdEx.tokenIdExStruct.tokenID, info.bundleName, migratedInfo.uidList[0]);

    (void)SpmRemoveEntry(tokenIdEx.tokenIdExStruct.tokenID);
    EXPECT_EQ(RET_SUCCESS, AccessTokenInfoManager::GetInstance().RemoveHapTokenInfo(tokenIdEx.tokenIdExStruct.tokenID));
}

/**
 * @tc.name: MigrateInstalledBundles_InvalidModeInstIndex
 * @tc.desc: mode=1 with instIndex=0 is an illegal combination, migration is rejected with ERR_PARAM_INVALID.
 * @tc.type: FUNC
 */
HWTEST_F(MigrateInstalledBundlesServiceTest, MigrateInstalledBundles_InvalidModeInstIndex, TestSize.Level1)
{
    MockNativeToken mock("foundation");

    HapInfoParams info = TestCommon::GetInfoManagerTestSystemInfoParms();
    info.bundleName = "com.example.invalidmode";
    info.appIDDesc = info.bundleName;
    HapPolicyParams policy = TestCommon::GetTestPolicyParams();

    AccessTokenIDEx tokenIdEx = {0};
    ASSERT_EQ(RET_SUCCESS, AllocHapTokenLocally(info, policy, tokenIdEx));

    MigratedInfoIdl migratedInfo;
    BuildMigratedInfo(info, tokenIdEx.tokenIDEx, 221701, migratedInfo, 1);

    auto service = DelayedSingleton<AccessTokenManagerService>::GetInstance();
    ASSERT_NE(nullptr, service);
    std::vector<BundleMigrateResultIdl> results;
    EXPECT_EQ(RET_SUCCESS, service->MigrateInstalledBundles({ migratedInfo }, results));
    ASSERT_EQ(1u, results.size());
    EXPECT_EQ(AccessTokenError::ERR_PARAM_INVALID, results[0].errcode);
    EXPECT_EQ(0u, results[0].tokenIdList[0]);

    (void)SpmRemoveEntry(tokenIdEx.tokenIdExStruct.tokenID);
    EXPECT_EQ(RET_SUCCESS, AccessTokenInfoManager::GetInstance().RemoveHapTokenInfo(tokenIdEx.tokenIdExStruct.tokenID));
}

/**
 * @tc.name: MigrateInstalledBundles_PreInstalledReservedIdentity
 * @tc.desc: Pre-installed app with RESERVED_IDENTITY: DB shows reserved=RESERVED_IDENTITY.
 * @tc.type: FUNC
 */
HWTEST_F(MigrateInstalledBundlesServiceTest, MigrateInstalledBundles_PreInstalledReservedIdentity, TestSize.Level1)
{
    MockNativeToken mock("foundation");

    HapInfoParams info = TestCommon::GetInfoManagerTestSystemInfoParms();
    info.bundleName = "com.example.preinstall";
    info.appIDDesc = info.bundleName;
    HapPolicyParams policy = TestCommon::GetTestPolicyParams();

    AccessTokenIDEx tokenIdEx = {0};
    ASSERT_EQ(RET_SUCCESS, AllocHapTokenLocally(info, policy, tokenIdEx));

    MigratedInfoIdl migratedInfo;
    BuildMigratedInfo(info, tokenIdEx.tokenIDEx, 221201, migratedInfo);
    migratedInfo.pathList.isPreInstalled = true;
    migratedInfo.reservedTypeList = { ReservedTypeIdl::RESERVED_IDENTITY };

    auto service = DelayedSingleton<AccessTokenManagerService>::GetInstance();
    ASSERT_NE(nullptr, service);
    std::vector<BundleMigrateResultIdl> results;
    EXPECT_EQ(RET_SUCCESS, service->MigrateInstalledBundles({ migratedInfo }, results));
    ASSERT_EQ(1u, results.size());
    EXPECT_EQ(RET_SUCCESS, results[0].errcode);
    ASSERT_EQ(1u, results[0].reservedTypeList.size());
    EXPECT_EQ(ReservedTypeIdl::RESERVED_IDENTITY, results[0].reservedTypeList[0]);
    ExpectMigratedDbState(tokenIdEx.tokenIdExStruct.tokenID, info.bundleName, migratedInfo.uidList[0],
        ReservedType::RESERVED_IDENTITY);

    (void)SpmRemoveEntry(tokenIdEx.tokenIdExStruct.tokenID);
    EXPECT_EQ(RET_SUCCESS,
        AccessTokenInfoManager::GetInstance().RemoveHapTokenInfo(tokenIdEx.tokenIdExStruct.tokenID));
}

/**
 * @tc.name: MigrateInstalledBundles_NewToken
 * @tc.desc: Token does not exist in DB → creates new token with RESERVED_DATA, placeholder DB row with correct UID.
 * @tc.type: FUNC
 */
HWTEST_F(MigrateInstalledBundlesServiceTest, MigrateInstalledBundles_NewToken, TestSize.Level1)
{
    MockNativeToken mock("foundation");

    HapInfoParams info = TestCommon::GetInfoManagerTestSystemInfoParms();
    info.bundleName = "com.example.newtoken2";
    info.appIDDesc = info.bundleName;

    HapBaseInfoIdl baseInfo;
    baseInfo.bundleName = info.bundleName;
    baseInfo.userID = info.userID;
    baseInfo.instIndex = 0;

    MigratedInfoIdl migratedInfo;
    migratedInfo.bundleName = info.bundleName;
    migratedInfo.pathList.hapPaths = { info.bundleName };
    migratedInfo.pathList.isPreInstalled = false;
    migratedInfo.mode = MultipleModeEnumIdl::DEFAULT_OR_MAIN_MODE;
    migratedInfo.hapBaseInfoList = { baseInfo };
    migratedInfo.uidList = { 221301 };
    migratedInfo.reservedTypeList = { ReservedTypeIdl::NONE };

    auto service = DelayedSingleton<AccessTokenManagerService>::GetInstance();
    ASSERT_NE(nullptr, service);
    std::vector<BundleMigrateResultIdl> results;
    EXPECT_EQ(RET_SUCCESS, service->MigrateInstalledBundles({ migratedInfo }, results));
    ASSERT_EQ(1u, results.size());
    EXPECT_EQ(RET_SUCCESS, results[0].errcode);
    ASSERT_EQ(1u, results[0].tokenIdList.size());
    EXPECT_NE(0u, results[0].tokenIdList[0]);
    ASSERT_EQ(1u, results[0].reservedTypeList.size());
    EXPECT_EQ(ReservedTypeIdl::RESERVED_DATA, results[0].reservedTypeList[0]);

    // Verify placeholder DB row exists with correct UID
    GenericValues hapCondition;
    hapCondition.Put(TokenFiledConst::FIELD_TOKEN_ID,
        static_cast<int32_t>(results[0].tokenIdList[0]));
    std::vector<GenericValues> hapResults;
    ASSERT_EQ(RET_SUCCESS, AccessTokenDbOperator::Find(
        AtmDataType::ACCESSTOKEN_HAP_TOKEN_INFO, hapCondition, hapResults));
    ASSERT_EQ(1u, hapResults.size());
    EXPECT_EQ(migratedInfo.uidList[0], hapResults[0].GetInt(TokenFiledConst::FIELD_UID));

    (void)SpmRemoveEntry(results[0].tokenIdList[0]);

    // Remove placeholder DB row — RemoveHapTokenInfo alone may not clean migration-created tokens
    GenericValues delValue;
    delValue.Put(TokenFiledConst::FIELD_TOKEN_ID,
        static_cast<int32_t>(results[0].tokenIdList[0]));
    DelInfo delInfo;
    delInfo.delType = AtmDataType::ACCESSTOKEN_HAP_TOKEN_INFO;
    delInfo.delValue = delValue;
    (void)AccessTokenDbOperator::DeleteAndInsertValues({delInfo}, {});
    (void)AccessTokenInfoManager::GetInstance().RemoveHapTokenInfo(results[0].tokenIdList[0]);
    AccessTokenIDManager::GetInstance().RemoveReservedTokenId(
        static_cast<AccessTokenID>(results[0].tokenIdList[0]));
}

/**
 * @tc.name: MigrateInstalledBundles_ReservedDataExistingToken
 * @tc.desc: An existing active token migrated with RESERVED_DATA leaves the hap token cache and
 *           enters the reserved id set, with the db row persisted as RESERVED_DATA.
 * @tc.type: FUNC
 */
HWTEST_F(MigrateInstalledBundlesServiceTest, MigrateInstalledBundles_ReservedDataExistingToken,
    TestSize.Level1)
{
    MockNativeToken mock("foundation");

    HapInfoParams info = TestCommon::GetInfoManagerTestSystemInfoParms();
    info.bundleName = "com.example.reserveddata.existing";
    info.appIDDesc = info.bundleName;
    HapPolicyParams policy = TestCommon::GetTestPolicyParams();

    AccessTokenIDEx tokenIdEx = {0};
    ASSERT_EQ(RET_SUCCESS, AllocHapTokenLocally(info, policy, tokenIdEx));
    AccessTokenID tokenId = tokenIdEx.tokenIdExStruct.tokenID;
    ASSERT_NE(nullptr, AccessTokenInfoManager::GetInstance().GetHapTokenInfoInner(tokenId));

    MigratedInfoIdl migratedInfo;
    BuildMigratedInfo(info, tokenIdEx.tokenIDEx, 221310, migratedInfo);
    migratedInfo.reservedTypeList = { ReservedTypeIdl::RESERVED_DATA };

    auto service = DelayedSingleton<AccessTokenManagerService>::GetInstance();
    ASSERT_NE(nullptr, service);
    std::vector<BundleMigrateResultIdl> results;
    EXPECT_EQ(RET_SUCCESS, service->MigrateInstalledBundles({ migratedInfo }, results));
    ASSERT_EQ(1u, results.size());
    EXPECT_EQ(RET_SUCCESS, results[0].errcode);
    ASSERT_EQ(1u, results[0].reservedTypeList.size());
    EXPECT_EQ(ReservedTypeIdl::RESERVED_DATA, results[0].reservedTypeList[0]);

    // The reserved-data token is dropped from the active cache and reserved in the id manager.
    EXPECT_EQ(nullptr, AccessTokenInfoManager::GetInstance().GetHapTokenInfoInner(tokenId));
    EXPECT_TRUE(AccessTokenIDManager::GetInstance().IsReservedTokenId(tokenId));

    // The db row persists the migrated uid and reserved type.
    GenericValues hapCondition;
    hapCondition.Put(TokenFiledConst::FIELD_TOKEN_ID, static_cast<int32_t>(tokenId));
    std::vector<GenericValues> hapResults;
    ASSERT_EQ(RET_SUCCESS, AccessTokenDbOperator::Find(
        AtmDataType::ACCESSTOKEN_HAP_TOKEN_INFO, hapCondition, hapResults));
    ASSERT_EQ(1u, hapResults.size());
    EXPECT_EQ(migratedInfo.uidList[0], hapResults[0].GetInt(TokenFiledConst::FIELD_UID));
    EXPECT_EQ(static_cast<int32_t>(ReservedType::RESERVED_DATA),
        hapResults[0].GetInt(TokenFiledConst::FIELD_RESERVED));

    CleanupMigratedToken(tokenId);
    AccessTokenIDManager::GetInstance().RemoveReservedTokenId(tokenId);
}

/**
 * @tc.name: MigrateInstalledBundles_NewTokenReservedStatus
 * @tc.desc: A freshly created migrated token (RESERVED_DATA) is registered as reserved rather than
 *           active and keeps no hap token cache entry.
 * @tc.type: FUNC
 */
HWTEST_F(MigrateInstalledBundlesServiceTest, MigrateInstalledBundles_NewTokenReservedStatus,
    TestSize.Level1)
{
    MockNativeToken mock("foundation");

    HapInfoParams info = TestCommon::GetInfoManagerTestSystemInfoParms();
    info.bundleName = "com.example.reserveddata.newtoken";
    info.appIDDesc = info.bundleName;

    HapBaseInfoIdl baseInfo;
    baseInfo.bundleName = info.bundleName;
    baseInfo.userID = info.userID;
    baseInfo.instIndex = 0;

    MigratedInfoIdl migratedInfo;
    migratedInfo.bundleName = info.bundleName;
    migratedInfo.pathList.hapPaths = { info.bundleName };
    migratedInfo.pathList.isPreInstalled = false;
    migratedInfo.mode = MultipleModeEnumIdl::DEFAULT_OR_MAIN_MODE;
    migratedInfo.hapBaseInfoList = { baseInfo };
    migratedInfo.uidList = { 221311 };
    migratedInfo.reservedTypeList = { ReservedTypeIdl::NONE };

    auto service = DelayedSingleton<AccessTokenManagerService>::GetInstance();
    ASSERT_NE(nullptr, service);
    std::vector<BundleMigrateResultIdl> results;
    EXPECT_EQ(RET_SUCCESS, service->MigrateInstalledBundles({ migratedInfo }, results));
    ASSERT_EQ(1u, results.size());
    EXPECT_EQ(RET_SUCCESS, results[0].errcode);
    ASSERT_EQ(1u, results[0].reservedTypeList.size());
    EXPECT_EQ(ReservedTypeIdl::RESERVED_DATA, results[0].reservedTypeList[0]);

    AccessTokenID tokenId = static_cast<AccessTokenID>(results[0].tokenIdList[0]);
    EXPECT_EQ(nullptr, AccessTokenInfoManager::GetInstance().GetHapTokenInfoInner(tokenId));
    EXPECT_TRUE(AccessTokenIDManager::GetInstance().IsReservedTokenId(tokenId));

    CleanupMigratedToken(tokenId);
    AccessTokenIDManager::GetInstance().RemoveReservedTokenId(tokenId);
}

/**
 * @tc.name: MigrateInstalledBundles_DualMode
 * @tc.desc: Same bundleName migrated in main mode (instIndex 0) and sub mode (instIndex 10000) produces two
 *           distinct tokens, and the sub-mode main instance is not marked as a clone (cloneFlag == 0).
 * @tc.type: FUNC
 */
HWTEST_F(MigrateInstalledBundlesServiceTest, MigrateInstalledBundles_DualMode, TestSize.Level1)
{
    MockNativeToken mock("foundation");

    HapInfoParams info = TestCommon::GetInfoManagerTestSystemInfoParms();
    info.bundleName = "com.example.dualmode";
    info.appIDDesc = info.bundleName;

    HapBaseInfoIdl mainBaseInfo;
    mainBaseInfo.bundleName = info.bundleName;
    mainBaseInfo.userID = info.userID;
    mainBaseInfo.instIndex = 0;

    MigratedInfoIdl mainMigrated;
    BuildDualModeMigratedInfo(mainBaseInfo, MultipleModeEnumIdl::DEFAULT_OR_MAIN_MODE, 221901, mainMigrated);

    HapBaseInfoIdl subBaseInfo = mainBaseInfo;
    subBaseInfo.instIndex = MAIN_CLONE_INDEX_BASE;

    MigratedInfoIdl subMigrated;
    BuildDualModeMigratedInfo(subBaseInfo, MultipleModeEnumIdl::SUB_MODE, 221902, subMigrated);

    auto service = DelayedSingleton<AccessTokenManagerService>::GetInstance();
    ASSERT_NE(nullptr, service);
    std::vector<BundleMigrateResultIdl> results;
    EXPECT_EQ(RET_SUCCESS, service->MigrateInstalledBundles({ mainMigrated, subMigrated }, results));
    ASSERT_EQ(2u, results.size());
    EXPECT_EQ(RET_SUCCESS, results[0].errcode);
    EXPECT_EQ(RET_SUCCESS, results[1].errcode);
    ASSERT_EQ(1u, results[0].tokenIdList.size());
    ASSERT_EQ(1u, results[1].tokenIdList.size());
    EXPECT_NE(0u, results[0].tokenIdList[0]);
    EXPECT_NE(0u, results[1].tokenIdList[0]);
    EXPECT_NE(results[0].tokenIdList[0], results[1].tokenIdList[0]);

    AccessTokenID mainTokenId = static_cast<AccessTokenID>(results[0].tokenIdList[0]);
    AccessTokenID subTokenId = static_cast<AccessTokenID>(results[1].tokenIdList[0]);
    EXPECT_EQ(0, TokenIDAttributes::GetTokenIdCloneFlag(mainTokenId));
    EXPECT_EQ(0, TokenIDAttributes::GetTokenIdCloneFlag(subTokenId));

    for (AccessTokenID tokenId : { mainTokenId, subTokenId }) {
        CleanupMigratedToken(tokenId);
        AccessTokenIDManager::GetInstance().RemoveReservedTokenId(tokenId);
    }
}

/**
 * @tc.name: MigrateInstalledBundles_BatchMixedValidity
 * @tc.desc: Batch migration — bad bundle fails per-item, valid bundle succeeds independently.
 * @tc.type: FUNC
 */
HWTEST_F(MigrateInstalledBundlesServiceTest, MigrateInstalledBundles_BatchMixedValidity, TestSize.Level1)
{
    MockNativeToken mock("foundation");

    HapInfoParams info = TestCommon::GetInfoManagerTestSystemInfoParms();
    info.bundleName = "com.example.batch";
    info.appIDDesc = info.bundleName;
    HapPolicyParams policy = TestCommon::GetTestPolicyParams();

    AccessTokenIDEx tokenIdEx = {0};
    ASSERT_EQ(RET_SUCCESS, AllocHapTokenLocally(info, policy, tokenIdEx));

    MigratedInfoIdl invalidInfo;
    invalidInfo.bundleName = "bad bundle name";

    MigratedInfoIdl validInfo;
    BuildMigratedInfo(info, tokenIdEx.tokenIDEx, 221401, validInfo);

    auto service = DelayedSingleton<AccessTokenManagerService>::GetInstance();
    ASSERT_NE(nullptr, service);

    std::vector<BundleMigrateResultIdl> results;
    EXPECT_EQ(RET_SUCCESS, service->MigrateInstalledBundles({ invalidInfo, validInfo }, results));
    ASSERT_EQ(2u, results.size());
    EXPECT_EQ(AccessTokenError::ERR_PARAM_INVALID, results[0].errcode);
    EXPECT_EQ(RET_SUCCESS, results[1].errcode);
    ASSERT_EQ(1u, results[1].tokenIdList.size());
    EXPECT_EQ(tokenIdEx.tokenIDEx, results[1].tokenIdList[0]);

    // Valid bundle should have its UID and DB updated
    auto infoPtr = AccessTokenInfoManager::GetInstance().GetHapTokenInfoInner(tokenIdEx.tokenIdExStruct.tokenID);
    ASSERT_NE(nullptr, infoPtr);
    EXPECT_EQ(static_cast<uint32_t>(validInfo.uidList[0]), infoPtr->GetAppUid());
    ExpectMigratedDbState(tokenIdEx.tokenIdExStruct.tokenID, info.bundleName, validInfo.uidList[0]);

    (void)SpmRemoveEntry(tokenIdEx.tokenIdExStruct.tokenID);
    EXPECT_EQ(RET_SUCCESS,
        AccessTokenInfoManager::GetInstance().RemoveHapTokenInfo(tokenIdEx.tokenIdExStruct.tokenID));
}

// =============================================================================
// MigrateInstalledBundles — UID conflict after DB commit
// =============================================================================

/**
 * @tc.name: MigrateInstalledBundles_UidConflictAfterSuccess
 * @tc.desc: After a successful migration, the UID is committed to DB.
 *           Re-migrating the same bundle with the same UID is idempotent and succeeds.
 * @tc.type: FUNC
 */
HWTEST_F(MigrateInstalledBundlesServiceTest, MigrateInstalledBundles_UidConflictAfterSuccess, TestSize.Level1)
{
    MockNativeToken mock("foundation");

    HapInfoParams info = TestCommon::GetInfoManagerTestSystemInfoParms();
    info.bundleName = "com.example.consumed";
    info.appIDDesc = info.bundleName;
    HapPolicyParams policy = TestCommon::GetTestPolicyParams();

    AccessTokenIDEx tokenIdEx = {0};
    ASSERT_EQ(RET_SUCCESS, AllocHapTokenLocally(info, policy, tokenIdEx));

    MigratedInfoIdl migratedInfo;
    BuildMigratedInfo(info, tokenIdEx.tokenIDEx, 223101, migratedInfo);

    auto service = DelayedSingleton<AccessTokenManagerService>::GetInstance();
    ASSERT_NE(nullptr, service);

    // First migration succeeds — UID is committed to DB
    std::vector<BundleMigrateResultIdl> results;
    EXPECT_EQ(RET_SUCCESS, service->MigrateInstalledBundles({ migratedInfo }, results));
    ASSERT_EQ(1u, results.size());
    EXPECT_EQ(RET_SUCCESS, results[0].errcode);

    // Second migration with the same bundle and UID is idempotent — the owner bundle matches
    std::vector<BundleMigrateResultIdl> results2;
    EXPECT_EQ(RET_SUCCESS, service->MigrateInstalledBundles({ migratedInfo }, results2));
    ASSERT_EQ(1u, results2.size());
    EXPECT_EQ(RET_SUCCESS, results2[0].errcode);

    (void)SpmRemoveEntry(tokenIdEx.tokenIdExStruct.tokenID);
    EXPECT_EQ(RET_SUCCESS, AccessTokenInfoManager::GetInstance().RemoveHapTokenInfo(tokenIdEx.tokenIdExStruct.tokenID));
}

/**
 * @tc.name: MigrateInstalledBundles_CrossBundleUidConflictAfterSuccess
 * @tc.desc: After one bundle migrates successfully, another bundle reusing the same uid fails with
 *           ERR_MIGRATION_UID_DUPLICATED.
 * @tc.type: FUNC
 */
HWTEST_F(MigrateInstalledBundlesServiceTest, MigrateInstalledBundles_CrossBundleUidConflictAfterSuccess,
    TestSize.Level1)
{
    MockNativeToken mock("foundation");

    HapInfoParams infoA = TestCommon::GetInfoManagerTestSystemInfoParms();
    infoA.bundleName = "com.example.crossuid.a";
    infoA.appIDDesc = infoA.bundleName;
    HapPolicyParams policyA = TestCommon::GetTestPolicyParams();

    AccessTokenIDEx tokenIdExA = {0};
    ASSERT_EQ(RET_SUCCESS, AllocHapTokenLocally(infoA, policyA, tokenIdExA));

    MigratedInfoIdl migratedInfoA;
    BuildMigratedInfo(infoA, tokenIdExA.tokenIDEx, 223111, migratedInfoA);

    auto service = DelayedSingleton<AccessTokenManagerService>::GetInstance();
    ASSERT_NE(nullptr, service);

    std::vector<BundleMigrateResultIdl> resultsA;
    EXPECT_EQ(RET_SUCCESS, service->MigrateInstalledBundles({ migratedInfoA }, resultsA));
    ASSERT_EQ(1u, resultsA.size());
    EXPECT_EQ(RET_SUCCESS, resultsA[0].errcode);

    HapInfoParams infoB = TestCommon::GetInfoManagerTestSystemInfoParms();
    infoB.bundleName = "com.example.crossuid.b";
    infoB.appIDDesc = infoB.bundleName;
    HapPolicyParams policyB = TestCommon::GetTestPolicyParams();

    AccessTokenIDEx tokenIdExB = {0};
    ASSERT_EQ(RET_SUCCESS, AllocHapTokenLocally(infoB, policyB, tokenIdExB));

    MigratedInfoIdl migratedInfoB;
    BuildMigratedInfo(infoB, tokenIdExB.tokenIDEx, 223111, migratedInfoB);

    std::vector<BundleMigrateResultIdl> resultsB;
    EXPECT_EQ(RET_SUCCESS, service->MigrateInstalledBundles({ migratedInfoB }, resultsB));
    ASSERT_EQ(1u, resultsB.size());
    EXPECT_EQ(AccessTokenError::ERR_MIGRATION_UID_DUPLICATED, resultsB[0].errcode);
    EXPECT_EQ(AccessTokenMigrationManager::GetInstance().CheckMigrationConflicts(migratedInfoB),
        AccessTokenError::ERR_MIGRATION_UID_DUPLICATED);

    (void)SpmRemoveEntry(tokenIdExA.tokenIdExStruct.tokenID);
    EXPECT_EQ(RET_SUCCESS,
        AccessTokenInfoManager::GetInstance().RemoveHapTokenInfo(tokenIdExA.tokenIdExStruct.tokenID));
    (void)SpmRemoveEntry(tokenIdExB.tokenIdExStruct.tokenID);
    EXPECT_EQ(RET_SUCCESS,
        AccessTokenInfoManager::GetInstance().RemoveHapTokenInfo(tokenIdExB.tokenIdExStruct.tokenID));
}

/**
 * @tc.name: MigrateInstalledBundles_RetryAfterFailure
 * @tc.desc: After a failed migration, the UID is not committed to DB.
 *           A retry succeeds once the conflict is resolved.
 * @tc.type: FUNC
 */
HWTEST_F(MigrateInstalledBundlesServiceTest, MigrateInstalledBundles_RetryAfterFailure, TestSize.Level1)
{
    MockNativeToken mock("foundation");

    HapInfoParams info = TestCommon::GetInfoManagerTestSystemInfoParms();
    info.bundleName = "com.example.retained";
    info.appIDDesc = info.bundleName;
    HapPolicyParams policy = TestCommon::GetTestPolicyParams();

    AccessTokenIDEx tokenIdEx = {0};
    ASSERT_EQ(RET_SUCCESS, AllocHapTokenLocally(info, policy, tokenIdEx));

    // Set a conflicting cached appUid so the first migration fails
    auto infoPtr = AccessTokenInfoManager::GetInstance().GetHapTokenInfoInner(tokenIdEx.tokenIdExStruct.tokenID);
    ASSERT_NE(nullptr, infoPtr);
    infoPtr->SetAppUid(203201);

    MigratedInfoIdl migratedInfo;
    BuildMigratedInfo(info, tokenIdEx.tokenIDEx, 223202, migratedInfo);

    auto service = DelayedSingleton<AccessTokenManagerService>::GetInstance();
    ASSERT_NE(nullptr, service);

    // First migration fails due to cached UID conflict
    std::vector<BundleMigrateResultIdl> results;
    EXPECT_EQ(RET_SUCCESS, service->MigrateInstalledBundles({ migratedInfo }, results));
    ASSERT_EQ(1u, results.size());
    EXPECT_EQ(AccessTokenError::ERR_MIGRATION_UID_EXISTED, results[0].errcode);

    // appUid is not in cache - retry should succeed after fixing the conflict
    infoPtr->SetAppUid(-1); // INVALID_HAP_UID
    std::vector<BundleMigrateResultIdl> results2;
    EXPECT_EQ(RET_SUCCESS, service->MigrateInstalledBundles({ migratedInfo }, results2));
    ASSERT_EQ(1u, results2.size());
    EXPECT_EQ(RET_SUCCESS, results2[0].errcode);

    (void)SpmRemoveEntry(tokenIdEx.tokenIdExStruct.tokenID);
    EXPECT_EQ(RET_SUCCESS,
        AccessTokenInfoManager::GetInstance().RemoveHapTokenInfo(tokenIdEx.tokenIdExStruct.tokenID));
}

// =============================================================================
// FinishMigration — one spec per test
// =============================================================================

/**
 * @tc.name: FinishMigration_FirstCall
 * @tc.desc: First FinishMigration call returns RET_SUCCESS and sets migrationDone_ flag.
 * @tc.type: FUNC
 */
HWTEST_F(MigrateInstalledBundlesServiceTest, FinishMigration_FirstCall, TestSize.Level1)
{
    MockNativeToken mock("foundation");

    {
        std::unique_lock<std::shared_mutex> lock(AccessTokenIDManager::GetInstance().migrationLock_);
        ASSERT_FALSE(AccessTokenIDManager::GetInstance().migrationDone_);
    }

    auto service = DelayedSingleton<AccessTokenManagerService>::GetInstance();
    ASSERT_NE(nullptr, service);
    EXPECT_EQ(RET_SUCCESS, service->FinishMigration());

    {
        std::unique_lock<std::shared_mutex> lock(AccessTokenIDManager::GetInstance().migrationLock_);
        EXPECT_TRUE(AccessTokenIDManager::GetInstance().migrationDone_);
    }
}

/**
 * @tc.name: FinishMigration_SecondCall
 * @tc.desc: Second FinishMigration call returns ERR_MIGRATION_COMPLETED.
 * @tc.type: FUNC
 */
HWTEST_F(MigrateInstalledBundlesServiceTest, FinishMigration_SecondCall, TestSize.Level1)
{
    MockNativeToken mock("foundation");
    auto service = DelayedSingleton<AccessTokenManagerService>::GetInstance();
    ASSERT_NE(nullptr, service);
    ASSERT_EQ(RET_SUCCESS, service->FinishMigration());
    EXPECT_EQ(AccessTokenError::ERR_MIGRATION_COMPLETED, service->FinishMigration());
}

/**
 * @tc.name: FinishMigration_RefreshNextBundleId
 * @tc.desc: FinishMigration refreshes scanStartBundleId_ in memory.
 * @tc.type: FUNC
 */
HWTEST_F(MigrateInstalledBundlesServiceTest, FinishMigration_RefreshNextBundleId, TestSize.Level1)
{
    MockNativeToken mock("foundation");
    int32_t minBundleId = AccessTokenIDManager::GetInstance().GetBundleIdMin();
    int32_t cachedBundleId = minBundleId + 5;
    AccessTokenIDManager::GetInstance().bundleIdSet_.insert(cachedBundleId);

    auto service = DelayedSingleton<AccessTokenManagerService>::GetInstance();
    ASSERT_NE(nullptr, service);
    ASSERT_EQ(RET_SUCCESS, service->FinishMigration());
    ASSERT_EQ(cachedBundleId + 1, AccessTokenIDManager::GetInstance().scanStartBundleId_);
}

/**
 * @tc.name: CheckMigratedUidSet_RefreshReservedBundleIdList
 * @tc.desc: CheckMigratedUidSet refreshes reservedBundleIdSet_ and persists missing bundle ids.
 * @tc.type: FUNC
 */
HWTEST_F(MigrateInstalledBundlesServiceTest, CheckMigratedUidSet_RefreshReservedBundleIdList, TestSize.Level1)
{
    MockNativeToken mock("foundation");
    HapInfoParams info = TestCommon::GetInfoManagerTestSystemInfoParms();
    info.bundleName = "com.example.check.uid.set";
    info.appIDDesc = info.bundleName;
    HapPolicyParams policy = TestCommon::GetTestPolicyParams();
    AccessTokenIDEx tokenIdEx = {0};
    ASSERT_EQ(RET_SUCCESS, AllocHapTokenLocally(info, policy, tokenIdEx));
    // Load the identity map so CheckMigratedUidSet can see the locally created token.
    AccessTokenMigrationManager::GetInstance().ResetMigrationCache();
    ASSERT_EQ(RET_SUCCESS, AccessTokenMigrationManager::GetInstance().LoadDbCacheIfNeeded());

    HapTokenInfo hapInfo;
    ASSERT_EQ(RET_SUCCESS,
        AccessTokenInfoManager::GetInstance().GetHapTokenInfo(tokenIdEx.tokenIdExStruct.tokenID, hapInfo));
    int32_t reservedBundleId = BUNDLE_ID_MAX - 1;
    int32_t reservedUid = UID_TRANSFORM_DIVISOR * 100 + reservedBundleId;
    std::set<int32_t> totalUids = {hapInfo.uid, reservedUid};
    std::set<int32_t> unreceivedUids;
    ASSERT_EQ(RET_SUCCESS,
        AccessTokenMigrationManager::GetInstance().CheckMigratedUidSet(totalUids, unreceivedUids));
    EXPECT_EQ(std::set<int32_t>({reservedUid}), unreceivedUids);
    EXPECT_GT(AccessTokenIDManager::GetInstance().bundleIdSet_.count(reservedBundleId), 0U);

    std::vector<GenericValues> results = QueryReservedBundleIdRecord();
    ASSERT_EQ(1U, results.size());
    EXPECT_NE(std::string::npos,
        results[0].GetString(TokenFiledConst::FIELD_VALUE).find(std::to_string(reservedBundleId)));
    (void)AccessTokenInfoManager::GetInstance().RemoveHapTokenInfo(tokenIdEx.tokenIdExStruct.tokenID);
}

#ifdef IS_SUPPORT_HAP_RUNNING
// =============================================================================
// MigrationVerifyHelper::VerifyMigratedBundle — triggered via worker after MigrateInstalledBundles
// Each test calls Shutdown() after migration to wait for the worker to finish
// verification synchronously, then checks DB state.
// =============================================================================

/**
 * @tc.name: VerifyMigratedBundle_WorkerHapSignVerifyFailure
 * @tc.desc: Worker calls VerifyMigratedBundle with failing mock verifyRet_;
 *          migration DB state remains unchanged after verification failure.
 * @tc.type: FUNC
 */
HWTEST_F(MigrateInstalledBundlesServiceTest, VerifyMigratedBundle_WorkerHapSignVerifyFailure, TestSize.Level1)
{
    MockNativeToken mock("foundation");

    HapInfoParams info = TestCommon::GetInfoManagerTestSystemInfoParms();
    info.bundleName = "com.example.verify.fail";
    info.appIDDesc = info.bundleName;
    HapPolicyParams policy = TestCommon::GetTestPolicyParams();

    AccessTokenIDEx tokenIdEx = {0};
    ASSERT_EQ(RET_SUCCESS, AllocHapTokenLocally(info, policy, tokenIdEx));

    MigratedInfoIdl migratedInfo;
    BuildMigratedInfo(info, tokenIdEx.tokenIDEx, 222001, migratedInfo);

    // Inject verification failure before migration — worker will see this
    mockAdapter_.verifyRet_ = AccessTokenError::ERR_PARAM_INVALID;

    auto service = DelayedSingleton<AccessTokenManagerService>::GetInstance();
    ASSERT_NE(nullptr, service);
    std::vector<BundleMigrateResultIdl> results;
    EXPECT_EQ(RET_SUCCESS, service->MigrateInstalledBundles({ migratedInfo }, results));
    ASSERT_EQ(1u, results.size());
    EXPECT_EQ(RET_SUCCESS, results[0].errcode);

    // Migration DB state must still be intact — verification failed, no changes committed
    ExpectMigratedDbState(tokenIdEx.tokenIdExStruct.tokenID, info.bundleName, migratedInfo.uidList[0]);

    mockAdapter_.verifyRet_ = RET_SUCCESS;

    (void)SpmRemoveEntry(tokenIdEx.tokenIdExStruct.tokenID);
    EXPECT_EQ(RET_SUCCESS,
        AccessTokenInfoManager::GetInstance().RemoveHapTokenInfo(tokenIdEx.tokenIdExStruct.tokenID));
}

/**
 * @tc.name: VerifyMigratedBundle_WorkerBundleNameMismatch
 * @tc.desc: Worker sees verified bundleName != migratedInfo.bundleName;
 *          migration DB state remains unchanged.
 * @tc.type: FUNC
 */
HWTEST_F(MigrateInstalledBundlesServiceTest, VerifyMigratedBundle_WorkerBundleNameMismatch, TestSize.Level1)
{
    MockNativeToken mock("foundation");

    HapInfoParams info = TestCommon::GetInfoManagerTestSystemInfoParms();
    info.bundleName = "com.example.match";
    info.appIDDesc = info.bundleName;
    HapPolicyParams policy = TestCommon::GetTestPolicyParams();

    AccessTokenIDEx tokenIdEx = {0};
    ASSERT_EQ(RET_SUCCESS, AllocHapTokenLocally(info, policy, tokenIdEx));

    MigratedInfoIdl migratedInfo;
    BuildMigratedInfo(info, tokenIdEx.tokenIDEx, 222101, migratedInfo);
    // Override hapPaths to a different name — mock sets verified bundleName to this value
    migratedInfo.pathList.hapPaths = { "com.example.mismatch" };

    auto service = DelayedSingleton<AccessTokenManagerService>::GetInstance();
    ASSERT_NE(nullptr, service);
    std::vector<BundleMigrateResultIdl> results;
    EXPECT_EQ(RET_SUCCESS, service->MigrateInstalledBundles({ migratedInfo }, results));
    ASSERT_EQ(1u, results.size());
    EXPECT_EQ(RET_SUCCESS, results[0].errcode);

    // Migration DB state must still be intact
    ExpectMigratedDbState(tokenIdEx.tokenIdExStruct.tokenID, info.bundleName, migratedInfo.uidList[0]);

    (void)SpmRemoveEntry(tokenIdEx.tokenIdExStruct.tokenID);
    EXPECT_EQ(RET_SUCCESS,
        AccessTokenInfoManager::GetInstance().RemoveHapTokenInfo(tokenIdEx.tokenIdExStruct.tokenID));
}

/**
 * @tc.name: VerifyMigratedBundle_WorkerSuccess
 * @tc.desc: Worker completes VerifyMigratedBundle successfully;
 *          DB reflects both migrated UID and verified sign info.
 * @tc.type: FUNC
 */
HWTEST_F(MigrateInstalledBundlesServiceTest, VerifyMigratedBundle_WorkerSuccess, TestSize.Level1)
{
    MockNativeToken mock("foundation");

    HapInfoParams info = TestCommon::GetInfoManagerTestSystemInfoParms();
    info.bundleName = "com.example.verify.ok";
    info.appIDDesc = info.bundleName;
    HapPolicyParams policy = TestCommon::GetTestPolicyParams();

    AccessTokenIDEx tokenIdEx = {0};
    ASSERT_EQ(RET_SUCCESS, AllocHapTokenLocally(info, policy, tokenIdEx));

    MigratedInfoIdl migratedInfo;
    BuildMigratedInfo(info, tokenIdEx.tokenIDEx, 222201, migratedInfo);

    // Configure mock adapter to return a verified bundle name matching migratedInfo.bundleName
    mockAdapter_.bundleName_ = info.bundleName;

    auto service = DelayedSingleton<AccessTokenManagerService>::GetInstance();
    ASSERT_NE(nullptr, service);
    std::vector<BundleMigrateResultIdl> results;
    EXPECT_EQ(RET_SUCCESS, service->MigrateInstalledBundles({ migratedInfo }, results));
    ASSERT_EQ(1u, results.size());
    EXPECT_EQ(RET_SUCCESS, results[0].errcode);

    // DB should have both migrated state and verified sign info
    ExpectMigratedDbState(tokenIdEx.tokenIdExStruct.tokenID, info.bundleName, migratedInfo.uidList[0],
        ReservedType::NONE, true);

    (void)SpmRemoveEntry(tokenIdEx.tokenIdExStruct.tokenID);
    EXPECT_EQ(RET_SUCCESS,
        AccessTokenInfoManager::GetInstance().RemoveHapTokenInfo(tokenIdEx.tokenIdExStruct.tokenID));
}
#endif

// =============================================================================
// misc — supplementary coverage (IsTokenIdValid, IsStringListValid, Kit APIs,
//        permission-denial branches)
// =============================================================================

/**
 * @tc.name: IsStringListValid_ExceedsMaxLength
 * @tc.desc: A string in the list exceeding MAX_LENGTH (256) returns false.
 * @tc.type: FUNC
 */
HWTEST_F(MigrateInstalledBundlesServiceTest, IsStringListValid_ExceedsMaxLength, TestSize.Level1)
{
    // Valid list as baseline
    EXPECT_TRUE(DataValidator::IsStringListValid({"valid"}));
    // Exceeds MAX_LENGTH (256)
    std::string tooLong(257, 'x');
    EXPECT_FALSE(DataValidator::IsStringListValid({tooLong}));
    // Mixed: first valid, second too long
    EXPECT_FALSE(DataValidator::IsStringListValid({"valid", tooLong}));
    // IsListSizeValid returns false: empty list (size == 0)
    EXPECT_FALSE(DataValidator::IsStringListValid({}));
    // value.empty() returns true: empty string item
    EXPECT_FALSE(DataValidator::IsStringListValid({""}));
    EXPECT_FALSE(DataValidator::IsStringListValid({"valid", ""}));
}

/**
 * @tc.name: MigrateInstalledBundles_KitHapBaseInfoNotEmpty
 * @tc.desc: MigrateInstalledBundles through AccessTokenKit with non-empty hapBaseInfoList migrates successfully.
 * @tc.type: FUNC
 */
HWTEST_F(MigrateInstalledBundlesServiceTest, MigrateInstalledBundles_KitHapBaseInfoNotEmpty, TestSize.Level1)
{
    MockNativeToken mock("foundation");

    HapInfoParams info = TestCommon::GetInfoManagerTestSystemInfoParms();
    info.bundleName = "com.example.kitmigrate";
    info.appIDDesc = info.bundleName;
    HapPolicyParams policy = TestCommon::GetTestPolicyParams();

    MigratedInfo migratedInfo;
    migratedInfo.bundleName = info.bundleName;
    migratedInfo.pathList.hapPaths = { TEST_PATH };
    migratedInfo.pathList.isPreInstalled = false;
    HapBaseInfo baseInfo;
    baseInfo.userID = info.userID;
    baseInfo.bundleName = info.bundleName;
    baseInfo.instIndex = 0;
    migratedInfo.hapBaseInfoList = { baseInfo };
    migratedInfo.uidList = { 221615 };
    migratedInfo.reservedTypeList = { ReservedType::NONE };

    auto service = DelayedSingleton<AccessTokenManagerService>::GetInstance();
    ASSERT_NE(nullptr, service);
    std::vector<BundleMigrateResult> results;
    EXPECT_EQ(RET_SUCCESS, AccessTokenKit::MigrateInstalledBundles({ migratedInfo }, results));
    ASSERT_EQ(1u, results.size());
    EXPECT_EQ(RET_SUCCESS, results[0].errcode);
    ASSERT_EQ(1u, results[0].tokenIdList.size());

    ExpectMigratedDbState(results[0].tokenIdList[0].tokenIDEx, info.bundleName,
        migratedInfo.uidList[0], ReservedType::RESERVED_DATA);

    (void)SpmRemoveEntry(results[0].tokenIdList[0].tokenIDEx);
    (void)AccessTokenKit::DeleteToken(results[0].tokenIdList[0].tokenIdExStruct.tokenID);
    AccessTokenIDManager::GetInstance().RemoveReservedTokenId(
        results[0].tokenIdList[0].tokenIdExStruct.tokenID);
    (void)AccessTokenKit::FinishMigration();
}

/**
 * @tc.name: MigrateInstalledBundles_NoPermission
 * @tc.desc: MigrateInstalledBundles returns ERR_PERMISSION_DENIED when caller lacks MANAGE_HAP_TOKENID_PERMISSION.
 * @tc.type: FUNC
 */
HWTEST_F(MigrateInstalledBundlesServiceTest, MigrateInstalledBundles_NoPermission, TestSize.Level1)
{
    MockHapToken mock("com.example.noperm", {}, false);
    UidGuard guard(2000);
    auto service = DelayedSingleton<AccessTokenManagerService>::GetInstance();
    ASSERT_NE(nullptr, service);
    MigratedInfoIdl migratedInfo;
    migratedInfo.bundleName = "com.example.test";
    std::vector<BundleMigrateResultIdl> results;
    EXPECT_EQ(AccessTokenError::ERR_PERMISSION_DENIED,
        service->MigrateInstalledBundles({ migratedInfo }, results));
}

/**
 * @tc.name: FinishMigration_NoPermission
 * @tc.desc: FinishMigration returns ERR_PERMISSION_DENIED when caller lacks MANAGE_HAP_TOKENID_PERMISSION.
 * @tc.type: FUNC
 */
HWTEST_F(MigrateInstalledBundlesServiceTest, FinishMigration_NoPermission, TestSize.Level1)
{
    MockHapToken mock("com.example.noperm", {}, false);
    UidGuard guard(2000);
    auto service = DelayedSingleton<AccessTokenManagerService>::GetInstance();
    ASSERT_NE(nullptr, service);
    EXPECT_EQ(AccessTokenError::ERR_PERMISSION_DENIED, service->FinishMigration());
}

/**
 * @tc.name: MigrateInstalledBundles_BothListSizeMismatch
 * @tc.desc: uidList and reservedTypeList both mismatch hapBaseInfoList size
 * @tc.type: FUNC
 */
HWTEST_F(MigrateInstalledBundlesServiceTest, MigrateInstalledBundles_BothListSizeMismatch, TestSize.Level1)
{
    MockNativeToken mock("foundation");

    HapInfoParams info = TestCommon::GetInfoManagerTestSystemInfoParms();
    info.bundleName = "com.example.bothmismatch";

    HapBaseInfoIdl baseInfo;
    baseInfo.bundleName = info.bundleName;
    baseInfo.userID = info.userID;
    baseInfo.instIndex = 0;

    MigratedInfoIdl migratedInfo;
    migratedInfo.bundleName = info.bundleName;
    migratedInfo.pathList.hapPaths = { info.bundleName };
    migratedInfo.hapBaseInfoList = { baseInfo, baseInfo }; // size 2
    migratedInfo.uidList = { 20020901 };                     // size 1
    migratedInfo.reservedTypeList = {};                     // size 0

    auto service = DelayedSingleton<AccessTokenManagerService>::GetInstance();
    ASSERT_NE(nullptr, service);
    std::vector<BundleMigrateResultIdl> results;
    EXPECT_EQ(RET_SUCCESS, service->MigrateInstalledBundles({ migratedInfo }, results));
    ASSERT_EQ(1u, results.size());
    EXPECT_EQ(AccessTokenError::ERR_PARAM_INVALID, results[0].errcode);
}

/**
 * @tc.name: MigrateInstalledBundles_DuplicateUidSeparateTokens
 * @tc.desc: Two haps with same UID in one bundle — intra-bundle duplicate caught
 *           by the migrated-set mechanism.
 * @tc.type: FUNC
 */
HWTEST_F(MigrateInstalledBundlesServiceTest, MigrateInstalledBundles_DuplicateUidSeparateTokens, TestSize.Level1)
{
    MockNativeToken mock("foundation");

    HapInfoParams info = TestCommon::GetInfoManagerTestSystemInfoParms();
    info.bundleName = "com.example.dupuidsep";

    HapBaseInfoIdl baseInfo;
    baseInfo.bundleName = info.bundleName;
    baseInfo.userID = info.userID;
    baseInfo.instIndex = 0;

    HapBaseInfoIdl cloneBaseInfo;
    cloneBaseInfo.bundleName = info.bundleName;
    cloneBaseInfo.userID = info.userID;
    cloneBaseInfo.instIndex = 1;

    MigratedInfoIdl migratedInfo;
    migratedInfo.bundleName = info.bundleName;
    migratedInfo.pathList.hapPaths = { info.bundleName };
    migratedInfo.mode = MultipleModeEnumIdl::DEFAULT_OR_MAIN_MODE;
    migratedInfo.hapBaseInfoList = { baseInfo, cloneBaseInfo };
    migratedInfo.uidList = { 20021001, 20021001 }; // same UID
    migratedInfo.reservedTypeList = { ReservedTypeIdl::NONE, ReservedTypeIdl::NONE };

    auto service = DelayedSingleton<AccessTokenManagerService>::GetInstance();
    ASSERT_NE(nullptr, service);
    std::vector<BundleMigrateResultIdl> results;
    EXPECT_EQ(RET_SUCCESS, service->MigrateInstalledBundles({ migratedInfo }, results));
    ASSERT_EQ(1u, results.size());
    EXPECT_EQ(AccessTokenError::ERR_MIGRATION_UID_DUPLICATED, results[0].errcode);
}

/**
 * @tc.name: MigrateInstalledBundles_DuplicateBundleIdAcrossHaps
 * @tc.desc: Existing migrated bundleId reused by another bundle returns ERR_MIGRATION_UID_DUPLICATED.
 * @tc.type: FUNC
 */
HWTEST_F(MigrateInstalledBundlesServiceTest, MigrateInstalledBundles_DuplicateBundleIdAcrossHaps, TestSize.Level1)
{
    MockNativeToken mock("foundation");

    HapInfoParams infoA = TestCommon::GetInfoManagerTestSystemInfoParms();
    infoA.bundleName = "com.example.dupbundleid.a";
    infoA.appIDDesc = infoA.bundleName;
    HapPolicyParams policyA = TestCommon::GetTestPolicyParams();

    AccessTokenIDEx tokenIdExA = {0};
    ASSERT_EQ(RET_SUCCESS, AllocHapTokenLocally(infoA, policyA, tokenIdExA));

    MigratedInfoIdl migratedInfoA;
    BuildMigratedInfo(infoA, tokenIdExA.tokenIDEx, 221101, migratedInfoA);

    auto service = DelayedSingleton<AccessTokenManagerService>::GetInstance();
    ASSERT_NE(nullptr, service);
    std::vector<BundleMigrateResultIdl> resultsA;
    EXPECT_EQ(RET_SUCCESS, service->MigrateInstalledBundles({ migratedInfoA }, resultsA));
    ASSERT_EQ(1u, resultsA.size());
    EXPECT_EQ(RET_SUCCESS, resultsA[0].errcode);

    HapInfoParams infoB = TestCommon::GetInfoManagerTestSystemInfoParms();
    infoB.bundleName = "com.example.dupbundleid.b";
    infoB.appIDDesc = infoB.bundleName;
    HapPolicyParams policyB = TestCommon::GetTestPolicyParams();

    AccessTokenIDEx tokenIdExB = {0};
    ASSERT_EQ(RET_SUCCESS, AllocHapTokenLocally(infoB, policyB, tokenIdExB));

    MigratedInfoIdl migratedInfoB;
    BuildMigratedInfo(infoB, tokenIdExB.tokenIDEx, 20221101, migratedInfoB);

    std::vector<BundleMigrateResultIdl> resultsB;
    EXPECT_EQ(RET_SUCCESS, service->MigrateInstalledBundles({ migratedInfoB }, resultsB));
    ASSERT_EQ(1u, resultsB.size());
    EXPECT_EQ(AccessTokenError::ERR_MIGRATION_UID_DUPLICATED, resultsB[0].errcode);
    EXPECT_EQ(AccessTokenMigrationManager::GetInstance().CheckMigrationConflicts(migratedInfoB),
        AccessTokenError::ERR_MIGRATION_UID_DUPLICATED);

    (void)SpmRemoveEntry(tokenIdExA.tokenIdExStruct.tokenID);
    EXPECT_EQ(RET_SUCCESS,
        AccessTokenInfoManager::GetInstance().RemoveHapTokenInfo(tokenIdExA.tokenIdExStruct.tokenID));
    (void)SpmRemoveEntry(tokenIdExB.tokenIdExStruct.tokenID);
    EXPECT_EQ(RET_SUCCESS,
        AccessTokenInfoManager::GetInstance().RemoveHapTokenInfo(tokenIdExB.tokenIdExStruct.tokenID));
}

/**
 * @tc.name: MigrateInstalledBundles_BundleIdInconsistentForSameIndex
 * @tc.desc: Same bundle with same instIndex but different userId must keep the same bundleId.
 * @tc.type: FUNC
 */
HWTEST_F(MigrateInstalledBundlesServiceTest, MigrateInstalledBundles_BundleIdInconsistentForSameIndex,
    TestSize.Level1)
{
    MockNativeToken mock("foundation");

    HapInfoParams info = TestCommon::GetInfoManagerTestSystemInfoParms();
    info.bundleName = "com.example.bundleidinconsistent";

    HapBaseInfoIdl baseInfo0;
    baseInfo0.bundleName = info.bundleName;
    baseInfo0.userID = info.userID;
    baseInfo0.instIndex = 0;

    HapBaseInfoIdl baseInfo1;
    baseInfo1.bundleName = info.bundleName;
    baseInfo1.userID = info.userID + 1;
    baseInfo1.instIndex = 0;

    MigratedInfoIdl migratedInfo;
    migratedInfo.bundleName = info.bundleName;
    migratedInfo.pathList.hapPaths = { info.bundleName };
    migratedInfo.mode = MultipleModeEnumIdl::DEFAULT_OR_MAIN_MODE;
    migratedInfo.hapBaseInfoList = { baseInfo0, baseInfo1 };
    migratedInfo.uidList = { 20020123, 20020456 };
    migratedInfo.reservedTypeList = { ReservedTypeIdl::NONE, ReservedTypeIdl::NONE };

    auto service = DelayedSingleton<AccessTokenManagerService>::GetInstance();
    ASSERT_NE(nullptr, service);
    std::vector<BundleMigrateResultIdl> results;
    EXPECT_EQ(RET_SUCCESS, service->MigrateInstalledBundles({ migratedInfo }, results));
    ASSERT_EQ(1u, results.size());
    EXPECT_EQ(AccessTokenError::ERR_MIGRATION_UID_DUPLICATED, results[0].errcode);
    EXPECT_EQ(AccessTokenMigrationManager::GetInstance().CheckMigrationConflicts(migratedInfo),
        AccessTokenError::ERR_MIGRATION_UID_DUPLICATED);
}

/**
 * @tc.name: MigrateInstalledBundles_SecondHapBundleNameMismatch
 * @tc.desc: First hap validates ok, second hap has mismatched bundleName (line 103).
 * @tc.type: FUNC
 */
HWTEST_F(MigrateInstalledBundlesServiceTest, MigrateInstalledBundles_SecondHapBundleNameMismatch, TestSize.Level1)
{
    MockNativeToken mock("foundation");

    HapInfoParams info = TestCommon::GetInfoManagerTestSystemInfoParms();
    info.bundleName = "com.example.sechmm";

    HapBaseInfoIdl baseInfoOk;
    baseInfoOk.bundleName = info.bundleName;
    baseInfoOk.userID = info.userID;
    baseInfoOk.instIndex = 0;

    HapBaseInfoIdl baseInfoBad;
    baseInfoBad.bundleName = "com.example.different";
    baseInfoBad.userID = info.userID;
    baseInfoBad.instIndex = 1;

    MigratedInfoIdl migratedInfo;
    migratedInfo.bundleName = info.bundleName;
    migratedInfo.pathList.hapPaths = { info.bundleName };
    migratedInfo.mode = MultipleModeEnumIdl::DEFAULT_OR_MAIN_MODE;
    migratedInfo.hapBaseInfoList = { baseInfoOk, baseInfoBad };
    migratedInfo.uidList = { 221101, 221102 };
    migratedInfo.reservedTypeList = { ReservedTypeIdl::NONE, ReservedTypeIdl::NONE };

    auto service = DelayedSingleton<AccessTokenManagerService>::GetInstance();
    ASSERT_NE(nullptr, service);
    std::vector<BundleMigrateResultIdl> results;
    EXPECT_EQ(RET_SUCCESS, service->MigrateInstalledBundles({ migratedInfo }, results));
    ASSERT_EQ(1u, results.size());
    EXPECT_EQ(AccessTokenError::ERR_PARAM_INVALID, results[0].errcode);
}

/**
 * @tc.name: GetCachedTokenInfo_TokenNotInCache
 * @tc.desc: GetCachedTokenInfo returns ERR_PARAM_INVALID when infoPtr is nullptr (line 125).
 * @tc.type: FUNC
 */
HWTEST_F(MigrateInstalledBundlesServiceTest, GetCachedTokenInfo_TokenNotInCache, TestSize.Level1)
{
    MockNativeToken mock("foundation");

    std::shared_ptr<HapTokenInfoInner> infoPtr;
    int32_t ret = AccessTokenMigrationManager::GetInstance().GetCachedTokenInfo(
        999999, "com.example.nonexist", infoPtr);
    EXPECT_EQ(AccessTokenError::ERR_PARAM_INVALID, ret);
}

/**
 * @tc.name: GetCachedTokenInfo_BundleNameMismatch
 * @tc.desc: GetCachedTokenInfo returns ERR_PARAM_INVALID when bundleName doesn't match (line 130).
 * @tc.type: FUNC
 */
HWTEST_F(MigrateInstalledBundlesServiceTest, GetCachedTokenInfo_BundleNameMismatch, TestSize.Level1)
{
    MockNativeToken mock("foundation");

    HapInfoParams info = TestCommon::GetInfoManagerTestSystemInfoParms();
    info.bundleName = "com.example.gtcachebmm";
    info.appIDDesc = info.bundleName;
    HapPolicyParams policy = TestCommon::GetTestPolicyParams();

    AccessTokenIDEx tokenIdEx = {0};
    ASSERT_EQ(RET_SUCCESS, AllocHapTokenLocally(info, policy, tokenIdEx));
    AccessTokenID tokenId = tokenIdEx.tokenIdExStruct.tokenID;

    std::shared_ptr<HapTokenInfoInner> infoPtr;
    int32_t ret = AccessTokenMigrationManager::GetInstance().GetCachedTokenInfo(
        tokenId, "com.example.wrongname", infoPtr);
    EXPECT_EQ(AccessTokenError::ERR_PARAM_INVALID, ret);

    EXPECT_EQ(RET_SUCCESS, AccessTokenInfoManager::GetInstance().RemoveHapTokenInfo(tokenId));
}

/**
 * @tc.name: AppendHapTokenDbInfo_TokenNotInDbCache
 * @tc.desc: When dbRowCache_ doesn't contain the token, AppendHapTokenDbInfo
 *           returns ERR_DATABASE_OPERATE_FAILED (line 367).
 *           This triggers PersistMigratedBundles failure at line 241.
 * @tc.type: FUNC
 */
HWTEST_F(MigrateInstalledBundlesServiceTest, AppendHapTokenDbInfo_TokenNotInDbCache, TestSize.Level1)
{
    MockNativeToken mock("foundation");

    HapInfoParams info = TestCommon::GetInfoManagerTestSystemInfoParms();
    info.bundleName = "com.example.nodbcache";
    info.appIDDesc = info.bundleName;
    HapPolicyParams policy = TestCommon::GetTestPolicyParams();

    AccessTokenIDEx tokenIdEx = {0};
    ASSERT_EQ(RET_SUCCESS, AllocHapTokenLocally(info, policy, tokenIdEx));

    MigratedInfoIdl migratedInfo;
    BuildMigratedInfo(info, tokenIdEx.tokenIDEx, 221202, migratedInfo);

    auto& manager = AccessTokenMigrationManager::GetInstance();
    auto service = DelayedSingleton<AccessTokenManagerService>::GetInstance();
    ASSERT_NE(nullptr, service);
    // Clear dbRowCache_ to simulate the cache not having our token
    manager.dbRowCache_.clear();

    // Call MigrateSingleBundle directly to test internal path
    MigratedInfoIdl migratedInfoCopy = migratedInfo;
    BundleMigrateResultIdl result;
    int32_t ret = manager.MigrateSingleBundle(migratedInfoCopy, result);
    // An existing token (not new) requires dbRowCache_ lookup which will fail
    EXPECT_NE(RET_SUCCESS, ret);

    EXPECT_EQ(RET_SUCCESS, AccessTokenInfoManager::GetInstance().RemoveHapTokenInfo(
        tokenIdEx.tokenIdExStruct.tokenID));
}

/**
 * @tc.name: Initialize_AfterMigrationCompleted
 * @tc.desc: Initialize() detects migration is completed and sets migrationDone_ flag (line 397).
 * @tc.type: FUNC
 */
HWTEST_F(MigrateInstalledBundlesServiceTest, Initialize_AfterMigrationCompleted, TestSize.Level1)
{
    MockNativeToken mock("foundation");

    // Complete migration first
    auto service = DelayedSingleton<AccessTokenManagerService>::GetInstance();
    ASSERT_NE(nullptr, service);
    ASSERT_EQ(RET_SUCCESS, service->FinishMigration());

    // Initialize should detect migration completed and set the flag (line 397)
    AccessTokenMigrationManager::GetInstance().Initialize(false);

    {
        std::unique_lock<std::shared_mutex> lock(AccessTokenIDManager::GetInstance().migrationLock_);
        EXPECT_TRUE(AccessTokenIDManager::GetInstance().migrationDone_);
    }
}


/**
 * @tc.name: LoadDbCacheIfNeeded_InvalidAndDuplicateBundleId
 * @tc.desc: Cover invalid uid extract failure and duplicate bundleId owner-preserve branches.
 * @tc.type: FUNC
 */
HWTEST_F(MigrateInstalledBundlesServiceTest, LoadDbCacheIfNeeded_InvalidAndDuplicateBundleId, TestSize.Level1)
{
    MockNativeToken mock("foundation");
    HapPolicyParams policy = TestCommon::GetTestPolicyParams();
    HapInfoParams info = TestCommon::GetInfoManagerTestSystemInfoParms();
    info.appIDDesc = "com.example.loadcache.invalid";
    info.bundleName = info.appIDDesc;
    AccessTokenIDEx invalidId = {0};
    ASSERT_EQ(RET_SUCCESS, AllocHapTokenLocally(info, policy, invalidId));
    info.appIDDesc = "com.example.loadcache.owner";
    info.bundleName = info.appIDDesc;
    AccessTokenIDEx ownerId = {0};
    ASSERT_EQ(RET_SUCCESS, AllocHapTokenLocally(info, policy, ownerId));
    info.appIDDesc = "com.example.loadcache.dup";
    info.bundleName = info.appIDDesc;
    AccessTokenIDEx dupId = {0};
    ASSERT_EQ(RET_SUCCESS, AllocHapTokenLocally(info, policy, dupId));

    ModifyHapUid(invalidId.tokenIdExStruct.tokenID, 1);
    ModifyHapUid(ownerId.tokenIdExStruct.tokenID, 20023124);
    ModifyHapUid(dupId.tokenIdExStruct.tokenID, 20223124);

    auto& manager = AccessTokenMigrationManager::GetInstance();
    manager.cacheLoaded_ = false;
    manager.dbRowCache_.clear();
    manager.appUidOwnerBundles_.clear();
    manager.bundleIdOwnerBundles_.clear();
    EXPECT_EQ(RET_SUCCESS, manager.LoadDbCacheIfNeeded());
    // appUid 1 fails ExtractBundleId, so it must be absent from the owner cache.
    // Use count() instead of operator[] to avoid inserting a default entry into the map under test.
    EXPECT_EQ(0U, manager.appUidOwnerBundles_.count(1));
    auto ownerIt = manager.appUidOwnerBundles_.find(20023124);
    if (ownerIt != manager.appUidOwnerBundles_.end()) {
        EXPECT_EQ("com.example.loadcache.owner0", ownerIt->second);
        // dup lost the shared bundleId: its appUid/bundleId are absent or owned by another bundle
        auto dupAppUidIt = manager.appUidOwnerBundles_.find(20223124);
        EXPECT_TRUE(dupAppUidIt == manager.appUidOwnerBundles_.end() ||
            dupAppUidIt->second != "com.example.loadcache.dup0");
        auto dupBundleIt = manager.bundleIdOwnerBundles_.find(23124);
        EXPECT_TRUE(dupBundleIt == manager.bundleIdOwnerBundles_.end() ||
            dupBundleIt->second != "com.example.loadcache.dup0");
    } else {
        // maybe com.example.loadcache.owner and com.example.loadcache.dup have same bundleId,
        // so only one of them will be preserved
        EXPECT_EQ(0U, manager.appUidOwnerBundles_.count(20023124));
        auto dupAppUidIt = manager.appUidOwnerBundles_.find(20223124);
        ASSERT_TRUE(dupAppUidIt != manager.appUidOwnerBundles_.end());
        EXPECT_EQ("com.example.loadcache.dup0", dupAppUidIt->second);
        auto dupBundleIt = manager.bundleIdOwnerBundles_.find(23124);
        ASSERT_TRUE(dupBundleIt != manager.bundleIdOwnerBundles_.end());
        EXPECT_EQ("com.example.loadcache.dup0", dupBundleIt->second);
    }
}

/**
 * @tc.name: ResolveIdentityInfo_IterBranchInfoPtrNull
 * @tc.desc: ResolveIdentityInfo enters the identity-map branch and returns ERR_TOKENID_NOT_EXIST
 *           when the DB row cannot be loaded (infoPtr == nullptr).
 * @tc.type: FUNC
 */
HWTEST_F(MigrateInstalledBundlesServiceTest, ResolveIdentityInfo_IterBranchInfoPtrNull, TestSize.Level1)
{
    MockNativeToken mock("foundation");
    auto& manager = AccessTokenMigrationManager::GetInstance();

    const std::string bundleName = "com.example.iter.null";
    const std::string key = AccessTokenInfoUtils::GetHapUniqueStr(1, bundleName, 0);
    Identity identity;
    identity.tokenId = 0x200000ff;
    identity.uid = 20023301;
    manager.hapIdentityMap_[key] = identity;

    PreparedMigrationBundle bundle;
    HapBaseInfoIdl baseInfo;
    baseInfo.bundleName = bundleName;
    baseInfo.userID = 1;
    baseInfo.instIndex = 0;
    bundle.migratedInfo.bundleName = bundleName;
    bundle.migratedInfo.pathList.hapPaths = { bundleName };
    bundle.migratedInfo.mode = MultipleModeEnumIdl::DEFAULT_OR_MAIN_MODE;
    bundle.migratedInfo.hapBaseInfoList = { baseInfo };
    bundle.migratedInfo.uidList = { 20023301 };
    bundle.migratedInfo.reservedTypeList = { ReservedTypeIdl::NONE };

    AccessTokenID tokenId = 0;
    std::shared_ptr<HapTokenInfoInner> infoPtr;
    bool isNewToken = false;
    EXPECT_EQ(AccessTokenError::ERR_TOKENID_NOT_EXIST,
        manager.ResolveIdentityInfo(bundle, 0, tokenId, infoPtr, isNewToken));

    manager.hapIdentityMap_.clear();
}

/**
 * @tc.name: ResolveIdentityInfo_IterBranchSuccess
 * @tc.desc: ResolveIdentityInfo loads a cached identity from DB when the token is absent from the
 *           active cache and returns RET_SUCCESS with a non-null infoPtr.
 * @tc.type: FUNC
 */
HWTEST_F(MigrateInstalledBundlesServiceTest, ResolveIdentityInfo_IterBranchSuccess, TestSize.Level1)
{
    MockNativeToken mock("foundation");

    const std::string bundleName = "com.example.iter.success";
    const int32_t userID = TestCommon::GetInfoManagerTestSystemInfoParms().userID;
    const int32_t uid = 20023302;

    // Create a full token in DB + active cache, then drop it from the active cache so that
    // GetHapTokenID returns INVALID and ResolveIdentityInfo falls into the identity-map branch.
    HapInfoParams info = TestCommon::GetInfoManagerTestSystemInfoParms();
    info.bundleName = bundleName;
    info.appIDDesc = bundleName;
    HapPolicyParams policy = TestCommon::GetTestPolicyParams();
    AccessTokenIDEx tokenIdEx = {0};
    ASSERT_EQ(RET_SUCCESS, AllocHapTokenLocally(info, policy, tokenIdEx));
    AccessTokenID allocatedTokenId = tokenIdEx.tokenIdExStruct.tokenID;
    ASSERT_NE(0U, allocatedTokenId);

    AccessTokenInfoManager::GetInstance().hapTokenInfoMap_.erase(allocatedTokenId);
    AccessTokenInfoManager::GetInstance().hapTokenIdMap_.erase(
        AccessTokenInfoUtils::GetHapUniqueStr(userID, bundleName, 0));

    auto& manager = AccessTokenMigrationManager::GetInstance();
    manager.hapIdentityMap_.clear();
    ASSERT_EQ(RET_SUCCESS, manager.LoadDbCacheIfNeeded());

    PreparedMigrationBundle bundle;
    HapBaseInfoIdl baseInfo;
    baseInfo.bundleName = bundleName;
    baseInfo.userID = userID;
    baseInfo.instIndex = 0;
    bundle.migratedInfo.bundleName = bundleName;
    bundle.migratedInfo.pathList.hapPaths = { bundleName };
    bundle.migratedInfo.mode = MultipleModeEnumIdl::DEFAULT_OR_MAIN_MODE;
    bundle.migratedInfo.hapBaseInfoList = { baseInfo };
    bundle.migratedInfo.uidList = { uid };
    bundle.migratedInfo.reservedTypeList = { ReservedTypeIdl::NONE };

    AccessTokenID tokenId = 0;
    std::shared_ptr<HapTokenInfoInner> infoPtr;
    bool isNewToken = false;
    EXPECT_EQ(RET_SUCCESS, manager.ResolveIdentityInfo(bundle, 0, tokenId, infoPtr, isNewToken));
    EXPECT_EQ(allocatedTokenId, tokenId);
    ASSERT_NE(nullptr, infoPtr);
    EXPECT_EQ(bundleName, infoPtr->GetBundleName());

    manager.hapIdentityMap_.clear();
    manager.SetNeedPostVerify(false);

    CleanupMigratedToken(allocatedTokenId);
    AccessTokenIDManager::GetInstance().ReleaseTokenId(allocatedTokenId);
}

/**
 * @tc.name: CheckMigratedUidSet_EmptyAndInvalidUid
 * @tc.desc: CheckMigratedUidSet covers the empty-reserved and invalid-uid branches.
 * @tc.type: FUNC
 */
HWTEST_F(MigrateInstalledBundlesServiceTest, CheckMigratedUidSet_EmptyAndInvalidUid, TestSize.Level1)
{
    MockNativeToken mock("foundation");
    auto& manager = AccessTokenMigrationManager::GetInstance();

    // All uids already present in the identity map -> reserved bundle ids empty.
    manager.hapIdentityMap_.clear();
    std::string key = AccessTokenInfoUtils::GetHapUniqueStr(1, "com.example.empty", 0);
    Identity identity;
    identity.tokenId = 0x20000100;
    identity.uid = 20023303;
    identity.appUid = 20023303;
    manager.hapIdentityMap_[key] = identity;

    std::set<int32_t> unreceivedUids;
    EXPECT_EQ(RET_SUCCESS, manager.CheckMigratedUidSet({ 20023303 }, unreceivedUids));
    EXPECT_TRUE(unreceivedUids.empty());

    // Invalid uid (< 0) skips reservation, leaving reserved set empty.
    std::set<int32_t> unreceivedInvalid;
    EXPECT_EQ(RET_SUCCESS, manager.CheckMigratedUidSet({ -1 }, unreceivedInvalid));
    EXPECT_EQ(std::set<int32_t>({ -1 }), unreceivedInvalid);

    manager.hapIdentityMap_.clear();
}

/**
 * @tc.name: CheckMigratedUidSet_OccupiedBundleId
 * @tc.desc: CheckMigratedUidSet skips reservation when the extracted bundleId is already occupied.
 * @tc.type: FUNC
 */
HWTEST_F(MigrateInstalledBundlesServiceTest, CheckMigratedUidSet_OccupiedBundleId, TestSize.Level1)
{
    MockNativeToken mock("foundation");
    auto& manager = AccessTokenMigrationManager::GetInstance();
    manager.hapIdentityMap_.clear();

    // uid -> bundleId 21301, inserted into bundleIdSet_ only => occupied.
    int32_t occupiedUid = UID_TRANSFORM_DIVISOR * 100 + 21301;
    AccessTokenIDManager::GetInstance().bundleIdSet_.insert(21301);

    std::set<int32_t> unreceivedUids;
    EXPECT_EQ(RET_SUCCESS, manager.CheckMigratedUidSet({ occupiedUid }, unreceivedUids));
    EXPECT_EQ(std::set<int32_t>({ occupiedUid }), unreceivedUids);

    AccessTokenIDManager::GetInstance().bundleIdSet_.erase(21301);
}

/**
 * @tc.name: PersistMigratedBundles_ReservedBundleIdRemoved
 * @tc.desc: PersistMigratedBundles removes a reserved bundle id when the migrated uid is reserved.
 * @tc.type: FUNC
 */
HWTEST_F(MigrateInstalledBundlesServiceTest, PersistMigratedBundles_ReservedBundleIdRemoved, TestSize.Level1)
{
    MockNativeToken mock("foundation");

    const int32_t reservedBundleId = 21302;
    AccessTokenIDManager::GetInstance().reservedBundleIdSet_.insert(reservedBundleId);
    AccessTokenIDManager::GetInstance().bundleIdSet_.insert(reservedBundleId);

    HapInfoParams info = TestCommon::GetInfoManagerTestSystemInfoParms();
    info.bundleName = "com.example.reserved.rm";
    info.appIDDesc = info.bundleName;
    info.userID = 100;

    HapBaseInfoIdl baseInfo;
    baseInfo.bundleName = info.bundleName;
    baseInfo.userID = info.userID;
    baseInfo.instIndex = 0;

    MigratedInfoIdl migratedInfo;
    migratedInfo.bundleName = info.bundleName;
    migratedInfo.pathList.hapPaths = { info.bundleName };
    migratedInfo.pathList.isPreInstalled = false;
    migratedInfo.mode = MultipleModeEnumIdl::DEFAULT_OR_MAIN_MODE;
    migratedInfo.hapBaseInfoList = { baseInfo };
    migratedInfo.uidList = { UID_TRANSFORM_DIVISOR * 100 + reservedBundleId };
    migratedInfo.reservedTypeList = { ReservedTypeIdl::NONE };

    auto service = DelayedSingleton<AccessTokenManagerService>::GetInstance();
    ASSERT_NE(nullptr, service);
    std::vector<BundleMigrateResultIdl> results;
    EXPECT_EQ(RET_SUCCESS, service->MigrateInstalledBundles({ migratedInfo }, results));
    ASSERT_EQ(1u, results.size());
    EXPECT_EQ(RET_SUCCESS, results[0].errcode);

    EXPECT_EQ(0U, AccessTokenIDManager::GetInstance().reservedBundleIdSet_.count(reservedBundleId));
    AccessTokenIDManager::GetInstance().reservedBundleIdSet_.erase(reservedBundleId);
    AccessTokenIDManager::GetInstance().bundleIdSet_.erase(reservedBundleId);
}
} // namespace AccessToken
} // namespace Security
} // namespace OHOS
