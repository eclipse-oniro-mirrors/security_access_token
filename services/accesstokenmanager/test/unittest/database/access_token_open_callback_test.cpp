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

#include "access_token_open_callback_test.h"
#include "gtest/gtest.h"

#include <set>

#include "access_token_db.h"
#include "access_token_db_util.h"
#include "access_token_error.h"
#include "hap_token_info.h"
#include "token_field_const.h"

using namespace testing::ext;
using namespace OHOS;

namespace OHOS {
namespace Security {
namespace AccessToken {
namespace {
static constexpr int32_t SLEEP_TIME_SECONDS = 3;
static std::shared_ptr<AccessTokenManagerService> atManagerService_ = nullptr;
std::set<std::string> GetTableColumnNames(NativeRdb::RdbStore& rdbStore, const std::string& tableName)
{
    std::set<std::string> names;
    auto resultSet = rdbStore.QuerySql("PRAGMA table_info(" + tableName + ")");
    if (resultSet == nullptr) {
        return names;
    }
    while (resultSet->GoToNextRow() == NativeRdb::E_OK) {
        std::string name;
        if (resultSet->GetString(1, name) == NativeRdb::E_OK) { // 1: column name index in PRAGMA table_info
            names.insert(name);
        }
    }
    return names;
}

#ifdef SPM_DATA_ENABLE
std::string GetColumnDefaultValue(NativeRdb::RdbStore& rdbStore, const std::string& tableName,
    const std::string& columnName)
{
    auto resultSet = rdbStore.QuerySql("PRAGMA table_info(" + tableName + ")");
    if (resultSet == nullptr) {
        return "";
    }
    while (resultSet->GoToNextRow() == NativeRdb::E_OK) {
        std::string name;
        if (resultSet->GetString(1, name) == NativeRdb::E_OK && name == columnName) { // 1: column name index
            std::string dflt;
            resultSet->GetString(4, dflt); // 4: dflt_value index in PRAGMA table_info
            return dflt;
        }
    }
    return "";
}
#endif // SPM_DATA_ENABLE
} // namespace

void AccessTokenOpenCallbackTest::SetUpTestCase()
{
    atManagerService_ = DelayedSingleton<AccessTokenManagerService>::GetInstance();
    ASSERT_NE(nullptr, atManagerService_);
    atManagerService_->Initialize();
    ASSERT_NE(nullptr, AccessTokenDb::GetInstance());
}

void AccessTokenOpenCallbackTest::TearDownTestCase()
{
    sleep(SLEEP_TIME_SECONDS); // wait for async thread finished
    DelayedSingleton<AccessTokenManagerService>::DestroyInstance();
    atManagerService_ = nullptr;
}

void AccessTokenOpenCallbackTest::SetUp()
{
}

void AccessTokenOpenCallbackTest::TearDown()
{
}

/**
 * @tc.name: HapInfoTableSchema001
 * @tc.desc: Verify hap_info_table schema after OnCreate: base columns always present;
 *           mode column present only when SPM_DATA_ENABLE is defined.
 * @tc.type: FUNC
 * @tc.require: TDD
 */
HWTEST_F(AccessTokenOpenCallbackTest, HapInfoTableSchema001, TestSize.Level0)
{
    auto rdbStore = AccessTokenDb::GetInstance()->GetRdb();
    ASSERT_NE(nullptr, rdbStore);
#ifdef SPM_DATA_ENABLE
    std::string tableName;
    AccessTokenDbUtil::GetTableNameByType(AtmDataType::ACCESSTOKEN_HAP_PACKAGE_INFO, tableName);
    auto columns = GetTableColumnNames(*rdbStore, tableName);
    EXPECT_TRUE(columns.find(TokenFiledConst::FIELD_BUNDLE_NAME) != columns.end());
    EXPECT_TRUE(columns.find(TokenFiledConst::FIELD_MODULE_NAME) != columns.end());
    EXPECT_TRUE(columns.find(TokenFiledConst::FIELD_PATH) != columns.end());
    EXPECT_TRUE(columns.find(TokenFiledConst::FIELD_BUNDLE_TYPE) != columns.end());
    EXPECT_TRUE(columns.find(TokenFiledConst::FIELD_PERSIST_DATA) != columns.end());
    EXPECT_TRUE(columns.find(TokenFiledConst::FIELD_IS_PREINSTALLED) != columns.end());
    EXPECT_TRUE(columns.find(TokenFiledConst::FIELD_MODE) != columns.end());
#endif
}

/**
 * @tc.name: ModeColumnDefaultValue001
 * @tc.desc: Verify mode column default value equals MultipleMode::DEFAULT_OR_MAIN_MODE after OnCreate.
 * @tc.type: FUNC
 * @tc.require: TDD
 */
HWTEST_F(AccessTokenOpenCallbackTest, ModeColumnDefaultValue001, TestSize.Level1)
{
    auto rdbStore = AccessTokenDb::GetInstance()->GetRdb();
    ASSERT_NE(nullptr, rdbStore);

    std::string tableName;
    AccessTokenDbUtil::GetTableNameByType(AtmDataType::ACCESSTOKEN_HAP_PACKAGE_INFO, tableName);
#ifdef SPM_DATA_ENABLE
    std::string dflt = GetColumnDefaultValue(*rdbStore, tableName, TokenFiledConst::FIELD_MODE);
    EXPECT_EQ(std::to_string(static_cast<int32_t>(MultipleMode::DEFAULT_OR_MAIN_MODE)), dflt);
#else
    auto columns = GetTableColumnNames(*rdbStore, tableName);
    EXPECT_TRUE(columns.find(TokenFiledConst::FIELD_MODE) == columns.end());
#endif
}

/**
 * @tc.name: AddModeColumnIdempotent001
 * @tc.desc: Verify AddModeColumn is idempotent: calling it again on a table that already has
 *           the mode column returns E_OK without error.
 * @tc.type: FUNC
 * @tc.require: TDD
 */
HWTEST_F(AccessTokenOpenCallbackTest, AddModeColumnIdempotent001, TestSize.Level1)
{
    auto rdbStore = AccessTokenDb::GetInstance()->GetRdb();
    ASSERT_NE(nullptr, rdbStore);
#ifdef SPM_DATA_ENABLE
    AccessTokenOpenCallback callback;
    int32_t res = callback.AddModeColumn(*rdbStore, AtmDataType::ACCESSTOKEN_HAP_PACKAGE_INFO);
    EXPECT_EQ(NativeRdb::E_OK, res);

    std::string tableName;
    AccessTokenDbUtil::GetTableNameByType(AtmDataType::ACCESSTOKEN_HAP_PACKAGE_INFO, tableName);
    auto columns = GetTableColumnNames(*rdbStore, tableName);
    EXPECT_TRUE(columns.find(TokenFiledConst::FIELD_MODE) != columns.end());
#else
    std::string tableName;
    AccessTokenDbUtil::GetTableNameByType(AtmDataType::ACCESSTOKEN_HAP_PACKAGE_INFO, tableName);
    auto columns = GetTableColumnNames(*rdbStore, tableName);
    EXPECT_TRUE(columns.find(TokenFiledConst::FIELD_MODE) == columns.end());
#endif
}

/**
 * @tc.name: CreateVersionTwelveTableIdempotent001
 * @tc.desc: Verify CreateVersionTwelveTable is idempotent: calling it again after OnCreate
 *           returns E_OK (CREATE TABLE IF NOT EXISTS).
 * @tc.type: FUNC
 * @tc.require: TDD
 */
HWTEST_F(AccessTokenOpenCallbackTest, CreateVersionTwelveTableIdempotent001, TestSize.Level1)
{
    auto rdbStore = AccessTokenDb::GetInstance()->GetRdb();
    ASSERT_NE(nullptr, rdbStore);
#ifdef SPM_DATA_ENABLE
    AccessTokenOpenCallback callback;
    int32_t res = callback.CreateVersionTwelveTable(*rdbStore);
    EXPECT_EQ(NativeRdb::E_OK, res);

    std::string tableName;
    AccessTokenDbUtil::GetTableNameByType(AtmDataType::ACCESSTOKEN_HAP_PACKAGE_INFO, tableName);
    auto columns = GetTableColumnNames(*rdbStore, tableName);
    EXPECT_TRUE(columns.find(TokenFiledConst::FIELD_BUNDLE_NAME) != columns.end());
#endif
}

/**
 * @tc.name: UpgradeFromVersion11SafeOnUpgradedDb001
 * @tc.desc: Verify UpgradeFromVersion11 is safe to run on an already-upgraded database:
 *           hap_info_table uses "if not exists" and AddModeColumn guards existing column.
 *           This validates the schema-consistency invariant: upgrade path result == OnCreate result.
 * @tc.type: FUNC
 * @tc.require: TDD
 */
HWTEST_F(AccessTokenOpenCallbackTest, UpgradeFromVersion11SafeOnUpgradedDb001, TestSize.Level1)
{
    auto rdbStore = AccessTokenDb::GetInstance()->GetRdb();
    ASSERT_NE(nullptr, rdbStore);
#ifdef SPM_DATA_ENABLE
    AccessTokenOpenCallback callback;
    int32_t res = callback.UpgradeFromVersion11(*rdbStore);
    EXPECT_EQ(NativeRdb::E_OK, res);

    std::string tableName;
    AccessTokenDbUtil::GetTableNameByType(AtmDataType::ACCESSTOKEN_HAP_PACKAGE_INFO, tableName);
    auto columns = GetTableColumnNames(*rdbStore, tableName);
    EXPECT_TRUE(columns.find(TokenFiledConst::FIELD_MODE) != columns.end());
    std::string dflt = GetColumnDefaultValue(*rdbStore, tableName, TokenFiledConst::FIELD_MODE);
    EXPECT_EQ(std::to_string(static_cast<int32_t>(MultipleMode::DEFAULT_OR_MAIN_MODE)), dflt);
#endif
}

/**
 * @tc.name: DbUserVersion001
 * @tc.desc: Verify the opened database user_version equals the build target version:
 *           DATABASE_VERSION_15 when SPM_DATA_ENABLE is defined, DATABASE_VERSION_14 otherwise.
 * @tc.type: FUNC
 * @tc.require: TDD
 */
HWTEST_F(AccessTokenOpenCallbackTest, DbUserVersion001, TestSize.Level0)
{
    auto rdbStore = AccessTokenDb::GetInstance()->GetRdb();
    ASSERT_NE(nullptr, rdbStore);
    auto resultSet = rdbStore->QuerySql("PRAGMA user_version");
    ASSERT_NE(nullptr, resultSet);
    ASSERT_EQ(NativeRdb::E_OK, resultSet->GoToNextRow());
    int32_t version = 0;
    EXPECT_EQ(NativeRdb::E_OK, resultSet->GetInt(0, version));
#ifdef SPM_DATA_ENABLE
    EXPECT_EQ(DATABASE_VERSION_15, version);
#else
    EXPECT_EQ(DATABASE_VERSION_14, version);
#endif
}

#ifdef SPM_DATA_ENABLE
/**
 * @tc.name: UpgradeFromVersion14Idempotent001
 * @tc.desc: Verify UpgradeFromVersion14 (14->15 SPM step) is safe to replay on an
 *           already-upgraded database (the OTA scenario where an old SPM device already ran
 *           these operations under the legacy 12->13 numbering).
 * @tc.type: FUNC
 * @tc.require: TDD
 */
HWTEST_F(AccessTokenOpenCallbackTest, UpgradeFromVersion14Idempotent001, TestSize.Level0)
{
    auto rdbStore = AccessTokenDb::GetInstance()->GetRdb();
    ASSERT_NE(nullptr, rdbStore);
    AccessTokenOpenCallback callback;
    int32_t res = callback.UpgradeFromVersion14(*rdbStore);
    EXPECT_EQ(NativeRdb::E_OK, res);

    std::string tableName;
    AccessTokenDbUtil::GetTableNameByType(AtmDataType::ACCESSTOKEN_HAP_PACKAGE_INFO, tableName);
    auto columns = GetTableColumnNames(*rdbStore, tableName);
    EXPECT_TRUE(columns.find(TokenFiledConst::FIELD_MODE) != columns.end());

    AccessTokenDbUtil::GetTableNameByType(AtmDataType::ACCESSTOKEN_HAP_TOKEN_INFO, tableName);
    columns = GetTableColumnNames(*rdbStore, tableName);
    EXPECT_TRUE(columns.find(TokenFiledConst::FIELD_UID) != columns.end());
    EXPECT_TRUE(columns.find(TokenFiledConst::FIELD_MIGRATED) != columns.end());
    EXPECT_TRUE(columns.find(TokenFiledConst::FIELD_RESERVED) != columns.end());
}
#endif // SPM_DATA_ENABLE

/**
 * @tc.name: AddColumnIdempotentOnUpgradedDb001
 * @tc.desc: Verify all Add*Column upgrade helpers are idempotent on the already-upgraded
 *           database: the PRAGMA table_info based column check skips the redundant
 *           ALTER TABLE, so replay returns E_OK and no column is added twice.
 * @tc.type: FUNC
 * @tc.require: TDD
 */
HWTEST_F(AccessTokenOpenCallbackTest, AddColumnIdempotentOnUpgradedDb001, TestSize.Level1)
{
    auto rdbStore = AccessTokenDb::GetInstance()->GetRdb();
    ASSERT_NE(nullptr, rdbStore);

    std::string permDefTable;
    AccessTokenDbUtil::GetTableNameByType(AtmDataType::ACCESSTOKEN_PERMISSION_DEF, permDefTable);
    std::string toggleTable;
    AccessTokenDbUtil::GetTableNameByType(AtmDataType::ACCESSTOKEN_PERMISSION_REQUEST_TOGGLE_STATUS, toggleTable);
    std::string hapTokenTable;
    AccessTokenDbUtil::GetTableNameByType(AtmDataType::ACCESSTOKEN_HAP_TOKEN_INFO, hapTokenTable);

    const size_t permDefCountBefore = GetTableColumnNames(*rdbStore, permDefTable).size();
    const size_t toggleCountBefore = GetTableColumnNames(*rdbStore, toggleTable).size();
    const size_t hapTokenCountBefore = GetTableColumnNames(*rdbStore, hapTokenTable).size();

    AccessTokenOpenCallback callback;
    EXPECT_EQ(NativeRdb::E_OK, callback.AddAvailableTypeColumn(*rdbStore));
    EXPECT_EQ(NativeRdb::E_OK, callback.AddRequestToggleStatusColumn(*rdbStore));
    EXPECT_EQ(NativeRdb::E_OK, callback.AddPermDialogCapColumn(*rdbStore));
    EXPECT_EQ(NativeRdb::E_OK, callback.AddKernelEffectAndHasValueColumn(*rdbStore));
    EXPECT_EQ(NativeRdb::E_OK, callback.AddUidMigratedReservedColumns(*rdbStore));
    EXPECT_EQ(NativeRdb::E_OK, callback.UpgradeFromVersion11(*rdbStore));

    // replay did not add any column twice: column counts keep unchanged
    EXPECT_EQ(permDefCountBefore, GetTableColumnNames(*rdbStore, permDefTable).size());
    EXPECT_EQ(toggleCountBefore, GetTableColumnNames(*rdbStore, toggleTable).size());
    EXPECT_EQ(hapTokenCountBefore, GetTableColumnNames(*rdbStore, hapTokenTable).size());

    auto columns = GetTableColumnNames(*rdbStore, permDefTable);
    EXPECT_TRUE(columns.find(TokenFiledConst::FIELD_AVAILABLE_TYPE) != columns.end());
    EXPECT_TRUE(columns.find(TokenFiledConst::FIELD_KERNEL_EFFECT) != columns.end());
    EXPECT_TRUE(columns.find(TokenFiledConst::FIELD_HAS_VALUE) != columns.end());
    columns = GetTableColumnNames(*rdbStore, toggleTable);
    EXPECT_TRUE(columns.find(TokenFiledConst::FIELD_REQUEST_TOGGLE_STATUS) != columns.end());
    columns = GetTableColumnNames(*rdbStore, hapTokenTable);
    EXPECT_TRUE(columns.find(TokenFiledConst::FIELD_FORBID_PERM_DIALOG) != columns.end());
    EXPECT_TRUE(columns.find(TokenFiledConst::FIELD_IS_SIDELOAD) != columns.end());
}

/**
 * @tc.name: AddTimestampColumnKeepHistoryTimestamp001
 * @tc.desc: Verify AddTimestampColumn replay on an already-upgraded database does not
 *           refresh historical timestamps: when the column exists, both the add and the
 *           UPDATE backfill are skipped, otherwise old records would be overwritten
 *           with the current time.
 * @tc.type: FUNC
 * @tc.require: TDD
 */
HWTEST_F(AccessTokenOpenCallbackTest, AddTimestampColumnKeepHistoryTimestamp001, TestSize.Level1)
{
    auto rdbStore = AccessTokenDb::GetInstance()->GetRdb();
    ASSERT_NE(nullptr, rdbStore);

    std::string tableName;
    AccessTokenDbUtil::GetTableNameByType(AtmDataType::ACCESSTOKEN_PERMISSION_STATE, tableName);
    constexpr int32_t HISTORICAL_TOKEN_ID = 88888801; // random test-only token id
    constexpr int32_t HISTORICAL_TIMESTAMP = 12345; // fixed old timestamp, far from now
    const std::string cleanupSql = "delete from " + tableName + " where token_id=" +
        std::to_string(HISTORICAL_TOKEN_ID);
    ASSERT_EQ(NativeRdb::E_OK, rdbStore->ExecuteSql(cleanupSql));
    ASSERT_EQ(NativeRdb::E_OK, rdbStore->ExecuteSql("insert into " + tableName + " (token_id, permission_name," +
        " device_id, grant_state, grant_flag, timestamp) values (" + std::to_string(HISTORICAL_TOKEN_ID) +
        ", 'ut.add.timestamp', 'ut_device', 0, 0, " + std::to_string(HISTORICAL_TIMESTAMP) + ")"));

    AccessTokenOpenCallback callback;
    EXPECT_EQ(NativeRdb::E_OK, callback.AddTimestampColumn(*rdbStore));

    // the historical timestamp must survive the replay
    auto resultSet = rdbStore->QuerySql("select " + TokenFiledConst::FIELD_TIMESTAMP + " from " + tableName +
        " where token_id=" + std::to_string(HISTORICAL_TOKEN_ID));
    ASSERT_NE(nullptr, resultSet);
    ASSERT_EQ(NativeRdb::E_OK, resultSet->GoToNextRow());
    int32_t timestamp = 0;
    EXPECT_EQ(NativeRdb::E_OK, resultSet->GetInt(0, timestamp));
    EXPECT_EQ(HISTORICAL_TIMESTAMP, timestamp);

    ASSERT_EQ(NativeRdb::E_OK, rdbStore->ExecuteSql(cleanupSql));
}
} // namespace AccessToken
} // namespace Security
} // namespace OHOS
