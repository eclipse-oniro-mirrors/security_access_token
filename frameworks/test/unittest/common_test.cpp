/*
 * Copyright (c) 2022-2026 Huawei Device Co., Ltd.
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
#include <memory>
#include <string>
#include <fcntl.h>

#include "access_token_error.h"
#include "constant_common.h"
#include "data_validator.h"
#include "hap_token_info.h"
#define private public
#include "permission_map.h"
#undef private
#include "permission_validator.h"
#include "privacy_param.h"
#include "tokenid_attributes.h"

using namespace testing::ext;

namespace OHOS {
namespace Security {
namespace AccessToken {
namespace {
const static uint32_t MAX_PERM_SIZE = 2048;
const static int32_t INVALID_FEATURE_LENGTH = 130;
static constexpr uint64_t SYSTEM_APP_MASK = (static_cast<uint64_t>(1) << 32);
static constexpr uint64_t DEBUG_APP_MASK = (static_cast<uint64_t>(1) << 35);
static constexpr AccessTokenAttr DEBUG_APP_ATTR_MASK = (static_cast<uint32_t>(1) << 3);
}
class CommonTest : public testing::Test  {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();

    void SetUp();
    void TearDown();
};

void CommonTest::SetUpTestCase() {}
void CommonTest::TearDownTestCase() {}
void CommonTest::SetUp() {}
void CommonTest::TearDown() {}

/**
 * @tc.name: EncryptDevId001
 * @tc.desc: Test EncryptDevId001 function.
 * @tc.type: FUNC
 * @tc.require: issueI5RUCC
 */
HWTEST_F(CommonTest, EncryptDevId001, TestSize.Level1)
{
    std::string res = ConstantCommon::EncryptDevId("");
    EXPECT_EQ(res, "");

    res = ConstantCommon::EncryptDevId("12345");
    EXPECT_EQ(res, "1*******");

    res = ConstantCommon::EncryptDevId("123454321");
    EXPECT_EQ(res, "1234****4321");
}

/*
 * @tc.name: IsDefinedPermissionInner001
 * @tc.desc: IsDefinedPermissionInner function test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(CommonTest, IsDefinedPermissionInner001, TestSize.Level1)
{
    bool res = IsDefinedPermissionInner("ohos.permission.ANSWER_CALL");
    EXPECT_EQ(res, true);
    res = IsDefinedPermissionInner("ohos.permission.TTTTT");
    EXPECT_EQ(res, false);
}

/*
 * @tc.name: TokenIDAttributesTest001
 * @tc.desc: Test system app and debug app token attribute helpers.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(CommonTest, TokenIDAttributesTest001, TestSize.Level1)
{
    uint64_t fullTokenId = SYSTEM_APP_MASK | DEBUG_APP_MASK;

    EXPECT_TRUE(TokenIDAttributes::IsSystemApp(fullTokenId));
    EXPECT_TRUE(TokenIDAttributes::IsDebugApp(fullTokenId));
    EXPECT_TRUE(TokenIDAttributes::IsDebugAppAttr(DEBUG_APP_ATTR_MASK));
    EXPECT_FALSE(TokenIDAttributes::IsSystemApp(0));
    EXPECT_FALSE(TokenIDAttributes::IsDebugApp(0));
    EXPECT_FALSE(TokenIDAttributes::IsDebugAppAttr(0));
}

/*
 * @tc.name: HapInfoParamsSideloadDefault001
 * @tc.desc: Default isSideloadApp value of install/update params and existing error code test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(CommonTest, HapInfoParamsSideloadDefault001, TestSize.Level1)
{
    HapInfoParams info;
    EXPECT_FALSE(info.isSideloadApp);

    UpdateHapInfoParams updateInfo;
    EXPECT_FALSE(updateInfo.isSideloadApp);

    EXPECT_EQ(static_cast<int32_t>(AccessTokenError::ERR_PARAM_INVALID), 12100001);
    EXPECT_EQ(static_cast<int32_t>(AccessTokenError::ERR_CAPABILITY_NOT_SUPPORT), 12110000);
}

/*
 * @tc.name: IsDefinedPermissionInnerTest002
 * @tc.desc: IsDefinedPermissionInner function test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(CommonTest, IsDefinedPermissionInner002, TestSize.Level1)
{
    std::string permission;
 
    permission = "PERMISSION_UNDEFINE";
    bool result = IsDefinedPermissionInner(permission);
    EXPECT_FALSE(result);
 
    permission = "  ";
    result = IsDefinedPermissionInner(permission);
    EXPECT_FALSE(result);
}

/*
 * @tc.name: IsUserGrantPermissionTest001
 * @tc.desc: IsUserGrantPermission function test
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(CommonTest, IsUserGrantPermissionTest001, TestSize.Level1)
{
    bool res = IsUserGrantPermission("ohos.permission.CAMERA");
    EXPECT_EQ(res, true);
    res = IsUserGrantPermission("ohos.permission.TTTTT");
    EXPECT_EQ(res, false);
}

/*
 * @tc.name: TransferOpcodeToPermission001
 * @tc.desc: TransferOpcodeToPermission function test
 * @tc.type: FUNC
 * @tc.require: issueI6024A
 */
HWTEST_F(CommonTest, TransferOpcodeToPermission001, TestSize.Level1)
{
    uint32_t opCode;
    EXPECT_TRUE(TransferPermissionToOpcode("ohos.permission.ANSWER_CALL", opCode));
    std::string permissionName = TransferOpcodeToPermission(opCode);
    EXPECT_FALSE(permissionName.empty());
    EXPECT_EQ(permissionName, "ohos.permission.ANSWER_CALL");
}

/*
 * @tc.name: TransferOpcodeToPermission002
 * @tc.desc: TransferOpcodeToPermission code oversize
 * @tc.type: FUNC
 * @tc.require: issueI6024A
 */
HWTEST_F(CommonTest, TransferOpcodeToPermission002, TestSize.Level1)
{
    std::string permissionName = TransferOpcodeToPermission(MAX_PERM_SIZE);
    EXPECT_TRUE(permissionName.empty());
    permissionName = TransferOpcodeToPermission(MAX_PERM_SIZE - 1);
    EXPECT_TRUE(permissionName.empty());
}

/*
 * @tc.name: PermissionDefineMapTest
 * @tc.desc: Test find permission difinition
 * @tc.type: FUNC
 * @tc.require:IBRDIV
 */
HWTEST_F(CommonTest, PermissionDefineMapTest, TestSize.Level1)
{
    EXPECT_TRUE(IsDefinedPermissionInner("ohos.permission.ANSWER_CALL"));
    PermissionBriefDef permDef;
    EXPECT_TRUE(GetPermissionBriefDef("ohos.permission.ANSWER_CALL", permDef));
    EXPECT_TRUE(strcmp("ohos.permission.ANSWER_CALL", permDef.permissionName) == 0);
}

/*
 * @tc.name: PermissionDefinitionSizeTest
 * @tc.desc: Test permission definition count is within the parcel limit.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(CommonTest, PermissionDefinitionSizeTest, TestSize.Level1)
{
    EXPECT_LT(GetDefPermissionsSize(), MAX_PERM_SIZE);
}

/*
 * @tc.name: QueryRequredPermissions001
 * @tc.desc: Query required permissions for an existing cli permission.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(CommonTest, QueryRequredPermissions001, TestSize.Level1)
{
    std::vector<std::string> requiredPermission = {"ohos.permission.OLD"};
    EXPECT_TRUE(QueryRequredPermissions("ohos.permission.cli.CONTROL_LOCATION_SWITCH", requiredPermission));

    ASSERT_EQ(2, requiredPermission.size());
    EXPECT_EQ("ohos.permission.MANAGE_SECURE_SETTINGS", requiredPermission[0]);
    EXPECT_EQ("ohos.permission.CONTROL_LOCATION_SWITCH", requiredPermission[1]);
}

/*
 * @tc.name: QueryRequredPermissions002
 * @tc.desc: Query required permissions for a non-existing cli permission.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(CommonTest, QueryRequredPermissions002, TestSize.Level1)
{
    std::vector<std::string> requiredPermission = {"ohos.permission.OLD"};
    EXPECT_FALSE(QueryRequredPermissions("ohos.permission.cli.not.exist", requiredPermission));
    EXPECT_TRUE(requiredPermission.empty());
}

/*
 * @tc.name: DataValidatorTest001
 * @tc.desc: Test IsLabelValid
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(CommonTest, DataValidatorTest001, TestSize.Level1)
{
    std::string label(MAX_PERM_SIZE, 'a');
    // invalid label, size > 256
    EXPECT_FALSE(DataValidator::IsLabelValid(label));
}

/*
 * @tc.name: DataValidatorTest002
 * @tc.desc: Test IsDescValid
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(CommonTest, DataValidatorTest002, TestSize.Level1)
{
    std::string desc(MAX_PERM_SIZE, 'a');
    // invalid desc, size > 256
    EXPECT_FALSE(DataValidator::IsDescValid(desc));
}

/*
 * @tc.name: DataValidatorTest003
 * @tc.desc: Test IsAclExtendedMapContentValid
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(CommonTest, DataValidatorTest003, TestSize.Level1)
{
    std::string permissionName;
    std::string value;
    // permissionName is empty
    EXPECT_FALSE(DataValidator::IsAclExtendedMapContentValid(permissionName, value));
}

/*
 * @tc.name: DataValidatorTest004
 * @tc.desc: Test IsPolicyTypeValid
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(CommonTest, DataValidatorTest004, TestSize.Level1)
{
    EXPECT_TRUE(DataValidator::IsPolicyTypeValid(static_cast<uint32_t>(EDM)));
    EXPECT_TRUE(DataValidator::IsPolicyTypeValid(static_cast<uint32_t>(PRIVACY)));
    EXPECT_TRUE(DataValidator::IsPolicyTypeValid(static_cast<uint32_t>(TEMPORARY)));
    EXPECT_FALSE(DataValidator::IsPolicyTypeValid(static_cast<uint32_t>(MIXED)));
}

/*
 * @tc.name: DataValidatorTest005
 * @tc.desc: Test IsQueryModeValid
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(CommonTest, DataValidatorTest005, TestSize.Level1)
{
    // every defined enum value is a valid query mode
    EXPECT_TRUE(DataValidator::IsQueryModeValid(MultipleMode::CURRENT_MODE));
    EXPECT_TRUE(DataValidator::IsQueryModeValid(MultipleMode::DEFAULT_OR_MAIN_MODE));
    EXPECT_TRUE(DataValidator::IsQueryModeValid(MultipleMode::SUB_MODE));
    EXPECT_TRUE(DataValidator::IsQueryModeValid(MultipleMode::MAX_MODE));
    // below CURRENT_MODE is rejected
    EXPECT_FALSE(DataValidator::IsQueryModeValid(static_cast<MultipleMode>(-2)));
    EXPECT_FALSE(DataValidator::IsQueryModeValid(static_cast<MultipleMode>(-100)));
    // above MAX_MODE is rejected
    EXPECT_FALSE(DataValidator::IsQueryModeValid(static_cast<MultipleMode>(2)));
    EXPECT_FALSE(DataValidator::IsQueryModeValid(static_cast<MultipleMode>(100)));
}

/*
 * @tc.name: PermissionValidatorTest001
 * @tc.desc: Test IsPermissionDefValid
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(CommonTest, PermissionValidatorTest001, TestSize.Level1)
{
    std::string invalid(MAX_PERM_SIZE, 'a');
    PermissionDef def;
    def.label = invalid;
    EXPECT_FALSE(PermissionValidator::IsPermissionDefValid(def));
    def.label = "";

    def.description = invalid;
    EXPECT_FALSE(PermissionValidator::IsPermissionDefValid(def));
    def.description = "";

    def.bundleName = "";
    EXPECT_FALSE(PermissionValidator::IsPermissionDefValid(def));
    def.bundleName = "123";

    def.permissionName = "";
    EXPECT_FALSE(PermissionValidator::IsPermissionDefValid(def));
    def.permissionName = "ohos.permission.CAMERA";

    def.grantMode = MAX_PERM_SIZE;
    EXPECT_FALSE(PermissionValidator::IsPermissionDefValid(def));
    def.grantMode = GrantMode::USER_GRANT;

    def.availableLevel = APL_INVALID;
    EXPECT_FALSE(PermissionValidator::IsPermissionDefValid(def));
    def.availableLevel = APL_NORMAL;

    EXPECT_TRUE(PermissionValidator::IsPermissionDefValid(def));
}

/*
 * @tc.name: PermissionValidatorTest002
 * @tc.desc: Test FilterInvalidPermissionDef
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(CommonTest, PermissionValidatorTest002, TestSize.Level1)
{
    std::vector<PermissionDef> permList;
    std::vector<PermissionDef> result;

    PermissionDef def;
    def.label = "";
    def.description = "";
    def.bundleName = "123";
    def.permissionName = "ohos.permission.CAMERA";
    def.grantMode = GrantMode::USER_GRANT;
    def.availableLevel = APL_NORMAL;
    permList.push_back(def);
    // repetitive
    permList.push_back(def);

    def.permissionName = "";
    // invalid
    permList.push_back(def);

    PermissionValidator::FilterInvalidPermissionDef(permList, result);
    EXPECT_EQ(1, result.size());
}

/*
 * @tc.name: PermissionValidatorTest003
 * @tc.desc: Test FilterInvalidPermissionState
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(CommonTest, PermissionValidatorTest003, TestSize.Level1)
{
    std::vector<PermissionStatus> permList;
    std::vector<PermissionStatus> result;

    PermissionStatus status;
    status.permissionName = "ohos.permission.CAMERA";
    status.grantStatus = 0;
    status.grantFlag = 1;
    permList.push_back(status);
    // repetitive
    permList.push_back(status);

    PermissionValidator::FilterInvalidPermissionState(TOKEN_HAP, false, permList, result);
    EXPECT_EQ(1, result.size());
}

/*
 * @tc.name: IsAppProvisionTypeValid001
 * @tc.desc: Test IsAppProvisionTypeValid with valid inputs
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(CommonTest, IsAppProvisionTypeValid001, TestSize.Level1)
{
    EXPECT_TRUE(DataValidator::IsAppProvisionTypeValid("release"));
    EXPECT_TRUE(DataValidator::IsAppProvisionTypeValid("debug"));
}

/*
 * @tc.name: IsAppProvisionTypeValid002
 * @tc.desc: Test IsAppProvisionTypeValid with invalid inputs
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(CommonTest, IsAppProvisionTypeValid002, TestSize.Level1)
{
    EXPECT_FALSE(DataValidator::IsAppProvisionTypeValid(""));
    EXPECT_FALSE(DataValidator::IsAppProvisionTypeValid("Release"));
    EXPECT_FALSE(DataValidator::IsAppProvisionTypeValid("DEBUG"));
    EXPECT_FALSE(DataValidator::IsAppProvisionTypeValid("beta"));
    EXPECT_FALSE(DataValidator::IsAppProvisionTypeValid("test"));
    EXPECT_FALSE(DataValidator::IsAppProvisionTypeValid("release "));
    EXPECT_FALSE(DataValidator::IsAppProvisionTypeValid(" debug"));
    EXPECT_FALSE(DataValidator::IsAppProvisionTypeValid(" release"));
}

/*
 * @tc.name: IsPermFeatureValid001
 * @tc.desc: Test IsPermFeatureValid
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(CommonTest, IsPermFeatureValid001, TestSize.Level1)
{
    EXPECT_TRUE(DataValidator::IsPermFeatureValid(""));
    EXPECT_TRUE(DataValidator::IsPermFeatureValid("aaaaa"));
    EXPECT_FALSE(DataValidator::IsPermFeatureValid(std::string(INVALID_FEATURE_LENGTH, 'a')));
}

/*
 * @tc.name: SetPermissionBriefEnabled001
 * @tc.desc: SetPermissionBriefEnabled should disable defined permission
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(CommonTest, SetPermissionBriefEnabled001, TestSize.Level1)
{
    std::string permissionName = "ohos.permission.ANSWER_CALL";
    
    ASSERT_TRUE(SetPermissionBriefEnabled(permissionName, false));
    EXPECT_FALSE(IsDefinedPermissionInner(permissionName));
    ASSERT_TRUE(SetPermissionBriefEnabled(permissionName, true));
    EXPECT_TRUE(IsDefinedPermissionInner(permissionName));
}

/*
 * @tc.name: SetPermissionBriefEnabled002
 * @tc.desc: SetPermissionBriefEnabled should return false for undefined permission
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(CommonTest, SetPermissionBriefEnabled002, TestSize.Level1)
{
    EXPECT_FALSE(SetPermissionBriefEnabled("ohos.permission.NOT_EXIST", false));
}

/*
 * @tc.name: SetPermissionBriefEnabled003
 * @tc.desc: SetPermissionBriefEnabled should re-enable disabled permission
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(CommonTest, SetPermissionBriefEnabled003, TestSize.Level1)
{
    std::string permissionName = "ohos.permission.ANSWER_CALL";
    
    ASSERT_TRUE(SetPermissionBriefEnabled(permissionName, false));
    ASSERT_TRUE(SetPermissionBriefEnabled(permissionName, true));
    
    PermissionBriefDef permDef;
    EXPECT_TRUE(GetPermissionBriefDef(permissionName, permDef));
    EXPECT_TRUE(permDef.isEnable);
}

/*
 * @tc.name: SetPermissionBriefEnabled004
 * @tc.desc: SetPermissionBriefEnabled should support batch opcodes and skip out-of-range opcode
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(CommonTest, SetPermissionBriefEnabled004, TestSize.Level1)
{
    const std::string permissionName = "ohos.permission.ANSWER_CALL";
    const std::string cameraPermission = "ohos.permission.CAMERA";
    uint32_t opCode = 0;
    uint32_t cameraOpCode = 0;
    ASSERT_TRUE(TransferPermissionToOpcode(permissionName, opCode));
    ASSERT_TRUE(TransferPermissionToOpcode(cameraPermission, cameraOpCode));
    const std::vector<uint32_t> permCodes = {opCode, cameraOpCode};

    ASSERT_TRUE(SetPermissionBriefEnabled(permCodes, false));
    PermissionBriefDef permDef;
    ASSERT_TRUE(GetPermissionBriefDef(permissionName, permDef));
    EXPECT_FALSE(permDef.isEnable);
    ASSERT_TRUE(GetPermissionBriefDef(cameraPermission, permDef));
    EXPECT_FALSE(permDef.isEnable);

    EXPECT_FALSE(SetPermissionBriefEnabled(std::vector<uint32_t>{opCode, MAX_PERM_SIZE}, true));
    ASSERT_TRUE(GetPermissionBriefDef(permissionName, permDef));
    EXPECT_TRUE(permDef.isEnable);
    ASSERT_TRUE(GetPermissionBriefDef(cameraPermission, permDef));
    EXPECT_FALSE(permDef.isEnable);
    ASSERT_TRUE(SetPermissionBriefEnabled(permCodes, true));
    ASSERT_TRUE(GetPermissionBriefDef(permissionName, permDef));
    EXPECT_TRUE(permDef.isEnable);
    ASSERT_TRUE(GetPermissionBriefDef(cameraPermission, permDef));
    EXPECT_TRUE(permDef.isEnable);
}

/*
 * @tc.name: IsUserGrantPermission002
 * @tc.desc: IsUserGrantPermission should return false for disabled permission
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(CommonTest, IsUserGrantPermission002, TestSize.Level1)
{
    std::string permissionName = "ohos.permission.CAMERA";
    
    ASSERT_TRUE(SetPermissionBriefEnabled(permissionName, false));
    EXPECT_FALSE(IsUserGrantPermission(permissionName));
    ASSERT_TRUE(SetPermissionBriefEnabled(permissionName, true));
}

/*
 * @tc.name: IsOperablePermission001
 * @tc.desc: IsOperablePermission should return false for disabled permission
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(CommonTest, IsOperablePermission001, TestSize.Level1)
{
    std::string permissionName = "ohos.permission.CAMERA";
    
    ASSERT_TRUE(SetPermissionBriefEnabled(permissionName, false));
    EXPECT_FALSE(IsOperablePermission(permissionName));
    ASSERT_TRUE(SetPermissionBriefEnabled(permissionName, true));
}

/*
 * @tc.name: IsPermissionValidForHap001
 * @tc.desc: IsPermissionValidForHap should return false for disabled permission
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(CommonTest, IsPermissionValidForHap001, TestSize.Level1)
{
    std::string permissionName = "ohos.permission.CAMERA";
    
    ASSERT_TRUE(SetPermissionBriefEnabled(permissionName, false));
    EXPECT_FALSE(IsPermissionValidForHap(permissionName));
    ASSERT_TRUE(SetPermissionBriefEnabled(permissionName, true));
}

/*
 * @tc.name: GetPermissionBriefDef001
 * @tc.desc: GetPermissionBriefDef should returns false when the permission name does not exist
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(CommonTest, GetPermissionBriefDef001, TestSize.Level1)
{
    std::string permissionName = "ohos.permission.CAMERA";
    
    // Test with enabled permission
    PermissionBriefDef permDef;
    ASSERT_TRUE(GetPermissionBriefDef(permissionName, permDef));
    EXPECT_TRUE(permDef.isEnable);
    
    // Test with disabled permission
    permissionName = "ohos.permission.CAMERA11111";
    EXPECT_FALSE(GetPermissionBriefDef(permissionName, permDef));
}
} // namespace AccessToken
} // namespace Security
} // namespace OHOS
