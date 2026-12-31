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

#include "accesstoken_mock_test.h"
#include <cerrno>
#include <cstring>
#include <set>
#include <thread>
#include "access_token_error.h"
#include "access_token_manager_proxy.h"
#include "hap_identity_list_rawdata_helper.h"
#define private public
#include "accesstoken_manager_client.h"
#undef private
#include "hap_token_info.h"
#include "ipc_object_stub.h"
#include "native_token_info_parcel.h"
#include "permission_def_parcel.h"
#include "permission_map.h"
#include "permission_grant_info.h"
#include "perm_state_change_scope_parcel.h"
#include "pre_authorization_list_rawdata_helper.h"
#include "system_ability_status_change_listener.h"
#ifdef SECURITY_COMPONENT_ENHANCE_ENABLE
#include "securec.h"
#endif
#include "token_setproc.h"

using namespace testing::ext;

namespace OHOS {
void SetMockSystemAbilityManager(const sptr<ISystemAbilityManager>& sam);
} // namespace OHOS

namespace OHOS {
namespace Security {
namespace AccessToken {
std::function<void(int32_t, const std::string&)> AtmSaAddCallback();
#if defined(SECURITY_COMPONENT_ENHANCE_ENABLE) && defined(ACCESSTOKEN_MANAGER_CLIENT_TEST_ENABLE)
bool TestClientIsEnhanceKeySizeValid(size_t size);
void TestClientClearSecCompEnhanceKey(SecCompEnhanceKey& enhanceKey);
SecCompEnhanceKeyIdl TestClientConvertSecCompEnhanceKeyToIdl(const SecCompEnhanceKey& enhanceKey);
bool TestClientConvertSecCompEnhanceKeyFromIdl(const SecCompEnhanceKeyIdl& enhanceKeyIdl,
    SecCompEnhanceKey& enhanceKey);
#endif
void ResetMockSpm();
void SetMockSpmGetEntryRet(int32_t ret);
void SetMockSpmDataNewReturnNull(bool returnNull);
void SetMockSpmName(const char* name);
void SetMockSpmApl(uint16_t apl);
void SetMockKernelSupportSpm(bool support);
void SetMockGetPermissionsFromKernelRet(int32_t ret);
void SetMockSpmPermOpCodes(const std::vector<uint32_t>& opCodes);
void SetMockKernelGrantedOpCodes(const std::vector<uint32_t>& opCodes);
uint32_t GetMockSpmGetEntryCallCount();
uint32_t GetMockSpmDataNewCallCount();

namespace {
static AccessTokenID g_testTokenId = 123;  // 123: tokenId
static constexpr int32_t TEST_AT_SA_ID = 3503;
static constexpr int32_t DEFAULT_API_VERSION = 8;
HapInfoParams g_infoManagerTestInfoParms = {
    .userID = 1,
    .bundleName = "accesstoken_test",
    .instIndex = 0,
    .appIDDesc = "test1",
    .apiVersion = DEFAULT_API_VERSION
};
HapPolicyParams g_infoManagerTestPolicyPrams = {
    .apl = APL_NORMAL,
    .domain = "test.domain",
};

class ResetDatabaseRecoveryStatusRemoteObject final : public IPCObjectStub {
public:
    ResetDatabaseRecoveryStatusRemoteObject() : IPCObjectStub(u"ResetDatabaseRecoveryStatusRemoteObject") {}

    int OnRemoteRequest(uint32_t code, MessageParcel& data, MessageParcel& reply, MessageOption& option) override
    {
        (void)option;
        (void)data.ReadInterfaceToken();
        if (code != static_cast<uint32_t>(IAccessTokenManagerIpcCode::COMMAND_RESET_DATABASE_RECOVERY_STATUS)) {
            return ERR_INVALID_DATA;
        }
        ++callCount_;
        (void)reply.WriteInt32(result_);
        return ERR_NONE;
    }

    int32_t result_ = RET_SUCCESS;
    uint32_t callCount_ = 0;
};

sptr<ResetDatabaseRecoveryStatusRemoteObject> InstallResetDatabaseRecoveryStatusRemoteObject()
{
    AccessTokenManagerClient::GetInstance().ReleaseProxy();
    sptr<ResetDatabaseRecoveryStatusRemoteObject> remote = new (std::nothrow) ResetDatabaseRecoveryStatusRemoteObject();
    if (remote == nullptr) {
        return nullptr;
    }
    sptr<AccessTokenManagerProxy> proxy = new (std::nothrow) AccessTokenManagerProxy(remote);
    if (proxy == nullptr) {
        return nullptr;
    }
    AccessTokenManagerClient::GetInstance().proxy_ = proxy;
    return remote;
}

class UpdatePreAuthorizationListRemoteObject final : public IPCObjectStub {
public:
    UpdatePreAuthorizationListRemoteObject() : IPCObjectStub(u"UpdatePreAuthorizationListRemoteObject") {}

    int OnRemoteRequest(uint32_t code, MessageParcel& data, MessageParcel& reply, MessageOption& option) override
    {
        (void)option;
        (void)data.ReadInterfaceToken();
        if (code != static_cast<uint32_t>(IAccessTokenManagerIpcCode::COMMAND_UPDATE_PRE_AUTHORIZATION_LIST)) {
            return ERR_INVALID_DATA;
        }
        ++callCount_;
        // mirror the generated stub-side rawdata unmarshalling (size + buffer), which
        // also validates the generated proxy-side marshalling format at runtime
        uint32_t rawdataSize = data.ReadUint32();
        receivedSize_ = rawdataSize;
        const void* rawdataBuffer = data.ReadRawData(rawdataSize);
        if ((rawdataBuffer != nullptr) && (rawdataSize > 0)) {
            PreAuthorizationListRawdata rawdata;
            rawdata.size = rawdataSize;
            if (rawdata.RawDataCpy(rawdataBuffer) == 0) {
                (void)PreAuthorizationListRawdataHelper::ReadFromRawData(rawdata, receivedList_);
            }
        }
        (void)reply.WriteInt32(result_);
        return ERR_NONE;
    }

    int32_t result_ = RET_SUCCESS;
    uint32_t callCount_ = 0;
    uint32_t receivedSize_ = 0;
    std::vector<BundlePreAuthorization> receivedList_;
};

sptr<UpdatePreAuthorizationListRemoteObject> InstallUpdatePreAuthorizationListRemoteObject()
{
    AccessTokenManagerClient::GetInstance().ReleaseProxy();
    sptr<UpdatePreAuthorizationListRemoteObject> remote =
        new (std::nothrow) UpdatePreAuthorizationListRemoteObject();
    if (remote == nullptr) {
        return nullptr;
    }
    sptr<AccessTokenManagerProxy> proxy = new (std::nothrow) AccessTokenManagerProxy(remote);
    if (proxy == nullptr) {
        return nullptr;
    }
    AccessTokenManagerClient::GetInstance().proxy_ = proxy;
    return remote;
}

class NativeTokenInfoRemoteObject final : public IPCObjectStub {
public:
    NativeTokenInfoRemoteObject() : IPCObjectStub(u"NativeTokenInfoRemoteObject") {}

    int OnRemoteRequest(uint32_t code, MessageParcel& data, MessageParcel& reply, MessageOption& option) override
    {
        (void)option;
        (void)data.ReadInterfaceToken();
        if (code != static_cast<uint32_t>(IAccessTokenManagerIpcCode::COMMAND_GET_NATIVE_TOKEN_INFO)) {
            return ERR_INVALID_DATA;
        }
        (void)data.ReadUint32();
        if (!reply.WriteInt32(result_)) {
            return ERR_INVALID_DATA;
        }
        if (result_ == RET_SUCCESS) {
            NativeTokenInfoParcel infoParcel;
            infoParcel.nativeTokenInfoParams.apl = static_cast<ATokenAplEnum>(apl_);
            infoParcel.nativeTokenInfoParams.processName = processName_;
            if (!reply.WriteParcelable(&infoParcel)) {
                return ERR_INVALID_DATA;
            }
        }
        ++callCount_;
        return ERR_NONE;
    }

    int32_t result_ = RET_SUCCESS;
    int32_t apl_ = APL_SYSTEM_BASIC;
    std::string processName_ = "ipc_mock_native_process";
    uint32_t callCount_ = 0;
};

sptr<NativeTokenInfoRemoteObject> InstallNativeTokenInfoRemoteObject()
{
    AccessTokenManagerClient::GetInstance().ReleaseProxy();
    sptr<NativeTokenInfoRemoteObject> remote = new (std::nothrow) NativeTokenInfoRemoteObject();
    if (remote == nullptr) {
        return nullptr;
    }
    sptr<AccessTokenManagerProxy> proxy = new (std::nothrow) AccessTokenManagerProxy(remote);
    if (proxy == nullptr) {
        return nullptr;
    }
    AccessTokenManagerClient::GetInstance().proxy_ = proxy;
    return remote;
}

class DefPermissionRemoteObject final : public IPCObjectStub {
public:
    DefPermissionRemoteObject() : IPCObjectStub(u"DefPermissionRemoteObject") {}

    int OnRemoteRequest(uint32_t code, MessageParcel& data, MessageParcel& reply, MessageOption& option) override
    {
        (void)option;
        (void)data.ReadInterfaceToken();
        if (code != static_cast<uint32_t>(IAccessTokenManagerIpcCode::COMMAND_GET_DEF_PERMISSION)) {
            return ERR_INVALID_DATA;
        }
        ++callCount_;
        (void)data.ReadString16(); // permissionName
        if (!reply.WriteInt32(result_)) {
            return ERR_INVALID_DATA;
        }
        if (result_ == RET_SUCCESS) {
            PermissionDefParcel defParcel;
            defParcel.permissionDef = def_;
            if (!reply.WriteParcelable(&defParcel)) {
                return ERR_INVALID_DATA;
            }
        }
        return ERR_NONE;
    }

    int32_t result_ = RET_SUCCESS;
    PermissionDef def_;
    uint32_t callCount_ = 0;
};

sptr<DefPermissionRemoteObject> InstallDefPermissionRemoteObject()
{
    AccessTokenManagerClient::GetInstance().ReleaseProxy();
    sptr<DefPermissionRemoteObject> remote = new (std::nothrow) DefPermissionRemoteObject();
    if (remote == nullptr) {
        return nullptr;
    }
    sptr<AccessTokenManagerProxy> proxy = new (std::nothrow) AccessTokenManagerProxy(remote);
    if (proxy == nullptr) {
        return nullptr;
    }
    AccessTokenManagerClient::GetInstance().proxy_ = proxy;
    return remote;
}

class PermissionDefinitionExtRemoteObject final : public IPCObjectStub {
public:
    PermissionDefinitionExtRemoteObject() : IPCObjectStub(u"PermissionDefinitionExtRemoteObject") {}

    int OnRemoteRequest(uint32_t code, MessageParcel& data, MessageParcel& reply, MessageOption& option) override
    {
        (void)option;
        (void)data.ReadInterfaceToken();
        if (code != static_cast<uint32_t>(IAccessTokenManagerIpcCode::COMMAND_GET_PERMISSION_DEFINITION_EXT)) {
            return ERR_INVALID_DATA;
        }
        ++callCount_;
        if (!reply.WriteInt32(errCode_)) {
            return ERR_INVALID_DATA;
        }
        if (errCode_ == RET_SUCCESS) {
            if (!reply.WriteInt32(static_cast<int32_t>(permCodeList_.size()))) {
                return ERR_INVALID_DATA;
            }
            for (const auto& permCode : permCodeList_) {
                if (!reply.WriteUint16(permCode)) {
                    return ERR_INVALID_DATA;
                }
            }
        }
        return ERR_NONE;
    }

    int32_t errCode_ = RET_SUCCESS;
    std::vector<uint16_t> permCodeList_;
    uint32_t callCount_ = 0;
};

sptr<PermissionDefinitionExtRemoteObject> InstallPermissionDefinitionExtRemoteObject()
{
    AccessTokenManagerClient::GetInstance().ReleaseProxy();
    sptr<PermissionDefinitionExtRemoteObject> remote = new (std::nothrow) PermissionDefinitionExtRemoteObject();
    if (remote == nullptr) {
        return nullptr;
    }
    sptr<AccessTokenManagerProxy> proxy = new (std::nothrow) AccessTokenManagerProxy(remote);
    if (proxy == nullptr) {
        return nullptr;
    }
    AccessTokenManagerClient::GetInstance().proxy_ = proxy;
    return remote;
}

#ifdef SECURITY_COMPONENT_ENHANCE_ENABLE
SecCompEnhanceKey CreateEnhanceKey(uint64_t epoch, uint32_t size, uint8_t value)
{
    SecCompEnhanceKey enhanceKey;
    enhanceKey.epoch = epoch;
    enhanceKey.key.size = size;
    if (size <= MAX_HMAC_SIZE) {
        (void)memset_s(enhanceKey.key.data, MAX_HMAC_SIZE, value, size);
    }
    return enhanceKey;
}

SecCompEnhanceKeyIdl CreateEnhanceKeyIdl(uint64_t epoch, size_t size, uint8_t value)
{
    SecCompEnhanceKeyIdl enhanceKey;
    enhanceKey.epoch = epoch;
    enhanceKey.key.assign(size, value);
    return enhanceKey;
}

class SecCompEnhanceKeyRemoteObject final : public IPCObjectStub {
public:
    SecCompEnhanceKeyRemoteObject() : IPCObjectStub(u"SecCompEnhanceKeyRemoteObject") {}

    int OnRemoteRequest(uint32_t code, MessageParcel& data, MessageParcel& reply, MessageOption& option) override
    {
        (void)option;
        (void)data.ReadInterfaceToken();
        if (code == static_cast<uint32_t>(IAccessTokenManagerIpcCode::COMMAND_STORE_SEC_COMP_ENHANCE_KEY)) {
            ++storeCallCount_;
            storedKey_.key.clear();
            if (SecCompEnhanceKeyIdlBlockUnmarshalling(data, storedKey_) != ERR_NONE) {
                (void)reply.WriteInt32(ERR_INVALID_DATA);
                return ERR_NONE;
            }
            (void)reply.WriteInt32(storeResult_);
            return ERR_NONE;
        }
        if (code == static_cast<uint32_t>(IAccessTokenManagerIpcCode::COMMAND_GET_SEC_COMP_ENHANCE_KEY)) {
            ++getCallCount_;
            (void)reply.WriteInt32(getResult_);
            if (getResult_ == RET_SUCCESS) {
                (void)SecCompEnhanceKeyIdlBlockMarshalling(reply, outputKey_);
            }
            return ERR_NONE;
        }
        if (code == static_cast<uint32_t>(IAccessTokenManagerIpcCode::COMMAND_PREPARE_SEC_COMP_ENHANCE)) {
            ++prepareCallCount_;
            (void)reply.WriteInt32(prepareResult_);
            return ERR_NONE;
        }
        if (code == static_cast<uint32_t>(IAccessTokenManagerIpcCode::COMMAND_RESTORE_SEC_COMP_ENHANCE)) {
            ++restoreCallCount_;
            (void)reply.WriteInt32(restoreResult_);
            return ERR_NONE;
        }
        (void)reply.WriteInt32(ERR_INVALID_DATA);
        return ERR_NONE;
    }

    SecCompEnhanceKeyIdl storedKey_;
    SecCompEnhanceKeyIdl outputKey_;
    int32_t storeResult_ = RET_SUCCESS;
    int32_t getResult_ = RET_SUCCESS;
    int32_t prepareResult_ = RET_SUCCESS;
    int32_t restoreResult_ = RET_SUCCESS;
    uint32_t prepareCallCount_ = 0;
    uint32_t restoreCallCount_ = 0;
    uint32_t storeCallCount_ = 0;
    uint32_t getCallCount_ = 0;
};

sptr<SecCompEnhanceKeyRemoteObject> InstallSecCompEnhanceKeyRemoteObject()
{
    AccessTokenManagerClient::GetInstance().ReleaseProxy();
    sptr<SecCompEnhanceKeyRemoteObject> remote = new (std::nothrow) SecCompEnhanceKeyRemoteObject();
    if (remote != nullptr) {
        sptr<AccessTokenManagerProxy> proxy = new (std::nothrow) AccessTokenManagerProxy(remote);
        if (proxy == nullptr) {
            return nullptr;
        }
        AccessTokenManagerClient::GetInstance().proxy_ = proxy;
    }
    return remote;
}
#endif

#ifdef TOKEN_SYNC_ENABLE
static const int32_t FAKE_SYNC_RET = 0xabcdef;
class TokenSyncCallbackImpl : public TokenSyncKitInterface {
    int32_t GetRemoteHapTokenInfo(const std::string& deviceID, AccessTokenID tokenID) const override
    {
        return FAKE_SYNC_RET;
    };

    int32_t DeleteRemoteHapTokenInfo(AccessTokenID tokenID) const override
    {
        return FAKE_SYNC_RET;
    };

    int32_t UpdateRemoteHapTokenInfo(const HapTokenInfoForSync& tokenInfo) const override
    {
        return FAKE_SYNC_RET;
    };
};
#endif

class PermStateChangeCallbackRemoteObject final : public IPCObjectStub {
public:
    PermStateChangeCallbackRemoteObject() : IPCObjectStub(u"PermStateChangeCallbackRemoteObject") {}

    int OnRemoteRequest(uint32_t code, MessageParcel& data, MessageParcel& reply, MessageOption& option) override
    {
        (void)option;
        (void)data.ReadInterfaceToken();
        if (code == static_cast<uint32_t>(IAccessTokenManagerIpcCode::COMMAND_REGISTER_PERM_STATE_CHANGE_CALLBACK)) {
            ++registerCount_;
            PermStateChangeScopeParcel* scope = data.ReadParcelable<PermStateChangeScopeParcel>();
            if (scope != nullptr) {
                registerPerms_ = scope->scope.permList;
                registerTokens_ = scope->scope.tokenIDs;
                delete scope;
            }
            registerCb_ = data.ReadRemoteObject();
            (void)reply.WriteInt32(registerResult_);
            return ERR_NONE;
        }
        if (code == static_cast<uint32_t>(
            IAccessTokenManagerIpcCode::COMMAND_REGISTER_SELF_PERM_STATE_CHANGE_CALLBACK)) {
            ++registerSelfCount_;
            PermStateChangeScopeParcel* scope = data.ReadParcelable<PermStateChangeScopeParcel>();
            if (scope != nullptr) {
                selfPerms_ = scope->scope.permList;
                selfTokens_ = scope->scope.tokenIDs;
                delete scope;
            }
            selfCb_ = data.ReadRemoteObject();
            (void)reply.WriteInt32(registerResult_);
            return ERR_NONE;
        }
        if (code == static_cast<uint32_t>(
            IAccessTokenManagerIpcCode::COMMAND_UN_REGISTER_PERM_STATE_CHANGE_CALLBACK)) {
            ++unregisterCount_;
            (void)data.ReadRemoteObject();
            (void)reply.WriteInt32(unregisterResult_);
            return ERR_NONE;
        }
        if (code == static_cast<uint32_t>(
            IAccessTokenManagerIpcCode::COMMAND_UN_REGISTER_SELF_PERM_STATE_CHANGE_CALLBACK)) {
            ++unregisterSelfCount_;
            (void)data.ReadRemoteObject();
            (void)reply.WriteInt32(unregisterResult_);
            return ERR_NONE;
        }
        (void)reply.WriteInt32(ERR_INVALID_DATA);
        return ERR_NONE;
    }

    int32_t registerResult_ = RET_SUCCESS;
    int32_t unregisterResult_ = RET_SUCCESS;
    uint32_t registerCount_ = 0;
    uint32_t registerSelfCount_ = 0;
    uint32_t unregisterCount_ = 0;
    uint32_t unregisterSelfCount_ = 0;
    std::vector<std::string> registerPerms_;
    std::vector<AccessTokenID> registerTokens_;
    std::vector<std::string> selfPerms_;
    std::vector<AccessTokenID> selfTokens_;
    sptr<IRemoteObject> registerCb_ = nullptr;
    sptr<IRemoteObject> selfCb_ = nullptr;
};

sptr<PermStateChangeCallbackRemoteObject> InstallPermStateChangeCallbackRemoteObject()
{
    AccessTokenManagerClient::GetInstance().ReleaseProxy();
    sptr<PermStateChangeCallbackRemoteObject> remote =
        new (std::nothrow) PermStateChangeCallbackRemoteObject();
    if (remote == nullptr) {
        return nullptr;
    }
    sptr<AccessTokenManagerProxy> proxy = new (std::nothrow) AccessTokenManagerProxy(remote);
    if (proxy == nullptr) {
        return nullptr;
    }
    AccessTokenManagerClient::GetInstance().proxy_ = proxy;
    return remote;
}

class MockSystemAbilityManager final : public ISystemAbilityManager {
public:
    sptr<IRemoteObject> AsObject() override
    {
        return nullptr;
    }

    std::vector<std::u16string> ListSystemAbilities(unsigned int dumpFlags) override
    {
        (void)dumpFlags;
        return {};
    }

    sptr<IRemoteObject> GetSystemAbility(int32_t systemAbilityId) override
    {
        (void)systemAbilityId;
        return systemAbility_;
    }

    sptr<IRemoteObject> CheckSystemAbility(int32_t systemAbilityId) override
    {
        (void)systemAbilityId;
        return nullptr;
    }

    int32_t RemoveSystemAbility(int32_t systemAbilityId) override
    {
        (void)systemAbilityId;
        return 0;
    }

    int32_t SubscribeSystemAbility(int32_t systemAbilityId,
        const sptr<ISystemAbilityStatusChange>& listener) override
    {
        ++subscribeCount_;
        subscribedSaId_ = systemAbilityId;
        if (subscribeResult_ == ERR_OK) {
            listener_ = listener;
        }
        return subscribeResult_;
    }

    int32_t UnSubscribeSystemAbility(int32_t systemAbilityId,
        const sptr<ISystemAbilityStatusChange>& listener) override
    {
        (void)systemAbilityId;
        (void)listener;
        return 0;
    }

    sptr<IRemoteObject> GetSystemAbility(int32_t systemAbilityId, const std::string& deviceId) override
    {
        (void)systemAbilityId;
        (void)deviceId;
        return nullptr;
    }

    sptr<IRemoteObject> CheckSystemAbility(int32_t systemAbilityId, const std::string& deviceId) override
    {
        (void)systemAbilityId;
        (void)deviceId;
        return nullptr;
    }

    int32_t AddOnDemandSystemAbilityInfo(int32_t systemAbilityId,
        const std::u16string& localAbilityManagerName) override
    {
        (void)systemAbilityId;
        (void)localAbilityManagerName;
        return 0;
    }

    sptr<IRemoteObject> CheckSystemAbility(int32_t systemAbilityId, bool& isExist) override
    {
        (void)systemAbilityId;
        isExist = false;
        return nullptr;
    }

    int32_t AddSystemAbility(int32_t systemAbilityId, const sptr<IRemoteObject>& ability,
        const SAExtraProp& extraProp) override
    {
        (void)systemAbilityId;
        (void)ability;
        (void)extraProp;
        return 0;
    }

    int32_t AddSystemProcess(const std::u16string& procName, const sptr<IRemoteObject>& procObject) override
    {
        (void)procName;
        (void)procObject;
        return 0;
    }

    sptr<IRemoteObject> LoadSystemAbility(int32_t systemAbilityId, int32_t timeout) override
    {
        (void)systemAbilityId;
        (void)timeout;
        return nullptr;
    }

    int32_t LoadSystemAbility(int32_t systemAbilityId, const sptr<ISystemAbilityLoadCallback>& callback) override
    {
        (void)systemAbilityId;
        (void)callback;
        return 0;
    }

    int32_t LoadSystemAbility(int32_t systemAbilityId, const std::string& deviceId,
        const sptr<ISystemAbilityLoadCallback>& callback) override
    {
        (void)systemAbilityId;
        (void)deviceId;
        (void)callback;
        return 0;
    }

    int32_t UnloadSystemAbility(int32_t systemAbilityId) override
    {
        (void)systemAbilityId;
        return 0;
    }

    int32_t CancelUnloadSystemAbility(int32_t systemAbilityId) override
    {
        (void)systemAbilityId;
        return 0;
    }

    int32_t UnloadAllIdleSystemAbility() override
    {
        return 0;
    }

    int32_t GetSystemProcessInfo(int32_t systemAbilityId, SystemProcessInfo& systemProcessInfo) override
    {
        (void)systemAbilityId;
        (void)systemProcessInfo;
        return 0;
    }

    int32_t GetRunningSystemProcess(std::list<SystemProcessInfo>& systemProcessInfos) override
    {
        (void)systemProcessInfos;
        return 0;
    }

    int32_t SubscribeSystemProcess(const sptr<ISystemProcessStatusChange>& listener) override
    {
        (void)listener;
        return 0;
    }

    int32_t SendStrategy(int32_t type, std::vector<int32_t>& systemAbilityIds,
        int32_t level, std::string& action) override
    {
        (void)type;
        (void)systemAbilityIds;
        (void)level;
        (void)action;
        return 0;
    }

    int32_t UnSubscribeSystemProcess(const sptr<ISystemProcessStatusChange>& listener) override
    {
        (void)listener;
        return 0;
    }

    int32_t GetExtensionSaIds(const std::string& extension, std::vector<int32_t>& saIds) override
    {
        (void)extension;
        (void)saIds;
        return 0;
    }

    int32_t GetExtensionRunningSaList(const std::string& extension,
        std::vector<sptr<IRemoteObject>>& saList) override
    {
        (void)extension;
        (void)saList;
        return 0;
    }

    int32_t GetRunningSaExtensionInfoList(const std::string& extension,
        std::vector<SaExtensionInfo>& infoList) override
    {
        (void)extension;
        (void)infoList;
        return 0;
    }

    int32_t GetCommonEventExtraDataIdlist(int32_t saId, std::vector<int64_t>& extraDataIdList,
        const std::string& eventName = "") override
    {
        (void)saId;
        (void)extraDataIdList;
        (void)eventName;
        return 0;
    }

    int32_t GetOnDemandReasonExtraData(int64_t extraDataId, MessageParcel& extraDataParcel) override
    {
        (void)extraDataId;
        (void)extraDataParcel;
        return 0;
    }

    int32_t GetOnDemandPolicy(int32_t systemAbilityId, OnDemandPolicyType type,
        std::vector<SystemAbilityOnDemandEvent>& abilityOnDemandEvents) override
    {
        (void)systemAbilityId;
        (void)type;
        (void)abilityOnDemandEvents;
        return 0;
    }

    int32_t UpdateOnDemandPolicy(int32_t systemAbilityId, OnDemandPolicyType type,
        const std::vector<SystemAbilityOnDemandEvent>& abilityOnDemandEvents) override
    {
        (void)systemAbilityId;
        (void)type;
        (void)abilityOnDemandEvents;
        return 0;
    }

    int32_t GetOnDemandSystemAbilityIds(std::vector<int32_t>& systemAbilityIds) override
    {
        (void)systemAbilityIds;
        return 0;
    }

    int32_t subscribeResult_ = ERR_OK;
    int32_t subscribedSaId_ = 0;
    int32_t subscribeCount_ = 0;
    sptr<IRemoteObject> systemAbility_ = nullptr;
    sptr<ISystemAbilityStatusChange> listener_ = nullptr;
};

#ifdef SPM_DATA_ENABLE
class GetHapIdentityRemoteObject final : public IPCObjectStub {
public:
    GetHapIdentityRemoteObject() : IPCObjectStub(u"GetHapIdentityRemoteObject") {}

    int OnRemoteRequest(uint32_t code, MessageParcel& data, MessageParcel& reply, MessageOption& option) override
    {
        (void)option;
        (void)data.ReadInterfaceToken();
        if (code == static_cast<uint32_t>(IAccessTokenManagerIpcCode::COMMAND_GET_HAP_IDENTITY)) {
            (void)data.ReadParcelable<HapBaseInfoParcel>();
            (void)reply.WriteInt32(result_);
            if (result_ == RET_SUCCESS) {
                IdentityIdl identityIdl;
                identityIdl.uid = uid_;
                identityIdl.appUid = appUid_;
                identityIdl.tokenId = tokenId_;
                if (IdentityIdlBlockMarshalling(reply, identityIdl) != ERR_NONE) {
                    return ERR_INVALID_DATA;
                }
            }
            ++identityCallCount_;
            return ERR_NONE;
        }
        if (code == static_cast<uint32_t>(IAccessTokenManagerIpcCode::COMMAND_GET_HAP_BASE_INFO_BY_UID)) {
            (void)data.ReadInt32();
            (void)reply.WriteInt32(result_);
            if (result_ == RET_SUCCESS) {
                HapBaseInfoParcel parcel;
                parcel.hapBaseInfo.userID = userID_;
                parcel.hapBaseInfo.bundleName = bundleName_;
                parcel.hapBaseInfo.instIndex = instIndex_;
                if (!reply.WriteParcelable(&parcel)) {
                    return ERR_INVALID_DATA;
                }
            }
            ++baseInfoCallCount_;
            return ERR_NONE;
        }
        (void)reply.WriteInt32(ERR_INVALID_DATA);
        return ERR_NONE;
    }

    int32_t result_ = RET_SUCCESS;
    int32_t uid_ = 10001;
    int32_t appUid_ = 20010001;
    uint64_t tokenId_ = 0x12345678;
    int32_t userID_ = 100;
    std::string bundleName_ = "com.example.mock";
    int32_t instIndex_ = 0;
    uint32_t identityCallCount_ = 0;
    uint32_t baseInfoCallCount_ = 0;
};

sptr<GetHapIdentityRemoteObject> InstallGetHapIdentityRemoteObject()
{
    AccessTokenManagerClient::GetInstance().ReleaseProxy();
    sptr<GetHapIdentityRemoteObject> remote = new (std::nothrow) GetHapIdentityRemoteObject();
    if (remote == nullptr) {
        return nullptr;
    }
    sptr<AccessTokenManagerProxy> proxy = new (std::nothrow) AccessTokenManagerProxy(remote);
    if (proxy == nullptr) {
        return nullptr;
    }
    AccessTokenManagerClient::GetInstance().proxy_ = proxy;
    return remote;
}

class IsMigrationDoneRemoteObject final : public IPCObjectStub {
public:
    IsMigrationDoneRemoteObject() : IPCObjectStub(u"IsMigrationDoneRemoteObject") {}

    int OnRemoteRequest(uint32_t code, MessageParcel& data, MessageParcel& reply, MessageOption& option) override
    {
        (void)option;
        (void)data.ReadInterfaceToken();
        if (code == static_cast<uint32_t>(IAccessTokenManagerIpcCode::COMMAND_IS_MIGRATION_DONE)) {
            (void)reply.WriteInt32(result_);
            if (result_ == RET_SUCCESS) {
                (void)reply.WriteInt32(isDone_ ? 1 : 0);
            }
            ++migrationDoneCallCount_;
            return ERR_NONE;
        }
        (void)reply.WriteInt32(ERR_INVALID_DATA);
        return ERR_NONE;
    }

    int32_t result_ = RET_SUCCESS;
    bool isDone_ = false;
    uint32_t migrationDoneCallCount_ = 0;
};

sptr<IsMigrationDoneRemoteObject> InstallIsMigrationDoneRemoteObject()
{
    AccessTokenManagerClient::GetInstance().ReleaseProxy();
    sptr<IsMigrationDoneRemoteObject> remote = new (std::nothrow) IsMigrationDoneRemoteObject();
    if (remote == nullptr) {
        return nullptr;
    }
    sptr<AccessTokenManagerProxy> proxy = new (std::nothrow) AccessTokenManagerProxy(remote);
    if (proxy == nullptr) {
        return nullptr;
    }
    AccessTokenManagerClient::GetInstance().proxy_ = proxy;
    return remote;
}

// Mocks for the reconcile kit chain: GetHapTokenIdentityList replies with the rawdata list
// (or a deliberately unparseable blob), ReconcileHapPathInfoList decodes the IDL list so
// tests can assert the kit -> IDL conversion carried over the wire.
class GetHapTokenIdentityListRemoteObject final : public IPCObjectStub {
public:
    GetHapTokenIdentityListRemoteObject() : IPCObjectStub(u"GetHapTokenIdentityListRemoteObject") {}

    int OnRemoteRequest(uint32_t code, MessageParcel& data, MessageParcel& reply, MessageOption& option) override
    {
        (void)option;
        (void)data.ReadInterfaceToken();
        if (code != static_cast<uint32_t>(IAccessTokenManagerIpcCode::COMMAND_GET_HAP_TOKEN_IDENTITY_LIST)) {
            return ERR_INVALID_DATA;
        }
        ++callCount_;
        (void)reply.WriteInt32(result_);
        if (result_ != RET_SUCCESS) {
            return ERR_NONE;
        }
        if (rawDataInvalid_) {
            // count above the reader cap: the client rawdata parse must fail.
            static const uint8_t invalidPayload[4] = {0xFF, 0xFF, 0xFF, 0xFF};
            (void)reply.WriteUint32(sizeof(invalidPayload));
            (void)reply.WriteRawData(invalidPayload, sizeof(invalidPayload));
            return ERR_NONE;
        }
        HapIdentityListRawdata rawData;
        if (!HapIdentityListRawdataHelper::WriteToRawData(infos_, rawData)) {
            return ERR_INVALID_DATA;
        }
        (void)reply.WriteUint32(rawData.size);
        (void)reply.WriteRawData(rawData.data, rawData.size);
        return ERR_NONE;
    }

    int32_t result_ = RET_SUCCESS;
    bool rawDataInvalid_ = false;
    uint32_t callCount_ = 0;
    std::vector<HapTokenIdentity> infos_;
};

class ReconcileHapPathInfoListRemoteObject final : public IPCObjectStub {
public:
    ReconcileHapPathInfoListRemoteObject() : IPCObjectStub(u"ReconcileHapPathInfoListRemoteObject") {}

    int OnRemoteRequest(uint32_t code, MessageParcel& data, MessageParcel& reply, MessageOption& option) override
    {
        (void)option;
        (void)data.ReadInterfaceToken();
        if (code != static_cast<uint32_t>(IAccessTokenManagerIpcCode::COMMAND_RECONCILE_HAP_PATH_INFO_LIST)) {
            return ERR_INVALID_DATA;
        }
        ++callCount_;
        int32_t count = 0;
        if (!data.ReadInt32(count) || count < 0) {
            return ERR_INVALID_DATA;
        }
        for (int32_t i = 0; i < count; ++i) {
            HapReconcileInfoIdl info;
            if (HapReconcileInfoIdlBlockUnmarshalling(data, info) != ERR_NONE) {
                return ERR_INVALID_DATA;
            }
            received_.emplace_back(info);
        }
        (void)reply.WriteInt32(result_);
        return ERR_NONE;
    }

    int32_t result_ = RET_SUCCESS;
    uint32_t callCount_ = 0;
    std::vector<HapReconcileInfoIdl> received_;
};

sptr<GetHapTokenIdentityListRemoteObject> InstallGetHapTokenIdentityListRemoteObject()
{
    AccessTokenManagerClient::GetInstance().ReleaseProxy();
    sptr<GetHapTokenIdentityListRemoteObject> remote = new (std::nothrow) GetHapTokenIdentityListRemoteObject();
    if (remote == nullptr) {
        return nullptr;
    }
    sptr<AccessTokenManagerProxy> proxy = new (std::nothrow) AccessTokenManagerProxy(remote);
    if (proxy == nullptr) {
        return nullptr;
    }
    AccessTokenManagerClient::GetInstance().proxy_ = proxy;
    return remote;
}

sptr<ReconcileHapPathInfoListRemoteObject> InstallReconcileHapPathInfoListRemoteObject()
{
    AccessTokenManagerClient::GetInstance().ReleaseProxy();
    sptr<ReconcileHapPathInfoListRemoteObject> remote = new (std::nothrow) ReconcileHapPathInfoListRemoteObject();
    if (remote == nullptr) {
        return nullptr;
    }
    sptr<AccessTokenManagerProxy> proxy = new (std::nothrow) AccessTokenManagerProxy(remote);
    if (proxy == nullptr) {
        return nullptr;
    }
    AccessTokenManagerClient::GetInstance().proxy_ = proxy;
    return remote;
}
#endif
}
void AccessTokenMockTest::SetUpTestCase()
{
}

void AccessTokenMockTest::TearDownTestCase()
{
}

void AccessTokenMockTest::SetUp()
{
    ResetMockSpm();
}

void AccessTokenMockTest::TearDown()
{
    AccessTokenManagerClient::GetInstance().ReleaseProxy();
    AccessTokenManagerClient::GetInstance().isSubscribeSA_.store(false);
    std::lock_guard<std::mutex> lock(AccessTokenManagerClient::GetInstance().callbackMutex_);
    AccessTokenManagerClient::GetInstance().callbackMap_.clear();
}

/**
 * @tc.name: ResetDatabaseRecoveryStatus001
 * @tc.desc: ResetDatabaseRecoveryStatus returns service abnormal when the proxy is unavailable.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, ResetDatabaseRecoveryStatus001, TestSize.Level4)
{
    EXPECT_EQ(ERR_SERVICE_ABNORMAL, AccessTokenKit::ResetDatabaseRecoveryStatus());
}

/**
 * @tc.name: ResetDatabaseRecoveryStatus002
 * @tc.desc: ResetDatabaseRecoveryStatus forwards the IPC transaction and service return value.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, ResetDatabaseRecoveryStatus002, TestSize.Level4)
{
    auto remote = InstallResetDatabaseRecoveryStatusRemoteObject();
    ASSERT_NE(nullptr, remote);
    remote->result_ = ERR_PERMISSION_DENIED;

    EXPECT_EQ(ERR_PERMISSION_DENIED, AccessTokenKit::ResetDatabaseRecoveryStatus());
    EXPECT_EQ(1U, remote->callCount_);
}

/**
 * @tc.name: UpdatePreAuthorizationList001
 * @tc.desc: UpdatePreAuthorizationList with proxy is null.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, UpdatePreAuthorizationList001, TestSize.Level4)
{
    AccessTokenManagerClient::GetInstance().ReleaseProxy();
    std::vector<BundlePreAuthorization> preAuthList = {
        {.bundleName = "com.updatepreauth.clienttest",
         .preAuthorizationInfo = {{.permissionName = "ohos.permission.CAMERA", .userCancelable = true}}}
    };
    EXPECT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL,
        AccessTokenKit::UpdatePreAuthorizationList(preAuthList));
}

/**
 * @tc.name: UpdatePreAuthorizationList002
 * @tc.desc: an empty list is serialized, forwarded over ipc and rejected by the service.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, UpdatePreAuthorizationList002, TestSize.Level4)
{
    auto remote = InstallUpdatePreAuthorizationListRemoteObject();
    ASSERT_NE(nullptr, remote);
    remote->result_ = AccessTokenError::ERR_PARAM_INVALID; // the service rejects an empty list
    std::vector<BundlePreAuthorization> preAuthList = {};
    EXPECT_EQ(AccessTokenError::ERR_PARAM_INVALID, AccessTokenKit::UpdatePreAuthorizationList(preAuthList));
    EXPECT_EQ(1U, remote->callCount_); // the empty list is serialized and forwarded
}

/**
 * @tc.name: UpdatePreAuthorizationList003
 * @tc.desc: UpdatePreAuthorizationList rejects a list over 2048 entries before any ipc.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, UpdatePreAuthorizationList003, TestSize.Level4)
{
    auto remote = InstallUpdatePreAuthorizationListRemoteObject();
    ASSERT_NE(nullptr, remote);
    std::vector<BundlePreAuthorization> preAuthList;
    preAuthList.reserve(2049); // 2048: max list size pushed in one call
    for (size_t i = 0; i <= 2048; ++i) {
        preAuthList.push_back({.bundleName = "bundle_" + std::to_string(i),
            .preAuthorizationInfo = {{.permissionName = "ohos.permission.CAMERA", .userCancelable = true}}});
    }
    EXPECT_EQ(AccessTokenError::ERR_PARAM_INVALID, AccessTokenKit::UpdatePreAuthorizationList(preAuthList));
    EXPECT_EQ(0U, remote->callCount_); // the kit count check short-circuits the ipc
}

/**
 * @tc.name: UpdatePreAuthorizationList004
 * @tc.desc: UpdatePreAuthorizationList forwards the serialized payload and service result.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, UpdatePreAuthorizationList004, TestSize.Level4)
{
    auto remote = InstallUpdatePreAuthorizationListRemoteObject();
    ASSERT_NE(nullptr, remote);
    remote->result_ = RET_SUCCESS;
    std::vector<BundlePreAuthorization> preAuthList = {
        {.bundleName = "com.updatepreauth.clienttest",
         .preAuthorizationInfo = {{.permissionName = "ohos.permission.CAMERA", .userCancelable = true},
                                  {.permissionName = "ohos.permission.MICROPHONE", .userCancelable = false}}}
    };

    EXPECT_EQ(RET_SUCCESS, AccessTokenKit::UpdatePreAuthorizationList(preAuthList));
    EXPECT_EQ(1U, remote->callCount_);
    // the whole serialization chain preserves the pushed list
    ASSERT_EQ(1U, remote->receivedList_.size());
    EXPECT_EQ(preAuthList[0].bundleName, remote->receivedList_[0].bundleName);
    ASSERT_EQ(2U, remote->receivedList_[0].preAuthorizationInfo.size());
    EXPECT_EQ(preAuthList[0].preAuthorizationInfo[0].permissionName,
        remote->receivedList_[0].preAuthorizationInfo[0].permissionName);
    EXPECT_EQ(preAuthList[0].preAuthorizationInfo[0].userCancelable,
        remote->receivedList_[0].preAuthorizationInfo[0].userCancelable);
    EXPECT_EQ(preAuthList[0].preAuthorizationInfo[1].userCancelable,
        remote->receivedList_[0].preAuthorizationInfo[1].userCancelable);
}

/**
 * @tc.name: UpdatePreAuthorizationList005
 * @tc.desc: UpdatePreAuthorizationList converts and returns the service error code.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, UpdatePreAuthorizationList005, TestSize.Level4)
{
    auto remote = InstallUpdatePreAuthorizationListRemoteObject();
    ASSERT_NE(nullptr, remote);
    remote->result_ = ERR_PERMISSION_DENIED;
    std::vector<BundlePreAuthorization> preAuthList = {
        {.bundleName = "com.updatepreauth.clienttest",
         .preAuthorizationInfo = {{.permissionName = "ohos.permission.CAMERA", .userCancelable = true}}}
    };

    EXPECT_EQ(ERR_PERMISSION_DENIED, AccessTokenKit::UpdatePreAuthorizationList(preAuthList));
    EXPECT_EQ(1U, remote->callCount_);
}

/**
 * @tc.name: UpdatePreAuthorizationList006
 * @tc.desc: UpdatePreAuthorizationList keeps the service ERR_BUNDLE_NOT_EXIST contract.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, UpdatePreAuthorizationList006, TestSize.Level4)
{
    auto remote = InstallUpdatePreAuthorizationListRemoteObject();
    ASSERT_NE(nullptr, remote);
    remote->result_ = ERR_BUNDLE_NOT_EXIST;
    std::vector<BundlePreAuthorization> preAuthList = {
        {.bundleName = "bundle_not_installed",
         .preAuthorizationInfo = {{.permissionName = "ohos.permission.CAMERA", .userCancelable = true}}}
    };

    EXPECT_EQ(ERR_BUNDLE_NOT_EXIST, AccessTokenKit::UpdatePreAuthorizationList(preAuthList));
    EXPECT_EQ(1U, remote->callCount_);
}

/**
 * @tc.name: UpdatePreAuthorizationList007
 * @tc.desc: UpdatePreAuthorizationList keeps the service ERR_PARAM_INVALID passthrough contract.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, UpdatePreAuthorizationList007, TestSize.Level4)
{
    auto remote = InstallUpdatePreAuthorizationListRemoteObject();
    ASSERT_NE(nullptr, remote);
    remote->result_ = AccessTokenError::ERR_PARAM_INVALID;
    std::vector<BundlePreAuthorization> preAuthList = {
        {.bundleName = "com.updatepreauth.clienttest",
         .preAuthorizationInfo = {{.permissionName = "ohos.permission.CAMERA", .userCancelable = true}}}
    };

    EXPECT_EQ(AccessTokenError::ERR_PARAM_INVALID, AccessTokenKit::UpdatePreAuthorizationList(preAuthList));
    EXPECT_EQ(1U, remote->callCount_);
}

/**
 * @tc.name: InitHapToken001
 * @tc.desc: InitHapToken with proxy is null
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, InitHapToken001, TestSize.Level4)
{
    AccessTokenIDEx tokenIdEx = {0};
    int32_t ret = AccessTokenKit::InitHapToken(g_infoManagerTestInfoParms, g_infoManagerTestPolicyPrams, tokenIdEx);
    ASSERT_EQ(ret, AccessTokenError::ERR_SERVICE_ABNORMAL);
}

/**
 * @tc.name: AllocHapToken001
 * @tc.desc: AllocHapToken with proxy is null
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, AllocHapToken001, TestSize.Level4)
{
    AccessTokenIDEx tokenIdEx = {0};
    tokenIdEx = AccessTokenKit::AllocHapToken(g_infoManagerTestInfoParms, g_infoManagerTestPolicyPrams);
    ASSERT_EQ(INVALID_TOKENID, tokenIdEx.tokenIdExStruct.tokenID);
}

/**
 * @tc.name: AllocLocalTokenID001
 * @tc.desc: AllocLocalTokenID with proxy is null
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, AllocLocalTokenID001, TestSize.Level4)
{
    std::string remoteDevice = "remote device";
    AccessTokenID tokenId = 123; // 123: tokenId
    AccessTokenIDEx idEx = {0};
    idEx.tokenIDEx = AccessTokenKit::AllocLocalTokenID(remoteDevice, tokenId);
    AccessTokenID localTokenId = idEx.tokenIdExStruct.tokenID;
    ASSERT_EQ(INVALID_TOKENID, localTokenId);
}

/**
 * @tc.name: UpdateHapToken001
 * @tc.desc: UpdateHapToken with proxy is null
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, UpdateHapToken001, TestSize.Level4)
{
    AccessTokenIDEx tokenIdEx = {0};
    tokenIdEx.tokenIdExStruct.tokenID = 123;
    UpdateHapInfoParams info;
    info.appIDDesc = "appId desc";
    info.apiVersion = 9;
    info.isSystemApp = false;
    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL,
        AccessTokenKit::UpdateHapToken(tokenIdEx, info, g_infoManagerTestPolicyPrams));
}

/**
 * @tc.name: DeleteToken001
 * @tc.desc: DeleteToken with proxy is null
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, DeleteToken001, TestSize.Level4)
{
    AccessTokenID tokenId = 123;
    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL, AccessTokenKit::DeleteToken(tokenId));
}

/**
 * @tc.name: GetTokenType001
 * @tc.desc: GetTokenType with proxy is null
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, GetTokenType001, TestSize.Level4)
{
    AccessTokenID tokenId = 123; // 123: tokenId
    ASSERT_EQ(TOKEN_INVALID, AccessTokenKit::GetTokenType(tokenId));


    FullTokenID fullTokenId = 123; // 123: tokenId
    ASSERT_EQ(TOKEN_INVALID, AccessTokenKit::GetTokenType(fullTokenId));
}

/**
 * @tc.name: TransferPermissionToOpcode001
 * @tc.desc: TransferPermissionToOpcode returns false when local permission is disabled and proxy is null
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, TransferPermissionToOpcode001, TestSize.Level4)
{
    std::string permissionName = "ohos.permission.ANSWER_CALL";
    uint32_t opCode = 0;
 	 
    ASSERT_TRUE(SetPermissionBriefEnabled(permissionName, false));
    EXPECT_FALSE(AccessTokenKit::IsSupportPermission(permissionName));
    EXPECT_FALSE(AccessTokenKit::TransferPermissionToOpcode(permissionName, opCode));
    EXPECT_TRUE(SetPermissionBriefEnabled(permissionName, true));
}

/**
 * @tc.name: GetPermissionDefinitionExtClient001
 * @tc.desc: GetPermissionDefinitionExt returns ERR_SERVICE_ABNORMAL when proxy is null
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, GetPermissionDefinitionExtClient001, TestSize.Level4)
{
    auto& client = AccessTokenManagerClient::GetInstance();
    client.ReleaseProxy();
    client.proxy_ = nullptr;

    std::vector<uint16_t> permCodeList;
    int32_t ret = client.GetPermissionDefinitionExt(permCodeList);
    EXPECT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL, ret);
    EXPECT_TRUE(permCodeList.empty());
}

/**
 * @tc.name: GetPermissionDefinitionExtClient002
 * @tc.desc: GetPermissionDefinitionExt returns permCodeList from service
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, GetPermissionDefinitionExtClient002, TestSize.Level4)
{
    auto remote = InstallPermissionDefinitionExtRemoteObject();
    ASSERT_NE(nullptr, remote);

    uint32_t opCode = 0;
    ASSERT_TRUE(TransferPermissionToOpcode("ohos.permission.CAMERA", opCode));
    remote->permCodeList_ = {static_cast<uint16_t>(opCode)};

    std::vector<uint16_t> permCodeList;
    int32_t ret = AccessTokenManagerClient::GetInstance().GetPermissionDefinitionExt(permCodeList);
    EXPECT_EQ(RET_SUCCESS, ret);
    ASSERT_EQ(1U, permCodeList.size());
    EXPECT_EQ(static_cast<uint16_t>(opCode), permCodeList[0]);
    EXPECT_EQ(1U, remote->callCount_);

    AccessTokenManagerClient::GetInstance().ReleaseProxy();
}

/**
 * @tc.name: IsSupportedPermissionSync001
 * @tc.desc: IsSupportedPermission syncs ext permission definition once, then reads local cache
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, IsSupportedPermissionSync001, TestSize.Level4)
{
    auto remote = InstallPermissionDefinitionExtRemoteObject();
    ASSERT_NE(nullptr, remote);

    const std::string permissionName = "ohos.permission.GET_ALL_BUNDLE_INFO";
    uint32_t opCode = 0;
    ASSERT_TRUE(TransferPermissionToOpcode(permissionName, opCode));
    ASSERT_TRUE(SetPermissionBriefEnabled(permissionName, false));
    remote->permCodeList_ = {static_cast<uint16_t>(opCode)};

    bool result = false;
    int32_t ret = AccessTokenKit::IsSupportedPermission(permissionName, result);
    EXPECT_EQ(RET_SUCCESS, ret);
    EXPECT_TRUE(result);
    EXPECT_EQ(1U, remote->callCount_);

    result = false;
    ret = AccessTokenKit::IsSupportedPermission(permissionName, result);
    EXPECT_EQ(RET_SUCCESS, ret);
    EXPECT_TRUE(result);
    EXPECT_EQ(1U, remote->callCount_);

    SetPermissionBriefEnabled(permissionName, false);
    AccessTokenManagerClient::GetInstance().ReleaseProxy();
}

/**
 * @tc.name: GetPermissionDefinitionExtClient003
 * @tc.desc: GetPermissionDefinitionExt returns error code when IPC returns error
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, GetPermissionDefinitionExtClient003, TestSize.Level4)
{
    auto remote = InstallPermissionDefinitionExtRemoteObject();
    ASSERT_NE(nullptr, remote);
    remote->errCode_ = AccessTokenError::ERR_PERMISSION_NOT_EXIST;

    std::vector<uint16_t> permCodeList = { 1 }; // 1: any value, should be cleared
    int32_t ret = AccessTokenManagerClient::GetInstance().GetPermissionDefinitionExt(permCodeList);
    EXPECT_EQ(AccessTokenError::ERR_PERMISSION_NOT_EXIST, ret);
    EXPECT_TRUE(permCodeList.empty());
    EXPECT_EQ(1U, remote->callCount_);

    AccessTokenManagerClient::GetInstance().ReleaseProxy();
}

/**
 * @tc.name: IsSupportedPermissionSync002
 * @tc.desc: IsSupportedPermission skips invalid opcode during sync, and does not re-sync once synced
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, IsSupportedPermissionSync002, TestSize.Level4)
{
    auto remote = InstallPermissionDefinitionExtRemoteObject();
    ASSERT_NE(nullptr, remote);

    auto& client = AccessTokenManagerClient::GetInstance();
    client.extPermDefSynced_ = false; // reset sync state so this case syncs independently

    const std::string permissionName = "ohos.permission.GET_ALL_BUNDLE_INFO";
    uint32_t opCode = 0;
    ASSERT_TRUE(TransferPermissionToOpcode(permissionName, opCode));
    ASSERT_TRUE(SetPermissionBriefEnabled(permissionName, false));
    remote->permCodeList_ = { static_cast<uint16_t>(65535) }; // 65535: invalid opcode, skipped during sync

    bool result = true;
    int32_t ret = AccessTokenKit::IsSupportedPermission(permissionName, result);
    EXPECT_EQ(RET_SUCCESS, ret);
    EXPECT_FALSE(result); // invalid opcode is not applied, permission stays unsupported
    EXPECT_EQ(1U, remote->callCount_);

    // already synced: the second query hits the early return without new IPC
    ret = AccessTokenKit::IsSupportedPermission(permissionName, result);
    EXPECT_EQ(RET_SUCCESS, ret);
    EXPECT_FALSE(result);
    EXPECT_EQ(1U, remote->callCount_);

    SetPermissionBriefEnabled(permissionName, false);
    client.ReleaseProxy();
}

/**
 * @tc.name: GetHapTokenID001
 * @tc.desc: GetHapTokenID with proxy is null
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, GetHapTokenID001, TestSize.Level4)
{
    int32_t userID = 0;
    std::string bundleName = "test";
    int32_t instIndex = 0;
    AccessTokenID tokenId = AccessTokenKit::GetHapTokenID(userID, bundleName, instIndex);
    ASSERT_EQ(INVALID_TOKENID, tokenId);
}

/**
 * @tc.name: GetHapTokenID001
 * @tc.desc: GetHapTokenIDEx with proxy is null
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, GetHapTokenIDEx001, TestSize.Level4)
{
    int32_t userID = 0;
    std::string bundleName = "test";
    int32_t instIndex = 0;
    AccessTokenIDEx tokenIdEx = AccessTokenKit::GetHapTokenIDEx(userID, bundleName, instIndex);
    ASSERT_EQ(INVALID_TOKENID, tokenIdEx.tokenIdExStruct.tokenID);
}

/**
 * @tc.name: GetHapTokenInfo001
 * @tc.desc: GetHapTokenInfo with proxy is null
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, GetHapTokenInfo001, TestSize.Level4)
{
    AccessTokenID tokenId = 123;
    HapTokenInfo tokenInfo;
    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL, AccessTokenKit::GetHapTokenInfo(tokenId, tokenInfo));
}

/**
 * @tc.name: GetNativeTokenInfo001
 * @tc.desc: GetNativeTokenInfo with proxy is null
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, GetNativeTokenInfo001, TestSize.Level4)
{
    AccessTokenID tokenId = 805920561; //805920561 is a native tokenId.
    NativeTokenInfo tokenInfo;
    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL, AccessTokenKit::GetNativeTokenInfo(tokenId, tokenInfo));
}

/**
 * @tc.name: GetNativeTokenInfoSpmSuccess001
 * @tc.desc: GetNativeTokenInfo returns native token info from kernel SPM when SPM is supported.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, GetNativeTokenInfoSpmSuccess001, TestSize.Level4)
{
    AccessTokenID tokenId = 805920561; //805920561 is a native tokenId.
    NativeTokenInfo tokenInfo;
    SetMockSpmGetEntryRet(RET_SUCCESS);
    SetMockSpmApl(APL_SYSTEM_CORE);
    SetMockSpmName("mock_spm_native_process");

    ASSERT_EQ(RET_SUCCESS, AccessTokenKit::GetNativeTokenInfo(tokenId, tokenInfo));
    EXPECT_EQ(APL_SYSTEM_CORE, tokenInfo.apl);
    EXPECT_EQ(std::string("mock_spm_native_process"), tokenInfo.processName);
    EXPECT_EQ(1U, GetMockSpmDataNewCallCount());
    EXPECT_EQ(1U, GetMockSpmGetEntryCallCount());
}

/**
 * @tc.name: GetNativeTokenInfoSpmDataNewNull001
 * @tc.desc: GetNativeTokenInfo falls back to IPC when SpmDataNew fails.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, GetNativeTokenInfoSpmDataNewNull001, TestSize.Level4)
{
    AccessTokenID tokenId = 805920561; //805920561 is a native tokenId.
    NativeTokenInfo tokenInfo;
    SetMockSpmDataNewReturnNull(true);

    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL, AccessTokenKit::GetNativeTokenInfo(tokenId, tokenInfo));
    EXPECT_EQ(1U, GetMockSpmDataNewCallCount());
    EXPECT_EQ(0U, GetMockSpmGetEntryCallCount());
}

/**
 * @tc.name: GetNativeTokenInfoSpmGetEntryOtherError001
 * @tc.desc: GetNativeTokenInfo falls back to IPC on non-ENOTSUP error and keeps SPM enabled.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, GetNativeTokenInfoSpmGetEntryOtherError001, TestSize.Level4)
{
    AccessTokenID tokenId = 805920561; //805920561 is a native tokenId.
    NativeTokenInfo tokenInfo;
    SetMockSpmGetEntryRet(-1);

    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL, AccessTokenKit::GetNativeTokenInfo(tokenId, tokenInfo));

    // Non-ENOTSUP error does not disable SPM, so the next call still goes through SPM.
    SetMockSpmGetEntryRet(RET_SUCCESS);
    SetMockSpmApl(APL_SYSTEM_BASIC);
    SetMockSpmName("mock_spm_second");
    ASSERT_EQ(RET_SUCCESS, AccessTokenKit::GetNativeTokenInfo(tokenId, tokenInfo));
    EXPECT_EQ(APL_SYSTEM_BASIC, tokenInfo.apl);
    EXPECT_EQ(std::string("mock_spm_second"), tokenInfo.processName);
    EXPECT_EQ(2U, GetMockSpmGetEntryCallCount());
}

/**
 * @tc.name: GetNativeTokenInfoSpmNotSupport001
 * @tc.desc: GetNativeTokenInfo skips SPM entirely when the kernel does not support SPM.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, GetNativeTokenInfoSpmNotSupport001, TestSize.Level4)
{
    AccessTokenID tokenId = 805920561; //805920561 is a native tokenId.
    NativeTokenInfo tokenInfo;
    SetMockKernelSupportSpm(false);
    SetMockSpmGetEntryRet(RET_SUCCESS);

    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL, AccessTokenKit::GetNativeTokenInfo(tokenId, tokenInfo));
    EXPECT_EQ(0U, GetMockSpmGetEntryCallCount());
    EXPECT_EQ(0U, GetMockSpmDataNewCallCount());
}

/**
 * @tc.name: GetNativeTokenInfoSpmInvalidApl001
 * @tc.desc: GetNativeTokenInfo falls back to IPC when kernel SPM returns an out-of-range apl.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, GetNativeTokenInfoSpmInvalidApl001, TestSize.Level4)
{
    AccessTokenID tokenId = 805920561; //805920561 is a native tokenId.
    NativeTokenInfo tokenInfo;
    SetMockSpmGetEntryRet(RET_SUCCESS);
    SetMockSpmApl(0);

    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL, AccessTokenKit::GetNativeTokenInfo(tokenId, tokenInfo));
    EXPECT_EQ(1U, GetMockSpmGetEntryCallCount());
    EXPECT_EQ(1U, GetMockSpmDataNewCallCount());
}

/**
 * @tc.name: GetNativeTokenInfoSpmAplButt001
 * @tc.desc: GetNativeTokenInfo falls back to IPC when kernel SPM returns an apl at or above APL_ENUM_BUTT.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, GetNativeTokenInfoSpmAplButt001, TestSize.Level4)
{
    AccessTokenID tokenId = 805920561; //805920561 is a native tokenId.
    NativeTokenInfo tokenInfo;
    SetMockSpmGetEntryRet(RET_SUCCESS);
    SetMockSpmApl(APL_ENUM_BUTT); // APL_ENUM_BUTT: invalid upper boundary

    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL, AccessTokenKit::GetNativeTokenInfo(tokenId, tokenInfo));
    EXPECT_EQ(1U, GetMockSpmGetEntryCallCount());
    EXPECT_EQ(1U, GetMockSpmDataNewCallCount());
}

/**
 * @tc.name: GetNativeTokenInfoTokenInvalid001
 * @tc.desc: GetNativeTokenInfo rejects non-native and non-shell tokens locally without SPM or IPC.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, GetNativeTokenInfoTokenInvalid001, TestSize.Level4)
{
    AccessTokenID hapTokenId = 123; // 123: token type bits are 0, a hap tokenId
    NativeTokenInfo tokenInfo;
    ASSERT_EQ(AccessTokenError::ERR_PARAM_INVALID, AccessTokenKit::GetNativeTokenInfo(hapTokenId, tokenInfo));
    ASSERT_EQ(AccessTokenError::ERR_PARAM_INVALID,
        AccessTokenKit::GetNativeTokenInfo(INVALID_TOKENID, tokenInfo));
    EXPECT_EQ(0U, GetMockSpmGetEntryCallCount());
    EXPECT_EQ(0U, GetMockSpmDataNewCallCount());
}

/**
 * @tc.name: GetNativeTokenInfoShellToken001
 * @tc.desc: GetNativeTokenInfo accepts shell tokens and goes through the kernel query path.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, GetNativeTokenInfoShellToken001, TestSize.Level4)
{
    AccessTokenID shellTokenId = 268435457; // 268435457: token type bits are TOKEN_SHELL
    NativeTokenInfo tokenInfo;

    // type check passes for shell tokens, SPM is attempted, GetEntry fails, IPC proxy is null
    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL, AccessTokenKit::GetNativeTokenInfo(shellTokenId, tokenInfo));
    EXPECT_EQ(1U, GetMockSpmDataNewCallCount());
    EXPECT_EQ(1U, GetMockSpmGetEntryCallCount());
}

/**
 * @tc.name: GetNativeTokenInfoIpcProxyNull001
 * @tc.desc: GetNativeTokenInfo returns service abnormal when SPM is skipped and proxy is null.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, GetNativeTokenInfoIpcProxyNull001, TestSize.Level4)
{
    AccessTokenID tokenId = 805920561; //805920561 is a native tokenId.
    NativeTokenInfo tokenInfo;
    SetMockKernelSupportSpm(false);
    SetMockSpmGetEntryRet(RET_SUCCESS);

    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL, AccessTokenKit::GetNativeTokenInfo(tokenId, tokenInfo));
    EXPECT_EQ(0U, GetMockSpmGetEntryCallCount());
}

/**
 * @tc.name: GetNativeTokenInfoIpcProxyError001
 * @tc.desc: GetNativeTokenInfo returns the converted result when the IPC service returns an error.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, GetNativeTokenInfoIpcProxyError001, TestSize.Level4)
{
    AccessTokenID tokenId = 805920561; //805920561 is a native tokenId.
    NativeTokenInfo tokenInfo;
    SetMockKernelSupportSpm(false);
    auto remote = InstallNativeTokenInfoRemoteObject();
    ASSERT_NE(nullptr, remote);
    remote->result_ = AccessTokenError::ERR_PERMISSION_DENIED;

    ASSERT_EQ(AccessTokenError::ERR_PERMISSION_DENIED, AccessTokenKit::GetNativeTokenInfo(tokenId, tokenInfo));
    EXPECT_EQ(1U, remote->callCount_);
    EXPECT_EQ(0U, GetMockSpmGetEntryCallCount());
}

/**
 * @tc.name: GetNativeTokenInfoIpcProxySuccess001
 * @tc.desc: GetNativeTokenInfo returns IPC data when SPM is skipped and the IPC service succeeds.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, GetNativeTokenInfoIpcProxySuccess001, TestSize.Level4)
{
    AccessTokenID tokenId = 805920561; //805920561 is a native tokenId.
    NativeTokenInfo tokenInfo;
    SetMockKernelSupportSpm(false);
    auto remote = InstallNativeTokenInfoRemoteObject();
    ASSERT_NE(nullptr, remote);

    ASSERT_EQ(RET_SUCCESS, AccessTokenKit::GetNativeTokenInfo(tokenId, tokenInfo));
    EXPECT_EQ(APL_SYSTEM_BASIC, tokenInfo.apl);
    EXPECT_EQ(std::string("ipc_mock_native_process"), tokenInfo.processName);
    EXPECT_EQ(1U, remote->callCount_);
    EXPECT_EQ(0U, GetMockSpmGetEntryCallCount());
}

/**
 * @tc.name: VerifyAccessToken001
 * @tc.desc: VerifyAccessToken with proxy is null
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, VerifyAccessToken001, TestSize.Level4)
{
    AccessTokenID tokenId = 123;
    std::string permission = "ohos.permission.CAMERA";
    ASSERT_EQ(PERMISSION_DENIED, AccessTokenKit::VerifyAccessToken(tokenId, permission));
    ASSERT_EQ(PERMISSION_DENIED, AccessTokenKit::VerifyAccessToken(tokenId, permission, true));
}

/**
 * @tc.name: VerifyAccessToken002
 * @tc.desc: VerifyAccessToken with proxy is null
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, VerifyAccessToken002, TestSize.Level4)
{
    AccessTokenID callerTokenID = 123;
    AccessTokenID firstTokenID = 456;
    std::string permission = "ohos.permission.CAMERA";
    ASSERT_EQ(PERMISSION_DENIED, AccessTokenKit::VerifyAccessToken(callerTokenID, firstTokenID, permission));
    ASSERT_EQ(PERMISSION_DENIED, AccessTokenKit::VerifyAccessToken(callerTokenID, firstTokenID, permission, true));
}

/**
 * @tc.name: VerifyAccessTokenWithList001
 * @tc.desc: VerifyAccessTokenWithList with proxy is null
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, VerifyAccessTokenWithList001, TestSize.Level4)
{
    AccessTokenID tokenId = 123;
    std::vector<std::string> permissionList = {"ohos.permission.CAMERA"};
    std::vector<int32_t> permStateList;
    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL,
        AccessTokenKit::VerifyAccessToken(tokenId, permissionList, permStateList, true));

    permStateList.clear();
    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL,
        AccessTokenKit::VerifyAccessToken(tokenId, permissionList, permStateList, true));
}

/**
 * @tc.name: GetPermissionBriefDefOutOfRange001
 * @tc.desc: GetPermissionBriefDef returns zeroed def for out-of-range opcode.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, GetPermissionBriefDefOutOfRange001, TestSize.Level4)
{
    PermissionBriefDef briefDef;
    GetPermissionBriefDef(0xFFFFFFFF, briefDef); // 0xFFFFFFFF: out-of-range opcode, exceeds MAX_PERM_SIZE
    EXPECT_EQ(nullptr, briefDef.permissionName);
    GetPermissionBriefDef(0, briefDef); // 0: valid opcode boundary, first entry in the permission table
    EXPECT_NE(nullptr, briefDef.permissionName);
}

/**
 * @tc.name: GetDefPermissionDisabled001
 * @tc.desc: GetDefPermission local path returns ERR_PERMISSION_NOT_EXIST for a disabled permission.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, GetDefPermissionDisabled001, TestSize.Level4)
{
    std::string permissionName = "ohos.permission.INTERNET";
    PermissionDef permDef;

    // disabled brief only fails the local path (needResource=false)
    ASSERT_TRUE(SetPermissionBriefEnabled(permissionName, false));
    EXPECT_EQ(AccessTokenError::ERR_PERMISSION_NOT_EXIST,
        AccessTokenKit::GetDefPermission(permissionName, permDef, false));

    // the service path bypasses the local brief state: without a proxy it reports
    // ERR_SERVICE_ABNORMAL when needResource is true, explicitly or by default
    EXPECT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL,
        AccessTokenKit::GetDefPermission(permissionName, permDef, true));
    EXPECT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL,
        AccessTokenKit::GetDefPermission(permissionName, permDef));

    ASSERT_TRUE(SetPermissionBriefEnabled(permissionName, true));
    // enabled brief makes the local path succeed again
    EXPECT_EQ(RET_SUCCESS, AccessTokenKit::GetDefPermission(permissionName, permDef, false));
    EXPECT_EQ(permissionName, permDef.permissionName);
}

/**
 * @tc.name: GetDefPermissionParamInvalid001
 * @tc.desc: GetDefPermission rejects malformed permission names on both local and service paths.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, GetDefPermissionParamInvalid001, TestSize.Level4)
{
    PermissionDef permDef;
    // name validation rejects only empty and over-length names, the format itself is not checked
    ASSERT_EQ(AccessTokenError::ERR_PARAM_INVALID, AccessTokenKit::GetDefPermission("", permDef));
    ASSERT_EQ(AccessTokenError::ERR_PARAM_INVALID, AccessTokenKit::GetDefPermission("", permDef, false));
    ASSERT_EQ(AccessTokenError::ERR_PARAM_INVALID, AccessTokenKit::GetDefPermission("", permDef, true));
    std::string overLengthName(257, 'a'); // 257: exceeds the 256 name length limit
    ASSERT_EQ(AccessTokenError::ERR_PARAM_INVALID, AccessTokenKit::GetDefPermission(overLengthName, permDef, false));
    ASSERT_EQ(AccessTokenError::ERR_PARAM_INVALID, AccessTokenKit::GetDefPermission(overLengthName, permDef, true));
}

/**
 * @tc.name: GetDefPermissionNotExistLocal001
 * @tc.desc: GetDefPermission local path returns ERR_PERMISSION_NOT_EXIST for an undefined permission.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, GetDefPermissionNotExistLocal001, TestSize.Level4)
{
    PermissionDef permDef;
    // undefined permission fails on the local path (needResource=false)
    ASSERT_EQ(AccessTokenError::ERR_PERMISSION_NOT_EXIST,
        AccessTokenKit::GetDefPermission("ohos.permission.NOT_EXIST_TEST", permDef, false));
}

/**
 * @tc.name: GetDefPermissionResourceProxyNull001
 * @tc.desc: GetDefPermission service path returns ERR_SERVICE_ABNORMAL when proxy is null.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, GetDefPermissionResourceProxyNull001, TestSize.Level4)
{
    PermissionDef permDef;
    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL,
        AccessTokenKit::GetDefPermission("ohos.permission.CAMERA", permDef, true));
}

/**
 * @tc.name: GetDefPermissionResourceIpc001
 * @tc.desc: GetDefPermission service path forwards to IPC and fills the definition from the reply.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, GetDefPermissionResourceIpc001, TestSize.Level4)
{
    auto remote = InstallDefPermissionRemoteObject();
    ASSERT_NE(nullptr, remote);
    remote->def_.permissionName = "ohos.permission.CAMERA";
    remote->def_.grantMode = USER_GRANT;
    remote->def_.availableLevel = APL_NORMAL;

    PermissionDef permDef;
    ASSERT_EQ(RET_SUCCESS, AccessTokenKit::GetDefPermission("ohos.permission.CAMERA", permDef, true));
    EXPECT_EQ("ohos.permission.CAMERA", permDef.permissionName);
    EXPECT_EQ(USER_GRANT, permDef.grantMode);
    EXPECT_EQ(APL_NORMAL, permDef.availableLevel);
    EXPECT_EQ(1U, remote->callCount_);

    // error results from the service are propagated to the caller
    remote->result_ = AccessTokenError::ERR_PERMISSION_NOT_EXIST;
    ASSERT_EQ(AccessTokenError::ERR_PERMISSION_NOT_EXIST,
        AccessTokenKit::GetDefPermission("ohos.permission.CAMERA", permDef, true));
    EXPECT_EQ(2U, remote->callCount_);

    AccessTokenManagerClient::GetInstance().ReleaseProxy();
}

/**
 * @tc.name: GetDefPermissionDefaultNeedResource001
 * @tc.desc: GetDefPermission defaults needResource to true and forwards to the service.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, GetDefPermissionDefaultNeedResource001, TestSize.Level4)
{
    std::string permissionName = "ohos.permission.INTERNET";
    PermissionDef permDef;
    ASSERT_TRUE(SetPermissionBriefEnabled(permissionName, true));

    auto remote = InstallDefPermissionRemoteObject();
    ASSERT_NE(nullptr, remote);
    remote->def_.permissionName = permissionName;
    remote->def_.grantMode = USER_GRANT;
    remote->def_.availableLevel = APL_NORMAL;

    // the defaulted call forwards to the service: the remote stub records it
    ASSERT_EQ(RET_SUCCESS, AccessTokenKit::GetDefPermission(permissionName, permDef));
    EXPECT_EQ(permissionName, permDef.permissionName);
    EXPECT_EQ(USER_GRANT, permDef.grantMode);
    EXPECT_EQ(APL_NORMAL, permDef.availableLevel);
    EXPECT_EQ(1U, remote->callCount_);

    // needResource=false stays on the local path: the definition comes from the local
    // brief map and the remote stub is not touched again
    ASSERT_EQ(RET_SUCCESS, AccessTokenKit::GetDefPermission(permissionName, permDef, false));
    EXPECT_EQ(permissionName, permDef.permissionName);
    EXPECT_EQ(SYSTEM_GRANT, permDef.grantMode);
    EXPECT_EQ(1U, remote->callCount_);

    AccessTokenManagerClient::GetInstance().ReleaseProxy();
}

/**
 * @tc.name: GetReqPermissions001
 * @tc.desc: GetReqPermissions with proxy is null
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, GetReqPermissions001, TestSize.Level4)
{
    AccessTokenID tokenId = 123;
    std::vector<PermissionStateFull> permList;
    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL, AccessTokenKit::GetReqPermissions(tokenId, permList, false));
}

/**
 * @tc.name: GetReqPermissionsFilterProxyNull001
 * @tc.desc: GetReqPermissions overload with proxy is null.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, GetReqPermissionsFilterProxyNull001, TestSize.Level4)
{
    AccessTokenID tokenId = 123;
    std::vector<PermissionStateFull> permList;
    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL,
        AccessTokenKit::GetReqPermissions(tokenId, permList, PermissionGrantType::ALL));
}

/**
 * @tc.name: GetReqPermissionsBoolOverload001
 * @tc.desc: GetReqPermissions bool overload maps isSystemGrant to SYSTEM_GRANT and NON_SYSTEM_GRANT filters.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, GetReqPermissionsBoolOverload001, TestSize.Level4)
{
    AccessTokenID tokenId = 123; // 123: token type bits are 0, a hap tokenId
    std::vector<PermissionStateFull> permList;
    // both filter values reach the IPC fallback (proxy is null) after the SPM query fails
    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL, AccessTokenKit::GetReqPermissions(tokenId, permList, true));
    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL, AccessTokenKit::GetReqPermissions(tokenId, permList, false));
}

/**
 * @tc.name: GetReqPermissionsFilterInvalidToken001
 * @tc.desc: GetReqPermissions overload with invalid token.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, GetReqPermissionsFilterInvalidToken001, TestSize.Level4)
{
    std::vector<PermissionStateFull> permList;
    ASSERT_EQ(AccessTokenError::ERR_PARAM_INVALID,
        AccessTokenKit::GetReqPermissions(INVALID_TOKENID, permList, PermissionGrantType::ALL));
}

/**
 * @tc.name: GetReqPermissionsNonHap001
 * @tc.desc: GetReqPermissions rejects non-hap token locally without IPC.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, GetReqPermissionsNonHap001, TestSize.Level4)
{
    AccessTokenID tokenId = 805920561; //805920561 is a non-hap tokenId.
    std::vector<PermissionStateFull> permList;
    ASSERT_EQ(AccessTokenError::ERR_TOKENID_NOT_EXIST,
        AccessTokenKit::GetReqPermissions(tokenId, permList, PermissionGrantType::ALL));
    EXPECT_EQ(0U, GetMockSpmGetEntryCallCount());
}

/**
 * @tc.name: GetReqPermissionsSpmDataNewNull001
 * @tc.desc: GetReqPermissions falls back to IPC when SpmDataNew fails on the kernel query path.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, GetReqPermissionsSpmDataNewNull001, TestSize.Level4)
{
    AccessTokenID tokenId = 123; // 123: token type bits are 0, a hap tokenId
    std::vector<PermissionStateFull> permList;
    SetMockSpmDataNewReturnNull(true);

    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL,
        AccessTokenKit::GetReqPermissions(tokenId, permList, PermissionGrantType::ALL));
    EXPECT_EQ(1U, GetMockSpmDataNewCallCount());
    EXPECT_EQ(0U, GetMockSpmGetEntryCallCount());
}

/**
 * @tc.name: GetReqPermissionsSpmGetEntryFailFallback001
 * @tc.desc: GetReqPermissions falls back to IPC when SpmGetEntry fails on the kernel query path.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, GetReqPermissionsSpmGetEntryFailFallback001, TestSize.Level4)
{
    AccessTokenID tokenId = 123; // 123: token type bits are 0, a hap tokenId
    std::vector<PermissionStateFull> permList;
    SetMockSpmGetEntryRet(-1); // -1: non-ENOTSUP error

    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL,
        AccessTokenKit::GetReqPermissions(tokenId, permList, PermissionGrantType::ALL));
    EXPECT_EQ(1U, GetMockSpmDataNewCallCount());
    EXPECT_EQ(1U, GetMockSpmGetEntryCallCount());
}

/**
 * @tc.name: GetReqPermissionsSpmNotSupport001
 * @tc.desc: GetReqPermissions skips the kernel query path entirely when the kernel does not support SPM.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, GetReqPermissionsSpmNotSupport001, TestSize.Level4)
{
    AccessTokenID tokenId = 123; // 123: token type bits are 0, a hap tokenId
    std::vector<PermissionStateFull> permList;
    SetMockKernelSupportSpm(false);
    SetMockSpmGetEntryRet(RET_SUCCESS);

    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL,
        AccessTokenKit::GetReqPermissions(tokenId, permList, PermissionGrantType::ALL));
    EXPECT_EQ(0U, GetMockSpmDataNewCallCount());
    EXPECT_EQ(0U, GetMockSpmGetEntryCallCount());
}

/**
 * @tc.name: GetReqPermissionsKernelQueryFailFallback001
 * @tc.desc: GetReqPermissions falls back to IPC when GetPermissionsFromKernel fails.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, GetReqPermissionsKernelQueryFailFallback001, TestSize.Level4)
{
    AccessTokenID tokenId = 123; // 123: token type bits are 0, a hap tokenId
    std::vector<PermissionStateFull> permList;
    SetMockSpmGetEntryRet(RET_SUCCESS);
    SetMockGetPermissionsFromKernelRet(ACCESS_TOKEN_OPEN_ERROR); // -2: kernel query failure

    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL,
        AccessTokenKit::GetReqPermissions(tokenId, permList, PermissionGrantType::ALL));
    EXPECT_EQ(1U, GetMockSpmDataNewCallCount());
    EXPECT_EQ(1U, GetMockSpmGetEntryCallCount());
}

/**
 * @tc.name: GetReqPermissionsSpmSuccess001
 * @tc.desc: GetReqPermissions builds the request list from the kernel SPM bitmap, skipping opcodes
 *           without a brief definition and reflecting the kernel granted state per permission.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, GetReqPermissionsSpmSuccess001, TestSize.Level4)
{
    uint32_t systemGrantOp = 0;
    uint32_t userGrantOp = 0;
    ASSERT_TRUE(TransferPermissionToOpcode("ohos.permission.INTERNET", systemGrantOp)); // system_grant
    ASSERT_TRUE(TransferPermissionToOpcode("ohos.permission.CAMERA", userGrantOp)); // user_grant
    uint32_t outOfRangeOp = static_cast<uint32_t>(GetDefPermissionsSize()) + 100; // no brief definition entry
    ASSERT_LT(outOfRangeOp, 2048U); // 2048: bitmap capacity, MAX_PERM_BIT_MAP_SIZE * 32

    AccessTokenID tokenId = 123; // 123: token type bits are 0, a hap tokenId
    std::vector<PermissionStateFull> permList;
    SetMockSpmGetEntryRet(RET_SUCCESS);
    SetMockSpmPermOpCodes({systemGrantOp, userGrantOp, outOfRangeOp});
    SetMockKernelGrantedOpCodes({systemGrantOp}); // only INTERNET is granted in the kernel

    ASSERT_EQ(RET_SUCCESS, AccessTokenKit::GetReqPermissions(tokenId, permList, PermissionGrantType::ALL));
    EXPECT_EQ(1U, GetMockSpmDataNewCallCount());
    EXPECT_EQ(1U, GetMockSpmGetEntryCallCount());
    // outOfRangeOp has no brief definition and must be skipped
    ASSERT_EQ(2U, permList.size());

    bool systemGrantFound = false;
    bool userGrantFound = false;
    for (const auto& perm : permList) {
        if (perm.permissionName == "ohos.permission.INTERNET") {
            systemGrantFound = true;
            ASSERT_EQ(1U, perm.grantStatus.size());
            EXPECT_EQ(PERMISSION_GRANTED, perm.grantStatus[0]);
            ASSERT_EQ(1U, perm.grantFlags.size());
            EXPECT_EQ(0U, perm.grantFlags[0]);
        } else if (perm.permissionName == "ohos.permission.CAMERA") {
            userGrantFound = true;
            ASSERT_EQ(1U, perm.grantStatus.size());
            EXPECT_EQ(PERMISSION_DENIED, perm.grantStatus[0]);
        } else {
            FAIL() << "unexpected permission: " << perm.permissionName;
        }
    }
    EXPECT_TRUE(systemGrantFound);
    EXPECT_TRUE(userGrantFound);
}

/**
 * @tc.name: GetReqPermissionsSpmFilter001
 * @tc.desc: GetReqPermissions kernel query path filters permissions by grant mode: SYSTEM_GRANT
 *           keeps only system-grant permissions, NON_SYSTEM_GRANT keeps only user-grant ones.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, GetReqPermissionsSpmFilter001, TestSize.Level4)
{
    uint32_t systemGrantOp = 0;
    uint32_t userGrantOp = 0;
    ASSERT_TRUE(TransferPermissionToOpcode("ohos.permission.INTERNET", systemGrantOp)); // system_grant
    ASSERT_TRUE(TransferPermissionToOpcode("ohos.permission.CAMERA", userGrantOp)); // user_grant

    AccessTokenID tokenId = 123; // 123: token type bits are 0, a hap tokenId
    SetMockSpmGetEntryRet(RET_SUCCESS);
    SetMockSpmPermOpCodes({systemGrantOp, userGrantOp});
    SetMockKernelGrantedOpCodes({systemGrantOp});

    std::vector<PermissionStateFull> permList;
    ASSERT_EQ(RET_SUCCESS, AccessTokenKit::GetReqPermissions(tokenId, permList, PermissionGrantType::SYSTEM_GRANT));
    ASSERT_EQ(1U, permList.size());
    EXPECT_EQ("ohos.permission.INTERNET", permList[0].permissionName);

    permList.clear();
    ASSERT_EQ(RET_SUCCESS, AccessTokenKit::GetReqPermissions(tokenId, permList, PermissionGrantType::NON_SYSTEM_GRANT));
    ASSERT_EQ(1U, permList.size());
    EXPECT_EQ("ohos.permission.CAMERA", permList[0].permissionName);
}

/**
 * @tc.name: GetTokenIDByUserID001
 * @tc.desc: GetTokenIDByUserID with proxy is null
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, GetTokenIDByUserID001, TestSize.Level4)
{
    int32_t userID = 1;
    std::unordered_set<AccessTokenID> tokenIdList;
    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL, AccessTokenKit::GetTokenIDByUserID(userID, tokenIdList));
}

/**
 * @tc.name: GetPermissionFlag001
 * @tc.desc: GetPermissionFlag with proxy is null
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, GetPermissionFlag001, TestSize.Level4)
{
    AccessTokenID tokenId = 123;
    std::string permission = "ohos.permission.CAMERA";
    uint32_t flag;
    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL, AccessTokenKit::GetPermissionFlag(tokenId, permission, flag));
}

/**
 * @tc.name: SetPermissionRequestToggleStatus001
 * @tc.desc: SetPermissionRequestToggleStatus with proxy is null
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, SetPermissionRequestToggleStatus001, TestSize.Level4)
{
    int32_t userID = 0;
    std::string permission = "ohos.permission.CAMERA";
    uint32_t status = PermissionRequestToggleStatus::CLOSED;
    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL, AccessTokenKit::SetPermissionRequestToggleStatus(permission,
        status, userID));
}

/**
 * @tc.name: GetPermissionRequestToggleStatus001
 * @tc.desc: GetPermissionRequestToggleStatus with proxy is null
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, GetPermissionRequestToggleStatus001, TestSize.Level4)
{
    int32_t userID = 0;
    std::string permission = "ohos.permission.CAMERA";
    uint32_t status;
    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL, AccessTokenKit::GetPermissionRequestToggleStatus(permission,
        status, userID));
}

/**
 * @tc.name: GetSelfPermissionStatus001
 * @tc.desc: GetSelfPermissionStatus with proxy is null
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, GetSelfPermissionStatus001, TestSize.Level4)
{
    std::string permission = "ohos.permission.CAMERA";
    PermissionOper status;
    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL, AccessTokenKit::GetSelfPermissionStatus(permission, status));
}

/**
 * @tc.name: GetSelfPermissionsState001
 * @tc.desc: GetSelfPermissionsState with proxy is null
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, GetSelfPermissionsState001, TestSize.Level4)
{
    std::vector<PermissionListState> permList;
    PermissionGrantInfo info;
    ASSERT_EQ(INVALID_OPER, AccessTokenKit::GetSelfPermissionsState(permList, info));
}

/**
 * @tc.name: IsBinPermissionDialogEnabled001
 * @tc.desc: IsBinPermissionDialogEnabled follows the build configuration
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, IsBinPermissionDialogEnabled001, TestSize.Level4)
{
#ifdef ACCESS_TOKEN_BIN_PERMISSION_DIALOG_ENABLE
    EXPECT_TRUE(AccessTokenKit::IsBinPermissionDialogEnabled());
#else
    EXPECT_FALSE(AccessTokenKit::IsBinPermissionDialogEnabled());
#endif
}

/**
 * @tc.name: GetPermissionsStatus001
 * @tc.desc: GetPermissionsStatus with proxy is null
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, GetPermissionsStatus001, TestSize.Level4)
{
    AccessTokenID tokenId = 123;
    std::vector<PermissionListState> permsList;
    PermissionListState perm = {
        .permissionName = "ohos.permission.testPermDef1",
        .state = SETTING_OPER
    };
    permsList.emplace_back(perm);
    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL,
        AccessTokenKit::GetPermissionsStatus(tokenId, permsList));
}

/**
 * @tc.name: GrantPermission001
 * @tc.desc: GrantPermission with proxy is null
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, GrantPermission001, TestSize.Level4)
{
    AccessTokenID tokenId = 123;
    std::string permission = "ohos.permission.CAMERA";
    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL,
        AccessTokenKit::GrantPermission(tokenId, permission, PERMISSION_USER_FIXED));
}

/**
 * @tc.name: RevokePermission001
 * @tc.desc: RevokePermission with proxy is null
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, RevokePermission001, TestSize.Level4)
{
    AccessTokenID tokenId = 123;
    std::string permission = "ohos.permission.CAMERA";
    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL,
        AccessTokenKit::RevokePermission(tokenId, permission, PERMISSION_USER_FIXED));
}

/**
 * @tc.name: ClearUserGrantedPermissionState001
 * @tc.desc: ClearUserGrantedPermissionState with proxy is null
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, ClearUserGrantedPermissionState001, TestSize.Level4)
{
    AccessTokenID tokenId = 123;
    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL, AccessTokenKit::ClearUserGrantedPermissionState(tokenId));
}

/**
 * @tc.name: ClearUserGrantedPermStateByBundle001
 * @tc.desc: ClearUserGrantedPermStateByBundle with invalid bundle name
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, ClearUserGrantedPermStateByBundle001, TestSize.Level4)
{
    ASSERT_EQ(AccessTokenError::ERR_PARAM_INVALID,
        AccessTokenKit::ClearUserGrantedPermStateByBundle(""));
}

/**
 * @tc.name: ClearUserGrantedPermStateByBundle002
 * @tc.desc: ClearUserGrantedPermStateByBundle with proxy is null
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, ClearUserGrantedPermStateByBundle002, TestSize.Level4)
{
    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL,
        AccessTokenKit::ClearUserGrantedPermStateByBundle("com.example.test"));
}

class CbCustomizeTest : public PermStateChangeCallbackCustomize {
public:
    explicit CbCustomizeTest(const PermStateChangeScope &scopeInfo)
        : PermStateChangeCallbackCustomize(scopeInfo)
    {
    }
    ~CbCustomizeTest() {}

    virtual void PermStateChangeCallback(PermStateChangeInfo& result)
    {
    }
};

/**
 * @tc.name: RegisterPermStateChangeCallback001
 * @tc.desc: RegisterPermStateChangeCallback with proxy is null
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, RegisterPermStateChangeCallback001, TestSize.Level4)
{
    PermStateChangeScope scopeInfo;
    scopeInfo.permList = {"ohos.permission.CAMERA"};
    scopeInfo.tokenIDs = {GetSelfTokenID()};
    auto callbackPtr = std::make_shared<CbCustomizeTest>(scopeInfo);
    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL, AccessTokenKit::RegisterPermStateChangeCallback(callbackPtr));
    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL, AccessTokenKit::UnRegisterPermStateChangeCallback(callbackPtr));
}

/**
 * @tc.name: RegisterSelfPermStateChangeCallback001
 * @tc.desc: RegisterSelfPermStateChangeCallback with proxy is null
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, RegisterSelfPermStateChangeCallback001, TestSize.Level4)
{
    PermStateChangeScope scopeInfo;
    scopeInfo.permList = {"ohos.permission.CAMERA"};
    scopeInfo.tokenIDs = {};
    auto callbackPtr = std::make_shared<CbCustomizeTest>(scopeInfo);
    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL, AccessTokenKit::RegisterSelfPermStateChangeCallback(callbackPtr));
    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL, AccessTokenKit::UnRegisterPermStateChangeCallback(callbackPtr));
}

#ifndef ATM_BUILD_VARIANT_USER_ENABLE
/**
 * @tc.name: ReloadNativeTokenInfo001
 * @tc.desc: ReloadNativeTokenInfo with proxy is null
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, ReloadNativeTokenInfo001, TestSize.Level4)
{
    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL, AccessTokenKit::ReloadNativeTokenInfo());
}
#endif

/**
 * @tc.name: GetNativeTokenId001
 * @tc.desc: Verify the GetNativeTokenId abnormal branch return nullptr proxy.
 * @tc.type: FUNC
 * @tc.require: Issue Number
 */
HWTEST_F(AccessTokenMockTest, GetNativeTokenId001, TestSize.Level4)
{
    std::string processName = "hdcd";
    AccessTokenID tokenID = AccessTokenKit::GetNativeTokenId(processName);
    ASSERT_EQ(INVALID_TOKENID, tokenID);
}

#ifdef TOKEN_SYNC_ENABLE
/**
 * @tc.name: GetHapTokenInfoFromRemote001
 * @tc.desc: GetHapTokenInfoFromRemote with proxy is null
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, GetHapTokenInfoFromRemote001, TestSize.Level4)
{
    AccessTokenID tokenId = 123;
    HapTokenInfoForSync hapSync;
    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL, AccessTokenKit::GetHapTokenInfoFromRemote(tokenId, hapSync));
}

/**
 * @tc.name: SetRemoteHapTokenInfo001
 * @tc.desc: SetRemoteHapTokenInfo with proxy is null
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, SetRemoteHapTokenInfo001, TestSize.Level4)
{
    std::string device = "device";
    HapTokenInfoForSync hapSync;
    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL, AccessTokenKit::SetRemoteHapTokenInfo(device, hapSync));
}

/**
 * @tc.name: DeleteRemoteToken001
 * @tc.desc: DeleteRemoteToken with proxy is null
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, DeleteRemoteToken001, TestSize.Level4)
{
    std::string device = "device";
    AccessTokenID tokenId = 123;
    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL, AccessTokenKit::DeleteRemoteToken(device, tokenId));
}

/**
 * @tc.name: GetRemoteNativeTokenID001
 * @tc.desc: GetRemoteNativeTokenID with proxy is null
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, GetRemoteNativeTokenID001, TestSize.Level4)
{
    std::string device = "device";
    AccessTokenID tokenId = 123;
    ASSERT_EQ(INVALID_TOKENID, AccessTokenKit::GetRemoteNativeTokenID(device, tokenId));
}

/**
 * @tc.name: DeleteRemoteDeviceTokens001
 * @tc.desc: DeleteRemoteDeviceTokens with proxy is null
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, DeleteRemoteDeviceTokens001, TestSize.Level4)
{
    std::string device = "device";
    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL, AccessTokenKit::DeleteRemoteDeviceTokens(device));
}

/**
 * @tc.name: RegisterTokenSyncCallback001
 * @tc.desc: RegisterTokenSyncCallback with proxy is null
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, RegisterTokenSyncCallback001, TestSize.Level4)
{
    std::shared_ptr<TokenSyncKitInterface> callback = std::make_shared<TokenSyncCallbackImpl>();
    EXPECT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL, AccessTokenKit::RegisterTokenSyncCallback(callback));
    EXPECT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL, AccessTokenKit::UnRegisterTokenSyncCallback());
}
#endif

/**
 * @tc.name: DumpTokenInfo001
 * @tc.desc: DumpTokenInfo with proxy is null
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, DumpTokenInfo001, TestSize.Level4)
{
    std::string dumpInfo;
    AtmToolsParamInfo info;
    info.tokenId = 123;
    AccessTokenKit::DumpTokenInfo(info, dumpInfo);
    ASSERT_EQ("", dumpInfo);
}

/**
 * @tc.name: SetPermDialogCap001
 * @tc.desc: SetPermDialogCap with proxy is null
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, SetPermDialogCap001, TestSize.Level4)
{
    HapBaseInfo hapBaseInfo;
    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL, AccessTokenKit::SetPermDialogCap(hapBaseInfo, true));
}

/**
 * @tc.name: GetPermissionManagerInfo001
 * @tc.desc: GetPermissionManagerInfo with proxy is null
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, GetPermissionManagerInfo001, TestSize.Level4)
{
    PermissionGrantInfo info;
    AccessTokenKit::GetPermissionManagerInfo(info);
    ASSERT_EQ(true, info.grantBundleName.empty());
}

/**
 * @tc.name: GrantPermissionForSpecifiedTime001
 * @tc.desc: GrantPermissionForSpecifiedTime with proxy is null
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, GrantPermissionForSpecifiedTime001, TestSize.Level4)
{
    AccessTokenID tokenId = 123;
    std::string permission = "permission";
    uint32_t onceTime = 1;
    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL,
        AccessTokenKit::GrantPermissionForSpecifiedTime(tokenId, permission, onceTime));
}

/**
 * @tc.name: RequestAppPermOnSettingTest001
 * @tc.desc: RequestAppPermOnSetting with proxy is null
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, RequestAppPermOnSettingTest001, TestSize.Level4)
{
    AccessTokenID tokenId = 123;
    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL, AccessTokenKit::RequestAppPermOnSetting(tokenId));
}

/**
 * @tc.name: GetKernelPermissions001
 * @tc.desc: GetKernelPermissions with proxy is null
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, GetKernelPermissions001, TestSize.Level4)
{
    AccessTokenID tokenId = 123;
    std::vector<PermissionWithValue> kernelPermList;
    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL, AccessTokenKit::GetKernelPermissions(tokenId, kernelPermList));
}

/**
 * @tc.name: GetPermissionUsedType001
 * @tc.desc: GetPermissionUsedType with proxy is null
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, GetPermissionUsedType001, TestSize.Level4)
{
    std::string permission = "ohos.permission.CAMERA";
    ASSERT_EQ(PermUsedTypeEnum::INVALID_USED_TYPE, AccessTokenKit::GetPermissionUsedType(g_testTokenId, permission));
}

/**
 * @tc.name: GetVersion001
 * @tc.desc: GetVersion with proxy is null
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, GetVersion001, TestSize.Level4)
{
    uint32_t version;
    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL, AccessTokenKit::GetVersion(version));
}

/**
 * @tc.name: GetHapTokenInfoExtension001
 * @tc.desc: GetHapTokenInfoExtension with proxy is null
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, GetHapTokenInfoExtension001, TestSize.Level4)
{
    HapTokenInfoExt hapInfoExt;
    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL,
        AccessTokenKit::GetHapTokenInfoExtension(g_testTokenId, hapInfoExt));
}

#ifdef SUPPORT_MANAGE_USER_POLICY
/**
 * @tc.name: SetUserPolicy001
 * @tc.desc: SetUserPolicy with proxy is null
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, SetUserPolicy001, TestSize.Level4)
{
    UserPermissionPolicy policy = {
        .permissionName = "ohos.permission.INTERNET",
        .userPolicyList = {
            {
                .userId = 101,
                .isRestricted = true
            }
        } // 101: userId
    };
    std::vector<UserPermissionPolicy> policyList;
    policyList.emplace_back(policy);
    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL, AccessTokenKit::SetUserPolicy(policyList));
}

/**
 * @tc.name: ClearUserPolicy001
 * @tc.desc: ClearUserPolicy with proxy is null
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, ClearUserPolicy001, TestSize.Level4)
{
    std::vector<std::string> permissionList;
    permissionList.emplace_back("ohos.permission.INTERNET");
    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL, AccessTokenKit::ClearUserPolicy(permissionList));
}

/**
 * @tc.name: UpdatePolicyWhiteList001
 * @tc.desc: UpdatePolicyWhiteList with proxy is null
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, UpdatePolicyWhiteList001, TestSize.Level4)
{
    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL,
        AccessTokenKit::UpdatePolicyWhiteList(g_testTokenId, "ohos.permission.INTERNET", ADD));
}

/**
 * @tc.name: GetPolicyWhiteList001
 * @tc.desc: GetPolicyWhiteList with proxy is null
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, GetPolicyWhiteList001, TestSize.Level4)
{
    std::vector<AccessTokenID> tokenIdList;
    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL,
        AccessTokenKit::GetPolicyWhiteList("ohos.permission.INTERNET", tokenIdList));
}

#endif

/**
 * @tc.name: GetReqPermissionByName001
 * @tc.desc: GetReqPermissionByName with proxy is null
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, GetReqPermissionByName001, TestSize.Level4)
{
    std::string value;
    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL,
        AccessTokenKit::GetReqPermissionByName(g_testTokenId, "ohos.permission.CAMERA", value));
}

/**
 * @tc.name: InitCliToken001
 * @tc.desc: InitCliToken with proxy is null
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, InitCliToken001, TestSize.Level4)
{
    CliInitInfo info = {
        .hostTokenId = g_testTokenId,
        .challenge = "mock_cli_challenge",
        .cliInfo = {
            .cliName = "camera",
            .subCliName = "capture"
        }
    };
    AccessTokenIDEx tokenIdEx = {0};
    std::vector<PermissionWithValue> kernelPermList;
    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL,
        AccessTokenKit::InitCliToken(info, tokenIdEx, kernelPermList));
    ASSERT_EQ(0, tokenIdEx.tokenIDEx);
    ASSERT_TRUE(kernelPermList.empty());
}

/**
 * @tc.name: DeleteClawToken001
 * @tc.desc: DeleteToolTokenByPid with invalid pid
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, DeleteClawToken001, TestSize.Level4)
{
    ASSERT_EQ(AccessTokenError::ERR_PARAM_INVALID, AccessTokenKit::DeleteToolTokenByPid(-1));
}

/**
 * @tc.name: DeleteClawToken002
 * @tc.desc: DeleteToolTokenByPid with proxy is null
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, DeleteClawToken002, TestSize.Level4)
{
    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL, AccessTokenKit::DeleteToolTokenByPid(123));
}

#ifdef SECURITY_COMPONENT_ENHANCE_ENABLE
/**
 * @tc.name: RegisterSecCompEnhance001
 * @tc.desc: RegisterSecCompEnhance with proxy is null
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, RegisterSecCompEnhance001, TestSize.Level4)
{
    SecCompEnhanceData data;
    data.callback = nullptr;
    data.challenge = 0;
    data.seqNum = 0;
    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL, AccessTokenKit::RegisterSecCompEnhance(data));
}

/**
 * @tc.name: UpdateSecCompEnhance001
 * @tc.desc: UpdateSecCompEnhance with proxy is null
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, UpdateSecCompEnhance001, TestSize.Level4)
{
    std::string value;
    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL, AccessTokenKit::UpdateSecCompEnhance(getpid(), 1));
}

/**
 * @tc.name: GetSecCompEnhance001
 * @tc.desc: GetSecCompEnhance with proxy is null
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, GetSecCompEnhance001, TestSize.Level4)
{
    SecCompEnhanceData data;
    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL, AccessTokenKit::GetSecCompEnhance(getpid(), 0, data));
}

/**
 * @tc.name: StoreSecCompEnhanceKey001
 * @tc.desc: StoreSecCompEnhanceKey with proxy is null
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, StoreSecCompEnhanceKey001, TestSize.Level4)
{
    SecCompEnhanceKey enhanceKey;
    ASSERT_EQ(AccessTokenError::ERR_PARAM_INVALID, AccessTokenKit::StoreSecCompEnhanceKey(enhanceKey));
    enhanceKey.key.size = 1;
    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL, AccessTokenKit::StoreSecCompEnhanceKey(enhanceKey));
}

/**
 * @tc.name: GetSecCompEnhanceKey001
 * @tc.desc: GetSecCompEnhanceKey with proxy is null
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, GetSecCompEnhanceKey001, TestSize.Level4)
{
    SecCompEnhanceKey enhanceKey;
    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL, AccessTokenKit::GetSecCompEnhanceKey(enhanceKey));
}

/**
 * @tc.name: StoreSecCompEnhanceKey002
 * @tc.desc: StoreSecCompEnhanceKey validates key size and converts a valid key before IPC.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, StoreSecCompEnhanceKey002, TestSize.Level4)
{
    auto remote = InstallSecCompEnhanceKeyRemoteObject();
    ASSERT_NE(nullptr, remote);

    EXPECT_EQ(AccessTokenError::ERR_PARAM_INVALID,
        AccessTokenManagerClient::GetInstance().StoreSecCompEnhanceKey(CreateEnhanceKey(1, 0, 0x11)));
    EXPECT_EQ(AccessTokenError::ERR_PARAM_INVALID,
        AccessTokenManagerClient::GetInstance().StoreSecCompEnhanceKey(
            CreateEnhanceKey(1, MAX_HMAC_SIZE + 1, 0x22)));
    EXPECT_EQ(0u, remote->storeCallCount_);

    SecCompEnhanceKey input = CreateEnhanceKey(3, MAX_HMAC_SIZE, 0x33);
    EXPECT_EQ(RET_SUCCESS, AccessTokenManagerClient::GetInstance().StoreSecCompEnhanceKey(input));
    EXPECT_EQ(1u, remote->storeCallCount_);
    EXPECT_EQ(input.epoch, remote->storedKey_.epoch);
    EXPECT_EQ(input.key.size, remote->storedKey_.key.size());
    EXPECT_EQ(0, memcmp(input.key.data, remote->storedKey_.key.data(), input.key.size));
}

/**
 * @tc.name: GetSecCompEnhanceKey002
 * @tc.desc: GetSecCompEnhanceKey handles remote errors and validates converted IDL key size.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, GetSecCompEnhanceKey002, TestSize.Level4)
{
    auto remote = InstallSecCompEnhanceKeyRemoteObject();
    ASSERT_NE(nullptr, remote);

    SecCompEnhanceKey output = CreateEnhanceKey(1, 1, 0x11);
    remote->getResult_ = AccessTokenError::ERR_RESOURCE_IS_NOT_READY;
    EXPECT_EQ(AccessTokenError::ERR_RESOURCE_IS_NOT_READY,
        AccessTokenManagerClient::GetInstance().GetSecCompEnhanceKey(output));
    EXPECT_EQ(1u, remote->getCallCount_);

    remote->getResult_ = RET_SUCCESS;
    remote->outputKey_ = CreateEnhanceKeyIdl(2, 0, 0x22);
    EXPECT_EQ(AccessTokenError::ERR_PARAM_INVALID,
        AccessTokenManagerClient::GetInstance().GetSecCompEnhanceKey(output));
    EXPECT_EQ(0u, output.epoch);
    EXPECT_EQ(0u, output.key.size);

    remote->outputKey_ = CreateEnhanceKeyIdl(3, MAX_HMAC_SIZE + 1, 0x33);
    EXPECT_EQ(AccessTokenError::ERR_PARAM_INVALID,
        AccessTokenManagerClient::GetInstance().GetSecCompEnhanceKey(output));

    remote->outputKey_ = CreateEnhanceKeyIdl(4, MAX_HMAC_SIZE, 0x44);
    EXPECT_EQ(RET_SUCCESS, AccessTokenManagerClient::GetInstance().GetSecCompEnhanceKey(output));
    EXPECT_EQ(remote->outputKey_.epoch, output.epoch);
    EXPECT_EQ(remote->outputKey_.key.size(), output.key.size);
    EXPECT_EQ(0, memcmp(remote->outputKey_.key.data(), output.key.data, output.key.size));
}

/**
 * @tc.name: PrepareSecCompEnhance001
 * @tc.desc: PrepareSecCompEnhance with proxy is null
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, PrepareSecCompEnhance001, TestSize.Level4)
{
    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL, AccessTokenKit::PrepareSecCompEnhance());
}

/**
 * @tc.name: RestoreSecCompEnhance001
 * @tc.desc: RestoreSecCompEnhance with proxy is null
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, RestoreSecCompEnhance001, TestSize.Level4)
{
    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL, AccessTokenKit::RestoreSecCompEnhance());
}

/**
 * @tc.name: PrepareAndRestoreSecCompEnhance002
 * @tc.desc: Prepare/RestoreSecCompEnhance reach the remote stub and convert remote errors.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, PrepareAndRestoreSecCompEnhance002, TestSize.Level4)
{
    auto remote = InstallSecCompEnhanceKeyRemoteObject();
    ASSERT_NE(nullptr, remote);

    EXPECT_EQ(RET_SUCCESS, AccessTokenManagerClient::GetInstance().PrepareSecCompEnhance());
    EXPECT_EQ(1u, remote->prepareCallCount_);

    EXPECT_EQ(RET_SUCCESS, AccessTokenManagerClient::GetInstance().RestoreSecCompEnhance());
    EXPECT_EQ(1u, remote->restoreCallCount_);

    remote->prepareResult_ = AccessTokenError::ERR_PERMISSION_DENIED;
    EXPECT_EQ(AccessTokenError::ERR_PERMISSION_DENIED,
        AccessTokenManagerClient::GetInstance().PrepareSecCompEnhance());
    EXPECT_EQ(2u, remote->prepareCallCount_);
}

#ifdef ACCESSTOKEN_MANAGER_CLIENT_TEST_ENABLE
/**
 * @tc.name: SecCompEnhanceKeyConvert001
 * @tc.desc: Validate client enhance key helper branches.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, SecCompEnhanceKeyConvert001, TestSize.Level4)
{
    EXPECT_FALSE(TestClientIsEnhanceKeySizeValid(0));
    EXPECT_FALSE(TestClientIsEnhanceKeySizeValid(MAX_HMAC_SIZE + 1));
    EXPECT_TRUE(TestClientIsEnhanceKeySizeValid(1));
    EXPECT_TRUE(TestClientIsEnhanceKeySizeValid(MAX_HMAC_SIZE));

    SecCompEnhanceKey input = CreateEnhanceKey(5, 4, 0x55);
    SecCompEnhanceKeyIdl inputIdl = TestClientConvertSecCompEnhanceKeyToIdl(input);
    EXPECT_EQ(input.epoch, inputIdl.epoch);
    EXPECT_EQ(input.key.size, inputIdl.key.size());
    EXPECT_EQ(0, memcmp(input.key.data, inputIdl.key.data(), input.key.size));

    SecCompEnhanceKey invalidInput = CreateEnhanceKey(6, MAX_HMAC_SIZE + 1, 0x66);
    SecCompEnhanceKeyIdl invalidInputIdl = TestClientConvertSecCompEnhanceKeyToIdl(invalidInput);
    EXPECT_EQ(invalidInput.epoch, invalidInputIdl.epoch);
    EXPECT_TRUE(invalidInputIdl.key.empty());

    SecCompEnhanceKey cleared = CreateEnhanceKey(7, MAX_HMAC_SIZE, 0x77);
    TestClientClearSecCompEnhanceKey(cleared);
    SecCompEnhanceKey zeroKey = CreateEnhanceKey(0, MAX_HMAC_SIZE, 0);
    EXPECT_EQ(0u, cleared.epoch);
    EXPECT_EQ(0u, cleared.key.size);
    EXPECT_EQ(0, memcmp(cleared.key.data, zeroKey.key.data, MAX_HMAC_SIZE));

    SecCompEnhanceKey output = CreateEnhanceKey(8, MAX_HMAC_SIZE, 0x88);
    EXPECT_FALSE(TestClientConvertSecCompEnhanceKeyFromIdl(CreateEnhanceKeyIdl(9, 0, 0x99), output));
    EXPECT_EQ(0u, output.epoch);
    EXPECT_EQ(0u, output.key.size);

    output = CreateEnhanceKey(10, MAX_HMAC_SIZE, 0xAA);
    EXPECT_FALSE(TestClientConvertSecCompEnhanceKeyFromIdl(
        CreateEnhanceKeyIdl(11, MAX_HMAC_SIZE + 1, 0xBB), output));
    EXPECT_EQ(0u, output.epoch);
    EXPECT_EQ(0u, output.key.size);

    SecCompEnhanceKeyIdl validInputIdl = CreateEnhanceKeyIdl(12, MAX_HMAC_SIZE, 0xCC);
    EXPECT_TRUE(TestClientConvertSecCompEnhanceKeyFromIdl(validInputIdl, output));
    EXPECT_EQ(validInputIdl.epoch, output.epoch);
    EXPECT_EQ(validInputIdl.key.size(), output.key.size);
    EXPECT_EQ(0, memcmp(validInputIdl.key.data(), output.key.data, output.key.size));
}
#endif
#endif

/**
 * @tc.name: SetPermissionStatusWithPolicy001
 * @tc.desc: SetPermissionStatusWithPolicy with proxy is null
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, SetPermissionStatusWithPolicy001, TestSize.Level4)
{
    std::vector<std::string> permList = {"ohos.permission.CAMERA"};
    int32_t ret = RET_SUCCESS;
    ret = AccessTokenKit::SetPermissionStatusWithPolicy(
        g_testTokenId, permList, PERMISSION_GRANTED, PERMISSION_FIXED_BY_ADMIN_POLICY);
    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL, ret);
}

/**
 * @tc.name: QueryPermissionInfosByPerm001
 * @tc.desc: QueryStatusByPermission by permission list with valid parameters and proxy is null
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, QueryPermissionInfosByPerm001, TestSize.Level4)
{
    std::vector<std::string> permissionList = {"ohos.permission.CAMERA"};
    std::vector<PermissionStatus> permissionInfoList;

    int32_t ret = AccessTokenKit::QueryStatusByPermission(permissionList, permissionInfoList);
    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL, ret);
    ASSERT_TRUE(permissionInfoList.empty());
}

/**
 * @tc.name: QueryPermissionInfosByToken001
 * @tc.desc: QueryStatusByTokenID by TokenID list with valid parameters and proxy is null
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, QueryPermissionInfosByToken001, TestSize.Level4)
{
    std::vector<AccessTokenID> tokenIDList = {g_testTokenId};
    std::vector<PermissionStatus> permissionInfoList;

    int32_t ret = AccessTokenKit::QueryStatusByTokenID(tokenIDList, permissionInfoList);
    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL, ret);
    ASSERT_TRUE(permissionInfoList.empty());
}

AccessTokenID BuildFakeCliToolTokenId()
{
    AccessTokenIDInner innerId = {0};
    innerId.version = DEFAULT_TOKEN_VERSION;
    innerId.type = TOKEN_SHELL;
    innerId.toolFlag = 1;
    innerId.tokenUniqueID = 1;
    return *reinterpret_cast<AccessTokenID*>(&innerId);
}

/**
 * @tc.name: GetHostTokenIdClient001
 * @tc.desc: GetHostTokenId with proxy is null
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, GetHostTokenIdClient001, TestSize.Level4)
{
    AccessTokenID hostTokenId = INVALID_TOKENID;
    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL,
        AccessTokenKit::GetHostTokenId(BuildFakeCliToolTokenId(), hostTokenId));
}

/**
 * @tc.name: AtmSystemAbilityStatusChangeListener001
 * @tc.desc: Listener invokes the callback on OnAddSystemAbility and ignores OnRemoveSystemAbility.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, AtmSystemAbilityStatusChangeListener001, TestSize.Level4)
{
    int32_t addCount = 0;
    int32_t lastSaId = 0;
    std::string lastDeviceId;
    SubscribeSACallbackFunc callback = [&addCount, &lastSaId, &lastDeviceId](
        int32_t saId, const std::string& deviceId) {
        ++addCount;
        lastSaId = saId;
        lastDeviceId = deviceId;
    };
    sptr<AtmSystemAbilityStatusChangeListener> listener =
        new (std::nothrow) AtmSystemAbilityStatusChangeListener(callback);
    ASSERT_NE(nullptr, listener);
    listener->OnAddSystemAbility(TEST_AT_SA_ID, "device");
    EXPECT_EQ(1, addCount);
    EXPECT_EQ(TEST_AT_SA_ID, lastSaId);
    EXPECT_EQ("device", lastDeviceId);
    listener->OnRemoveSystemAbility(TEST_AT_SA_ID, "device");
    EXPECT_EQ(1, addCount);
}

/**
 * @tc.name: AtmSystemAbilityStatusChangeListener002
 * @tc.desc: Listener with null callback does not crash.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, AtmSystemAbilityStatusChangeListener002, TestSize.Level4)
{
    sptr<AtmSystemAbilityStatusChangeListener> listener =
        new (std::nothrow) AtmSystemAbilityStatusChangeListener(nullptr);
    ASSERT_NE(nullptr, listener);
    listener->OnAddSystemAbility(TEST_AT_SA_ID, "device");
    listener->OnRemoveSystemAbility(TEST_AT_SA_ID, "device");
}

/**
 * @tc.name: OnRemoteDiedHandle001
 * @tc.desc: OnRemoteDiedHandle releases the proxy and subscribes the SA only once.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, OnRemoteDiedHandle001, TestSize.Level4)
{
    auto remote = InstallPermStateChangeCallbackRemoteObject();
    ASSERT_NE(nullptr, remote);
    sptr<MockSystemAbilityManager> sam = new (std::nothrow) MockSystemAbilityManager();
    ASSERT_NE(nullptr, sam);
    sam->subscribeResult_ = ERR_OK;
    SetMockSystemAbilityManager(sam);

    auto& client = AccessTokenManagerClient::GetInstance();
    client.isSubscribeSA_.store(false);
    client.OnRemoteDiedHandle();
    EXPECT_TRUE(client.isSubscribeSA_.load());
    EXPECT_EQ(nullptr, client.proxy_);
    EXPECT_EQ(TEST_AT_SA_ID, sam->subscribedSaId_);

    client.OnRemoteDiedHandle();
    EXPECT_TRUE(client.isSubscribeSA_.load());
    EXPECT_EQ(1, sam->subscribeCount_);

    SetMockSystemAbilityManager(nullptr);
}

/**
 * @tc.name: ReregisterPermStateChangeCallback002
 * @tc.desc: Reregister with empty callback map performs no IPC.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, ReregisterPermStateChangeCallback002, TestSize.Level4)
{
    auto remote = InstallPermStateChangeCallbackRemoteObject();
    ASSERT_NE(nullptr, remote);
    auto& client = AccessTokenManagerClient::GetInstance();
    client.callbackMap_.clear();
    client.ReregisterPermStateChangeCallback();
    EXPECT_EQ(0U, remote->registerCount_);
    EXPECT_EQ(0U, remote->registerSelfCount_);
}

/**
 * @tc.name: ReregisterPermStateChangeCallback003
 * @tc.desc: Reregister re-registers SYSTEM and SELF callbacks with their original scopes.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, ReregisterPermStateChangeCallback003, TestSize.Level4)
{
    auto remote = InstallPermStateChangeCallbackRemoteObject();
    ASSERT_NE(nullptr, remote);
    auto& client = AccessTokenManagerClient::GetInstance();
    client.callbackMap_.clear();

    PermStateChangeScope systemScope;
    systemScope.permList = {"ohos.permission.CAMERA", "ohos.permission.MICROPHONE"};
    systemScope.tokenIDs = {100, 200};  // 100, 200: tokenId
    auto systemCb = std::make_shared<CbCustomizeTest>(systemScope);
    sptr<PermissionStateChangeCallback> systemCallback =
        new (std::nothrow) PermissionStateChangeCallback(systemCb);
    ASSERT_NE(nullptr, systemCallback);
    client.callbackMap_[systemCb] = { systemCallback, SYSTEM_REGISTER_TYPE };

    PermStateChangeScope selfScope;
    selfScope.permList = {"ohos.permission.LOCATION"};
    selfScope.tokenIDs = {GetSelfTokenID()};
    auto selfCb = std::make_shared<CbCustomizeTest>(selfScope);
    sptr<PermissionStateChangeCallback> selfCallback =
        new (std::nothrow) PermissionStateChangeCallback(selfCb);
    ASSERT_NE(nullptr, selfCallback);
    client.callbackMap_[selfCb] = { selfCallback, SELF_REGISTER_TYPE };

    client.ReregisterPermStateChangeCallback();

    EXPECT_EQ(1U, remote->registerCount_);
    EXPECT_EQ(1U, remote->registerSelfCount_);
    EXPECT_EQ(systemScope.permList, remote->registerPerms_);
    EXPECT_EQ(systemScope.tokenIDs, remote->registerTokens_);
    EXPECT_EQ(selfScope.permList, remote->selfPerms_);
    EXPECT_EQ(selfScope.tokenIDs, remote->selfTokens_);
}

/**
 * @tc.name: ReregisterPermStateChangeCallback004
 * @tc.desc: Reregister skips null callback entries.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, ReregisterPermStateChangeCallback004, TestSize.Level4)
{
    auto remote = InstallPermStateChangeCallbackRemoteObject();
    ASSERT_NE(nullptr, remote);
    auto& client = AccessTokenManagerClient::GetInstance();
    client.callbackMap_.clear();

    PermStateChangeScope scopeInfo;
    scopeInfo.permList = {"ohos.permission.CAMERA"};
    scopeInfo.tokenIDs = {100};  // 100: tokenId
    auto validCb = std::make_shared<CbCustomizeTest>(scopeInfo);
    sptr<PermissionStateChangeCallback> validCallback =
        new (std::nothrow) PermissionStateChangeCallback(validCb);
    ASSERT_NE(nullptr, validCallback);
    client.callbackMap_[validCb] = { validCallback, SYSTEM_REGISTER_TYPE };
    client.callbackMap_[std::make_shared<CbCustomizeTest>(scopeInfo)] = { nullptr, SYSTEM_REGISTER_TYPE };

    client.ReregisterPermStateChangeCallback();

    EXPECT_EQ(1U, remote->registerCount_);
    EXPECT_EQ(0U, remote->registerSelfCount_);
}

/**
 * @tc.name: OnAddAccessTokenSa001
 * @tc.desc: OnAddAccessTokenSa re-registers all callbacks when the SA comes back.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, OnAddAccessTokenSa001, TestSize.Level4)
{
    auto remote = InstallPermStateChangeCallbackRemoteObject();
    ASSERT_NE(nullptr, remote);
    auto& client = AccessTokenManagerClient::GetInstance();
    client.callbackMap_.clear();

    PermStateChangeScope scopeInfo;
    scopeInfo.permList = {"ohos.permission.CAMERA"};
    scopeInfo.tokenIDs = {100};  // 100: tokenId
    auto callbackPtr = std::make_shared<CbCustomizeTest>(scopeInfo);
    sptr<PermissionStateChangeCallback> callback =
        new (std::nothrow) PermissionStateChangeCallback(callbackPtr);
    ASSERT_NE(nullptr, callback);
    client.callbackMap_[callbackPtr] = { callback, SYSTEM_REGISTER_TYPE };

    client.OnAddAccessTokenSa();
    EXPECT_EQ(1U, remote->registerCount_);
    EXPECT_EQ(0U, remote->registerSelfCount_);
}

/**
 * @tc.name: RegisterPermStateChangeCallback002
 * @tc.desc: SYSTEM registration stores callback and type in callbackMap_ and forwards IPC.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, RegisterPermStateChangeCallback002, TestSize.Level4)
{
    auto remote = InstallPermStateChangeCallbackRemoteObject();
    ASSERT_NE(nullptr, remote);
    auto& client = AccessTokenManagerClient::GetInstance();
    client.callbackMap_.clear();

    PermStateChangeScope scopeInfo;
    scopeInfo.permList = {"ohos.permission.CAMERA"};
    scopeInfo.tokenIDs = {100, 200};  // 100, 200: tokenId
    auto callbackPtr = std::make_shared<CbCustomizeTest>(scopeInfo);
    EXPECT_EQ(RET_SUCCESS, AccessTokenKit::RegisterPermStateChangeCallback(callbackPtr));
    EXPECT_EQ(1U, remote->registerCount_);
    EXPECT_EQ(0U, remote->registerSelfCount_);

    auto it = client.callbackMap_.find(callbackPtr);
    ASSERT_NE(client.callbackMap_.end(), it);
    EXPECT_EQ(SYSTEM_REGISTER_TYPE, it->second.type);
    EXPECT_NE(nullptr, it->second.callback);
    EXPECT_EQ(scopeInfo.permList, remote->registerPerms_);
    EXPECT_EQ(scopeInfo.tokenIDs, remote->registerTokens_);

    EXPECT_EQ(RET_SUCCESS, AccessTokenKit::UnRegisterPermStateChangeCallback(callbackPtr));
    EXPECT_EQ(client.callbackMap_.end(), client.callbackMap_.find(callbackPtr));
    EXPECT_EQ(1U, remote->unregisterCount_);
}

/**
 * @tc.name: RegisterPermStateChangeCallback003
 * @tc.desc: Register failure removes the entry from callbackMap_.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, RegisterPermStateChangeCallback003, TestSize.Level4)
{
    auto remote = InstallPermStateChangeCallbackRemoteObject();
    ASSERT_NE(nullptr, remote);
    remote->registerResult_ = ERR_PERMISSION_DENIED;
    auto& client = AccessTokenManagerClient::GetInstance();
    client.callbackMap_.clear();

    PermStateChangeScope scopeInfo;
    scopeInfo.permList = {"ohos.permission.CAMERA"};
    scopeInfo.tokenIDs = {100};  // 100: tokenId
    auto callbackPtr = std::make_shared<CbCustomizeTest>(scopeInfo);
    EXPECT_NE(RET_SUCCESS, AccessTokenKit::RegisterPermStateChangeCallback(callbackPtr));
    EXPECT_EQ(client.callbackMap_.end(), client.callbackMap_.find(callbackPtr));
}

/**
 * @tc.name: RegisterSelfPermStateChangeCallback002
 * @tc.desc: SELF registration stores callback and type in callbackMap_ and forwards IPC.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, RegisterSelfPermStateChangeCallback002, TestSize.Level4)
{
    auto remote = InstallPermStateChangeCallbackRemoteObject();
    ASSERT_NE(nullptr, remote);
    auto& client = AccessTokenManagerClient::GetInstance();
    client.callbackMap_.clear();

    PermStateChangeScope scopeInfo;
    scopeInfo.permList = {"ohos.permission.LOCATION"};
    scopeInfo.tokenIDs = {GetSelfTokenID()};
    auto callbackPtr = std::make_shared<CbCustomizeTest>(scopeInfo);
    EXPECT_EQ(RET_SUCCESS, AccessTokenKit::RegisterSelfPermStateChangeCallback(callbackPtr));
    EXPECT_EQ(0U, remote->registerCount_);
    EXPECT_EQ(1U, remote->registerSelfCount_);

    auto it = client.callbackMap_.find(callbackPtr);
    ASSERT_NE(client.callbackMap_.end(), it);
    EXPECT_EQ(SELF_REGISTER_TYPE, it->second.type);
    EXPECT_NE(nullptr, it->second.callback);
    EXPECT_EQ(scopeInfo.permList, remote->selfPerms_);
    EXPECT_EQ(scopeInfo.tokenIDs, remote->selfTokens_);

    EXPECT_EQ(RET_SUCCESS, AccessTokenKit::UnRegisterSelfPermStateChangeCallback(callbackPtr));
    EXPECT_EQ(client.callbackMap_.end(), client.callbackMap_.find(callbackPtr));
    EXPECT_EQ(1U, remote->unregisterSelfCount_);
}

/**
 * @tc.name: AtmSaAddCallback001
 * @tc.desc: AtmSaAddCallback triggers re-registration only for the access token SA id.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, AtmSaAddCallback001, TestSize.Level4)
{
    auto remote = InstallPermStateChangeCallbackRemoteObject();
    ASSERT_NE(nullptr, remote);
    auto& client = AccessTokenManagerClient::GetInstance();
    client.callbackMap_.clear();

    PermStateChangeScope scopeInfo;
    scopeInfo.permList = {"ohos.permission.CAMERA"};
    scopeInfo.tokenIDs = {100};  // 100: tokenId
    auto callbackPtr = std::make_shared<CbCustomizeTest>(scopeInfo);
    sptr<PermissionStateChangeCallback> callback =
        new (std::nothrow) PermissionStateChangeCallback(callbackPtr);
    ASSERT_NE(nullptr, callback);
    client.callbackMap_[callbackPtr] = { callback, SYSTEM_REGISTER_TYPE };

    auto saAddCallback = AtmSaAddCallback();
    // non-matching system ability id must not trigger re-registration
    saAddCallback(TEST_AT_SA_ID + 1, "device");
    EXPECT_EQ(0U, remote->registerCount_);
    EXPECT_EQ(0U, remote->registerSelfCount_);
    // matching system ability id triggers re-registration
    saAddCallback(TEST_AT_SA_ID, "device");
    EXPECT_EQ(1U, remote->registerCount_);
    EXPECT_EQ(0U, remote->registerSelfCount_);
}

/**
 * @tc.name: SubscribeSystemAbility001
 * @tc.desc: SubscribeSystemAbility returns false when GetSystemAbilityManager returns null.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, SubscribeSystemAbility001, TestSize.Level4)
{
    SetMockSystemAbilityManager(nullptr);
    auto& client = AccessTokenManagerClient::GetInstance();
    EXPECT_FALSE(client.SubscribeSystemAbility([](int32_t, const std::string&) {}));
}

/**
 * @tc.name: SubscribeSystemAbility002
 * @tc.desc: SubscribeSystemAbility failure (ret != ERR_OK) does not capture the listener.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, SubscribeSystemAbility002, TestSize.Level4)
{
    sptr<MockSystemAbilityManager> sam = new (std::nothrow) MockSystemAbilityManager();
    ASSERT_NE(nullptr, sam);
    sam->subscribeResult_ = AccessTokenError::ERR_SERVICE_ABNORMAL;
    SetMockSystemAbilityManager(sam);

    auto& client = AccessTokenManagerClient::GetInstance();
    EXPECT_FALSE(client.SubscribeSystemAbility([](int32_t, const std::string&) {}));
    EXPECT_EQ(TEST_AT_SA_ID, sam->subscribedSaId_);
    EXPECT_EQ(3, sam->subscribeCount_);
    EXPECT_EQ(nullptr, sam->listener_);

    SetMockSystemAbilityManager(nullptr);
}

/**
 * @tc.name: SubscribeSystemAbility003
 * @tc.desc: SubscribeSystemAbility success captures the listener and the status change invokes it.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, SubscribeSystemAbility003, TestSize.Level4)
{
    sptr<MockSystemAbilityManager> sam = new (std::nothrow) MockSystemAbilityManager();
    ASSERT_NE(nullptr, sam);
    sam->subscribeResult_ = ERR_OK;
    SetMockSystemAbilityManager(sam);

    int32_t invoked = 0;
    auto& client = AccessTokenManagerClient::GetInstance();
    client.SubscribeSystemAbility([&invoked](int32_t saId, const std::string& deviceId) {
        (void)saId;
        (void)deviceId;
        ++invoked;
    });
    EXPECT_EQ(TEST_AT_SA_ID, sam->subscribedSaId_);
    ASSERT_NE(nullptr, sam->listener_);
    sam->listener_->OnAddSystemAbility(TEST_AT_SA_ID, "device");
    EXPECT_EQ(1, invoked);

    SetMockSystemAbilityManager(nullptr);
}

/**
 * @tc.name: ReregisterPermStateChangeCallback001
 * @tc.desc: Reregister with null proxy returns without crash.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, ReregisterPermStateChangeCallback001, TestSize.Level4)
{
    auto& client = AccessTokenManagerClient::GetInstance();
    client.proxy_ = nullptr;
    client.callbackMap_.clear();
    client.ReregisterPermStateChangeCallback();
    EXPECT_EQ(client.proxy_, nullptr);
}

/**
 * @tc.name: ReregisterPermStateChangeCallback005
 * @tc.desc: Reregister keeps iterating when an IPC registration fails.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, ReregisterPermStateChangeCallback005, TestSize.Level4)
{
    auto remote = InstallPermStateChangeCallbackRemoteObject();
    ASSERT_NE(nullptr, remote);
    remote->registerResult_ = ERR_PERMISSION_DENIED;
    auto& client = AccessTokenManagerClient::GetInstance();
    client.callbackMap_.clear();

    PermStateChangeScope scopeInfo;
    scopeInfo.permList = {"ohos.permission.CAMERA"};
    scopeInfo.tokenIDs = {100};  // 100: tokenId
    auto callbackPtr = std::make_shared<CbCustomizeTest>(scopeInfo);
    sptr<PermissionStateChangeCallback> callback =
        new (std::nothrow) PermissionStateChangeCallback(callbackPtr);
    ASSERT_NE(nullptr, callback);
    client.callbackMap_[callbackPtr] = { callback, SYSTEM_REGISTER_TYPE };
    auto callbackPtr2 = std::make_shared<CbCustomizeTest>(scopeInfo);
    sptr<PermissionStateChangeCallback> callback2 =
        new (std::nothrow) PermissionStateChangeCallback(callbackPtr2);
    ASSERT_NE(nullptr, callback2);
    client.callbackMap_[callbackPtr2] = { callback2, SYSTEM_REGISTER_TYPE };

    client.ReregisterPermStateChangeCallback();
    // both entries are still attempted despite failures
    EXPECT_EQ(2U, remote->registerCount_);
    EXPECT_EQ(2U, client.callbackMap_.size());
}

#ifdef ENABLE_AUTOMATION_CONTROL
/**
 * @tc.name: SetAutomationControlStatusProxyNull001
 * @tc.desc: SetAutomationControlStatus returns ERR_SERVICE_ABNORMAL when proxy is null.
 */
HWTEST_F(AccessTokenMockTest, SetAutomationControlStatusProxyNull001, TestSize.Level4)
{
    AccessTokenManagerClient::GetInstance().ReleaseProxy();
    std::vector<AutomationControlTargetParam> targetList;
    AutomationControlTargetParam param;
    param.targetTokenID = g_testTokenId;
    param.status = AUTOMATION_CONTROL_ENABLED;
    targetList.emplace_back(param);
    std::vector<AutomationControlSetResult> results;
    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL,
        AccessTokenKit::SetAutomationControlStatus(g_testTokenId, targetList, results));
}

/**
 * @tc.name: GetAutomationControlTargetsProxyNull001
 * @tc.desc: GetAutomationControlTargets returns ERR_SERVICE_ABNORMAL when proxy is null.
 */
HWTEST_F(AccessTokenMockTest, GetAutomationControlTargetsProxyNull001, TestSize.Level4)
{
    AccessTokenManagerClient::GetInstance().ReleaseProxy();
    std::vector<AutomationControlTargetResult> results;
    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL,
        AccessTokenKit::GetAutomationControlTargets(g_testTokenId, results));
}

/**
 * @tc.name: GetAutomationControlControllersProxyNull001
 * @tc.desc: GetAutomationControlControllers returns ERR_SERVICE_ABNORMAL when proxy is null.
 */
HWTEST_F(AccessTokenMockTest, GetAutomationControlControllersProxyNull001, TestSize.Level4)
{
    AccessTokenManagerClient::GetInstance().ReleaseProxy();
    std::vector<AutomationControlControllerInfo> results;
    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL,
        AccessTokenKit::GetAutomationControlControllers(g_testTokenId, results));
}

/**
 * @tc.name: CheckAutomationControlAccessProxyNull001
 * @tc.desc: CheckAutomationControlAccess returns ERR_SERVICE_ABNORMAL when proxy is null.
 */
HWTEST_F(AccessTokenMockTest, CheckAutomationControlAccessProxyNull001, TestSize.Level4)
{
    AccessTokenManagerClient::GetInstance().ReleaseProxy();
    std::vector<AccessTokenID> targetList;
    targetList.emplace_back(g_testTokenId);
    std::vector<AutomationControlAccessDecision> decisions;
    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL,
        AccessTokenKit::CheckAutomationControlAccess(g_testTokenId, targetList, decisions));
}
#endif

#ifdef SPM_DATA_ENABLE
/**
 * @tc.name: MigrateInstalledBundlesSizeExceed001
 * @tc.desc: MigrateInstalledBundles returns ERR_PARAM_INVALID when migratedInfoList size exceeds limit.
 * @tc.type: FUNC
 */
HWTEST_F(AccessTokenMockTest, MigrateInstalledBundlesSizeExceed001, TestSize.Level4)
{
    std::vector<MigratedInfo> migratedInfoList(51);
    std::vector<BundleMigrateResult> results;
    ASSERT_EQ(AccessTokenError::ERR_PARAM_INVALID,
        AccessTokenKit::MigrateInstalledBundles(migratedInfoList, results));
    ASSERT_TRUE(results.empty());
}

/**
 * @tc.name: MigrateInstalledBundlesProxyNull001
 * @tc.desc: MigrateInstalledBundles returns service abnormal when proxy is null.
 * @tc.type: FUNC
 */
HWTEST_F(AccessTokenMockTest, MigrateInstalledBundlesProxyNull001, TestSize.Level4)
{
    MigratedInfo migratedInfo;
    migratedInfo.bundleName = "com.example.test";
    std::vector<MigratedInfo> migratedInfoList = { migratedInfo };
    std::vector<BundleMigrateResult> results;
    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL,
        AccessTokenKit::MigrateInstalledBundles(migratedInfoList, results));
}

/**
 * @tc.name: FinishMigrationProxyNull001
 * @tc.desc: FinishMigration returns service abnormal when proxy is null.
 * @tc.type: FUNC
 */
HWTEST_F(AccessTokenMockTest, FinishMigrationProxyNull001, TestSize.Level4)
{
    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL, AccessTokenKit::FinishMigration());
}

/**
 * @tc.name: CheckMigratedUidSetProxyNull001
 * @tc.desc: CheckMigratedUidSet returns service abnormal when proxy is null.
 * @tc.type: FUNC
 */
HWTEST_F(AccessTokenMockTest, CheckMigratedUidSetProxyNull001, TestSize.Level4)
{
    std::set<int32_t> totalUids = { 123 };
    std::set<int32_t> unreceivedUids;
    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL,
        AccessTokenKit::CheckMigratedUidSet(totalUids, unreceivedUids));
}

/**
 * @tc.name: CheckMigratedUidSetSizeTest001
 * @tc.desc: CheckMigratedUidSet returns ERR_PARAM_INVALID when totalUids exceeds the size limit.
 * @tc.type: FUNC
 */
HWTEST_F(AccessTokenMockTest, CheckMigratedUidSetSizeTest001, TestSize.Level4)
{
    std::set<int32_t> totalUids;
    for (int32_t i = 0; i < 100; i++) {
        totalUids.insert(i);
    }
    std::set<int32_t> unreceivedUids;
    ASSERT_EQ(AccessTokenError::ERR_PARAM_INVALID,
        AccessTokenKit::CheckMigratedUidSet(totalUids, unreceivedUids));

    totalUids.erase(0);
    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL,
        AccessTokenKit::CheckMigratedUidSet(totalUids, unreceivedUids));
}

/**
 * @tc.name: IsMigrationDoneProxyNull001
 * @tc.desc: IsMigrationDone returns service abnormal when proxy is null.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, IsMigrationDoneProxyNull001, TestSize.Level4)
{
    bool isDone = false;
    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL, AccessTokenKit::IsMigrationDone(isDone));
}

/**
 * @tc.name: IsMigrationDoneSuccess001
 * @tc.desc: IsMigrationDone returns success and sets isDone when the IPC service succeeds.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, IsMigrationDoneSuccess001, TestSize.Level4)
{
    auto remote = InstallIsMigrationDoneRemoteObject();
    ASSERT_NE(nullptr, remote);
    remote->isDone_ = true;
    bool isDone = false;
    ASSERT_EQ(RET_SUCCESS, AccessTokenKit::IsMigrationDone(isDone));
    EXPECT_TRUE(isDone);
    EXPECT_EQ(1U, remote->migrationDoneCallCount_);
}

/**
 * @tc.name: IsMigrationDoneResultFail001
 * @tc.desc: IsMigrationDone returns the converted result when the IPC service returns a non-success code.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(AccessTokenMockTest, IsMigrationDoneResultFail001, TestSize.Level4)
{
    auto remote = InstallIsMigrationDoneRemoteObject();
    ASSERT_NE(nullptr, remote);
    remote->result_ = AccessTokenError::ERR_PARAM_INVALID;
    bool isDone = false;
    ASSERT_EQ(AccessTokenError::ERR_PARAM_INVALID, AccessTokenKit::IsMigrationDone(isDone));
    EXPECT_EQ(1U, remote->migrationDoneCallCount_);
}

/**
 * @tc.name: GetHapIdentityInvalidParam001
 * @tc.desc: GetHapIdentity returns ERR_PARAM_INVALID when userId or bundleName is invalid.
 * @tc.type: FUNC
 */
HWTEST_F(AccessTokenMockTest, GetHapIdentityInvalidParam001, TestSize.Level4)
{
    Identity identity;
    HapBaseInfo info;
    info.userID = -1;
    info.bundleName = "com.example.test";
    ASSERT_EQ(AccessTokenError::ERR_PARAM_INVALID, AccessTokenKit::GetHapIdentity(info, identity));

    info.userID = 0;
    info.bundleName = "";
    ASSERT_EQ(AccessTokenError::ERR_PARAM_INVALID, AccessTokenKit::GetHapIdentity(info, identity));
}

/**
 * @tc.name: GetHapIdentityProxyNull001
 * @tc.desc: GetHapIdentity returns service abnormal when proxy is null.
 * @tc.type: FUNC
 */
HWTEST_F(AccessTokenMockTest, GetHapIdentityProxyNull001, TestSize.Level4)
{
    HapBaseInfo info;
    info.userID = 0;
    info.bundleName = "com.example.test";
    info.instIndex = 0;
    Identity identity;
    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL, AccessTokenKit::GetHapIdentity(info, identity));
}

/**
 * @tc.name: GetHapIdentitySuccess001
 * @tc.desc: GetHapIdentity returns identity when the IPC service succeeds.
 * @tc.type: FUNC
 */
HWTEST_F(AccessTokenMockTest, GetHapIdentitySuccess001, TestSize.Level4)
{
    auto remote = InstallGetHapIdentityRemoteObject();
    ASSERT_NE(nullptr, remote);
    HapBaseInfo info;
    info.userID = 0;
    info.bundleName = "com.example.test";
    info.instIndex = 0;
    Identity identity;
    ASSERT_EQ(RET_SUCCESS, AccessTokenKit::GetHapIdentity(info, identity));
    EXPECT_EQ(remote->uid_, identity.uid);
    EXPECT_EQ(remote->appUid_, identity.appUid);
    EXPECT_EQ(remote->tokenId_, identity.tokenId);
    EXPECT_EQ(1U, remote->identityCallCount_);
}

/**
 * @tc.name: GetHapBaseInfoByUidInvalidUid001
 * @tc.desc: GetHapBaseInfoByUid returns ERR_PARAM_INVALID when uid is not positive.
 * @tc.type: FUNC
 */
HWTEST_F(AccessTokenMockTest, GetHapBaseInfoByUidInvalidUid001, TestSize.Level4)
{
    HapBaseInfo info;
    ASSERT_EQ(AccessTokenError::ERR_PARAM_INVALID, AccessTokenKit::GetHapBaseInfoByUid(0, info));
    ASSERT_EQ(AccessTokenError::ERR_PARAM_INVALID, AccessTokenKit::GetHapBaseInfoByUid(-1, info));
}

/**
 * @tc.name: GetHapBaseInfoByUidProxyNull001
 * @tc.desc: GetHapBaseInfoByUid returns service abnormal when proxy is null.
 * @tc.type: FUNC
 */
HWTEST_F(AccessTokenMockTest, GetHapBaseInfoByUidProxyNull001, TestSize.Level4)
{
    HapBaseInfo info;
    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL, AccessTokenKit::GetHapBaseInfoByUid(123, info));
}

/**
 * @tc.name: GetHapBaseInfoByUidSuccess001
 * @tc.desc: GetHapBaseInfoByUid returns hap base info when the IPC service succeeds.
 * @tc.type: FUNC
 */
HWTEST_F(AccessTokenMockTest, GetHapBaseInfoByUidSuccess001, TestSize.Level4)
{
    auto remote = InstallGetHapIdentityRemoteObject();
    ASSERT_NE(nullptr, remote);
    HapBaseInfo info;
    ASSERT_EQ(RET_SUCCESS, AccessTokenKit::GetHapBaseInfoByUid(123, info));
    EXPECT_EQ(remote->userID_, info.userID);
    EXPECT_EQ(remote->bundleName_, info.bundleName);
    EXPECT_EQ(remote->instIndex_, info.instIndex);
    EXPECT_EQ(1U, remote->baseInfoCallCount_);
}

/**
 * @tc.name: GetHapTokenIdentityListProxyNull001
 * @tc.desc: GetHapTokenIdentityList returns service abnormal when proxy is null.
 * @tc.type: FUNC
 */
HWTEST_F(AccessTokenMockTest, GetHapTokenIdentityListProxyNull001, TestSize.Level4)
{
    std::vector<HapTokenIdentity> infos;
    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL, AccessTokenKit::GetHapTokenIdentityList(infos));
}

/**
 * @tc.name: GetHapTokenIdentityListProxyError001
 * @tc.desc: GetHapTokenIdentityList passes the service error code through (AC-1.4).
 * @tc.type: FUNC
 */
HWTEST_F(AccessTokenMockTest, GetHapTokenIdentityListProxyError001, TestSize.Level4)
{
    auto remote = InstallGetHapTokenIdentityListRemoteObject();
    ASSERT_NE(nullptr, remote);
    remote->result_ = AccessTokenError::ERR_PERMISSION_DENIED;

    std::vector<HapTokenIdentity> infos;
    ASSERT_EQ(AccessTokenError::ERR_PERMISSION_DENIED, AccessTokenKit::GetHapTokenIdentityList(infos));
    EXPECT_EQ(1U, remote->callCount_);
}

/**
 * @tc.name: GetHapTokenIdentityListSuccess001
 * @tc.desc: GetHapTokenIdentityList returns the paired base info and identity list
 *           (the pre-filled stale entry is replaced on success).
 * @tc.type: FUNC
 */
HWTEST_F(AccessTokenMockTest, GetHapTokenIdentityListSuccess001, TestSize.Level4)
{
    auto remote = InstallGetHapTokenIdentityListRemoteObject();
    ASSERT_NE(nullptr, remote);
    HapTokenIdentity itemA;
    itemA.baseInfo.userID = 100; // 100: user id
    itemA.baseInfo.bundleName = "com.example.reconcile.a";
    itemA.baseInfo.instIndex = 0;
    itemA.identity.tokenId = 0x1234567800000001ULL; // full 64-bit token id
    itemA.identity.uid = -1; // spec: uid is reserved, the list returns -1
    itemA.identity.appUid = 99001;
    HapTokenIdentity itemB;
    itemB.baseInfo.userID = 101; // 101: user id
    itemB.baseInfo.bundleName = "com.example.reconcile.b";
    itemB.baseInfo.instIndex = 1;
    itemB.identity.tokenId = 0x1234567800000002ULL;
    itemB.identity.uid = -1; // spec: uid is reserved, the list returns -1
    itemB.identity.appUid = 99002;
    remote->infos_ = {itemA, itemB};

    std::vector<HapTokenIdentity> infos;
    HapTokenIdentity sentinel;
    sentinel.baseInfo.bundleName = "stale.sentinel";
    infos.emplace_back(sentinel);
    ASSERT_EQ(RET_SUCCESS, AccessTokenKit::GetHapTokenIdentityList(infos));
    ASSERT_EQ(2U, infos.size());
    EXPECT_EQ(itemA.baseInfo.bundleName, infos[0].baseInfo.bundleName);
    EXPECT_EQ(itemA.baseInfo.userID, infos[0].baseInfo.userID);
    EXPECT_EQ(itemA.baseInfo.instIndex, infos[0].baseInfo.instIndex);
    EXPECT_EQ(itemA.identity.tokenId, infos[0].identity.tokenId);
    EXPECT_EQ(itemA.identity.uid, infos[0].identity.uid);
    EXPECT_EQ(itemA.identity.appUid, infos[0].identity.appUid);
    EXPECT_EQ(itemB.baseInfo.bundleName, infos[1].baseInfo.bundleName);
    EXPECT_EQ(itemB.identity.tokenId, infos[1].identity.tokenId);
    EXPECT_EQ(1U, remote->callCount_);
}

/**
 * @tc.name: GetHapTokenIdentityListRawDataInvalid001
 * @tc.desc: GetHapTokenIdentityList reports read parcel failed and clears the output when
 *           the rawdata cannot be parsed (stale entries never leak on failure).
 * @tc.type: FUNC
 */
HWTEST_F(AccessTokenMockTest, GetHapTokenIdentityListRawDataInvalid001, TestSize.Level4)
{
    auto remote = InstallGetHapTokenIdentityListRemoteObject();
    ASSERT_NE(nullptr, remote);
    remote->rawDataInvalid_ = true;

    std::vector<HapTokenIdentity> infos;
    HapTokenIdentity sentinel;
    sentinel.baseInfo.bundleName = "stale.sentinel";
    infos.emplace_back(sentinel);
    ASSERT_EQ(AccessTokenError::ERR_READ_PARCEL_FAILED, AccessTokenKit::GetHapTokenIdentityList(infos));
    EXPECT_TRUE(infos.empty());
    EXPECT_EQ(1U, remote->callCount_);
}

/**
 * @tc.name: ReconcileHapPathInfoListProxyNull001
 * @tc.desc: ReconcileHapPathInfoList returns service abnormal when proxy is null
 *           (a valid list passes the kit pre-validation before the proxy is acquired).
 * @tc.type: FUNC
 */
HWTEST_F(AccessTokenMockTest, ReconcileHapPathInfoListProxyNull001, TestSize.Level4)
{
    std::vector<HapReconcileInfo> infoList;
    HapReconcileInfo info;
    info.bundleName = "com.example.reconcile.proxy.null";
    info.hapPaths = {"/system/app/com.example.reconcile.proxy.null/entry.hap"};
    infoList.emplace_back(info);
    ASSERT_EQ(AccessTokenError::ERR_SERVICE_ABNORMAL, AccessTokenKit::ReconcileHapPathInfoList(infoList));
}

/**
 * @tc.name: ReconcileHapPathInfoListParamInvalid001
 * @tc.desc: The kit pre-validation rejects an empty list, an empty bundle name and the
 *           query-only CURRENT_MODE before any IPC is sent (AC-1.3).
 * @tc.type: FUNC
 */
HWTEST_F(AccessTokenMockTest, ReconcileHapPathInfoListParamInvalid001, TestSize.Level4)
{
    auto remote = InstallReconcileHapPathInfoListRemoteObject();
    ASSERT_NE(nullptr, remote);

    ASSERT_EQ(AccessTokenError::ERR_PARAM_INVALID,
        AccessTokenKit::ReconcileHapPathInfoList(std::vector<HapReconcileInfo> {}));

    HapReconcileInfo invalidName;
    invalidName.bundleName = "";
    std::vector<HapReconcileInfo> invalidNameList = {invalidName};
    ASSERT_EQ(AccessTokenError::ERR_PARAM_INVALID, AccessTokenKit::ReconcileHapPathInfoList(invalidNameList));

    HapReconcileInfo invalidMode;
    invalidMode.bundleName = "com.example.reconcile.invalid.mode";
    invalidMode.mode = MultipleMode::CURRENT_MODE;
    std::vector<HapReconcileInfo> invalidModeList = {invalidMode};
    ASSERT_EQ(AccessTokenError::ERR_PARAM_INVALID, AccessTokenKit::ReconcileHapPathInfoList(invalidModeList));

    EXPECT_EQ(0U, remote->callCount_);
    EXPECT_TRUE(remote->received_.empty());
}

/**
 * @tc.name: ReconcileHapPathInfoListExceedLimit001
 * @tc.desc: The kit pre-validation rejects more than 50 apps per request and sends no IPC.
 * @tc.type: FUNC
 */
HWTEST_F(AccessTokenMockTest, ReconcileHapPathInfoListExceedLimit001, TestSize.Level4)
{
    auto remote = InstallReconcileHapPathInfoListRemoteObject();
    ASSERT_NE(nullptr, remote);
    HapReconcileInfo info;
    info.bundleName = "com.example.reconcile.overflow";
    info.hapPaths = {"/system/app/com.example.reconcile.overflow/entry.hap"};
    std::vector<HapReconcileInfo> infoList(51, info); // 51: one above the 50-app contract bound

    ASSERT_EQ(AccessTokenError::ERR_PARAM_INVALID, AccessTokenKit::ReconcileHapPathInfoList(infoList));
    EXPECT_EQ(0U, remote->callCount_);
}

/**
 * @tc.name: ReconcileHapPathInfoListSuccess001
 * @tc.desc: A 50-app request passes validation; the wire carries the converted IDL list
 *           (mode cast, paths and pre-authorization fields preserved).
 * @tc.type: FUNC
 */
HWTEST_F(AccessTokenMockTest, ReconcileHapPathInfoListSuccess001, TestSize.Level4)
{
    auto remote = InstallReconcileHapPathInfoListRemoteObject();
    ASSERT_NE(nullptr, remote);

    std::vector<HapReconcileInfo> infoList;
    HapReconcileInfo first;
    first.bundleName = "com.example.reconcile.first";
    first.mode = MultipleMode::SUB_MODE;
    first.hapPaths = {"/system/app/com.example.reconcile.first/entry.hap"};
    first.isPreinstalled = true;
    PreAuthorizationInfo preAuth;
    preAuth.permissionName = "ohos.permission.RECONCILE_PRE_AUTH_TEST";
    preAuth.userCancelable = true;
    first.preAuthorizationInfo = {preAuth};
    infoList.emplace_back(first);
    while (infoList.size() < 50) { // 50: contract batch upper bound
        HapReconcileInfo filler;
        filler.bundleName = "com.example.reconcile.filler." + std::to_string(infoList.size());
        filler.hapPaths = {"/system/app/filler.hap"};
        infoList.emplace_back(filler);
    }

    ASSERT_EQ(RET_SUCCESS, AccessTokenKit::ReconcileHapPathInfoList(infoList));
    EXPECT_EQ(1U, remote->callCount_);
    ASSERT_EQ(50U, remote->received_.size());
    EXPECT_EQ(first.bundleName, remote->received_[0].bundleName);
    EXPECT_EQ(MultipleModeEnumIdl::SUB_MODE, remote->received_[0].mode);
    ASSERT_EQ(1U, remote->received_[0].hapPaths.size());
    EXPECT_EQ(first.hapPaths[0], remote->received_[0].hapPaths[0]);
    EXPECT_TRUE(remote->received_[0].isPreinstalled);
    EXPECT_FALSE(remote->received_[1].isPreinstalled);
    ASSERT_EQ(1U, remote->received_[0].preAuthorizationInfo.size());
    EXPECT_EQ(preAuth.permissionName, remote->received_[0].preAuthorizationInfo[0].permissionName);
    EXPECT_EQ(preAuth.userCancelable, remote->received_[0].preAuthorizationInfo[0].userCancelable);
}

/**
 * @tc.name: ReconcileHapPathInfoListProxyError001
 * @tc.desc: ReconcileHapPathInfoList passes the service error code through (AC-1.4).
 * @tc.type: FUNC
 */
HWTEST_F(AccessTokenMockTest, ReconcileHapPathInfoListProxyError001, TestSize.Level4)
{
    auto remote = InstallReconcileHapPathInfoListRemoteObject();
    ASSERT_NE(nullptr, remote);
    remote->result_ = AccessTokenError::ERR_PERMISSION_DENIED;

    HapReconcileInfo info;
    info.bundleName = "com.example.reconcile.error";
    info.hapPaths = {"/system/app/com.example.reconcile.error/entry.hap"};
    std::vector<HapReconcileInfo> infoList = {info};
    ASSERT_EQ(AccessTokenError::ERR_PERMISSION_DENIED, AccessTokenKit::ReconcileHapPathInfoList(infoList));
    EXPECT_EQ(1U, remote->callCount_);
}

/**
 * @tc.name: ReconcileHapPathInfoListConvertResult001
 * @tc.desc: ReconcileHapPathInfoList maps the low-level invalid-data code to the
 *           write-parcel-failed error via ConvertResult.
 * @tc.type: FUNC
 */
HWTEST_F(AccessTokenMockTest, ReconcileHapPathInfoListConvertResult001, TestSize.Level4)
{
    auto remote = InstallReconcileHapPathInfoListRemoteObject();
    ASSERT_NE(nullptr, remote);
    remote->result_ = ERR_INVALID_DATA;

    HapReconcileInfo info;
    info.bundleName = "com.example.reconcile.convert";
    info.hapPaths = {"/system/app/com.example.reconcile.convert/entry.hap"};
    std::vector<HapReconcileInfo> infoList = {info};
    ASSERT_EQ(AccessTokenError::ERR_WRITE_PARCEL_FAILED, AccessTokenKit::ReconcileHapPathInfoList(infoList));
    EXPECT_EQ(1U, remote->callCount_);
}
#endif
}  // namespace AccessToken
}  // namespace Security
}
