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

#include "pre_authorization_list_rawdata_helper.h"

#include "ipc_skeleton.h"
#include "parcel.h"
#include "parcel_utils.h"

namespace OHOS {
namespace Security {
namespace AccessToken {
namespace {
constexpr uint32_t MAX_PRE_AUTH_LIST_RAW_DATA_SIZE = 128 * 1024 * 1024; // 128MB, same as MessageParcel rawdata limit
constexpr uint32_t MAX_PRE_AUTH_BUNDLE_SIZE = 2048;
constexpr uint32_t MAX_PRE_AUTH_PERMISSION_SIZE = 1024;
}

bool PreAuthorizationListRawdataHelper::WriteToRawData(
    const std::vector<BundlePreAuthorization>& preAuthorizationList, PreAuthorizationListRawdata& rawData)
{
    uint32_t count = static_cast<uint32_t>(preAuthorizationList.size());
    if (count > MAX_PRE_AUTH_BUNDLE_SIZE) {
        return false;
    }

    MessageParcel parcel;
    parcel.SetMaxCapacity(MAX_PRE_AUTH_LIST_RAW_DATA_SIZE);

    RETURN_IF_FALSE(parcel.WriteUint32(count));

    for (const auto& bundle : preAuthorizationList) {
        RETURN_IF_FALSE(parcel.WriteString(bundle.bundleName));
        uint32_t permCount = static_cast<uint32_t>(bundle.preAuthorizationInfo.size());
        RETURN_IF_FALSE(parcel.WriteUint32(permCount));
        for (const auto& preAuthInfo : bundle.preAuthorizationInfo) {
            RETURN_IF_FALSE(parcel.WriteString(preAuthInfo.permissionName));
            RETURN_IF_FALSE(parcel.WriteBool(preAuthInfo.userCancelable));
        }
    }

    rawData.size = static_cast<uint32_t>(parcel.GetDataSize());
    RETURN_IF_FALSE(rawData.size <= MAX_PRE_AUTH_LIST_RAW_DATA_SIZE);

    void* bufferPtr = reinterpret_cast<void *>(parcel.GetData());
    return rawData.RawDataCpy(bufferPtr) == 0;
}

bool PreAuthorizationListRawdataHelper::ReadFromRawData(const PreAuthorizationListRawdata& rawData,
    std::vector<BundlePreAuthorization>& preAuthorizationList)
{
    if ((rawData.data == nullptr) || (rawData.size == 0)) {
        return false;
    }

    MessageParcel parcel;
    parcel.SetMaxCapacity(MAX_PRE_AUTH_LIST_RAW_DATA_SIZE);

    RETURN_IF_FALSE(parcel.WriteBuffer(rawData.data, rawData.size));

    uint32_t count;
    RETURN_IF_FALSE(parcel.ReadUint32(count));
    if (count > MAX_PRE_AUTH_BUNDLE_SIZE) {
        return false;
    }

    for (uint32_t i = 0; i < count; ++i) {
        BundlePreAuthorization bundle;
        RETURN_IF_FALSE(parcel.ReadString(bundle.bundleName));

        uint32_t permCount;
        RETURN_IF_FALSE(parcel.ReadUint32(permCount));
        if (permCount > MAX_PRE_AUTH_PERMISSION_SIZE) {
            return false;
        }

        for (uint32_t j = 0; j < permCount; ++j) {
            PreAuthorizationInfo preAuthInfo;
            RETURN_IF_FALSE(parcel.ReadString(preAuthInfo.permissionName));
            RETURN_IF_FALSE(parcel.ReadBool(preAuthInfo.userCancelable));
            bundle.preAuthorizationInfo.emplace_back(preAuthInfo);
        }
        preAuthorizationList.emplace_back(bundle);
    }

    return true;
}

} // namespace AccessToken
} // namespace Security
} // namespace OHOS
