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

#include "hap_identity_list_rawdata_helper.h"

#include <cstdlib>
#include "message_parcel.h"
#include "parcel_utils.h"

namespace OHOS {
namespace Security {
namespace AccessToken {
namespace {
constexpr uint32_t MAX_HAP_IDENTITY_LIST_SIZE = 10000;
}

bool HapIdentityListRawdataHelper::WriteIdentityListToParcel(const std::vector<HapTokenIdentity>& infos,
    MessageParcel& parcel)
{
    // Keep the write side symmetric with the reader cap so a list larger than the reader limit
    // fails here instead of serializing into data the caller can never parse back.
    if (infos.size() > MAX_HAP_IDENTITY_LIST_SIZE) {
        return false;
    }
    uint32_t count = static_cast<uint32_t>(infos.size());
    RETURN_IF_FALSE(parcel.WriteUint32(count));

    for (const auto& info : infos) {
        RETURN_IF_FALSE(parcel.WriteString(info.baseInfo.bundleName));
        RETURN_IF_FALSE(parcel.WriteInt32(info.baseInfo.userID));
        RETURN_IF_FALSE(parcel.WriteInt32(info.baseInfo.instIndex));
        RETURN_IF_FALSE(parcel.WriteUint64(info.identity.tokenId));
        RETURN_IF_FALSE(parcel.WriteInt32(info.identity.uid));
        RETURN_IF_FALSE(parcel.WriteInt32(info.identity.appUid));
    }
    return true;
}

bool HapIdentityListRawdataHelper::WriteToRawData(const std::vector<HapTokenIdentity>& infos,
    HapIdentityListRawdata& rawData)
{
    MessageParcel parcel;
    parcel.SetMaxCapacity(MAX_BUNDLE_INFOS_RAW_DATA_SIZE);

    RETURN_IF_FALSE(WriteIdentityListToParcel(infos, parcel));

    rawData.size = static_cast<uint32_t>(parcel.GetDataSize());
    RETURN_IF_FALSE(rawData.size <= MAX_BUNDLE_INFOS_RAW_DATA_SIZE);

    void* bufferPtr = reinterpret_cast<void *>(parcel.GetData());
    return rawData.RawDataCpy(bufferPtr) == 0;
}

bool HapIdentityListRawdataHelper::ReadIdentityListFromParcel(MessageParcel& parcel,
    std::vector<HapTokenIdentity>& infos)
{
    infos.clear();
    uint32_t count;
    RETURN_IF_FALSE(parcel.ReadUint32(count));
    if (count > MAX_HAP_IDENTITY_LIST_SIZE) {
        return false;
    }

    for (uint32_t i = 0; i < count; ++i) {
        HapTokenIdentity info;

        RETURN_IF_FALSE(parcel.ReadString(info.baseInfo.bundleName));
        RETURN_IF_FALSE(parcel.ReadInt32(info.baseInfo.userID));
        RETURN_IF_FALSE(parcel.ReadInt32(info.baseInfo.instIndex));
        RETURN_IF_FALSE(parcel.ReadUint64(info.identity.tokenId));
        RETURN_IF_FALSE(parcel.ReadInt32(info.identity.uid));
        RETURN_IF_FALSE(parcel.ReadInt32(info.identity.appUid));

        infos.emplace_back(info);
    }

    return true;
}

bool HapIdentityListRawdataHelper::ReadFromRawData(const HapIdentityListRawdata& rawData,
    std::vector<HapTokenIdentity>& infos)
{
    if ((rawData.data == nullptr) || (rawData.size == 0)) {
        return false;
    }

    MessageParcel parcel;
    parcel.SetMaxCapacity(MAX_BUNDLE_INFOS_RAW_DATA_SIZE);

    RETURN_IF_FALSE(parcel.WriteBuffer(rawData.data, rawData.size));

    return ReadIdentityListFromParcel(parcel, infos);
}

} // namespace AccessToken
} // namespace Security
} // namespace OHOS
