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

#ifndef ACCESSTOKEN_HAP_IDENTITY_LIST_RAWDATA_HELPER_H
#define ACCESSTOKEN_HAP_IDENTITY_LIST_RAWDATA_HELPER_H

#include "hap_identity_list_rawdata.h"
#include "hap_token_info.h"
#include <vector>

namespace OHOS {
class MessageParcel;
}

namespace OHOS {
namespace Security {
namespace AccessToken {

class HapIdentityListRawdataHelper {
public:
    // Serialize the identity list carried by GetHapTokenIdentityList (paired baseInfo + identity).
    static bool WriteToRawData(const std::vector<HapTokenIdentity>& infos, HapIdentityListRawdata& rawData);
    static bool ReadFromRawData(const HapIdentityListRawdata& rawData, std::vector<HapTokenIdentity>& infos);

    // parcel level reuse for other rawdata helpers with extra fields
    static bool WriteIdentityListToParcel(const std::vector<HapTokenIdentity>& infos, MessageParcel& parcel);
    static bool ReadIdentityListFromParcel(MessageParcel& parcel, std::vector<HapTokenIdentity>& infos);
};

} // namespace AccessToken
} // namespace Security
} // namespace OHOS

#endif // ACCESSTOKEN_HAP_IDENTITY_LIST_RAWDATA_HELPER_H
