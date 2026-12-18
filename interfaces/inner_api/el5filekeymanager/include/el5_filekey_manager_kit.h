/*
 * Copyright (c) 2024 Huawei Device Co., Ltd.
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

#ifndef EL5_FILEKEY_MANAGER_KIT_H
#define EL5_FILEKEY_MANAGER_KIT_H

#include <memory>
#include <string>

#include "data_lock_type.h"
#include "el5_filekey_callback_interface.h"
#include "el5_filekey_manager_types.h"
#include "el5_filekey_user_access_receiver.h"

namespace OHOS {
namespace Security {
namespace AccessToken {
class El5FilekeyManagerKit {
public:
    /**
     * @brief Acquire access of data.
     * If acquiring MEDIA_DATA, you need to apply for ohos.permission.ACCESS_SCREEN_LOCK_MEDIA_DATA permission,
     * if acquiring ALL_DATA, you need to apply for ohos.permission.ACCESS_SCREEN_LOCK_ALL_DATA permission.
     * @permission ohos.permission.ACCESS_SCREEN_LOCK_MEDIA_DATA or ohos.permission.ACCESS_SCREEN_LOCK_ALL_DATA
     * @param type Type of data accessed
     * @return error code, see el5_filekey_manager_error.h
     */
    static int32_t AcquireAccess(DataLockType type);
    /**
     * @brief Release access of data.
     * If releasing MEDIA_DATA, you need to apply for ohos.permission.ACCESS_SCREEN_LOCK_MEDIA_DATA permission,
     * if releasing ALL_DATA, you need to apply for ohos.permission.ACCESS_SCREEN_LOCK_ALL_DATA permission.
     * @permission ohos.permission.ACCESS_SCREEN_LOCK_MEDIA_DATA or ohos.permission.ACCESS_SCREEN_LOCK_ALL_DATA
     * @param type Type of data accessed
     * @return error code, see el5_filekey_manager_error.h
     */
    static int32_t ReleaseAccess(DataLockType type);
    /**
     * @brief Generate app key of the installed application.
     * @param uid The uid
     * @param bundleName bundle name
     * @param keyId Return keyId of the installed application
     * @return error code, see el5_filekey_manager_error.h
     */
    static int32_t GenerateAppKey(uint32_t uid, const std::string& bundleName, std::string& keyId);
    /**
     * @brief Delete app key of the uninstalled application.
     * @param bundleName bundle name
     * @param userId The user id
     * @return error code, see el5_filekey_manager_error.h
     */
    static int32_t DeleteAppKey(const std::string& bundleName, int32_t userId);
    /**
     * @brief Set file path policy.
     * @return error code, see el5_filekey_manager_error.h
     */
    static int32_t SetFilePathPolicy();
    /**
     * @brief Register app key generation callback.
     * @param callback smart point of class El5FilekeyCallbackInterface quote
     * @return error code, see el5_filekey_manager_error.h
     */
    static int32_t RegisterCallback(const sptr<El5FilekeyCallbackInterface> &callback);
    /**
     * @brief Generate app key of the installed data group.
     * @param uid The uid
     * @param groupID ID of the data group
     * @param keyId Return keyId of the installed data group
     * @return error code, see el5_filekey_manager_error.h
     */
    static int32_t GenerateGroupIDKey(uint32_t uid, const std::string &groupID, std::string &keyId);
    /**
     * @brief Delete app key of the uninstalled data group.
     * @param uid The uid
     * @param groupID ID of the data group
     * @return error code, see el5_filekey_manager_error.h
     */
    static int32_t DeleteGroupIDKey(uint32_t uid, const std::string &groupID);
    /**
     * @brief Query specified type of app key's state.
     * If acquiring MEDIA_DATA, you need to apply for ohos.permission.ACCESS_SCREEN_LOCK_MEDIA_DATA permission,
     * if acquiring ALL_DATA, you need to apply for ohos.permission.ACCESS_SCREEN_LOCK_ALL_DATA permission.
     * @permission ohos.permission.ACCESS_SCREEN_LOCK_MEDIA_DATA or ohos.permission.ACCESS_SCREEN_LOCK_ALL_DATA
     * @param type Type of data accessed
     * @return error code, see el5_filekey_manager_error.h
     */
    static int32_t QueryAppKeyState(DataLockType type);

    /**
     * @brief Load app keys of the specified user.
     * Only the storage_daemon process is allowed to call this interface.
     * @param userId The user id
     * @param option Load option, set isLoadAllKeys to load all app keys of the user
     * @return error code, see el5_filekey_manager_error.h
     */
    static int32_t LoadUserAppKey(int32_t userId, const LoadOption &option);

    /**
     * @brief Acquire the access lock of the specified user's app keys asynchronously.
     * While the lock is held, the app keys of the user will not be unloaded,
     * so system services can keep accessing EL5 directories during screen lock.
     * Only the foundation process (which hosts the ability manager service)
     * is allowed to call this interface.
     * The request is processed asynchronously: this call returns after the request
     * is accepted (caller validation and parameter validation are synchronous),
     * and the result is delivered by the receiver asynchronously. If the result
     * delivery fails on IPC, the service retries before giving up.
     * The business receiver is a pure C++ interface held by shared ownership, the
     * public design deliberately diverges from the internal IDL design and the IPC
     * details are hidden inside the sdk. OnResult is called exactly once per request:
     * the business result, or EFM_ERR_REMOTE_CONNECTION when the service dies before
     * the result is delivered. Business services bind their own request context
     * (such as the user id) inside the receiver implementation.
     * Note: if the EL5 policy is not enabled, the receiver gets success
     * without actually holding the lock.
     * @param userId The user id
     * @param receiver The async result receiver, see El5FilekeyUserAccessResultReceiver
     * @return error code for the request acceptance, see el5_filekey_manager_error.h
     */
    static int32_t AcquireUserAccessLock(int32_t userId,
        const std::shared_ptr<El5FilekeyUserAccessResultReceiver> &receiver);
    /**
     * @brief Release the access lock of the specified user's app keys asynchronously.
     * After the lock is released, the app keys of the user can be unloaded.
     * Only the foundation process (which hosts the ability manager service)
     * is allowed to call this interface.
     * The request is processed asynchronously: this call returns after the request
     * is accepted (caller validation and parameter validation are synchronous),
     * and the result is delivered by the receiver asynchronously. If the result
     * delivery fails on IPC, the service retries before giving up.
     * The business receiver is a pure C++ interface held by shared ownership, the
     * public design deliberately diverges from the internal IDL design and the IPC
     * details are hidden inside the sdk. OnResult is called exactly once per request:
     * the business result, or EFM_ERR_REMOTE_CONNECTION when the service dies before
     * the result is delivered. Business services bind their own request context
     * (such as the user id) inside the receiver implementation.
     * Note: if the EL5 policy is not enabled, the receiver gets success
     * without actually releasing the lock.
     * @param userId The user id
     * @param receiver The async result receiver, see El5FilekeyUserAccessResultReceiver
     * @return error code for the request acceptance, see el5_filekey_manager_error.h
     */
    static int32_t ReleaseUserAccessLock(int32_t userId,
        const std::shared_ptr<El5FilekeyUserAccessResultReceiver> &receiver);
};
}  // namespace AccessToken
}  // namespace Security
}  // namespace OHOS
#endif // EL5_FILEKEY_MANAGER_KIT_H
