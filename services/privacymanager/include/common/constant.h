/*
 * Copyright (c) 2022-2023 Huawei Device Co., Ltd.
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

#ifndef CONSTANT_H
#define CONSTANT_H

#include <map>
#include <string>

namespace OHOS {
namespace Security {
namespace AccessToken {
class Constant {
public:
    enum OpCode {
        OP_INVALID = -1,
        OP_ANSWER_CALL = 0,
        OP_READ_CALENDAR = 1,
        OP_WRITE_CALENDAR = 2,
        OP_SEND_MESSAGES = 3,
        OP_WRITE_CALL_LOG = 4,
        OP_READ_CALL_LOG = 5,
        OP_READ_CELL_MESSAGES = 6,
        OP_MICROPHONE = 7,
        OP_RECEIVE_WAP_MESSAGES = 8,
        OP_RECEIVE_SMS = 9,
        OP_RECEIVE_MMS = 10,
        OP_READ_MESSAGES = 11,
        OP_READ_CONTACTS = 12,
        OP_WRITE_CONTACTS = 13,
        OP_LOCATION_IN_BACKGROUND = 14,
        OP_LOCATION = 15,
        OP_MEDIA_LOCATION = 16,
        OP_APPROXIMATELY_LOCATION = 17,
        OP_CAMERA = 18,
        OP_READ_MEDIA = 19,
        OP_WRITE_MEDIA = 20,
        OP_ACTIVITY_MOTION = 21,
        OP_READ_HEALTH_DATA = 22,
        OP_MANAGE_VOICEMAIL = 23,
        OP_DISTRIBUTED_DATASYNC = 24,
        OP_READ_IMAGEVIDEO = 25,
        OP_READ_AUDIO = 26,
        OP_READ_DOCUMENT = 27,
        OP_WRITE_IMAGEVIDEO = 28,
        OP_WRITE_AUDIO = 29,
        OP_WRITE_DOCUMENT = 30,
        OP_READ_WHOLE_CALENDAR = 31,
        OP_WRITE_WHOLE_CALENDAR = 32,
        OP_APP_TRACKING_CONSENT = 33,
        OP_GET_INSTALLED_BUNDLE_LIST = 34,
        OP_ACCESS_BLUETOOTH = 35,
        OP_READ_PASTEBOARD = 36,
        OP_READ_WRITE_DOWNLOAD_DIRECTORY = 37,
        OP_READ_WRITE_DOCUMENTS_DIRECTORY = 38,
        OP_READ_WRITE_DESKTOP_DIRECTORY = 39,
        OP_ACCESS_NEARLINK = 40,
        OP_CAPTURE_SCREEN = 41,
        SHORT_TERM_WRITE_IMAGEVIDEO = 42,
        CAMERA_BACKGROUND = 43,
        OP_CUSTOM_SCREEN_CAPTURE = 44,
        OP_CUSTOM_SCREEN_RECORDING = 45,
        OP_HOOK_KEY_EVENT = 46,
        OP_ACCESS_USER_FULL_DISK = 47,
        OP_CONTROL_DEVICE = 48,
        OP_FLOAT_VIEW = 49,
        OP_CLI_CONTROL_LOCATION_SWITCH = 50,
        OP_CLI_BUNDLE_ACTIVE_INFO = 51,
        OP_CLI_WRITE_ACCESSIBILITY_CONFIG_VISION = 52,
        OP_CLI_WRITE_ACCESSIBILITY_CONFIG_HEARING = 53,
        OP_CLI_WRITE_ACCESSIBILITY_CONFIG_ACTION = 54,
        OP_CLI_SET_HOTSPOT = 55,
        OP_CLI_GET_HOTSPOT = 56,
        OP_CLI_NFC_SWITCH = 57,
        OP_CLI_MANAGE_WIFI_TOGGLE = 58,
        OP_CLI_MANAGE_WIFI_SCAN = 59,
        OP_CLI_MANAGE_WIFI_CONNECT = 60,
        OP_CLI_UNINSTALL_BUNDLE = 61,
        OP_CLI_GET_BUNDLE_INFO_PRIVILEGED = 62,
        OP_CLI_REMOVE_BUNDLE_DATA_AND_CACHE_FILES = 63,
        OP_CLI_MANAGE_DISPOSED_APP_STATUS = 64,
        OP_AGENT_FILE_ACCESS = 65,
        OP_ONSCREEN_AWARENESS = 66,
        OP_CLI_INSTALL_BUNDLE = 67,
        OP_GET_ALL_BUNDLE_INFO = 68,
        OP_DIRECT_CALL = 69,
        OP_INPUT_RECORDING = 70,
        OP_HOOK_INPUT_EVENT = 71,
        OP_WINDOW_CAPTURE = 72,
        // 以下声明仅用于文件夹权限的访问记录使用,需要和普通权限做区分
        OP_READ_WRITE_DOWNLOAD_DIRECTORY_MEDIA_READ = 100,
        OP_READ_WRITE_DOWNLOAD_DIRECTORY_MEDIA_WRITE = 101,
        OP_READ_WRITE_DOWNLOAD_DIRECTORY_OTHER_READ = 102,
        OP_READ_WRITE_DOWNLOAD_DIRECTORY_OTHER_WRITE = 103,
        OP_READ_WRITE_DOCUMENTS_DIRECTORY_MEDIA_READ = 104,
        OP_READ_WRITE_DOCUMENTS_DIRECTORY_MEDIA_WRITE = 105,
        OP_READ_WRITE_DOCUMENTS_DIRECTORY_OTHER_READ = 106,
        OP_READ_WRITE_DOCUMENTS_DIRECTORY_OTHER_WRITE = 107,
        OP_READ_WRITE_DESKTOP_DIRECTORY_MEDIA_READ = 108,
        OP_READ_WRITE_DESKTOP_DIRECTORY_MEDIA_WRITE = 109,
        OP_READ_WRITE_DESKTOP_DIRECTORY_OTHER_READ = 110,
        OP_READ_WRITE_DESKTOP_DIRECTORY_OTHER_WRITE = 111,
        OP_ACCESS_USER_FULL_DISK_READ = 112,
        OP_ACCESS_USER_FULL_DISK_WRITE = 113,

        OP_AGENT_FILE_ACCESS_READ_IMAGEVIDEO = 114,
        OP_AGENT_FILE_ACCESS_WRITE_IMAGEVIDEO = 115,
        OP_AGENT_FILE_ACCESS_READ_AUDIO = 116,
        OP_AGENT_FILE_ACCESS_WRITE_AUDIO = 117,
        OP_AGENT_FILE_ACCESS_READ_MEDIA = 118,
        OP_AGENT_FILE_ACCESS_WRITE_MEDIA = 119,
        // 虚拟权限：无实体权限，不进 permission_definitions.json，仅作隐私使用记录载体
        OP_DVRCAMERA = 120,
        // TCC目录相关权限，仅用于访问记录打点
        OP_READ_WRITE_IMAGES_DIRECTORY_MEDIA_READ = 121,
        OP_READ_WRITE_IMAGES_DIRECTORY_MEDIA_WRITE = 122,
        OP_READ_WRITE_IMAGES_DIRECTORY_OTHER_READ = 123,
        OP_READ_WRITE_IMAGES_DIRECTORY_OTHER_WRITE = 124,
        OP_READ_WRITE_MUSIC_DIRECTORY_MEDIA_READ = 125,
        OP_READ_WRITE_MUSIC_DIRECTORY_MEDIA_WRITE = 126,
        OP_READ_WRITE_MUSIC_DIRECTORY_OTHER_READ = 127,
        OP_READ_WRITE_MUSIC_DIRECTORY_OTHER_WRITE = 128,
        OP_READ_WRITE_VIDEOS_DIRECTORY_MEDIA_READ = 129,
        OP_READ_WRITE_VIDEOS_DIRECTORY_MEDIA_WRITE = 130,
        OP_READ_WRITE_VIDEOS_DIRECTORY_OTHER_READ = 131,
        OP_READ_WRITE_VIDEOS_DIRECTORY_OTHER_WRITE = 132,
        OP_READ_WRITE_NETWORK_DIRECTORY_MEDIA_READ = 133,
        OP_READ_WRITE_NETWORK_DIRECTORY_MEDIA_WRITE = 134,
        OP_READ_WRITE_NETWORK_DIRECTORY_OTHER_READ = 135,
        OP_READ_WRITE_NETWORK_DIRECTORY_OTHER_WRITE = 136,
        OP_READ_WRITE_EXTERNAL_DIRECTORY_MEDIA_READ = 137,
        OP_READ_WRITE_EXTERNAL_DIRECTORY_MEDIA_WRITE = 138,
        OP_READ_WRITE_EXTERNAL_DIRECTORY_OTHER_READ = 139,
        OP_READ_WRITE_EXTERNAL_DIRECTORY_OTHER_WRITE = 140,

        // virtual permission: no entity permission, not in permission_definitions.json,
        // only used as carrier for automation control usage records
        OP_AUTOMATION_CONTROL = 141,
        OP_OPERATE_TEXT_ACROSS_APPLICATION = 142,
    };

    enum ErrorCode {
        FAILURE = -1,
        SUCCESS = 0,
    };

    const static int64_t MILLISECONDS = 1000; // 1s = 1000ms
    const static int64_t ONE_DAY_MILLISECONDS = 24 * 60 * 60 * MILLISECONDS; // 1s = 1000ms
    const static std::map<std::string, int32_t> PERMISSION_OPCODE_MAP;
public:
    static bool TransferPermissionToOpcode(const std::string& permissionName, int32_t& opCode);
    static bool TransferOpcodeToPermission(int32_t opCode, std::string& permissionName);
    static bool IsPrivacyPermission(const std::string& permissionName);
    static bool IsCameraPermissionGroup(const std::string& permissionName);
    static bool IsAutomationControlPermission(int32_t opCode);
};
} // namespace AccessToken
} // namespace Security
} // namespace OHOS

#endif // CONSTANT_H
