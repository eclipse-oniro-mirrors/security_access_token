#!/usr/bin/env python
# coding: utf-8

"""
Copyright (c) 2025 Huawei Device Co., Ltd.
Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.

"""

import json
import argparse
import os
import stat
import hashlib

PERMISSION_DEFINITION_PREFIX = '''
/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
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

#ifndef PERMISSION_DEFINITION_PARSER_H
#define PERMISSION_DEFINITION_PARSER_H

#include "permission_map.h"

namespace OHOS {
namespace Security {
namespace AccessToken {
'''

PERMISSION_DEFINITION_SUFFIX_1 = '''
};
'''

PERMISSION_DEFINITION_SUFFIX_2 = '''
const static uint32_t MAX_PERM_SIZE = sizeof(g_permList) / sizeof(PermissionBriefDef);
} // namespace AccessToken
} // namespace Security
} // namespace OHOS
#endif // PERMISSION_DEFINITION_PARSER_H
'''

PERMISSION_NAME_STRING = "const static char PERMISSION_NAME_%i[] = \"%s\";\n"

PERMISSION_LIST_DECLARE = "static PermissionBriefDef g_permList[] = {"

VERSION_STRING = "\nconst static char* PERMISSION_DEFINITION_VERSION = \"%s\";"

PERMISSION_BRIEF_DEFINE_PATTERN = '''
{
    .permissionName = PERMISSION_NAME_%i,
    .grantMode = %s,
    .availableLevel = %s,
    .availableType = %s,
    .provisionEnable = %s,
    .distributedSceneEnable = %s,
    .isKernelEffect = %s,
    .hasValue = %s,
    .isEnable = %s,
    .provisionBypassForSideload = %s
},'''

JSON_VALUE_CONVERT_TO_CPP_DICT = {
    "user_grant": "USER_GRANT",
    "system_grant": "SYSTEM_GRANT",
    "manual_settings": "MANUAL_SETTINGS",
    "normal": "APL_NORMAL",
    "system_basic": "APL_SYSTEM_BASIC",
    "system_core": "APL_SYSTEM_CORE",
}

CONVERT_TARGET_PLATFORM = {
    "phone": "phone",
    "glasses": "wearable",
    "watch": "wearable",
    "wearable": "wearable",
    "tablet": "tablet",
    "pc": "2in1",
    "tv": "tv",
    "car": "car",
    "smarthomehost": "smarthomehost",
}

MAX_PERMISSION_DEFINITION_COUNT = 1800


def check_permission_definition_count(permission_list):
    if len(permission_list) > MAX_PERMISSION_DEFINITION_COUNT:
        raise ValueError(
            "Permission definition count {} exceeds the maximum {}".format(
                len(permission_list), MAX_PERMISSION_DEFINITION_COUNT))


def convert_bool_flag(permission_def_dict, key):
    if key in permission_def_dict and permission_def_dict[key]:
        return "true"
    return "false"


class PermissionDef(object):
    def __init__(self, permission_def_dict, code):
        self.name = permission_def_dict["name"]
        self.grant_mode = JSON_VALUE_CONVERT_TO_CPP_DICT[
            permission_def_dict["grantMode"]]

        self.available_level = JSON_VALUE_CONVERT_TO_CPP_DICT[
            permission_def_dict["availableLevel"]
        ]
        self.available_type = permission_def_dict["availableType"]

        self.provision_enable = convert_bool_flag(permission_def_dict, "provisionEnable")
        self.distributed_scene_enable = convert_bool_flag(permission_def_dict, "distributedSceneEnable")
        self.is_kernel_effect = convert_bool_flag(permission_def_dict, "isKernelEffect")
        self.has_value = convert_bool_flag(permission_def_dict, "hasValue")
        self.provision_bypass_for_sideload = convert_bool_flag(permission_def_dict, "provisionBypassForSideload")

        if self.is_support_device_types(permission_def_dict["since"]) and not "deviceTypes" in permission_def_dict:
            raise Exception("No deviceTypes in permission difinition of {}".format(self.name))

        if "deviceTypes" in permission_def_dict:
            if isinstance(permission_def_dict["deviceTypes"], list) and len(permission_def_dict["deviceTypes"]) > 0:
                self.device_types = permission_def_dict["deviceTypes"]
            else:
                raise Exception("Must be filled with available device type list, name = {}".format(self.name))
        else:
            self.device_types = ["general"]
        if ("general" in self.device_types) and self.is_general_forbidden_version(
                permission_def_dict["since"]):
            raise Exception("'general' is not supported by deviceTypes since 26.1.0, name = {}".format(self.name))
        self.is_enable = "true"

        self.code = code

    def is_support_device_types(self, version):
        if isinstance(version, int):
            if version >= 26:
                raise Exception("The style of version({}, {}) error, should be like 'since 26.0.0'.".format(version, self.name))
            return version >= 20
        elif isinstance(version, str) and version:
            vernum = int(version.split('.')[0])
            if vernum < 26:
                raise Exception("The style of version({}, {}) error, should be like 'since 25'.".format(version, self.name))
            return True
        else:
            raise Exception("Since version({}) error.".format(version))

    def is_general_forbidden_version(self, version):
        if isinstance(version, str):
            parts = version.split('.')
            minor = int(parts[1]) if len(parts) > 1 else 0
            if (int(parts[0]), minor) >= (26, 1):
                return True
        return False

    def dump_permission_name(self):
        return PERMISSION_NAME_STRING % (
            self.code, self.name
        )

    def dump_struct(self):
        entry = PERMISSION_BRIEF_DEFINE_PATTERN % (
            self.code, self.grant_mode, self.available_level,
            self.available_type, self.provision_enable, self.distributed_scene_enable,
            self.is_kernel_effect, self.has_value, self.is_enable,
            self.provision_bypass_for_sideload
        )
        return entry

    def check_device_type(self, target_platform):
        if "general" in self.device_types:
            return True
        if target_platform in self.device_types:
            return True
        return False


def parse_json(path, platform):
    extend_perm = {
        'name': 'ohos.permission.KERNEL_ATM_SELF_USE',
        'grantMode': 'system_grant',
        'availableLevel': 'system_core',
        'availableType': 'SYSTEM',
        'since': 18,
        'deprecated': '',
        'provisionEnable': True,
        'distributedSceneEnable': True,
        'isKernelEffect': True,
        'hasValue': True,
        'provisionBypassForSideload': True
    }

    manual_perm = {
        'name': 'ohos.permission.MANUAL_ATM_SELF_USE',
        'grantMode': 'manual_settings',
        'availableLevel': 'normal',
        'availableType': 'NORMAL',
        'since': 19,
        'deprecated': '',
        'provisionEnable': True,
        'distributedSceneEnable': False,
        'isKernelEffect': False,
        'hasValue': False
    }

    def_list = []
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
        index = 0
        for perm in data["definePermissions"]:
            perm_def = PermissionDef(perm, index)
            perm_def.is_enable = "true" if perm_def.check_device_type(platform) else "false"
            def_list.append(perm_def)
            index += 1
        def_list.append(PermissionDef(extend_perm, index))
        index += 1
        def_list.append(PermissionDef(manual_perm, index))
    return def_list


def convert_to_cpp(path, permission_list, hash_str):
    check_permission_definition_count(permission_list)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    mode = stat.S_IWUSR | stat.S_IRUSR
    with os.fdopen(os.open(path, flags, mode), "w") as f:
        f.write(PERMISSION_DEFINITION_PREFIX)
        for perm in permission_list:
            f.write(perm.dump_permission_name())
        f.write(PERMISSION_LIST_DECLARE)
        for perm in permission_list:
            f.write(perm.dump_struct())
        f.write(PERMISSION_DEFINITION_SUFFIX_1)
        f.write(VERSION_STRING % (hash_str))
        f.write(PERMISSION_DEFINITION_SUFFIX_2)


def parse_args():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output-path', help='the output cpp path', required=True)
    parser.add_argument('--input-json', help='json file for permission difinition', required=True)
    parser.add_argument('--target-platform', help='build target platform', required=True)
    return parser.parse_args()


def get_file_hash(path):
    hash_object = hashlib.sha256()
    with open(path, 'rb') as f:
        while line := f.read(4096):
            hash_object.update(line)
    return hash_object.hexdigest()

if __name__ == "__main__":
    input_args = parse_args()
    curr_platform = "general"
    if input_args.target_platform in CONVERT_TARGET_PLATFORM:
        curr_platform = CONVERT_TARGET_PLATFORM[input_args.target_platform]
    permission_list = parse_json(input_args.input_json, curr_platform)
    hash_str = get_file_hash(input_args.input_json)
    convert_to_cpp(input_args.output_path, permission_list, hash_str)
