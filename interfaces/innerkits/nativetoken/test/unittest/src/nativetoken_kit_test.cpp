/*
 * Copyright (c) 2021-2026 Huawei Device Co., Ltd.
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

#include "nativetoken_kit_test.h"
#include <cerrno>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <string>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>
#include "securec.h"
#include "nativetoken.h"
#include "nativetoken_json_oper.h"
#include "nativetoken_kit.h"
#include "nativetoken_test_common.h"
#undef NORMAL
#include "perm_setproc.h"
#include "perm_setproc_c.h"
#include "spm_setproc.h"
#include "accesstoken_file_util.h"

#define KERN_PERM_TYPE_BOOL 1
#define KERN_PERM_TYPE_INT  2
#define KERN_PERM_DENIED    0
#define KERN_PERM_GRANTED   1

using namespace testing::ext;
using namespace OHOS::Security;

extern NativeTokenList *g_tokenListHead;
extern int32_t g_isNativeTokenInited;
extern uint32_t GetFileBuff(const char *cfg, char **retBuff);

static constexpr uint32_t KERNEL_PERM_BIT_NUM = 32;
static constexpr uint32_t ACCESSTOKEN_UID = 3020;
static const char* TOKEN_ID_CFG_FILE_BACKUP_PATH = "/data/service/el0/access_token/nativetoken.json.test_backup";
static const char* TOKEN_ID_CFG_FILE_LINK_PATH = "/data/service/el0/access_token/nativetoken.json.test_link";
static const char* TOKEN_ID_CFG_FILE_LINK_TARGET_PATH = "/data/service/el0/access_token/nativetoken.json.test_target";

#define KERN_PERM_TYPE_BOOL 1
#define KERN_PERM_TYPE_INT  2
#define KERN_PERM_DENIED    0
#define KERN_PERM_GRANTED   1

class NativeTokenConfigFileGuard {
public:
    bool ReplaceWithDirectory()
    {
        if (!Backup()) {
            return false;
        }
        if (mkdir(TOKEN_ID_CFG_FILE_PATH, S_IRWXU) == 0) {
            return true;
        }
        Restore();
        return false;
    }

    bool ReplaceWithSymbolicLink()
    {
        if (!Backup()) {
            return false;
        }
        if ((unlink(TOKEN_ID_CFG_FILE_LINK_TARGET_PATH) != 0) && (errno != ENOENT)) {
            Restore();
            return false;
        }
        int32_t fd = open(TOKEN_ID_CFG_FILE_LINK_TARGET_PATH, O_RDWR | O_CREAT | O_EXCL,
            S_IRUSR | S_IWUSR);
        if (fd < 0) {
            Restore();
            return false;
        }
        linkTargetCreated_ = true;
        if (close(fd) != 0) {
            Restore();
            return false;
        }
        if (symlink(TOKEN_ID_CFG_FILE_LINK_TARGET_PATH, TOKEN_ID_CFG_FILE_PATH) == 0) {
            return true;
        }
        Restore();
        return false;
    }

    bool ReplaceWithFifo()
    {
        if (!Backup()) {
            return false;
        }
        if (mkfifo(TOKEN_ID_CFG_FILE_PATH, S_IRUSR | S_IWUSR) == 0) {
            return true;
        }
        Restore();
        return false;
    }

    bool ReplaceWithInvalidJson()
    {
        if (!Backup()) {
            return false;
        }
        int32_t fd = open(TOKEN_ID_CFG_FILE_PATH, O_RDWR | O_CREAT | O_TRUNC,
            S_IRUSR | S_IWUSR);
        if (fd < 0) {
            Restore();
            return false;
        }
        const char invalidJson[] = "not-json";
        ssize_t writtenLen = write(fd, invalidJson, sizeof(invalidJson) - 1);
        bool closeSucceeded = (close(fd) == 0);
        if ((writtenLen != static_cast<ssize_t>(sizeof(invalidJson) - 1)) || !closeSucceeded) {
            Restore();
            return false;
        }
        return true;
    }

    ~NativeTokenConfigFileGuard()
    {
        Restore();
    }

private:
    bool Backup()
    {
        if ((unlink(TOKEN_ID_CFG_FILE_BACKUP_PATH) != 0) && (errno != ENOENT)) {
            return false;
        }
        struct stat fileStat = {};
        if (lstat(TOKEN_ID_CFG_FILE_PATH, &fileStat) != 0) {
            return errno == ENOENT;
        }
        if (rename(TOKEN_ID_CFG_FILE_PATH, TOKEN_ID_CFG_FILE_BACKUP_PATH) != 0) {
            return false;
        }
        hasBackup_ = true;
        return true;
    }

    void Restore()
    {
        if (unlink(TOKEN_ID_CFG_FILE_PATH) != 0) {
            (void)rmdir(TOKEN_ID_CFG_FILE_PATH);
        }
        char bakPath[PATH_MAX_LEN + 1] = {0};
        if (GetBakFilePath(TOKEN_ID_CFG_FILE_PATH, bakPath, sizeof(bakPath)) == 0) {
            unlink(bakPath);
        }
        if (hasBackup_) {
            (void)rename(TOKEN_ID_CFG_FILE_BACKUP_PATH, TOKEN_ID_CFG_FILE_PATH);
            hasBackup_ = false;
        }
        if (linkTargetCreated_) {
            (void)unlink(TOKEN_ID_CFG_FILE_LINK_TARGET_PATH);
            linkTargetCreated_ = false;
        }
    }

    bool hasBackup_ = false;
    bool linkTargetCreated_ = false;
};

void TokenLibKitTest::SetUpTestCase()
{
    char bakPath[PATH_MAX_LEN + 1] = {0};
    BackupTokenFile(TOKEN_ID_CFG_FILE_PATH, TOKEN_ID_CFG_FILE_PATH ".testbak");
    if (GetBakFilePath(TOKEN_ID_CFG_FILE_PATH, bakPath, sizeof(bakPath)) == 0) {
        char bakBackup[PATH_MAX_LEN + 1 + 8] = {0};
        int32_t ret = snprintf_s(bakBackup, sizeof(bakBackup), sizeof(bakBackup) - 1,
            "%s.testbak", bakPath);
        if (ret < 0) {
            return;
        }
        BackupTokenFile(bakPath, bakBackup);
    }
}

void TokenLibKitTest::TearDownTestCase()
{
    char bakPath[PATH_MAX_LEN + 1] = {0};
    if (GetBakFilePath(TOKEN_ID_CFG_FILE_PATH, bakPath, sizeof(bakPath)) == 0) {
        char bakBackup[PATH_MAX_LEN + 1 + 8] = {0};
        int32_t ret = snprintf_s(bakBackup, sizeof(bakBackup), sizeof(bakBackup) - 1,
            "%s.testbak", bakPath);
        if (ret < 0) {
            return;
        }
        RestoreTokenFile(bakBackup, bakPath);
        unlink(bakBackup);
    }
    RestoreTokenFile(TOKEN_ID_CFG_FILE_PATH ".testbak", TOKEN_ID_CFG_FILE_PATH);
    unlink(TOKEN_ID_CFG_FILE_PATH ".testbak");
}

void TokenLibKitTest::SetUp()
{
    g_isNativeTokenInited = 0;
    char bakPath[PATH_MAX_LEN + 1] = {0};
    if (GetBakFilePath(TOKEN_ID_CFG_FILE_PATH, bakPath, sizeof(bakPath)) == 0) {
        unlink(bakPath);
    }
}

void TokenLibKitTest::TearDown()
{
    if (g_tokenListHead != nullptr) {
        while (g_tokenListHead->next != nullptr) {
            NativeTokenList *tmp = g_tokenListHead->next;
            g_tokenListHead->next = tmp->next;
            free(tmp);
            tmp = nullptr;
        }
    }
    int cleanupFd = open(TOKEN_ID_CFG_FILE_PATH, O_WRONLY | O_TRUNC | O_CREAT, S_IRUSR | S_IWUSR | S_IRGRP);
    if (cleanupFd >= 0) {
        close(cleanupFd);
    }
    char bakPath[PATH_MAX_LEN + 1] = {0};
    if (GetBakFilePath(TOKEN_ID_CFG_FILE_PATH, bakPath, sizeof(bakPath)) == 0) {
        unlink(bakPath);
    }
}

static void WriteContentToFile(const cJSON *root)
{
    char *jsonString = cJSON_PrintUnformatted(root);
    if (jsonString == nullptr) {
        return;
    }
    int32_t writeRet = AtomicWriteFile(TOKEN_ID_CFG_FILE_PATH, jsonString, strlen(jsonString),
                                       S_IRUSR | S_IWUSR | S_IRGRP);
    ASSERT_EQ(writeRet, 0);
    cJSON_free(jsonString);
}

static void FreeTokenListNode()
{
    if (g_tokenListHead != nullptr && g_tokenListHead->next != nullptr) {
        NativeTokenList *tmp = g_tokenListHead->next;
        while (tmp != nullptr) {
            NativeTokenList *toFree = tmp;
            tmp = tmp->next;
            free(toFree);
        }
        g_tokenListHead->next = nullptr;
    }
}

static void VerifyFileHasValidJson(const char *path)
{
    char *buff = nullptr;
    EXPECT_EQ(GetFileBuff(path, &buff), ATRET_SUCCESS);
    if (buff == nullptr) { return; }
    cJSON *root = cJSON_Parse(buff);
    EXPECT_NE(root, nullptr);
    cJSON_Delete(root);
    free(buff);
}

static void DeleteGoalItemFromRecord(const char *processName, cJSON *record)
{
    cJSON *rec = nullptr;
    int32_t index = -1;
    bool isFound = false;
    cJSON_ArrayForEach(rec, record) {
        index++;
        cJSON *innerProcessName = cJSON_GetObjectItemCaseSensitive(rec, PROCESS_KEY_NAME);
        if ((cJSON_IsString(innerProcessName)) && (innerProcessName->valuestring != nullptr)) {
            if (strcmp(innerProcessName->valuestring, processName) == 0) {
                isFound = true;
                break;
            }
        }
    }
    if (isFound) {
        cJSON_DeleteItemFromArray(record, index);
    }
}

static int32_t DeleteNodeInFile(const char *processName, uint32_t tokenId)
{
    cJSON *record = nullptr;
    char *fileBuff = nullptr;

    if (GetFileBuff(TOKEN_ID_CFG_FILE_PATH, &fileBuff) != ATRET_SUCCESS) {
        return ATRET_FAILED;
    }

    if (fileBuff == nullptr) {
        record = cJSON_CreateArray();
    } else {
        record = cJSON_Parse(fileBuff);
        free(fileBuff);
        fileBuff = nullptr;
    }

    if (record == nullptr) {
        return ATRET_FAILED;
    }

    DeleteGoalItemFromRecord(processName, record);
    WriteContentToFile(record);
    cJSON_Delete(record);
    if (IsKernelSupportSpm()) {
        SpmRemoveEntry(tokenId);
    }
    OHOS::Security::AccessToken::RemovePermissionFromKernel(tokenId);

    return ATRET_SUCCESS;
}

static int32_t DeleteAccessTokenId(const char *processName)
{
    int32_t result = 0;

    if ((g_isNativeTokenInited == 0) && (AtlibInit() != ATRET_SUCCESS)) {
        return INVALID_TOKEN_ID;
    }
    NativeTokenList *tokenNode = g_tokenListHead;
    while (tokenNode->next != nullptr) {
        if (strcmp(tokenNode->next->processName, processName) == 0) {
            result = DeleteNodeInFile(processName, static_cast<uint32_t>(tokenNode->next->tokenId));
            NativeTokenList *tokenNodeA = tokenNode->next;
            tokenNode->next = tokenNode->next->next;
            free(tokenNodeA);
            break;
        }
        tokenNode = tokenNode->next;
    }
    return result;
}

static NativeTokenList *FindTokenNodeByProcessName(const char *processName)
{
    if ((processName == nullptr) || (g_tokenListHead == nullptr)) {
        return nullptr;
    }
    NativeTokenList *tokenNode = g_tokenListHead->next;
    while (tokenNode != nullptr) {
        if (strcmp(tokenNode->processName, processName) == 0) {
            return tokenNode;
        }
        tokenNode = tokenNode->next;
    }
    return nullptr;
}

static bool GetUidFromCfgFileByProcessName(const char *processName, int32_t &uid)
{
    char *fileBuff = nullptr;
    if (GetFileBuff(TOKEN_ID_CFG_FILE_PATH, &fileBuff) != ATRET_SUCCESS) {
        return false;
    }

    cJSON *record = nullptr;
    if (fileBuff == nullptr) {
        record = cJSON_CreateArray();
    } else {
        record = cJSON_Parse(fileBuff);
        free(fileBuff);
        fileBuff = nullptr;
    }
    if (record == nullptr) {
        return false;
    }

    bool found = false;
    cJSON *rec = nullptr;
    cJSON_ArrayForEach(rec, record) {
        cJSON *processNameJson = cJSON_GetObjectItemCaseSensitive(rec, PROCESS_KEY_NAME);
        if (!cJSON_IsString(processNameJson) || (processNameJson->valuestring == nullptr)) {
            continue;
        }
        if (strcmp(processNameJson->valuestring, processName) != 0) {
            continue;
        }

        cJSON *uidJson = cJSON_GetObjectItemCaseSensitive(rec, UID_KEY_NAME);
        if (cJSON_IsNumber(uidJson)) {
            uid = uidJson->valueint;
            found = true;
        }
        break;
    }
    cJSON_Delete(record);
    return found;
}

int32_t Start(const char *processName)
{
    const char **dcapArray = new (std::nothrow) const char *[2];
    if (dcapArray == nullptr) {
        return 0;
    }
    dcapArray[0] = "AT_CAP";
    dcapArray[1] = "ST_CAP";
    uint64_t tokenId;
    const char **permArray = new (std::nothrow) const char *[2];
    if (permArray == nullptr) {
        return 0;
    }
    permArray[0] = "ohos.permission.test1";
    permArray[1] = "ohos.permission.test2";
    const char **acls = new (std::nothrow) const char *[1];
    if (acls == nullptr) {
        return 0;
    }
    acls[0] = "ohos.permission.test1";
    NativeTokenInfoParams infoInstance = {
        .dcapsNum = 2,
        .permsNum = 2,
        .aclsNum = 1,
        .dcaps = dcapArray,
        .perms = permArray,
        .acls = acls,
        .processName = processName,
        .aplStr = "system_core",
    };
    tokenId = GetAccessTokenId(&infoInstance);
    delete[] dcapArray;
    delete[] permArray;
    delete[] acls;
    return tokenId;
}

/**
 * @tc.name: AtlibInitJsonDirectory001
 * @tc.desc: Verify that init recovers an empty directory at the config file path.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TokenLibKitTest, AtlibInitJsonDirectory001, TestSize.Level0)
{
    NativeTokenConfigFileGuard configFileGuard;
    ASSERT_TRUE(configFileGuard.ReplaceWithDirectory());

    struct stat backupStat = {};
    ASSERT_EQ(lstat(TOKEN_ID_CFG_FILE_BACKUP_PATH, &backupStat), 0);
    ASSERT_TRUE(S_ISREG(backupStat.st_mode));

    struct stat fileStat = {};
    ASSERT_EQ(lstat(TOKEN_ID_CFG_FILE_PATH, &fileStat), 0);
    ASSERT_TRUE(S_ISDIR(fileStat.st_mode));

    ASSERT_EQ(AtlibInit(), ATRET_SUCCESS);
    ASSERT_EQ(lstat(TOKEN_ID_CFG_FILE_PATH, &fileStat), 0);
    ASSERT_TRUE(S_ISREG(fileStat.st_mode));
    ASSERT_EQ(fileStat.st_size, 0);

    char *fileBuff = nullptr;
    ASSERT_EQ(GetFileBuff(TOKEN_ID_CFG_FILE_PATH, &fileBuff), ATRET_SUCCESS);
    ASSERT_EQ(fileBuff, nullptr);
}

/**
 * @tc.name: GetAccessTokenIdJsonDirectory001
 * @tc.desc: Verify that a config path replaced by a directory is recovered before creating a token.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TokenLibKitTest, GetAccessTokenIdJsonDirectory001, TestSize.Level0)
{
    NativeTokenConfigFileGuard configFileGuard;
    ASSERT_TRUE(configFileGuard.ReplaceWithDirectory());

    struct stat backupStat = {};
    ASSERT_EQ(lstat(TOKEN_ID_CFG_FILE_BACKUP_PATH, &backupStat), 0);
    ASSERT_TRUE(S_ISREG(backupStat.st_mode));

    uint64_t tokenId = Start("GetAccessTokenIdJsonDirectory001");
    ASSERT_NE(tokenId, 0);
    struct stat fileStat = {};
    ASSERT_EQ(lstat(TOKEN_ID_CFG_FILE_PATH, &fileStat), 0);
    ASSERT_TRUE(S_ISREG(fileStat.st_mode));
    ASSERT_EQ(DeleteAccessTokenId("GetAccessTokenIdJsonDirectory001"), ATRET_SUCCESS);
}

/**
 * @tc.name: GetAccessTokenIdJsonDirectoryDataLoss001
 * @tc.desc: Verify that a directory config is recovered from backup, preserving native token IDs after a restart.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TokenLibKitTest, GetAccessTokenIdJsonDirectoryDataLoss001, TestSize.Level0)
{
    const char *processName = "GetAccessTokenIdJsonDirectoryDataLoss001";
    uint64_t originalTokenId = Start(processName);
    ASSERT_NE(originalTokenId, 0);

    {
        NativeTokenConfigFileGuard configFileGuard;
        ASSERT_TRUE(configFileGuard.ReplaceWithDirectory());
        struct stat backupStat = {};
        ASSERT_EQ(lstat(TOKEN_ID_CFG_FILE_BACKUP_PATH, &backupStat), 0);
        ASSERT_TRUE(S_ISREG(backupStat.st_mode));

        pid_t pid = fork();
        ASSERT_GE(pid, 0);
        if (pid == 0) {
            g_isNativeTokenInited = 0;
            uint64_t recoveredTokenId = Start(processName);
            _exit((recoveredTokenId != 0) && (recoveredTokenId == originalTokenId) ? 0 : 1);
        }
        int32_t status = 0;
        ASSERT_EQ(waitpid(pid, &status, 0), pid);
        ASSERT_TRUE(WIFEXITED(status));
        ASSERT_EQ(WEXITSTATUS(status), 0);
    }

    ASSERT_EQ(DeleteAccessTokenId(processName), ATRET_SUCCESS);
}

/**
 * @tc.name: GetFileBuffSymbolicLink001
 * @tc.desc: Verify that a symbolic link is rejected without reading its target.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TokenLibKitTest, GetFileBuffSymbolicLink001, TestSize.Level0)
{
    ASSERT_EQ(AtlibInit(), ATRET_SUCCESS);
    ASSERT_TRUE((unlink(TOKEN_ID_CFG_FILE_LINK_PATH) == 0) || (errno == ENOENT));
    ASSERT_TRUE((unlink(TOKEN_ID_CFG_FILE_LINK_TARGET_PATH) == 0) || (errno == ENOENT));
    int32_t fd = open(TOKEN_ID_CFG_FILE_LINK_TARGET_PATH, O_RDWR | O_CREAT, S_IRUSR | S_IWUSR);
    ASSERT_GE(fd, 0);
    ASSERT_EQ(close(fd), 0);
    ASSERT_EQ(symlink(TOKEN_ID_CFG_FILE_LINK_TARGET_PATH, TOKEN_ID_CFG_FILE_LINK_PATH), 0);

    char *fileBuff = nullptr;
    EXPECT_NE(GetFileBuff(TOKEN_ID_CFG_FILE_LINK_PATH, &fileBuff), ATRET_SUCCESS);

    ASSERT_EQ(unlink(TOKEN_ID_CFG_FILE_LINK_PATH), 0);
    ASSERT_EQ(unlink(TOKEN_ID_CFG_FILE_LINK_TARGET_PATH), 0);
}

/**
 * @tc.name: GetFileBuffNullConfig001
 * @tc.desc: Verify that a null config path is rejected.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TokenLibKitTest, GetFileBuffNullConfig001, TestSize.Level0)
{
    ASSERT_EQ(AtlibInit(), ATRET_SUCCESS);
    char *fileBuff = nullptr;
    EXPECT_NE(GetFileBuff(nullptr, &fileBuff), ATRET_SUCCESS);
}

/**
 * @tc.name: GetFileBuffNullBuffer001
 * @tc.desc: Verify that a null output buffer is rejected.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TokenLibKitTest, GetFileBuffNullBuffer001, TestSize.Level0)
{
    ASSERT_EQ(AtlibInit(), ATRET_SUCCESS);
    EXPECT_NE(GetFileBuff(TOKEN_ID_CFG_FILE_PATH, nullptr), ATRET_SUCCESS);
}

/**
 * @tc.name: GetFileBuffLstatFailed001
 * @tc.desc: Verify that a missing config path is handled when lstat fails.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TokenLibKitTest, GetFileBuffLstatFailed001, TestSize.Level0)
{
    ASSERT_EQ(AtlibInit(), ATRET_SUCCESS);
    const char *missingPath = "/data/service/el0/access_token/missing_dir/nativetoken.json";
    char *fileBuff = nullptr;
    EXPECT_EQ(GetFileBuff(missingPath, &fileBuff), ATRET_SUCCESS);
    EXPECT_EQ(fileBuff, nullptr);
}

/**
 * @tc.name: GetAccessTokenIdJsonSymbolicLink001
 * @tc.desc: Verify that a config symbolic link is replaced with a regular file.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TokenLibKitTest, GetAccessTokenIdJsonSymbolicLink001, TestSize.Level0)
{
    NativeTokenConfigFileGuard configFileGuard;
    ASSERT_TRUE(configFileGuard.ReplaceWithSymbolicLink());
    struct stat backupStat = {};
    ASSERT_EQ(lstat(TOKEN_ID_CFG_FILE_BACKUP_PATH, &backupStat), 0);
    ASSERT_TRUE(S_ISREG(backupStat.st_mode));

    uint64_t tokenId = Start("GetAccessTokenIdJsonSymbolicLink001");
    ASSERT_NE(tokenId, 0);
    struct stat fileStat = {};
    ASSERT_EQ(lstat(TOKEN_ID_CFG_FILE_PATH, &fileStat), 0);
    ASSERT_TRUE(S_ISREG(fileStat.st_mode));
    ASSERT_EQ(lstat(TOKEN_ID_CFG_FILE_LINK_TARGET_PATH, &fileStat), 0);
    ASSERT_TRUE(S_ISREG(fileStat.st_mode));
    ASSERT_EQ(DeleteAccessTokenId("GetAccessTokenIdJsonSymbolicLink001"), ATRET_SUCCESS);
}

/**
 * @tc.name: GetAccessTokenIdJsonFifo001
 * @tc.desc: Verify that a config FIFO is replaced with a regular file.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TokenLibKitTest, GetAccessTokenIdJsonFifo001, TestSize.Level0)
{
    NativeTokenConfigFileGuard configFileGuard;
    ASSERT_TRUE(configFileGuard.ReplaceWithFifo());
    struct stat backupStat = {};
    ASSERT_EQ(lstat(TOKEN_ID_CFG_FILE_BACKUP_PATH, &backupStat), 0);
    ASSERT_TRUE(S_ISREG(backupStat.st_mode));

    uint64_t tokenId = Start("GetAccessTokenIdJsonFifo001");
    ASSERT_NE(tokenId, 0);
    struct stat fileStat = {};
    ASSERT_EQ(lstat(TOKEN_ID_CFG_FILE_PATH, &fileStat), 0);
    ASSERT_TRUE(S_ISREG(fileStat.st_mode));
    ASSERT_EQ(DeleteAccessTokenId("GetAccessTokenIdJsonFifo001"), ATRET_SUCCESS);
}

/**
 * @tc.name: GetAccessTokenIdJsonInvalidContent001
 * @tc.desc: Verify that invalid JSON content is cleared during initialization.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TokenLibKitTest, GetAccessTokenIdJsonInvalidContent001, TestSize.Level0)
{
    NativeTokenConfigFileGuard configFileGuard;
    ASSERT_TRUE(configFileGuard.ReplaceWithInvalidJson());
    struct stat backupStat = {};
    ASSERT_EQ(lstat(TOKEN_ID_CFG_FILE_BACKUP_PATH, &backupStat), 0);
    ASSERT_TRUE(S_ISREG(backupStat.st_mode));

    ASSERT_EQ(AtlibInit(), ATRET_SUCCESS);
    struct stat fileStat = {};
    ASSERT_EQ(lstat(TOKEN_ID_CFG_FILE_PATH, &fileStat), 0);
    ASSERT_TRUE(S_ISREG(fileStat.st_mode));
    ASSERT_EQ(fileStat.st_size, 0);
}

/**
 * @tc.name: GetAccessTokenIdLockDirectory001
 * @tc.desc: Verify that a lock path replaced by a directory is recovered before creating a token.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TokenLibKitTest, GetAccessTokenIdLockDirectory001, TestSize.Level0)
{
    ASSERT_TRUE((unlink(TOKEN_ID_CFG_FILE_LOCK_PATH) == 0) || (errno == ENOENT));
    ASSERT_EQ(mkdir(TOKEN_ID_CFG_FILE_LOCK_PATH, S_IRWXU), 0);

    uint64_t tokenId = Start("GetAccessTokenIdLockDirectory001");
    ASSERT_NE(tokenId, 0);
    struct stat fileStat = {};
    ASSERT_EQ(lstat(TOKEN_ID_CFG_FILE_LOCK_PATH, &fileStat), 0);
    ASSERT_TRUE(S_ISREG(fileStat.st_mode));
    ASSERT_EQ(DeleteAccessTokenId("GetAccessTokenIdLockDirectory001"), ATRET_SUCCESS);
}

/**
 * @tc.name: GetAccessTokenId001
 * @tc.desc: cannot getAccessTokenId with invalid processName.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TokenLibKitTest, GetAccessTokenId001, TestSize.Level0)
{
    const char **dcaps = new (std::nothrow) const char *[2];
    ASSERT_NE(dcaps, nullptr);
    dcaps[0] = "AT_CAP";
    dcaps[1] = "ST_CAP";
    int32_t dcapNum = 2;
    uint64_t tokenId;
    const char **perms = new (std::nothrow) const char *[2];
    ASSERT_NE(perms, nullptr);
    perms[0] = "ohos.permission.test1";
    perms[1] = "ohos.permission.test2";
    NativeTokenInfoParams infoInstance = {
        .dcapsNum = dcapNum,
        .permsNum = 2,
        .aclsNum = 0,
        .dcaps = dcaps,
        .perms = perms,
        .acls = nullptr,
        .aplStr = "system_core",
    };
    infoInstance.processName = "";
    tokenId = GetAccessTokenId(&infoInstance);
    ASSERT_EQ(tokenId, 0);
    infoInstance.processName = nullptr;
    tokenId = GetAccessTokenId(&infoInstance);
    ASSERT_EQ(tokenId, 0);

    /* 257 is invalid processName length */
    const std::string invalidProcName (257, 'x');
    infoInstance.processName = invalidProcName.c_str();
    tokenId = GetAccessTokenId(&infoInstance);
    ASSERT_EQ(tokenId, 0);

    /* 255 is valid processName length */
    const std::string validProcName01 (255, 'x');
    infoInstance.processName = validProcName01.c_str();
    tokenId = GetAccessTokenId(&infoInstance);
    ASSERT_NE(tokenId, 0);
    ASSERT_EQ(DeleteAccessTokenId(infoInstance.processName), 0);

    /* 256 is valid processName length */
    const std::string validProcName02 (256, 'x');
    infoInstance.processName = validProcName02.c_str();
    tokenId = GetAccessTokenId(&infoInstance);
    ASSERT_NE(tokenId, 0);
    ASSERT_EQ(DeleteAccessTokenId(infoInstance.processName), 0);
    delete[] dcaps;
    delete[] perms;
}

/**
 * @tc.name: GetAccessTokenId002
 * @tc.desc: cannot getAccessTokenId with invalid dcapNum.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TokenLibKitTest, GetAccessTokenId002, TestSize.Level0)
{
    const char **dcaps = new (std::nothrow) const char *[32];
    ASSERT_NE(dcaps, nullptr);
    dcaps[0] = "AT_CAP";
    dcaps[1] = "ST_CAP";
    int32_t dcapNum = -1;
    uint64_t tokenId;
    NativeTokenInfoParams infoInstance = {
        .permsNum = 0,
        .aclsNum = 0,
        .dcaps = dcaps,
        .perms = nullptr,
        .aplStr = "system_core",
    };
    infoInstance.dcapsNum = dcapNum;
    infoInstance.processName = "GetAccessTokenId002";
    tokenId = GetAccessTokenId(&infoInstance);
    ASSERT_EQ(tokenId, 0);

    /* 33 is invalid dcapNum */
    dcapNum = 33;
    infoInstance.dcapsNum = dcapNum;
    infoInstance.processName = "GetAccessTokenId002_00";
    tokenId = GetAccessTokenId(&infoInstance);
    ASSERT_EQ(tokenId, 0);

    for (int32_t i = 0; i < 32; i++) {
        dcaps[i] = "AT_CAP";
    }
    /* 32 is valid dcapNum */
    dcapNum = 32;
    infoInstance.dcapsNum = dcapNum;
    infoInstance.processName = "GetAccessTokenId002_01";
    tokenId = GetAccessTokenId(&infoInstance);
    ASSERT_NE(tokenId, 0);
    ASSERT_EQ(DeleteAccessTokenId(infoInstance.processName), 0);

    /* 31 is valid dcapNum */
    dcapNum = 31;
    infoInstance.dcapsNum = dcapNum;
    infoInstance.processName = "GetAccessTokenId002_02";
    tokenId = GetAccessTokenId(&infoInstance);
    ASSERT_NE(tokenId, 0);
    ASSERT_EQ(DeleteAccessTokenId(infoInstance.processName), 0);

    delete[] dcaps;
}

/**
 * @tc.name: GetAccessTokenId003
 * @tc.desc: cannot getAccessTokenId with invalid dcaps.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TokenLibKitTest, GetAccessTokenId003, TestSize.Level0)
{
    const char **dcaps = new (std::nothrow) const char *[2];
    ASSERT_NE(dcaps, nullptr);
    dcaps[0] = "AT_CAP";
    dcaps[1] = "ST_CAP";
    NativeTokenInfoParams infoInstance = {
        .dcapsNum = 2,
        .permsNum = 0,
        .aclsNum = 0,
        .dcaps = dcaps,
        .perms = nullptr,
        .aplStr = "system_core",
    };
    infoInstance.dcaps = nullptr;
    infoInstance.processName = "GetAccessTokenId003";
    uint64_t tokenId = GetAccessTokenId(&infoInstance);
    ASSERT_EQ(tokenId, 0);

    int32_t dcapNum = 0;
    infoInstance.dcapsNum = dcapNum;
    infoInstance.dcaps = nullptr;
    infoInstance.processName = "GetAccessTokenId003_01";
    tokenId = GetAccessTokenId(&infoInstance);
    ASSERT_NE(tokenId, 0);
    ASSERT_EQ(DeleteAccessTokenId(infoInstance.processName), 0);

    dcapNum = 2;
    /* 1025 is invalid dcap length */
    const std::string invalidDcap (1025, 'x');
    dcaps[0] = invalidDcap.c_str();
    infoInstance.dcapsNum = dcapNum;
    infoInstance.dcaps = dcaps;
    infoInstance.processName = "GetAccessTokenId003_02";
    tokenId = GetAccessTokenId(&infoInstance);
    ASSERT_EQ(tokenId, 0);

    /* 1024 is valid dcap length */
    const std::string validDcap01 (1024, 'x');
    dcaps[0] = validDcap01.c_str();
    infoInstance.dcapsNum = dcapNum;
    infoInstance.dcaps = dcaps;
    infoInstance.processName = "GetAccessTokenId003_03";
    tokenId = GetAccessTokenId(&infoInstance);
    ASSERT_NE(tokenId, 0);
    ASSERT_EQ(DeleteAccessTokenId(infoInstance.processName), 0);

    /* 1023 is valid dcap length */
    const std::string validDcap02 (1023, 'x');
    dcaps[0] = validDcap02.c_str();
    infoInstance.dcapsNum = dcapNum;
    infoInstance.dcaps = dcaps;
    infoInstance.processName = "GetAccessTokenId003_04";
    tokenId = GetAccessTokenId(&infoInstance);
    ASSERT_NE(tokenId, 0);
    ASSERT_EQ(DeleteAccessTokenId(infoInstance.processName), 0);

    delete[] dcaps;
}

/**
 * @tc.name: GetAccessTokenId004
 * @tc.desc: cannot getAccessTokenId with invalid APL.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TokenLibKitTest, GetAccessTokenId004, TestSize.Level0)
{
    const char **dcaps = new (std::nothrow) const char *[2];
    ASSERT_NE(dcaps, nullptr);
    dcaps[0] = "AT_CAP";
    dcaps[1] = "ST_CAP";
    int32_t dcapNum = 2;
    uint64_t tokenId;
    NativeTokenInfoParams infoInstance = {
        .dcapsNum = dcapNum,
        .permsNum = 0,
        .aclsNum = 0,
        .dcaps = dcaps,
        .perms = nullptr,
        .processName = "GetAccessTokenId003",
    };

    infoInstance.aplStr = nullptr,
    tokenId = GetAccessTokenId(&infoInstance);
    ASSERT_EQ(tokenId, 0);

    infoInstance.aplStr = "system_invalid",
    tokenId = GetAccessTokenId(&infoInstance);
    ASSERT_EQ(tokenId, 0);

    delete[] dcaps;
}

/**
 * @tc.name: GetAccessTokenId005
 * @tc.desc: Get AccessTokenId successfully.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TokenLibKitTest, GetAccessTokenId005, TestSize.Level0)
{
    uint64_t tokenId01 = Start("GetAccessTokenId005");
    ASSERT_NE(tokenId01, 0);
    uint64_t tokenId02 = Start("GetAccessTokenId005");
    ASSERT_NE(tokenId02, 0);

    ASSERT_EQ(tokenId01, tokenId02);
    ASSERT_EQ(DeleteAccessTokenId("GetAccessTokenId005"), 0);
}

/**
 * @tc.name: GetAccessTokenId006
 * @tc.desc: Get AccessTokenId with new processName and check g_tokenListHead.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TokenLibKitTest, GetAccessTokenId006, TestSize.Level0)
{
    uint64_t tokenID;
    tokenID = Start("GetAccessTokenId006");
    ASSERT_NE(tokenID, 0);

    char *fileBuff = nullptr;
    uint32_t ret = GetFileBuff(TOKEN_ID_CFG_FILE_PATH, &fileBuff);
    ASSERT_EQ(ret, ATRET_SUCCESS);
    string s = "GetAccessTokenId006";
    char *pos = strstr(fileBuff, s.c_str());
    ASSERT_NE(pos, nullptr);
    ASSERT_EQ(DeleteAccessTokenId("GetAccessTokenId006"), 0);
}

/**
 * @tc.name: GetAccessTokenId007
 * @tc.desc: cannot getAccessTokenId with invalid dcapNum.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TokenLibKitTest, GetAccessTokenId007, TestSize.Level0)
{
    const char **perms = new (std::nothrow) const char *[MAX_PERM_NUM];
    ASSERT_NE(perms, nullptr);
    perms[0] = "ohos.permission.test1";
    perms[1] = "ohos.permission.test2";
    int32_t permsNum = -1;
    uint64_t tokenId;
    NativeTokenInfoParams infoInstance = {
        .dcapsNum = 0,
        .aclsNum = 0,
        .dcaps = nullptr,
        .perms = perms,
        .aplStr = "system_core",
    };

    infoInstance.permsNum = permsNum;
    infoInstance.processName = "GetAccessTokenId007";
    tokenId = GetAccessTokenId(&infoInstance);
    ASSERT_EQ(tokenId, 0);

    permsNum = MAX_PERM_NUM + 1;
    infoInstance.permsNum = permsNum;
    infoInstance.processName = "GetAccessTokenId007_00";
    tokenId = GetAccessTokenId(&infoInstance);
    ASSERT_EQ(tokenId, 0);

    for (int32_t i = 0; i < MAX_PERM_NUM; i++) {
        perms[i] = "ohos.permission.test";
    }

    permsNum = MAX_PERM_NUM;
    infoInstance.permsNum = permsNum;
    infoInstance.processName = "GetAccessTokenId007_01";
    tokenId = GetAccessTokenId(&infoInstance);
    ASSERT_NE(tokenId, 0);
    ASSERT_EQ(DeleteAccessTokenId("GetAccessTokenId007_01"), 0);

    permsNum = MAX_PERM_NUM - 1;
    infoInstance.permsNum = permsNum;
    infoInstance.processName = "GetAccessTokenId007_02";
    tokenId = GetAccessTokenId(&infoInstance);
    ASSERT_NE(tokenId, 0);
    ASSERT_EQ(DeleteAccessTokenId("GetAccessTokenId007_02"), 0);

    delete[] perms;
}

/**
 * @tc.name: GetAccessTokenId008
 * @tc.desc: Get AccessTokenId with new processName.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TokenLibKitTest, GetAccessTokenId008, TestSize.Level0)
{
    const char **dcaps = new (std::nothrow) const char *[2];
    ASSERT_NE(dcaps, nullptr);
    uint64_t tokenId;
    const char **acls = new (std::nothrow) const char *[2];
    ASSERT_NE(acls, nullptr);
    const char **perms = new (std::nothrow) const char *[2];
    ASSERT_NE(perms, nullptr);
    perms[0] = "ohos.permission.test1";
    perms[1] = "ohos.permission.test2";
    acls[0] = "ohos.permission.test1";
    acls[1] = "ohos.permission.test2";
    dcaps[0] = "AT_CAP";
    dcaps[1] = "ST_CAP";
    int32_t size = 2;
    NativeTokenInfoParams infoInstance = {
        .dcapsNum = size,
        .permsNum = size,
        .aclsNum = size,
        .dcaps = dcaps,
        .perms = perms,
        .acls = acls,
        .processName = "GetAccessTokenId008",
        .aplStr = "system_core",
    };
    tokenId = GetAccessTokenId(&infoInstance);
    ASSERT_NE(tokenId, 0);
    ASSERT_EQ(DeleteAccessTokenId("GetAccessTokenId008"), 0);

    delete[] perms;
    delete[] dcaps;
    delete[] acls;
}

static void ParseAclsFromJson(cJSON *aclsJson, std::vector<std::string>& acls)
{
    if (!cJSON_IsArray(aclsJson)) {
        return;
    }
    cJSON *aclJson = nullptr;
    cJSON_ArrayForEach(aclJson, aclsJson) {
        if (cJSON_IsString(aclJson) && (aclJson->valuestring != nullptr)) {
            acls.emplace_back(aclJson->valuestring);
        }
    }
}

static bool GetAclsFromCfgFileByProcessName(const char *processName, std::vector<std::string>& acls)
{
    acls.clear();
    char *fileBuff = nullptr;
    if (GetFileBuff(TOKEN_ID_CFG_FILE_PATH, &fileBuff) != ATRET_SUCCESS) {
        return false;
    }

    cJSON *record = nullptr;
    if (fileBuff == nullptr) {
        return false;
    }
    record = cJSON_Parse(fileBuff);
    free(fileBuff);
    fileBuff = nullptr;
    if (record == nullptr) {
        return false;
    }

    bool found = false;
    cJSON *rec = nullptr;
    cJSON_ArrayForEach(rec, record) {
        cJSON *processNameJson = cJSON_GetObjectItemCaseSensitive(rec, PROCESS_KEY_NAME);
        if (!cJSON_IsString(processNameJson) || (processNameJson->valuestring == nullptr)) {
            continue;
        }
        if (strcmp(processNameJson->valuestring, processName) != 0) {
            continue;
        }

        cJSON *aclsJson = cJSON_GetObjectItemCaseSensitive(rec, ACLS_KEY_NAME);
        ParseAclsFromJson(aclsJson, acls);
        found = true;
        break;
    }
    cJSON_Delete(record);
    return found;
}

/**
 * @tc.name: GetAccessTokenIdAclUpdate001
 * @tc.desc: update token info in list and cfg file when only acls are changed.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TokenLibKitTest, GetAccessTokenIdAclUpdate001, TestSize.Level0)
{
    const char **perms = new (std::nothrow) const char *[2];
    ASSERT_NE(perms, nullptr);
    perms[0] = "ohos.permission.test1";
    perms[1] = "ohos.permission.test2";
    const char **acls = new (std::nothrow) const char *[1];
    ASSERT_NE(acls, nullptr);
    acls[0] = "ohos.permission.test1";

    NativeTokenInfoParams infoInstance = {
        .dcapsNum = 0,
        .permsNum = 2,
        .aclsNum = 0,
        .dcaps = nullptr,
        .perms = perms,
        .acls = nullptr,
        .processName = "GetAccessTokenIdAclUpdate001",
        .aplStr = "system_core",
    };
    uint64_t tokenId = GetAccessTokenId(&infoInstance);
    ASSERT_NE(tokenId, 0);

    /* only acls are changed: apl, dcaps, perms and uid keep the same */
    infoInstance.aclsNum = 1;
    infoInstance.acls = acls;
    uint64_t tokenIdUpdated = GetAccessTokenId(&infoInstance);
    ASSERT_EQ(tokenIdUpdated, tokenId);

    NativeTokenList *tokenNode = FindTokenNodeByProcessName("GetAccessTokenIdAclUpdate001");
    ASSERT_NE(tokenNode, nullptr);
    ASSERT_EQ(tokenNode->aclsNum, 1);
    ASSERT_STREQ(tokenNode->acls[0], "ohos.permission.test1");

    std::vector<std::string> aclsInFile;
    ASSERT_TRUE(GetAclsFromCfgFileByProcessName("GetAccessTokenIdAclUpdate001", aclsInFile));
    ASSERT_EQ(aclsInFile.size(), static_cast<size_t>(1));
    ASSERT_EQ(aclsInFile[0], "ohos.permission.test1");

    ASSERT_EQ(DeleteAccessTokenId("GetAccessTokenIdAclUpdate001"), 0);

    delete[] perms;
    delete[] acls;
}

/**
 * @tc.name: GetAccessTokenIdAclUpdate002
 * @tc.desc: update token info when acl content changes with the same count, or acls are removed.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TokenLibKitTest, GetAccessTokenIdAclUpdate002, TestSize.Level0)
{
    const char **perms = new (std::nothrow) const char *[2];
    ASSERT_NE(perms, nullptr);
    perms[0] = "ohos.permission.test1";
    perms[1] = "ohos.permission.test2";
    const char **acls = new (std::nothrow) const char *[1];
    ASSERT_NE(acls, nullptr);
    acls[0] = "ohos.permission.test1";

    NativeTokenInfoParams infoInstance = {
        .dcapsNum = 0,
        .permsNum = 2,
        .aclsNum = 1,
        .dcaps = nullptr,
        .perms = perms,
        .acls = acls,
        .processName = "GetAccessTokenIdAclUpdate002",
        .aplStr = "system_core",
    };
    uint64_t tokenId = GetAccessTokenId(&infoInstance);
    ASSERT_NE(tokenId, 0);

    /* acl content changes, count keeps the same */
    acls[0] = "ohos.permission.test2";
    uint64_t tokenIdUpdated = GetAccessTokenId(&infoInstance);
    ASSERT_EQ(tokenIdUpdated, tokenId);

    NativeTokenList *tokenNode = FindTokenNodeByProcessName("GetAccessTokenIdAclUpdate002");
    ASSERT_NE(tokenNode, nullptr);
    ASSERT_EQ(tokenNode->aclsNum, 1);
    ASSERT_STREQ(tokenNode->acls[0], "ohos.permission.test2");

    std::vector<std::string> aclsInFile;
    ASSERT_TRUE(GetAclsFromCfgFileByProcessName("GetAccessTokenIdAclUpdate002", aclsInFile));
    ASSERT_EQ(aclsInFile.size(), static_cast<size_t>(1));
    ASSERT_EQ(aclsInFile[0], "ohos.permission.test2");

    /* acls are removed */
    infoInstance.aclsNum = 0;
    infoInstance.acls = nullptr;
    tokenIdUpdated = GetAccessTokenId(&infoInstance);
    ASSERT_EQ(tokenIdUpdated, tokenId);

    tokenNode = FindTokenNodeByProcessName("GetAccessTokenIdAclUpdate002");
    ASSERT_NE(tokenNode, nullptr);
    ASSERT_EQ(tokenNode->aclsNum, 0);

    ASSERT_TRUE(GetAclsFromCfgFileByProcessName("GetAccessTokenIdAclUpdate002", aclsInFile));
    ASSERT_TRUE(aclsInFile.empty());

    ASSERT_EQ(DeleteAccessTokenId("GetAccessTokenIdAclUpdate002"), 0);

    delete[] perms;
    delete[] acls;
}

/**
 * @tc.name: GetAccessTokenIdAclUpdate003
 * @tc.desc: cfg file is not rewritten when token info keeps unchanged.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TokenLibKitTest, GetAccessTokenIdAclUpdate003, TestSize.Level0)
{
    const char **perms = new (std::nothrow) const char *[2];
    ASSERT_NE(perms, nullptr);
    perms[0] = "ohos.permission.test1";
    perms[1] = "ohos.permission.test2";
    const char **acls = new (std::nothrow) const char *[1];
    ASSERT_NE(acls, nullptr);
    acls[0] = "ohos.permission.test1";

    /* process with non-empty acls: identical info should not rewrite cfg file */
    NativeTokenInfoParams infoInstance = {
        .dcapsNum = 0,
        .permsNum = 2,
        .aclsNum = 1,
        .dcaps = nullptr,
        .perms = perms,
        .acls = acls,
        .processName = "GetAccessTokenIdAclUpdate003",
        .aplStr = "system_core",
    };
    uint64_t tokenId = GetAccessTokenId(&infoInstance);
    ASSERT_NE(tokenId, 0);

    struct stat statBefore = {0};
    ASSERT_EQ(stat(TOKEN_ID_CFG_FILE_PATH, &statBefore), 0);
    ASSERT_EQ(GetAccessTokenId(&infoInstance), tokenId);
    struct stat statAfter = {0};
    ASSERT_EQ(stat(TOKEN_ID_CFG_FILE_PATH, &statAfter), 0);
    ASSERT_EQ(statBefore.st_mtim.tv_sec, statAfter.st_mtim.tv_sec);
    ASSERT_EQ(statBefore.st_mtim.tv_nsec, statAfter.st_mtim.tv_nsec);

    /* process with no acls: identical info should not rewrite cfg file */
    infoInstance.aclsNum = 0;
    infoInstance.acls = nullptr;
    infoInstance.processName = "GetAccessTokenIdAclUpdate003_00";
    uint64_t tokenIdNoAcl = GetAccessTokenId(&infoInstance);
    ASSERT_NE(tokenIdNoAcl, 0);

    ASSERT_EQ(stat(TOKEN_ID_CFG_FILE_PATH, &statBefore), 0);
    ASSERT_EQ(GetAccessTokenId(&infoInstance), tokenIdNoAcl);
    ASSERT_EQ(stat(TOKEN_ID_CFG_FILE_PATH, &statAfter), 0);
    ASSERT_EQ(statBefore.st_mtim.tv_sec, statAfter.st_mtim.tv_sec);
    ASSERT_EQ(statBefore.st_mtim.tv_nsec, statAfter.st_mtim.tv_nsec);

    ASSERT_EQ(DeleteAccessTokenId("GetAccessTokenIdAclUpdate003"), 0);
    ASSERT_EQ(DeleteAccessTokenId("GetAccessTokenIdAclUpdate003_00"), 0);

    delete[] perms;
    delete[] acls;
}

/**
 * @tc.name: GetAccessTokenId009
 * @tc.desc: cannot getAccessTokenId with invalid perms.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TokenLibKitTest, GetAccessTokenId009, TestSize.Level0)
{
    const char **perms = new (std::nothrow) const char *[2];
    ASSERT_NE(perms, nullptr);
    perms[0] = "AT_CAP";
    perms[1] = "ST_CAP";
    int32_t permsNum = 2;
    uint64_t tokenId;
    NativeTokenInfoParams infoInstance = {
        .dcapsNum = 0,
        .dcaps = nullptr,
        .aplStr = "system_core",
    };

    infoInstance.permsNum = permsNum;
    infoInstance.perms = nullptr;
    infoInstance.processName = "GetAccessTokenId009";
    tokenId = GetAccessTokenId(&infoInstance);
    ASSERT_EQ(tokenId, 0);

    permsNum = 0;
    infoInstance.permsNum = permsNum;
    infoInstance.perms = nullptr;
    infoInstance.processName = "GetAccessTokenId009_01";
    tokenId = GetAccessTokenId(&infoInstance);
    ASSERT_NE(tokenId, 0);
    ASSERT_EQ(DeleteAccessTokenId("GetAccessTokenId009_01"), 0);

    permsNum = 2;
    /* 1025 is invalid dcap length */
    const std::string invalidDcap (MAX_PERM_LEN + 1, 'x');
    perms[0] = invalidDcap.c_str();
    infoInstance.permsNum = permsNum;
    infoInstance.perms = perms;
    infoInstance.processName = "GetAccessTokenId009_02";
    tokenId = GetAccessTokenId(&infoInstance);
    ASSERT_EQ(tokenId, 0);

    const std::string validDcap01 (MAX_PERM_LEN, 'x');
    perms[0] = validDcap01.c_str();
    infoInstance.permsNum = permsNum;
    infoInstance.perms = perms;
    infoInstance.processName = "GetAccessTokenId009_03";
    tokenId = GetAccessTokenId(&infoInstance);
    ASSERT_NE(tokenId, 0);
    ASSERT_EQ(DeleteAccessTokenId("GetAccessTokenId009_03"), 0);

    const std::string validDcap02 (MAX_PERM_LEN - 1, 'x');
    perms[0] = validDcap02.c_str();
    infoInstance.permsNum = permsNum;
    infoInstance.perms = perms;
    infoInstance.processName = "GetAccessTokenId009_04";
    tokenId = GetAccessTokenId(&infoInstance);
    ASSERT_NE(tokenId, 0);
    ASSERT_EQ(DeleteAccessTokenId("GetAccessTokenId009_04"), 0);

    delete[] perms;
}

/**
 * @tc.name: GetAccessTokenId010
 * @tc.desc: Get a batch of AccessTokenId.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TokenLibKitTest, GetAccessTokenId010, TestSize.Level0)
{
    char processName[200][MAX_PROCESS_NAME_LEN];
    /* enable 200 process before fondation is prepared */
    for (int32_t i = 0; i < 200; i++) {
        processName[i][0] = '\0';
        int32_t ret = sprintf_s(processName[i], MAX_PROCESS_NAME_LEN, "processName_%d", i);
        ASSERT_NE(ret, 0);
        uint64_t tokenId = Start(processName[i]);
        ASSERT_NE(tokenId, 0);
    }
    char *fileBuff = nullptr;
    uint32_t ret = GetFileBuff(TOKEN_ID_CFG_FILE_PATH, &fileBuff);
    ASSERT_EQ(ret, 0);
    for (int32_t i = 0; i < 200; i++) {
        char *pos = strstr(fileBuff, processName[i]);
        ASSERT_NE(pos, nullptr);
    }
    free(fileBuff);
    for (int32_t i = 0; i < 200; i++) {
        ASSERT_EQ(DeleteAccessTokenId(processName[i]), 0);
    }
}

/**
 * @tc.name: GetAccessTokenId011
 * @tc.desc: Get AccessTokenId and check the config file.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TokenLibKitTest, GetAccessTokenId011, TestSize.Level0)
{
    Start("process1");
    Start("process2");

    char *fileBuff = nullptr;
    uint32_t ret = GetFileBuff(TOKEN_ID_CFG_FILE_PATH, &fileBuff);
    ASSERT_EQ(ret, 0);
    char *pos = strstr(fileBuff, "process1");
    ASSERT_NE(pos, nullptr);
    pos = strstr(fileBuff, "process2");
    ASSERT_NE(pos, nullptr);
    free(fileBuff);

    DeleteAccessTokenId("process1");
    DeleteAccessTokenId("process2");
    fileBuff = nullptr;
    ret = GetFileBuff(TOKEN_ID_CFG_FILE_PATH, &fileBuff);
    ASSERT_EQ(ret, 0);
    pos = strstr(fileBuff, "process1");
    ASSERT_EQ(pos, nullptr);
    pos = strstr(fileBuff, "process2");
    ASSERT_EQ(pos, nullptr);
    free(fileBuff);
}

/**
 * @tc.name: GetAccessTokenId012
 * @tc.desc: Get AccessTokenId with valid acls.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TokenLibKitTest, GetAccessTokenId012, TestSize.Level0)
{
    const char **dcaps = new (std::nothrow) const char *[2];
    ASSERT_NE(dcaps, nullptr);
    dcaps[0] = "AT_CAP";
    dcaps[1] = "ST_CAP";
    const char **acls = new (std::nothrow) const char *[2];
    ASSERT_NE(acls, nullptr);
    acls[0] = "ohos.permission.test1";
    acls[1] = "ohos.permission.test2";
    uint64_t tokenId;
    int32_t num = 2;
    NativeTokenInfoParams infoInstance = {
        .dcapsNum = num,
        .permsNum = 0,
        .aclsNum = num,
        .dcaps = dcaps,
        .perms = nullptr,
        .acls = acls,
        .processName = "GetAccessTokenId012",
        .aplStr = "system_core",
    };
    tokenId = GetAccessTokenId(&infoInstance);
    ASSERT_EQ(tokenId, 0);

    infoInstance.acls = nullptr;
    infoInstance.aclsNum = 0;

    delete[] dcaps;
    delete[] acls;
}

/**
 * @tc.name: GetAccessTokenId013
 * @tc.desc: cannot getAccessTokenId with invalid acls.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TokenLibKitTest, GetAccessTokenId013, TestSize.Level0)
{
    const char **acls = new (std::nothrow) const char *[2];
    ASSERT_NE(acls, nullptr);
    acls[0] = "AT_CAP";
    acls[1] = "ST_CAP";
    NativeTokenInfoParams infoInstance = {
        .dcapsNum = 0,
        .permsNum = 2,
        .aclsNum = 2,
        .dcaps = nullptr,
        .perms = acls,
        .aplStr = "system_core",
    };

    infoInstance.acls = nullptr;
    infoInstance.processName = "GetAccessTokenId013";
    uint64_t tokenId = GetAccessTokenId(&infoInstance);
    ASSERT_EQ(tokenId, 0);

    int32_t aclsNum = 0;
    infoInstance.aclsNum = aclsNum;
    infoInstance.acls = nullptr;
    infoInstance.processName = "GetAccessTokenId013_01";
    tokenId = GetAccessTokenId(&infoInstance);
    ASSERT_NE(tokenId, 0);
    ASSERT_EQ(DeleteAccessTokenId(infoInstance.processName), 0);

    aclsNum = 1;
    const std::string invalidAcl (MAX_PERM_LEN + 1, 'x');
    acls[0] = invalidAcl.c_str();
    infoInstance.aclsNum = aclsNum;
    infoInstance.acls = acls;
    infoInstance.processName = "GetAccessTokenId013_02";
    tokenId = GetAccessTokenId(&infoInstance);
    ASSERT_EQ(tokenId, 0);

    const std::string validcAcl01 (MAX_PERM_LEN, 'x');
    acls[0] = validcAcl01.c_str();
    infoInstance.aclsNum = aclsNum;
    infoInstance.acls = acls;
    infoInstance.processName = "GetAccessTokenId013_03";
    tokenId = GetAccessTokenId(&infoInstance);
    ASSERT_NE(tokenId, 0);
    ASSERT_EQ(DeleteAccessTokenId(infoInstance.processName), 0);

    const std::string validcAcl02 (MAX_PERM_LEN - 1, 'x');
    acls[0] = validcAcl02.c_str();
    infoInstance.aclsNum = aclsNum;
    infoInstance.acls = acls;
    infoInstance.processName = "GetAccessTokenId013_04";
    tokenId = GetAccessTokenId(&infoInstance);
    ASSERT_NE(tokenId, 0);
    ASSERT_EQ(DeleteAccessTokenId(infoInstance.processName), 0);

    delete[] acls;
}

/**
 * @tc.name: GetAccessTokenId014
 * @tc.desc: getAccessTokenId success with perms and acls.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TokenLibKitTest, GetAccessTokenId014, TestSize.Level0)
{
    uint64_t tokenId;
    const char **acls = new (std::nothrow) const char *[1];
    ASSERT_NE(acls, nullptr);
    acls[0] = "ohos.permission.PERMISSION_USED_STATS";
    const char **perms = new (std::nothrow) const char *[3];
    ASSERT_NE(perms, nullptr);
    perms[0] = "ohos.permission.PERMISSION_USED_STATS"; // system_core
    perms[1] = "ohos.permission.PLACE_CALL"; // system_basic
    perms[2] = "ohos.permission.unknown"; // invalid
    NativeTokenInfoParams infoInstance = {
        .dcapsNum = 0,
        .permsNum = 3,
        .dcaps = nullptr,
        .perms = perms,
        .aplStr = "system_basic",
    };

    infoInstance.acls = nullptr;
    infoInstance.aclsNum = 0;
    infoInstance.processName = "GetAccessTokenId014_01";
    tokenId = GetAccessTokenId(&infoInstance);
    ASSERT_NE(tokenId, 0);
    ASSERT_EQ(DeleteAccessTokenId(infoInstance.processName), 0);

    infoInstance.acls = acls;
    infoInstance.aclsNum = 1;
    infoInstance.processName = "GetAccessTokenId014_02";
    tokenId = GetAccessTokenId(&infoInstance);
    ASSERT_NE(tokenId, 0);
    ASSERT_EQ(DeleteAccessTokenId(infoInstance.processName), 0);

    delete[] perms;
    delete[] acls;
}

/**
 * @tc.name: GetAccessTokenId015
 * @tc.desc: cannot getAccessTokenId with invalid aclsNum.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TokenLibKitTest, GetAccessTokenId015, TestSize.Level0)
{
    const char **perms = new (std::nothrow) const char *[MAX_PERM_NUM + 1];
    ASSERT_NE(perms, nullptr);
    perms[0] = "ohos.permission.test1";
    perms[1] = "ohos.permission.test2";
    int32_t permsNum = 2;
    uint64_t tokenId;
    NativeTokenInfoParams infoInstance = {
        .dcapsNum = 0,
        .dcaps = nullptr,
        .perms = perms,
        .acls = perms,
        .aplStr = "system_core",
    };

    infoInstance.permsNum = permsNum;
    infoInstance.aclsNum = -1;
    infoInstance.processName = "GetAccessTokenId015";
    tokenId = GetAccessTokenId(&infoInstance);
    ASSERT_EQ(tokenId, 0);

    for (int32_t i = 0; i < MAX_PERM_NUM + 1; i++) {
        perms[i] = "ohos.permission.test";
    }

    infoInstance.permsNum = MAX_PERM_NUM;
    infoInstance.aclsNum = MAX_PERM_NUM + 1;
    infoInstance.processName = "GetAccessTokenId015_00";
    tokenId = GetAccessTokenId(&infoInstance);
    ASSERT_EQ(tokenId, 0);

    permsNum = MAX_PERM_NUM;
    infoInstance.permsNum = permsNum;
    infoInstance.aclsNum = permsNum;
    infoInstance.processName = "GetAccessTokenId015_01";
    tokenId = GetAccessTokenId(&infoInstance);
    ASSERT_NE(tokenId, 0);

    ASSERT_EQ(DeleteAccessTokenId(infoInstance.processName), 0);

    permsNum = MAX_PERM_NUM - 1;
    infoInstance.permsNum = permsNum;
    infoInstance.aclsNum = permsNum;
    infoInstance.processName = "GetAccessTokenId015_02";
    tokenId = GetAccessTokenId(&infoInstance);
    ASSERT_NE(tokenId, 0);
    ASSERT_EQ(DeleteAccessTokenId(infoInstance.processName), 0);

    permsNum = MAX_PERM_NUM - 1;
    infoInstance.permsNum = permsNum;
    infoInstance.aclsNum = permsNum + 1;
    infoInstance.processName = "GetAccessTokenId015_03";
    tokenId = GetAccessTokenId(&infoInstance);
    ASSERT_EQ(tokenId, 0);

    delete[] perms;
}

/**
 * @tc.name: GetAccessTokenId016
 * @tc.desc: cannot getAccessTokenId with invalid perm.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TokenLibKitTest, GetAccessTokenId016, TestSize.Level0)
{
    const char **perms = new (std::nothrow) const char *[MAX_PERM_NUM + 1];
    ASSERT_NE(perms, nullptr);
    perms[0] = "ohos.permission.test1";
    perms[1] = "ohos.permission.test2";
    int32_t permsNum = 2;
    uint64_t tokenId;
    NativeTokenInfoParams infoInstance = {
        .dcapsNum = 0,
        .dcaps = nullptr,
        .perms = perms,
        .acls = perms,
        .aplStr = "system_core",
    };

    for (int32_t i = 0; i < MAX_PERM_NUM + 1; i++) {
        perms[i] = "ohos.permission.test";
    }

    infoInstance.permsNum = MAX_PERM_NUM;
    infoInstance.aclsNum = MAX_PERM_NUM + 1;
    infoInstance.processName = "GetAccessTokenId016_00";
    tokenId = GetAccessTokenId(&infoInstance);
    ASSERT_EQ(tokenId, 0);

    permsNum = MAX_PERM_NUM;
    infoInstance.permsNum = permsNum;
    infoInstance.aclsNum = permsNum;
    infoInstance.processName = "GetAccessTokenId016_01";
    tokenId = GetAccessTokenId(&infoInstance);
    ASSERT_NE(tokenId, 0);
    if (IsKernelSupportSpm()) {
        SpmData *spmData = SpmDataNew(MAX_SPM_PERM_NUM, DEFAULT_EXTERM_SIZE, MAX_PROCESS_NAME_LEN);
        ASSERT_EQ(SpmGetEntry(static_cast<uint32_t>(tokenId), spmData), 0);
        ASSERT_NE(spmData->perms.buf, nullptr);
        ASSERT_EQ(spmData->perms.bufSize, MAX_SPM_PERM_NUM);
        for (int i = 0; i < spmData->perms.bufSize; i++) {
            ASSERT_EQ(spmData->perms.buf[i], 0);
        }
        SpmDataFree(spmData);
    }
    ASSERT_EQ(DeleteAccessTokenId(infoInstance.processName), 0);

    delete[] perms;
}

/**
 * @tc.name: GetAccessTokenId017
 * @tc.desc: cannot getAccessTokenId with valid perm.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TokenLibKitTest, GetAccessTokenId017, TestSize.Level0)
{
    const char **perms = new (std::nothrow) const char *[MAX_PERM_NUM + 1];
    ASSERT_NE(perms, nullptr);
    perms[0] = "ohos.permission.CAMERA";
    perms[1] = "ohos.permission.MICROPHONE";
    int32_t permsNum = 2;
    uint64_t tokenId;
    NativeTokenInfoParams infoInstance = {
        .dcapsNum = 0,
        .dcaps = nullptr,
        .perms = perms,
        .acls = perms,
        .aplStr = "system_core",
    };

    infoInstance.permsNum = permsNum;
    infoInstance.aclsNum = permsNum;
    infoInstance.processName = "GetAccessTokenId017_01";

    uid_t originalUid = getuid();
    if (IsKernelSupportSpm()) {
        setuid(0);
    } else {
        setuid(ACCESSTOKEN_UID);
    }
    tokenId = GetAccessTokenId(&infoInstance);
    ASSERT_NE(tokenId, 0);
    uint32_t opcode = 0;
    ASSERT_EQ(::TransferPermissionToOpcode("ohos.permission.CAMERA", &opcode), true);
    if (IsKernelSupportSpm()) {
        SpmData *spmData = SpmDataNew(MAX_SPM_PERM_NUM, DEFAULT_EXTERM_SIZE, MAX_PROCESS_NAME_LEN);
        ASSERT_EQ(SpmGetEntry(static_cast<uint32_t>(tokenId), spmData), 0);
        ASSERT_NE(spmData->perms.buf, nullptr);
        ASSERT_EQ(spmData->perms.bufSize, MAX_SPM_PERM_NUM);
        auto *perms = reinterpret_cast<uint32_t *>(static_cast<char *>(spmData->perms.buf));
        uint32_t idx = opcode / KERNEL_PERM_BIT_NUM;
        uint32_t bitIdx = opcode % KERNEL_PERM_BIT_NUM;
        ASSERT_NE((perms[idx] & (static_cast<uint32_t>(0x01) << bitIdx)), 0);
        SpmDataFree(spmData);
    }

    bool isGranted = false;
    ASSERT_EQ(
        OHOS::Security::AccessToken::GetPermissionFromKernel(
            static_cast<uint32_t>(tokenId),
            static_cast<int32_t>(opcode),
            isGranted), 0);
    ASSERT_EQ(isGranted, true);
    ASSERT_EQ(DeleteAccessTokenId(infoInstance.processName), 0);
    setuid(originalUid);

    delete[] perms;
}

/**
 * @tc.name: GetAccessTokenId018
 * @tc.desc: Get AccessTokenId with unsupported permission should skip kernel bit set but still succeed.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TokenLibKitTest, GetAccessTokenId018, TestSize.Level0)
{
    const char *perms[] = {
        "ohos.permission.CAMERA",
        "ohos.permission.not_exist",
    };
    NativeTokenInfoParams infoInstance = {
        .dcapsNum = 0,
        .permsNum = 2,
        .aclsNum = 0,
        .dcaps = nullptr,
        .perms = perms,
        .acls = nullptr,
        .processName = "GetAccessTokenId018",
        .aplStr = "system_core",
    };
    uid_t originalUid = getuid();
    setuid(ACCESSTOKEN_UID);
    uint64_t tokenId = GetAccessTokenId(&infoInstance);
    ASSERT_NE(tokenId, 0);

    uint32_t opcode = 0;
    ASSERT_TRUE(::TransferPermissionToOpcode("ohos.permission.CAMERA", &opcode));
    bool isGranted = false;
    ASSERT_EQ(OHOS::Security::AccessToken::GetPermissionFromKernel(
        static_cast<uint32_t>(tokenId), static_cast<int32_t>(opcode), isGranted), 0);
    EXPECT_TRUE(isGranted);

    std::vector<uint32_t> kernelPerms;
    int32_t ret = OHOS::Security::AccessToken::GetPermissionsFromKernel(static_cast<uint32_t>(tokenId), kernelPerms);
    if (!IsKernelSupportSpm()) {
        EXPECT_TRUE(kernelPerms.empty());
    } else {
        ASSERT_EQ(0, ret);
        ASSERT_EQ(1u, kernelPerms.size());
        EXPECT_EQ(opcode, kernelPerms[0]);
    }

    ASSERT_EQ(DeleteAccessTokenId(infoInstance.processName), 0);
    setuid(originalUid);
}

/**
 * @tc.name: GetAccessTokenId019
 * @tc.desc: Get AccessTokenId with uid and verify cache/json are updated.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TokenLibKitTest, GetAccessTokenId019, TestSize.Level0)
{
    const char *processName = "GetAccessTokenId019";
    NativeTokenInfoParams infoInstance = {
        .dcapsNum = 0,
        .permsNum = 0,
        .aclsNum = 0,
        .dcaps = nullptr,
        .perms = nullptr,
        .acls = nullptr,
        .processName = processName,
        .aplStr = "system_core",
        .uid = 12345,
    };

    uint64_t tokenId = GetAccessTokenId(&infoInstance);
    ASSERT_NE(tokenId, 0);

    NativeTokenList *tokenNode = FindTokenNodeByProcessName(processName);
    ASSERT_NE(tokenNode, nullptr);
    EXPECT_EQ(tokenNode->uid, infoInstance.uid);

    int32_t uidInFile = -1;
    ASSERT_TRUE(GetUidFromCfgFileByProcessName(processName, uidInFile));
    EXPECT_EQ(uidInFile, infoInstance.uid);

    ASSERT_EQ(DeleteAccessTokenId(processName), 0);
}

/**
 * @tc.name: GetAccessTokenId020
 * @tc.desc: Update existing native token uid and verify cache/json are refreshed.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TokenLibKitTest, GetAccessTokenId020, TestSize.Level0)
{
    const char *processName = "GetAccessTokenId020";
    NativeTokenInfoParams infoInstance = {
        .dcapsNum = 0,
        .permsNum = 0,
        .aclsNum = 0,
        .dcaps = nullptr,
        .perms = nullptr,
        .acls = nullptr,
        .processName = processName,
        .aplStr = "system_core",
        .uid = 10001,
    };

    uint64_t tokenId = GetAccessTokenId(&infoInstance);
    ASSERT_NE(tokenId, 0);

    infoInstance.uid = 10002;
    uint64_t updatedTokenId = GetAccessTokenId(&infoInstance);
    ASSERT_EQ(updatedTokenId, tokenId);

    NativeTokenList *tokenNode = FindTokenNodeByProcessName(processName);
    ASSERT_NE(tokenNode, nullptr);
    EXPECT_EQ(tokenNode->uid, infoInstance.uid);

    int32_t uidInFile = -1;
    ASSERT_TRUE(GetUidFromCfgFileByProcessName(processName, uidInFile));
    EXPECT_EQ(uidInFile, infoInstance.uid);

    ASSERT_EQ(DeleteAccessTokenId(processName), 0);
}

/**
 * @tc.name: GetAccessTokenId021
 * @tc.desc: GetAccessTokenId returns zero for null token info.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TokenLibKitTest, GetAccessTokenId021, TestSize.Level0)
{
    EXPECT_EQ(GetAccessTokenId(nullptr), 0);
}

/**
 * @tc.name: PermissionMapForC001
 * @tc.desc: Verify permission map C adapter invalid params.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TokenLibKitTest, PermissionMapForC001, TestSize.Level0)
{
    uint32_t opcode = 0;
    EXPECT_FALSE(::TransferPermissionToOpcode(nullptr, &opcode));
    EXPECT_FALSE(::TransferPermissionToOpcode("ohos.permission.invalid", &opcode));
    EXPECT_FALSE(::TransferPermissionToOpcode("ohos.permission.CAMERA", nullptr));

    ASSERT_TRUE(::TransferPermissionToOpcode("ohos.permission.CAMERA", &opcode));
    char permissionName[128] = {0};
    ASSERT_TRUE(::TransferOpCodeToPermission(opcode, permissionName, sizeof(permissionName)));
    EXPECT_STREQ("ohos.permission.CAMERA", permissionName);
    EXPECT_FALSE(::TransferOpCodeToPermission(opcode, nullptr, sizeof(permissionName)));
    EXPECT_FALSE(::TransferOpCodeToPermission(opcode, permissionName, 1));
}

/**
 * @tc.name: AtomicWriteBackup_BakExists
 * @tc.desc: Verify AtomicWriteFile creates backup with content matching main file.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TokenLibKitTest, AtomicWriteBackup_BakExists, TestSize.Level1)
{
    g_isNativeTokenInited = 0;
    NativeTokenInfoParams tokenInfo = {
        .dcapsNum = 0,
        .permsNum = 0,
        .aclsNum = 0,
        .perms = nullptr,
        .dcaps = nullptr,
        .acls = nullptr,
        .processName = "test_bak_exists_proc",
        .aplStr = "system_core",
        .uid = 9999,
    };
    uint64_t tokenId = GetAccessTokenId(&tokenInfo);
    EXPECT_NE(tokenId, INVALID_TOKEN_ID);

    char *mainBuff = nullptr;
    char *bakBuff = nullptr;
    ASSERT_EQ(GetFileBuff(TOKEN_ID_CFG_FILE_PATH, &mainBuff), ATRET_SUCCESS);
    ASSERT_NE(mainBuff, nullptr);
    char bakPath[PATH_MAX_LEN + 1] = {0};
    ASSERT_EQ(GetBakFilePath(TOKEN_ID_CFG_FILE_PATH, bakPath, sizeof(bakPath)), 0);
    ASSERT_EQ(GetFileBuff(bakPath, &bakBuff), ATRET_SUCCESS);
    ASSERT_NE(bakBuff, nullptr);
    EXPECT_STREQ(mainBuff, bakBuff);
    free(mainBuff);
    free(bakBuff);
    ASSERT_EQ(DeleteAccessTokenId("test_bak_exists_proc"), 0);
}

/**
 * @tc.name: BakFallback_MainCorrupt
 * @tc.desc: Verify backup fallback restores token data when main file is corrupted.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TokenLibKitTest, BakFallback_MainCorrupt, TestSize.Level1)
{
    g_isNativeTokenInited = 0;
    NativeTokenInfoParams tokenInfo = {
        .dcapsNum = 0,
        .permsNum = 0,
        .aclsNum = 0,
        .perms = nullptr,
        .dcaps = nullptr,
        .acls = nullptr,
        .processName = "test_bak_corrupt_proc",
        .aplStr = "system_core",
        .uid = 8888,
    };
    uint64_t tokenId = GetAccessTokenId(&tokenInfo);
    EXPECT_NE(tokenId, INVALID_TOKEN_ID);

    int32_t fd = open(TOKEN_ID_CFG_FILE_PATH, O_WRONLY | O_TRUNC, S_IRUSR | S_IWUSR | S_IRGRP);
    ASSERT_GE(fd, 0);
    ASSERT_EQ(write(fd, "CORRUPTED_DATA_NOT_JSON", 23), 23);
    close(fd);

    g_isNativeTokenInited = 0;
    if (g_tokenListHead != nullptr && g_tokenListHead->next != nullptr) {
        NativeTokenList *tmp = g_tokenListHead->next;
        while (tmp != nullptr) {
            NativeTokenList *toFree = tmp;
            tmp = tmp->next;
            free(toFree);
        }
        g_tokenListHead->next = nullptr;
    }

    NativeTokenInfoParams tokenInfo2 = {
        .dcapsNum = 0,
        .permsNum = 0,
        .aclsNum = 0,
        .perms = nullptr,
        .dcaps = nullptr,
        .acls = nullptr,
        .processName = "test_bak_corrupt_proc",
        .aplStr = "system_core",
        .uid = 8888,
    };
    uint64_t tokenId2 = GetAccessTokenId(&tokenInfo2);
    EXPECT_NE(tokenId2, INVALID_TOKEN_ID);
    EXPECT_EQ(tokenId, tokenId2);
    ASSERT_EQ(DeleteAccessTokenId("test_bak_corrupt_proc"), 0);
}

/**
 * @tc.name: BakFallback_MainEmpty
 * @tc.desc: Verify backup fallback restores token data when main file is empty (st_size==0).
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TokenLibKitTest, BakFallback_MainEmpty, TestSize.Level1)
{
    g_isNativeTokenInited = 0;
    NativeTokenInfoParams tokenInfo = {
        .dcapsNum = 0,
        .permsNum = 0,
        .aclsNum = 0,
        .perms = nullptr,
        .dcaps = nullptr,
        .acls = nullptr,
        .processName = "test_bak_empty_proc",
        .aplStr = "system_core",
        .uid = 8889,
    };
    uint64_t tokenId = GetAccessTokenId(&tokenInfo);
    EXPECT_NE(tokenId, INVALID_TOKEN_ID);

    int32_t fd = open(TOKEN_ID_CFG_FILE_PATH, O_WRONLY | O_TRUNC, S_IRUSR | S_IWUSR | S_IRGRP);
    ASSERT_GE(fd, 0);
    close(fd);

    g_isNativeTokenInited = 0;
    if (g_tokenListHead != nullptr && g_tokenListHead->next != nullptr) {
        NativeTokenList *tmp = g_tokenListHead->next;
        while (tmp != nullptr) {
            NativeTokenList *toFree = tmp;
            tmp = tmp->next;
            free(toFree);
        }
        g_tokenListHead->next = nullptr;
    }

    NativeTokenInfoParams tokenInfo2 = {
        .dcapsNum = 0,
        .permsNum = 0,
        .aclsNum = 0,
        .perms = nullptr,
        .dcaps = nullptr,
        .acls = nullptr,
        .processName = "test_bak_empty_proc",
        .aplStr = "system_core",
        .uid = 8889,
    };
    uint64_t tokenId2 = GetAccessTokenId(&tokenInfo2);
    EXPECT_NE(tokenId2, INVALID_TOKEN_ID);
    EXPECT_EQ(tokenId, tokenId2);
    ASSERT_EQ(DeleteAccessTokenId("test_bak_empty_proc"), 0);
}

/**
 * @tc.name: BakFallback_MainMissing
 * @tc.desc: Verify backup fallback restores token data when main file is missing (ENOENT).
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TokenLibKitTest, BakFallback_MainMissing, TestSize.Level1)
{
    g_isNativeTokenInited = 0;
    NativeTokenInfoParams tokenInfo = {
        .dcapsNum = 0,
        .permsNum = 0,
        .aclsNum = 0,
        .perms = nullptr,
        .dcaps = nullptr,
        .acls = nullptr,
        .processName = "test_bak_missing_proc",
        .aplStr = "system_core",
        .uid = 8890,
    };
    uint64_t tokenId = GetAccessTokenId(&tokenInfo);
    EXPECT_NE(tokenId, INVALID_TOKEN_ID);

    ASSERT_EQ(unlink(TOKEN_ID_CFG_FILE_PATH), 0);

    g_isNativeTokenInited = 0;
    if (g_tokenListHead != nullptr && g_tokenListHead->next != nullptr) {
        NativeTokenList *tmp = g_tokenListHead->next;
        while (tmp != nullptr) {
            NativeTokenList *toFree = tmp;
            tmp = tmp->next;
            free(toFree);
        }
        g_tokenListHead->next = nullptr;
    }

    NativeTokenInfoParams tokenInfo2 = {
        .dcapsNum = 0,
        .permsNum = 0,
        .aclsNum = 0,
        .perms = nullptr,
        .dcaps = nullptr,
        .acls = nullptr,
        .processName = "test_bak_missing_proc",
        .aplStr = "system_core",
        .uid = 8890,
    };
    uint64_t tokenId2 = GetAccessTokenId(&tokenInfo2);
    EXPECT_NE(tokenId2, INVALID_TOKEN_ID);
    EXPECT_EQ(tokenId, tokenId2);
    ASSERT_EQ(DeleteAccessTokenId("test_bak_missing_proc"), 0);
}

/**
 * @tc.name: BakFallback_MainEmpty_BakCorrupt
 * @tc.desc: Main file empty (st_size==0) + backup corrupt (symlink) → ClearOrCreateCfgFile recovery.
 *           Covers the return-ret branch: mainMissingOrEmpty=1 but bakRet != SUCCESS.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TokenLibKitTest, BakFallback_MainEmpty_BakCorrupt, TestSize.Level1)
{
    g_isNativeTokenInited = 0;
    NativeTokenInfoParams tokenInfo = {
        .dcapsNum = 0,
        .permsNum = 0,
        .aclsNum = 0,
        .perms = nullptr,
        .dcaps = nullptr,
        .acls = nullptr,
        .processName = "test_bak_empty_bakcorrupt_proc",
        .aplStr = "system_core",
        .uid = 8891,
    };
    uint64_t tokenId = GetAccessTokenId(&tokenInfo);
    EXPECT_NE(tokenId, INVALID_TOKEN_ID);

    int32_t fd = open(TOKEN_ID_CFG_FILE_PATH, O_WRONLY | O_TRUNC, S_IRUSR | S_IWUSR | S_IRGRP);
    ASSERT_GE(fd, 0);
    close(fd);

    char bakPath[PATH_MAX_LEN + 1] = {0};
    ASSERT_EQ(GetBakFilePath(TOKEN_ID_CFG_FILE_PATH, bakPath, sizeof(bakPath)), 0);
    ASSERT_EQ(unlink(bakPath), 0);
    ASSERT_EQ(symlink("/dev/null", bakPath), 0);

    g_isNativeTokenInited = 0;
    if (g_tokenListHead != nullptr) {
        free(g_tokenListHead);
        g_tokenListHead = nullptr;
    }
    uint32_t ret = AtlibInit();
    EXPECT_EQ(ret, ATRET_SUCCESS);

    struct stat fileStat = {};
    ASSERT_EQ(lstat(TOKEN_ID_CFG_FILE_PATH, &fileStat), 0);
    EXPECT_TRUE(S_ISREG(fileStat.st_mode));

    unlink(bakPath);
    ASSERT_EQ(DeleteAccessTokenId("test_bak_empty_bakcorrupt_proc"), 0);
}

/**
 * @tc.name: BakFallback_MainParseFail
 * @tc.desc: Verify backup fallback restores token data when main file has invalid JSON.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TokenLibKitTest, BakFallback_MainParseFail, TestSize.Level1)
{
    g_isNativeTokenInited = 0;
    NativeTokenInfoParams tokenInfo = {
        .dcapsNum = 0,
        .permsNum = 0,
        .aclsNum = 0,
        .perms = nullptr,
        .dcaps = nullptr,
        .acls = nullptr,
        .processName = "test_parse_fail_proc",
        .aplStr = "system_core",
        .uid = 7777,
    };
    uint64_t tokenId = GetAccessTokenId(&tokenInfo);
    EXPECT_NE(tokenId, INVALID_TOKEN_ID);

    int32_t fd = open(TOKEN_ID_CFG_FILE_PATH, O_WRONLY | O_TRUNC, S_IRUSR | S_IWUSR | S_IRGRP);
    ASSERT_GE(fd, 0);
    ASSERT_EQ(write(fd, "{not valid json", 15), 15);
    close(fd);

    g_isNativeTokenInited = 0;
    if (g_tokenListHead != nullptr && g_tokenListHead->next != nullptr) {
        NativeTokenList *tmp = g_tokenListHead->next;
        while (tmp != nullptr) {
            NativeTokenList *toFree = tmp;
            tmp = tmp->next;
            free(toFree);
        }
        g_tokenListHead->next = nullptr;
    }

    NativeTokenInfoParams tokenInfo2 = {
        .dcapsNum = 0,
        .permsNum = 0,
        .aclsNum = 0,
        .perms = nullptr,
        .dcaps = nullptr,
        .acls = nullptr,
        .processName = "test_parse_fail_proc",
        .aplStr = "system_core",
        .uid = 7777,
    };
    uint64_t tokenId2 = GetAccessTokenId(&tokenInfo2);
    EXPECT_NE(tokenId2, INVALID_TOKEN_ID);
    EXPECT_EQ(tokenId, tokenId2);
    ASSERT_EQ(DeleteAccessTokenId("test_parse_fail_proc"), 0);
}

/**
 * @tc.name: BakFallback_BothCorrupt
 * @tc.desc: Both main and backup corrupted → AtlibInit calls ClearOrCreateCfgFile
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TokenLibKitTest, BakFallback_BothCorrupt, TestSize.Level1)
{
    NativeTokenConfigFileGuard configFileGuard;
    ASSERT_TRUE(configFileGuard.ReplaceWithInvalidJson());

    // Also corrupt backup if it exists
    char bakPath[PATH_MAX_LEN + 1] = {0};
    if (GetBakFilePath(TOKEN_ID_CFG_FILE_PATH, bakPath, sizeof(bakPath)) == 0) {
        int32_t fd = open(bakPath, O_WRONLY | O_TRUNC | O_CREAT, S_IRUSR | S_IWUSR);
        if (fd >= 0) {
            write(fd, "corrupted_bak", 12);
            close(fd);
        }
    }

    g_isNativeTokenInited = 0;
    if (g_tokenListHead != nullptr) {
        free(g_tokenListHead);
        g_tokenListHead = nullptr;
    }
    uint32_t ret = AtlibInit();
    // Should recover via ClearOrCreateCfgFile
    EXPECT_EQ(ret, ATRET_SUCCESS);

    struct stat fileStat = {};
    ASSERT_EQ(lstat(TOKEN_ID_CFG_FILE_PATH, &fileStat), 0);
    EXPECT_TRUE(S_ISREG(fileStat.st_mode));
}

/**
 * @tc.name: BakFallback_BakNotExists
 * @tc.desc: Main file corrupted, backup doesn't exist → first boot recovery
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TokenLibKitTest, BakFallback_BakNotExists, TestSize.Level1)
{
    NativeTokenConfigFileGuard configFileGuard;
    ASSERT_TRUE(configFileGuard.ReplaceWithInvalidJson());

    // Ensure backup doesn't exist
    char bakPath[PATH_MAX_LEN + 1] = {0};
    if (GetBakFilePath(TOKEN_ID_CFG_FILE_PATH, bakPath, sizeof(bakPath)) == 0) {
        unlink(bakPath);
    }

    g_isNativeTokenInited = 0;
    if (g_tokenListHead != nullptr) {
        free(g_tokenListHead);
        g_tokenListHead = nullptr;
    }
    uint32_t ret = AtlibInit();
    EXPECT_EQ(ret, ATRET_SUCCESS);

    struct stat fileStat = {};
    ASSERT_EQ(lstat(TOKEN_ID_CFG_FILE_PATH, &fileStat), 0);
    EXPECT_TRUE(S_ISREG(fileStat.st_mode));
}

/**
 * @tc.name: BakFallback_MainNotExists
 * @tc.desc: Main file doesn't exist (ENOENT, first boot) → AtlibInit SUCCESS,
 *           ClearOrCreateCfgFile creates empty main. Backup is NOT read (BR-4).
 * @tc.type: FUNC
 * @tc.require: AC-2.2
 */
HWTEST_F(TokenLibKitTest, BakFallback_MainNotExists, TestSize.Level1)
{
    NativeTokenConfigFileGuard configFileGuard;
    ASSERT_TRUE(configFileGuard.ReplaceWithInvalidJson());
    unlink(TOKEN_ID_CFG_FILE_PATH);
    (void)rmdir(TOKEN_ID_CFG_FILE_PATH);

    char bakPath[PATH_MAX_LEN + 1] = {0};
    ASSERT_EQ(GetBakFilePath(TOKEN_ID_CFG_FILE_PATH, bakPath, sizeof(bakPath)), 0);
    unlink(bakPath);

    g_isNativeTokenInited = 0;
    if (g_tokenListHead != nullptr) {
        free(g_tokenListHead);
        g_tokenListHead = nullptr;
    }
    uint32_t ret = AtlibInit();
    EXPECT_EQ(ret, ATRET_SUCCESS);

    struct stat fileStat = {};
    ASSERT_EQ(lstat(TOKEN_ID_CFG_FILE_PATH, &fileStat), 0);
    EXPECT_TRUE(S_ISREG(fileStat.st_mode));
}

/**
 * @tc.name: BakFallback_MainReadFail_DirBackupOk
 * @tc.desc: Main file is a directory (read failure) + valid backup → restore from backup.
 * @tc.type: FUNC
 * @tc.require: AC-2.4
 */
HWTEST_F(TokenLibKitTest, BakFallback_MainReadFail_DirBackupOk, TestSize.Level1)
{
    g_isNativeTokenInited = 0;
    if (g_tokenListHead != nullptr) {
        free(g_tokenListHead);
        g_tokenListHead = nullptr;
    }

    NativeTokenInfoParams tokenInfo = {
        .dcapsNum = 0, .permsNum = 0, .aclsNum = 0,
        .perms = nullptr, .dcaps = nullptr, .acls = nullptr,
        .processName = "test_readfail_dir_proc",
        .aplStr = "system_core",
        .uid = 6666,
    };
    uint64_t tokenId = GetAccessTokenId(&tokenInfo);
    ASSERT_NE(tokenId, INVALID_TOKEN_ID);

    NativeTokenConfigFileGuard configFileGuard;
    ASSERT_TRUE(configFileGuard.ReplaceWithDirectory());

    g_isNativeTokenInited = 0;
    if (g_tokenListHead != nullptr && g_tokenListHead->next != nullptr) {
        NativeTokenList *tmp = g_tokenListHead->next;
        while (tmp != nullptr) {
            NativeTokenList *toFree = tmp;
            tmp = tmp->next;
            free(toFree);
        }
        g_tokenListHead->next = nullptr;
    }

    NativeTokenInfoParams tokenInfo2 = {
        .dcapsNum = 0, .permsNum = 0, .aclsNum = 0,
        .perms = nullptr, .dcaps = nullptr, .acls = nullptr,
        .processName = "test_readfail_dir_proc",
        .aplStr = "system_core",
        .uid = 6666,
    };
    uint64_t tokenId2 = GetAccessTokenId(&tokenInfo2);
    EXPECT_NE(tokenId2, INVALID_TOKEN_ID);
    EXPECT_EQ(tokenId, tokenId2);

    struct stat fileStat = {};
    EXPECT_EQ(lstat(TOKEN_ID_CFG_FILE_PATH, &fileStat), 0);
    EXPECT_TRUE(S_ISREG(fileStat.st_mode));

    DeleteAccessTokenId("test_readfail_dir_proc");
}

/**
 * @tc.name: BakFallback_MainReadFail_SymlinkBackupOk
 * @tc.desc: Main file is a symlink (read failure) + valid backup → restore from backup.
 * @tc.type: FUNC
 * @tc.require: AC-2.4
 */
HWTEST_F(TokenLibKitTest, BakFallback_MainReadFail_SymlinkBackupOk, TestSize.Level1)
{
    g_isNativeTokenInited = 0;
    if (g_tokenListHead != nullptr) {
        free(g_tokenListHead);
        g_tokenListHead = nullptr;
    }

    NativeTokenInfoParams tokenInfo = {
        .dcapsNum = 0, .permsNum = 0, .aclsNum = 0,
        .perms = nullptr, .dcaps = nullptr, .acls = nullptr,
        .processName = "test_readfail_sym_proc",
        .aplStr = "system_core",
        .uid = 6677,
    };
    uint64_t tokenId = GetAccessTokenId(&tokenInfo);
    ASSERT_NE(tokenId, INVALID_TOKEN_ID);

    NativeTokenConfigFileGuard configFileGuard;
    ASSERT_TRUE(configFileGuard.ReplaceWithSymbolicLink());

    g_isNativeTokenInited = 0;
    if (g_tokenListHead != nullptr && g_tokenListHead->next != nullptr) {
        NativeTokenList *tmp = g_tokenListHead->next;
        while (tmp != nullptr) {
            NativeTokenList *toFree = tmp;
            tmp = tmp->next;
            free(toFree);
        }
        g_tokenListHead->next = nullptr;
    }

    NativeTokenInfoParams tokenInfo2 = {
        .dcapsNum = 0, .permsNum = 0, .aclsNum = 0,
        .perms = nullptr, .dcaps = nullptr, .acls = nullptr,
        .processName = "test_readfail_sym_proc",
        .aplStr = "system_core",
        .uid = 6677,
    };
    uint64_t tokenId2 = GetAccessTokenId(&tokenInfo2);
    EXPECT_NE(tokenId2, INVALID_TOKEN_ID);
    EXPECT_EQ(tokenId, tokenId2);

    struct stat fileStat = {};
    EXPECT_EQ(lstat(TOKEN_ID_CFG_FILE_PATH, &fileStat), 0);
    EXPECT_TRUE(S_ISREG(fileStat.st_mode));

    DeleteAccessTokenId("test_readfail_sym_proc");
}

/**
 * @tc.name: BakFallback_WriteAfterRecovery
 * @tc.desc: After backup recovery, UpdateInfoInCfgFile writes using ReadAndParseFile.
 *           Different uid triggers update → write succeeds, main+backup have valid JSON.
 * @tc.type: FUNC
 * @tc.require: AC-2.6
 */
HWTEST_F(TokenLibKitTest, BakFallback_WriteAfterRecovery, TestSize.Level1)
{
    g_isNativeTokenInited = 0;
    if (g_tokenListHead != nullptr) { free(g_tokenListHead); g_tokenListHead = nullptr; }

    NativeTokenInfoParams tokenInfo = { .dcapsNum = 0, .permsNum = 0, .aclsNum = 0,
        .perms = nullptr, .dcaps = nullptr, .acls = nullptr,
        .processName = "test_write_recovery_proc", .aplStr = "system_core", .uid = 5555 };
    uint64_t tokenId = GetAccessTokenId(&tokenInfo);
    ASSERT_NE(tokenId, INVALID_TOKEN_ID);

    int32_t fd = open(TOKEN_ID_CFG_FILE_PATH, O_WRONLY | O_TRUNC, S_IRUSR | S_IWUSR | S_IRGRP);
    ASSERT_GE(fd, 0);
    ASSERT_EQ(write(fd, "CORRUPTED_DATA", 14), 14);
    close(fd);

    g_isNativeTokenInited = 0;
    FreeTokenListNode();

    NativeTokenInfoParams tokenInfo2 = { .dcapsNum = 0, .permsNum = 0, .aclsNum = 0,
        .perms = nullptr, .dcaps = nullptr, .acls = nullptr,
        .processName = "test_write_recovery_proc", .aplStr = "system_core", .uid = 5556 };
    uint64_t tokenId2 = GetAccessTokenId(&tokenInfo2);
    EXPECT_NE(tokenId2, INVALID_TOKEN_ID);
    EXPECT_EQ(tokenId, tokenId2);

    VerifyFileHasValidJson(TOKEN_ID_CFG_FILE_PATH);
    char bakPath[PATH_MAX_LEN + 1] = {0};
    ASSERT_EQ(GetBakFilePath(TOKEN_ID_CFG_FILE_PATH, bakPath, sizeof(bakPath)), 0);
    VerifyFileHasValidJson(bakPath);

    DeleteAccessTokenId("test_write_recovery_proc");
}

namespace {
constexpr const char *FIX_PERM_DIR = "/data/local/tmp";
constexpr const char *FIX_PERM_FILE = "/data/local/tmp/test_fixperm.json";
constexpr mode_t FIX_PERM_EXPECT_MODE = S_IRUSR | S_IWUSR | S_IRGRP;
constexpr mode_t FIX_PERM_WRONG_MODE = 0600;
constexpr uid_t TEST_WRONG_UID_A = 1;
constexpr uid_t TEST_WRONG_UID_B = 2;
constexpr gid_t TEST_WRONG_GID_A = 1;
constexpr gid_t TEST_WRONG_GID_B = 2;

bool CreateFileWithPerm(const char *path, uid_t uid, gid_t gid, mode_t mode, const char *content)
{
    int32_t fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, mode);
    if (fd < 0) {
        return false;
    }
    ssize_t len = static_cast<ssize_t>(strlen(content));
    ssize_t written = write(fd, content, static_cast<size_t>(len));
    close(fd);
    if (written != len) {
        return false;
    }
    return chown(path, uid, gid) == 0 && chmod(path, mode) == 0;
}

uid_t GetWrongUid(uid_t correctUid)
{
    return (correctUid == TEST_WRONG_UID_A) ? TEST_WRONG_UID_B : TEST_WRONG_UID_A;
}

gid_t GetWrongGid(gid_t correctGid)
{
    return (correctGid == TEST_WRONG_GID_A) ? TEST_WRONG_GID_B : TEST_WRONG_GID_A;
}
}

/**
 * @tc.name: FixPerm_AllMatch
 * @tc.desc: owner/group/mode all match → no fix → SUCCESS
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TokenLibKitTest, FixPerm_AllMatch, TestSize.Level1)
{
    struct stat dirStat;
    ASSERT_EQ(stat(FIX_PERM_DIR, &dirStat), 0);
    ASSERT_TRUE(CreateFileWithPerm(FIX_PERM_FILE, dirStat.st_uid, dirStat.st_gid, FIX_PERM_EXPECT_MODE, "[]"));
    char *buff = nullptr;
    EXPECT_EQ(GetFileBuff(FIX_PERM_FILE, &buff), ATRET_SUCCESS);
    EXPECT_NE(buff, nullptr);
    free(buff);
    unlink(FIX_PERM_FILE);
}

/**
 * @tc.name: FixPerm_OwnerMismatch
 * @tc.desc: owner mismatch → chown fix → SUCCESS
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TokenLibKitTest, FixPerm_OwnerMismatch, TestSize.Level1)
{
    struct stat dirStat;
    ASSERT_EQ(stat(FIX_PERM_DIR, &dirStat), 0);
    ASSERT_TRUE(CreateFileWithPerm(FIX_PERM_FILE, GetWrongUid(dirStat.st_uid), dirStat.st_gid,
        FIX_PERM_EXPECT_MODE, "[]"));
    char *buff = nullptr;
    EXPECT_EQ(GetFileBuff(FIX_PERM_FILE, &buff), ATRET_SUCCESS);
    EXPECT_NE(buff, nullptr);
    free(buff);
    struct stat fileStat;
    ASSERT_EQ(stat(FIX_PERM_FILE, &fileStat), 0);
    EXPECT_EQ(fileStat.st_uid, dirStat.st_uid);
    unlink(FIX_PERM_FILE);
}

/**
 * @tc.name: FixPerm_GroupMismatch
 * @tc.desc: group mismatch → chown fix → SUCCESS
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TokenLibKitTest, FixPerm_GroupMismatch, TestSize.Level1)
{
    struct stat dirStat;
    ASSERT_EQ(stat(FIX_PERM_DIR, &dirStat), 0);
    ASSERT_TRUE(CreateFileWithPerm(FIX_PERM_FILE, dirStat.st_uid, GetWrongGid(dirStat.st_gid),
        FIX_PERM_EXPECT_MODE, "[]"));
    char *buff = nullptr;
    EXPECT_EQ(GetFileBuff(FIX_PERM_FILE, &buff), ATRET_SUCCESS);
    EXPECT_NE(buff, nullptr);
    free(buff);
    struct stat fileStat;
    ASSERT_EQ(stat(FIX_PERM_FILE, &fileStat), 0);
    EXPECT_EQ(fileStat.st_gid, dirStat.st_gid);
    unlink(FIX_PERM_FILE);
}

/**
 * @tc.name: FixPerm_ModeMismatch
 * @tc.desc: mode mismatch → chmod fix → SUCCESS
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TokenLibKitTest, FixPerm_ModeMismatch, TestSize.Level1)
{
    struct stat dirStat;
    ASSERT_EQ(stat(FIX_PERM_DIR, &dirStat), 0);
    ASSERT_TRUE(CreateFileWithPerm(FIX_PERM_FILE, dirStat.st_uid, dirStat.st_gid, FIX_PERM_WRONG_MODE, "[]"));
    char *buff = nullptr;
    EXPECT_EQ(GetFileBuff(FIX_PERM_FILE, &buff), ATRET_SUCCESS);
    EXPECT_NE(buff, nullptr);
    free(buff);
    struct stat fileStat;
    ASSERT_EQ(stat(FIX_PERM_FILE, &fileStat), 0);
    EXPECT_EQ(fileStat.st_mode & 0777, FIX_PERM_EXPECT_MODE);
    unlink(FIX_PERM_FILE);
}

/**
 * @tc.name: FixPerm_AllMismatch
 * @tc.desc: owner + group + mode all mismatch → chown + chmod fix → SUCCESS
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TokenLibKitTest, FixPerm_AllMismatch, TestSize.Level1)
{
    struct stat dirStat;
    ASSERT_EQ(stat(FIX_PERM_DIR, &dirStat), 0);
    ASSERT_TRUE(CreateFileWithPerm(FIX_PERM_FILE, GetWrongUid(dirStat.st_uid), GetWrongGid(dirStat.st_gid),
        FIX_PERM_WRONG_MODE, "[]"));
    char *buff = nullptr;
    EXPECT_EQ(GetFileBuff(FIX_PERM_FILE, &buff), ATRET_SUCCESS);
    EXPECT_NE(buff, nullptr);
    free(buff);
    struct stat fileStat;
    ASSERT_EQ(stat(FIX_PERM_FILE, &fileStat), 0);
    EXPECT_EQ(fileStat.st_uid, dirStat.st_uid);
    EXPECT_EQ(fileStat.st_gid, dirStat.st_gid);
    EXPECT_EQ(fileStat.st_mode & 0777, FIX_PERM_EXPECT_MODE);
    unlink(FIX_PERM_FILE);
}

/**
 * @tc.name: FixPerm_EmptyFileMismatch
 * @tc.desc: empty file + permission mismatch → FixFilePermission runs on empty-file path → SUCCESS + buff NULL
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TokenLibKitTest, FixPerm_EmptyFileMismatch, TestSize.Level1)
{
    struct stat dirStat;
    ASSERT_EQ(stat(FIX_PERM_DIR, &dirStat), 0);
    int32_t fd = open(FIX_PERM_FILE, O_WRONLY | O_CREAT | O_TRUNC, FIX_PERM_WRONG_MODE);
    ASSERT_GE(fd, 0);
    close(fd);
    ASSERT_EQ(chown(FIX_PERM_FILE, GetWrongUid(dirStat.st_uid), GetWrongGid(dirStat.st_gid)), 0);
    ASSERT_EQ(chmod(FIX_PERM_FILE, FIX_PERM_WRONG_MODE), 0);
    char *buff = nullptr;
    EXPECT_EQ(GetFileBuff(FIX_PERM_FILE, &buff), ATRET_SUCCESS);
    EXPECT_EQ(buff, nullptr);
    struct stat fileStat;
    ASSERT_EQ(stat(FIX_PERM_FILE, &fileStat), 0);
    EXPECT_EQ(fileStat.st_uid, dirStat.st_uid);
    EXPECT_EQ(fileStat.st_gid, dirStat.st_gid);
    EXPECT_EQ(fileStat.st_mode & 0777, FIX_PERM_EXPECT_MODE);
    unlink(FIX_PERM_FILE);
}

static void WritePermissionDefinitionExtFile(const char *content)
{
    const char *extFilePath = "/system/etc/access_token/accesstoken_permission_definition_ext.txt";
    int32_t fd = open(extFilePath, O_WRONLY | O_CREAT | O_TRUNC, S_IRUSR | S_IWUSR | S_IRGRP);
    if (fd < 0) {
        return;
    }
    (void)write(fd, content, strlen(content));
    close(fd);
}

static void RemovePermissionDefinitionExtFile()
{
    (void)unlink("/system/etc/access_token/accesstoken_permission_definition_ext.txt");
}

static bool KernelPermGranted(uint32_t tokenId, uint32_t opCode)
{
    bool isGranted = false;
    (void)OHOS::Security::AccessToken::GetPermissionFromKernel(tokenId, static_cast<int32_t>(opCode), isGranted);
    return isGranted;
}

static uint32_t GetTokenIdWithPerms(const char *processName, const char *aplStr,
    const char **perms, int32_t permsNum, const char **acls, int32_t aclsNum)
{
    const char *dcapList[] = { "AT_CAP" };
    NativeTokenInfoParams info = {
        .dcapsNum = 1,
        .permsNum = permsNum,
        .aclsNum = aclsNum,
        .dcaps = dcapList,
        .perms = perms,
        .acls = acls,
        .processName = processName,
        .aplStr = aplStr,
    };
    return static_cast<uint32_t>(GetAccessTokenId(&info));
}

/**
 * @tc.name: GetAccessTokenIdPermissionFilter001
 * @tc.desc: GetAccessTokenId with apl=system_basic filters disabled car-only and system_core permissions;
 *           enabling via permission definition ext file and adding ACL makes all three pass.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TokenLibKitTest, GetAccessTokenIdPermissionFilter001, TestSize.Level0)
{
    const char *permList[] = {
        "ohos.permission.CAMERA",
        "ohos.permission.vehicle.HVAC_INFO",
        "ohos.permission.INSTALL_BUNDLE",
    };
    uint32_t cameraCode = 0;
    uint32_t hvacCode = 0;
    uint32_t installCode = 0;
    ASSERT_TRUE(::TransferPermissionToOpcode("ohos.permission.CAMERA", &cameraCode));
    ASSERT_TRUE(::TransferPermissionToOpcode("ohos.permission.vehicle.HVAC_INFO", &hvacCode));
    ASSERT_TRUE(::TransferPermissionToOpcode("ohos.permission.INSTALL_BUNDLE", &installCode));

    uid_t originalUid = getuid();
    setuid(ACCESSTOKEN_UID);
    uint32_t rawTokenId = GetTokenIdWithPerms(
        "GetAccessTokenIdPermissionFilter001", "system_basic", permList, 3, nullptr, 0);
    ASSERT_NE(0U, rawTokenId);

    EXPECT_TRUE(KernelPermGranted(rawTokenId, cameraCode));
    EXPECT_FALSE(KernelPermGranted(rawTokenId, hvacCode));
    EXPECT_FALSE(KernelPermGranted(rawTokenId, installCode));

    setuid(originalUid);
    WritePermissionDefinitionExtFile("ohos.permission.vehicle.HVAC_INFO\n");
    ASSERT_EQ(AtlibInit(), ATRET_SUCCESS);

    setuid(ACCESSTOKEN_UID);
    const char *aclList[] = { "ohos.permission.INSTALL_BUNDLE" };
    rawTokenId = GetTokenIdWithPerms("GetAccessTokenIdPermissionFilter001", "system_basic", permList, 3, aclList, 1);
    ASSERT_NE(0U, rawTokenId);

    EXPECT_TRUE(KernelPermGranted(rawTokenId, cameraCode));
    EXPECT_TRUE(KernelPermGranted(rawTokenId, hvacCode));
    EXPECT_TRUE(KernelPermGranted(rawTokenId, installCode));

    (void)DeleteAccessTokenId("GetAccessTokenIdPermissionFilter001");
    setuid(originalUid);
    RemovePermissionDefinitionExtFile();
    (void)::SetPermissionEnabled("ohos.permission.vehicle.HVAC_INFO", false);
}

static constexpr const char *KERN_PERM_VALID = "ohos.permission.kernel.SUPPORT_PLUGIN";
static constexpr const char *KERN_PERM_NOT_KERNEL = "ohos.permission.vehicle.SMARTKEY_INFO";

static PermNameWithValue *CreateKernPermEntry(const char *name, int type, int valueNum)
{
    PermNameWithValue *entry = new PermNameWithValue;
    entry->type = type;
    entry->valueNum = valueNum;
    entry->permissionName = strdup(name);
    return entry;
}

static void FreeKernPermEntry(PermNameWithValue *entry)
{
    if (entry != nullptr) {
        free(entry->permissionName);
        delete entry;
    }
}

/**
 * @tc.name: GetAccessTokenIdKernPerm001
 * @tc.desc: AC-1 bool ValueNum=GRANTED, bitmap bit=1
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TokenLibKitTest, GetAccessTokenIdKernPerm001, TestSize.Level0)
{
    const char *processName = "KernPerm001";
    PermNameWithValue *kernEntry = CreateKernPermEntry(KERN_PERM_VALID, KERN_PERM_TYPE_BOOL, KERN_PERM_GRANTED);
    NativeTokenInfoParams infoInstance = {
        .permsNum = 0, .aclsNum = 0, .dcaps = nullptr, .perms = nullptr, .acls = nullptr,
        .aplStr = "system_core", .processName = processName,
        .kernPerms = { .permsNum = 1, .perms = kernEntry },
    };
    uint64_t tokenId = GetAccessTokenId(&infoInstance);
    ASSERT_NE(tokenId, 0);
    if (IsKernelSupportSpm()) {
        uint32_t perms[MAX_PERM_BIT_MAP_SIZE] = {0};
        uint32_t permsSize = MAX_PERM_BIT_MAP_SIZE;
        ASSERT_EQ(GetPermissionsFromKernel((uint32_t)tokenId, perms, permsSize), 0);
        uint32_t opCode = 0;
        ASSERT_TRUE(TransferPermissionToOpcode(KERN_PERM_VALID, &opCode));
        uint32_t index = opCode / KERNEL_PERM_BIT_NUM;
        EXPECT_TRUE((perms[index] & (1U << (opCode % KERNEL_PERM_BIT_NUM))) != 0);
    }
    FreeKernPermEntry(kernEntry);
    DeleteAccessTokenId(processName);
}

/**
 * @tc.name: GetAccessTokenIdKernPerm002
 * @tc.desc: AC-2 bool ValueNum=DENIED, bitmap bit=0
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TokenLibKitTest, GetAccessTokenIdKernPerm002, TestSize.Level1)
{
    const char *processName = "KernPerm002";
    PermNameWithValue *kernEntry = CreateKernPermEntry(KERN_PERM_VALID, KERN_PERM_TYPE_BOOL, KERN_PERM_DENIED);
    NativeTokenInfoParams infoInstance = {
        .permsNum = 0, .aclsNum = 0, .dcaps = nullptr, .perms = nullptr, .acls = nullptr,
        .aplStr = "system_core", .processName = processName,
        .kernPerms = { .permsNum = 1, .perms = kernEntry },
    };
    uint64_t tokenId = GetAccessTokenId(&infoInstance);
    ASSERT_NE(tokenId, 0);
    if (IsKernelSupportSpm()) {
        uint32_t perms[MAX_PERM_BIT_MAP_SIZE] = {0};
        uint32_t permsSize = MAX_PERM_BIT_MAP_SIZE;
        ASSERT_EQ(GetPermissionsFromKernel((uint32_t)tokenId, perms, permsSize), 0);
        uint32_t opCode = 0;
        ASSERT_TRUE(TransferPermissionToOpcode(KERN_PERM_VALID, &opCode));
        uint32_t index = opCode / KERNEL_PERM_BIT_NUM;
        EXPECT_TRUE((perms[index] & (1U << (opCode % KERNEL_PERM_BIT_NUM))) == 0);
    }
    FreeKernPermEntry(kernEntry);
    DeleteAccessTokenId(processName);
}

/**
 * @tc.name: GetAccessTokenIdKernPerm003
 * @tc.desc: AC-3 first call, kernPerms authorized name in JSON permissions
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TokenLibKitTest, GetAccessTokenIdKernPerm003, TestSize.Level0)
{
    const char *processName = "KernPerm003";
    PermNameWithValue *kernEntry = CreateKernPermEntry(KERN_PERM_VALID, KERN_PERM_TYPE_BOOL, KERN_PERM_GRANTED);
    NativeTokenInfoParams infoInstance = {
        .permsNum = 0, .aclsNum = 0, .dcaps = nullptr, .perms = nullptr, .acls = nullptr,
        .aplStr = "system_core", .processName = processName,
        .kernPerms = { .permsNum = 1, .perms = kernEntry },
    };
    uint64_t tokenId = GetAccessTokenId(&infoInstance);
    ASSERT_NE(tokenId, 0);
    char *fileBuff = nullptr;
    ASSERT_EQ(GetFileBuff(TOKEN_ID_CFG_FILE_PATH, &fileBuff), ATRET_SUCCESS);
    ASSERT_NE(fileBuff, nullptr);
    std::string content(fileBuff);
    free(fileBuff);
    EXPECT_TRUE(content.find(KERN_PERM_VALID) != std::string::npos);
    FreeKernPermEntry(kernEntry);
    DeleteAccessTokenId(processName);
}

/**
 * @tc.name: GetAccessTokenIdKernPerm004
 * @tc.desc: AC-4 repeat call with changed kernPerms, tokenId unchanged
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TokenLibKitTest, GetAccessTokenIdKernPerm004, TestSize.Level0)
{
    const char *processName = "KernPerm004";
    PermNameWithValue *kernEntry1 = CreateKernPermEntry(KERN_PERM_VALID, KERN_PERM_TYPE_BOOL, KERN_PERM_GRANTED);
    NativeTokenInfoParams info1 = {
        .permsNum = 0, .aclsNum = 0, .dcaps = nullptr, .perms = nullptr, .acls = nullptr,
        .aplStr = "system_core", .processName = processName,
        .kernPerms = { .permsNum = 1, .perms = kernEntry1 },
    };
    uint64_t tokenId1 = GetAccessTokenId(&info1);
    ASSERT_NE(tokenId1, 0);
    FreeKernPermEntry(kernEntry1);

    PermNameWithValue *kernEntry2 = CreateKernPermEntry(KERN_PERM_NOT_KERNEL, KERN_PERM_TYPE_BOOL, KERN_PERM_GRANTED);
    NativeTokenInfoParams info2 = {
        .permsNum = 0, .aclsNum = 0, .dcaps = nullptr, .perms = nullptr, .acls = nullptr,
        .aplStr = "system_core", .processName = processName,
        .kernPerms = { .permsNum = 1, .perms = kernEntry2 },
    };
    uint64_t tokenId2 = GetAccessTokenId(&info2);
    EXPECT_EQ(tokenId2, tokenId1);
    FreeKernPermEntry(kernEntry2);
    DeleteAccessTokenId(processName);
}

/**
 * @tc.name: GetAccessTokenIdKernPerm005
 * @tc.desc: AC-5 int type, bitmap bit=1
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TokenLibKitTest, GetAccessTokenIdKernPerm005, TestSize.Level0)
{
    const char *processName = "KernPerm005";
    PermNameWithValue *kernEntry = CreateKernPermEntry(KERN_PERM_VALID, KERN_PERM_TYPE_INT, 0);
    NativeTokenInfoParams infoInstance = {
        .permsNum = 0, .aclsNum = 0, .dcaps = nullptr, .perms = nullptr, .acls = nullptr,
        .aplStr = "system_core", .processName = processName,
        .kernPerms = { .permsNum = 1, .perms = kernEntry },
    };
    uint64_t tokenId = GetAccessTokenId(&infoInstance);
    ASSERT_NE(tokenId, 0);
    if (IsKernelSupportSpm()) {
        uint32_t perms[MAX_PERM_BIT_MAP_SIZE] = {0};
        uint32_t permsSize = MAX_PERM_BIT_MAP_SIZE;
        ASSERT_EQ(GetPermissionsFromKernel((uint32_t)tokenId, perms, permsSize), 0);
        uint32_t opCode = 0;
        ASSERT_TRUE(TransferPermissionToOpcode(KERN_PERM_VALID, &opCode));
        uint32_t index = opCode / KERNEL_PERM_BIT_NUM;
        EXPECT_TRUE((perms[index] & (1U << (opCode % KERNEL_PERM_BIT_NUM))) != 0);
    }
    FreeKernPermEntry(kernEntry);
    DeleteAccessTokenId(processName);
}

/**
 * @tc.name: GetAccessTokenIdKernPerm006
 * @tc.desc: AC-6 kernPerms empty, behavior same as no kernPerms
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TokenLibKitTest, GetAccessTokenIdKernPerm006, TestSize.Level1)
{
    const char *processName = "KernPerm006";
    NativeTokenInfoParams infoEmpty = {
        .permsNum = 0, .aclsNum = 0, .dcaps = nullptr, .perms = nullptr, .acls = nullptr,
        .aplStr = "system_core", .processName = processName,
        .kernPerms = { .permsNum = 0, .perms = nullptr },
    };
    uint64_t tokenIdEmpty = GetAccessTokenId(&infoEmpty);
    ASSERT_NE(tokenIdEmpty, 0);
    DeleteAccessTokenId(processName);
}

/**
 * @tc.name: GetAccessTokenIdKernPerm007
 * @tc.desc: AC-7 old code reads merged permissions, no crash
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TokenLibKitTest, GetAccessTokenIdKernPerm007, TestSize.Level1)
{
    const char *processName = "KernPerm007";
    PermNameWithValue *kernEntry = CreateKernPermEntry(KERN_PERM_VALID, KERN_PERM_TYPE_BOOL, KERN_PERM_GRANTED);
    NativeTokenInfoParams infoInstance = {
        .permsNum = 0, .aclsNum = 0, .dcaps = nullptr, .perms = nullptr, .acls = nullptr,
        .aplStr = "system_core", .processName = processName,
        .kernPerms = { .permsNum = 1, .perms = kernEntry },
    };
    uint64_t tokenId = GetAccessTokenId(&infoInstance);
    ASSERT_NE(tokenId, 0);
    NativeTokenInfoParams infoRead = {
        .permsNum = 0, .aclsNum = 0, .dcaps = nullptr, .perms = nullptr, .acls = nullptr,
        .aplStr = "system_core", .processName = processName,
    };
    uint64_t tokenId2 = GetAccessTokenId(&infoRead);
    EXPECT_EQ(tokenId2, tokenId);
    FreeKernPermEntry(kernEntry);
    DeleteAccessTokenId(processName);
}

/**
 * @tc.name: GetAccessTokenIdKernPerm008
 * @tc.desc: AC-8 combined count exceeds MAX_PERM_NUM, return INVALID_TOKEN_ID
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TokenLibKitTest, GetAccessTokenIdKernPerm008, TestSize.Level1)
{
    const char *processName = "KernPerm008";
    int32_t cnt = MAX_PERM_NUM + 1;
    PermNameWithValue *kernArr = new PermNameWithValue[cnt];
    for (int32_t i = 0; i < cnt; i++) {
        kernArr[i].type = KERN_PERM_TYPE_BOOL;
        kernArr[i].valueNum = KERN_PERM_GRANTED;
        kernArr[i].permissionName = strdup(KERN_PERM_VALID);
    }
    NativeTokenInfoParams infoInstance = {
        .permsNum = 0, .aclsNum = 0, .dcaps = nullptr, .perms = nullptr, .acls = nullptr,
        .aplStr = "system_core", .processName = processName,
        .kernPerms = { .permsNum = cnt, .perms = kernArr },
    };
    uint64_t tokenId = GetAccessTokenId(&infoInstance);
    EXPECT_EQ(tokenId, INVALID_TOKEN_ID);
    for (int32_t i = 0; i < cnt; i++) {
        free(kernArr[i].permissionName);
    }
    delete[] kernArr;
}

/**
 * @tc.name: GetAccessTokenIdKernPerm009
 * @tc.desc: AC-9 permission not in map, skip and others normal
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TokenLibKitTest, GetAccessTokenIdKernPerm009, TestSize.Level1)
{
    const char *processName = "KernPerm009";
    PermNameWithValue *kernArr = new PermNameWithValue[2];
    kernArr[0].type = KERN_PERM_TYPE_BOOL;
    kernArr[0].valueNum = KERN_PERM_GRANTED;
    kernArr[0].permissionName = strdup("ohos.permission.not.exist");
    kernArr[1].type = KERN_PERM_TYPE_BOOL;
    kernArr[1].valueNum = KERN_PERM_GRANTED;
    kernArr[1].permissionName = strdup(KERN_PERM_VALID);
    NativeTokenInfoParams infoInstance = {
        .permsNum = 0, .aclsNum = 0, .dcaps = nullptr, .perms = nullptr, .acls = nullptr,
        .aplStr = "system_core", .processName = processName,
        .kernPerms = { .permsNum = 2, .perms = kernArr },
    };
    uint64_t tokenId = GetAccessTokenId(&infoInstance);
    ASSERT_NE(tokenId, 0);
    if (IsKernelSupportSpm()) {
        uint32_t perms[MAX_PERM_BIT_MAP_SIZE] = {0};
        uint32_t permsSize = MAX_PERM_BIT_MAP_SIZE;
        ASSERT_EQ(GetPermissionsFromKernel((uint32_t)tokenId, perms, permsSize), 0);
        uint32_t opCode = 0;
        ASSERT_TRUE(TransferPermissionToOpcode(KERN_PERM_VALID, &opCode));
        uint32_t index = opCode / KERNEL_PERM_BIT_NUM;
        EXPECT_TRUE((perms[index] & (1U << (opCode % KERNEL_PERM_BIT_NUM))) != 0);
    }
    for (int32_t i = 0; i < 2; i++) {
        free(kernArr[i].permissionName);
    }
    delete[] kernArr;
    DeleteAccessTokenId(processName);
}

/**
 * @tc.name: GetAccessTokenIdKernPerm010
 * @tc.desc: AC-10 duplicate permissionName, last wins (DENIED overrides GRANTED)
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TokenLibKitTest, GetAccessTokenIdKernPerm010, TestSize.Level1)
{
    const char *processName = "KernPerm010";
    PermNameWithValue *kernArr = new PermNameWithValue[2];
    kernArr[0].type = KERN_PERM_TYPE_BOOL;
    kernArr[0].valueNum = KERN_PERM_GRANTED;
    kernArr[0].permissionName = strdup(KERN_PERM_VALID);
    kernArr[1].type = KERN_PERM_TYPE_BOOL;
    kernArr[1].valueNum = KERN_PERM_DENIED;
    kernArr[1].permissionName = strdup(KERN_PERM_VALID);
    NativeTokenInfoParams infoInstance = {
        .permsNum = 0, .aclsNum = 0, .dcaps = nullptr, .perms = nullptr, .acls = nullptr,
        .aplStr = "system_core", .processName = processName,
        .kernPerms = { .permsNum = 2, .perms = kernArr },
    };
    uint64_t tokenId = GetAccessTokenId(&infoInstance);
    ASSERT_NE(tokenId, 0);
    if (IsKernelSupportSpm()) {
        uint32_t perms[MAX_PERM_BIT_MAP_SIZE] = {0};
        uint32_t permsSize = MAX_PERM_BIT_MAP_SIZE;
        ASSERT_EQ(GetPermissionsFromKernel((uint32_t)tokenId, perms, permsSize), 0);
        uint32_t opCode = 0;
        ASSERT_TRUE(TransferPermissionToOpcode(KERN_PERM_VALID, &opCode));
        uint32_t index = opCode / KERNEL_PERM_BIT_NUM;
        EXPECT_TRUE((perms[index] & (1U << (opCode % KERNEL_PERM_BIT_NUM))) == 0);
    }
    for (int32_t i = 0; i < 2; i++) {
        free(kernArr[i].permissionName);
    }
    delete[] kernArr;
    DeleteAccessTokenId(processName);
}

/**
 * @tc.name: GetAccessTokenIdKernPerm011
 * @tc.desc: AC-11 isKernelEffect=false, skip and not in bitmap
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TokenLibKitTest, GetAccessTokenIdKernPerm011, TestSize.Level1)
{
    const char *processName = "KernPerm011";
    PermNameWithValue *kernEntry = CreateKernPermEntry(KERN_PERM_NOT_KERNEL, KERN_PERM_TYPE_BOOL, KERN_PERM_GRANTED);
    NativeTokenInfoParams infoInstance = {
        .permsNum = 0, .aclsNum = 0, .dcaps = nullptr, .perms = nullptr, .acls = nullptr,
        .aplStr = "system_core", .processName = processName,
        .kernPerms = { .permsNum = 1, .perms = kernEntry },
    };
    uint64_t tokenId = GetAccessTokenId(&infoInstance);
    ASSERT_NE(tokenId, 0);
    if (IsKernelSupportSpm()) {
        uint32_t perms[MAX_PERM_BIT_MAP_SIZE] = {0};
        uint32_t permsSize = MAX_PERM_BIT_MAP_SIZE;
        ASSERT_EQ(GetPermissionsFromKernel((uint32_t)tokenId, perms, permsSize), 0);
        uint32_t opCode = 0;
        if (TransferPermissionToOpcode(KERN_PERM_NOT_KERNEL, &opCode)) {
            uint32_t index = opCode / KERNEL_PERM_BIT_NUM;
            EXPECT_TRUE((perms[index] & (1U << (opCode % KERNEL_PERM_BIT_NUM))) == 0);
        }
    }
    FreeKernPermEntry(kernEntry);
    DeleteAccessTokenId(processName);
}

/**
 * @tc.name: GetAccessTokenIdKernPerm012
 * @tc.desc: types not 1 or 2, skip entry
 * @tc.type: FUNC
 */
HWTEST_F(TokenLibKitTest, GetAccessTokenIdKernPerm012, TestSize.Level1)
{
    const char *processName = "KernPerm012";
    PermNameWithValue kernArr[2];
    kernArr[0].type = 3;
    kernArr[0].valueNum = KERN_PERM_GRANTED;
    kernArr[0].permissionName = strdup(KERN_PERM_VALID);
    kernArr[1].type = KERN_PERM_TYPE_BOOL;
    kernArr[1].valueNum = KERN_PERM_GRANTED;
    kernArr[1].permissionName = strdup(KERN_PERM_VALID);
    NativeTokenInfoParams infoInstance = {
        .permsNum = 0, .aclsNum = 0, .dcaps = nullptr, .perms = nullptr, .acls = nullptr,
        .aplStr = "system_core", .processName = processName,
        .kernPerms = { .permsNum = 2, .perms = kernArr },
    };
    uint64_t tokenId = GetAccessTokenId(&infoInstance);
    ASSERT_NE(tokenId, 0);
    if (IsKernelSupportSpm()) {
        uint32_t perms[MAX_PERM_BIT_MAP_SIZE] = {0};
        uint32_t permsSize = MAX_PERM_BIT_MAP_SIZE;
        ASSERT_EQ(GetPermissionsFromKernel((uint32_t)tokenId, perms, permsSize), 0);
        uint32_t opCode = 0;
        ASSERT_TRUE(TransferPermissionToOpcode(KERN_PERM_VALID, &opCode));
        uint32_t index = opCode / KERNEL_PERM_BIT_NUM;
        EXPECT_TRUE((perms[index] & (1U << (opCode % KERNEL_PERM_BIT_NUM))) != 0);
    }
    free(kernArr[0].permissionName);
    free(kernArr[1].permissionName);
    DeleteAccessTokenId(processName);
}

/**
 * @tc.name: GetAccessTokenIdKernPerm015
 * @tc.desc: bool valueNum=2 (invalid), return INVALID_TOKEN_ID
 * @tc.type: FUNC
 */
HWTEST_F(TokenLibKitTest, GetAccessTokenIdKernPerm015, TestSize.Level1)
{
    const char *processName = "KernPerm015";
    PermNameWithValue kernEntry;
    kernEntry.type = KERN_PERM_TYPE_BOOL;
    kernEntry.valueNum = 2;
    kernEntry.permissionName = strdup(KERN_PERM_VALID);
    NativeTokenInfoParams infoInstance = {
        .permsNum = 0, .aclsNum = 0, .dcaps = nullptr, .perms = nullptr, .acls = nullptr,
        .aplStr = "system_core", .processName = processName,
        .kernPerms = { .permsNum = 1, .perms = &kernEntry },
    };
    uint64_t tokenId = GetAccessTokenId(&infoInstance);
    EXPECT_EQ(tokenId, INVALID_TOKEN_ID);
    free(kernEntry.permissionName);
}

/**
 * @tc.name: GetAccessTokenIdKernPerm016
 * @tc.desc: kernPerms permsNum>0 but perms=NULL, return INVALID_TOKEN_ID
 * @tc.type: FUNC
 */
HWTEST_F(TokenLibKitTest, GetAccessTokenIdKernPerm016, TestSize.Level1)
{
    const char *processName = "KernPerm016";
    NativeTokenInfoParams infoInstance = {
        .permsNum = 0, .aclsNum = 0, .dcaps = nullptr, .perms = nullptr, .acls = nullptr,
        .aplStr = "system_core", .processName = processName,
        .kernPerms = { .permsNum = 3, .perms = nullptr },
    };
    uint64_t tokenId = GetAccessTokenId(&infoInstance);
    EXPECT_EQ(tokenId, INVALID_TOKEN_ID);
}

/**
 * @tc.name: GetAccessTokenIdKernPerm020
 * @tc.desc: CheckKernPerms combined count (permsNum + kernPerms.permsNum) exceeds MAX_PERM_NUM
 * @tc.type: FUNC
 */
HWTEST_F(TokenLibKitTest, GetAccessTokenIdKernPerm020, TestSize.Level1)
{
    const char *processName = "KernPerm020";
    const char **perms = new const char *[MAX_PERM_NUM];
    for (int32_t i = 0; i < MAX_PERM_NUM; i++) {
        perms[i] = "ohos.permission.test1";
    }
    PermNameWithValue kernEntry;
    kernEntry.type = KERN_PERM_TYPE_BOOL;
    kernEntry.valueNum = KERN_PERM_GRANTED;
    kernEntry.permissionName = strdup(KERN_PERM_VALID);
    NativeTokenInfoParams infoInstance = {
        .permsNum = MAX_PERM_NUM, .aclsNum = 0, .dcaps = nullptr, .perms = perms, .acls = nullptr,
        .aplStr = "system_core", .processName = processName,
        .kernPerms = { .permsNum = 1, .perms = &kernEntry },
    };
    uint64_t tokenId = GetAccessTokenId(&infoInstance);
    EXPECT_EQ(tokenId, INVALID_TOKEN_ID);
    free(kernEntry.permissionName);
    delete[] perms;
}

/**
 * @tc.name: GetAccessTokenIdKernPerm021
 * @tc.desc: types=3 entry filtered by ShouldSkipKernPerm, not in bitmap or JSON
 * @tc.type: FUNC
 */
HWTEST_F(TokenLibKitTest, GetAccessTokenIdKernPerm021, TestSize.Level1)
{
    const char *processName = "KernPerm021";
    PermNameWithValue kernEntry;
    kernEntry.type = 3;
    kernEntry.valueNum = KERN_PERM_GRANTED;
    kernEntry.permissionName = strdup(KERN_PERM_VALID);
    NativeTokenInfoParams infoInstance = {
        .permsNum = 0, .aclsNum = 0, .dcaps = nullptr, .perms = nullptr, .acls = nullptr,
        .aplStr = "system_core", .processName = processName,
        .kernPerms = { .permsNum = 1, .perms = &kernEntry },
    };
    uint64_t tokenId = GetAccessTokenId(&infoInstance);
    ASSERT_NE(tokenId, 0);
    if (IsKernelSupportSpm()) {
        uint32_t perms[MAX_PERM_BIT_MAP_SIZE] = {0};
        uint32_t permsSize = MAX_PERM_BIT_MAP_SIZE;
        ASSERT_EQ(GetPermissionsFromKernel((uint32_t)tokenId, perms, permsSize), 0);
        uint32_t opCode = 0;
        ASSERT_TRUE(TransferPermissionToOpcode(KERN_PERM_VALID, &opCode));
        uint32_t index = opCode / KERNEL_PERM_BIT_NUM;
        EXPECT_TRUE((perms[index] & (1U << (opCode % KERNEL_PERM_BIT_NUM))) == 0);
    }
    free(kernEntry.permissionName);
    DeleteAccessTokenId(processName);
}

/**
 * @tc.name: GetAccessTokenIdKernPerm022
 * @tc.desc: perms with content + kernPerms appended, CreatePermsWithKernPerms copies existing perms
 * @tc.type: FUNC
 */
HWTEST_F(TokenLibKitTest, GetAccessTokenIdKernPerm022, TestSize.Level0)
{
    const char *processName = "KernPerm022";
    const char *permsArr[] = {"ohos.permission.test1", "ohos.permission.test2"};
    PermNameWithValue kernEntry;
    kernEntry.type = KERN_PERM_TYPE_BOOL;
    kernEntry.valueNum = KERN_PERM_GRANTED;
    kernEntry.permissionName = strdup(KERN_PERM_VALID);
    NativeTokenInfoParams infoInstance = {
        .dcapsNum = 0, .permsNum = 2, .aclsNum = 0,
        .dcaps = nullptr, .perms = permsArr, .acls = nullptr,
        .aplStr = "system_core", .processName = processName,
        .kernPerms = { .permsNum = 1, .perms = &kernEntry },
    };
    uint64_t tokenId = GetAccessTokenId(&infoInstance);
    ASSERT_NE(tokenId, 0);
    char *fileBuff = nullptr;
    ASSERT_EQ(GetFileBuff(TOKEN_ID_CFG_FILE_PATH, &fileBuff), ATRET_SUCCESS);
    ASSERT_NE(fileBuff, nullptr);
    std::string content(fileBuff);
    free(fileBuff);
    EXPECT_TRUE(content.find("ohos.permission.test1") != std::string::npos);
    EXPECT_TRUE(content.find(KERN_PERM_VALID) != std::string::npos);
    free(kernEntry.permissionName);
    DeleteAccessTokenId(processName);
}

/**
 * @tc.name: GetAccessTokenIdKernPerm023
 * @tc.desc: First call without kernPerms, second call with kernPerms, update triggered
 * @tc.type: FUNC
 */
HWTEST_F(TokenLibKitTest, GetAccessTokenIdKernPerm023, TestSize.Level1)
{
    const char *processName = "KernPerm023";
    NativeTokenInfoParams infoEmpty = {
        .permsNum = 0, .aclsNum = 0, .dcaps = nullptr, .perms = nullptr, .acls = nullptr,
        .aplStr = "system_core", .processName = processName,
        .kernPerms = { .permsNum = 0, .perms = nullptr },
    };
    uint64_t tokenId1 = GetAccessTokenId(&infoEmpty);
    ASSERT_NE(tokenId1, 0);

    PermNameWithValue kernEntry;
    kernEntry.type = KERN_PERM_TYPE_BOOL;
    kernEntry.valueNum = KERN_PERM_GRANTED;
    kernEntry.permissionName = strdup(KERN_PERM_VALID);
    NativeTokenInfoParams infoWithKern = {
        .permsNum = 0, .aclsNum = 0, .dcaps = nullptr, .perms = nullptr, .acls = nullptr,
        .aplStr = "system_core", .processName = processName,
        .kernPerms = { .permsNum = 1, .perms = &kernEntry },
    };
    uint64_t tokenId2 = GetAccessTokenId(&infoWithKern);
    EXPECT_EQ(tokenId2, tokenId1);

    if (IsKernelSupportSpm()) {
        uint32_t perms[MAX_PERM_BIT_MAP_SIZE] = {0};
        uint32_t permsSize = MAX_PERM_BIT_MAP_SIZE;
        ASSERT_EQ(GetPermissionsFromKernel((uint32_t)tokenId2, perms, permsSize), 0);
        uint32_t opCode = 0;
        ASSERT_TRUE(TransferPermissionToOpcode(KERN_PERM_VALID, &opCode));
        uint32_t index = opCode / KERNEL_PERM_BIT_NUM;
        EXPECT_TRUE((perms[index] & (1U << (opCode % KERNEL_PERM_BIT_NUM))) != 0);
    }
    free(kernEntry.permissionName);
    DeleteAccessTokenId(processName);
}

/**
 * @tc.name: GetAccessTokenIdKernPerm024
 * @tc.desc: kernPerms permsNum>0 but perms pointer is NULL, return INVALID_TOKEN_ID
 * @tc.type: FUNC
 */
HWTEST_F(TokenLibKitTest, GetAccessTokenIdKernPerm024, TestSize.Level1)
{
    const char *processName = "KernPerm024";
    NativeTokenInfoParams infoInstance = {
        .permsNum = 0, .aclsNum = 0, .dcaps = nullptr, .perms = nullptr, .acls = nullptr,
        .aplStr = "system_core", .processName = processName,
        .kernPerms = { .permsNum = 1, .perms = nullptr },
    };
    uint64_t tokenId = GetAccessTokenId(&infoInstance);
    EXPECT_EQ(tokenId, INVALID_TOKEN_ID);
}

/**
 * @tc.name: GetAccessTokenIdKernPerm025
 * @tc.desc: entry with NULL permissionName, CheckKernPerms hard fail
 * @tc.type: FUNC
 */
HWTEST_F(TokenLibKitTest, GetAccessTokenIdKernPerm025, TestSize.Level1)
{
    const char *processName = "KernPerm025";
    PermNameWithValue kernArr[2];
    kernArr[0].type = KERN_PERM_TYPE_BOOL;
    kernArr[0].valueNum = KERN_PERM_GRANTED;
    kernArr[0].permissionName = strdup(KERN_PERM_VALID);
    kernArr[1].type = KERN_PERM_TYPE_BOOL;
    kernArr[1].valueNum = KERN_PERM_GRANTED;
    kernArr[1].permissionName = nullptr;
    NativeTokenInfoParams infoInstance = {
        .permsNum = 0, .aclsNum = 0, .dcaps = nullptr, .perms = nullptr, .acls = nullptr,
        .aplStr = "system_core", .processName = processName,
        .kernPerms = { .permsNum = 2, .perms = kernArr },
    };
    uint64_t tokenId = GetAccessTokenId(&infoInstance);
    EXPECT_EQ(tokenId, INVALID_TOKEN_ID);
    free(kernArr[0].permissionName);
}

/**
 * @tc.name: GetAccessTokenIdKernPerm026
 * @tc.desc: kernPerms permsNum negative, return INVALID_TOKEN_ID
 * @tc.type: FUNC
 */
HWTEST_F(TokenLibKitTest, GetAccessTokenIdKernPerm026, TestSize.Level1)
{
    const char *processName = "KernPerm026";
    NativeTokenInfoParams infoInstance = {
        .permsNum = 0, .aclsNum = 0, .dcaps = nullptr, .perms = nullptr, .acls = nullptr,
        .aplStr = "system_core", .processName = processName,
        .kernPerms = { .permsNum = -1, .perms = nullptr },
    };
    uint64_t tokenId = GetAccessTokenId(&infoInstance);
    EXPECT_EQ(tokenId, INVALID_TOKEN_ID);
}

/**
 * @tc.name: GetAccessTokenIdKernPerm027
 * @tc.desc: kernPerms permsNum exceeds MAX_PERM_NUM, return INVALID_TOKEN_ID
 * @tc.type: FUNC
 */
HWTEST_F(TokenLibKitTest, GetAccessTokenIdKernPerm027, TestSize.Level1)
{
    const char *processName = "KernPerm027";
    NativeTokenInfoParams infoInstance = {
        .permsNum = 0, .aclsNum = 0, .dcaps = nullptr, .perms = nullptr, .acls = nullptr,
        .aplStr = "system_core", .processName = processName,
        .kernPerms = { .permsNum = MAX_PERM_NUM + 1, .perms = nullptr },
    };
    uint64_t tokenId = GetAccessTokenId(&infoInstance);
    EXPECT_EQ(tokenId, INVALID_TOKEN_ID);
}

/**
 * @tc.name: GetAccessTokenIdKernPerm028
 * @tc.desc: Update from non-zero perms to totalNum==0; old perms freed, JSON cleared
 * @tc.type: FUNC
 */
HWTEST_F(TokenLibKitTest, GetAccessTokenIdKernPerm028, TestSize.Level1)
{
    const char *processName = "KernPerm028";
    PermNameWithValue kernEntry1;
    kernEntry1.type = KERN_PERM_TYPE_BOOL;
    kernEntry1.valueNum = KERN_PERM_GRANTED;
    kernEntry1.permissionName = strdup(KERN_PERM_VALID);
    NativeTokenInfoParams infoWithKern = {
        .permsNum = 0, .aclsNum = 0, .dcaps = nullptr, .perms = nullptr, .acls = nullptr,
        .aplStr = "system_core", .processName = processName,
        .kernPerms = { .permsNum = 1, .perms = &kernEntry1 },
    };
    uint64_t tokenId1 = GetAccessTokenId(&infoWithKern);
    ASSERT_NE(tokenId1, 0);
    free(kernEntry1.permissionName);

    NativeTokenInfoParams infoEmpty = {
        .permsNum = 0, .aclsNum = 0, .dcaps = nullptr, .perms = nullptr, .acls = nullptr,
        .aplStr = "system_core", .processName = processName,
        .kernPerms = { .permsNum = 0, .perms = nullptr },
    };
    uint64_t tokenId2 = GetAccessTokenId(&infoEmpty);
    EXPECT_EQ(tokenId2, tokenId1);

    char *fileBuff2 = nullptr;
    ASSERT_EQ(GetFileBuff(TOKEN_ID_CFG_FILE_PATH, &fileBuff2), ATRET_SUCCESS);
    ASSERT_NE(fileBuff2, nullptr);
    std::string content2(fileBuff2);
    free(fileBuff2);
    EXPECT_TRUE(content2.find(KERN_PERM_VALID) == std::string::npos);

    DeleteAccessTokenId(processName);
}

/**
 * @tc.name: GetAccessTokenIdKernPerm029
 * @tc.desc: AC-29 repeat call with DENIED kernPerm (same name), IsPermsInfoSame returns false, update triggered
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TokenLibKitTest, GetAccessTokenIdKernPerm029, TestSize.Level1)
{
    const char *processName = "KernPerm029";
    PermNameWithValue *kernEntry1 = CreateKernPermEntry(KERN_PERM_VALID, KERN_PERM_TYPE_BOOL, KERN_PERM_GRANTED);
    NativeTokenInfoParams infoGranted = {
        .permsNum = 0, .aclsNum = 0, .dcaps = nullptr, .perms = nullptr, .acls = nullptr,
        .aplStr = "system_core", .processName = processName,
        .kernPerms = { .permsNum = 1, .perms = kernEntry1 },
    };
    uint64_t tokenId1 = GetAccessTokenId(&infoGranted);
    ASSERT_NE(tokenId1, 0);
    FreeKernPermEntry(kernEntry1);

    PermNameWithValue *kernEntry2 = CreateKernPermEntry(KERN_PERM_VALID, KERN_PERM_TYPE_BOOL, KERN_PERM_DENIED);
    NativeTokenInfoParams infoDenied = {
        .permsNum = 0, .aclsNum = 0, .dcaps = nullptr, .perms = nullptr, .acls = nullptr,
        .aplStr = "system_core", .processName = processName,
        .kernPerms = { .permsNum = 1, .perms = kernEntry2 },
    };
    uint64_t tokenId2 = GetAccessTokenId(&infoDenied);
    EXPECT_EQ(tokenId2, tokenId1);

    char *fileBuff = nullptr;
    ASSERT_EQ(GetFileBuff(TOKEN_ID_CFG_FILE_PATH, &fileBuff), ATRET_SUCCESS);
    ASSERT_NE(fileBuff, nullptr);
    std::string content(fileBuff);
    free(fileBuff);
    EXPECT_TRUE(content.find(KERN_PERM_VALID) == std::string::npos);
    FreeKernPermEntry(kernEntry2);
    DeleteAccessTokenId(processName);
}

/**
 * @tc.name: GetAccessTokenIdKernPerm030
 * @tc.desc: Repeat call with identical kernPerms, kernel permission bit must remain set
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(TokenLibKitTest, GetAccessTokenIdKernPerm030, TestSize.Level0)
{
    const char *processName = "KernPerm030";
    PermNameWithValue *kernEntry1 = CreateKernPermEntry(KERN_PERM_VALID, KERN_PERM_TYPE_BOOL, KERN_PERM_GRANTED);
    NativeTokenInfoParams info1 = {
        .permsNum = 0, .aclsNum = 0, .dcaps = nullptr, .perms = nullptr, .acls = nullptr,
        .aplStr = "system_core", .processName = processName,
        .kernPerms = { .permsNum = 1, .perms = kernEntry1 },
    };
    uint64_t tokenId1 = GetAccessTokenId(&info1);
    ASSERT_NE(tokenId1, 0);
    FreeKernPermEntry(kernEntry1);

    PermNameWithValue *kernEntry2 = CreateKernPermEntry(KERN_PERM_VALID, KERN_PERM_TYPE_BOOL, KERN_PERM_GRANTED);
    NativeTokenInfoParams info2 = {
        .permsNum = 0, .aclsNum = 0, .dcaps = nullptr, .perms = nullptr, .acls = nullptr,
        .aplStr = "system_core", .processName = processName,
        .kernPerms = { .permsNum = 1, .perms = kernEntry2 },
    };
    uint64_t tokenId2 = GetAccessTokenId(&info2);
    EXPECT_EQ(tokenId2, tokenId1);

    if (IsKernelSupportSpm()) {
        uint32_t perms[MAX_PERM_BIT_MAP_SIZE] = {0};
        uint32_t permsSize = MAX_PERM_BIT_MAP_SIZE;
        ASSERT_EQ(GetPermissionsFromKernel((uint32_t)tokenId2, perms, permsSize), 0);
        uint32_t opCode = 0;
        ASSERT_TRUE(TransferPermissionToOpcode(KERN_PERM_VALID, &opCode));
        uint32_t index = opCode / KERNEL_PERM_BIT_NUM;
        EXPECT_TRUE((perms[index] & (1U << (opCode % KERNEL_PERM_BIT_NUM))) != 0);
    }
    FreeKernPermEntry(kernEntry2);
    DeleteAccessTokenId(processName);
}
