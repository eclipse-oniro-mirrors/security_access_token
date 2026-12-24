# AccessTokenManager Service

## 核心职责

管理权限授予状态（应用是否拥有权限：granted/denied）和授予模式（system_grant/user_grant）。

## 知识索引

改动前按场景读取对应文件或查看代码：

| 场景 | 先读 |
| --- | --- |
| 四阶段安装/更新流程 | `InstallSessionManager`、`AccessTokenManagerService`、`PermissionManager`、`AccessTokenInfoManager` |
| 权限验证高频路径 | `PermissionDataBrief`、`PermissionManager`、`VerifyAccessToken` |
| TokenID/UID 分配 | `AccessTokenIDManager`、`AccessTokenInfoManager`、迁移或保留 token 逻辑 |
| 权限状态持久化 | `database/`、`DataTranslator`、`PermissionManager`、`AccessTokenInfoManager` |
| 权限定义 | `frameworks/common/*/permission_map.*`、`frameworks/common/*.py`、`PermissionManager` |
| IPC/IDL/Parcel | `include/service`、idl、framework Parcel 类、客户端/代理/存根调用路径 |
| 迁移或保留token 行为 | `AccessTokenMigrationManager`、`InstallSessionManager`、`AccessTokenIDManager` |
| 保留/非信任应用 | 检查 token 集合成员关系、缓存所有权、持久化更新 |
| 权限定义访问模式 | 使用 `permission_map.h` 的 `GetPermissionBriefDef()`，不查库 |
| 数据一致性保证 | 必须遵循：Kernel → Database → Cache 顺序 |

## 项目约束

### IPC 入口鉴权顺序

- **先鉴权后业务**：所有 Stub 分发的 service 入口方法第一步完成对端权限/身份校验（`IsSystemAppCalling`、`VerifyAccessToken` 权限判断、native/shell/指定 SA token 判定、自绑定语义），通过后才执行参数校验、`PreVerify*`、锁获取、DB/缓存访问与状态写入
- **调用方 token 类型判断用属性位解析**：`TokenIDAttributes::GetTokenIdTypeEnum(callingTokenID)`
- **调用方指定的目标 tokenid/bundleName/appUid 等参数**：鉴权通过后需通过 `PreVerify*` 触发对应应用的缓存加载完成，再执行后续查询或状态操作
- 纯查询、无权限语义的接口不强制加校验，但放宽既有校验需显式评审（见根 AGENTS.md「需显式审查/升级」）

### 高风险路径
- **VerifyAccessToken**：高频调用，禁止增加 DB 查询或阻塞操作
- **四阶段安装流程**：必须检查全部四个阶段，不能孤立修改某一阶段
- **权限定义访问**：必须从 `permission_map.h` 获取，不能查 `permission_definition_table`
- **DB 存储权限名**：存储 `permission_name`（字符串）而非 `perm_code`（整数），因为映射不稳定

### 关键不变量
- **TokenID 集合互斥**：每个 TokenID 只能属于 `tokenIdSet_`、`reservedTokenIdSet_`、`untrustedTokenIdSet_` 之一
- **UID 唯一性**：不同应用不能共享 UID，每个 UID 映射到一个 bundleId
- **数据一致性顺序**：Kernel → Database → Cache，失败时需回滚
- **缓存生命周期**：活跃应用常驻内存，非活跃应用按需加载/释放
- **InfoManager 与 IDManager 缓存联动**：修改 `AccessTokenInfoManager` 中缓存（`hapTokenInfoMap_`/`hapTokenIdMap_`/reserved 索引）时，必须同步关联更新 `AccessTokenIDManager` 中 tokenId（`tokenIdSet_`/`reservedTokenIdSet_`/`untrustedTokenIdSet_`）与 bundleId（`bundleIdSet_`）的状态，反之亦然——两侧状态必须在同一变更点保持一致，禁止只改一侧。注意：reserved 与 untrusted 的 tokenId **不在** `hapTokenInfoMap_` 和 `hapTokenIdMap_` 中（这两张表仅承载 ACTIVE token；reserved/untrusted 状态的 token 信息仅存于 DB，查询走 DB 快照路径，不做缓存写入）
- **hapTokenInfoMap_ 与 hapTokenIdMap_ 内容必须一致（仅 local token）**：对 local token，两张表是双向索引（tokenId ↔ 三元组 bundleName&userId&instIndex）——`hapTokenInfoMap_` 中每个 local token 必须在 `hapTokenIdMap_` 有对应的三元组条目，反之亦然；任何一侧的增删必须在同一变更点同步另一侧，禁止出现单侧悬空条目。**该约束对 remote token 不成立**：remote token 仅存在于 `hapTokenInfoMap_`（`IsRemote() == true`），不进入 `hapTokenIdMap_`——若把 remote tokenid 记录进 `hapTokenIdMap_`，同三元组的 local token 索引条目会被覆盖

### 禁止改动（需显式审查）
- 不改变四阶段安装流程的原子性或回滚规则
- 不改变权限继承规则（`UpdatePermStatus` 逻辑）
- 不改变保留 token 类型的行为（`RESERVED_IDENTITY` / `RESERVED_DATA`）
- 不改变 ACL/EDM 检查规则或优先级
- 不改变 IDL/Parcel 字段顺序或序列化格式

### 常见陷阱
- 只改数据库持久化而不检查缓存初始化、刷新、回滚、启动恢复
- 只改某一阶段安装流程而不检查其它阶段的依赖
- 改权限定义而只更新枚举不更新映射，或反之
- 优化高频路径时跳过验证、权限检查或状态同步
- 查询权限定义表而非使用 `permission_map.h`

## 完成定义

改动必须满足：
- 构建受影响的服务目标
- 说明权限语义、安装流程、token 生命周期或持久化行为是否变化
- 报告验证的内核、迁移、安装会话场景，未验证的风险

## 关键流程速查

### 四阶段安装流程
1. **CheckHapSignInfo**：验证签名，创建会话
2. **CheckHapPermissionInfo**：检查权限列表（ACL/EDM），初始化状态
3. **PrepareHapIdentity**：分配 TokenID 和 UID，处理保留 token
4. **FinishInstall**：写库、通知 SPM、清理会话

### 权限验证路径
```
Client Process → Kernel Cache (fast)
→ VerifyAccessToken (IPC) → PermissionDataBrief → Result
```

### 数据一致性保证
```
1. Kernel → 2. Database → 3. Cache
失败时回滚已完成的步骤
```

- BinTokenID/父 HAP TokenID 解析链路如果引入更细粒度的内部失败原因，`GetHapTokenInfo` 等既有对外查询接口仍需对非法或不可解析 TokenID 返回兼容错误码 `ERR_TOKENID_NOT_EXIST`，不能把内部错误直接暴露给调用方

## 相关模块

| 模块 | 职责 |
| --- | --- |
| AccessTokenManager | 权限授予状态（HAS permission?） |
| PrivacyManager | 权限使用记录/状态（USING permission?） |
| TokenSyncManager | 分布式权限同步 |
| SPM | 内核权限执行（FinishInstall 后） |
