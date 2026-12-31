# DidSdk 身份备份与 Host 迁移契约

[English](DidSdk-Identity-Backup-Host-Migration-Contract.md) · **简体中文**

`did-sdk` 0.8.0 · 规范性 · 2026-12-30 · **当前设计**

> 状态：本文是当前统一设计。`did-sdk` 提供 Person Backup Collection 核心、迁移授权与
> profile 验证器，以及统一签发 v2 的 dispatcher、签名和审计回执。独立的 Person Backup
> Service、issuer HTTP 端点、MigrationWorklist 执行与 App UI 仍在 did-sdk 之外。本契约
> 下的所有备份数据都使用唯一的当前 K_unlock 派生 Person Backup Collection 格式。

本契约是 Person 备份、Host 迁移与统一签发 v2 的权威规范。若与
[DidSdk 接口契约](DidSdk-Interface-Contract.zh-CN.md) 在这些主题上冲突，以本契约为准。

## 1. 规范性语言与范围

**必须（MUST）**、**不得（MUST NOT）**、**应该（SHOULD）**、**可以（MAY）** 采用
RFC 2119 的含义。

范围：

- Person Backup Collection：经认证的目录（catalog）、按 Host 分版本的身份快照、按
  日期和 sequence 切分的私有数据块、独立对象下载、K_unlock 派生的集合密钥计划、恢复 QR 与
  集合只读访问 authority；
- 同一稳定 `person_id` 在旧 Host 在线、旧 Host 丢失两种路径下的 Host 迁移；新 Host
  必须使用新 HostKey/HostID 和新 Person authority key；
- 通过统一签发 v2 重签仍有效的旧 Host 凭证及其 anchor，包含 policy、共享验证、anchor
  模式、回执与审计可观测性；
- 独立运营的 Person Backup Service 的协议边界；
- 迁移后轮换 recovery authority，并在新 Person authority、轮换后的 recovery authority、
  全新 `K_unlock` 与全新 catalog salt 下创建全新的备份集合；口令只有在通过当前新建策略后
  才可沿用。

非范围：

- 不做 client-rebind；旧 HostKey/HostID 不得成为新 Host 的当前身份；
- 不建立全局 Person 账本、Person 数据注册表或 chain-owner 全局签发策略注册表；
- 不改变 Provider、Service、Gateway 自有版本化策略之外的信任策略；
- 本修订不定义对象 retire/tombstone API 或服务端保留期策略；
- 普通邮件/文档同步不在本契约内；私有数据块的内容结构由 App 定义。

## 2. 术语与凭证模型

- **Person** 是不可变的 `person_id`，跨 Host 不变。Host 迁移产生新的 Person authority
  key，但保持 `person_id` 不变。
- **旧 Host / 新 Host**：每个 HostID 是该 Host 唯一固定 HostKey 和 HostSeed 的 Ed25519
  `did:key`。新 Host 必须生成自己的 HostSeed、HostKey、HostID 和新 Person authority key。
  旧 HostSeed/HostKey 不得被安装为新当前 Host。
- **迁移快照**：通过 `backup_v2` 以隔离 `IdentitySnapshotPayload` 打开的 identity
  snapshot。它仅用于确认、签名和恢复，不得作为当前 HostRuntime 或新 Host 凭证。
- **迁移会话**：由 `migration_id` 标识的一次迁移生命周期。
- **Issuer**：签发 VC 的 Provider、Service 或 Gateway/地址权威。chain-owner 治理 anchor，
  不是 VC issuer。每个 issuer 自己拥有进程内版本化签发策略。
- **Person recovery authority**（`recovery_authority`）：为恢复/迁移生成的独立 Ed25519
  did:key。它必须可备份；其 seed 在加密 identity snapshot 内受 K_unlock 派生密钥计划保护。
  其公钥通过 Provider 签发的
  PersonIdentityCredential 中可选 `credentialSubject.recovery_authority` claim 绑定。
  它可签署 `PersonHostMigrationGrant` 和集合 authority 操作，不得执行普通 Person 操作。
  旧 Host 丢失时的迁移只按 Provider 的版本化恢复策略接受它；新 Host 凭证继续携带该
  claim，或按策略轮换。
- **凭证分类**：`CredentialKind` 只有 `Anchor` 和 `Vc`。VC 是 W3C VC（`W3cVc`）或
  非 W3C/native VC（`ProviderVc`）。HostExecutionProof、HostRef、anchor id、VC hash 是
  引用/证据，不是凭证。
- **Backup Collection（`backup_set_id`）**：某 Person 的所有 Host identity snapshot 和
  private data block 共用的一个备份集合。它有一套 canonical 昵称/口令/`K_unlock`/
  `catalog_salt` 密钥计划、一个只读访问 authority 和一对 owner/recovery authority。
- **Backup Catalog**：该集合的 identity snapshot 与 private data block 的经认证、只追加
  索引，profile 为 `aimail.person-backup.catalog`。
- **Identity Snapshot**：针对且仅针对一个 `(host_id, identity_version)` 的独立加密对象，
  包含该 Host 的完整 did-sdk store snapshot。
- **Private Data Block**：集合私有数据命名空间中针对且仅针对一个 `(date, sequence)` 的
  独立加密对象。
- **K_unlock**：32 字节 CSPRNG 集合秘密。handle、access authority 与 root key 必须同时依赖
  canonical 昵称、口令、`K_unlock` 与 catalog salt。
- **Recovery QR**：`did_sdk::recovery_factor` 定义的单一种恢复 QR 格式。它携带 Person ID
  提示、`K_unlock`、recovery key id 与 generation，打开时需要口令。
- **Owner authority**：创建集合时固定的集合 owner Ed25519 did:key，通常是当时的 Person
  authority。Host 迁移更换 Person authority 时，不会自动替换它。
- **集合只读访问 authority**：当前集合密钥计划中 access seed 对应的 Ed25519 did:key，
  仅用于经认证的读取/列表。

## 3. 不变量

1. 同一 Person 同一时刻最多只有一个有效 Host。旧 Host 的 PersonIdentityCredential
   anchor 必须在新 Host 凭证签发前（或与其同事务原子地）撤销。由 profile 策略保留的
   Host 无关 anchor（例如 EmailBindingVC 通过 credentialStatus 引用的 EmailBinding
   anchor）不是旧 Host 的凭证 anchor，不因 Host 变化而仅据此撤销。
2. 新 Host 必须使用新的 HostKey、HostID、HostIdentityAnchor 和新 Person authority key。
   旧 HostSeed/HostKey 不得作为当前 Host 导入。
3. 重签后旧 Host 凭证、binding 和 anchor 仅作为历史，不得作为新 Host 当前凭证通过验证。
   被保留的 Host 无关 anchor 只保持其 Host 无关作用。
4. 迁移必须由旧 Person authority、按场景要求的旧 HostKey，或 Provider 已绑定的
   `recovery_authority` 授权。仅知道 `person_id` 永远不够。
5. 用作重签依据的旧证据必须在迁移时仍 active、未撤销、未过期，并绑定到旧 Host。
6. 迁移不得延寿：新有效期不得超过旧凭证剩余有效期或适用的 issuer 策略上限。
7. 迁移必须幂等、一次性、可审计：一个 `migration_id` 只对应一个目标新 Host，不能重放
   到其他目标或其他 predecessor。
8. 备份对象不可变；已接受的 catalog revision 只追加并以前一目录摘要链接；
   catalog 回滚或对象替换必须失败。
9. 身份迁移必须只依赖一份所选 identity snapshot。private data block 不得成为建立新 Host
   身份的前置条件；私有数据可在之后全量或按日期选择下载。
10. 本契约下每次统一 v2 签发/重签都必须由活动、已注册的版本化 policy 授权，并产生 §9
    定义的 policy 绑定回执。需要 policy 的路径遇到缺失、未知或拒绝 policy 时失败关闭。
11. 集合 handle、access authority 与 root key 只能通过当前固定计划由 canonical 昵称、口令、
    `K_unlock` 与 catalog salt 派生。不得存在仅凭口令或仅凭 `K_unlock` 的入口，也不得由
    catalog、请求或 QR 提供 KDF 参数。

## 4. Backup Collection 与 Catalog

### 4.1 Catalog 模型

带签名的 catalog profile 为 `aimail.person-backup.catalog`，包含：

```text
backup_set_id
person_id
catalog_revision              单调递增，从 1 开始
created_at, updated_at        RFC 3339
identity                      [IdentitySnapshotRef]
identity_latest               { host_id -> 最新 identity_version }
private_blocks                [PrivateDataBlockRef]
owner_authority               Ed25519 did:key
recovery_authority            必需 Ed25519 did:key；与 owner_authority 不同
backup_access_authority       集合 access seed 对应的只读 Ed25519 did:key
catalog_salt                  恰好 16 字节的 canonical 无 padding base64url
previous_catalog_digest?      blake2b:… 摘要；仅 revision 1 缺省
owner_signature?              128 位小写十六进制 Ed25519 签名
```

`IdentitySnapshotRef` 含 `host_id`、`identity_version`、可选 `parent_version`、`created_at`、
规范 `snapshot_ref`、`digest`、明文 `size` 和发布它的 `catalog_revision`。
`PrivateDataBlockRef` 含规范 `block_id`、`date`、`timezone`、正 `sequence`、`created_at`、
规范 `block_ref`、`digest`、明文 `size` 和 `catalog_revision`。

Catalog 是**经认证的规范 JSON 字节，不是加密对象**。Host ID、日期、大小、摘要、revision
和 authority 对存储服务可见，必须按敏感元数据而非秘密信息处理。对象 payload 加密；仅对象
envelope 的必需绑定字段和 catalog 元数据可见。

`owner_authority`、`recovery_authority` 与 `backup_access_authority` 必须是互不相同的
Ed25519 did:key。Catalog 必须原样保存集合密钥材料派生的 `backup_set_id` 与 access
authority；`recovery_authority` 是必需字段。集合 authority、`backup_set_id`、`person_id` 和
`catalog_salt` 在集合生命周期内固定；后续 revision 不得改变它们。更换 authority 或使用不同
authority 必须创建新集合。Catalog 不携带 KDF 算法或成本参数：Argon2id 成本固定在代码中，不得
由 catalog、请求或 QR 提供。

### 4.2 Catalog 认证、修订与回滚

`catalog_digest` 是 `blake2b:` 加对 `canonical_json(删除 owner_signature 后的 catalog)` 计算
BLAKE2b-256 的小写 hex。`owner_signing_input` 是 UTF-8 字节，每行（包括最后一行）以 LF
结尾：

```text
aimail.person-backup.catalog-signature
{backup_set_id}
{catalog_revision}
{catalog_digest}
{owner_authority}
```

`owner_signature` 是对这些字节的 64 字节 Ed25519 签名的小写十六进制（128 字符）。尽管字段
名如此，它可由 `owner_authority` 或集合已注册的 `recovery_authority` 产生；recovery 签名
不会替换 `owner_authority`。

- 被接受的第一个 catalog revision 必须是 revision 1、由 owner 签名、空集合（`identity=[]`、
  `private_blocks=[]`）且没有 `previous_catalog_digest`。该 owner 签名是集合创建的信任起点。
- 之后的 catalog revision 必须由 owner 或必需的 recovery authority 签名，且
  `catalog_revision = 前一 revision + 1`、`previous_catalog_digest` 等于前一 catalog 的摘要、
  authority 与 `catalog_salt` 保持不变。
- 每个新 revision 恰好引入一个新不可变对象。追加对象会增加 revision、记录对象的
  `catalog_revision`、必要时更新 `identity_latest`，并把 `previous_catalog_digest` 设为旧
  catalog 摘要。旧 revision 和旧对象引用永远不被修改或替换。
- 客户端必须按集合保存已接受的最高 `(catalog_revision, digest)`；遇到更低 revision、相同
  revision 但不同摘要，或更高 revision 的 `previous_catalog_digest` 不匹配已接受摘要时，
  必须拒绝。服务也必须在其已接受集合 head 上执行同样的回滚拒绝。
- 打开任何对象前必须持有有效签名 catalog。后续 revision 保留全部更早 identity snapshot；
  旧 `(host_id, identity_version)` 仍可按引用寻址。

### 4.3 Identity Snapshot

规范引用为 `identity/{backup_set_id}/{host_id}/{identity_version}`。Envelope profile 为
`aimail.person-backup.object`，明文 payload profile 为
`aimail.person-backup.identity-snapshot`。

- `identity_version` 按 Host 递增，从 1 开始。版本 1 无 parent；同一 Host 的后续版本必须为
  已发布最新版本 + 1，并以其为 `parent_version`。版本必须构成不中断的 Host 内链条；
  `identity_latest[host_id]` 必须指向该 Host 最新已发布版本。
- 快照包含该 Host 的完整 did-sdk store 状态，以及恢复所需的 Person root/authority 和
  recovery 材料：可导出的 KeyVault 项、credential store、DID/document 记录、anchor 证据、
  Host/Person/Address 记录。不可导出硬件 key 只保留元数据，不得伪造私钥。
- 快照明文含 `backup_set_id`、`person_id`、`host_id`、`identity_version`、`parent_version`、
  `created_at` 和完整 store snapshot。对象是一个原子 AEAD 密文；本修订不定义快照内部分块。
- 快照互相独立：打开它只需要签名 catalog 和由 canonical 昵称、口令、`K_unlock` 与 catalog
  的 `catalog_salt` 派生的集合密钥材料，不需要任何 private data block。材料的
  backup-set id 与 access authority 必须等于 catalog 中的值。缺失/截断快照必须 AEAD/digest
  校验失败，不能在 catalog 校验失败时用其他版本顶替。
- 旧 Host 快照在迁移后作为历史保留。新 Host 从自己的
  `(new_host_id, identity_version=1, parent_version=None)` 开始。
- 其他私有数据不属于 identity snapshot。

### 4.4 Private Data Block

规范引用为 `private/{backup_set_id}/{date}/{sequence}`，
`block_id = "private:{date}:{sequence}"`。Envelope profile 为
`aimail.person-backup.object`，明文 payload profile 为
`aimail.person-backup.private-block`。

- `date` 是用户本地自然日 `YYYY-MM-DD`，`timezone` 是该日期对应的 IANA 时区。同一日期的所有
  块必须使用同一时区；跨时区写入必须明确选择日期，不得与另一时区共用日期键。
- `sequence` 为正数，按日期严格递增，允许跳号；每个 `(date, sequence)` 唯一。块 payload 含
  集合/Person id、date、timezone、sequence、`created_at` 和 App 的 `data` JSON 值；该私有
  数据 schema 由 App 定义。
- 每个块是一个原子、独立认证的 AEAD 对象。打开它只需要签名 catalog 与匹配该 catalog 的
  集合密钥材料，不需要 identity snapshot。块可以独立于其他日期和 identity snapshot
  下载/发布。
- Catalog 不含私有日期完整性标记。“完整备份”是应用层声明全部所需 identity snapshot 和日期
  块都已包含；缺少某块不构成身份迁移失败。
- 私有数据不得放入 identity snapshot。快照和块可分别打开，不允许跨对象明文引用或共用 chunk。

## 5. 集合密钥计划、口令与对象认证

### 5.1 口令、K_unlock 与恢复 QR

口令是集合专属口令，**不得落盘**，在创建集合、创建/读取对象、恢复和生成恢复 QR 时输入。
它与 chain-owner 登录、备份服务账号、设备锁屏、邮箱凭据无关。任何组件不得将口令或派生 key
写入磁盘、KeyVault、preferences、日志、剪贴板或自动填充，不得使其出现在请求、错误或崩溃
报告中。`P` 按原始 ASCII 字节使用，不 trim、不做规范化。新集合、口令轮换和新恢复 QR 生成
适用当前新建策略；打开已有数据使用类型化 existing 口令路径，不得重新套用新建强度门槛。派生
key 必须 zeroize。

`K_unlock` 必须是操作系统 CSPRNG 生成的 32 字节。不得由口令、昵称或上一代 `K_unlock` 派生。
当前 Host 正常使用时仅将其存于设备绑定安全存储；备份副本只放在加密 Recovery QR 中。不得经
`BackupKeyVault` 或普通应用备份导出。`did_sdk::recovery_factor` 定义唯一 Recovery QR 格式：
固定 XChaCha20-Poly1305 与 Argon2id 参数、固定短头、canonical 无 padding base64url 和硬长度
上限；严格解析认证明文（`person_id` 提示、key id、generation 与 `K_unlock`）。QR 用口令
加密，不得当作 URL、发送给服务或记日志。

### 5.2 集合密钥计划

catalog salt 是每个集合全新的随机 16 字节值，以 canonical 无 padding base64url 存于 catalog。
计划固定在 `did_sdk::recovery_factor` 中：

```text
ctx = "aimail.person-backup.key-schedule\0"
      || u16_be(nickname_utf8.len()) || nickname_utf8 || K_unlock
kdf_salt = SHA-256("aimail.person-backup.kdf-salt\0" || ctx)
M = Argon2id(P_ascii, kdf_salt, v0x13, m=65536 KiB, t=3, p=1, 32 bytes)
handle = HKDF-SHA256(ikm=M, salt=empty,
                     info="aimail.person-backup.handle\0" || ctx, 32 bytes)
access_seed = HKDF-SHA256(ikm=M, salt=handle,
                          info="aimail.person-backup.access\0" || handle, 32 bytes)
root_key = HKDF-SHA256(ikm=M, salt=catalog_salt,
                       info="aimail.person-backup.root\0" || handle, 32 bytes)
backup_set_id = unpadded base64url(handle)
access_authority = Ed25519 did:key for access_seed
```

Argon2id 成本、输出长度与域标签固定在代码中。Catalog、请求或 QR 不得提供替代成本；更改计划
必须另行评审，不得引入第二套参数或兼容分支。`CollectionKeyMaterial` 是唯一生产入口。新集合
要求已验证的新建口令；已有数据要求类型化 existing 口令。两者都还需要 canonical 昵称、
`K_unlock` 与 catalog salt，只暴露派生的 handle/backup-set id、access authority/seed 与
root key。root key 绑定 `catalog_salt`；handle 与 access authority 不绑定。该 material 没有
序列化或 clone 实现，`Debug` 隐藏秘密，不得持久化。

### 5.3 对象 key、AAD 与摘要

每个 identity snapshot 和 private data block 都有独立的 24 字节 XChaCha20-Poly1305 nonce
（规范 base64url）。对象 key 和 AAD 从含恰好以下 14 个字段的规范 JSON 派生（类型无关字段
必须为 JSON `null`）：

```text
context = canonical_json({
  "profile": "aimail.person-backup.object",
  "object_type": "identity_snapshot" | "private_data_block",
  "backup_set_id": <string>,
  "person_id": <string>,
  "host_id": <string|null>,
  "identity_version": <u64|null>,
  "parent_version": <u64|null>,
  "date": <string|null>,
  "timezone": <string|null>,
  "sequence": <u64|null>,
  "catalog_revision": <u64>,
  "digest": <"blake2b:" + 64 lowercase hex>,
  "nonce": <base64url>,
  "size": <u64>
})
aad = ASCII("aimail.person-backup.object-aad\0") || context
object_key = HKDF-SHA256(ikm = root_key, salt = None, info =
    ASCII("aimail.person-backup.object-key\0") || context, length = 32)
```

明文是具体 payload 的紧凑规范 JSON。`digest` 是这些明文字节的 `blake2b:` 加 BLAKE2b-256
小写 hex；`size` 是明文字节数。nonce 必须全新随机，同一对象 key 不得重用。签名 catalog
绑定的字段（集合/Person id、对象类型/列表、Host/identity version/parent 或
date/timezone/sequence、catalog revision、digest、size 和规范引用）必须与对应 catalog 条目
一致。nonce 不是 catalog 字段，而是绑定在对象 key/AAD context 中。更改任一个绑定字段都会
改变 key 选择、AAD 或签名目录引用，必须在返回可用明文前失败。密文连同 tag 使用规范 base64url。

每个对象封/开只接受 `&CollectionKeyMaterial`。封/开前必须确认该 material 的
`backup_set_id` 与 access authority 完全等于 catalog 中的值，并使用其 root key 派生对象
key；不存在仅凭口令或仅凭 `K_unlock` 的对象 API。错误 material、错误口令、错误对象、错误
Host/version/parent/date/timezone/sequence、被篡改的 digest/size/nonce/ciphertext，或 catalog
中没有该精确不可变引用时必须失败关闭。解密后必须再次校验明文 digest/size、payload profile
和身份字段。每个对象是一个 AEAD 对象；格式不定义快照/块内部 chunk 列表。

### 5.4 集合只读访问 authority

`backup_access_authority` 是 §5.2 中 `access_seed` 对应的 Ed25519 did:key，不再由口令与
`backup_set_id` 单独派生。`CollectionKeyMaterial` 导出该 authority，并通过
`sign_access_request` / `sign_access_request_hex` 用其 access seed 签署读请求。

私钥 seed 使用 zeroizing 内存，不得序列化或记日志，也不是 Person authority。集合
owner/recovery authority 与只读访问 authority 必须彼此不同。该 authority 只能签 GET/list
认证，不得用于 PUT/publish、恢复或 owner 签名。Catalog 存储该访问 authority；服务从首个
owner 签名 catalog revision 上固定它。每次读/列表请求都必须认证，例如由只读 authority 对
请求 nonce、时间、操作、集合 id 和对象引用/revision 的签名认证。禁止匿名下载；不可猜的
`backup_set_id` 不构成认证。

## 6. Person Backup Service（独立服务）

Person Backup Service 是独立部署的密文/对象存储服务，不属于 chain-owner、链状态、anchor
治理或 anchor 审计，也不读取 anchor 记录。它存储签名 catalog 和加密对象，不得解密、记录
秘密或推断 VC 内容。其 API 以 `backup_set_id` 寻址：

```text
GET  /person-backups/{backup_set_id}/catalog
GET  /person-backups/{backup_set_id}/identity/{host_id}?version=latest|N
GET  /person-backups/{backup_set_id}/private/{date}?sequence=N
PUT  /person-backups/{backup_set_id}/identity/{host_id}/{version}
PUT  /person-backups/{backup_set_id}/private/{date}/{sequence}
POST /person-backups/{backup_set_id}/catalog/publish
```

- **集合创建**：revision 1 必须为 owner 签名且为空。服务必须验证 catalog 签名和结构，然后
  固定 `owner_authority`、`recovery_authority`、只读访问 authority、集合 id/Person 和
  `catalog_salt`；冲突集合必须拒绝。
- **Catalog revision**：服务必须验证 owner 或已注册 recovery 签名、精确的 revision 递增、
  前一摘要链接、authority 与 `catalog_salt` 不变，以及每个被引用对象的公开绑定字段与 catalog 条目
  一致。必须拒绝回滚和同 revision 不同摘要；每个新 catalog revision 恰好引入一个新对象。
- **对象**：PUT 需要 owner/recovery authority 认证，并在规范引用创建不可变对象字节；同一引用
  以不同字节复用必须拒绝。对象只有在包含它的 catalog revision 被接受后才 active；发布步骤
  与新 revision 成为集合 head 必须原子。客户端下载后必须再次核对对象/catalog 一致性。
- **读取/列表**：GET/list 需要固定只读访问 authority 认证（服务如支持，也可接受 owner 或
  recovery authority 的读取认证）；禁止匿名读。只读权限不得用于 PUT/publish。服务必须校验
  catalog 签名及其可见的对象 envelope 字段；它不能校验明文内容，不得把有效访问签名当作对象
  明文证明。
- 服务可见 catalog 元数据（Host ID、日期、大小、摘要）与密文。不得记录 key、尝试解密、索取
  口令或 `K_unlock`，也不得索取派生 key。必须拒绝未知 catalog/对象 profile 或版本。
- 最大 catalog/对象大小、revision 保留期、速率限制等运行参数可配置，不是信任根；超出限制
  必须失败。
- 本修订不定义对象 retire/tombstone 语义。catalog 中缺少某引用不代表授权删除或替换旧
  revision/对象。

## 7. 迁移授权

新 Host 已初始化新的 HostSeed/HostKey/HostID、HostIdentityAnchor 和新 Person authority
公钥后，创建迁移 offer。旧 Host 在线时由旧 Person authority 签署一次性 grant；旧 Host 丢失
时由 Provider 当前 PersonIdentityCredential claim 所绑定的 recovery authority 签署；不可
导出的硬件 Person authority 不能用于丢失路径。

```text
profile = "did-ddk.person-host-migration-grant/v1"
migration_id
person_id
old_host = { host_id, host_key_binding_hash, person_authority, credential_anchor_refs[] }
new_host = { host_id, host_key_binding_hash, person_authority, host_identity_anchor_id }
challenge
issued_at, expires_at
scope = 允许的迁移动作
signatures = (old_person_authority | recovery_authority)，可选 old_host_key、new_host_key
```

签名必须按 grant 的专用签名域覆盖全部字段。Grant 必须由旧 Person authority 或
Provider-attested recovery authority 签名；新 HostKey 必须签接受；旧 HostKey 的退役确认
按 Provider 策略可选。各 issuer 仍必须检查自己的 anchor 记录、当前性和版本化签发策略。一个
`migration_id` 只能对应一个目标新 Host，并由 issuer 账本保证一次性/防重放。Grant 会过期，
并发迁移必须互斥。Grant 不得包含恢复口令。

## 8. 备份恢复与迁移顺序

使用 Person Backup Collection 进行迁移时，必须遵守以下顺序：

1. 新 Host 以新的 HostSeed/HostKey/HostID、新 Person authority 和自己的 HostIdentityAnchor
   初始化。用户扫描或提供恢复 QR，并输入 canonical 昵称与口令。客户端解密 QR 取得
   `person_id` 提示、`K_unlock` 和 generation，按当前密钥计划派生 `backup_set_id` 与只读
   访问 authority，并用认证读取取回签名 catalog。派生集合 root key 还需要 catalog 中的
   `catalog_salt`。
2. 取回并验证签名 catalog，执行回滚保护，选择旧 Host 最新已发布 identity version（或明确
   指定的有效 identity version），并确认对应 catalog 条目不可变、引用正确。
3. **只下载这一份 identity snapshot**，校验 catalog 引用、digest/size、对象 AAD 和明文
   完整性；只能通过 `backup_v2` 以匹配的 `CollectionKeyMaterial` 打开为隔离的
   `IdentitySnapshotPayload`，绝不写入 active 新 Host store/runtime。该快照提供旧 Person/Host
   凭证、anchor 与 grant 所需的恢复材料。
4. 构造并验证 grant，按所需 Provider、Service、Gateway profile 走统一签发 v2，建立新 Host 的
   PersonIdentityCredential、PersonHostBinding、HostIdentityAnchor 和其他所需新凭证。旧
   Host 凭证 anchor 必须在签发前或与签发原子地撤销；被保留的 Host 无关 anchor 按 §9.4 和
   §10 的 profile 规则处理。
5. **只有身份迁移成功后**，才按日期和 sequence 下载所需 private data block（可全量，也可按
   日期选择）。私有块不得成为身份迁移、新 Host 激活或 recovery-authority grant 验证的前置
   条件。
6. 新 Host 不得把自己的 identity snapshot 或任何 catalog revision 追加到源集合。源集合的
   owner/recovery authority 仍绑定旧 Host，继续使用该集合无法隔离迁移后的新 Host。身份迁移
   完成后、把备份宣称为 recovery-ready 之前，新 Host 必须建立当前代的 owner/recovery
   authority，并完成全部所需 Provider/Service 凭证重签。每个可恢复的当前代有效 Provider
   credential 都必须证明同一个当前 recovery authority；覆盖不完整必须保持 pending/degraded，
   不得回退到旧 recovery 密钥。
7. 新 Host 必须创建全新集合，使用新的 CSPRNG `K_unlock` 和新的 `catalog_salt`。集合 owner
   必须是新 Person authority，recovery authority 必须是当前 recovery authority，首个 identity
   snapshot 必须是新集合中的 `(new_host_id, identity_version=1, parent_version=None)`。口令
   只有在通过当前新建策略后才可沿用；不得复用 `K_unlock` 或 `catalog_salt`。不得复制旧加密
   对象、private block 或废弃 recovery 种子。新快照必须包含当前 Host 身份和当前 recovery
   种子/证据；旧 catalog 状态和废弃迁移证据应被排除。创建该快照不得等待私有数据块。只有
   新集合/head 建立后才能生成新的恢复 QR；旧 QR 不得打开新集合。
8. 源集合被放弃，可以作为归档保留，但不会被追溯撤销、删除或对旧 Host 变为只读：旧 Host
   仍持有旧集合的 owner/recovery 密钥，旧口令与旧 `K_unlock` 仍可解密旧数据。新集合只隔离
   未来备份，不会撤销旧 Host 对旧集合、旧密文或旧私有数据块的访问。

旧 Host 在线路径可以从经认证的旧 Host 获取完整旧身份状态，而不经 Backup Service，但必须使用
等价的隔离快照并保持同样的 identity 先、private 后边界。没有 identity snapshot（或经认证的
旧 Host 在线等价物），也没有有效 grant/recovery 证明时，迁移不得只依赖 `person_id`；只能按
显式 Provider 恢复策略处理。


### 8.1 ClaimUpgrade 与 recovery authority 轮换

`ClaimUpgrade` 是标准 Reissue origin（`IssuanceReason::ClaimUpgrade`），区别于
`HostMigrationReissue`。它只更改当前 `PersonIdentityCredential` 的 `recovery_authority`
claim，不得更改 `person_id`、`person_authority`、`host_id`、assurance、display name、profile
或其他 Provider 定义 claim，也不得延长凭证有效期。Provider 必须验证当前 Host 的 HIA 当前性、
旧 credential/anchor 与 PersonHostBinding 链、当前 Person authority 的授权以及新恢复密钥的
持有证明；随后必须撤销旧 credential anchor，并通过统一签发 v2 以 `ClaimUpgrade` 回执签发
替代凭证，回执包含 predecessor 证据且不含 Host 迁移字段。同一个 predecessor anchor 在
ClaimUpgrade 与 HostMigration 之间至多只能有一个 successor：Provider 的持久 ledger 必须拒绝
针对同一 predecessor 的第二个不同操作。已完成的 replay 返回已存储回执；属于本行且仍 pending
的恢复不得把已撤销 anchor 重新当作新鲜证据。没有 recovery claim 的遗留凭证在旧 Host 已丢失时
仍不可恢复；只有当前 Host/Person authority 仍然可用时才可升级。

## 9. 统一签发 v2 与可观测性

### 9.1 Fresh 与 Reissue 的统一签发模型

本契约下所有新签发和所有 Host 迁移重签都必须走统一签发 v2。Fresh 与 Reissue 是同一操作的
两个 origin，不得存在绕过版本化 policy、共享验证、签名或回执的独立恢复路径/端点。

- `IssuanceOrigin::Fresh`：没有 predecessor。
- `IssuanceOrigin::Reissue { authorization: ReissueAuthorization }`：
  - `reason`：`HostMigrationReissue`、`ClaimUpgrade` 或 `Renewal`；
  - `predecessor`：`{ vc_hash, anchor_id, issuer }`，其中 `vc_hash` 为 64 位小写十六进制完整
    内容哈希，anchor_id 为旧凭证顶层 anchor id，issuer 为旧凭证 issuer DID；
  - `authorization_digest`：对完整 grant/证据的 `blake2b:` 加 64 位小写十六进制摘要；
  - `migration_id` 与 `expected_new_host`：仅 `HostMigrationReissue` 必含且必须来自/核对
    grant；ClaimUpgrade/Renewal 使用各自证据摘要，不得携带 Host 迁移字段。
- v2 reason 为 `Fresh`、`HostMigrationReissue`、`ClaimUpgrade`、`Renewal`。旧版 `Ordinary`
  reason 和可选 policy 的签发 helper 不是迁移重签或新的统一 v2 签发的兼容路径。
- `IssuanceRequest` 含 issuer、policy profile、credential type、claims、requested expiry、
  origin、可选 selective-disclosure/credentialStatus 数据及显式 anchor mode。Reissue 的
  claims 由 profile 验证器生成/验证；生成后的 request 是 policy 评估和签名的确切对象。

`HostMigrationReissue` 的 `authorization_digest` 必须是完整已签名 grant（含 signatures）的
摘要：

```text
domain = "aimail.issuance-v2.host-migration-grant-digest/v1"
input  = domain || "\n" || canonical_json(complete_signed_grant_json) || "\n"
digest = "blake2b:" || lowercase_hex(BLAKE2b-256(input))
```

`migration_id` 与 `expected_new_host` 必须由该 grant 复制或核验。同一 predecessor 下，issuer、
profile、credential type 以及稳定 Person/Service/relationship scope 证明必须保持不变；
predecessor 在验证时必须 current/active，并在迁移中撤销。

### 9.2 共享验证与 profile 验证器

共享签发 v2 dispatcher/validator 必须完成公共检查：

- Fresh 与 Reissue 都必须有 exact profile 的活动、已注册版本化 issuer policy，v2 中不存在
  no-policy allow；
- origin/authorization 结构，以及 predecessor/issuer/profile 一致性；
- grant/证据签名、时间边界、scope、`migration_id`/新 Host 目标；
- predecessor VC proof、anchor 证据、旧 anchor 当前性、anchor↔VC 绑定；
- 新旧 Host、Person、HostKeyBinding 与 HostIdentityAnchor/当前性一致性；
- 稳定字段保持、Host 绑定字段切换；
- `valid_until` 不得延长，并受 issuer policy 上限约束；
- 针对 issuer 账本的 replay/幂等检查。

Profile 验证器只能追加 profile 专属检查，必须返回完整 successor claims，不得跳过公共检查或
policy 门。PersonIdentityCredential 与 PersonServiceRelationshipVC 验证器
（`evaluate_person_identity_reissue`、`evaluate_person_service_relationship_reissue`）是
该 dispatcher 下的 profile 验证层，不是独立的签名/撤销/签发路径。Gateway 提供
EmailBinding/地址 profile 验证器。需要异步验证证据时验证器异步执行，并和 Fresh 一样经过同一
dispatcher。

Dispatcher 必须只评估一次所需 policy，并返回不透明的 policy 授权 token，其中携带规范 request、
已评估 context、policy 引用和有效期 cap。签名必须使用该 token；不得把未授权 request 重新解释
为 Fresh，也不得替换 claims/cap。签名前仍必须确认 SDK 当前安装的活动 policy 与 token 一致。
已经签发的 predecessor/migration 重放必须返回 issuer 存储的结果/回执或冲突，不得签发第二个
successor。

### 9.3 Policy 与回执可观测性

每个 issuer 安装自己不可变的版本化 policy。Policy 评估必须看到完整 v2 context：issuer、profile、
claims、requested validity、issuance origin/reason、predecessor、migration id、authorization
digest 和 expected new Host。未知/缺失/拒绝 policy、未知 policy version、需要 policy 但未启用时
必须在确认、创建 anchor 或签名前失败关闭。不存在 chain-owner 全局签发策略注册表。

每次成功的 v2 签发都必须返回且可持久化 `IssuanceReceipt`，包含：

```text
profile, policy_id, policy_version,
issuance_reason（Fresh 或确切 reissue reason）,
predecessor（Reissue；vc_hash、anchor_id、issuer）,
migration_id, authorization_digest, expected_new_host（适用时）,
new_credential { vc_hash, issuer, credential_type },
new_anchor { anchor_id, payload_hash }（仅创建新 anchor 时）,
effective_valid_until
```

`new_credential.vc_hash` 是 issuer proof、anchor id 和可选签后 finalizer 全部完成后最终完整 VC
的 hash。回执是审计输出，不是 VC。成功的 Provider/Service/Gateway 签发和每个成功的迁移
worklist 项必须把回执与其账本记录一起持久化；worklist 项必须记录 `policy_id`、
`policy_version`、reason、predecessor、old/new 引用和结果。已完成迁移重放必须返回存储的
回执，不得重算或重签。没有回执的成功迁移/重签视为未完成。

### 9.4 Anchor mode、preserved anchor 与签后 finalizer

Request 的显式 anchor mode 控制顶层 anchor：

- **NewAnchor（默认）**：Fresh 与 Reissue 都需要凭证 anchor provider；新凭证有顶层
  `anchor_id`，回执有 `new_anchor`。缺少 provider 必须失败关闭，Fresh 也同样适用。
- **PreservedExisting**：不得创建新顶层 anchor，provider 必须缺省。只有明确 allowlist 中的
  `credential.email-binding-vc/v1` + `EmailBindingVC` 允许使用。凭证必须恰好携带一个
  `credentialStatus.anchorId`；Reissue 时它必须等于 predecessor anchor id。凭证保留其 Host
  无关的 EmailBinding anchor 引用，没有顶层 `anchor_id`，回执 `new_anchor: None`。其他 profile
  不会被静默豁免。
- 对 EmailBindingVC，Host 无关的 EmailBinding anchor 跨迁移保留；只重签 Host 绑定的
  EmailBindingVC，使其 `subject_host` 指向新 Host；不创建新顶层 anchor，Host proof 通过
  finalizer 附加。
- Profile 签后 finalizer 在 issuer proof 和 anchor 创建之后、构建回执之前运行。它只能附加/
  替换独立的顶层 `host_proof`，不得修改 issuer 已签名或 anchor 覆盖的字段。回执 hash 必须
  使用 finalize 后的 VC，故 `new_credential.vc_hash` 覆盖 Host proof。Finalizer 错误或禁止的
  修改必须失败，并补偿已创建的新 anchor。`host_proof` 不参与 issuer 签名输入与 anchor payload
  hash，因此在 anchor 创建后附加它不会使该 anchor 失效。

## 10. MigrationWorklist 与重签类别

App/issuer 侧枚举旧身份快照中的 active 对象并检查当前 anchor 状态。每个 worklist 项记录
`object_ref`、issuer、状态（`auto`/`needs_user`/`expired`/`unavailable`/`not_migratable`）、
`policy_id`、`policy_version`、`old_ref`、`new_ref`、回执引用和结果。依赖顺序为新 Host
HostIdentityAnchor → Provider PersonIdentityCredential → 新 PersonHostBinding → Address
重新绑定 / Service relationship 重签。私有数据不是依赖项。

### 10.1 本地派生（自动）

- **HostIdentityAnchor**：新 Host 用自己的新 HostKey 创建 HIA，永不重用旧 HIA。
- **PersonHostBinding**：新 PersonIdentityCredential 到达后，由新 HostKey 和新 Person
  authority 自动创建并接受。

### 10.2 Provider PersonIdentityCredential

向旧凭证所属 Provider 提交签名 grant、旧凭证/anchor、旧/新 Host 和 authority、新 Host
proof。Provider 必须通过 `PersonIdentityReissueValidator` 与统一签发 v2 验证旧 IssuedVc
anchor、旧 PersonHostBinding 和 Provider 证据，并且必须先于或原子于签发新凭证/anchor 撤销该
Provider 签发的所有旧 Host PersonIdentityCredential anchor。新凭证保留 `person_id`、
assurance、display name 与 recovery claim（或按版本化策略轮换），使用新 Host 和新 Person
authority，具有新 anchor，且不得延长有效期。

多个 Provider 各自撤销自己的旧凭证；新 Host 至少需要一个被 Service 接受的新凭证。幂等按
`migration_id` 与 predecessor；不得签发给另一个新 Host。结果回执记录 policy id/version、
reason、predecessor 和新凭证/anchor。

### 10.3 Gateway / 地址权威

- Host 无关的 **EmailBinding anchor** 在 active 且策略允许时保留。Host 绑定的
  **EmailBindingVC** 以 preserved-anchor mode 通过统一签发 v2 重签，使
  `subject_host = new_host_id`，由签后 finalizer 附加 Host proof。它通过 credentialStatus
  保留同一 EmailBinding anchor，不创建新顶层 anchor；策略允许时无需新的邮箱 challenge。新回执
  的 `new_anchor: None`，VC hash 覆盖最终 Host proof。
- 地址权威撤销旧 active **AddressHostBinding**，并为新 HostID 签发新的 AddressHostBinding。
  Address 身份（email、mail-signing DID、key agreement）的复用由
  `address-migration-policy@vN` 决定。仅当旧 binding 无效/过期/不足或策略标记 `needs_user`
  时，该项才回退到正常外部绑定流程。
- App 不得自行签这些项；必须由 Gateway/地址权威执行重签。

### 10.4 Service relationship

Service 通过 `PersonServiceRelationshipReissueValidator` 与统一签发 v2，验证旧 relationship
VC/anchor 当前性、旧 PersonHostBinding/grant，以及新 Host PersonIdentityCredential/PHB。若其
policy 允许，则在无需再次 Service QR 确认的情况下，以新 IssuedVc anchor 重签新 Host 的
PersonServiceRelationshipVC；若 policy 标记 `needs_user`，只有该项回退到人工确认。不得延寿。
回执与旧 relationship 保留为历史。

### 10.5 无需重签 / 不可迁移

Host 无关事实（例如 active EmailBinding anchor 或 DomainControl anchor）无需重签，只在各自
profile 的 Host 无关语义内继续可用。旧 HostIdentityAnchor、PersonHostBinding、
AddressHostBinding、EmailBindingVC、PersonServiceRelationshipVC 和旧 IssuedVc anchor 在
重签成功后仅为历史，不得通过新 Host 当前验证。不能重签的项记录为 `not_migratable` 或
`unavailable`，不得报告为成功。

### 10.6 用户参与边界

用户在迁移开始时确认一次，并提供取得 `K_unlock` 所需的恢复 QR 与口令。之后自动 worklist 项
通过统一 v2 执行，没有逐项恢复端点。只有显式标记 `needs_user` 的 policy 才逐项询问。某项
失败不阻塞其他无关成功项，但必须如实记录且不得报告为成功。

## 11. 安全、失败与生命周期

威胁包括对象/密文窃取、离线口令或 `K_unlock` 猜测、catalog/对象替换、catalog revision 回滚、元数据推断
（Host ID、日期、大小、摘要）、grant 重放、旧 Host 复活、重复签发和备份服务被攻陷。

要求：

- AEAD 完整性、逐对象 key 派生、catalog 签名、对象/catalog 交叉绑定、回滚保护、一次性
  challenge、grant 过期、幂等 `migration_id` 和 predecessor 防重放、新 Host 证明、隔离恢复
  快照、速率/大小限制，以及先撤销或原子撤销后再签发；
- 备份读取/列表禁止匿名，每次请求都认证；只读访问 authority 永不可写，写与 catalog 发布需要
  owner/recovery authority；
- catalog 元数据对服务可见，是敏感信息而非秘密；服务不得解密、记录 key，也不得索取口令或
  `K_unlock`，或充当全局 Person/anchor 账本；
- 被已发布 catalog 引用的每个对象不可变，并绑定到其签名 catalog revision；认证的
  owner/recovery 写入只能在与 catalog 校验原子地进行、且尚无已发布 catalog 引用该对象时，替换
  同一路径上的未引用孤儿对象。客户端使用前必须验证 catalog 签名/revision/ref/digest/AAD；
- 签发/finalize 失败不得返回回执或成功；finalizer 失败或被禁止的修改必须补偿新 anchor；
  失败按同一迁移/predecessor 幂等重试，同时如实保留部分状态；
- 成功后旧 Provider 凭证已撤销，新 Host 拥有新 HIA/PHB 和 active 凭证，源集合成为被放弃的
  归档，未来备份使用新 Person authority、轮换后 recovery authority、全新 `K_unlock` 与全新
  `catalog_salt` 的全新集合。旧快照继续保留在源集合中。只要任一已枚举的旧 Host
  PersonIdentityCredential anchor 仍为 active，迁移不得报告完成；one-current-Host 不变量依赖
  完整的 Provider 枚举与验证者策略，并不由全局 Person 账本强制；
- 迁移不会撤销源集合的 owner/recovery 密钥。隔离依赖全新集合、轮换后的 recovery authority
  与全新 `K_unlock`/`catalog_salt`；旧集合数据仍可被持有旧密钥、旧口令或旧 `K_unlock` 者
  读取；
- 没有服务端解密后门，也不得仅按 `person_id` 回退迁移。

## 12. 一致性检查清单

- [ ] Catalog profile 为 `aimail.person-backup.catalog`，具有必需 owner/recovery/access
      authority、`catalog_salt`、无 KDF 参数、规范签名字节、owner 首签、单调
      `catalog_revision`、`previous_catalog_digest` 及回滚拒绝。
- [ ] Identity snapshot 按 `(host_id, identity_version)` 且 parent 链不中断；private block 按
      `(date, sequence)`，同一日期仅一个时区，且为独立 AEAD。
- [ ] 固定集合密钥计划使用 canonical 昵称、口令、`K_unlock` 与 `catalog_salt`；KDF 成本固定
      在代码中；不存在仅凭口令或仅凭 `K_unlock` 的入口。逐对象 key/AAD/digest、口令与 seed
      zeroize、集合 authorities 互异成立；每次读/列表均认证，禁止匿名访问。
- [ ] 客户端校验 catalog 签名与回滚保护；服务拒绝旧、冲突或未链接 catalog，以及被覆盖的已引用
      对象；未被 catalog 引用的孤儿对象只能由认证的 owner/recovery PUT 在目录引用前替换。
- [ ] 迁移先只下载一份所选 identity snapshot，之后才下载私有块；缺少私有块不阻塞身份迁移或
      Host 激活。
- [ ] 新 Host 使用新 HostSeed/HostKey/HostID、新 Person authority、新 HIA；旧 HostKey 不作
      当前导入；旧快照保留在源归档集合中。
- [ ] 迁移后新 Host 建立当前代 recovery authority，并创建全新集合（新 `K_unlock`、新
      `catalog_salt`、新 Person authority 为 owner、当前 recovery authority）；口令只有在
      通过当前新建策略后才可沿用。只为新集合生成新的恢复 QR。它绝不向源集合追加；源集合记录为
      被放弃，而非已撤销。
- [ ] ClaimUpgrade 使用统一签发 v2，只改变 `recovery_authority`、不延长有效期、撤销
      predecessor anchor、返回不含迁移字段的 ClaimUpgrade 回执，并与 HostMigration 在
      predecessor 上互斥。
- [ ] 迁移 grant 签名/过期/challenge/action scope 与单目标防重放成立；恢复路径使用
      Provider-attested recovery authority。
- [ ] 所有新签发和迁移重签使用 v2 Fresh/Reissue origin 与 exact reasons；使用共享
      dispatcher/公共检查与 profile 验证器；旧 Ordinary/可选 policy 不作为迁移绕过路径。
- [ ] 活动已注册 policy 必需且失败关闭；policy context 携带 reason、predecessor、
      migration/digest/new Host；回执记录 policy id/version、reason、predecessor、最终 VC hash
      和新 anchor；重放返回存储回执。
- [ ] Preserved anchor mode 仅 EmailBindingVC 且要求 credentialStatus 证据、
      `new_anchor: None`；finalizer 在回执前运行、只附加 `host_proof`，失败/修改时补偿新
      anchor。
- [ ] Provider/Gateway/Service 重签类别保持稳定/Host 绑定字段规则、旧 anchor 撤销/保留边界、
      有效期上限及真实 worklist 状态。
