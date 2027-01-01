# DidSdk Person 备份与恢复契约

[English](DidSdk-Identity-Backup-Host-Migration-Contract.md) · **简体中文**

`did-sdk` 0.8.0 · 规范性 · 2026-12-30 · **当前设计**

> 状态：本文是 Person 备份与恢复的当前统一契约。`did-sdk` 提供 K_unlock 派生的 Person Backup
> Collection 核心、链主证明的 `PersonControlState` 恢复转换、当前 Host 凭证、backup-head 锚定
> 与统一签发 v2 管线。独立的 Person Backup Service、Provider/Service HTTP 端点与 App 编排仍在
> did-sdk 之外。所有备份数据使用唯一的当前 K_unlock 派生格式。
>
> 已移除接口：`did_sdk::migration`、`PersonHostMigrationGrant`、`HostMigrationReissue`/
> `ClaimUpgrade` issuance reason 与 validator、`migration_id`/`expected_new_host` 字段、grant
> helper 与旧 v1 backup-envelope API 不属于本契约，不得使用。恢复由本文的
> PersonControlState/RecoveryTransition 回执治理。

## 1. 规范性语言与范围

**必须（MUST）**、**不得（MUST NOT）**、**应该（SHOULD）**、**可以（MAY）** 采用 RFC 2119
的含义。

范围：

- Person Backup Collection：经认证的 catalog、按 Host 分版本的 identity snapshot、按日期和
  sequence 切分的 private data block、独立对象下载、K_unlock 派生的集合密钥计划、恢复 QR 与
  只读 access authority；
- 作为唯一当前 Host 权威的 PersonControlState；RecoveryTransition 及其链主证明回执；短期
  HostCurrentCredential；backup-head 锚定与高风险 Host operation 验证；
- 使用经证明恢复回执对 Provider PersonIdentityCredential 与 Service
  PersonServiceRelationshipVC 的恢复驱动重签；
- 统一签发 v2：活动版本化 policy 下的 Fresh 与 Renewal 签发、不透明授权、显式 anchor mode 与
  固定九字段回执；
- 独立运营的 Person Backup Service 的边界。

非范围：

- 不读取、转换、提供或回退到旧 Host-migration grant、recovery-claim upgrade、已移除 issuance
  reason 或旧 backup envelope；
- 不做 client-rebind，也不把已退休 HostKey/HostID 当作当前 Host；
- 不建立全局 Person 账本、Person 数据注册表或 chain-owner 全局签发策略注册表；
- 本修订不定义对象 retire/tombstone API 或服务端保留期策略；
- 普通邮件/文档同步不在本契约内；私有块内容由 App 定义。

## 2. 术语

- **Person** 是不可变的 `person_id`。恢复会替换当前 Host 与 Person authority，但保持
  `person_id` 不变。
- **当前 Host / 恢复 Host**：每个 HostID 是该 Host 唯一固定 HostKey 的 Ed25519 `did:key`。
  恢复 Host 必须生成新的 HostSeed、HostKey、HostID、HostIdentityAnchor 与 Person authority。
  已退休 HostKey/HostID 不得被安装为当前 Host。
- **K_unlock**：32 字节 CSPRNG 集合秘密。集合 handle、access authority 与 root key 必须同时
  依赖 canonical 昵称、口令、`K_unlock` 与 catalog salt。
- **Recovery QR**：`did_sdk::recovery_factor` 定义的唯一恢复 QR 格式。它携带 Person ID 提示、
  `K_unlock`、recovery key id 与 generation，打开时需要口令。
- **PersonControlState**：链主证明的记录，包含某 Person 的 epoch、精确当前
  Host/HIA/HostKeyBinding/Person authority、当前 recovery authority、活动 backup-set id 与当前
  backup head。它是 Person 当前性与活动集合的唯一权威。
- **RecoveryTransition**：由 R0 签名、H1 接受并由 R1 提供持有证明的恢复转换，在下一 epoch 原子
  替换当前 Host 权威。其链主证明的 **RecoveryTransitionReceipt** 记录前后状态。
- **PersonDeletion**：由当前 HostKey 与当前 recovery authority 共同签名的
  `PersonDeletion { body, host_key_signature, recovery_authority_signature }`，body 为
  `{ person_id, previous_epoch, previous_state_digest, nonce, issued_at }`。它是永久删除 Person
  而不迁移的唯一协议对象。其链主证明的 **PersonDeletionReceipt** 记录被删除 Person、epoch、
  state digest、释放的 Host、时间与 deletion digest。chain-owner 将已接受删除与回执存入持久
  tombstone。
- **Person recovery authority**（`recovery_authority`）：从当前状态签署 RecoveryTransition 的
  独立 Ed25519 did:key。其 seed 在加密 identity snapshot 内受集合密钥计划保护；公钥通过
  Provider 签发的可选 `credentialSubject.recovery_authority` claim 绑定，当前登记与恢复签发
  携带它。
- **Backup Collection（`backup_set_id`）**：某 Person 的 Host identity snapshot 与 private data
  block 共用的备份集合。它有一套 canonical 昵称/口令/`K_unlock`/`catalog_salt` 密钥计划、一个
  只读 access authority 和一对 owner/recovery authority。
- **Backup Catalog**：该集合 identity snapshot 与 private data block 的经认证、只追加索引，
  profile 为 `aimail.person-backup.catalog`。
- **Identity Snapshot**：针对且仅针对一个 `(host_id, identity_version)` 的独立加密对象，包含该
  Host 的完整 did-sdk store snapshot。
- **Private Data Block**：集合私有数据命名空间中针对且仅针对一个 `(date, sequence)` 的独立
  加密对象。
- **Owner authority**：创建集合时固定的集合 owner Ed25519 did:key，通常是当时的 Person
  authority。恢复不会原地替换它。
- **集合只读访问 authority**：集合密钥计划中 access seed 对应的 Ed25519 did:key，仅用于经认证
  的读取/列表。
- **恢复驱动重签**：在 RecoveryTransition 被接受后签发 Provider PersonIdentityCredential 或
  Service PersonServiceRelationshipVC；新 claims 绑定回执的当前 Person/recovery authority 与
  transition digest。

## 3. 不变量

1. `PersonControlState` 是当前 Host/HIA/HostKeyBinding/Person authority、当前 recovery
   authority 与活动 backup collection/head 的唯一权威。旧 Host 即使旧凭证/anchor 仍有效也
   不得通过当前性验证。
2. RecoveryTransition 必须递增 epoch、绑定精确 previous state digest，并指定与旧值不同的新
   Host/HIA/HostKeyBinding/Person authority 与 recovery authority；R0、H1、R1 三方签名都必须
   存在并使用不同域。
3. chain-owner 原子应用被接受的转换，并证明包含前后状态的 receipt。消费者必须用 pinned root
   验证证明，并将 receipt 与新鲜经证明的 PersonControlState 匹配，之后才能把 A1/R1 当作当前。
4. 只有当前 Host 可以锚定 backup head 或执行高风险 Person 操作。普通操作需要短期
   HostCurrentCredential 与匹配 HostExecutionProof；凭证不是 bearer token。高风险操作必须在线
   向 chain-owner 做 Host-operation 验证。
5. 备份对象不可变；已接受 catalog revision 只追加并以前一目录摘要链接；catalog 回滚与对象
   替换必须失败。
6. 身份恢复必须只依赖一份所选 identity snapshot。private data block 不得成为建立新 Host 或
   完成恢复的前置条件，可在之后下载。
7. 集合 handle、access authority 与 root key 只能通过固定计划由 canonical 昵称、口令、
   `K_unlock` 与 catalog salt 派生。不存在仅凭口令或仅凭 `K_unlock` 的入口，也不接受 catalog、
   请求或 QR 提供 KDF 参数。
8. 恢复驱动的 Provider/Service 重签必须在签名凭证中绑定回执的当前 Person authority、recovery
   authority 与 transition digest；使用当前 anchored 签发路径与 issuer-local policy gate，不
   发明已移除的 issuance reason 或第二套凭证格式。
9. 统一签发 v2 只使用 `Fresh` 与 `Renewal`；`Ordinary` 是前 v2 legacy 默认值，v2 永不发出。
   每次成功的 v2 签发都有固定九字段回执。
10. 源集合作为归档保留，不被追溯撤销。新一代使用全新集合；旧持有者仍可用旧密钥、旧口令与
    旧 `K_unlock` 解密旧集合。
11. 同一 Host 同一时间至多承载一个未删除 Person。初始登记必须拒绝已属于另一个 Person 的
    active Host；RecoveryTransition 必须拒绝已被占用的目标 Host。同一 Person 注册的精确重放，
    或最后一次已接受转换的精确重放，仍在占用检查之前判定为幂等。转换在原子提交时释放旧
    Host；删除立即释放其 Host。
12. 删除必须由当前 HostKey 与当前 recovery authority 在独立删除域分别签名；首次接受必须
    精确匹配当前 Person、epoch、state digest、当前 Host 级证据与 `issued_at` 时效。被
    tombstone 的 PersonID 必须被登记拒绝，且不得再恢复或获得凭证、高风险操作与 backup-head
    写入。已接受签名删除的精确重放返回存储回执；该 Person 的任何不同删除均冲突。tombstone
    与 active Host 唯一性属于 chain-owner canonical state、snapshots 与 restores。

## 4. Backup Collection 与 Catalog

### 4.1 Catalog 模型

签名 catalog profile 为 `aimail.person-backup.catalog`，包含：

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

Catalog 是**经认证的规范 JSON 字节，不是加密对象**。Host ID、日期、大小、摘要、revision 与
authority 对存储服务可见，必须按敏感元数据而非秘密信息处理。

`owner_authority`、`recovery_authority` 与 `backup_access_authority` 必须是互不相同的 Ed25519
did:key。Catalog 必须原样保存集合密钥材料派生的 `backup_set_id` 与 access authority；
`recovery_authority` 是必需字段。集合 authority、`backup_set_id`、`person_id` 与
`catalog_salt` 在集合生命周期内固定；后续 revision 不得改变它们。Catalog 不携带 KDF 算法或
成本参数：Argon2id 成本固定在代码中，不得由 catalog、请求或 QR 提供。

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

`owner_signature` 是对这些字节的 64 字节 Ed25519 签名的小写十六进制（128 字符）。尽管字段名
如此，它可由 `owner_authority` 或集合必需的 `recovery_authority` 产生；recovery 签名不会替换
`owner_authority`。

- 被接受的第一个 catalog revision 必须是 revision 1、由 owner 签名、空集合（`identity=[]`、
  `private_blocks=[]`）且没有 `previous_catalog_digest`。该 owner 签名是集合创建的信任起点。
- 之后 catalog revision 必须由 owner 或必需的 recovery authority 签名，且
  `catalog_revision = 前一 revision + 1`、`previous_catalog_digest` 等于前一 catalog 摘要、
  authority 与 `catalog_salt` 不变。
- 每个新 revision 恰好引入一个新不可变对象。追加对象会增加 revision、记录对象的
  `catalog_revision`、必要时更新 `identity_latest`，并把 `previous_catalog_digest` 设为旧
  catalog 摘要。旧 revision 与旧对象引用永远不被修改或替换。
- 客户端必须按集合保存已接受的最高 `(catalog_revision, digest)`；遇到更低 revision、相同
  revision 但不同摘要，或更高 revision 的 `previous_catalog_digest` 不匹配已接受摘要时，必须
  拒绝。服务也必须在其已接受集合 head 上执行同样回滚拒绝。
- 打开任何对象前必须持有有效签名 catalog。后续 revision 保留全部更早 identity snapshot；旧
  `(host_id, identity_version)` 仍可按引用寻址。

### 4.3 Identity Snapshot

规范引用为 `identity/{backup_set_id}/{host_id}/{identity_version}`。Envelope profile 为
`aimail.person-backup.object`，明文 payload profile 为
`aimail.person-backup.identity-snapshot`。

- `identity_version` 按 Host 递增，从 1 开始。版本 1 无 parent；同一 Host 后续版本必须为已发布
  最新版本 + 1，并以其为 `parent_version`。版本必须构成不中断的 Host 内链条；
  `identity_latest[host_id]` 必须指向该 Host 最新已发布版本。
- 快照包含该 Host 完整 did-sdk store 状态，以及恢复所需的当前 Person/recovery 材料：可导出
  KeyVault 项、credential store、DID/document 记录、anchor 证据、Host/Person/Address 记录。
  不可导出硬件 key 只保留元数据，不得伪造私钥。
- 快照明文含 `backup_set_id`、`person_id`、`host_id`、`identity_version`、`parent_version`、
  `created_at` 和完整 store snapshot。对象是一个原子 AEAD 密文；格式不定义快照内部分块。
- 快照互相独立：打开它只需要签名 catalog 和由 canonical 昵称、口令、`K_unlock` 与 catalog 的
  `catalog_salt` 派生的集合密钥材料，不需要任何 private data block。材料的 backup-set id 与
  access authority 必须等于 catalog 中的值。缺失/截断快照必须 AEAD/digest 校验失败，不能在
  catalog 校验失败时用其他版本顶替。
- 已退休 Host 快照作为历史保留在源集合中。新 Host 从自己的
  `(new_host_id, identity_version=1, parent_version=None)` 开始。
- 其他私有数据不属于 identity snapshot。

### 4.4 Private Data Block

规范引用为 `private/{backup_set_id}/{date}/{sequence}`，
`block_id = "private:{date}:{sequence}"`。Envelope profile 为
`aimail.person-backup.object`，明文 payload profile 为
`aimail.person-backup.private-block`。

- `date` 是用户本地自然日 `YYYY-MM-DD`，`timezone` 是该日期对应的 IANA 时区。同一日期所有块
  必须使用同一时区；跨时区写入必须明确选择日期，不得与另一时区共用日期键。
- `sequence` 为正数，按日期严格递增，允许跳号；每个 `(date, sequence)` 唯一。块 payload 含
  集合/Person id、date、timezone、sequence、`created_at` 和 App 的 `data` JSON 值；私有数据
  schema 由 App 定义。
- 每个块是一个原子、独立认证的 AEAD 对象。打开它只需要签名 catalog 与匹配该 catalog 的集合
  密钥材料，不需要 identity snapshot。块可以独立于其他日期和 identity snapshot 下载/发布。
- Catalog 不含私有日期完整性标记。“完整备份”是应用层声明全部所需 identity snapshot 与日期
  块都已包含；缺少某块不构成身份恢复失败。
- 私有数据不得放入 identity snapshot。快照和块可分别打开，不允许跨对象明文引用或共用 chunk。

## 5. 集合密钥计划、口令与对象认证

### 5.1 口令、K_unlock 与恢复 QR

口令是集合专属口令，**不得落盘**，在创建集合、创建/读取对象、恢复和生成恢复 QR 时输入。它与
chain-owner 登录、备份服务账号、设备锁屏、邮箱凭据无关。任何组件不得将口令或派生 key 写入
磁盘、KeyVault、preferences、日志、剪贴板或自动填充，不得使其出现在请求、错误或崩溃报告中。
`P` 按原始 ASCII 字节使用，不 trim、不做规范化。新集合、口令轮换和新恢复 QR 生成适用当前新建
策略；打开已有数据使用类型化 existing 口令路径，不得重新套用新建强度门槛。派生 key 必须
zeroize。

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
`K_unlock` 与 catalog salt，只暴露派生的 handle/backup-set id、access authority/seed 与 root
key。root key 绑定 `catalog_salt`；handle 与 access authority 不绑定。该 material 没有序列化或
clone 实现，`Debug` 隐藏秘密，不得持久化。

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

明文是具体 payload 的紧凑规范 JSON。`digest` 是这些明文字节的 `blake2b:` 加 BLAKE2b-256 小写
hex；`size` 是明文字节数。nonce 必须全新随机，同一对象 key 不得重用。签名 catalog 绑定的字段
（集合/Person id、对象类型/列表、Host/identity version/parent 或 date/timezone/sequence、
catalog revision、digest、size 和规范引用）必须与对应 catalog 条目一致。nonce 不是 catalog
字段，而是绑定在对象 key/AAD context 中。更改任一绑定字段都会改变 key 选择、AAD 或签名目录
引用，必须在返回可用明文前失败。密文连同 tag 使用规范 base64url。

每个对象封/开只接受 `&CollectionKeyMaterial`。封/开前必须确认该 material 的
`backup_set_id` 与 access authority 完全等于 catalog 中的值，并使用其 root key 派生对象 key；
不存在仅凭口令或仅凭 `K_unlock` 的对象 API。错误 material、错误口令、错误对象、错误
Host/version/parent/date/timezone/sequence、被篡改的 digest/size/nonce/ciphertext，或 catalog
中没有该精确不可变引用时必须失败关闭。解密后必须再次校验明文 digest/size、payload profile 与
身份字段。每个对象是一个 AEAD 对象；格式不定义快照/块内部 chunk 列表。

### 5.4 集合只读访问 authority

`backup_access_authority` 是 §5.2 中 `access_seed` 对应的 Ed25519 did:key，不再由口令与
`backup_set_id` 单独派生。`CollectionKeyMaterial` 导出该 authority，并通过
`sign_access_request` / `sign_access_request_hex` 用其 access seed 签署读请求。

私钥 seed 使用 zeroizing 内存，不得序列化或记日志，也不是 Person authority。集合
owner/recovery authority 与只读访问 authority 必须彼此不同。该 authority 只能签 GET/list
认证，不得用于 PUT/publish、恢复或 owner 签名。Catalog 存储该访问 authority；服务从首个 owner
签名 catalog revision 上固定它。每次读/列表请求都必须认证，例如由只读 authority 对请求 nonce、
时间、操作、集合 id 和对象引用/revision 的签名认证。禁止匿名下载；不可猜的 `backup_set_id`
不构成认证。

## 6. Person Backup Service

Person Backup Service 是独立部署的密文/对象存储服务，不属于 chain-owner 状态、anchor 治理或
anchor 审计。它存储签名 catalog 和加密对象，不得解密、记录秘密或推断 VC 内容。其 API 以
`backup_set_id` 寻址：

```text
GET  /person-backups/{backup_set_id}/catalog
GET  /person-backups/{backup_set_id}/identity/{host_id}?version=latest|N
GET  /person-backups/{backup_set_id}/private/{date}?sequence=N
PUT  /person-backups/{backup_set_id}/identity/{host_id}/{version}
PUT  /person-backups/{backup_set_id}/private/{date}/{sequence}
POST /person-backups/{backup_set_id}/catalog/publish
```

- **集合创建**：revision 1 必须为 owner 签名且为空。服务必须验证 catalog 签名和结构，然后固定
  `owner_authority`、`recovery_authority`、只读访问 authority、集合 id/Person 与
  `catalog_salt`；冲突集合必须拒绝。
- **Catalog revision**：服务必须验证 owner 或已注册 recovery 签名、精确的 revision 递增、前一
  摘要链接、authority 与 `catalog_salt` 不变，以及每个被引用对象的公开绑定字段与 catalog 条目
  一致。必须拒绝回滚和同 revision 不同摘要；每个新 catalog revision 恰好引入一个新对象。
- **高风险写入与 head 变更**：PUT/publish 与影响 backup head 的操作需要当前 Host 签署
  HostOperation，并经 chain-owner 新鲜当前 Host 验证；服务不得只信旧 HIA/anchor、单独
  HostCurrentCredential 或缓存状态。服务保持对 chain-owner 数据库的无状态，不保存 head
  权威。
- **读取/列表**：GET/list 需要固定只读访问 authority 认证（服务如支持，也可接受 owner 或
  recovery authority 的读取认证）；禁止匿名读。只读权限不得用于 PUT/publish。服务校验 catalog
  与对象 envelope 字段，但不能校验明文内容，不得把有效访问签名当作对象明文证明。
- 服务可见 catalog 元数据（Host ID、日期、大小、摘要）与密文。不得记录 key、尝试解密、索取
  口令或 `K_unlock`，也不得索取派生 key。必须拒绝未知 catalog/对象 profile 或版本。
- 最大大小、保留期、速率限制等运行参数可配置，不是信任根；超出限制必须失败。
- 不定义对象 retire/tombstone 语义。catalog 中缺少某引用不代表授权删除或替换旧 revision/对象。

## 7. PersonControlState 与恢复转换

`did_sdk::person_control` 定义 Person 当前 Host 权威的共享契约：

- `PersonControlState` 包含 `person_id`、`canonical_nickname`、`epoch`、`active_host`
  （`host_id`、`hia_id`、`host_key_binding_hash`、`person_authority`）、
  `recovery_authority`、可选 `active_backup_set_id`、可选 `backup_head`（`revision`、
  `digest`、`anchored_at`）、可选 `previous_state_digest` 与 `state_digest`。epoch 1 由初始
  登记建立；只有恢复转换会递增。
- 链主证明的状态是当前 Host、HIA、HostKeyBinding、Person authority、recovery authority 与
  活动 backup set/head 的唯一来源。消费者必须用 pinned chain-owner root 验证证明，并拒绝旧
  epoch、错误 state digest、错误 Person/Host 与伪造回执。
- `RecoveryTransition` 的 body 包含 `person_id`、`previous_epoch`、`previous_state_digest`、
  完整新 `active_host`（H1/HIA1/A1）、`new_recovery_authority`（R1）、`nonce` 与 `issued_at`。
  必须有旧 recovery authority R0 签名、新 HostKey H1 接受与新 recovery authority R1 持有证明，
  分别使用不同域。chain-owner 验证精确前一状态、校验 Host 级证据、原子应用转换并发出/证明
  `RecoveryTransitionReceipt`。
- 回执包含 `person_id`、`transition_digest`、前后 epoch、前后 state digest、前后
  `active_host` 与前后 recovery authority。它是 A1/R1 已替换 A0/R0 的权威证明；消费者在重签
  凭证或锚定新集合前必须将其与新鲜 PCS 匹配。被接受后旧 Host/HIA/A0/R0 不再是当前权威。
- `HostCurrentCredential` 是链主签发的短期普通 Person 操作凭证（固定 TTL 与时钟偏差边界），
  必须与针对请求的匹配 HostKey execution proof 配对，不是 bearer token。高风险操作必须使用绑定
  精确 operation/nonce/person/collection 的链主在线 Host-operation 验证。
- `BackupHeadAnchor` 由活动 HostKey 对 `person_id`、`backup_set_id`、`revision`、`digest`、
  `nonce` 与 `issued_at` 签名。chain-owner 验证当前 Host 与 PCS，对同一集合单调更新 active
  head，并在锚定新集合时原子替换 active collection/head。
- Service relationship 恢复重签在 claims 中绑定 `person_authority`、`recovery_authority` 与
  `recovery_transition_digest`。这三个字段是恢复路径的必需字段，不是调用方可选断言。
- `PersonDeletion` 携带 `body { person_id, previous_epoch, previous_state_digest, nonce,
  issued_at }`，当前 HostKey 在 `aimail.person-control.person-deletion.host-key` 域签名，当前
  recovery authority 在 `aimail.person-control.person-deletion.recovery-authority` 域签名；
  body digest 使用 `aimail.person-control.person-deletion`。`verify_for_state` 绑定精确当前
  state 与两个当前 authority。chain-owner 还重新验证 HIA/HostKeyBinding 证据，并在首次接受时
  要求 `issued_at` 处于 ±300 秒内。响应是 chain-owner 证明的 `PersonDeletionReceipt
  { person_id, previous_epoch, previous_state_digest, host_id, retired_at, deletion_digest }`，
  attestation 域为 `aimail.person-control.person-deletion-receipt.attestation`；它持久保存且
  精确重放幂等。失败、过期、签名错误或 body 不同的删除请求不得移除 PCS。chain-owner tombstone
  以 PersonID 为键，保存已接受签名删除、前一 recovery authority 与回执，阻止该 Person 复活、
  恢复、获取凭证、执行高风险操作或写 head，同时其原 Host 保持空闲可复用。

## 8. 恢复与备份顺序

1. 用户扫描或提供当前 Recovery QR，并输入 canonical 昵称与口令。客户端解密 QR 取得
   `person_id` 提示、`K_unlock` 与 generation，派生 `backup_set_id` 与只读访问 authority，并用
   认证读取取回经证明的 `PersonControlState` 与签名 catalog。派生集合 root key 还需要 catalog
   中的 `catalog_salt`。
2. 验证 PCS 证明、catalog 签名与回滚保护，确认活动 backup-set id/head 与 PCS 一致。选择当前
   Host 最新已发布 identity version（或明确指定的有效版本），校验 catalog 引用、digest/size、
   对象 AAD 与明文完整性，并只以匹配的 `CollectionKeyMaterial` 打开为隔离值。不得将恢复得到的
   状态直接导入 active Host store/runtime。
3. 当前 Host 丢失时，H1 建立新 Host 身份并生成 A1/R1。恢复流程构造由 R0、H1、R1 签名的
   `RecoveryTransition`，提交 chain-owner，验证链主证明的 `RecoveryTransitionReceipt`，之后才
   把 A1/R1 与 H1 视为当前；失败或重放的转换不得部分替换本地当前权威。
4. 通过当前 anchored 签发路径与 issuer-local policy gate 重签 Provider
   PersonIdentityCredential 与 Service PersonServiceRelationshipVC。新凭证绑定回执的 A1、R1 与
   transition digest。旧 Host 凭证 anchor 按 Provider 策略撤销；Service relationship 恢复撤销
   旧 relationship anchor，不撤销旧 Person 凭证 anchor。恢复权威证明是该回执，不是已移除的
   grant。
5. 身份恢复/凭证重签完成后，才按日期和 sequence 下载所需 private block（可全量，也可按日期
   选择）。private block 不得成为身份恢复、Host 激活或回执验证的前置条件。
6. 新一代必须创建全新集合，使用新的 CSPRNG `K_unlock`、新的 `catalog_salt`、owner A1、
   recovery authority R1，首个 identity snapshot 为
   `(new_host_id, identity_version=1, parent_version=None)`。口令只有在通过当前新建策略后才可
   沿用；不得复用 `K_unlock` 或 `catalog_salt`。不得复制旧加密对象、private block 或废弃
   recovery 种子；快照携带当前 Host 身份与当前 recovery 种子/证据。只有新集合/head 建立后才能
   生成新的 Recovery QR。
7. 源集合保留为归档，不被追溯撤销、删除或变为只读：旧 owner/recovery 密钥、旧口令与旧
   `K_unlock` 的持有者仍可解密旧数据。新集合隔离未来备份。

## 9. 统一签发 v2 与可观测性

`did_sdk::issuance_v2` 是活动已注册 issuer policy 下统一的 Fresh/Reissue 管线。

- `IssuanceReason` 恰为 `Ordinary`、`Fresh` 或 `Renewal`。`Ordinary` 是前 v2 legacy 默认值，
  v2 永不发出。`IssuanceOrigin` 是 `Fresh` 或 `Reissue { authorization }`；重签携带
  `ReissueAuthorization { reason, predecessor, authorization_digest }`，其中 `reason = Renewal`，
  `PredecessorCredentialRef { vc_hash, anchor_id, issuer }` 精确。`ReissueAuthorization::renewal`
  构造它。请求中没有 migration/recovery-claim reason，也没有 migration-id 或 expected-new-Host
  字段。
- `IssuancePolicyContext` 包含 issuer、subject、profile、claims、标量 attributes、请求有效期、
  credential kind/format/type、`issuance_reason`、`predecessor` 与 `authorization_digest`。
  `IssuancePolicyRegistry::check_required` 没有 no-policy allow，`verify_active_ref` 在签名时复核
  活动 policy。
- `ProfileReissueDispatcher::authorize_fresh` 与 `authorize_reissue` 强制请求/origin 校验、精确
  profile policy 解析/评估与有效期 cap。`authorize_reissue` 接受调用方提供的
  `ReissueValidator` 与 evidence；did-sdk 定义 trait 与 `ReissueSuccessor`，但不提供内置
  Person/Service/Gateway validator。返回的 `AuthorizedIssuance` 不透明、不可 clone，并绑定
  request、policy context、policy 引用与 cap。
- `IssuanceReceipt` 恰有九个字段：`profile`、`policy_id`、`policy_version`、
  `issuance_reason`、`predecessor`、`authorization_digest`、`new_credential`、`new_anchor` 与
  `effective_valid_until`。`predecessor`/`authorization_digest` 仅用于 Renewal；`new_anchor`
  仅在显式 preserved-anchor 签发中缺省。回执在签名/finalize 之后构建，必须由 issuer 账本
  持久化/重放。
- `IssuanceAnchorMode::NewAnchor` 是 Fresh/Renewal 默认，要求 credential-anchor provider。
  `PreservedExisting` 仅允许显式 allowlist（当前 EmailBindingVC）及其
  `credentialStatus.anchorId` 证据；只有该 mode 允许 `anchor: None`，不创建顶层 anchor，并记录
  `new_anchor: None`。
- `_profile` 服务接受在 issuer 签名/anchor 创建之后、回执构建之前运行的 finalizer。它只能附加
  或替换 `host_proof`；失败或禁止的 issuer 签名字段修改必须补偿新 anchor。因此 EmailBindingVC
  回执覆盖最终 Host proof hash。
- 前 v2 anchored helper（`issue_service_vc`、typed `issue_person_identity_credential`、
  `issue_person_service_relationship_vc` 与 `issue_email_binding_vc`）保留可选 policy 行为并
  携带 `Ordinary`。Provider/Service 恢复重签使用这些路径、各自 issuer-local policy gate 与
  PCS 回执；它们不发出 v2 `IssuanceReceipt`，也不是 v2 Fresh/Renewal 签发的绕过路径。

## 10. 恢复驱动重签

- **Provider PersonIdentityCredential 恢复重签。** Provider 验证链主证明的
  `RecoveryTransitionReceipt` 与新鲜 `PersonControlState`，并按回执前态验证旧凭证、旧
  `PersonHostBinding` 与旧 `IssuedVc` anchor。随后签发保持同一 `person_id`、Provider issuer、
  assurance 与 display name 的替代凭证，绑定 A1（`person_authority`）、H1（`host_id`）、R1
  （`recovery_authority`）与 `recovery_transition_digest`。旧 Person anchor 在新 anchor 验证前
  撤销；替代凭证使用 anchored Provider 路径及其 issuer-local 恢复 policy gate。该 legacy 路径
  不产生 v2 issuance receipt。
- **Service PersonServiceRelationshipVC 恢复重签。** Service 验证同一回执/PCS、旧 Person 证据、
  旧 relationship 凭证/anchor 与其 Service 签发记录。它保持 Service、Person、relationship label、
  request id、confirmation hash、确认时间与有效期，始终使用 person scope，设置 H1，并绑定 A1、
  R1 与 transition digest。旧 relationship anchor 在新 anchor 验证前撤销；Service 不撤销旧
  Person 凭证 anchor。它使用 anchored Service relationship 路径及其 issuer-local 恢复 policy
  gate，不产生 v2 issuance receipt。
- 两条路径都按 `(service_id, transition_digest)` 与 predecessor anchor 幂等，拒绝冲突的旧
  credential/anchor/PHB 或 Service/Provider 身份，只能重放已存储的精确结果。chain-owner/PCS
  不可用或状态陈旧时，在 ledger 或 anchor 变更前失败关闭。已移除的 Host-migration grant、
  ClaimUpgrade 与旧 backup-envelope 路径不是替代方案。

## 11. 安全、失败与生命周期

- Person 当前性、活动集合与 head 只能来自验证过的链主证明 PersonControlState；旧 epoch、
  state digest、回执、错误 Person/Host 与旧 Host 权威必须失败关闭。
- RecoveryTransition 的签名、精确 previous state digest、新 Host/HIA/HKB/A1/R1 与 R1 持有证明
  都是必需项。回执必须用 pinned chain-owner root 验证，并在任何重签或新集合前与新鲜 PCS 匹配。
- AEAD 完整性、逐对象 key 派生、catalog 签名、对象/catalog 交叉绑定、回滚保护、已发布对象不
  可变、只读访问 authority 限制与写入时当前 Host 验证全部适用。
- 备份服务不得解密、记录 key、接收口令或 `K_unlock`，也不得充当 Person/链权威账本。客户端在
  使用前必须验证 catalog 签名/revision/ref/digest/AAD。
- 不得把已移除的 Host-migration grant、ClaimUpgrade、expected-new-Host 或旧 backup envelope
  作为回退。旧源集合仍可由其旧密钥读取，不被追溯撤销。
- 签发/finalize 失败不得返回回执或成功；finalizer 失败或被禁止的修改必须补偿新 anchor。
  issuer 账本负责保存并重放精确回执。

## 12. 一致性检查清单

- [ ] PCS 是唯一当前 Host/权威来源；旧/错误/分叉 PCS 与旧 Host 凭证必须失败关闭。
- [ ] RecoveryTransition 递增 epoch、绑定精确 previous state digest、具备 R0/H1/R1 签名，并
      产生前后状态匹配的经证明回执。
- [ ] 恢复重签绑定 A1/R1/transition digest 并使用当前 anchored policy gate；不使用已移除的
      grant/reason/migration 字段。
- [ ] Backup catalog 使用 `aimail.person-backup.catalog`、互异必需 authority、`catalog_salt`、
      无 KDF 参数、固定 authority、owner 首签、单调 revision、前一摘要链接与回滚拒绝。
- [ ] Identity/private 对象使用当前无版本 profile/域；identity snapshot 与 private block 是独立
      AEAD 对象，具有 catalog 交叉绑定与 digest/size 校验。
- [ ] K_unlock 派生集合材料要求 canonical 昵称、口令、K_unlock 与 catalog salt；KDF 成本固定；
      不存在仅凭口令或仅凭 K_unlock 的入口；口令/seed zeroize。
- [ ] 所有读/列表由只读 access authority 认证；写入需要当前 Host 验证与 owner/recovery
      authority；匿名读与旧格式回退必须被拒绝。
- [ ] V2 签发只使用 Fresh/Renewal、活动 policy 与固定九字段回执；Ordinary 仅前 v2；恢复重签
      使用 anchored PCS 回执路径与 issuer-local policy gate。
- [ ] 旧 Host anchor 按 Provider/Service 恢复策略撤销；源集合保留为归档，新代不修改它。
