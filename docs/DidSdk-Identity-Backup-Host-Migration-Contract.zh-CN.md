# DidSdk 身份备份与 Host 迁移契约

[English](DidSdk-Identity-Backup-Host-Migration-Contract.md) · **简体中文**

`did-sdk` 0.8.0 · 规范性草案 · 2026-12-29 · **did-sdk P1/P2 核心已实现；App/服务流程待实现**

本文件是 did-sdk 的身份备份与 Host 迁移的规范性契约。它定义：Person 级加密备份的
内容与格式、备份口令的边界、独立 Person 备份服务的抽象、`person_id` 保持不变的
Host 迁移，以及旧 Host 仍有效的 VC / anchor 在新 Host 下的自动重签。

本契约不修改 [DidSdk 接口契约](DidSdk-Interface-Contract.zh-CN.md) 的既有类型和语义；
若与本文件冲突，以本文件对备份与迁移的规定为准。本文的字段、类型和操作名是规范
目标。did-sdk P1/P2 核心（备份 envelope/加密、store 快照与 recovery context、
`recovery_authority` claim、`PersonHostMigrationGrant` 与 issuance reason）已在
`src/backup` 与 `src/migration` 实现；独立 Person Backup Service、Provider/Gateway/Service
迁移端点、MigrationWorklist 执行与 App 编排仍在本 crate 之外。

## 1. 规范性语言与范围

规范性词语：**必须（MUST）**、**不得（MUST NOT）**、**应该（SHOULD）**、
**可以（MAY）**。

范围：

- 同一 `person_id` 从旧 Host 迁移到新 Host（新 HostKey/HostID、新 Person authority key）；
- 旧 Host 在线和旧 Host 丢失两条迁移路径；
- 旧 Host 的 did-sdk store 中仍有效的 VC、anchor 和其他历史证据在新 Host 下的
  重签、重新绑定与迁移确认；
- Person 级加密备份的两个 scope：`identity` 和个人数据全集 `full`；
- 独立 Person 加密备份服务的协议边界。

非范围：

- 不做 client-rebind；不得把旧 HostKey 直接装成新 Host；
- 不建立全局 Person 账本或 Person 数据注册表；
- 不改变 Provider / Service / Gateway 的既有信任策略；
- 不规定邮箱/文档等普通应用数据的同步协议；`full` 只规定其属于加密备份的范围。

## 2. 术语和基本对象

- **Person**：稳定 `person_id`。Person 跨 Host 不变。
- **旧 Host / 新 Host**：迁移前 / 后的 Host。HostID 是该 Host 唯一固定 HostKey 的
  Ed25519 `did:key`。
- **HostSeed / HostKey**：见 DidSdk 接口契约。新 Host 必须生成自己的 HostSeed、
  HostKey 和 HostID。旧 HostSeed / HostKey 不得作为新 Host 的当前主机密钥。
- **Person authority**：Person 的 authority key。迁入时新 Host 必须生成**新的**
  Person authority key；`person_id` 不变。
- **Person recovery authority**：Person 初始化时生成、专用于恢复/迁移的独立 Ed25519
  did:key，记作 `recovery_authority`。它必须可备份（不是 Android Keystore 等
  不可导出硬件密钥），私钥种子只受 recovery passphrase 加密保护；其公钥通过
  Provider 签发的 `PersonIdentityCredential.credentialSubject.recovery_authority`
  可选 claim 与 Person 绑定。它只可用于签 `PersonHostMigrationGrant` 和备份服务
  授权，不得执行普通 Person 操作。旧 Host 丢失时 Provider 按版本化恢复策略验证
  该 claim 后接受它签的 grant；新 Host 的新凭证必须继续携带该 claim（或按策略轮换）。
- **迁移快照**：从备份解密出的旧 did-sdk store 数据。它只进入隔离的 recovery context，
  用于确认和签署迁移证据，不得被当作当前 HostRuntime 或新 Host 的凭证。
- **迁移会话**：由 `migration_id` 标识的一次完整迁移授权、撤销和重签过程。
- **issuer**：签发某类 VC 的 Provider、Service 或 Gateway/地址权威。chain-owner
  是 anchor 的签发治理方，不是 VC issuer。
- **Credential 分类**：`CredentialKind` 只有 `Anchor` 和 `Vc` 两类。`Vc` 可以是
  W3C VC（`W3cVc`）或非 W3C/native VC（`ProviderVc`）。proof 和引用（例如
  HostExecutionProof、HostRef、anchor id、VC hash）不是 Credential，不构成
  第三种 `CredentialKind`。

## 3. 不变量

1. **同一 Person 同一时刻最多一个有效 Host。** 旧 Host 的 PersonIdentityCredential
   anchor 必须先撤销（或与签发在同一原子事务中同时生效），新 Host 才能得到新的
   PersonIdentityCredential。
2. **新 Host 必须是新身份。** 新 HostKey → 新 HostID → 新 HostIdentityAnchor；
   新 Person authority key。不得把旧 HostSeed/HostKey 导入当前 Host。
3. **旧 Host 的证据只作迁移依据。** 旧 PersonHostBinding、AddressHostBinding、
   EmailBindingVC、PersonServiceRelationshipVC 和对应 anchor 在迁移后仅是历史记录，
   不能作为新 Host 的当前凭证通过验证。
4. **迁移需要 Person 授权。** 只有知道 `person_id` 不能迁移；必须由旧 Person
   authority、旧 HostKey（按场景）或 Provider 已在其凭证 claim 中绑定的
   `recovery_authority` 签署迁移授权。
5. **证据必须当时有效。** 使用某旧 VC/anchor 作为重签依据时，它必须在迁移当时
   仍 active、未撤销、未过期，并能关联到旧 Host。
6. **不能借迁移延寿。** 重签 VC 的 `valid_until` 不得超过旧凭证的剩余期限和
   issuer 的 migration policy 上限。
7. **迁移必须幂等、一次性、可审计。** 同一 `migration_id` 只能有一个目标新 Host，
   不能重复签发或重放给其他 Host。

## 4. 备份范围：两个级别与一个开关

`identity` 备份是**一份整体单次 AEAD 密文**，不分块；`full` 备份是**同一份
envelope 内的分块 AEAD（chunked AEAD）**，不拆成多份备份、不引用另一份备份的
明文。创建备份时用户显式选择 `BackupScope`：

- `identity`（默认）：第 1 层 + 第 2 层，即 Person 根和完整 did-sdk store；
- `full`（可选，打开后即为全集）：第 1 层 + 第 2 层 + 第 3 层。

### 4.1 第 1 层：Person Recovery Root

- `person_id`；Person authority 的 DID 和可导出的 authority key 记录；
- Person recovery authority 的私钥种子（以 recovery passphrase 加密）；
- Provider / issuer 引用；
- 旧 HostID、旧 credential / anchor 引用。

### 4.2 第 2 层：did-sdk store 完整快照（两个 scope 都必含）

必须包含该 Person 从初始到现在的全部 store 状态，不区分当前 Host 与历史 Host：

- **KeyVault**：全部可导出的 HostSeed、HostKey、Person authority key、Address
  mail-signing/key-agreement key、DID key 以及 key 记录；对于Android
  Keystore/StrongBox 等**不可导出的硬件 key**，只保存 key id、public key、
  algorithm 等元数据并明确标记 `exportable=false`；缺失私钥不得伪造；
- **Person recovery authority** 的种子及其绑定材料（见 §2）；
- **Credential store**：PersonIdentityCredential、EmailBindingVC、
  PersonServiceRelationshipVC、receipt 等；
- **DID / document store**：DID document、本地 DID 记录、active identity 指针；
- **anchor 证据**：HostIdentityAnchor、EmailBinding、IssuedVc anchor 引用，
  AnchorProof/attestation 和验证快照；
- **Host / Person / Address store**：PersonRecord、PersonHostBinding、
  AddressHostBinding、HostRef、HostKeyBinding、Address 记录；
- 旧 Host 系列以及当前 Host 的上述全部数据。

旧 Host 的全部 VC 和 anchor 证据必须加密保存：它们是迁移确认、撤销和审计依据。
加密保存它们不代表它们可成为新 Host 当前凭证（见 §3）。

### 4.3 第 3 层：Person 的“其他私有数据”（仅 `full`）

- 邮箱正文、附件、草稿、本地邮件缓存；
- 邮箱密码/授权码、其他服务 token、账号登录凭据；
- 无关本地文件；
- 原始证件照片/扫描件及其他本地资料；
- 其余不属于 did-sdk store 的本地用户数据。

以上第 3 层内容统称 Person 的“其他私有数据”。

`full` 是 `identity` 加第 3 层，必须是完整子集关系（即 `identity ⊂ full`）。
选择 `full` 必须明确提示其包含邮箱明文、账号凭据和本地文件，并可要求二次确认。
`backup_scope` 必须写入密文包。无论在哪个 scope，敏感内容都不得以明文存放。

## 5. 恢复口令、加密与 envelope

### 5.1 Recovery Passphrase

**Recovery Passphrase 是 Person 专属的恢复口令，不落盘，只在创建备份和迁移/恢复时
临时输入。** 它与 chain-owner 登录、备份服务账号、设备锁屏密码、邮箱授权码无关。

- 任何组件都不得把口令或由它派生的密钥写入磁盘、KeyVault、SharedPreferences、
  日志、剪贴板或系统自动填充；不得出现在上传请求、错误信息或崩溃报告。
- 口令只在当时的内存中使用；派生密钥用后必须 zeroize；不得提供“记住口令”。
- Person Backup Service、chain-owner 及任何其他组件不得请求、接收或保存口令或派生密钥。
- 忘记口令时不能由服务器解密；只能走 Provider 的显式重新核验路径（若其政策允许）。

### 5.2 加密要求

- 每个备份 envelope 用随机 salt 和 Argon2id 进行 KDF；每次备份 salt 必须不同。
- 使用认证加密（建议 XChaCha20-Poly1305；`aead.alg` 为协商标识）。
- AAD 必须覆盖协议版本、`scope`、`backup_id`、revision 等未被加密的头部字段，
  防止篡改/降级。
- 密文包必须包含版本与 `scope`；读取方必须拒绝未知版本或 scope。
- 选 `full` 不代表可以用更弱口令。口令应使用足够熵的恢复码式口令；弱口令必须
  被拒绝或强制引导到高熵恢复码。

### 5.3 `PersonBackupEnvelope` 的规范字段

```text
profile        = "did-ddk.person-backup-envelope/v1"
backup_id      = opaque, unguessable identifier
revision       = unsigned integer, monotonic per backup_id
created_at     = RFC 3339 time
scope          = "identity" | "full"
kdf            = { alg: "argon2id", salt, m_cost, t_cost, p_cost }
aead           = { alg, mode: "single"|"chunked", nonce | nonce_prefix, chunk_size?, chunk_count? }
ciphertext     = canonical base64url single AEAD ciphertext (identity；full 时为 null/缺省)
chunks         = 有序 [{ index, ciphertext }] AEAD chunks（full；identity 时为 []）
digest         = "blake2b:" + 小写 hex(BLAKE2b-256(canonical digest input))
owner_authority = 可选 Ed25519 did:key，产生 owner_signature 的 authority
recovery_authority = 可选 Ed25519 did:key，必须不同于 owner_authority
backup_access_authority = 可选 passphrase 派生的只读访问 Ed25519 did:key，必须不同于 owner_authority 和 recovery_authority
owner_signature = 可选 64 字节 Ed25519 签名（小写 hex），覆盖 owner_signing_input
```

**摘要算法。** `canonical_json` 是对象 key 按 Unicode 码点排序、无多余空白的紧凑 JSON
（数组顺序保持不变）。`header_digest` = `blake2b:` + 小写 hex(BLAKE2b-256(
`canonical_json(header)`))，其中 `header` 恰有 `profile`、`backup_id`、`revision`（数字）、
`created_at`、`scope`（`identity`/`full`）、`kdf`、`aead`；可选的缺省 AEAD 成员不出现。
`digest` = `blake2b:` + 小写 hex(BLAKE2b-256(`canonical_json` of
`{ "header_digest": <header_digest string>, "ciphertext": <string or null>, "chunks": [ { "index": <u32>, "ciphertext": <string> }, ... ] }`))。
此 digest input 中 `ciphertext` 与 `chunks` 始终存在（identity 的 `chunks` 为 `[]`，full 的
`ciphertext` 为 `null`）。`recovery_authority` 与 `backup_access_authority` 在 JSON 中可选；
任一缺省时其对应签名输入行为 `-`。

**Owner 签名输入。** 精确 UTF-8 字节（域行现有末尾 LF 保持不变）：

```text
PersonBackupEnvelope-v1-owner
{profile}
{backup_id}
{revision}
{scope}
{digest}
{owner_authority}
{recovery_authority | -}
{backup_access_authority | -}
```

每一行（包括最后一行）都以 LF 结尾。`owner_authority`、存在时的 `recovery_authority` 与
存在时的 `backup_access_authority` 都是 Ed25519 did:key，且必须两两不同。后两行在对应可选
authority 缺省时为 `-`。`owner_signature` 是 `owner_authority`（或已登记的 recovery authority）
对上述精确字节的 Ed25519 签名，编码为 64 个小写 hex 字符。因此 digest、KDF/AEAD 参数、
nonce/分块数据以及 owner/recovery/access authority 都在不解密 payload 的范围内被绑定；
独立服务在解密前验证 digest 与签名。`owner_authority` 与 `owner_signature` 必须同时存在
或同时缺省。

**只读备份访问 authority。** `backup_access_authority` 是由 recovery passphrase 与 `backup_id`
确定性派生的 Ed25519 只读凭证公钥 DID：

```text
salt = SHA-256("aimail.person-backup.access/v1\0" || backup_id UTF-8 字节)
seed = Argon2id(passphrase 原始字节, salt, m_cost=65536 KiB, t_cost=3, p_cost=1, 输出 32 字节, Argon2id v0x13)
did:key = 由 seed 派生的 Ed25519 公钥
```

相同 passphrase 与 `backup_id` 重现同一 DID；不同 `backup_id` 产生不同 key。私有 seed 放在
zeroizing 内存中，不得序列化或记录日志，也不是 Person authority。`PersonBackupEnvelope::seal`、
`FullBackupSealer::new` 与 payload seal 会自动派生并写入该公开字段；did-sdk 暴露
`BackupAccessAuthority::derive`、`.did()`、`.sign()`/`.sign_hex()`、`backup_access_salt`、
`verify_backup_access_signature`。该 access authority 只能签 GET/list 认证，不得用于
PUT/DELETE/retire 或 `owner_signature`。Service 从首次 owner-signed envelope 上固定该字段，
首次 owner 签名覆盖它；后续 revision 必须保持该固定值。该字段可以缺省，此时签名输入该行为
`-` 且不固定读取 authority。Owner 签名输入现已规范地包含最后一行：按此前较短输入生成的
owner 签名不再通过验证，必须重签。

`owner_signature` 可由 `owner_authority` 或 envelope 上与其不同的 `recovery_authority` 产生。
recovery authority 签名的 revision 中，`owner_authority` 仍是已固定的 Person authority
（不得替换为 recovery signer），两个 key 都验证上面同一份
`owner_signing_input(owner_authority)` 字节。did-sdk 的 `verify_owner_signature()` 仅验证
owner；`verify_owner_signature_with(authority)`、`verify_recovery_authority_signature()` 与
`verify_owner_or_recovery_signature()` 支持 recovery 情形，`open` 接受任一种签名。

`identity` 只用 single AEAD，一个 nonce、一个密文，不分块。`full` 必须使用
chunked AEAD：同一 envelope/root key 下按 `chunk_size` 分块，每块独立 AEAD tag；
每块的 AAD 绑定协议版本、`backup_id`、revision、scope、`chunk_index`、
`chunk_count`、header digest。服务/客户端必须拒绝缺块、重排、重复、截断，
不得把 `full` 降为 `identity` 或跳过任何块。分块不等于多份备份，也只有一个
recovery passphrase。

`ciphertext` 内的 `PersonBackupPayload` 至少含：`person_id`、`scope`、`created_at`、
`person_authority`、did-sdk store snapshot；`scope=full` 时还含第 3 层数据。
服务端不得解密、解析或索引里面的 VC 明文。

## 6. Person Backup Service（独立服务）

Person Backup Service 是**独立部署**的密文存储服务：不属于 chain-owner 服务，
不进入 chain 状态/hash/snapshot/anchor audit，也不读取或依赖 anchor 记录。它不改变
anchor 治理规则。它只保存不透明密文和必要的传输元数据。

- `PUT /person-backups/{backup_id}`：上传一个 revision。
- `GET /person-backups/{backup_id}`：取回 envelope、revision 元数据。
- `DELETE /person-backups/{backup_id}` 或 `retire`：按用户要求退役（可选保留历史）。
- 可按 Person 查询 revision 列表；服务不应要求明文 `person_id` 作为唯一寻址键，
  可用不透明 handle 或 blinded index。
- 每个 revision 不可变；新备份必须产生新的 `backup_id` 或更高 revision。
- **首次上传**必须验证 Person authority 对 `backup_id`、revision、scope、digest 及可选
  `recovery_authority`、`backup_access_authority` 公钥的签名，验证通过后把该 Person authority
  固定为 `owner_authority`，并固定可选的 `backup_access_authority` 用于读取认证。服务没有
  Person 账本，不查询 anchor；owner 的信任来自首次签名和之后的记录固定。
- **后续 revision**必须由同一 `owner_authority` 签，或由首次上传时登记（并已在
  Provider 签发的 PersonIdentityCredential 中取得 claim）的 `recovery_authority`
  签；签名必须绑定 `backup_id`、revision、digest、scope 和请求 nonce/time。服务
  必须校验后才能接受，不能更换 owner。
- **所有读取/list 都必须认证**，例如由已固定的 `backup_access_authority` 对请求
  nonce/time/backup_id 的签名。**不允许无认证下载**；随机 backup_id 不是
  认证替代品。`backup_access_authority` 只读：不得接受它进行 PUT/DELETE/retire（这些仍需
  owner/recovery authority 认证）或作为 `owner_signature`。缺少固定 access authority 的旧
  envelope 走既有 owner/recovery 认证路径。
- 服务只看到密文和必要传输元数据（长度/时间/版本）；不得记录派生密钥，不得尝试
  解密。服务端访问风险由加密层承担。
- 必须校验 envelope digest/signature；下载方在解密前也必须校验。
- 配置默认值（可运维配置）：`max_identity_bytes`、`max_full_bytes`、
  `max_revisions_per_backup`、`revision_retention` 等；超限拒绝。配置值不是
  信任根，也不改变加密方案。

## 7. 迁移授权 `PersonHostMigrationGrant`

迁移由一份一次性 grant 驱动。新 Host 已经完成 Host 初始化（有新 HostKey/HostID、
新 HostIdentityAnchor、新 Person authority 公钥）后生成 offer；旧 Host 在线时由
旧 Person authority 授权。旧 Host 丢失时，用恢复出的 `recovery_authority`（其
公钥已由 Provider 在仍有效的 PersonIdentityCredential claim 中绑定）授权；旧
Person authority 的硬件不可导出 key 不得假装可恢复。

规范字段至少包括：

```text
profile         = "did-ddk.person-host-migration-grant/v1"
migration_id    = random/unique id
person_id
old_host        = { host_id, host_key_binding_hash, person_authority, credential_anchor_refs[] }
new_host        = { host_id, host_key_binding_hash, person_authority, host_identity_anchor_id }
challenge       = one-time nonce
issued_at, expires_at
scope           = allowed migration actions (至少 provider/address/service reissue)
signatures      = (old_person_authority | recovery_authority), optional old_host_key, new_host_key
```

- 签名必须覆盖以上全部字段，并用独立的签名域（domain separation）避免与普通
  请求混淆。
- grant 由旧 Person authority 或 Provider-attested 的 recovery_authority 授权；
  如旧 Host 在线，旧 HostKey 的退出确认按 Provider 策略可选。新 HostKey 必须
  签署接受。
- grant 只授权迁移确认，不自动授权任何 VC。每个 issuer 仍要检查自己的 anchor 记录、
  active 状态和版本化 issuance policy。
- `migration_id` 对应唯一 `new_host`；过期作废；并发迁移必须互斥。
- grant 可以出现在迁移流程的记录中，但不得包含 recovery passphrase。

## 8. 迁移路径

### 8.1 旧 Host 在线

1. 新 Host 初始化：新 HostSeed/HostKey/HostID、新 HIA、新 Person authority key。
2. 新 Host 生成 offer（含 challenge、新旧 host/authority、grant 所需字段）。
3. 旧 Host 扫描/接收并验证 offer，用户确认；旧 Person authority 签 grant；
   可选旧 HostKey 签退出确认。
4. 新 Host 签接受并成为 migration 的 `new_host` 绑定目标。
5. 执行 §9 的 MigrationWorklist；旧 Host 的记录随旧 anchor 撤销而失效。

### 8.2 旧 Host 丢失：用加密备份恢复

1. 新 Host 按 §8.1 第 1 步初始化（仍必须生成新 HostKey 和新 Person authority）。
2. 用户在新 Host 输入 recovery passphrase，下载 envelope，本地解密得到旧 snapshot，
   放在隔离 recovery context。
3. 用 recovery passphrase 解密得到的 `recovery_authority` 种子签 grant（必要时
   旧 HostKey 也签）；旧 snapshot 不得装载为当前 HostRuntime。硬件 KeyVault 中
   不可导出的旧 Person authority 不能用于此路径。
4. 走与 §8.1 第 5 步相同的 MigrationWorklist。Provider 可基于风险要求额外恢复核验/
   冷却/通知；该要求写入其版本化 migration policy。
5. 无备份且无法证明旧 authority/recovery authority 时，不许仅凭 `person_id`
   迁移；只能按 Provider 明确的 recovery 政策处理。

## 9. MigrationWorklist 与重签分类

新 Host/新 Person authority 已确定后，App 从旧 snapshot 枚举活跃对象，查询最新
anchor 状态，生成 `MigrationWorklist`。每项记录：

```text
{ object_ref, issuer, state: auto|needs_user|expired|unavailable|not_migratable,
  policy_id, policy_version, old_ref, new_ref, result }
```

依赖顺序：

`新 Host 自签 HIA → Provider PersonIdentityCredential → 新 PersonHostBinding →
Address 重绑 / Service 关系重签`。

### 9.1 本机自派生（必然自动，无第三方）

- **HostIdentityAnchor**：新 Host 用自己的新 HostKey 创建新的 HIA，不复用旧 HIA。
- **PersonHostBinding**：拿到新 PersonIdentityCredential 后，新 HostKey + 新 Person
  authority 自动建立。旧 PHB 立即失效。

### 9.2 Provider：PersonIdentityCredential 自动重签

- 向旧 credential 对应的 Provider 提交 `migration_id`、grant、旧 credential/anchor id、
  新旧 host/authority 和新 HKB。
- Provider 必须验证旧 `IssuedVc` anchor 在迁移时仍 active、旧 Person authority
  授权有效（或旧 credential 的 `credentialSubject.recovery_authority` 与 grant
  签名者一致）、新 Host 证明有效。
- 验证通过后，在同一个 provider transaction 中：撤销本 Provider 给旧 Host 签发的
  全部 PersonIdentityCredential anchor → 为同一 `person_id` 签发绑定
  `new_host_id`、`new_person_authority` 的新凭证 → 创建新 IssuedVc anchor。
  新凭证必须继续携带同一个 `recovery_authority` claim（或按版本化 policy 轮换）。
- `valid_until` ≤ min(旧剩余期限, Provider migration policy 上限)。
- 多个 Provider 的旧凭证必须分别撤销；新 Host 至少取得一张 Service 接受的新凭证。
- 同一 migration_id 幂等，不能重签给另一个新 Host。

### 9.3 Gateway / 地址权威：EmailBinding 与 AddressHostBinding

1. **EmailBinding anchor** 是 host-independent 的邮箱事实：仍 active 则保留，
   不需要重签；host-bound 的 **EmailBindingVC** 必须重签为 `subject_host = new_host_id`。
   Gateway 验证旧 anchor/VC、grant 和新 Host 证明后，自动重签新的 EmailBindingVC，
   不再要求新的邮箱 challenge；可继续引用原 anchor（若 payload 不变）或按
   Gateway 的版本策略另开新 anchor，但不得存在两个 active 关系。
2. **AddressHostBinding**：地址权威校验旧 active 绑定和 grant 后，自动撤销旧绑定，
   为 new_host_id 签新的 AddressHostBinding。Address 身份（email、mail-signing DID、
   keyAgreement）是否复用由 Gateway 的 `address-migration-policy@vN` 明确。
3. 只有旧绑定已撤销/过期、证据不完整，或 Gateway 明确 `needs_user` 时，才退回
   常规外部绑定：重新邮箱 challenge、读取 binding mail header secret、确认。
4. App 不得自签 AddressHostBinding/EmailBindingVC；必须有 Gateway 的专用
   `address-migration-reissue` API 与签名。

### 9.4 Service：关系 VC 自动重签

- Service 验证旧 PersonServiceRelationshipVC 及 IssuedVc anchor 在迁移时仍 active、
  旧 Person authority 的 grant、新 Host 的 PersonIdentityCredential 和新
  PersonHostBinding。
- 满足 Service 的 migration/issuance policy 时，自动为同一 `person_id`、同一
  `service_id` 重签绑定 new_host_id 的 PersonServiceRelationshipVC，并创建新
  IssuedVc anchor；有效期不延长。
- 不再重复完整 Service QR 确认；若 Service 策略把某类关系标为 `needs_user`，仅该项
  回退人工确认。

### 9.5 无需重签 / 不能迁移

- **host-independent，无需重签**：仍 active 的 EmailBinding anchor 的邮箱事实、
  DomainControl anchor。
- **不能转移，只能留作历史**：旧 HostIdentityAnchor、旧 PersonHostBinding、旧
  AddressHostBinding、旧 EmailBindingVC、旧 PersonServiceRelationshipVC 和旧
  IssuedVc anchor 引用。它们不得直接通过新 Host 的当前验证。

### 9.6 自动化的用户参与边界

- 用户仅在开始迁移时确认一次身份（旧 Host 上或 recovery context）并输入
  passphrase；之后按 worklist 自动执行。
- 只有 issuer 的版本化策略明确 `needs_user` 时才逐项提示。
- 失败不阻塞其他已成功项，但必须将 failure 如实记录；不允许把未完成状态当成功。

## 10. 签发治理与版本

- chain-owner 的 anchor issuance policy 管 anchor 签发；issuer-side 的 VC issuance
  policy 管 Provider/Service/Gateway 的 VC 签发。两层治理不能互相代替。
- 每个 migration reissue 必须在自己的 `IssuancePolicyContext` 中被评估，记录
  `policy_id` 与 `policy_version`；返回值允许 allow（可带 `max_valid_until`）或 deny。
- 未知、已退役或必需的 policy 不可用 → fail closed；不得因“旧 VC 还有效”绕过。
- 新 Host 的 anchor 仍按 chain-owner 当前 active 的 anchor policy 创建；政策可读取
  迁移上下文，但本次凭历史凭证自动重签不意味着永久豁免此后的签发策略。

## 11. 安全、失败与生命周期

- 威胁：密文被窃取、口令离线猜测、重放 grant、旧 Host 被重新启用、恶意 issuer
  重复签发、回滚旧 backup、Person Backup Service 被攻破。 
- 必须：AEAD 完整性、一次性 challenge、expiry、migration_id 幂等、审计记录、
  rate limit、旧 anchor 先撤销、新 Host 证明、与旧 snapshot 的隔离。
- 备份 revision 不能被覆盖；恢复方要选择正确的 revision 并验证 digest/signature。
- 迁移成功后：旧 Host 的 Provider credentials 已撤销；新 Host 建新 PHB；旧 snapshot
  标 retired。旧 Host 密钥是否从本地/备份中删除由用户决定，但不得用于当前 Host。
- 旧 Host 仍持任一未撤销旧 Provider 凭证时，不能把迁移当作完全成功。
- 失败/部分成功要保留状态可重试；不能留下两个有效 Host 的窗口。

## 12. 符合性检查

实现本契约必须验证下列条件：

- [ ] `identity` 与 `full` 均能保存全部可导出的 did-sdk store（含旧 Host、KeyVault），不可导出 key 只存元数据并按 recovery authority 方案处理；
- [ ] `full` 严格是 `identity` 的超集；identity 单 AEAD、full 分块 AEAD，开关/提示存在且 scope 进入密文；
- [ ] 口令永不落盘，客户端 KDF/AEAD/zeroize 与 AAD 绑定正确；
- [ ] 独立备份服务只存密文，revision 不可变，首次/revision/所有下载均验签，无匿名下载；
- [ ] 新 Host 不导入旧 HostKey 作为当前 Host；旧 snapshot 只能进入 recovery context；
- [ ] old anchor 在签发新 credential 前撤销，同一 migration_id 幂等；
- [ ] Provider / Gateway / Service 的重签分类与 §9 相符；
- [ ] 旧 host-independent anchor 与 host-bound VC 的行为区分正确；
- [ ] 没有新的 CredentialKind 被引入；proof/reference 不是 Credential；
- [ ] 所有 policy 决策记录 policy id/version，并有 fail-closed 测试；
- [ ] `recovery_authority` 的 Provider claim、grant 签名和备份授权路径符合 §2/§7/§8；
- [ ] full 的分块重排/截断/缺块/降级 testing。

## 13. did-sdk 实现状态（P1/P2）

本修订已实现：

- `PersonIdentityCredential` 上 Provider 签发的可选 `credentialSubject.recovery_authority`
  （`PersonIdentityCredentialClaims`、typed serde 与签发请求）；必须是不同于
  `person_authority` 和 `host_id` 的 Ed25519 did:key，缺少该 claim 仍有效；
- `did_sdk::backup`：`BackupScope`、`RecoveryPassphrase`、`PersonBackupEnvelope`
  （`seal`/`seal_full_chunked`/`open`、header/digest 与 owner signature helper）、
  `FullBackupSealer`/`FullBackupOpener`、`PersonBackupPayloadV1`、`BackupStoreSnapshot`、
  `BackupKeyVault` export/import 扩展（`MemoryKeystore`/`FileKeystore` 已实现）、
  `DidSdk::export_backup_snapshot` 与只读 `RecoveryContext`；
- `did_sdk::migration`：`PersonHostMigrationGrant`、old/new Host 类型、action scope、
  签名/过期/new-host 绑定验证 helper；
- `IssuancePolicyContext.issuance_reason`（默认 `Ordinary`，或 `HostMigrationReissue`）。
- `DidSdk::evaluate_person_identity_reissue` 验证旧 PersonIdentityCredential、`IssuedVc`
  anchor、Provider 策略、旧 PersonHostBinding 以及 grant 绑定/签名/recovery authority
  claim/有效期/replay，返回 typed
  `PersonIdentityReissueDecision::Issue(PersonIdentityReissuePlan { request, ... })`（或
  `AlreadyIssued`），不撤销、签名或签发。
- `DidSdk::evaluate_person_service_relationship_reissue` 检查旧 relationship VC/anchor、旧
  Host/PHB/grant 与新 PersonIdentityCredential/PHB/Provider 证据，返回
  `PersonServiceRelationshipReissueDecision::Issue(PersonServiceRelationshipReissuePlan { claims,
  ... })`（或 `AlreadyIssued`），保留旧 scope/address 并限制 `valid_until` 不超过旧剩余
  有效期；不签名、不撤销、无 endpoint 或 UI 编排。

具体 wire 注记：`identity` 使用 `ciphertext` 单个 XChaCha20-Poly1305 AEAD；`full` 使用有序
`chunks`（`{index, ciphertext}`），并含 `nonce_prefix`、`chunk_size`、`chunk_count`。
`owner_authority`（Ed25519 did:key）、可选 `recovery_authority`（Ed25519 did:key，必须不同）、
可选 `backup_access_authority`（passphrase 派生的只读 Ed25519 did:key，必须与两者不同）与
`owner_signature`（小写 hex）是可选元数据；owner 签名输入最后两行依次为
`recovery_authority` 或 `-`、`backup_access_authority` 或 `-`；存在时 `open` 会验证。`BackupKeyVault` 独立于 `KeyVault`，
默认 import 返回 `Unsupported`。
`DocumentStore::list_all` 是默认 `Unsupported` 的 opt-in 扩展，`FileDocumentStore` 已实现，
用于导出全部文档。

本 crate 未实现（后续）：独立 Person Backup Service 端点、revision/认证策略与服务端验签；
Provider/Gateway/Service 迁移重签端点和签发策略；MigrationWorklist 执行；App UI/编排以及
App 的 Android KeyVault 备份实现。did-sdk 无状态：调用方必须持久化 `migration_id` replay
绑定、一次性 challenge 与 revision 顺序。
