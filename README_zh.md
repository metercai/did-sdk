> **[English](README.md)**

# did-sdk

面向 SDK / client 的 DID 基础 SDK：**DID methods + VC wallet + selective disclosure + anchor 证据验证**。

> 当前版本：**`0.8.0`**。`did-sdk` 是 client 侧库；宿主 profile 的 VC 签发会
> 在写入 anchor 前确认 anchor intent，基础库也提供共享的 anchor 证据验证层。
>
> **v8 主要变化：** HostRuntime/HostContext 暴露唯一固定 HostKey；HostID 是其 Ed25519
> `did:key`。HostKeyBinding 为 `host.key-binding/v2`，HostExecutionProof 为
> `host.execution-proof/v2`，HostRef 为 `{host_id, host_key_binding_hash}`，HostIdentityAnchor
> 仅 initial。HostKeyAgreement（`host.key-agreement/v1`）与 `host.license-delivery/v1` 信封
> 用于向 HostID 定向交付 HostLicense v2。核心 registry 共十个 profile，包含第一阶段 Person
> 核心 profile；HostLicense v2 由 chain-sdk 定义，不是 did-sdk profile。
>
> **v8 已退役：** Self Identity、ActorContext 验证、HostDID generation/rotation，以及 did-sdk
> HostLicense v1 / HostLicenseIssuerBinding 接口。完整 API 见
> [接口契约](docs/DidSdk-Interface-Contract.md)。

一个 `DidSdk` 类型，覆盖本地 DID/密钥、VC 签发与持有、选择性披露和 VC/VP 校验；Rust
`did_sdk::host` 模块通过 `HostRuntime` / `HostContext` 提供进程 Host 执行身份：HostID 是唯一
固定 HostKey 的 Ed25519 `did:key`。宿主提供的能力（如 `did:web`、参与方/发行方签名、宿主
profile VC 组装、链访问）由外部 SDK 提供，不在本仓库范围内。

## 能力

- **DID**：`did:key` / `did:peer` 生成、解析、签名、验签；非原生 DID 通过 `DidResolver` 扩展。
- **did:peer POC**：`did:peer` 使用 SDK 的简化 POC 编码，不宣称兼容 DID Peer 标准；保留的
  `did:peer:1` 文档必须是规范的单 key 文档，可通过 `register_did_document` 恢复。
- **密钥与本地 DID**：`keyvault-core` 是内部模块，公开路径为 `did_sdk::keyvault_core`；宿主
  注入 `KeyVault`（内置 `FileKeystore` 仅 POC）；一 SDK 多 DID、显式 signer、已有 key 挂接。
  内置 vault 通过 `derive_x25519` 从 seed 派生地址 X25519 子 key；无法访问 Ed25519 seed 的平台
  vault 可覆盖 `ensure_address_key_agreement`，提供带稳定 KeyId/公钥的不可导出 X25519 key，并
  通过 `x25519_agree` 使用。
- **VC wallet**：自断言/选择性 VC 签发、加密存储、查询、移除、VP 构建。
- **Selective disclosure**：加盐哈希属性、按需披露、校验。
- **Verification**：VC/VP 签名、过期时间、challenge、disclosure 校验。
- **Anchor 证据**：用 `AnchorVerifier` 验证宿主提供的 anchor 记录和 AnchorProof 证据，信任输入
  是 Host 签名的 `host-trust-roots` 文档中的 `AnchorProofRoots`；生命周期和 VC-anchor 绑定是
  显式检查，不负责抓取或存储。该 API 仅提供 **Rust**。
- **用户确认**：签名、VP、授权和 VC 签发请求都经过已安装的 `RequestHandler`；未安装时失败关闭。
- **Host 执行身份**：HostRuntime/HostContext 暴露 HostID = 唯一固定 HostKey 的 Ed25519
  `did:key`、HostKeyBinding v2、HostExecutionProof v2 与 initial-only HostIdentityAnchor v2。
  HostKeyAgreement（`host.key-agreement/v1`）与 HostLicense delivery 信封
  （`host.license-delivery/v1`）由 Rust Host API 提供。不存在 HostDID generation 或 rotation。
  没有内置 fingerprint chain 的平台（例如 Android）通过
  `HostRuntime::initialize_main_with_app_providers[_and_trust_roots]` 与
  `HostRuntime::open_main_with_app_providers` 注入 provider。
- **Credential profile**：`ProfileRegistry::CORE` 注册十个核心 profile。HostLicense v2 是
  chain-sdk 的 profile；did-sdk 只提供其 HostKeyAgreement 与 delivery 边界。
- **Person 核心（第一阶段）**：`did_sdk::person` 提供 `PersonId`/`Person`、typed
  `credential.person-identity/v1` 与 `credential.person-service-relationship/v1` W3C VC helper、
  Provider 策略输入、基于 `host.principal-binding/v2` 的 `PersonHostBinding`，以及组合式失败
  关闭 Person 身份链验证 helper。`did_sdk::person_control` 提供权威的
  `PersonControlState`、`RecoveryTransition`/经链主证明的回执、短期
  `HostCurrentCredential`、backup head 锚定、高风险 Host operation 类型，以及由 HostKey 与
  recovery authority 共同签名、永久删除 Person 并释放其 Host 的 `PersonDeletion`/经链主
  证明回执。具体 Provider 与 Provider Registry 仍在 did-sdk 之外。
- **身份备份 / 恢复**：`did_sdk::recovery_factor` 定义当前由 K_unlock 派生的集合密钥计划
  （canonical 昵称、口令、32 字节 CSPRNG `K_unlock` 与 16 字节 catalog salt）、恢复 QR 与
  `CollectionKeyMaterial`。`did_sdk::backup_v2` 提供 Person Backup Collection：带必需
  owner/recovery/access authority 与 catalog salt 的签名、只追加 catalog；按 Host 分版本的
  identity snapshot；按日期+sequence 的独立 AEAD private block；以及回滚拒绝。恢复先取
  identity snapshot，之后可按需下载 private block。`did_sdk::backup` 仅保留当前
  `BackupStoreSnapshot`、`BackupKeyVault`/`BackupKeyVaultEntry` 导出边界与 `BackupError`；
  快照可能含可导出密钥种子，只能序列化在已封装的 identity snapshot 内。
  当前 Person 的恢复使用链主证明的 `PersonControlState` 与 `RecoveryTransition` 回执，随后以当前
  Person/recovery authority 和 transition digest 重签 Provider PersonIdentityCredential 与
  Service PersonServiceRelationshipVC。备份服务与 App/Provider 恢复流程仍在 did-sdk 之外。
- **统一签发 v2**：`did_sdk::issuance_v2` 在活动版本化 issuer policy 下提供 Fresh/Reissue
  签发管线。当前 issuance reason 为 `Fresh` 与 `Renewal`（`Ordinary` 仍是前 v2 的兼容默认值，
  v2 永不发出）；回执固定包含九个字段 `profile`、`policy_id`、`policy_version`、
  `issuance_reason`、`predecessor`、`authorization_digest`、`new_credential`、`new_anchor` 与
  `effective_valid_until`。管线提供共享 policy 评估、不透明授权 token、显式 anchor mode，以及
  可在最终凭证 hash 前纳入 EmailBindingVC Host proof 的签后 finalizer。默认 mode 要求新
  anchor；只有显式 EmailBindingVC preserved-anchor mode 可保留既有 Host 无关 anchor 且不创建新
  顶层 anchor。

## 确认处理器

Rust `RequestHandler` 回调接收结构化请求：

- `on_challenge(&SignatureRequest)`：`signer_did`、`purpose`、`payload_summary`（由调用方提供、
  不可信的展示摘要）、`message_digest`（BLAKE2b-256 小写十六进制）、`message_len`、`requestor`。
- `on_vp_request(&VpRequest)`：`holder`、`challenge`、`domain`、`credential_types`、完整
  `credentials` 与选中的 `disclosures`。
- `on_authorization_request(&AuthorizationRequest)`：`fields`、`purpose`、`requestor` 与实际参与
  签名的 `values`。
- `on_vc_issue(&VcIssueRequest)`：`issuer`、`credential_types`、构建后的
  `credential_subject`、原始 `claims`、派生 `disclosures`，以及批准后才会提交的
  `anchor_intent` / `anchor_payload_hash`；确认时不再提供 `anchor_id`。

绑定回调接收带 `type`（`challenge`、`vp_request`、`authorization_request` 或 `vc_issue`）及对应
请求字段的事件对象。Python 使用 snake_case 键（`signer_did`、`payload_summary`、
`message_digest`、`message_len`、`credential_types`、`credential_subject`）；Node 使用
camelCase 字段（`signerDid`、`payloadSummary`、`messageDigest`、`messageLen`、
`credentialTypes`、`credentialSubject`、`anchorIntent`、`anchorPayloadHash`）；Node 的
`messageLen` 是 JavaScript number，Python 的
`message_len` 是整数。回调返回 `true`/`false` 或 `{approved, reason?}`。
有效拒绝对应 `UserRejected`，未安装处理器对应 `ConfirmationUnavailable`。回调异常和非法返回值
不是用户拒绝：Node 报 `SigningFailed`（操作失败关闭且不会终止进程，回调必须同步执行），Python
抛出通用 `DidSdkError`。
完整字段与错误规则见[契约](docs/DidSdk-Interface-Contract.md#request-handler)。

## Rust API 概览

```rust
let sdk = build_did_sdk(&cfg)?; // 或 build_did_sdk_with_vault(&cfg, host_vault)
sdk.set_request_handler(Arc::new(AutoConfirmHandler)); // 示例中显式安装策略

// 多 DID / 显式 signer / 已有密钥挂接
let did = sdk.generate_did_key_with_label(Some("mail-signing")).await?;
let other = sdk.attach_did_key("did:key:z...", key_id, Some("api-access")).await?;
let sig = sdk.sign_with_did(&other.did, message, ctx).await?;

// VC wallet、选择性披露与校验
let (vc, disclosures) = sdk.issue_selective_vc(claims, &["name".into()]).await?;
let vc_hash = sdk.store_vc_with_disclosures(vc, disclosures).await?;
let vp = sdk.build_vp_selective(requests, challenge, domain).await?;
let report = sdk.verify_vp(&vp, challenge).await?;

// Host 执行身份（Host-scope DidStore；did_sdk::host）
// let host = HostRuntime::open_main_with_store(&host_home, &store).await?;
// let host_ref = host.context().host_ref(); // {host_id, host_key_binding_hash}
```

`AutoConfirmHandler` 是显式的开发/测试策略；生产宿主应安装实现全部四个 `RequestHandler` 回调
（包括 `on_vc_issue`）的策略 handler。

## 绑定与 Rust-only 范围

Python 与 Node 绑定暴露 DID、VC wallet、选择性披露、校验、授权与
`register_did_document` / `registerDidDocument` API，以及 handler 回调，并暴露 `HostRuntime`
生命周期与 HostRuntime 侧的 PrincipalHostBinding、ServiceIdentityBinding v2、
AuthorityDelegation v2 授权侧签发。`SelfIdentityManager`、ActorContext 验证与 HostDID
generation/rotation 已移除。HostKeyAgreement 发布与 HostLicense delivery 的加解密仅由 **Rust**
Host API 提供；HostLicense v2 本身由 chain-sdk 定义。自定义宿主 `KeyVault` 与 `DidResolver`
注入同样仅支持 Rust；绑定使用内置 keystore 选择和内置 DID 解析。

Python 通过 `set_request_handler(callback)`、Node 通过 `setRequestHandler(callback)` 安装
handler；Node 回调必须同步返回，安装 handler 不会阻止 Node 进程退出。Node 包的入口是
`wrapper.js`；直接加载原生 `index.js` 会绕过 handler 与错误规范化，不属于受支持用法。未知的
TOML 字段、未知 Python 构造参数覆盖和未知 Node 构造参数会被拒绝。Node 错误带稳定的
`err.code`（包括构造器与静态辅助函数失败），Python 暴露具名异常子类。未提供签名上下文时，两个
绑定都把签名 `purpose` 默认为 `"sign"`。

## 示例

`cargo run --example mini_cli` 运行端到端示例：KeyVault 注入、`did:key` 生成、DID 签名校验、
VC 签发与加密存储、选择性披露与 VP 校验。说明见
[examples/README_zh.md](examples/README_zh.md)。

## Release 包

每次 release 同时发布同一组四个平台上的三种语言包：
`x86_64-unknown-linux-musl`、`aarch64-unknown-linux-musl`、`aarch64-apple-darwin`、
`x86_64-pc-windows-msvc`。

- Rust：`mini-cli-<target>`
- Python：平台 wheel（`did_sdk-...whl`）
- Node/TypeScript：每个目标一个 npm tarball（`did-sdk-<version>-<target>.tgz`）

## 文档

- [DidSdk Interface Contract](docs/DidSdk-Interface-Contract.md)
- [Selective Disclosure Interoperability](docs/DidSdk-Interface-Contract.md#selective-disclosure)
- [Person 备份与恢复契约](docs/DidSdk-Identity-Backup-Host-Migration-Contract.zh-CN.md) — K_unlock 派生 Backup Collection、PersonControlState 恢复与统一签发 v2
