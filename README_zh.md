> **[English](README.md)**

# did-sdk

面向 SDK / client 的 DID 基础 SDK：**DID methods + VC wallet + selective disclosure + anchor 证据验证**。

> 当前版本：**`0.7.0`**。`did-sdk` 是 client 侧库；宿主 profile 的 VC 签发会
> 在写入 anchor 前确认 anchor intent，基础库也提供共享的 anchor 证据验证层。
>
> **0.7.0 主要变化：** HostLicense v1 平台 grant、AuthorityDelegation v2、host-grounded
> ServiceIdentityBinding/EmailBindingVC 签发与验证、Node/Python 的 HostRuntime bindings、
> ActorContext 验证入口。
>
> **0.6.0 破坏性变更：** `SelfIdentity.self_id` 改为调用方提供的稳定标识（如 HostID、ServiceID），
> 不再等于 active DID；要求 state schema v2，旧 ID=DID 状态直接拒绝。新增 HostID helper
> （`host_id`）与 `HostDid` key namespace；`SelfIdentityManager::generate`/`import_existing_keys`
> 改为显式稳定 ID 操作。0.5.0 的 VC 存储与 RequestHandler 要求继续有效。完整 API 见
> [接口契约](docs/DidSdk-Interface-Contract.md)。

一个 `DidSdk` 类型，覆盖本地 DID/密钥、VC 签发与持有、选择性披露和 VC/VP 校验；Rust API 还通过
`SelfIdentityManager` 提供 Self Identity 宿主进程身份自举。宿主提供的能力（如 `did:web`、参与方/发行方
签名、宿主 profile VC 组装、链访问）由外部 SDK 提供，不在本仓库范围内。

## 能力

- **DID**：`did:key` / `did:peer` 生成、解析、签名、验签；非原生 DID 通过 `DidResolver` 扩展。
- **did:peer POC**：`did:peer` 使用 SDK 的简化 POC 编码，不宣称兼容 DID Peer 标准；保留的
  `did:peer:1` 文档必须是规范的单 key 文档，可通过 `register_did_document` 恢复。
- **密钥与本地 DID**：`keyvault-core` 是内部模块，公开路径为 `did_sdk::keyvault_core`；宿主
  注入 `KeyVault`（内置 `FileKeystore` 仅 POC）；一 SDK 多 DID、显式 signer、已有 key 挂接。
- **VC wallet**：自断言/选择性 VC 签发、加密存储、查询、移除、VP 构建。
- **Selective disclosure**：加盐哈希属性、按需披露、校验。
- **Verification**：VC/VP 签名、过期时间、challenge、disclosure 校验。
- **Anchor 证据**：验证宿主提供的 anchor 记录、G8 证明、生命周期和 VC-anchor 绑定，支持按
  source 绑定的多 root trust store；不负责抓取、生产或存储。该 API 在当前预发布中仅提供 **Rust**。
- **用户确认**：签名、VP、授权和 VC 签发请求都经过已安装的 `RequestHandler`；未安装时失败关闭。
- **Self Identity**：进程身份自举，支持 generate / load / rotate / activate / revoke / history /
  backup / restore 与带 revision 校验的持久化状态。该 API 仅在 **Rust** 中提供；Python 与 Node
  绑定不暴露。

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
完整字段与错误规则见[契约](docs/DidSdk-Interface-Contract.md#25-user-request-handler)。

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

// 进程身份自举
let manager = SelfIdentityManager::open(
    vault,
    namespace,
    None,
    Arc::new(MemorySelfIdentityStateStore::new()),
).await?;
let identity = manager.create("mail-service", Some("mail-service")).await?;
```

`AutoConfirmHandler` 是显式的开发/测试策略；生产宿主应安装实现全部四个 `RequestHandler` 回调
（包括 `on_vc_issue`）的策略 handler。

## 绑定与 Rust-only 范围

Python 与 Node 绑定暴露 DID、VC wallet、选择性披露、校验、授权与
`register_did_document` / `registerDidDocument` API，以及 handler 回调。`SelfIdentityManager`、
`SelfIdentityStateStore` 与 Self Identity 生命周期操作仅在 **Rust** 中提供，两个绑定均不可用。
自定义宿主 `KeyVault` 与 `DidResolver` 注入同样是 Rust-only 的有限扩展子集；绑定使用内置
keystore 选择和内置 DID 解析。

Python 通过 `set_request_handler(callback)`、Node 通过 `setRequestHandler(callback)` 安装
handler；Node 回调必须同步返回，安装 handler 不会阻止 Node 进程退出。Node 包的入口是
`wrapper.js`；直接加载原生 `index.js` 会绕过 handler 与错误规范化，不属于受支持用法。未知的
TOML 字段、未知 Python 构造参数覆盖和未知 Node 构造参数会被拒绝。Node 错误带稳定的
`err.code`（包括构造器与静态辅助函数失败），Python 暴露具名异常子类。未提供签名上下文时，两个
绑定都把签名 `purpose` 默认为 `"sign"`。

## 示例

`cargo run --example mini_cli` 运行 Self Identity 端到端示例：KeyVault 注入、DID 生成与轮换、
DID 签名校验、VC 签发与加密存储、选择性披露与 VP 校验。说明见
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
- [Selective Disclosure Interop](docs/selective-disclosure-interop.md)
