> **[English](README.md)**

# did-sdk

面向 SDK / client 的 DID 基础 SDK：**DID methods + VC wallet + selective disclosure**。

一个 `DidSdk` 类型，覆盖本地 DID/密钥、VC 签发与持有、选择性披露、VC/VP 校验，以及 Self
Identity 进程身份自举。服务侧能力（如 `did:web`、参与方/发行方签名、服务侧 VC 组装、链访问）
由上层 SDK 提供，不在本仓库范围内。

## 能力

- **DID**：`did:key` / `did:peer` 生成、解析、签名、验签；非原生 DID 通过 `DidResolver` 扩展。
- **密钥与本地 DID**：`keyvault-core` 是内部模块，公开路径为 `did_sdk::keyvault_core`；宿主
  注入 `KeyVault`（内置 `FileKeystore` 仅 POC）；一 SDK 多 DID、显式 signer、已有 key 挂接。
- **VC wallet**：自断言/选择性 VC 签发、加密存储、查询、移除、VP 构建。
- **Selective disclosure**：加盐哈希属性、按需披露、校验。
- **Verification**：VC/VP 签名、过期时间、challenge、disclosure 校验。
- **用户确认**：签名、VP、授权和 VC 签发请求都经过已安装的 `RequestHandler`；未安装时失败关闭。
- **Self Identity**：进程身份自举，支持 generate / load / rotate / activate / revoke / history /
  backup / restore 与持久化状态。

## API 概览

```rust
let sdk = build_did_sdk(&cfg)?; // 或 build_did_sdk_with_vault(&cfg, host_vault)
sdk.set_request_handler(Arc::new(AutoConfirmHandler)); // 示例中显式安装策略

// 多 DID / 显式 signer / 已有密钥挂接
let did = sdk.generate_did_key_with_label(Some("mail-signing")).await?;
let other = sdk.attach_did_key("did:key:z...", key_id, Some("api-access")).await?;
let sig = sdk.sign_with_did(&other.did, message, ctx).await?;

// VC wallet、选择性披露与校验
let (vc, disclosures) = sdk.issue_selective_vc(claims, &["name".into()]).await?;
sdk.store_vc_with_disclosures(vc, disclosures).await?;
let vp = sdk.build_vp_selective(requests, challenge, domain).await?;
let report = sdk.verify_vp(&vp, challenge).await?;

// 进程身份自举
let manager = SelfIdentityManager::open(
    vault,
    namespace,
    None,
    Arc::new(MemorySelfIdentityStateStore::new()),
).await?;
let identity = manager.generate(Some("mail-service")).await?;
```

`AutoConfirmHandler` 是显式的开发/测试策略；生产宿主应安装实现 `RequestHandler` 的策略 handler，
并实现 `on_vc_issue`。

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
