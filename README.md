# did-sdk

面向 **SDK / client** 的 DID 基础 SDK：**DID methods + VC wallet + selective-disclosure disclosures**。
一个 `DidSdk` 类型，不再区分 `did-sdk-client` / `did-sdk-server`；服务侧能力由 `chain-sdk` 作为
did-sdk 的超集提供（`did:web`、参与方/发行方签名、服务侧 VC 组装、链访问）。

> **状态：目标契约 v0.4.0（实现中）。** `DidSdk` 已是单一非泛型结构体（无 `Client`/`Server`、无
> `did:web`）；S3 多 DID/显式 signer/已有 key 挂接/离线 DID 验签、基础 VC/VP verification、
> `DidResolver` 扩展点与最小 `did_sdk::crypto` facade 已落地（AIMail 用户侧 crates 已切到该
> facade）。`did-sdk-client`/`did-sdk-server` 产物与 Python/Node server 绑定已删除。
> 旧 `ClientConfig`/`DidSdkMode`、Mock/Centralized backend、旧 `build_client_sdk` 路径与
> 服务侧绑定均已移除；v0.4.0 tag 尚未打。目标接口与迁移要求见 [DidSdk Interface Contract](docs/DidSdk-Interface-Contract.md)
> §1.4/§1.5；旧契约归档于
> [legacy contract](docs/archive/DidSdk-Interface-Contract-v0.3.0-legacy.md)。
>
> 目标版本线与 AIMail M3 的 D3/D4 一致：**did-sdk 单一用户侧基础 SDK → chain-sdk 服务侧超集**。
> 详见 AIMail 的 `aimail-m3-did-sdk-s3-requirements.md`（AIMail 仓库）。
> M1/M2 未对外正式生产：`did-sdk-client`/`did-sdk-server` 绑定与旧模式直接重写覆盖，不保留迁移别名。

## 能力边界

| 能力 | did-sdk（基础 SDK） | chain-sdk（服务侧超集） |
|---|---|---|
| `did:key` / `did:peer` | 生成、解析、签名、验签 | 继承 |
| `did:web` | **不提供** | 提供（解析/签名/service profile） |
| 本地 DID/密钥 | 一 SDK 多 DID、显式 signer、已有 key 挂接 | 继承 |
| `KeyVault` | 主机注入；`FileKeystore` 仅 POC | 继承；服务侧密钥由 chain-sdk 管理 |
| VC wallet | 签发、持有、呈现、VC/VP 校验 | 继承 |
| selective disclosure | 签发/呈现/校验 | 继承 + 服务侧锚定式 SD |
| service participant / issuer signing | 无 | 有 |
| service VC 组装（`assemble_vc_with_proof`） | 无 | 有 |
| chain/anchor/participant/governance | 无 | chain/anchors；治理在 chain-owner-sdk |
| mail/锚定字节 | 无（归 mail protocol / aimail-protocol） | 无（由调用方协议提供） |

DID method `did:web` 属于 chain-sdk 的服务侧扩展，不是 did-sdk 的隐藏 backend。

## 目标 API 概览

```rust
// did-sdk v0.4.0 target (names final after M3.0a validation)
let sdk = build_did_sdk(&cfg)?; // 或 build_did_sdk_with_vault(&cfg, host_vault)

// 多 DID / 显式 signer / 已有密钥挂接
let did = sdk.generate_did_key_with_label(Some("mail-signing"))?;
let other = sdk.attach_did_key("did:key:z...", key_id, Some("api-access"))?;
let sig = sdk.sign_with_did(&other.did, message, ctx).await?;

// VC wallet、选择性披露与校验
let (vc, disclosures) = sdk.issue_selective_vc(claims, &["name".into()])?;
sdk.store_vc_with_disclosures(vc, disclosures).await?;
let vp = sdk.build_vp_selective(requests, challenge, domain).await?;
let report = sdk.verify_vp(&vp, challenge).await?;

// did-sdk 不内建 did:web；host/chain-sdk 可注入 DID resolver 扩展
// did:web / 服务侧 VC 组装 / 链上能力不在此 crate
```

> 上述 API 已可通过 `DidSdk` 名称和 `build_did_sdk*` 工厂使用；目标数据结构
> `DidSdkConfig`、`DidResolver` 与 `LocalDid` 已存在；AIMail 用户侧 crypto 已切换到
> `did_sdk::crypto` facade。旧接口与安装示例见
> [legacy README](docs/archive/README-v0.3.0-legacy.md)。

## 当前状态与版本

- 已发布版本：`v0.2.1`；`main`：`c2c69ce`（历史 `Client`/`Server` 实现，v0.3.0 tag 未打）。
- 目标：统一基础 SDK；服务侧 `did:web`/participant/VC 组装由 chain-sdk v0.2.0 提供。
- 当前代码尚未完成目标实现；S3 多 DID/显式 signer/基础 VC verification/resolver 与目标工厂已落地，D3 模式收口、DidSdk 结构体合并与 Server/did:web 迁出由 M3.0a 验证、M3.0c/M3.0d 继续实现。

## 文档

- [DidSdk Interface Contract](docs/DidSdk-Interface-Contract.md)（统一基础 SDK 契约）
- [KeyVaultCore Interface Contract](docs/KeyVaultCore-Interface-Contract.md)
- [Selective Disclosure Interop](docs/selective-disclosure-interop.md)
- [ChainSdk Interface Contract](https://github.com/metercai/chain-sdk/blob/main/docs/ChainSdk-Interface-Contract.md)
- [Legacy DidSdk contract](docs/archive/DidSdk-Interface-Contract-v0.3.0-legacy.md)
- [Legacy README](docs/archive/README-v0.3.0-legacy.md)
