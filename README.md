# did-sdk

面向 SDK / client 的 DID 基础 SDK：**DID methods + VC wallet + selective disclosure**。

一个 `DidSdk` 类型，覆盖本地 DID/密钥、VC 签发与持有、选择性披露、VC/VP 校验，以及 Self
Identity 进程身份自举。服务侧能力（如 `did:web`、参与方/发行方签名、服务侧 VC 组装、链访问）
由上层 SDK 提供，不在本仓库范围内。

## 能力

- **DID**：`did:key` / `did:peer` 生成、解析、签名、验签；非原生 DID 通过 `DidResolver` 扩展。
- **密钥与本地 DID**：主机注入 `KeyVault`（内置 `FileKeystore` 仅 POC）；一 SDK 多 DID、显式
  signer、已有 key 挂接。
- **VC wallet**：自断言/选择性 VC 签发、加密存储、查询、移除、VP 构建。
- **Selective disclosure**：加盐哈希属性、按需披露、校验。
- **Verification**：VC/VP 签名、过期时间、challenge、disclosure 校验。
- **Self Identity**：进程身份自举，支持 generate / load / rotate / activate / revoke / history /
  backup / restore。

## API 概览

```rust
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

// 进程身份自举
let manager = SelfIdentityManager::new(vault, namespace, None);
let identity = manager.generate(Some("mail-service")).await?;
```

## 文档

- [DidSdk Interface Contract](docs/DidSdk-Interface-Contract.md)
- [KeyVaultCore Interface Contract](docs/KeyVaultCore-Interface-Contract.md)
- [Selective Disclosure Interop](docs/selective-disclosure-interop.md)
