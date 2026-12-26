> **[English](README.md)**

# examples

## `mini_cli`：Self Identity 端到端示例

`mini_cli.rs` 演示一个进程如何通过 Self Identity 完成身份自举，并在同一份 `KeyVault` 上使用
did-sdk 的基础能力。这是 Rust 示例；Python 与 Node 绑定不暴露 Self Identity API。

```bash
cargo run --example mini_cli
```

示例依次覆盖：

1. **KeyVault**：创建 `MemoryKeystore`，同时注入 `SelfIdentityManager` 和 `DidSdk`；演示使用
   内存 keystore，生产宿主应注入自己的 `KeyVault` 实现。
2. **Self Identity**：`generate` 创建身份，`rotate` 轮换 DID，`history` 读取轮换记录；生成的
   DID 来自同一个 KeyVault 中的 Ed25519 密钥；元数据通过 `FileSelfIdentityStateStore` 持久化，
   状态写入使用带 revision 校验的 compare-and-swap。
3. **DIDs**：将 Self Identity 的 active DID 通过 `attach_did_key` 接入 `DidSdk`，再用
   `sign_with_did` / `verify_with_did` 完成显式签名和验签。示例使用 `did:key`；`did:peer` 是
   POC 简化编码，保留的 `did:peer:1` 文档必须是规范的单 key 文档，并可通过
   `register_did_document` 恢复。
4. **VC wallet**：使用 `issue_selective_vc` 签发带可披露属性的 VC，`verify_vc` 校验签名，
   `store_vc_with_disclosures` 将 VC 与 disclosures 写入加密钱包。
5. **Selective disclosure**：`build_vp_selective` 只披露 `name`，`verify_vp` 校验 holder 签名、
   challenge、VC 和 disclosure 哈希；`disclosure_count` 为实际披露的属性数量。
6. **确认策略**：示例显式安装 `AutoConfirmHandler`；生产宿主应安装自己的 `RequestHandler`。
   Rust 回调通过 `SignatureRequest` / `VpRequest` / `AuthorizationRequest` / `VcIssueRequest`
   接收被签名或确认的实际数据，包括消息摘要/长度、完整 VP credentials 与 disclosures、授权
   values，以及原始 claims 与派生 disclosures。Python/Node 绑定回调接收事件对象，字段使用对应的
   snake_case 或 camelCase 名称。

示例使用临时目录保存 VC 钱包和身份状态文件，进程退出后自动清理。运行结果会打印 Self
Identity 的 `self_id` / `active_did`、DID 轮换历史数量、KeyVault key 数量、签名与签名校验结果、
VC 校验结果、存储的 `vc_hash`、可披露属性，以及 VP 校验结果。

相关文档：

- [did-sdk README](../README_zh.md)
- [DidSdk Interface Contract](../docs/DidSdk-Interface-Contract.md)
- [Selective Disclosure Interoperability](../docs/DidSdk-Interface-Contract.md#19-selective-disclosure-interoperability)
- [did-sdk.toml.example](../did-sdk.toml.example)
