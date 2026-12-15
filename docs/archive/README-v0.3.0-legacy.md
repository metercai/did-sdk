# did-sdk

[![ci](https://github.com/metercai/did-sdk/actions/workflows/ci.yml/badge.svg)](https://github.com/metercai/did-sdk/actions/workflows/ci.yml)
[![rust-musl](https://github.com/metercai/did-sdk/actions/workflows/rust-musl.yml/badge.svg)](https://github.com/metercai/did-sdk/actions/workflows/rust-musl.yml)
[![python](https://github.com/metercai/did-sdk/actions/workflows/python.yml/badge.svg)](https://github.com/metercai/did-sdk/actions/workflows/python.yml)
[![node](https://github.com/metercai/did-sdk/actions/workflows/node.yml/badge.svg)](https://github.com/metercai/did-sdk/actions/workflows/node.yml)
[![cross-lang](https://github.com/metercai/did-sdk/actions/workflows/cross-lang.yml/badge.svg)](https://github.com/metercai/did-sdk/actions/workflows/cross-lang.yml)

DID 方法与 VC 钱包统一能力层：**`DidSdk<Client>` / `DidSdk<Server>` 两种运行模式**
× **Mock / Centralized 两种后端** × **did:key / did:peer / did:web 三种 DID 方法**。

> **当前状态：main 已到 v0.3.0（commit `c2c69ce`，移除邮件层）；v0.3.0 tag 尚未发布；最新已发布版本仍为 [`v0.2.1`](https://github.com/metercai/did-sdk/releases/tag/v0.2.1)。**
> 层级边界见 [DidSdk Interface Contract](docs/DidSdk-Interface-Contract.md) §1.4（user-side Client / service-embedding Server；本层不访问链）。
> **M3 S3 target**：v0.3.0 发布前将按 AIMail SDK-first 场景补齐多 DID/显式 signer/已有密钥挂接/主机 KeyVault；见契约 §1.5，尚未实现。
> `v0.2.1` 在 `v0.2.0` 基础上增量加入路径三（委托锚定）：`DelegationAuthorization`、
> `sign_delegation_authorization`、`anchor_payload_hash`，并公开 `vc_hash` / `vc_hash_without_proof`；
> 既有 API、序列化格式与错误变体不变。
> - Spec: [DidSdk Interface Contract](docs/DidSdk-Interface-Contract.md)
> - Spec: [KeyVaultCore Interface Contract](docs/KeyVaultCore-Interface-Contract.md)
> - Spec: [Selective Disclosure Interop](docs/selective-disclosure-interop.md)
> - Related: [ChainSdk Interface Contract](https://github.com/metercai/chain-sdk/blob/main/docs/ChainSdk-Interface-Contract.md)

---

## 1. 两种运行模式

| 模式 | 使用者 | DID 方法 | 私钥 | VC 能力 |
|---|---|---|---|---|
| `DidSdk<Client>` | 客户端应用、`aimail-sdk` | `did:key` / `did:peer` | `KeyVault`（设备安全区） | 签发 + 持有 + 呈现 |
| `DidSdk<Server>` | `chain-sdk` / `chain-owner-sdk` 服务端 | 固定 `did:web` | 生产不持有；开发/测试/试运行可选 `FileKeystore` | 持有侧、组装、校验他人 VC；本地签名器可签发 |

两种模式通过类型参数在**编译期隔离**：

- `DidSdk<Client>` 没有 `resolve_did_web` / `assemble_vc_with_proof` / `verify_vc`；
- `DidSdk<Server>` 没有 `generate_did_key` / `generate_did_peer` / `sign_with_did_key` / `issue_self_asserted_vc`。

两种后端（Mock / Centralized）与两种运行模式正交，只影响 `resolve_did`；**不承担链上查询，不依赖 `subxt`**。

---

## 2. 三套产物与安装

**Client / Server 两套产物分别编译、分别发布。**

> v0.2.1 当前通过 **GitHub Release** 分发；crates.io / PyPI / npm 公开注册表尚未配置发布凭据。
> 下方 `pip install` / `npm install` / `cargo add` 是发布后的目标用法，当前请使用
> [Release 资产](#从-github-release-v021-安装)。

| 产物 | Client | Server |
|---|---|---|
| Rust crate | `did-sdk-client`（`crates/did-sdk-client`） | `did-sdk-server`（`crates/did-sdk-server`） |
| Python wheel | `did-sdk-client`（`bindings/python`） | `did-sdk-server`（`bindings/python-server`） |
| Node addon | `@did-sdk/client`（`bindings/node`） | `@did-sdk/server`（`bindings/node-server`） |
| 平台 | Linux musl x64/arm64、macOS arm64、Windows x64 | 同左 |

公共类型/签名/加密逻辑仍在 `did-sdk` core + `keyvault-core`；两套产物只是按模式暴露 API。

```bash
# Rust（未发布到 crates.io 前使用 path）
cargo add did-sdk-client      # 客户端
cargo add did-sdk-server      # 服务端

# Python
pip install did-sdk-client    # 客户端
pip install did-sdk-server    # 服务端
cd bindings/python && maturin build --release && pip install dist/*.whl
cd bindings/python-server && maturin build --release && pip install dist/*.whl

# Node
npm install @did-sdk/client
npm install @did-sdk/server
cd bindings/node && npm ci && npx napi build --platform --release
cd bindings/node-server && npm install && npx napi build --platform --release
```

### 从 GitHub Release v0.2.1 安装

无需等待 PyPI/npm 发布，可直接使用 Release 资产：

```bash
# Python（按平台选择 wheel）
pip install https://github.com/metercai/did-sdk/releases/download/v0.2.1/did_sdk_client-0.2.1-cp312-cp312-macosx_11_0_arm64.whl
pip install https://github.com/metercai/did-sdk/releases/download/v0.2.1/did_sdk_server-0.2.1-cp312-cp312-macosx_11_0_arm64.whl

# Node（Tarball 内含 5 平台 .node）
npm install https://github.com/metercai/did-sdk/releases/download/v0.2.1/did-sdk-client-0.2.1.tgz
npm install https://github.com/metercai/did-sdk/releases/download/v0.2.1/did-sdk-server-0.2.1.tgz

# Rust 静态 CLI
curl -LO https://github.com/metercai/did-sdk/releases/download/v0.2.1/mini-cli-x86_64-unknown-linux-musl
```

Release：[`v0.2.1`](https://github.com/metercai/did-sdk/releases/tag/v0.2.1)（含 10 个 wheel、2 个 npm tarball、4 个 Rust CLI、`SHA256SUMS`）。

**本项目不提供浏览器 WASM 版本。**

---

## 3. 快速开始

### Rust Client

```rust
use did_sdk::{build_client_sdk, config::resolve_config, SigningContext};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = resolve_config(Default::default())?;
    let sdk = build_client_sdk(&config)?;

    let did = sdk.generate_did_key()?;
    let signature = sdk
        .sign_with_did_key(
            b"hello did-sdk",
            SigningContext {
                purpose: "smoke".into(),
                payload_summary: "quickstart".into(),
                requestor: None,
            },
        )
        .await?;

    let vc = sdk.issue_self_asserted_vc(serde_json::json!({"name": "Alice"}))?;
    sdk.store_vc(vc.clone()).await?;
    let vp = sdk.build_vp(vec![vc], "challenge-1", "example.com").await?;

    println!("did={did}, sig_len={}, vp={}", signature.0.len(), vp.proof.is_some());
    Ok(())
}
```

### Rust Server

```rust
use did_sdk::{build_server_sdk, Proof, ServerConfig};

let config = ServerConfig {
    participant_did: "did:web:issuer.example.com".into(),
    ..Default::default()
};
let sdk = build_server_sdk(&config)?;

// proof 由外部 Signer（chain-sdk / chain-owner-sdk）产生
let proof = Proof {
    type_: "Ed25519Signature2020".into(),
    created: 1_700_000_000,
    verification_method: "did:web:issuer.example.com#key-1".into(),
    jws: "<base58 signature>".into(),
};
let vc = sdk.assemble_vc_with_proof(claims, "did:key:zSubject", proof)?;
let result = sdk.verify_vc(&vc).await?;
println!("verified={}", result.verified);
```

### Python Server

```python
import asyncio
from did_sdk_server import ServerDidSdk

async def main():
    sdk = ServerDidSdk(
        "did:web:issuer.example.com",
        mode="mock",
        key_vault_scheme="file-keystore",  # 开发/测试/试运行；生产可设 "none"
        key_vault_password="dev-password",
        vc_storage_path="./participant-vc",
    )
    vc = await sdk.issue_self_asserted_vc({"name": "Alice"})
    print(vc["issuer"], vc["proof"]["jws"])

asyncio.run(main())
```

### Python Client

```python
import asyncio
from did_sdk import DidSdk

async def main():
    sdk = DidSdk()  # 全部参数可省略
    did = await sdk.generate_did_key()
    peer = await sdk.generate_did_peer("0")
    sig = await sdk.sign_with_did_key(b"hello did-sdk", purpose="smoke")
    vc = await sdk.issue_self_asserted_vc({"name": "Alice"})
    await sdk.store_vc(vc)
    print(did, peer, len(sig), vc["proof"]["jws"])

asyncio.run(main())
```

### Node Server

```ts
import { ServerDidSdk } from "@did-sdk/server";

const sdk = new ServerDidSdk("did:web:issuer.example.com", {
  mode: "mock",
  keyVaultScheme: "file-keystore",
  keyVaultPassword: "dev-password",
  vcStoragePath: "./participant-vc",
});
const vc = await sdk.issueSelfAssertedVc({ name: "Alice" });
console.log(vc.issuer, vc.proof.jws);
```

### Node Client

```ts
import { DidSdk } from "@did-sdk/client";

const sdk = new DidSdk();
const did = await sdk.generateDidKey();
const peer = await sdk.generateDidPeer("0");
const sig = await sdk.signWithDidKey(Buffer.from("hello did-sdk"), { purpose: "smoke" });
const vc = await sdk.issueSelfAssertedVc({ name: "Alice" });
await sdk.storeVc(vc);
console.log(did, peer, sig.length, vc.proof.jws);
```

---

## 4. DID 方法

| 方法 | 模式 | 解析 | 离线验签 | 轮换 |
|---|---|---|---|---|
| `did:key` | Client | 从字符串解码 Ed25519 公钥 | 是 | 换 DID |
| `did:peer:0/2` | Client | 公钥内嵌 | 是 | 静态 |
| `did:peer:1` | Client | 文档哈希 + 本地文档 | 是 | 静态 |
| `did:web` | Server | HTTPS `did.json` | 否（需网络） | 文档内轮换 |

> `did:peer` 的 POC 编码为简化实现：`0` / `2` 使用 `did:peer:<numalgo>z<multibase(0xED01||key)>`；
> `1` 使用文档哈希并在本地保存文档。生产接入其他实现时需对齐编码。

---

## 5. VC 钱包

| 能力 | Client | Server |
|---|---|---|
| `store_vc` / `get_vc` / `list_vcs` / `remove_vc` | 是 | 是 |
| `build_vp` | 是（本地签名） | 有本地签名器时签名；否则返回无 proof 的 VP |
| `issue_self_asserted_vc` | 是 | 配置本地签名器时可用 |
| `assemble_vc_with_proof` | — | 是（外部 `Proof` 注入） |
| `verify_vc` | — | 是（issuer 解析 + 签名 + 有效期；不做链上锚定查询） |
| `sign_delegation_authorization` | 是（路径三委托锚定授权） | — |

VC 的 `proof` 结构：

```json
{
  "type": "Ed25519Signature2020",
  "created": 1700000000,
  "verificationMethod": "did:key:z...#key-1",
  "jws": "<base58 signature>"
}
```

### 5.1 选择性披露（salted-hash）

支持在 `credentialSubject` 中生成 `_sd` / `_sd_alg`，把可披露属性移出 VC 原文，
并与 Disclosures 绑定加密存储：

```rust
use did_sdk::SelectiveVpRequest;

let (vc, disclosures) = sdk.issue_selective_vc(
    serde_json::json!({"type": "IDCardVC", "name": "Alice", "gender": "F"}),
    &["name".into(), "gender".into()],
)?;
sdk.store_vc_with_disclosures(vc.clone(), disclosures).await?;

// 用户只选择 name；disclose 为空表示全部隐藏
let vp = sdk.build_vp_selective(
    vec![SelectiveVpRequest { credential: vc, disclose: vec!["name".into()] }],
    "challenge-1",
    "example.com",
).await?;

// 验证方（Server）
let result = server.verify_vp(&vp, "challenge-1").await?;
assert!(result.verified);
```

- 每张 VC、每个属性独立 16 字节 CSPRNG 盐；
- `H = SHA-256(base64url(salt) || base64url(name) || base64url(value))`；
- VP 的 `disclosures` 字段 + `vp_sd_v1` 签名覆盖 VC 原文、Disclosures、challenge、domain；
- 未披露属性对验证方不可见；同一 VC 跨出示可关联与跨验证方合谋是选择性披露的固有边界。

### 5.2 路径三：委托锚定授权

用户 A 签发 VC 后，可授权链主（chain owner）代提交锚定。`did-sdk` 只负责产生自包含的授权声明，
不访问链、不提交 extrinsic：

```rust
use did_sdk::{DelegationAuthorization, anchor_payload_hash};

// 1. 用户 A 签发 VC（可含选择性披露）
let (vc, disclosures) = sdk.issue_selective_vc(
    serde_json::json!({"type": "IDCardVC", "name": "Alice"}),
    &["name".into()],
)?;
sdk.store_vc_with_disclosures(vc.clone(), disclosures).await?;

// 2. 锚定载荷哈希：去掉 proof / anchor_id 的紧凑 JSON，BLAKE2b-256
let vc_hash = anchor_payload_hash(&vc)?;          // "blake2b:<hex>"

// 3. 对 DelegationAuthorization-v1 签名
let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs();
let authorization = sdk.sign_delegation_authorization(
    &vc_hash,
    "did:web:identity.example.com:chain-owner",   // 链主 did:web
    "5GrwvaEF5zXb26Fz9rcQpDWSZ",                  // 链主 SS58
    now,
).await?;

// 4. 紧凑 JSON 字节交给链主，作为 submit_delegated_anchor 的 authorization_signature
let bytes = authorization.to_bytes()?;

// 链主侧（或客户端自检）
let parsed = DelegationAuthorization::from_bytes(&bytes)?;
parsed.verify()?;
```

- 签名只覆盖 `DelegationAuthorization-v1` 输入（`vc_hash`、`delegate_did`、`delegate_operator`、
  `timestamp`），不覆盖 JSON 外壳；
- `signer_did` 是用户 A 的 active `did:key`，链主可离线验签；当前 POC 仅支持 `did:key`
  （`did:peer` 返回 `DidSdkError::Unsupported`）；
- 委托授权（`DelegationAuthorization`）与签发授权（`IssueAuthorizationSignature`）是两件事：
  前者授权“链主代提交锚定”，后者授权“发行方签发 VC”（`IssuedVc-v1`）。

VC 哈希函数的语义（均对 `serde_json::to_vec` 紧凑 JSON 计算 BLAKE2b-256）：

| 函数 | 去掉 `proof` | 去掉 `anchor_id` | 返回 |
|---|---|---|---|
| `vc_hash_without_proof` | 是 | 否 | 小写 hex |
| `vc_hash` | 否 | 否 | 小写 hex |
| `anchor_payload_hash` | 是 | 是 | `blake2b:<hex>` |

`anchor_payload_hash` 与 `chain-sdk` 的 `sd::payload_hash` 逐字节一致。

---

## 6. 配置

优先级：**显式 overrides > 环境变量 > 可选 TOML > 内置默认值**。
密码链：`DID_SDK_KEYVAULT_PASSWORD` → `password_file` → 自动生成（可关闭）→ 交互输入（可选）→ 报错。

```toml
[did_sdk]
mode = "mock"                 # mock / centralized
subject_kind = "client"       # client / server（构造工厂决定类型）
vc_storage_path = "./vc_store"
cache_ttl_secs = 600

[did_sdk.key_vault]           # 仅 Client
scheme = "file-keystore"      # file-keystore / memory-keystore
path = "./identity-keys"
password_env = "DID_SDK_KEYVAULT_PASSWORD"

[did_sdk.centralized]
endpoint = "http://127.0.0.1:8080"

# Server（由 chain-sdk / chain-owner-sdk 装配）
# [did_sdk]
# mode = "centralized"
# subject_kind = "server"
# participant_did = "did:web:issuer.example.com:mail"
# vc_storage_path = "./participant-vc-store"
#
# # 默认启用；生产可删除或改为 key_vault_scheme=none
# [did_sdk.key_vault]
# scheme = "file-keystore"
# path = "./participant-keys"
```

### 环境变量

| 变量 | 覆盖项 |
|---|---|
| `DID_SDK_HOME` | 根目录 |
| `DID_SDK_MODE` | 后端模式 |
| `DID_SDK_CONFIG_FILE` | TOML 路径 |
| `DID_SDK_VC_STORAGE_PATH` | VC 目录 |
| `DID_SDK_KEYVAULT_SCHEME` | file / memory |
| `DID_SDK_KEYVAULT_PATH` | 密钥目录 |
| `DID_SDK_KEYVAULT_PASSWORD` | 密码（最高优先） |
| `DID_SDK_KEYVAULT_PASSWORD_FILE` | 密码文件 |
| `DID_SDK_CENTRALIZED_ENDPOINT` | Centralized 端点 |
| `DID_SDK_CACHE_TTL_SECS` | TTL |
| `DID_SDK_VC_STORAGE_PASSWORD` | 无 KeyVault 时的 VC 加密密码（否则自动生成 `.vc_password`，0600） |

---

## 7. `UserRejected`

| 语言 | 观察方式 |
|---|---|
| Rust | `DidSdkError::UserRejected` |
| Python | `except did_sdk.UserRejectedError` |
| Node | `err.code === "UserRejected"` |

来源：`ServerRequestHandler` 拒绝、`MockBackend::with_auto_reject`、未来 `KeyVaultError::UserRejected`。

---

## 8. 安全与静态链接

- `KeyVault` 无导出私钥接口；`Keypair` 不实现 `Serialize` / `Clone` / `Debug`。
- 三类 namespace 物理隔离：`chain-account/`（sr25519）、`participant-did/`（ed25519）、`client-did/`（ed25519）；跨 namespace 签名返回 `NamespaceViolation`。
- `FileKeystore`：Argon2id + ChaCha20-Poly1305，按 namespace 子目录 + `index.json`，原子写。
- Client 签名前用户确认；Server 生产环境不持签名私钥，开发/测试/试运行可配置本地 `FileKeystore`。
- **不承担链上查询**：无 `get_anchor`、无 `Chain` 后端、无 `subxt`；锚定核对由验证方 `chain-sdk` 完成。
- 链访问只读；不注入链账户私钥。
- VC 文件静态加密：`DVCS` 密文 + ChaCha20-Poly1305；默认复用 KeyVault 密码，
  Server 默认 FileKeystore，无 KeyVault 时回退 `DID_SDK_VC_STORAGE_PASSWORD` / 自动 `.vc_password`（0600）。
- HTTP 仅 rustls，不引入 OpenSSL/native-tls。

| 目标 | Rust 核心 | Python wheel | Node addon |
|---|---|---|---|
| Linux musl x64/arm64 | **完全静态（CI `file` 断言）** | musllinux | musl `.node` |
| Linux gnu | — | manylinux | gnu `.node` |
| macOS arm64 | 原生 | macosx | macOS `.node` |
| Windows x64 | 原生 | win_amd64 | Windows `.node` |

---

## 9. 开发与测试

```bash
export RUSTUP_HOME="$PWD/.rustup"       # 仅本沙箱
export RUSTUP_TOOLCHAIN=1.88.0
export CARGO_HOME="$PWD/.cargo-home"

cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --exclude did-sdk-python --exclude did-sdk-node
# 当前：did-sdk 68 + keyvault-core 28（cargo test --locked --all-features）

# 三套产物
bash scripts/build-rust-musl.sh
bash scripts/build-python.sh
bash scripts/build-node.sh
bash scripts/cross-lang-vectors.sh
```

---

## 10. 兼容性说明

### 10.1 v0.2.1（相对 v0.2.0）

**完全增量、向后兼容**：

- 新增 `DelegationAuthorization`、`DidSdk<Client>::sign_delegation_authorization`；
- 新增 `anchor_payload_hash`；`vc_hash` / `vc_hash_without_proof` 从 crate 内部改为公开并从根导出；
- 新增 `DelegationAuthorization::verify`；
- `IssueAuthorizationSignature` / `IssuedVc-v1` 行为、`_sd` / Disclosures / VP 格式、
  错误变体、`DidRecord.method` 必填语义均不变；
- `did-sdk` 与 `keyvault-core` 同为 `0.2.1`，`chain-sdk v0.1.1` 可直接把依赖从 `v0.2.0` 升到 `v0.2.1`。

### 10.2 v0.2.0（相对旧版）

本次按更新版规格做了**破坏性重构**：

1. `did-sdk` 不再是 `dyn DidSdk` trait，而是 `DidSdk<Client>` / `DidSdk<Server>` 类型；
2. `DidRecord` 字段改为 `method/doc_hash/owner/block_number`；
3. `VerifyResult` 改为 `verified/integrity/address/reason`；
4. `IssueAuthorizationSignature` 改为裸签名字节；
5. VC proof 改为 `Proof { type_, created, verificationMethod, jws }`；
6. `keyvault-core` `KeyId` 带 namespace 前缀，`FileKeystore` 文件格式升级到 v2（`.enc`），旧 v1 keystore 不兼容，需要重新生成密钥（POC）。

---

## 11. 许可证

Apache-2.0，见 [`LICENSE`](LICENSE)。
