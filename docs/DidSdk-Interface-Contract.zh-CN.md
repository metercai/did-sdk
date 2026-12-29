# DidSdk 接口契约

[English](DidSdk-Interface-Contract.md) · **简体中文**

`did-sdk` 0.8.0 (v8) · 规范性 · 2026-12-28 · did-sdk 核心接口契约（包含第一阶段 Person 核心修订）。另见：[身份备份与 Host 迁移契约](DidSdk-Identity-Backup-Host-Migration-Contract.zh-CN.md)。

`did-sdk` 是用于 DID、VC wallet、选择性披露和宿主提供 Anchor 证据验证的客户端信任引擎。它是库，不是服务器、链节点、网络守护进程或注册表客户端。

## 1. 范围与信任边界

`did-sdk` 拥有密码学与数据模型层：

- 本地 `did:key` / `did:peer` 句柄、签名、验证和 `DidSdk` wallet；
- W3C VC 签发、持有、VP 构造与验证，包括选择性披露；
- Host 执行身份：HostID 与 HostKey、HostKeyBinding、HostExecutionProof、HostRef、HostState、
  HostSeed、Host 信任根、HostIdentityAnchor 与 Host 当前性验证；
- HostKeyAgreement 和加密 HostLicense 交付信封；
- 用于宿主提供 Anchor 证据的 `AnchorVerifier`、凭证 profile 定义和凭证哈希；
- 第一阶段 Person 核心：稳定 `PersonId` / Person authority、`PersonIdentityCredential`、
  Provider 验证/选择输入与策略、`PersonHostBinding` 和 `PersonServiceRelationshipVC`；
- `KeyVault` 与凭证存储边界。

宿主通过本契约定义的扩展点提供密钥保管、凭证存储、非原生 DID 解析、凭证状态解析和用户确认。
权限、角色和注册表策略、chain-owner 当前性、Anchor 获取、DNS 查询和网络访问从不由 did-sdk
提供。成功的验证 helper 本身不授权 Principal；调用方执行本契约交给它们的权限、生命周期和当前性检查。

基础库没有链、网络或远程 DID 访问。非原生 DID 只通过注入的 `DidResolver` 解析；没有函数会
获取 Anchor、解析 `did:web` 或通过网络检查吊销。

当前 HostLicense v2（`credential.host-license/v2`，grant 为
`credential.host-license-grant/v2`）属于 chain-sdk。did-sdk 只拥有接收方一侧的
HostKeyAgreement 绑定和 `host.license-delivery/v1` 信封；当前契约中不存在 HostLicense v1、
HostLicenseIssuerBinding 及其 grant helper。

## 2. 规范模型

### 2.1 HostID、HostKey 与 HostKeyBinding

HostID 是 Host 唯一固定 HostKey 的 Ed25519 `did:key`。HostID 也称为 HostDID，是 `did:key`
形式的 HostKey 公钥。每个 Host 恰好有一个 HostKey 和一个自签 HostKeyBinding；不存在
generation、rotation、前序绑定链或 HostIdentityAnchor 更新。替换 HostKey 会产生新的 HostID；
不存在连续性证明。

HostSeed 是 32 字节 CSPRNG，只在显式 Host 初始化时生成，存储在 KeyVault 的 `HostRoot`
secret `host-root/seed`，且只由 Host 主运行时持有。它永远不会发送给子进程。唯一的 HostKeySeed
从 HostSeed 派生，HostID 是其 Ed25519 公钥的 `did:key`：

```text
HostFingerprint = SHA-256("AimailHostHardware-v1" || 0x00 || provider_id || 0x00 || value)
HostRootHash    = SHA-256("AimailHostRoot-v1" || 0x00 || canonical_host_home || 0x00 || HostFingerprint)
HostKeySeed     = HKDF-SHA-256(ikm = HostSeed, salt = HostRootHash, info = "AimailHostKey-v1")
HostID          = did:key(Ed25519 public key of HostKeySeed)
```

`host_fingerprint_provider` 记录选中的 `HostFingerprintProvider`。容器 Host 使用其持久化的
`host_instance_id` 加上 host-hardware fingerprint；缺失或畸形状态失败关闭。HostRootHash 是
本地派生材料，永远不会放入公共凭证。

`HostKeyBinding` 的 profile 是 `host.key-binding/v2`，字段为 `profile`、`host_id`、`issued_at`、
可选 `valid_from`/`valid_until`、`host_root_scheme`（必须为 1）、`host_fingerprint_provider`
和 `signature`。其签名输入为：

```text
HostKeyBinding-v2
{profile}
{host_id}
{issued_at}
{valid_from | -}
{valid_until | -}
{host_root_scheme}
{host_fingerprint_provider}
```

缺失的可选字段写作 `-`；末尾没有换行。`binding_hash()` 是 `blake2b:` 加该签名输入
BLAKE2b-256 的小写十六进制。`verify_self()` 检查 profile 与签名；`is_valid_at(now)` 检查
可选有效期窗口。

`HostExecutionProof` 的 profile 是 `host.execution-proof/v2`，字段为 `profile`、`purpose`、
`payload_hash`、`host_id`、`host_key_binding_hash`、`issued_at`、`nonce` 和 `signature`。
`payload_hash` 是 `blake2b:` 加精确 payload 的 BLAKE2b-256 小写十六进制；`nonce` 是 32 字节
随机数，编码为 64 个小写十六进制字符。其签名输入为：

```text
HostExecutionProof-v2
{profile}
{purpose}
{payload_hash}
{host_id}
{host_key_binding_hash}
{issued_at}
{nonce}
```

签名由 HostID 密钥完成。`verify_payload(payload)` 检查 payload 哈希与签名；
`verify(payload, binding)` 额外检查唯一 HostKeyBinding。`HostExecutionProof::host_ref()` 返回
紧凑引用。

`HostRef` 恰为 `{host_id, host_key_binding_hash}`。它没有 `host_did`、generation 或其他字段。
Host 证明和 Host 绑定的 claims 直接比较这个值。

### 2.2 HostState、HostSeed 与 Host 信任根

Host 从一个规范 Host home 和为其 `StoreScope::for_host_home(host_home)` 打开的 `DidStore`
运行。HostState 是 `host-state/current` 文档，schema 为 `did-ddk/host-state/v2`，字段为
`schema`、`host_id`、`host_root_scheme`、一个 `host_key_binding` 和可选的 `host_instance_id`。
不存在 HostKeyBinding 链。HostSeed 是单独的 `HostRoot` secret `host-root/seed`；它从不在
HostState 中。

`HostStateIdentity` 是只读摘要 `{host_id, host_home, host_key_binding_hash}`。
`host_initialized`、`host_trust_roots` 和 `host_current_identity` 是只读 helper：

- 只在不存在 state 时，`HostRuntime::initialize_main_with_store(host_home, store)` 才生成
  HostSeed 和 HostKey；第二次初始化失败关闭。
- `initialize_main_with_store_and_trust_roots(host_home, store, source)` 选择
  `TrustRootSource::File(path)` 或 `TrustRootSource::Compiled` 进行首次配置。显式 file 排他
  使用，任何失败都不回退到编译期 bundle。
- `HostRuntime::open_main_with_store(host_home, store)` 从不创建或修复 Host。

上述默认 store 入口在 macOS、Linux 和 Windows 上继续使用平台内置的
`default_provider_chain()`（容器中为 container hardware provider）；该默认路径行为不变。
需要自行注入 Host fingerprint provider 的平台（例如 Android）使用以下始终编译的生产入口：

```text
HostRuntime::initialize_main_with_app_providers(host_home, providers, store)
HostRuntime::initialize_main_with_app_providers_and_trust_roots(host_home, providers, store, source)
HostRuntime::open_main_with_app_providers(host_home, providers, store)
```

其中 `providers: Vec<Arc<dyn HostFingerprintProvider>>`。provider 只在首次 bootstrap 时按提供顺序
尝试；选中的 provider id 与 fingerprint 记入 HostKeyBinding，之后的 open 必须提供该已记录
provider（不会回退到平台默认或其他 provider）。空列表、全部 provider 失败或缺少已记录 provider
都会以 `HostFingerprintUnavailable` 失败关闭。这些 App 注入入口不查询
`default_provider_chain()`，不要求 `test-host-provider` feature；`_and_trust_roots` 形式保持显式
`TrustRootSource::File` / `TrustRootSource::Compiled` 首次配置语义。`test-host-provider` 的
provider 入口只是测试/开发别名，不供生产 App 使用。

Host 签名的 `host-trust-roots/current` 文档（`did-ddk/host-trust-roots/v2`）具有字段
`host_id`、`root_dids` 和 `signature`。HostID 密钥对 `HostTrustRoots-v2\n{host_id}` 签名，之后
每个排序后的 root DID 以一行 `\n{root_did}` 追加。该文档是 `AnchorProofRoots` 的唯一来源；
不存在标量信任根设置、source selector 或 threshold。空、缺失、畸形或不受信任的根失败关闭。
首次配置后只读取 store 文档；只有 Host 主运行时能调用 `HostRuntime::replace_trust_roots`，
原子替换整个集合。子运行时没有 store 访问权限，也无法更改信任根。

### 2.3 HostIdentityAnchor 与 Host 当前性

`HostIdentityAnchor` 的 profile 是 `host.identity-anchor/v2`，由 `{claim, host_proof}` 构成。
claim 有 `profile`、`host_key_binding` 和 `initial_authority_host_bindings`；Host proof 的
purpose 是 `host.identity-anchor`。签名的 claim 输入为：

```text
HostIdentityAnchorClaim-v2
{profile}
{host_id}
{host_key_binding_hash}
{initial_authority_host_binding_count}
（每个 initial PrincipalHostBinding 的 signing_input 前各有一个换行）
```

Anchor 仅限初始。claim 必须携带至少一个初始权限 `PrincipalHostBinding`；每个都必须命名同一个
HostID，固定当前 HostKeyBinding hash，并具有与该绑定匹配的 Host acceptance proof。
`verify_initial(verifier)` 检查 Host proof 和所有初始权限绑定。chain-owner 会拒绝同一个 HostID
的第二个初始 Anchor。不存在 `previous_anchor_id`、`verify_update` 或
`sign_host_identity_anchor_update`。

`HostIdentityStatus` 的 profile 是 `host.identity-status/v2`，字段为 `profile`、`host_id`、
`host_key_binding_hash`、`current_anchor_id`、`status`（`active`、`retired`、`revoked`、
`expired`）、`issued_at` 和可选的 `valid_until`。chain-owner signer 以
`HostIdentityStatus-v1\n{nonce}\n{attested_at}\n{status_json}` 签署精确 status JSON。signer 必须
位于 `AnchorProofRoots`（any-of）中；nonce、HostID、status 和有效期都会被检查。
`verify_current_active_host_identity` 要求 active 且未过期。验证 helper 列在 §3.2。不存在
generation pin，也不存在 generation rollback state。

### 2.4 HostKeyAgreement 与 HostLicense 交付

`HostKeyAgreementBinding` 的 profile 是 `host.key-agreement/v1`，字段为 `profile`、`host_id`、
`host_key_binding_hash`、`key_agreement_public_key`（32 字节）、`issued_at`、可选的
`valid_until` 和 `signature`。它由 HostID 密钥签名。其签名域是
`HostKeyAgreementBinding-v1`。

协商 secret 是由 HostKeySeed 经
`HKDF-SHA-256(HostKeySeed, info = "did-ddk/address-key-agreement/v1")` 导出的 32 字节 X25519
secret。它是 HostKey seed 的直接 HKDF 子密钥，不是 Ed25519→X25519 转换。
`host_key_agreement_secret`、`host_key_agreement_public` 和
`sign_host_key_agreement_binding` 暴露派生与发布；
`HostContext::host_key_agreement_binding()` 为当前 HostRef 发布绑定。

`HostLicenseDeliveryEnvelope` 的 profile 是 `host.license-delivery/v1`，字段为 `profile`、
`recipient_host_id`、`recipient_host_key_binding_hash`、`recipient_key_agreement_public_key`、
`ephemeral_public_key`、`nonce` 和 `ciphertext`。`seal_host_license_delivery` 检查
HostKeyAgreement 绑定及其有效期，生成 ephemeral X25519 密钥，用 HKDF-SHA-256（info 为
`did-ddk/host-license-delivery/v1`）从 ECDH shared secret 派生 ChaCha20-Poly1305 密钥，并用随机
96-bit nonce 加密。其 AAD 在 `HostLicenseDelivery-v1` 域下绑定 `profile`、`recipient_host_id`、
`recipient_host_key_binding_hash`、`recipient_key_agreement_public_key`、`ephemeral_public_key`
和 `nonce`。`open_host_license_delivery` 与 `HostContext::open_host_license_delivery` 先检查
recipient、agreement key 和 binding hash 再解密；任何不匹配或认证失败都是 `InvalidArgument`。

### 2.5 Credential、Anchor、Proof 与哈希

`VerifiableCredential` 是 W3C 凭证形态，包含自定义 `credentialSubject`、可选的 `proof`、可选的
标准 `credentialStatus`、可选顶层 `anchor_id` 链接和可选顶层 `host_proof`。`host_proof` 是
host-grounded W3C profile 的独立 HostExecutionProof；它不在 issuer 签名的 body 中。
`AnchorRecord` 是 public minimal Credential，包含生命周期字段和可选 host-grounded 证据
`profile`、`issuer_host`（HostRef）、`issuer_host_proof`（HostExecutionProof）和
`subject_host`（HostID）。AnchorRecord 上的 `AnchorProof` 是 Proof，不是另一个 Credential。

**Credential 分类（规范性）。** `CredentialKind` 只有两个穷尽变体：`Anchor`（在 Anchor
authority 注册的公开事实）和 `Vc`（可验证的、面向 holder 或 subject 的凭证）。`Vc` 同时包含
W3C Verifiable Credential（`CredentialFormat::W3cVc`）和非 W3C/原生的 Provider credential
（`CredentialFormat::ProviderVc`）；单独的 `CredentialKind::Vc` 不代表 W3C wire 形态。要区分二者，
使用 `CredentialFormat` / `CredentialProfile.format`，或辅助方法
`CredentialFormat::is_w3c_vc()` / `is_non_w3c_vc()` 与 `CredentialProfile::is_w3c_vc()` /
`is_non_w3c_vc()`。不存在为 proof 或 reference 设置的第三种 `CredentialKind`：
`HostExecutionProof` 是 purpose-bound proof，`AnchorProof` 是 attestation proof，`HostRef`
是 reference，均不是 credential。§3.4 表中的 “Kind” 列是语义 `CredentialProfileKind`，不是
`CredentialKind`。

`AnchorType` 为 `EmailBinding`、`DomainControl`、`IssuedVc` 或 `HostIdentityAnchor`。
`AnchorType::profile_class()` 对 EmailBinding、DomainControl 和 HostIdentityAnchor 返回
`Core`，对 IssuedVc 返回 `Extension`。`AnchorProfileClass::Removed` 为保留项；已移除的 type
不再可解码。未知 kind 失败关闭。

哈希使用紧凑 `serde_json::to_vec` 字节和 BLAKE2b-256：

- `vc_hash` 对完整 VC 哈希（proof、`credentialStatus`、`anchor_id`、`host_proof`）；
- `vc_hash_without_proof` 去掉 `proof` 和 `host_proof`，保留 `anchor_id`；它是
  `IssuedVc-v1` 和 issuer-proof 哈希；
- `anchor_payload_hash` 去掉 `proof`、`host_proof` 和 `anchor_id`，返回
  `blake2b:<lowercase hex>`。

`vc_signing_input` 为 `IssuedVc-v1\n{issuer_did}\n{subject_did}\n{vc_type}\n{vc_hash_without_proof}`。
`vp_v1` 为 `VP-v1\n{holder}\n{challenge}\n{domain}`，之后每个出示 VC 追加一行
`\n{vc_hash}`。`vp_sd_v1` 相同，但在 VC hash 前增加一行 `{disclosures_hash}`。
`DelegationAuthorization-v1` 签署其 `vc_hash`、delegate DID、operator 和 timestamp；签发授权
使用 `IssuedVc-v1`。

选择性披露使用 v2 salted-hash 输入：

```text
SHA-256("did-sdk/sd/v2\0" ||
        u32be(salt_len) || salt(16 raw bytes) ||
        u32be(name_len) || UTF-8(name) ||
        type_tag || u32be(value_len) || value_bytes)
```

盐是 16 字节 CSPRNG，存储为规范无填充 base64url。类型 tag 为 0 null、1 false、2 true、3
number、4 string、5 array、6 object。字符串使用原始 UTF-8，数字使用 `serde_json` JSON，数组/对象
使用对象 key 排序的紧凑规范 JSON（数组保持顺序）。`_sd` 存储摘要的 base64url；`_sd_alg` 必须为
`sha-256-v2`；其他值失败关闭。用于 `disclosures_hash`（SHA-256 hex）的 disclosure 数组是规范
JSON。

### 2.6 Person 身份、Provider 策略与 PersonHostBinding

`did_sdk::person` 是第一阶段 Person 核心。`PersonId::generate()` 从 16 字节 CSPRNG 生成随机
`person:<32 位小写 hex>` 标识符；App 持久化它，并在更换 Host、Address 或 Provider 时复用。该 id
不透明，从不按 Provider 编号、证件号或 Address/Host 派生，也不引入新的密码学原语。`Person` 为
`{person_id, person_authority}`；`person_authority` 是 Ed25519 `did:key`，必须与 HostID 不同。
更换 HostKey 或 Person authority key 不创建新的 Person id。

`PersonIdentityCredential` 是 W3C VC profile `credential.person-identity/v1`，credential type 为
`PersonIdentityCredential`。其 `credentialSubject` 有 `profile`，以及必需的 `person_id`、
`person_authority`（did:key）、`host_id`、`assurance` 和可选 `display_name`；允许额外 Provider
属性。issuer 是实名 Provider，且必须不同于 `person_authority` 和 `host_id`（App 不得自签）。VC
必须有顶层 `anchor_id`，指向既有 `IssuedVc` anchor 并使用既有 `anchor_payload_hash` 绑定；不新增
AnchorType 或 AnchorSubject。`DidSdk::issue_person_identity_credential` 要求宿主提供
`CredentialAnchorProvider`，走标准 `issue_service_vc(..., anchor: Some(...))` 确认/anchor/签名
顺序。typed wrapper 保留额外 subject claims。同一 Person/Host 可有多张凭证，各自独立验证。为
备份/迁移扩展，`credentialSubject` 可包含 Provider 签发的可选 `recovery_authority`（与 Person
authority 和 HostID 不同的 Ed25519 did:key），它绑定可备份的 recovery authority，只能用于
`PersonHostMigrationGrant` 和独立 Person Backup Service 的授权。缺少该 claim 的凭证不能走
旧机丢失恢复路径，但不影响旧机在线路径。详见[身份备份与 Host 迁移契约](DidSdk-Identity-Backup-Host-Migration-Contract.zh-CN.md)。

`PersonIdentityProvider` 是 App 侧 Provider 接口，只提供元数据（`provider_id`、`issuer_did`、
`assurance`）。具体 Provider（包括 `assurance = "phase1-simple"` 的第一阶段 Simple Provider）
位于 did-sdk 之外，did-sdk 从不用 Provider key 签名。`PersonProviderIdentity` 是调用方解析出的
Provider 验证/选择输入 `{provider_id, issuer_did, assurance}`。`PersonProviderPolicy` 是独立的
Service 策略 `{accepted_provider_ids, minimum_assurance}`；`evaluate(provider)` 与
`evaluate_provider(provider_id, assurance)`、`accepts(&dyn PersonIdentityProvider)` 要求
provider id 被接受且 assurance 不低于最低值。第一阶段 assurance 量表中只有
`phase1-simple`（rank 1）；其他标签没有 rank 并失败关闭。Provider Registry 查询和 Provider
角色当前性从不由 did-sdk 执行。

typed `PersonIdentityCredential` 验证（`try_from_credential` 与 serde）检查精确 profile、
credential type、claim 形状、必需 `anchor_id`、非自签以及 authority/HostID 不相等。
`DidSdk::verify_person_identity_chain` 是组合式失败关闭检查：输入 typed credential、经 proof 验证
的 `VerifiedAnchor`、解析出的 `PersonProviderIdentity`、`PersonProviderPolicy`、
`PersonHostBinding`、可选期望 HostRef 和 `now`。它检查 VC proof/日期、`IssuedVc` claim key、
`verify_vc_anchor_binding`、`now` 的 anchor 当前性、Provider 策略、credential/Provider 的 issuer
与 assurance 相等，然后验证完整 PersonHostBinding 及其与 credential 的
`person_id`/`person_authority`/`host_id` 相等。调用方必须在 `AnchorVerifier` 注册
`IssuedVcClaimVerifier`，并用该 credential 的 `AnchorClaimContext::IssuedVc` 验证得到
`VerifiedAnchor`。Host key 当前性（HostIdentityAnchor 或状态）、Provider Registry 当前性和全局
唯一性仍是调用方检查。

`PersonHostBinding` 复用完全相同的 `host.principal-binding/v2` wire 结构与
`HostPrincipalBinding-v2` 签名输入，`subject_kind = "person"`：`issuer` 是 Person authority
did:key，`subject_id` 是 Person id，`host_id` 是当前 HostID，`role`/`scope`/`workspace` 缺省；
`initial_host_key_binding_hash` 固定 HostKeyBinding；`issuer_host` 是 App Host 的 HostRef；
`authority_proof` 由 Person authority key 签；`issuer_host_proof` 与 `host_acceptance` 都由 App
HostKey 签，沿用 `did:key-ed25519-v1`、HostExecutionProof v2 及既有
`host.principal-binding.issue`/`host.principal-binding.accept` purpose。
`person_host_binding_claims` 是 offer，`accept_person_host_binding` 是 Host 接受，
`issue_person_host_binding` / `issue_person_host_binding_from_claims` 完成签发，
`verify_claims`/`verify_active`/`verify_matches_claims` 验证。wrapper 还要求 `issuer_host` 指向同一
Host 与 HostKeyBinding pin。它是 did-sdk/App 作用域的：没有任何 did-sdk API 把它写入 chain-owner
host_bindings 或 HostIdentityAnchor，AddressHostBinding 或 HostLicense 也不能替代它。did-sdk 没有
Person 注册表；`verify_person_host_binding_set` 在调用方给出的完整候选集合上强制每个 Person 和
每个 Host 至多一条 active binding（inactive binding 不算冲突）。

`PersonServiceRelationshipVc` 是 W3C VC profile `credential.person-service-relationship/v1`，
credential type 为 `PersonServiceRelationshipVC`。issuer 是当前 active ServiceID，且必须等于
`claims.service_id`。subject claims 为 `service_id`、`person_id`、`relationship`、`scope`
（`person` 或 `address`）、`request_id`、`confirmation_hash`、`host_id`、`confirmed_at`、
`valid_until`，以及可选 `address`（所选 Address 引用/摘要，person scope 禁止）。顶层
`anchor_id` 指向既有 `IssuedVc` anchor，绝不使用关系专用 AnchorType 或
`credentialStatus.anchorId`。`DidSdk::issue_person_service_relationship_vc` 要求
`CredentialAnchorProvider` 并走标准 anchored service VC 路径。
`DidSdk::verify_person_service_relationship` 检查 VC proof/日期、`IssuedVc` claim key、anchor/VC
绑定、anchor 当前性和 `now` 的 claim 有效期。Service 角色与 Service HostBinding 当前性、请求一次
性及 `request_id` 幂等是 Service 职责；did-sdk 不做去重。

Anchor 补偿：`CredentialAnchorProvider::revoke_anchor(intent, anchor_id)` 是补偿钩子（默认以
`Unsupported` 失败关闭）。`create_anchor` 成功后若 issuer 签名或后续步骤失败，`issue_service_vc`
调用它且绝不返回成功；补偿成功则返回原始错误，否则 `DidSdkError::AnchorCompensationFailed`。
typed Person wrapper 在签发后 typed 验证失败时同样补偿。产生 anchor 的 Provider 必须实现补偿。

## 3. 按用途划分的公共契约

### 3.1 DidSdk：DID、凭证、出示与验证

`DidSdk` 是用于本地 DID 和密钥、内容寻址 VC 钱包、选择性披露、VP 构造和 VC/VP 验证的单一
运行时。它建立在宿主 `KeyVault`、`CredentialStore`、可选 `DidResolver`、可选凭证状态解析器和
已安装的 `RequestHandler` 之上。

本地 DID 方法：

- `generate_did_key`、`generate_did_key_with_label`、`generate_did_peer`、`attach_did_key`、
  `set_active_did`、`list_local_dids`、`create_did`、`resolve_did`、`resolve_did_key`、
  `resolve_did_peer`、`register_did_document`、`sign_with_did_key`、`sign_with_did`、
  `verify_with_did`。
- 本地 DID 使用 `ClientDid` namespace 和 Ed25519。`attach_did_key` 要求提供的 key 编码出提供的
  DID，并且显式；DID/key 不匹配的签名会被拒绝。
- `did:key`、`did:peer:0` 和 `did:peer:2`，是本地的。`did:peer` 编码是 POC 简化格式，不宣称
  DID Peer 标准兼容。`did:peer:1` 是 BLAKE2b-256 generator-hash 形式，其规范单 key 文档保留在
  DidStore 中，重启后必须用 `register_did_document` 恢复。
- 非原生方法只通过 `DidResolver::resolve_did` 解析；`Ok(None)` 表示该方法未被处理，未处理的
  方法是 `UnsupportedDidMethod`。

VC 与 VP 方法：`issue_self_asserted_vc`、`issue_selective_vc`、`issue_service_vc`、
`issue_email_binding_vc`、`store_vc`、`store_vc_with_disclosures`、`get_vc`、
`get_vc_with_disclosures`、`list_vcs`、`remove_vc`、`list_disclosable_attributes`、`build_vp`、
`build_vp_selective`、`verify_vc`、`verify_vp`、`sign_issue_authorization` 和
`sign_delegation_authorization`。VC 存储 key 是 `vc_hash`（64 个小写十六进制）；旧
`anchor_id` key 查找不存在。存储 disclosures 会验证每个 disclosure 对 `_sd` 的匹配，拒绝重复、
未匹配或与明文重叠的名称，并把 VC 与 disclosures 放在同一个 `CredentialStore` bundle 中。每个
`issue_*` 入口都在签名前经过 issuer 侧、带版本的 VC 签发策略门（§3.6）；该门独立于且绝不替代
proof、签名、anchor 或 status 检查。

`issue_service_vc` 使用宿主 `CredentialIssuer` 和可选 `CredentialAnchorProvider`：在调用
`create_anchor` 之前，通过 `on_vc_issue` 确认（包括 `anchor_intent` 和
`anchor_payload_hash`）；`anchor_id` 只在之后写入。因此，被拒绝或缺失的 handler 不会创建
anchor。`create_anchor` 之后若签名或签发后步骤失败，会调用
`CredentialAnchorProvider::revoke_anchor`；补偿失败报告为 `AnchorCompensationFailed` 且绝不
返回成功。`issue_email_binding_vc` 需要 live issuer `HostContext`，并在之后附加 Host 证据。
`CredentialStatusResolver` 只由显式 `check_credential_status` 调用，从不由 `verify_vc` 调用；
`credentialStatus` 被保留并签名，但不是 VC 存在性的证明。

#### 请求处理器

```rust
pub trait RequestHandler: Send + Sync {
    async fn on_challenge(&self, &SignatureRequest<'_>) -> Result<SignatureResponse, DidSdkError>;
    async fn on_vp_request(&self, &VpRequest<'_>) -> Result<VpResponse, DidSdkError>;
    async fn on_authorization_request(&self, &AuthorizationRequest<'_>) -> Result<AuthorizationResponse, DidSdkError>;
    async fn on_vc_issue(&self, &VcIssueRequest<'_>) -> Result<AuthorizationResponse, DidSdkError>;
}
```

请求数据：`SignatureRequest` 携带 `signer_did`、`purpose`、不可信的 `payload_summary`、
`message_digest`、`message_len` 和 `requestor`；`VpRequest` 携带 `holder`、`challenge`、
`domain`、`credential_types`、完整 `credentials` 和 `disclosures`；`AuthorizationRequest` 携带
`fields`、`purpose`、`requestor` 和实际签名的 `values`；`VcIssueRequest` 携带 `issuer`、
`credential_types`、`credential_subject`、原始 `claims`、`disclosures`、`credential_status`、
`anchor_intent` 和 `anchor_payload_hash`（没有 `anchor_id`）。`message_digest` 是精确消息字节的
小写 BLAKE2b-256 摘要，这些字节不会提供给回调。四个回调都是必需的。

没有 handler 表示 `ConfirmationUnavailable`；显式有效拒绝表示 `UserRejected`；回调错误或畸形
响应不是拒绝（Node 报告 `SigningFailed`，Python 抛出基础 `DidSdkError`）。`AutoConfirmHandler`
是显式策略，必须由宿主安装；默认不安装任何 handler。

#### 选择性披露

`issue_selective_vc` 从 `credentialSubject` 移除指定 claims 并返回为
`Disclosure { salt, name, value }`。`build_vp_selective` 和 `verify_vp` 共享同一披露分组规则：
每个 disclosure 必须且只能匹配一个出示 VC，该 VC 内重复的名称是 `DisclosureDuplicate`，匹配多个
VC 的哈希是 `DisclosureAmbiguous`，不匹配任何 VC 的哈希是 `DisclosureHashMismatch`，并且该 VC
顶层 subject 中以明文出现的同名名称是 `InvalidArgument`。builder 在确认前运行该检查。只包含
选中的 disclosures。`_sd`/`_sd_alg` 结构错误是结构性 `DidSdkError`；不支持或缺失的 `_sd_alg`
是 `SdAlgUnsupported`。

### 3.2 HostRuntime、HostContext 与 Host API

Host 身份位于 `did_sdk::host`，独立于 `DidSdk`。构造与只读 helper 为：

```text
HostRuntime::initialize_main_with_store(host_home, &store)
HostRuntime::initialize_main_with_store_and_trust_roots(host_home, &store, source)
HostRuntime::open_main_with_store(host_home, &store)
HostRuntime::initialize_main_with_app_providers(host_home, providers, &store)
HostRuntime::initialize_main_with_app_providers_and_trust_roots(host_home, providers, &store, source)
HostRuntime::open_main_with_app_providers(host_home, providers, &store)
host_initialized(host_home, &store)
host_trust_roots(host_home, &store)
host_current_identity(host_home, &store)
```

（`providers: Vec<Arc<dyn HostFingerprintProvider>>`。）`initialize_main_with_store` 与
`open_main_with_store` 保持平台默认 provider chain；App 注入形式只使用提供的 provider，空列表
失败关闭。见 §2.2。

`HostRuntime` 暴露 `host_id`、`host_home`、`is_main`、`current_host_key_binding`、
`current_binding_hash`、`context`、`trust_roots().await`、`replace_trust_roots(roots).await`、
`host_key_agreement_binding`、`open_host_license_delivery`、`issue_child_session` 和
`from_child_session`。`HostContext` 只能从 `HostRuntime::context()` 获得，暴露 `host_id`、
`host_home`、`is_main`、`current_host_key_binding`、`host_ref`、`trust_roots`、
`host_key_agreement_binding`、`open_host_license_delivery`、`sign_current`、`sign_execution` 和
`sign_initial_host_identity_anchor`。它不暴露 HostSeed 或 HostState 变更，也没有 rotate 操作。
子 runtime 的 context 使用继承的 HostKey 签名，且 `is_main() == false`；`trust_roots()` 和信任根
替换要求 Host 主运行时。子 session 携带 HostKey 签名 seed，从不携带 HostSeed。

Host API 还暴露 `HostKeyBinding::verify_self`、`binding_hash`、`is_valid_at`；
`HostExecutionProof::verify`、`verify_payload`、`host_ref`；`HostRef::from_binding`、`from_proof`、
`matches_binding`、`matches_proof`；`HostIdentityAnchor::verify_host_proof`、`verify_initial` 以及
`HostIdentityAnchorClaim::signing_input` / `claim_hash`；Host 当前性验证
（`verify_host_identity_status_proof`、`verify_current_active_host_identity`、
`verify_host_execution_against_status`、`verify_current_host_execution`）；以及 §2.4 中命名的
HostKeyAgreement 函数。`HostChildSession::to_bytes` / `from_bytes` 显式携带该敏感 payload。

Python 与 Node 绑定暴露 DidSdk surface、HostRuntime 生命周期和身份访问器（尤其是 `host_id`、
`host_ref`、`sign_current`、`sign_execution`、信任根访问、子 session 和 HostRuntime 侧的
PrincipalHostBinding、ServiceIdentityBinding v2 与 AuthorityDelegation v2 签发）以及初始
HostIdentityAnchor 签名。HostKeyAgreement 绑定发布、HostLicense 交付加密/解密、HostContext
agreement/delivery 方法、`AnchorVerifier`、宿主 `KeyVault` / `DidResolver` / `CredentialStore`
注入、`issue_service_vc`、宿主 issuer/status-resolver 注入和凭证状态解析是 **Rust-only**。Node
的 package 入口点是 `wrapper.js`；直接加载 native 入口会绕过 handler/error 规范化。

### 3.3 AnchorVerifier 与 AnchorProof 信任根

`AnchorProofRoots` 是已验证 Ed25519 `did:key` AnchorProof signer root 的 any-of 集合，没有
source id，也没有 threshold。它只由 Host 签名的 `host-trust-roots` 文档（`§2.2`）产生。空或
不受信任的根失败关闭。`AnchorProof` 携带 `version`、`nonce`、`attested_at`、`signer` 和
`signature`；proof 在 `AnchorProof-v1\n{nonce}\n{attested_at}\n{anchor_json}` 下针对精确的
`anchor_json`。签名的 JSON 永不重新序列化。

`AnchorVerifier::new(roots)` 验证 `AnchorEvidence`（带 `Expectation { anchor_id, nonce }` 与
`AnchorClaimContext`），固定顺序为 **proof → lifecycle → claim**。未知 proof 版本、未知 claim key
和已移除的 AnchorType wire kind 失败关闭。默认 claim registry 接受 EmailBinding anchor v2、
DomainControl v1 和 HostIdentityAnchor v2；`IssuedVc` 只在显式注册 `IssuedVcClaimVerifier` 后
接受。claim 失败是 `AnchorClaimError`，proof 失败是 `AnchorProofError`；
`AnchorVerificationError` 覆盖生命周期和 VC 绑定。`verify_anchor_active` 拒绝 revoked anchor
以及非零 `valid_until <= now`；`verify_vc_anchor_binding` 要求 `IssuedVc` anchor、相同
`anchor_id` 和 issuer，以及匹配的重算 `anchor_payload_hash`。

Claim context 有 `EmailBinding`（did、email、key_agreement_public_key）、`DomainControl`
（domain、txt_records）、`IssuedVc`（vc）和 `HostIdentityAnchor`。EmailBinding anchor v2 的
preimage 是 `EmailBinding-v2\n{did}\n{email}\n{issuer_did}\n{keyAgreementPublicKey}\n`；其
`public_payload` 恰为 `{"did", "keyAgreementPublicKey"}`，X25519 key 为规范无填充 base64url 的
43 字符形式。DomainControl 使用 `DomainControl-v1\n{domain}\n{issuer_did}\n` 和
`_email-verification.<domain>` 上的 TXT 值 `ev-anchor=chain:<anchor_id>`。Host-grounded Anchor
在 `AnchorRecord` 中携带字段和 Host execution proof；Host 证据签名输入为
`AnchorHostEvidence-v1\n{profile}\n{canonical_json(AnchorHostEvidenceClaims)}`，claims 包含
`anchor_type`、`issuer_did`、`payload_hash`、`subject`、`subject_host`、`service_id`、
`delegated_by_did`、`public_payload` 和 `issuer_host`。EmailBinding v2 与 DomainControl 使用
purpose `anchor.email-binding.issue` 和 `anchor.domain-control.issue`。Anchor 接受从不包含
issuer authority、Host 当前性或 Address HostBinding 当前性；调用方在成功后检查这些。

### 3.4 Credential profile 注册表与 profile wire 不变量

`ProfileRegistry::CORE` 是十个 core profile 的精确匹配目录。`profiles()`、
`lookup(profile)`、`for_kind(kind)` 和 `matches(profile, kind)` 拒绝未注册、错误版本和错误 kind
的字符串；`PLANNED_CORE_PROFILES` 为空。Extension profile 需要显式注册的描述符和 verifier；未知
profile 没有 fallback。

每个 core profile 都遵守 §2.5 的分类：`CredentialKind::Anchor` 的 profile 使用
`CredentialFormat::AnchorClaim`，`CredentialKind::Vc` 的 profile 使用
`CredentialFormat::W3cVc` 或 `CredentialFormat::ProviderVc`（非 W3C/原生形态）。core 目录中两种
VC 形态都有条目。需要判断 wire 形态时，使用 `CredentialProfile::is_w3c_vc()` /
`is_non_w3c_vc()`（或 `CredentialFormat` 上的辅助方法）。

| 精确 profile | Kind | Format / subject | Issuer authority | subjectHost |
|---|---|---|---|---|
| `host.key-binding/v2` | HostKeyBinding | ProviderVc / Host | HostSelf | Required |
| `host.principal-binding/v2` | PrincipalHostBinding | ProviderVc / HostedPrincipal | PrincipalAuthority | BoundByHostBinding |
| `host.identity-anchor/v2` | HostIdentityAnchor | AnchorClaim / Host | HostSelf | Required |
| `credential.service-identity-binding/v2` | ServiceIdentityBinding | ProviderVc / Service | ChainOwnerAuthority | AnyActiveHostBinding |
| `credential.email-binding-vc/v1` | EmailBindingVc | W3cVc / Address | GatewayService | BoundByHostBinding |
| `anchor.email-binding/v2` | EmailBinding | AnchorClaim / Address | GatewayService | BoundByHostBinding |
| `anchor.domain-control/v1` | DomainControl | AnchorClaim / Resource | GatewayService | Forbidden |
| `credential.authority-delegation/v2` | AuthorityDelegation | ProviderVc / HostedPrincipal | ChainOwnerGovernance | AnyActiveHostBinding |
| `credential.person-identity/v1` | PersonIdentityCredential | W3cVc / Person | PersonIdentityProvider | HostIdClaim |
| `credential.person-service-relationship/v1` | PersonServiceRelationship | W3cVc / Person | Service | HostIdClaim |

Provider-format VC（`ServiceIdentityBinding`、`AuthorityDelegation`）使用通用信封
`{profile, claims, authority_proof, issuer_host_proof}`。authority proof 与 Host execution proof
签署完全相同的字节：

```text
ProviderCredentialClaims-v1
<exact profile ID/version>
<canonical_json(claims)>
```

每一行（包括 canonical claims 行）都以 LF 结尾。Host-grounded claims 以 HostRef 携带
`issuer_host`，并在 profile 要求时携带 `subject_host`。Host proof 的 purpose 是 profile ID
去掉 `/vN` 后再加 `.issue`；`proof.payload_hash` 是上述字节的 `blake2b:` 摘要。issuer authority
绝不从 Host proof 推断。

`PrincipalHostBinding` 的 profile 是 `host.principal-binding/v2`，claims 为 `issuer`、
`subject_kind`、`subject_id`、`host_id`、可选 `role`/`scope`/`workspace`、`valid_from`、可选
`valid_until`、`binding_state`、`initial_host_key_binding_hash` 和 `issuer_host`，另有
`authority_proof`、`issuer_host_proof` 和 `host_acceptance`。其签名输入为：

```text
HostPrincipalBinding-v2
host.principal-binding/v2
{issuer}
{subject_kind}
{subject_id}
{host_id}
{role | -}
{scope | -}
{workspace | -}
{valid_from}
{valid_until | -}
{active|reserved|revoked}
{initial_host_key_binding_hash}
{issuer_host.host_id}
{issuer_host.host_key_binding_hash}
```

issuer Host proof 的 purpose 是 `host.principal-binding.issue`；`host_acceptance` 的 purpose 是
`host.principal-binding.accept`。内建 authority scheme 是 `did:key-ed25519-v1`；authority、角色
和 Host 当前性策略仍由调用方负责。`accept_principal_host_binding` 要求 initial pin hash 等于
当前 HostKeyBinding hash；`issue_principal_host_binding` 要求 acceptance proof 固定相同 hash。

`ServiceIdentityBinding` v2 的 purpose 是 `credential.service-identity-binding.issue`，authority
scheme 是 `chain-account-sr25519-v1`，claims 恰为 `binding_id`、`service_id`（规范 did:web）、
`verification_method`（属于该 ServiceID 文档的 method）、`role`（`service` 或 `issuer`）、
`scope`（service 角色必须缺省，issuer 角色必须存在）、`authority_kind`（`chain_account`）、
`authority`（SS58）、`issued_at`、`valid_from`、`valid_until`、`epoch` 和 `issuer_host`。authority
signer 必须等于 `claims.authority`。`AuthorityDelegation` v2 的 purpose 是
`credential.authority-delegation.issue`，使用相同 authority scheme，claims 为 `issuer`、
`delegate`、`delegate_participant_id`、`delegation_mode`（`platform_record` 或 `validity`）、
该模式特定的 `service_kind`/`scope_id` 或 `delegation_id`/service/validity/epoch 字段，以及
`issuer_host`。它要求 participant 映射和 active PrincipalHostBinding，通过
`verify_with_context` 检查。

`EmailBindingVC` v1 是 W3C VC，其 subject 携带 `profile`
= `credential.email-binding-vc/v1`、`issuer_host`、`subject_host` 和 `email`；其顶层
`host_proof` 的 purpose 是 `credential.email-binding-vc.issue`，覆盖 issuer 签名输入。
两个 host-grounded Anchor profile 在 §3.3 定义。`HostLicense` 不是 did-sdk profile：
`credential.host-license/v2` 及其 grant 是 chain-sdk 类型。

两个 Person profile 是 W3C VC，不是 Provider-format 信封。`HostIdClaim` 表示 profile 绑定必需的
`host_id` claim 而不是 `subject_host` 字段。`Person` 是新的 `CredentialSubjectKind`；
`PersonIdentityProvider` 和 `Service` 是新的 `CredentialIssuerAuthority` 值。其 wire 与验证规则
见 §2.6；`ProfileRegistry` 条目是元数据，不是权限或当前性检查。

### 3.5 KeyVaultCore 与存储边界

`did_sdk::keyvault_core` 是内部模块，不是单独 crate。`KeyVault` trait 拥有 `generate`、`load`、
`sign`、`public_key`、`list_keys`、`delete`、`sign_checked`、`derive_key`、`derive_x25519`、
`ensure_address_key_agreement`、`x25519_agree`、`store_secret`、`load_secret` 和 `delete_secret`。
内置实现是 `FileKeystore` 与 `MemoryKeystore`。

Namespace 与 key-id prefix 为：`ChainAccount`（`chain-account/`，Sr25519）、`ParticipantDid`、
`ClientDid`、`ServiceDid`、`IssuerDid`、`Attestation`（均 Ed25519）、`HostRoot`（仅 secret）和
`AddressKeyAgreement`（X25519；内置 vault 由 seed 派生，或由平台 vault 提供）。`HostRoot` 不是
签名 namespace：HostSeed 只通过 `host-root/seed` 处的 secret API 存储。已移除的 `HostDid`
namespace 不存在。`sign_checked` 强制期望的 namespace 与算法；key 不会跨 namespace，X25519
key 不能签名。

`derive_key` 只接受 `ServiceDid`/Ed25519，并使用调用方 context 通过 HKDF-SHA-256 从该 seed 派生。
`derive_x25519` 以 info `did-ddk/address-key-agreement/v1` 从 `ClientDid` key 派生
`address-key-agreement/x25519_<hex>` 子 key；`x25519_agree` 拒绝非贡献 shared secret。
HostKeyAgreement secret（§2.4）是从 HostKey seed 的独立固定派生，不是 Ed25519→X25519 转换。
`DerivedSecret` 不透明、不可序列化且会清零。

`KeyVault::ensure_address_key_agreement(address_key_id)` 是平台兼容的地址 key-agreement 入口。
它返回经过校验的 `AddressKeyAgreementKey`，携带稳定 `KeyId`（位于 `address-key-agreement/`
namespace）和 32 字节非零 X25519 公钥（`key_id()` / `public_key()`）；只返回公开数据，不返回
seed 或私钥。默认实现调用 `derive_x25519(address_key_id)` 与 `public_key(&key_id)`，因此内置
FileKeystore/MemoryKeystore 行为不变。不能导出或从不可导出 Ed25519 seed 派生的嵌入平台
KeyVault（例如 Android Keystore，平台可用 `PURPOSE_AGREE_KEY` 创建不可导出 X25519 key）只需
覆盖 `ensure_address_key_agreement`：创建/加载与该地址 key 绑定的 X25519 key，并返回其稳定
KeyId/公钥。对同一 `address_key_id` 的重复调用必须返回相同的 pair，该 KeyId 必须能在
`x25519_agree` 中使用，私钥必须留在平台 vault 内，并保持非贡献检查、清零与失败关闭规则。不能
seed 派生的平台 vault 可以让 `derive_x25519` 继续返回 `Unsupported`。
`AddressKeyAgreementKey::new` 校验 namespace 并拒绝全零公钥。

`FileKeystore` 是单宿主本地文件 store，使用 Argon2id + ChaCha20-Poly1305 文件、持久
`.index.lock`（有界 OS advisory locking）、metadata-invalidated 索引缓存，以及会根据索引重新
验证的内存解密 key 缓存。敏感值在文件中从不明文存储。`CredentialStore` 是可注入宿主的 port
（`put`、`get`、`list`、`remove`），用于 `{vc, disclosures}` bundle；`FileCredentialStore` 是
内置本地加密实现。内置 store 通过统一 `DidStore` owner scope（`StoreScope`）打开。
`did_sdk::store` 定义 `DocumentStore`、`DocumentKey`、`DocumentKind`、`StoreConfig`、`StoreScope`
和带 scope 的 `DidStore`；HostState 与 trust-roots 文档是 document-store 条目。

### 3.6 VC 签发策略门（issuer 侧）

did-sdk 提供通用、带版本的 **VC 签发策略**扩展点，归属 VC issuer。它独立于 chain-owner 的
anchor 签发治理（后者治理 anchor）以及核心签名/proof/anchor 检查；chain-owner 不是全局 VC
策略权威。默认没有具体策略生效：没有 registry/活动策略时是兼容的 allow，除非 issuer 将某个
profile 标记为必须配置策略。

`did_sdk::issuance_policy`（crate 根重新导出）：

- `IssuancePolicyRef { policy_id, version }` — 不可变的 `(policy_id, version)` 策略引用。
- `IssuancePolicyContext { issuer, subject, profile, claims, attributes, requested_valid_until,
  credential_kind, credential_format, credential_type, issuance_reason }`。
  `issuance_reason` 默认为 `IssuanceReason::Ordinary`（所有既有签发路径），可通过
  `with_issuance_reason` 设为 `IssuanceReason::HostMigrationReissue`。`profile` 为 W3C
  `credentialSubject.profile`（缺失时取 credential type），或 native provider profile 精确值。
  `claims` 为具体凭证 claim 对象；`subject` 取自 `subject_id`、`id`、`person_id`、`service_id`、
  `host_id`、`delegate`、`address`、`user_id` 中首个存在者；`attributes` 是顶层字符串/数字/布尔
  claim 字段的扁平 `BTreeMap<String, String>` 视图。已签发的 W3C VC 使用
  `CredentialKind::Vc` + `CredentialFormat::W3cVc`；native Provider VC 使用
  `CredentialKind::Vc` + `CredentialFormat::ProviderVc`。
- `IssuancePolicy` trait：`policy_id()`、`version()`、`evaluate(&IssuancePolicyContext) ->
  IssuancePolicyDecision`。
- `IssuancePolicyDecision`：`Allow { max_valid_until: Option<u64> }` 或
  `Deny { reason: String }`。allow cap 的有效期为 `min(requested_valid_until, max_valid_until)`
  （请求没有有效期时直接取 cap）；被 cap 的值是最终签名并参与 anchor payload 哈希的值。
- `IssuancePolicyRegistry`：`register(Arc<dyn IssuancePolicy>)`（`policy_id` 非空、version 为正、
  拒绝重复）、`activate(profile, IssuancePolicyRef)`、`clear_active`、`require(profile)`、
  `clear_requirement`、`active`、`evaluate`、`check`（Allow → 可选 cap，Deny → 错误）。活动策略按
  精确的 `context.profile` 选择。活动引用未注册或定义的 policy id/version 不匹配时失败关闭
  （`IssuancePolicyError::Unavailable`）；被 `require` 标记但没有活动策略也失败关闭；策略返回
  `Deny` 是 `IssuancePolicyError::Denied`。策略错误以 `DidSdkError::IssuancePolicy` 暴露（native
  provider-profile 错误包装同一错误类型）。

接入位置（各路径都在结构校验之后、签名之前调用公共门）：

- `DidSdk::issue_service_vc`（包括 `issue_email_binding_vc`、
  `issue_person_identity_credential`、`issue_person_service_relationship_vc` 的后端路径）以及
  `issue_self_asserted_vc` / `issue_selective_vc`：用
  `DidSdk::set_issuance_policy_registry(Arc<IssuancePolicyRegistry>)` 安装 issuer 侧 registry；
  `clear_issuance_policy_registry` 回到 legacy 无策略模式。W3C `expirationDate` 在用户确认、
  anchor intent/payload 哈希与签名之前被 cap。
- `issue_principal_host_binding`（`HostBindingAuthoritySigner`，也覆盖
  `issue_person_host_binding` / `issue_person_host_binding_from_claims`）、
  `issue_service_identity_binding`（`ServiceIdentityBindingAuthoritySigner`）与
  `issue_authority_delegation`（`AuthorityDelegationAuthoritySigner`）：signer 通过默认 trait 方法
  `issuance_policy_registry()` 返回可选 registry；默认 `None` 保持 legacy 无策略行为。
  `ServiceIdentityBinding` 与 `AuthorityDelegation` 的 cap 会在签名前改写 `claims.valid_until`；
  Principal/Person HostBinding 已有覆盖精确 claims 的 Host acceptance proof，若 cap 会改变
  `valid_until` 则失败关闭——issuer 应在 Host acceptance 前应用 cap。
- Provider、Service、Gateway issuer 自行提供进程内 registry：为其精确 profile 注册策略定义
  （例如 `credential.person-identity/v1`、`credential.email-binding-vc/v1`、
  `credential.person-service-relationship/v1`、`host.principal-binding/v2`、
  `credential.service-identity-binding/v2`、`credential.authority-delegation/v2`，或通用
  service VC 的 credential-type profile），激活所需版本，必要时 `require`，再安装到 issuer 的
  `DidSdk` 或由 authority signer 返回。该 registry 位于 issuer 侧、进程本地，不意味着
  chain-owner 全局 VC 注册表。默认无 registry 或无活动 profile 策略时保持全部既有签发行为。

### 3.7 身份备份与 Host 迁移核心

备份/迁移的规范模型见
[DidSdk 身份备份与 Host 迁移契约](DidSdk-Identity-Backup-Host-Migration-Contract.zh-CN.md)。
本修订在 `did_sdk::backup` 与 `did_sdk::migration` 中实现其 did-sdk P1/P2 核心（crate root
重新导出）。

- `BackupScope::{Identity, Full}` 默认 `Identity`。`RecoveryPassphrase` 是仅驻留内存并清零的
  类型，不实现 `Debug`、`Display`、serde 或 `Clone`；`new`/`from_bytes` 要求至少 16 字节且
  非全空白。`PersonBackupEnvelope` 的 profile 为 `did-ddk.person-backup-envelope/v1`，含
  backup_id、revision、RFC3339 created_at、scope、Argon2id `kdf`（`BackupKdfParams`：随机
  16 字节 salt，默认 65536/3/1，open 时强制安全下界）、XChaCha20-Poly1305 `aead`
  （`BackupAeadParams`：single nonce 或 nonce_prefix/chunk_size/chunk_count）、
  `ciphertext`（identity）或有序 `chunks`（full）、`blake2b:` digest 及可选
  `owner_authority`/`recovery_authority`/`backup_access_authority`/`owner_signature`。
  `owner_authority`、存在时的 `recovery_authority` 与存在时的 `backup_access_authority` 都是
  Ed25519 did:key 且必须两两不同；缺少可选 authority 的旧 envelope 仍有效。Owner 签名输入
  依次为域 `PersonBackupEnvelope-v1-owner\n`、profile、backup_id、revision、scope、digest、
  owner_authority，以及最后两行 `recovery_authority` 或 `-`、`backup_access_authority` 或
  `-`（每行 LF 结尾）；摘要和签名输入的精确规范见备份契约 §5.3。
- `PersonBackupEnvelope::seal` 对 identity 使用单个 AEAD，对 full 使用分块 AEAD（默认 1 MiB
  块）。另提供 `seal_full_chunked`、`open`、`header_digest`、`verify_digest`、
  `validate_structure`、`owner_signing_input`、`set_owner_signature`、
  `verify_owner_signature`（仅 owner）、`verify_owner_signature_with`、
  `verify_recovery_authority_signature` 和 `verify_owner_or_recovery_signature`
  （后三者用同一 owner 签名输入验证 recovery authority 签名）。
  `BackupAccessAuthority::derive(&passphrase, backup_id)` 返回 passphrase 派生的只读
  Ed25519 access authority（`.did()`、`.sign()`、`.sign_hex()`、`.verify()`）；
  `backup_access_salt` 与 `verify_backup_access_signature` 也已导出。salt =
  `SHA-256("aimail.person-backup.access/v1\0" || backup_id UTF-8 字节)`；seed =
  Argon2id(passphrase 字节, salt, m=65536 KiB, t=3, p=1, 输出 32 字节, v0x13)；DID 为 Ed25519
  did:key。`PersonBackupEnvelope::seal`、`FullBackupSealer::new` 与 payload seal 自动设置公开
  `backup_access_authority`。该 authority 只能签 GET/list，不能用于 PUT/DELETE/retire 或
  owner 签名；Service 从首次 owner-signed envelope 上固定它。私有 seed 使用 zeroizing 内存，
  不序列化不记日志。`FullBackupSealer`/`FullBackupOpener` 按 chunk_count/chunk_size
  以有序流式块工作。identity 必须是单 nonce/单密文；full 必须是块序号精确覆盖 0..chunk_count
  的分块。AAD 绑定 envelope profile、header digest、backup_id、revision、scope 与
  chunk_index/chunk_count。缺块、重复、重排、截断块和 full→identity 切换均失败关闭。`open`
  在解密前校验结构、digest 以及存在时的 owner signature。
- `PersonBackupPayloadV1`（profile `did-ddk.person-backup-payload/v1`）含 person_id、scope、
  created_at、person_authority、可选 recovery_authority、`BackupStoreSnapshot` 和可选
  `other_private_data`（identity 禁止）。`seal`/`open_payload` 绑定 envelope 与 payload 的
  scope/created_at。
- `BackupKeyVault` 是独立的显式 export/import 扩展，不改变既有 `KeyVault` 实现。
  `export_backup_entries()` 返回 `BackupKeyVaultEntry`：可导出 key 含
  namespace/algorithm/public key/base64url secret；不可导出硬件 key 含 `exportable=false`、
  元数据和原因，绝不伪造 secret。默认 `import_backup_entry` 为 `Unsupported`；
  MemoryKeystore/FileKeystore 已实现。`DidSdk::export_backup_snapshot(&dyn BackupKeyVault)`
  导出 KeyVault 条目、内容寻址 credential bundle、通过显式 opt-in 的
  `DocumentStore::list_all` 默认扩展（FileDocumentStore 已实现）取得的全部 DocumentStore
  文档、DID 文档、本地 DID 记录/handle 和 active identity。`BackupStoreSnapshot`（profile
  `did-ddk.person-backup-store-snapshot/v1`）校验唯一性、credential 内容哈希和
  secret/公钥一致性；不可导出条目只保留元数据。`RecoveryContext::open`/`from_payload` 只
  暴露校验后的不可变视图，从不写入或挂接到 active DidSdk/Host 状态。
- `did_sdk::migration` 定义 `PersonHostMigrationGrant`（profile
  `did-ddk.person-host-migration-grant/v1`），含 migration_id、person_id、old_host/new_host、
  challenge、issued_at、expires_at、排序后的 `MigrationGrantAction` scope 与角色签名。
  `signing_input` 为域分离的
  `PersonHostMigrationGrant-v1\n<canonical_json(除 signatures 外全部字段)>\n`；提供
  `set_signature`、各角色验证 helper、`verify_authorized(recovery_authority)`（旧 Person
  authority 或 Provider-attested recovery authority；新 HostKey 接受签名必须存在；旧 HostKey
  可选）和 `verify_active(now, ...)`。`new_host_binding_digest` 把 migration_id 绑定到唯一
  new Host 元组，供调用方做 replay 存储；did-sdk 无状态，不保存 migration id、challenge 或
  worklist。`IssuancePolicyContext.issuance_reason` 为
  `IssuanceReason::{Ordinary, HostMigrationReissue}`（默认 `Ordinary`），通过
  `with_issuance_reason` 设置；既有签发路径仍为 ordinary。
- `DidSdk::evaluate_person_identity_reissue(&PersonIdentityReissueInput)` 是 Provider 侧 Host
  迁移重签验证辅助（`did_sdk::migration::reissue`）。它匹配 grant 的 `person_id` 与
  `old_host`（`host_id`、`host_key_binding_hash`、`person_authority`）到旧 credential 和旧
  `PersonHostBinding`，要求 new HostID/new Person authority 不同，要求 grant 的 recovery
  authority 签名与旧 credential 的 `recovery_authority` claim 相符，验证 grant 签名与 `now`
  时有效期，并调用 `verify_person_identity_chain` 检查旧 VC proof、`IssuedVc` anchor
  绑定/当前性、Provider 策略与旧 PersonHostBinding。调用方提供的
  `recorded_new_host_binding_digest` 使重试幂等（`AlreadyIssued`）或检测冲突；返回
  `PersonIdentityReissueDecision::Issue(PersonIdentityReissuePlan { request, old_anchor_id,
  old_vc_hash, new_host_binding_digest, ... })`，但不撤销、签名、签发或访问网络。request
  保留 `person_id`、`assurance`、`display_name` 与可选 `recovery_authority`，使用新
  host/authority，并把 `expiration_date` 限制为旧剩余有效期与可选 `expiration_date_cap`
  的更早者。
- `DidSdk::evaluate_person_service_relationship_reissue(&PersonServiceRelationshipReissueInput)`
  是 Service 侧关系重签验证辅助（`did_sdk::migration::service_reissue`）。它通过
  `verify_person_service_relationship` 检查旧 relationship 及其 `IssuedVc` anchor，匹配 grant
  的 person_id/old host 与旧 PersonHostBinding，验证 grant 签名/有效期（recovery 签名用可选旧
  PersonIdentityCredential 的 `recovery_authority` claim），检查当前 ServiceID 与可选
  ServiceIdentityBinding，并调用 `verify_person_identity_chain` 验证新
  PersonIdentityCredential、anchor、Provider 策略与新 PersonHostBinding。返回
  `PersonServiceRelationshipReissueDecision::Issue(PersonServiceRelationshipReissuePlan {
  claims, ... })`，或由调用方 replay digest 得到 `AlreadyIssued`。`claims` 默认保留旧
  ServiceID、Person、relationship、scope、address、request_id/confirmation_hash 与
  confirmed_at，把 host_id 改为 new Host，可选用 `new_request_id`/`new_confirmation_hash`，
  并把 `valid_until` 限制为旧剩余有效期与可选 `valid_until_cap` 的更早者。不撤销、签名、签发、
  调用 Service endpoint 或决定 `needs_user` 策略。
- Person Backup Service、Provider/Gateway/Service 迁移端点、MigrationWorklist 与 App 编排不在
  did-sdk 内，本修订未实现。

## 4. 验证、安全不变量与失败关闭规则

`verify_vc` 验证 `_sd` 结构与 `_sd_alg`，解析 issuer（内置或宿主 `DidResolver`），要求 issuer
文档上有 `Ed25519Signature2020` 及精确命名的 assertion verification method，验证 issuer proof 与
规范签名输入，并检查 RFC3339 过期/签发日期。它返回
`VcVerificationResult { verified, issuer_resolved, issuer_registered, reason }`；基础库不做注册表
查询、anchor 检查、链查询或状态解析。

`verify_vp(vp, expected_challenge)` 首先以 `InvalidArgument` 拒绝超过 256 个 VC、超过 8,192 个
disclosure 或序列化 VP 超过 16 MiB 的输入。之后检查 challenge、holder 对 `vp_sd_v1`（有
disclosures）或 `vp_v1`（无 disclosures）的 `Ed25519Signature2020` proof、每个所含 VC，以及使用
共享分组规则的 disclosure 归属。它返回逐 VC 结果和与 `credentials` 对齐的 `credential_disclosures`。
`vp.domain` 被签名，但不会与期望 domain 比较；调用方必须自行比较。Anchor、吊销和链注册表检查
单独进行。

`AnchorVerifier` 总是遵循 proof → lifecycle → claim。宿主提供的 `AnchorProof` 只在提供的
`AnchorProofRoots` 下接受；缺少根、不受信任 signer、错误 nonce 或 Anchor id、未知 proof
版本/claim 以及已移除 Anchor type 都会失败关闭。验证函数不做 I/O，也从不获取或重新序列化已签名
的 anchor JSON。

以下不变量是规范性的：

- 没有 API 导出私钥或 HostSeed；HostSeed 仅由 Host 主运行时读取。`DerivedSecret` 和
  HostKeyAgreement secret 会清零且不可序列化。
- `sign_checked`、namespace 与算法检查是可强制执行的闸门。namespace 违规、算法不匹配、畸形
  key 或无效签名失败关闭；绝不会被静默降级。
- 签名、VC 签发、VP 构造与授权请求要求已安装的 `RequestHandler`；实际签名数据在请求中。缺失
  handler 是 `ConfirmationUnavailable`，显式拒绝是 `UserRejected`，handler 异常不是拒绝。确认
  发生在任何 anchor 创建之前。
- `proof.created` 是建议性的，不会被验证。VC issuer 签名不包括 proof 字段。VP 自己的 proof 不覆盖
  其 `created` 字段。
- 只接受 VC/VP proof 精确命名的 verification method，并做 controller 与 purpose 检查。未知 proof
  type 失败关闭。
- SD 验证拒绝畸形/非规范盐、重复 disclosure、歧义归属和明文/disclosure 名重叠。VP builder 不
  强制验证大小上限；verifier 会强制。
- Host ID 是自认证 did:key 值。有效签名只证明持有 HostKey；Host 当前性、权限和
  HostIdentityAnchor pointer 仍是调用方检查。不存在 HostDID generation 链或基于 rotation 的信任。
- 不存在隐藏的网络或链访问，也不存在隐式的凭证状态查询。任何 `check_credential_status` 使用都是
  显式宿主调用；`verify_vc`/`verify_vp` 从不调用它。
- 熵失败、损坏存储、缺失状态和畸形编码是错误，而不是静默 fallback。未知或已退役的 profile
  identifier 被拒绝。
- 每个 `AnchorProof` 和 Claim 失败都有类型；调用方不得把未验证或部分验证的证据对象视为已接受。
- `PersonId` 由 did-sdk/App 生成一次，绝不以 Provider 编号、证件号或 Address/Host 派生。Person
  authority 必须是不同于 HostID 的 `did:key`。did-sdk 不保存 Person 注册表或 Provider Registry，
  也不为 Person 新增密码学原语。
- `PersonIdentityCredential` 只能由 Provider 经既有 anchored service VC 路径签发，必须有顶层
  `anchor_id` 与 `IssuedVc` anchor。未知 Provider id 或 assurance 标签失败关闭。`verify_vc` 仍不
  检查 anchor；`verify_person_identity_chain` 重新检查 anchor 绑定/当前性以及完整的
  PersonIdentityCredential → Provider 策略 → anchor → PersonHostBinding 链。
- `PersonHostBinding` 不写入 chain-owner host bindings 或 HostIdentityAnchor，也不能由
  AddressHostBinding 或 HostLicense 替代。有效 Host proof 本身绝不推导出 Person。一个 Person 同时
  仅一个 active Host、一个 Host 同时仅一个 active Person，由调用方给出的完整候选集合检查；
  inactive binding 不算冲突。
- `PersonServiceRelationshipVC` 的顶层 `anchor_id` 始终指向既有 `IssuedVc` anchor；不接受关系专用
  AnchorType、AnchorSubject 或 `credentialStatus.anchorId` 作为配对。请求一次性与 `request_id`
  幂等由 Service 负责。
- anchor 创建后若签名或签发后验证失败，必须通过
  `CredentialAnchorProvider::revoke_anchor` 补偿；未完成 credential 绝不返回成功，未补偿失败以
  `DidSdkError::AnchorCompensationFailed` 暴露。
- 平台地址 key agreement 不得削弱 key 隔离：`ensure_address_key_agreement` 只返回公开数据；
  平台覆盖必须把稳定 X25519 KeyId 与地址 key 绑定且不导出私钥材料；`x25519_agree` 必须继续拒绝
  非贡献 shared secret，并清零返回的 `DerivedSecret` 字节。内置 seed 派生的 `derive_x25519`
  行为不变。

## 5. 配置与分发

`DidSdkConfig::from_toml_file` 和 `from_toml_str` 接受 `[did_sdk]` 表，包含 `store_root`、可选
`store_scope`、`key_vault_scheme`（`file-keystore` 或 `memory-keystore`）、`password_env`、
`password_file`、`allow_auto_generate_password` 和 `password_prompt`。未知字段是 `ConfigError`。
一个密码解锁 unified store scope，位于
`<store_root>/scopes/<scope>/{keys,credentials,documents}`；已有 store 缺失状态时绝不生成新密码。
`StoreScope::for_label` 和 `StoreScope::default_client()` 选择 scope。`DidSdk::from_store` 与
`build_did_sdk*` 工厂打开 store；工厂后缀增加宿主 `KeyVault`、resolver 和/或 `CredentialStore`
（`build_did_sdk`、`build_did_sdk_with_vault`、`build_did_sdk_with_vault_and_resolver`、
`build_did_sdk_with_vault_and_credential_store`、
`build_did_sdk_with_vault_credential_store_and_resolver`）。仓库示例是 `did-sdk.toml.example`。

每种语言一个实现：Rust、Python 和 Node。Node 的公共入口是 `wrapper.js`；native 入口不是受支持
的公共 surface。绑定暴露 DID/VC/wallet/SD/验证/授权操作、结构化 confirmation callback，以及 §3.2
所述的 HostRuntime 子集。以下为 Rust-only：宿主 key、resolver 和 credential store 注入、
`AnchorVerifier` 与 claim 注册、`issue_service_vc`、宿主 issuer/status-resolver 注入和凭证状态
解析、HostKeyAgreement/delivery API 以及 HostRuntime 绑定未暴露的 HostContext 方法。第一阶段
Person 核心 API（`did_sdk::person`，包括 Person 身份签发/验证、`PersonHostBinding` 和
`PersonServiceRelationshipVc`）在本修订中也只有 Rust；App 注入 Host fingerprint provider 同样
只有 Rust；身份备份/迁移核心与 issuance reason 字段也只有 Rust。Node 错误
带稳定 `err.code`；Python 暴露具名 `DidSdkError` 子类。`ConfirmationUnavailable` 与
`UserRejected` 不同，`NotFound`、`InvalidArgument`、`SigningFailed` 和 disclosure 错误在各
绑定中保持各自命名语义。

## 6. 已退役接口

以下接口已移除，无兼容路径：

- **Self Identity**（`SelfIdentityManager`、状态存储、绑定提供者及生命周期）。Host 身份只有
  `HostRuntime` / `HostContext`。
- **ActorContext** 及其 `PrincipalRef`、`RoleRef`、`PrincipalHostBindingRef`、
  `ActorRoleAuthorizer`、验证 helper 和 FFI 入口。
- **HostDID generation 与 rotation**：`generation`、`previous_anchor_id`、前序绑定链、`rotate()`、
  `sign_host_identity_anchor_update` 以及 `HostDid`/`host-did/` key namespace。HostID 是一枚固定
  的 Ed25519 `did:key`；HostRef 只有两个字段。
- **did-sdk HostLicense v1 / HostLicenseIssuerBinding / HostLicenseGrant** 及其 grant helper 和
  FFI。当前 HostLicense v2 及其 grant 是 chain-sdk profile；did-sdk 只保留 HostKeyAgreement 和
  `host.license-delivery/v1`。
- **标量信任根**（`attestation_trust_root`）与 source-bound trust selector。唯一来源是 Host 签名的
  `host-trust-roots` 文档。

## 7. 参考

did-sdk 契约是六文档 core trust loop 的一员。跨文档概念（Principal、Key、Role、Credential、
Anchor、VC 与 Proof）在那里定义；本文件对 did-sdk 接口有权威性：

- [Trusted-Service-Environment.md](https://github.com/metercai/chain-owner/blob/main/docs/guides/Trusted-Service-Environment.md)
- [CentralizedChain-Service-Contract.zh-CN.md](https://github.com/metercai/chain-owner/blob/main/docs/CentralizedChain-Service-Contract.zh-CN.md)
- [ChainOwnerSdk-Interface-Contract.zh-CN.md](https://github.com/metercai/chain-owner/blob/main/docs/ChainOwnerSdk-Interface-Contract.zh-CN.md)
- [ChainSdk-Interface-Contract.zh-CN.md](https://github.com/metercai/chain-sdk/blob/main/docs/ChainSdk-Interface-Contract.zh-CN.md)
- [DidSdk-Identity-Backup-Host-Migration-Contract.zh-CN.md](DidSdk-Identity-Backup-Host-Migration-Contract.zh-CN.md)
- 本 `DidSdk-Interface-Contract.zh-CN.md`

基线出处：`2026-12-24-did-sdk-store-and-verification-foundation.md`（及其 v8 修订）。
旧 did-sdk 子文档的归档副本仅为历史材料，不具规范性。
