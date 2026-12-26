# did-sdk 审计修复方案与测试补全计划

| 项目 | 内容 |
|---|---|
| 对应审计报告 | [Code-Audit-Report.md](Code-Audit-Report.md) |
| 审计基线 | `7253016`（main） |
| 计划日期 | 2026-12-18 |
| 覆盖范围 | 9 High + 16 Medium + 13 Low，以及对应测试与发布验证缺口 |
| 状态 | 已实施（版本线 0.5.0）；按"无生产使用、直接覆盖"原则推进，不做旧版本兼容层 |

## 1. 目标与原则

本计划覆盖审计报告中的全部 38 项发现。实施原则：

1. **先修安全承诺，再修互操作，再修代码卫生**：SD 哈希、确认模型、Self Identity、DID 输入解析优先。
2. **破坏性变更显式版本化**：SD wire format、确认失败关闭、Self Identity 状态/持久化、绑定 API 变更需要同时更新契约、金向量和下游（chain-sdk 等）契约。
3. **每项修复必须带回归测试**：负向测试优先；不能只加正向用例。
4. **失败必须显式**：不静默忽略损坏输入、非法密钥格式、缺失 handler、缺失索引或错误的 DID。
5. **以本计划为实施基线**：第 12 节的决策项已按当前版本直接覆盖实施；契约、金向量、下游 pin 和测试与实现保持一致。

## 2. 设计决策摘要

以下决策会改变公开 API 或 wire format，实施前需要确认；括号中为推荐方案。

| 决策 | 推荐方案 | 影响 |
|---|---|---|
| D-01 SD 哈希规范化 | 已实施：域分隔 `did-sdk/sd/v2\0` + 长度前缀 + JSON 类型标签；数组/对象使用键排序紧凑 JSON；盐强制 16 字节且必须为规范 base64url；`_sd_alg = "sha-256-v2"`，旧格式拒绝 | 打破旧 SD VC/VP；同步 chain-sdk 与 interop 契约；更新金向量 |
| D-02 确认失败策略 | 无 handler 返回新增 `DidSdkError::ConfirmationUnavailable`；`AutoConfirmHandler` 必须显式安装 | 所有默认签名/VP/授权调用在未装 handler 时失败；测试/示例需显式安装 |
| D-03 VC 签发确认 | `RequestHandler` 新增 `on_vc_issue`；VC issuer proof 必须经过确认 | 所有 handler 实现者需实现新方法；绑定需要桥接 |
| D-04 Self Identity 持久化 | 已实施：`SelfIdentityManager::open(vault, namespace, provider, store)` 显式接收 `SelfIdentityStateStore`（提供 `FileSelfIdentityStateStore` 与 `MemorySelfIdentityStateStore`）；状态模型区分 `Active` / `Inactive` / `Revoked` | 公开构造/状态枚举变化；chain-sdk、AIMail 适配 |
| D-05 Self Identity 读取 | 有状态存储时只在已记录身份上校验 KeyVault；不再自动把任意 vault key 变成 Active；首次导入提供显式 `import_existing_keys` | 避免重启复活；旧 host 需调用导入 |
| D-06 H-08 同步桥接 | 本批直接改为完整 async API：删除 `block_on_future`，所有触碰 KeyVault/IO 的公开 API 改为 async，绑定同步改为 async 调用；不做兼容别名 | `generate_did_key*`、`attach_did_key`、`generate_did_peer`、`create_did`、`issue_*`、`SelfIdentityManager::list/load/history/active_did` 等签名变化；chain-sdk/AIMail/绑定同步更新 |
| D-07 绑定支持范围 | handler 必须桥接（否则 H-02 无法满足）；host `KeyVault`/`DidResolver` 在绑定中明确声明为 Rust-only 有限子集 | Python/Node 可用核心 DID/VC/SD/校验/确认；不承诺注入自定义 vault/resolver |
| D-08 DID Peer | 保留 POC 简化但显式写入契约并禁止宣称标准兼容；同时修正 numalgo 1 的哈希不变量 | 不在本轮重写完整 DID Peer 规范；后续单独排期标准实现 |
| D-09 版本线 | 本批为破坏性变更，下一版本建议 `0.5.0`；chain-sdk/chain-owner 随后升级 pin | 发布前必须更新版本、契约、迁移说明和下游 pin |

## 3. 逐项修复方案

### 3.1 High

| ID | 修复方案 | 主要影响 | 回归测试 |
|---|---|---|---|
| H-01 | 按 D-01 引入 SD v2 规范化哈希。哈希输入直接实施为域分隔 `did-sdk/sd/v2\0` + 长度前缀 + JSON 类型标签，数组/对象使用键排序紧凑 JSON；`salt` 是 16 字节原始盐的规范 base64url，校验强制恰好 16 字节、无 padding。同步更新 `keyvault_core::sd`、`Disclosure::hash_string`、`verify_disclosures`、`docs/selective-disclosure-interop.md` 和 chain-sdk。 | `src/keyvault_core/sd.rs`、`src/types.rs`、`src/sd.rs`、`src/lib.rs`、interop 契约、chain-sdk、金向量 | `tests/sd_canonical.rs`：字段边界移动、Unicode、字符串/布尔/数字类型保持、盐长度 0/15/17、非法 base64url、旧 `_sd_alg` 拒绝；SD v2 固定 digest 向量（Rust）与跨语言 VP-SD 向量 |
| H-02 | 无 handler 返回 `ConfirmationUnavailable`。新增 `DidSdkError::ConfirmationUnavailable` 并映射到绑定；`AutoConfirmHandler` 只能显式安装；Python/Node 增加 handler 回调桥接（同步/异步回调或策略对象，返回值统一为 `{approved, reason}`）。 | `src/core.rs`、`src/error.rs`、`src/server_request.rs`、文档 §2.5/§4.3、bindings | `tests/consent.rs`：默认实例签名/VP/授权全部失败；显式 AutoConfirm 成功；拒绝 handler 返回 `UserRejected`；Python/Node 回调批准/拒绝 |
| H-03 | `RequestHandler` 新增 `on_vc_issue`；`issue_vc_local`（及绑定）在 issuer proof 签名前调用；建议默认实现直接拒绝，或设为必实现方法。同步修改契约的 "Every signature path" 说明。 | `src/server_request.rs`、`src/core.rs`、`src/lib.rs`、bindings、文档 | `tests/consent.rs`：拒绝 handler 阻止 self-asserted/selective VC 签发；批准后签发成功；绑定回调用例 |
| H-04 | 抽出 `split_peer_numalgo(did) -> Result<(u8, &str), DidSdkError>`：先 `strip_prefix("did:peer:")`，再 `as_bytes().first()`/`chars().next()` 验证 ASCII 数字，长度不足/多字节/未知 numalgo 全部返回 `DidResolutionFailed`/`UnsupportedDidMethod`；替换 `resolve_peer` 和 `public_key_from_did` 的裸 `split_at(1)`。 | `src/did.rs` | `tests/did_parsing.rs`：`did:peer:`、`did:peer:é`、`did:peer:9`、空串；属性测试保证所有输入不 panic |
| H-05 | 按 D-03/D-04/D-05：引入持久化 `SelfIdentityStateStore`（文件实现，原子写，0600）和 `Active/Inactive/Revoked` 状态；rotate 把旧 DID 设为 `Inactive` 并加入 history；activate 只允许 `Inactive` 目标，移出 history，当前设为 `Inactive`；revoke 按 lineage 查找当前/历史并设为 `Revoked`，`Revoked` 不能 activate；history 永远不含当前；有 store 时每次变更持久化；refresh 只校验已知身份，不自动把未知 key 变 Active，提供显式 `import_existing_keys`；rotate/activate 用单次写锁/版本检查避免并发双当前。 | `src/self_identity.rs`、新 state store 文件、契约 §10、chain-sdk/AIMail 适配 | `tests/self_identity_state.rs`：重启后状态保持、撤销后重启仍 Revoked、activate 拒绝 Revoked、activate 后 history 不含当前、通过 current self_id revoke 历史成功、并发 rotate 只产生一个 Active、缺失 key/删除 key 的读取校验、显式 import 行为 |
| H-06 | `restore` 先在临时状态中逐条校验：`key_id` 存在于 KeyVault、namespace 等于 manager namespace、`public_key` 与 `active_did` 的 did:key 一致、`self_id == active_did`、每条 lineage 只有一个当前身份、history 不含当前、lineage 映射完整；任何失败整体拒绝，不修改当前状态。可选给备份加 HMAC/Ed25519 认证。 | `src/self_identity.rs`、契约 §10.3 | `tests/self_identity_state.rs`：空 vault、错 namespace、错 key/DID、重复当前、当前在 history、篡改 lineage、错误 JSON；确认失败不改变原状态 |
| H-07 | `generate_did_key` / `generate_did_key_with_label` / `generate_did_peer` 从 `vault.public_key(key_id)` 编码 DID，`did_from_key_id` 只作为重命名/校验辅助或删除；`sign_with_did_key` 必须要求 active identity 存在，禁止扫描/自动生成；把 `active_did` 与 `active_key` 合并为单一 `ActiveIdentity { did, key_id }` 状态（单锁）；所有读取方使用同一快照。 | `src/lib.rs`、`src/types.rs`、文档 §4.1 | `tests/local_dids.rs`：自定义 KeyId 布局的 host vault、空 active 签名失败、并发 set_active/sign 不出现 DID/key 错配、generate 后 DID 与公钥一致 |
| H-08 | 按 D-06：直接改为完整 async API。删除 `block_on_future`；所有触碰 KeyVault/IO 的 `DidSdk` 与 `SelfIdentityManager` 公开方法改为 `async fn`（`generate_did_key*`、`attach_did_key`、`generate_did_peer`、`create_did`、`issue_*`、`SelfIdentityManager::list/load/history/active_did` 等）；同步纯本地访问器保持同步。宿主 `KeyVault` 不再依赖线程阻塞假设。 | `src/core.rs`、`src/lib.rs`、`src/self_identity.rs`、契约 §3/§4/§10、bindings、chain-sdk/AIMail 调用点 | `tests/host_vault_async.rs`：使用真正异步、依赖 runtime 的 KeyVault 完成签名/生成/查询；`cargo check --workspace` 确认无 `block_on_future` 残留；并发异步测试 |
| H-09 | 补齐绑定：Node 增加 `verify_vc`/`verify_vp`/`sign_delegation_authorization`；Python 增加 `sign_delegation_authorization`；两者增加 handler 回调（按 D-02）；Node 时间戳改 `u64`；Node wrapper 增加 disclosure 错误码；Python 修正异常继承（或修正运行时）与补全 `.pyi`；增加 `py.typed`；按 D-07 在契约明确 host vault/resolver 为 Rust-only 有限子集。 | `bindings/python`、`bindings/node`、契约 §8.3、发布包 | `bindings/python/tests/test_contract.py`、`bindings/node/__test__/contract.test.ts`：verify/delegation/handler/timestamp/error code/异常继承/类型 stub；跨语言对拍 |

### 3.2 Medium

| ID | 修复方案 | 回归测试 |
|---|---|---|
| M-01 | 引入严格的 RFC3339 解析器（建议 `time` 或手写严格 parser），解析为 epoch instant 后比较；非法格式、非 UTC/带偏移按 RFC3339 正常解析，但拒绝不可解析值；检查 `expirationDate` 时必须字段存在且合法。补充 offset、小数秒、非法字符串、边界时刻测试。 | `tests/verification_edge_cases.rs` |
| M-02 | 不改变 `verify_vp` 签名（避免立即破坏 API），在契约 §6.2 明确："调用方必须自行比较 `vp.domain` 与期望 domain；SDK 只验证 domain 已进入签名输入"。后续可提供 `verify_vp_with_options`；测试展示 domain 不匹配时调用方检查的行为。 | 契约测试 + `tests/verification_edge_cases.rs` |
| M-03 | 解析 `proof.verification_method`：必须指向 issuer/holder 文档中的 verification method，并校验 `controller == issuer/holder`、VC 要求 `assertionMethod`、VP 要求 `authentication`；`DidResolver` 返回的 `document.id` 必须等于被解析 DID；拒绝未知/不支持 proof type。 | `tests/verification_edge_cases.rs`、`tests/base_verification.rs` 扩展 |
| M-04 | 抽出 `validate_sd_structure(vc)`：若存在 `_sd` 则必须存在 `_sd_alg` 且为支持算法；`verify_vc` 和 `verify_vp` 都调用；当 disclosures 存在但 VC 无 `_sd` 时明确拒绝/按规则处理。 | `tests/selective_disclosure.rs` 扩展 |
| M-05 | 校验 disclosure 必须绑定到具体 VC 的 `_sd`；允许不同 VC 同名属性；在 `VpVerificationResult` 增加逐 VC 结果/归属字段（如 `credential_disclosures: Vec<Vec<Disclosure>>` 或新的每 VC 结构）；`build_vp_selective` 与校验共用分组规则，拒绝构建校验必失败的 VP。 | `tests/selective_disclosure.rs`、契约/绑定类型测试 |
| M-06 | 统一为 BLAKE2b-256：修正 `docs/DidSdk-Interface-Contract.md:718`、`docs/selective-disclosure-interop.md:54`、`src/keyvault_core/signing_input.rs:69` 注释；新增/更新跨语言 VP-SD 完整签名向量（含真实 `vc_hash`）。 | `tests/vectors.rs`、chain-sdk parity 测试 |
| M-07 | 新增 `DidSdkConfig::from_toml_file(path) -> Result<DidSdkConfig, DidSdkError>` 和可选的 `from_toml_str`，内部包装 `[did_sdk]` 表；更新示例注释和契约 §8.1；移除/使用 `toml` 依赖。 | `tests/config.rs`：示例文件、缺失文件、未知字段、错误语法 |
| M-08 | 在 `index::load`、`FileKeystore::unlock`、`sign_checked`、`MemoryKeystore::sign_checked`/`derive_key` 统一校验 `namespace.allowed_algorithm() == algorithm`；错误保持 `AlgorithmMismatch`。 | `tests/keyvault_core.rs` 扩展 |
| M-09 | 为每个 namespace 强制 local-id 格式：Ed25519 为 `did_key_<multibase>`，ChainAccount 为合法 SS58；解析失败返回 `InvalidKeyFormat`，不能静默跳过。必要时给索引增加公钥字段以支持非 self-describing id。 | `tests/keyvault_core.rs`：交换文件、非法 local-id、错误公钥 |
| M-10 | 增加跨进程文件锁（例如 `fs2`/`fd-lock`）保护索引读改写；或改为每 key 独立索引+合并。索引缺失但目录存在 `.enc` 文件时报错而非静默空索引；generate/delete 失败时避免半事务状态。 | `tests/keyvault_core.rs` 多进程/并发测试、索引丢失测试 |
| M-11 | 默认移除明文 VC 迁移；如确需兼容，配置显式 `allow_plaintext_import` 且导入时校验 VC proof。`list_vcs` 遇到损坏/不可解密文件返回明确错误；增加 `list_vcs_lenient`（或等价 API）给宿主选择容忍策略。 | `tests/vc_encryption.rs`、`tests/selective_disclosure.rs` |
| M-12 | 按 D-08：固定 DID Peer POC 说明并修正 numalgo 1 哈希不变量（哈希覆盖的生成器/文档与解析校验一致）；契约明确不宣称标准兼容，numalgo 2 标明简化格式。若后续改为规范实现，单独排期并加规范向量。 | `tests/did_methods.rs`：哈希校验、文档 id/哈希一致、失效文档拒绝 |
| M-13 | release workflow 所有 checkout 显式 `ref: ${{ github.event.inputs.tag || github.ref }}`；新增 preflight 检查 tag 与 Cargo/pyproject/package.json/package-lock 版本一致；publish 依赖 preflight；发布前运行核心测试、跨语言测试和绑定测试；CI 将两个 binding crate 纳入 lint/test。 | `.github/workflows/*`、`scripts/check-release-version.sh`、CI 测试 |
| M-14 | 明确 proof 签名覆盖范围：将 `type`/`created`/`verification_method`（或至少 `verification_method`）纳入签名输入的新版本，或明确文档排除并让验证拒绝不一致 metadata；未知 proof type 拒绝；为签名失败/credential 失败/过期/解析失败填充稳定 `reason` 枚举或字符串。 | `tests/verification_edge_cases.rs`、`tests/delegation_authorization.rs` |
| M-15 | 在 `build_vp`/`build_vp_selective`/`verify_vp`/`sign_delegation_authorization` 等入口校验 challenge/domain/ID/type/hash：拒绝 CR/LF、空值、非 DID/非十六进制 hash、非法 SS58；长期引入长度前缀或 `VP-v2`/签名对象新版本。 | `tests/verification_edge_cases.rs`、`tests/did_parsing.rs`、负向注入测试 |
| M-16 | `build_vp_selective` 以 `bundle.vc` 为准或要求 `request.credential` 与 `bundle.vc` 完全一致（比较 id/anchor_id/hash）；可选在构建前调用 `verify_vc`，提供 strict 选项。 | `tests/selective_disclosure.rs` |

### 3.3 Low

| ID | 修复方案 | 回归测试 |
|---|---|---|
| L-01 | 检查已有密码文件权限（Unix），拒绝 group/other 可读；`resolve_keyvault_password` 区分 `VarError::NotUnicode`；密码文件读取加大小上限。无依赖环境下终端 prompt 无法保证无回显，已在代码中记录为限制。 | `tests/keyvault_core.rs` 权限/环境变量测试 |
| L-02 | 用 `Zeroizing`/drop guard 覆盖 `derive_key` 失败、明文解密失败、seed 生成失败等路径；密码缓冲使用 zeroize 而非 `fill(0)`。 | 代码审查 + 尽可能的 zeroization 测试/审计注释 |
| L-03 | `account_id_to_ss58` 返回 `Result` 或断言 prefix <= 16383；`decode_prefix` 限制合法首字节范围。 | `tests/keyvault_core.rs` 边界 prefix 测试 |
| L-04 | 将 Argon2/文件 IO 移出全局 `unlocked` 锁，锁外解锁后二次检查插入。 | 并发/延迟测试或代码审查 |
| L-05 | 在 `DidSdkError` 中保留密码/格式错误语义（新增或细分 variant），避免 `InvalidPassword`/`InvalidKeyFormat` 全部降级；同步绑定错误映射。 | `tests/user_rejected.rs`/错误映射测试 |
| L-06 | VC id 加入随机 nonce（或随机 UUID）避免同秒同内容碰撞；保留 anchor_id 与 id 的派生规则。 | `tests/vc_encryption.rs` 同秒签发唯一性 |
| L-07 | 明确 local DID 索引的进程生命周期：持久化身份由 Self Identity state store 提供，重启后通过 `attach_did_key` 重建；`did:peer:1` 文档缓存新增 `register_did_document` 供宿主恢复。 | `tests/did_methods.rs`、`tests/self_identity_state.rs` |
| L-08 | 清理 Client/Server 注释、未使用 `toml`/features、过期 `.gitignore` 路径和忽略的旧 `.node` 文件；避免旧文件被 `npm pack *.node` 打包。 | CI 残留扫描 + 文档检查 |
| L-09 | `cross-lang-vectors.sh` 运行前清理 dist、固定构建参数；增加脚本内版本校验。 | cross-lang workflow |
| L-10 | CI 不再排除绑定 crate 的 clippy/test；增加 Python/Node 绑定测试任务。 | `.github/workflows/ci.yml`、`cross-lang.yml` |
| L-11 | `resolve_did` 在返回 `DidRecord` 前校验 did:key/did:peer 格式，非法返回 `DidResolutionFailed`/`None`。 | `tests/did_parsing.rs` |
| L-12 | 决定 `build_vp*` 是否要求 VC 已通过 `verify_vc`（提供 strict 构建入口）；`verify_vc` 增加 issuanceDate 未来时间检查。 | `tests/verification_edge_cases.rs` |
| L-13 | `sign_delegation_authorization` 先校验 active signer 为 did:key 再触发 handler；统一参数校验顺序。 | `tests/delegation_authorization.rs` |

## 4. 测试与验证缺口补全方案

### 4.1 新增/扩展测试文件

> **Round-2 status:** 下表是首轮整改时的计划清单。当前树没有独立的 `tests/host_vault_async.rs`、`tests/keyvault_failures.rs`、`tests/verification_contract.rs`、`tests/fuzz_did_parse.rs`、`tests/fuzz_vc_vp.rs`；相应覆盖已分布到 `tests/base_factories.rs`、`tests/local_dids.rs`、`tests/keyvault_core.rs`、`tests/base_verification.rs`、`tests/verification_edge_cases.rs`、`tests/did_parsing.rs`、`tests/did_methods.rs`、`tests/vp_limits.rs` 等现有文件。`tests/vectors` 覆盖 VP-SD 真实 source 与 SD v2 固定 digest；DID Peer 覆盖位于 `tests/did_methods.rs`。不得把本表当作当前文件清单。

| 测试文件/位置 | 覆盖 ID | 重点 |
|---|---|---|
| `tests/consent.rs` | H-02, H-03, L-13 | 默认失败、显式 AutoConfirm、拒绝路径、VC 签发确认、绑定回调 |
| `tests/sd_canonical.rs` | H-01, M-04, M-05, M-15 | JCS/边界/类型/盐长度/跨 VC 归属/新行注入 |
| `tests/did_parsing.rs` | H-04, L-11, M-12 | 畸形 DID、多字节、无 panic、DID Peer 哈希不变量 |
| `tests/verification_edge_cases.rs` | M-01, M-02, M-03, M-14, L-12 | RFC3339、domain、verificationMethod、proof type、reason |
| `tests/self_identity_state.rs` | H-05, H-06, L-07 | 重启、撤销、切换、历史、restore 校验、并发、持久化 |
| `tests/keyvault_failures.rs` | M-08, M-09, M-10, L-01..L-04 | 非法组合、交换文件、索引丢失、并发、权限、错误路径 |
| `tests/config.rs` | M-07 | `[did_sdk]` TOML 加载、错误处理 |
| `tests/verification_contract.rs` | M-02, M-06, M-14 | 契约例、BLAKE2b、reason、逐 VC 结果 |
| `bindings/python/tests/test_contract.py` | H-09, H-02 | verify/delegation/handler/异常继承/时间戳/错误码/stub |
| `bindings/node/__test__/contract.test.ts` | H-09, H-02 | verify/delegation/handler/timestamp/error code |
| `tests/fuzz_did_parse.rs` / proptest | H-04 | 所有 DID 输入不 panic |
| `tests/fuzz_vc_vp.rs` / proptest | M-01, M-03, M-14, M-15 | VM/proof/failure 路径不 panic、结果确定 |
| `tests/vectors/*` | H-01, M-06, M-12 | SD v2、VP-SD 完整示例、DID Peer 向量 |
| `scripts/check-release-version.sh` | M-13 | tag 与四个版本字段一致性 |

### 4.2 测试矩阵补全重点

```text
cargo test --locked --workspace --exclude did-sdk-python --exclude did-sdk-node
cargo clippy --locked --workspace --exclude did-sdk-python --exclude did-sdk-node --all-targets -- -D warnings
# 绑定
( cd bindings/python && maturin build --release --out dist )
python -m pytest bindings/python/tests
( cd bindings/node && npm ci && npx napi build --platform --release && npm test )
# 跨语言金向量
bash scripts/cross-lang-vectors.sh
# 版本一致性（新增）
bash scripts/check-release-version.sh v0.5.0
```

### 4.3 发布前门禁

- tag 必须匹配 Cargo workspace/crate、`bindings/python/pyproject.toml`、`bindings/node/package.json`、`bindings/node/package-lock.json`。
- release workflow 必须 checkout 指定 tag，而不是触发分支。
- 发布前必须执行核心测试、跨语言测试、Python/Node 测试；任一失败不得发布。
- 发布资产仍为 Rust/Python/Node × 4 平台；绑定补齐后从同一 tag 构建。
- 发布后校验资产数量、SHA256SUMS 与 release 页面。

## 5. 实施批次与验收门

### Batch 0：决策与契约（不改变行为）

- 确认 D-01～D-09，更新 `docs/DidSdk-Interface-Contract.md`、`docs/selective-disclosure-interop.md`、`docs/DidSdk-Interface-Contract` 的错误/确认/状态章节和版本策略。
- 确认 breaking change 的版本号为 `0.5.0`。
- 验收：契约中不再出现与本方案冲突的旧表述；决策有明确记录。

### Batch 1：核心安全与验证正确性

- H-01、H-02、H-03、H-04；M-01、M-02、M-03、M-04、M-05、M-06、M-14、M-15、M-16。
- 验收：新增负向测试全部通过；SD v2 固定 digest 向量与跨语言 VP-SD 向量通过；无 panic/畸形输入测试通过；契约和文档同步。

### Batch 2：Self Identity

- H-05、H-06、M-12、L-07、L-13。
- 验收：状态存储重启测试、撤销/切换/历史不变量、restore 校验、DID Peer 哈希测试通过。

### Batch 3：KeyVault 与宿主集成

- H-07、H-08、M-08、M-09、M-10、L-01～L-05。
- 验收：非法组合/交换文件/跨进程索引/宿主 vault 约束测试通过；文档明确同步 API 约束。

### Batch 4：绑定

- H-09、H-02/H-03 的绑定桥接、L-10。
- 验收：Python/Node API 对拍、handler 回调、异常/类型/时间戳/错误码测试通过；发布包可安装并完成 verify/delegation/confirm 流程。

### Batch 5：配置、发布与清理

- M-07、M-13、L-08、L-09、L-11、L-12。
- 验收：配置示例可加载；release preflight 测试通过；tag 与版本一致；绑定纳入 CI；CI/发布工作流全绿。

## 6. 兼容性与迁移

- **SD v2**：旧 `_sd_alg` 默认拒绝；如需保留旧 VC，只在显式 legacy 模式验证并标记为不安全。chain-sdk、interop 文档和金向量必须同步。
- **确认模型**：无 handler 的行为由"自动批准"变为"失败"；所有示例/测试需显式安装 `AutoConfirmHandler` 或策略 handler。Python/Node 绑定用户需按新 API 安装回调。
- **Self Identity**：`SelfIdentityState` 增加 `Inactive`（若采用）或等价历史语义；`rotate`/`activate`/`revoke`/`restore` 语义更新；持久化 store 的 API 和迁移方式需要和 chain-sdk/AIMail 同步。
- **绑定**：Node/Python 新增 API 和 handler 回调；Python 异常类型/类型声明修复；host vault/resolver 的 Rust-only 限制写入契约。
- **发布**：`0.5.0` 是破坏性版本；chain-sdk/chain-owner 的 pin 和集成测试随后更新。

## 7. 未纳入本方案的远期工作

- DID Peer 规范级（numalgo 1/2）完整实现；本方案仅修 POC 不变量并明确非标准兼容。
- 完整 DID/VC/VP 的第三方互操作认证、外部安全审计和真实链/HSM 联调。
- 绑定层对自定义 host `KeyVault`/`DidResolver` 的完整桥接（本方案声明为 Rust-only 有限子集）。

---

本方案对应的实现已作为 `0.5.0` 版本线的修复批次落地；D-01～D-09 已按当前版本直接覆盖实施，并使用 Rust、Python、Node 与跨语言向量测试验证。

## 8. 实施验证记录

- Rust：`cargo test --locked --workspace --exclude did-sdk-python --exclude did-sdk-node` 全通过（含核心库、KeyVault、DID、SD、自身份、绑定契约对应 Rust 侧测试）。
- Lint/格式：`cargo fmt --all -- --check`、`cargo clippy --locked --workspace --all-targets -- -D warnings` 通过。
- Python：`maturin build --release --locked`、wheel 安装后 `pytest bindings/python/tests` 全通过（含 handler、verify、delegation、异常层次、u64 时间戳）。
- Node：`npm ci`、`npx napi build --platform --release --cargo-flags=--locked`、`npm test` 全通过。
- 跨语言：`bash scripts/cross-lang-vectors.sh` 通过。

## 9. 第二轮审计整改状态

[Code-Audit-Report-Round2.md](Code-Audit-Report-Round2.md) 记录了前次整改后的二次审计发现。当前代码与契约更新已处理的部分包括：结构化确认请求（签名摘要/长度、完整 VP、授权 values、原始 claims 与 disclosures）；Node handler 安全同步包装、`unref`、`SigningFailed` 映射与 Python 具名异常；`did:peer:1` 规范单 key 文档校验；DID、哈希形式与 SS58 校验；TOML/Node 未知字段拒绝；`store_vc` 保留 disclosures 及明文/披露名冲突拒绝；FileKeystore OS 锁、跨实例索引重载、缓存失效与空密码拒绝；VC 钱包 `create_new` 初始化、缺失元数据失败关闭、私密文件策略与 CSPRNG 错误；VP 大小/数量上限及构建器/验证器共享披露分组；`proof.created` 的 advisory 说明；Self Identity revision CAS、store 重载、File store OS 锁、5 秒读刷新 TTL 与 `refresh()`、撤销不可恢复、lineage 校验、显式导入的错误传播/去重及失败 key 清理；绑定层 `registerDidDocument`/`register_did_document`、稳定错误码和 Rust-only 范围声明；跨语言 VP-SD 固定向量已使用真实 VC hash/disclosures source，并新增 SD v2 固定 digest 向量。`ci.yml` 的 Rust job 也执行 `scripts/cross-lang-vectors.sh`，绑定测试由独立 `cross-lang` workflow 与 CI 共同覆盖。

以下项仍按 POC 或设计限制记录，不应视为已修复：FileKeystore 与 VC 钱包在 async 路径中同步执行 Argon2id、文件 I/O 和锁等待，FileKeystore 每次操作重载/重写 O(N) 索引，Self Identity 在 TTL 到期或变更时仍需全量 reconcile；Self Identity 状态与备份仍为未加密、未认证的 JSON；Node 回调必须同步，Python 回调在 GIL 下同步执行；Self Identity 及自定义 host `KeyVault`/`DidResolver` 注入仍为 Rust-only；第三方互操作认证、外部安全审计、真实链/HSM 联调以及发布 tag/下游 pin 不在本轮文档范围内。二次审计报告仍是上述剩余项的权威清单；本计划先前的完成表述不代表第二轮报告的全部发现均已闭环。

补充：Node 开发依赖（升级到 `vitest@3.2.7` 后仍存在的 `vitest`/`tinypool` 等告警）仅影响本地构建/测试工具链，`npm audit --omit=dev` 的生产依赖集为 0；发布包不携带 `node_modules`。
