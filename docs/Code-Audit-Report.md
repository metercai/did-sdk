# did-sdk 代码深度审计报告

| 项目 | 内容 |
|---|---|
| 仓库 | `/Users/metercai/Desktop/chains/did-sdk` |
| 审计提交 | `7253016`（main） |
| 审计日期 | 2026-12-18 |
| 审计范围 | Rust core、`keyvault_core` 内部模块、Python/Node 绑定、工作流与发布工程、契约与实现一致性 |
| 审计方法 | 源码静态审查、契约对照、针对性测试与临时探针测试、构建/测试结果核验 |
| 限制 | 未进行形式化验证、真实链/节点联调、HSM 或真实宿主 `KeyVault` 测试；未进行第三方外部审计 |
| 修复计划 | [Code-Audit-Remediation-Plan.md](Code-Audit-Remediation-Plan.md) |

## 1. 执行摘要

**总体风险：高。** 在已审计范围内没有发现"远程直接提取私钥"或"无需密钥伪造任意签名"级别的漏洞，核心密码学原语、KeyVault 加密文件格式、Ed25519 验签和 VC/VP 签名输入的集中实现总体正确，现有测试全部通过。但发现了多处会影响核心安全承诺或生产可靠性的问题，建议先修复：

1. 选择性披露哈希输入没有字段边界/类型编码，能产生哈希碰撞式的披露替换（H-01）。
2. 未安装 `RequestHandler` 时确认逻辑默认放行，且 VC 签发完全没有经过 handler（H-02、H-03）。
3. 不可信的 `did:peer:` 输入可触发 panic（H-04）。
4. Self Identity 状态只存在内存中，重启后会把已轮换/撤销的 DID 重新当作 Active 身份；`activate`/`revoke`/`restore` 的状态机也不一致（H-05、H-06）。
5. 宿主 `KeyVault` 注入路径对 KeyId 格式、active DID/key 一致性存在隐含假设；同步桥接对异步宿主 vault 存在死锁风险（H-07、H-08）。
6. 已发布的 Node 绑定缺少 VC/VP 校验和委托授权接口，Python 绑定也缺少部分核心接口和正确的类型/异常信息（H-09）。

风险统计：**High 9、Medium 16、Low 13**（Critical 0）。具体见下文。

## 2. 高风险发现

### H-01 选择性披露哈希输入不唯一，披露内容可替换

**严重度：High**

证据：

- `src/keyvault_core/sd.rs:33-51`：`disclosure_hash` 计算 `base64url(salt) || base64url(name) || base64url(value)`，字段之间没有长度前缀或分隔符。
- 同一实现中 `normalized_value` 对字符串取原始 UTF-8，对其他 JSON 值取紧凑 JSON。
- `src/sd.rs:143-164`、`src/lib.rs:489-505` 校验时只比较哈希是否出现在 `_sd` 集合中。
- `docs/selective-disclosure-interop.md` 和契约 §5.3 也固定了该公式。

问题：

1. **字段边界歧义**：同一个盐下，`("foo", "Alice")` 与 `("fooAli", "ce")` 的拼接前缀相同，可产生相同哈希。持有披露数据的调用方可以在不改变 `_sd` 哈希的情况下更换披露的 name/value。
2. **JSON 类型歧义**：`Value::String("false")` 与 `Value::Bool(false)` 的 normalized 字节相同；`"123"` 与数字 `123`、`"null"` 与 `null` 同理。校验方若对类型敏感，可能被类型混淆绕过。
3. **盐长度未校验**：`Disclosure::hash_string` 接受任意长度的 base64url 盐，校验路径没有强制 16 字节；盐/name 边界也可移动。

影响：破坏"加盐哈希把每个被披露声明绑定到发行方 `_sd`"这一核心承诺，可能造成声明名称/值/类型替换、策略判断错误。建议：

- 使用明确的规范化序列化（例如对 `[salt, name, value]` 做 canonical JSON/JCS，或对每个字段做长度前缀）定义哈希输入。
- 校验时强制盐为恰好 16 字节、base64url 规范编码。
- 由于这是 wire format 变化，需要与 chain-sdk、interop 契约和金向量同步升级。

### H-02 未安装确认 handler 时默认自动批准

**严重度：High**

证据：

- `src/core.rs:46-81`：`confirm_challenge`、`confirm_vp`、`confirm_authorization` 在 `current_handler()` 为 `None` 时全部返回 `Ok(())`。
- 契约 §2.5（`docs/DidSdk-Interface-Contract.md:245-246`）明确："the SDK always routes these decisions through the handler"；§4.3 也声明每个签名路径都会先询问 handler。
- `bindings/python` 和 `bindings/node` 都没有暴露 `set_request_handler`/`RequestHandler`，因此绑定使用者只能走默认放行路径。

影响：默认构造的 `DidSdk` 在签名、VP 出示、发行授权等操作上不需要任何用户确认；用户/宿主若忘记安装 handler，会静默批准。对用户侧的"用户同意"承诺构成直接违背。建议：

- 无 handler 时失败关闭（返回 `UserRejected`、`Unsupported` 或专门的 `ConfirmationUnavailable`），强制显式安装策略 handler。
- 将 `AutoConfirmHandler` 作为显式的开发/测试选项，而不是默认行为。
- 为 Python/Node 增加确认回调桥接，否则绑定用户无法满足确认模型。

### H-03 VC 签发完全绕过用户确认

**严重度：High**

证据：

- `src/lib.rs:256-284`（`issue_vc_local`）直接调用 `vault.sign_checked` 生成 issuer proof，没有调用 `confirm_*`。
- `issue_self_asserted_vc` / `issue_selective_vc`（`src/lib.rs:773-788`）均走该路径。
- 契约 §4.3 说 "Every signature path first asks the installed handler for confirmation"。

影响：即使宿主安装了会拒绝请求的 handler，签发 VC 仍会在无确认的情况下完成；这与用户同意模型和审计轨迹不一致。建议：为 VC issuer proof 增加独立的 handler 决策（例如 `on_vc_issue`），或明确从契约中删除"每个签名路径"承诺并在 API 上标记签发为无确认操作。推荐前者。

### H-04 畸形 `did:peer:` 输入可触发 panic

**严重度：High**

证据：

- `src/did.rs:95-103`（`resolve_peer`）：先检查 `rest.len() < 2`，随后对 `rest` 执行 `split_at(1)`；如果首字节是多字节 UTF-8，仍会 panic。
- `src/did.rs:179-188`（`public_key_from_did`）：完全没有长度检查就执行 `split_at(1)`；输入 `"did:peer:"` 直接 panic。
- 可达路径：`verify_vc` 的 issuer（`src/lib.rs:362`）、`verify_vp` 的 holder（`src/lib.rs:427`）、`verify_with_did`（`src/lib.rs:740`）、`attach_did_key`（`src/lib.rs:616`）。
- 已用临时探针验证：`public_key_from_did("did:peer:")` 在 `byte index 1 is out of bounds` 处 panic。

影响：验证方处理攻击者提供的 VC/VP 或 DID 字符串即可让进程崩溃；在 FFI 绑定中会变成异常或进程终止，属于远程 DoS。建议：使用 `strip_prefix`/`chars().next()` 验证 ASCII numalgo 后再切分，所有失败返回 `DidResolutionFailed`；增加畸形 DID 与多字节前缀测试。

### H-05 Self Identity 状态机与重启语义不一致

**严重度：High**

证据：

- `src/self_identity.rs:137-168`：`ManagerState` 只存在内存中，`SelfIdentityManager::new` 不加载持久状态。
- `src/self_identity.rs:462-508`：`refresh_from_vault` 只根据 KeyVault 中的 key **添加**新身份；没有持久化的撤销/历史信息。
- `src/self_identity.rs:242-299`（rotate）、`:302-358`（activate）、`:362-389`（revoke）、`:393-405`（history）。

已确认的具体缺陷：

1. **重启复活**：生成 A、rotate 到 B 后，销毁 manager 并用同一个 KeyVault 重建，`list()` 会得到两个 Active 身份 A 和 B，A 的撤销状态和 A→B 的 lineage/history 全部丢失。
2. **activate 复活已撤销 DID**：`activate` 不检查目标历史记录的 `state`；把已 `Revoked` 的历史 DID 重新设为 `Active`。
3. **activate 把当前身份留在 history**：`activate` 选中历史目标后没有将其从 history 移除，导致 history 包含当前身份；后续 rotate 会继续产生重复历史。
4. **revoke 历史 DID 失败**：`revoke` 使用 `state.history.get_mut(self_id)`，但 history 以 lineage root 为 key。rotate 后用新的 current `self_id` 撤销旧 DID 会返回 `SelfIdentityNotFound`。
5. **refresh 不清理缺失 key**：KeyVault 中删除 key 后，状态中的身份仍返回 Active。

影响：撤销不再可靠，历史记录/lineage 不准确；重启后的身份语义与契约 §10.3 冲突。建议：把 lineage/revocation/history 元数据持久化到受保护的存储；refresh 需要 reconcile 并移除/标记失效身份；revoke 与 activate 统一按 lineage 解析；`activate` 移除目标 history 并拒绝已撤销目标；为重启、撤销、切换、历史不变量增加回归测试。

### H-06 Self Identity backup/restore 无完整性或绑定校验

**严重度：High**

证据：

- `src/self_identity.rs:407-427`：`restore` 只做 `serde_json::from_slice` 然后整体替换 `ManagerState`。
- 没有校验 `key_id` 是否存在于 KeyVault、是否位于 manager 的 namespace、公钥是否等于 `active_did` 编码的公钥，也没有校验 lineage 自洽性。
- 契约 §10.3 明确要求 restore 后必须按记录的 key/DID 绑定验证。

影响：被篡改/过期/跨 namespace 的备份可把任意 key/DID 标记为 Active；结合 H-05 的 refresh 逻辑，错误身份会被直接使用。现有测试甚至允许用空 vault 恢复出身份，说明缺少负向验证。建议：恢复前逐条验证 KeyVault 公钥、namespace、DID 绑定和 lineage 不变量；给备份增加认证（例如 MAC/签名）或明确文档要求宿主保护备份，否则至少要做到读取时校验。

### H-07 宿主 KeyVault 注入路径存在 KeyId/DID/active 状态假设

**严重度：High**

证据：

- `src/lib.rs:569-577` + `src/lib.rs:928-933`：`generate_did_key` 通过 `did_from_key_id` 把 KeyId 的 local id 直接拼成 `did:key:{local_id}`，没有调用 `vault.public_key` 重新编码。
- `src/types.rs:218-225` 明确说明 `LocalDid.key_id` 不要求是 `did:key` multibase 字符串；因此使用自定义 KeyId 布局的宿主 vault 会生成错误/无法绑定的 DID。
- `src/lib.rs:684-690`：`sign_with_did_key` 直接使用 `active_key()`，不检查 active DID 是否存在。
- `src/lib.rs:300-323`：`active_key()` 在没有任何 active key 时会从 `ClientDid` namespace 中取排序第一的 key，或者直接生成一个新 key；没有 active DID 时仍能签名。
- `src/lib.rs:325-331`：`set_active` 先写 `active_did`，再通过 `block_on_future` 写 `core.active_key`，两个读取方分别读两个锁；并发时可能出现 DID 与 key 不一致。

影响：自定义宿主 vault 无法生成有效的 did:key；在无 active DID、重启后或并发操作时，可能用旧 key/错误 key 完成签名，产生 holder/issuer 与 proof 不匹配的凭证。建议：生成 did:key 必须从 `vault.public_key` 编码，不能解析 KeyId；`sign_with_did_key` 必须要求 active DID 存在，不能扫描/自动生成 key；active DID 与 key 合并为一个原子状态结构；禁止在签名路径隐式创建 key。

### H-08 同步 API 使用 `block_on_future`，宿主异步 `KeyVault` 可能死锁

**严重度：High（条件性：取决于宿主 vault 实现）**

证据：

- `src/core.rs:85-90`：`block_on_future` 使用 `futures::executor::block_on`。
- 使用位置包括 `src/lib.rs:266`（issue 的 active key）、`:275`（issue 签名）、`:330`（set_active）、`:603`/`:649`/`:679`（attach/peer/generate）、`src/self_identity.rs:462-484`（refresh）。
- 这些同步 API 可以合法地从 async 运行时线程调用；契约允许宿主注入任意 `KeyVault`，但没有限制其后端必须是 synchronous/async-lock。

影响：宿主 vault 若使用 Tokio、网络、定时器或需要 runtime 的异步 I/O，在 Tokio worker 中调用 `block_on` 可能阻塞该 worker 并死锁，或与单线程 runtime 冲突。建议：将这些 API 改为完整 async；或明确要求宿主 vault 必须能在任意线程通过 `block_on` 完成，并增加对应测试；长期方案是禁止同步桥接进入密码学/IO 热路径。

### H-09 Python/Node 绑定与 core 契约存在实质差距

**严重度：High**

证据：

- Node 绑定（`bindings/node/src/lib.rs`）没有 `verify_vc`、`verify_vp`、`sign_delegation_authorization`；生成的 `bindings/node/index.d.ts` 也不含这些接口。
- Python 绑定没有 `sign_delegation_authorization`；Python 运行时虽有 `verify_vc`/`verify_vp`，但 `_did_sdk.pyi` 未列出这些方法及多个新方法（`generate_did_key_with_label`、`list_local_dids`、`attach_did_key`、`set_active_did`、`sign_with_did`、`verify_with_did` 等）。
- 两个绑定都没有安装 handler、宿主 `KeyVault` 或 `DidResolver` 的入口。
- Python 运行时异常类（`bindings/python/src/lib.rs:24-27`）都是 `PyRuntimeError` 的直接子类，但 `_did_sdk.pyi` 把 `UserRejectedError`/`NotFoundError` 声明成 `DidSdkError` 子类；`except DidSdkError` 捕获不到运行时异常。
- Node 多处时间戳使用 `u32`（`bindings/node/src/lib.rs:310,484,497,513`），Rust/Python 使用 `u64`。
- Node `wrapper.js:10` 的错误码前缀没有覆盖 `DisclosureHashMismatch`/`DisclosureDuplicate`/`DisclosureMissing`/`SdAlgUnsupported`。
- `bindings/python` 没有 `py.typed` 标记。

影响：契约声称绑定暴露同一 single DidSdk 表面，但已发布的 Node 包无法校验 VC/VP 和生成委托授权；Python 类型/异常契约错误会让调用方误判错误；两个语言的用户都无法安装确认 handler，确认安全承诺在绑定场景下失效。建议：统一补齐绑定 API 与类型声明；修正异常继承/时间戳宽度/错误码；引入 `py.typed`；为 handle/vault/resolver 提供桥接或明确绑定仅支持有限子集并在契约中声明。

## 3. 中风险发现

### M-01 VC 过期时间按字符串字典序比较，且接受非法日期

**严重度：Medium**

证据：`src/lib.rs:396-399` 将 `expirationDate` 字符串与 `rfc3339_utc(now)` 直接按 `<=` 比较；`src/vc.rs:339-358` 只负责生成格式。已用探针确认：`expirationDate: "not-a-date"` 的已签名 VC 仍返回 `verified=true`。带时区偏移、非 `Z` 结尾、带小数秒的日期可能被错误排序。建议：严格解析 RFC3339 为时间点，非法格式拒绝，不要做字符串比较；补充 offset/fraction/非法日期测试。

### M-02 `verify_vp` 不校验 domain，API 没有 expected_domain

**严重度：Medium**

证据：`src/lib.rs:416-457` 只比较 `challenge`；`domain` 仅作为签名输入的一部分，不在 API 外验证。调用者没有参数可以强制期望 domain。建议：增加 `expected_domain`（或 verification options）并校验；至少契约要明确要求调用者自行比较 `vp.domain`。

### M-03 proof.verificationMethod/type 未校验，resolver 文档与 DID 绑定未验证

**严重度：Medium**

证据：`src/lib.rs:368-394`、`:431-463` 只使用 `proof.jws`；`proof.type_`、`proof.verification_method` 被忽略。`src/did.rs:140-163` 取文档中第一个有公钥的 verification method，不检查 `controller`、`authentication`/`assertion_method`；`src/lib.rs:342-351` 使用 resolver 返回文档时不验证 `document.id == did`。建议：按 `verificationMethod` 精确选 key，校验 controller 与 assertion/auth 关系，校验 document id；拒绝不支持的 proof type。

### M-04 SD 结构校验存在缺口

**严重度：Medium**

证据：`src/sd.rs:111-127` 在无 `_sd` 时立即返回空集合，不检查 `_sd_alg`；`verify_vp` 仅在 `disclosures` 为 `Some` 时执行 `sd_hashes`（`src/lib.rs:489-495`）；`verify_vc` 完全不校验 `_sd_alg`/`_sd`。因此带有非法 `_sd_alg` 或无 `_sd` 的 VC 仍可能通过某些验证路径。建议：对每个 VC 做独立的 SD 结构校验，`_sd_alg` 必须存在且为支持算法（当 `_sd` 存在时），并让 `verify_vc` 与 `verify_vp` 语义一致。

### M-05 多 VC 的 disclosure 重复名与归属校验不一致

**严重度：Medium**

证据：`src/lib.rs:489-505` 使用全局 `names` HashSet，任一同名披露会被拒绝；匹配时使用 `hash_sets.iter().any(...)`，不绑定到特定 VC。`build_vp_selective`（`src/lib.rs:188-248`）按请求逐个选择，不阻止跨 VC 同名，因此可能生成 verify_vp 自己拒绝的 VP。建议：按 VC 维度校验 disclosure 归属，允许不同 VC 出现同名属性，并在 `VpVerificationResult` 中保留逐 VC 归属；构建端和验证端共用同一规则。

### M-06 文档与实现的 `vc_hash` 算法不一致

**严重度：Medium**

证据：`docs/DidSdk-Interface-Contract.md:718` 与 `docs/selective-disclosure-interop.md:54` 说 VP-SD 的 `vc_hash` 是完整 VC JSON 的 SHA-256；代码实际使用 BLAKE2b-256（`src/vc.rs:428-435`），`src/keyvault_core/signing_input.rs:69` 的注释也写 SHA-256。契约 §7.1 又正确列出 BLAKE2b，形成自相矛盾。建议：明确 BLAKE2b-256（与现有代码/金向量一致）并修正所有文档/注释，增加跨语言 VP-SD 签名向量。

### M-07 配置示例不能直接反序列化为 `DidSdkConfig`

**严重度：Medium**

证据：`did-sdk.toml.example:1-14` 使用 `[did_sdk]` 和 `[did_sdk.key_vault]` 表；`src/config.rs:44-54` 的 `DidSdkConfig` 需要顶层 `vc_storage_path`/`key_vault`。仓库没有公开 TOML 加载器；直接把示例 `toml::from_str::<DidSdkConfig>` 会忽略 `did_sdk` 表并得到默认值（已用临时探针确认）。同时 `Cargo.toml` 的 `toml` 依赖在 `src` 中未被使用。建议：增加 `DidSdkConfig::from_toml_file` 包装并明确 `[did_sdk]` 结构，或把示例改成顶层字段并删除未使用的 `toml` 依赖。

### M-08 KeyVault 在 unlock/sign_checked 不校验 namespace×algorithm 合法性

**严重度：Medium**

证据：`src/keyvault_core/file_keystore/mod.rs:268-277` 只比较文件头与索引记录，不校验 `namespace.allowed_algorithm()`；`:444-475` 的 `sign_checked` 只比较索引中的算法与调用者期望，不校验该 namespace 的合法算法；`index.rs:100-121` 加载索引时也不检查合法组合。`generate` 有检查（`:315-321`），但 `unlock`/签名路径没有。建议：在索引加载、unlock、`sign_checked` 及 `MemoryKeystore` 的对应入口统一校验合法组合。

### M-09 KeyVault 对非标准 local-id 跳过 key-id 绑定校验

**严重度：Medium**

证据：`src/keyvault_core/file_keystore/mod.rs:214-230` 只有 `did_key_` 前缀才校验 Ed25519 公钥；`:232-240` 对 `ss58_to_account_id` 失败的情况静默跳过。`index.rs:100-121` 允许任意非空 local id。加密文件的 AAD 只覆盖 magic/version/namespace/algorithm/salt（`format.rs:43-55`），不覆盖 `key_id`。建议：对每种 namespace 强制 local-id 格式，或在索引中保存公钥并在 unlock 时校验；不能静默忽略解析错误。

### M-10 KeyVault 多进程下索引存在丢失更新和半事务状态

**严重度：Medium**

证据：`src/keyvault_core/file_keystore/mod.rs:53-70` 只在构造时加载索引；`:342-350` generate 写文件后保存整份索引；`:426-437` delete 先删文件再保存索引；`index.rs:88-90` 缺少 `index.json` 时返回空索引。文件级原子写不能保护读-改-写竞态。建议：增加跨进程文件锁、合并/重载索引，或每个 key 单独索引；对索引丢失提供恢复/拒绝策略。

### M-11 明文 VC 迁移破坏加密钱包完整性；列表读取静默跳过损坏文件

**严重度：Medium**

证据：`src/vc.rs:129-148` 对以 `{` 开头的文件按明文解析并重新加密，不验证来源/签名；本地写权限攻击者可替换钱包文件，SDK 会在无密码的情况下接受伪造内容。`src/vc.rs:205-243` 对无法解密/解析/读取的文件只记录 warn 并跳过，`list_vcs` 返回不完整结果而不报错。建议：移除明文迁移或至少要求宿主显式 opt-in 并校验 VC proof；列表路径遇到损坏文件应返回明确错误或提供 strict/lenient API。

### M-12 did:peer:1 哈希不覆盖最终文档；did:peer:2 编码为简化格式

**严重度：Medium（互操作/正确性）**

证据：`src/did.rs:47-66` 构造 `did:peer:1` 时先对 id 为 `"did:peer:1"` 的 seed 文档求 BLAKE2b，随后生成最终 `did:peer:1z...` 文档但不重新计算/校验哈希；`resolve_peer` 对缓存文档也不校验哈希。`did:peer:2` 直接使用 `did:peer:2z<key>`，没有遵循标准 numalgo 2 的 purpose/service 编码。建议：按 DID Peer 规范生成和验证 numalgo 1/2；若保留 POC 简化，明确写入契约且不要宣称标准兼容。

### M-13 发布工作流存在 tag/ref 与版本一致性风险，且缺少发布前测试门禁

**严重度：Medium**

证据：`.github/workflows/release.yml:7-12` 支持 `workflow_dispatch` 指定 tag，但各 job 的 `actions/checkout@v4`（`:38`、`:69`、`:108`、`:157`）没有 `ref`，会检出触发分支而非输入 tag；publish 却用输入 tag 命名 release（`:216`）。包版本分布在 Cargo/pyproject/package.json/package-lock，没有工作流校验 tag 与四处版本一致。release 只 depends on 构建 job，不运行测试/校验（`needs` 在 `publish`）。CI 又显式排除两个绑定 crate 的 clippy/test。当前 `v0.4.1` tag/资产实际构建于 `b433634`，而 `main` 的 `7253016` 已把 Python 包改为 abi3-py38 并保留版本 `0.4.1`；现有 release 资产与 main 内容不一致，下一次发布必须升级版本或显式重打 release。建议：checkout 显式使用目标 tag，增加版本/tag 一致性检查、发布前测试门禁，并把绑定纳入 lint/test。

### M-14 proof 元数据未签名，验证失败 reason 不完整

**严重度：Medium**

证据：`src/vc.rs:420-426` 计算 VC 哈希时直接移除整个 proof；`src/lib.rs:368-394` 验证 proof 时只使用 `jws`，因此 `proof.created`、`proof.verification_method`、`proof.type` 可被修改而不影响验证结果。`verify_vc`/`verify_vp` 在签名校验失败（但解码/输入合法）时不设置 `reason`；`verify_vp` 的多项失败可能互相覆盖 reason。建议：明确哪些 proof 字段必须纳入签名/验证；未知 proof type 拒绝；失败时填充稳定的原因枚举/字符串。

### M-15 换行分隔的签名输入缺少字段格式约束

**严重度：Medium**

证据：`src/keyvault_core/signing_input.rs` 的多组布局用 `\n` 直接连接调用方字符串；`verify_vp`/`build_vp` 未拒绝 `challenge`/`domain` 中的 `\r`/`\n`，`sign_delegation_authorization` 等也未拒绝字段中换行。若恶意方提交含换行的 challenge/domain/ID，可能产生不同字段组合但相同待签名字节，削弱上下文绑定。建议：在 API 边界拒绝换行、空值和不符合 DID/哈希语法的字段；长期使用长度前缀或新版本布局。

### M-16 `build_vp_selective` 使用调用方 VC，而非钱包中按 anchor_id 取出的 VC

**严重度：Medium**

证据：`src/lib.rs:203-219` 按 `request.credential.anchor_id` 取出钱包中的 disclosures，但最终签名和放入 VP 的是调用方传入的 `request.credential`，没有与 `bundle.vc` 比较。调用方可构造同 anchor_id 的修改版 VC 与钱包中的旧 disclosures 组合；虽然 `verify_vp` 通常会因 issuer proof 失败而拒绝，但钱包完整性/展示策略没有被 SDK 强制。建议：要求传入 VC 与 `bundle.vc` 一致（或直接使用 `bundle.vc`），并在构建 VP 前验证 VC 的 issuer proof（可选策略）。

## 4. 低风险与代码卫生

| ID | 严重度 | 发现 | 证据与建议 |
|---|---|---|---|
| L-01 | Low | 密码文件权限/提示符/环境变量错误处理 | `src/keyvault_core/fsutil.rs` 仅新建时设置 0600，读取已有文件不检查 ownership/permissions；`password.rs:61-72` 的 `Prompt` 会回显密码；`src/config.rs:84-88` 把所有 `env::var` 错误当作未设置，非 UTF-8 环境变量可能意外触发自动生成。建议检查权限、无回显输入、区分 `VarError::NotUnicode`。 |
| L-02 | Low | 错误路径上的密钥材料未及时清零 | `file_keystore/mod.rs:131-138`、`:153-166`、`:295-300`、`:333-339` 在 `?` 提前返回时跳过 `zeroize`；`memory_keystore` 的部分路径同理。建议使用 `Zeroizing`/drop guard。 |
| L-03 | Low | SS58 前缀校验不完整 | `crypto/ss58.rs:47-55` 对 prefix > 16383 静默截断；`decode_prefix` 接受任意首位含 `0x40` 的值。建议限制 0..=16383 与合法首字节，返回错误。 |
| L-04 | Low | 全局 `unlocked` 写锁覆盖 Argon2/文件 IO | `file_keystore/mod.rs:360-365` 等方法在持有锁时执行耗时解压。多线程并发下影响延迟/吞吐；建议锁外解锁并二次检查。 |
| L-05 | Low | 错误映射丢失密码/格式语义 | `src/core.rs:104-127` 把 `InvalidPassword` 映射为 `SigningFailed("invalid password")`、`InvalidKeyFormat` 映射为 `InvalidArgument`；调用方无法可靠区分错误类型。 |
| L-06 | Low | 同一秒内相同内容 VC 的 id/anchor_id 冲突 | `src/vc.rs:393-401` 的 id 由 issuer+秒级时间+claims 生成；同一秒重复签发相同内容会得到相同 id/anchor_id，覆盖钱包条目。建议加入随机 nonce。 |
| L-07 | Low | did:peer:1 文档和 DidSdk 本地 DID 索引仅内存 | `DidSdk.docs`、`local_keys`/`local_dids` 不持久化；重启后 did:peer:1 文档丢失、本地 DID 需重新 attach。建议持久化或明确生命周期。 |
| L-08 | Low | 旧 Client/Server 残留与未使用配置 | `src/core.rs:1`、`src/types.rs:1`、`src/server_request.rs:43`、`src/error.rs:25` 等注释仍提 Client/Server/mode；`Cargo.toml` 的 `toml` 依赖和 `device-keystore`/`server-keystore` feature 未使用；`.gitignore` 仍列已删除的 python-server/node-server 路径；本地存在忽略的旧 `did-sdk-client.*.node`。建议清理以免误导和误打包。 |
| L-09 | Low | 跨语言脚本可能测试旧 wheel，构建未锁定 | `scripts/cross-lang-vectors.sh:18-29` 构建到 dist 后用通配符安装，未清理旧 wheel；`maturin build`/`napi build` 未统一使用锁定构建。建议清空 dist 并增加 `--locked`/版本断言。 |
| L-10 | Low | 绑定 crate 被排除在 clippy/test 之外 | `.github/workflows/ci.yml:22,29` 排除 `did-sdk-python`、`did-sdk-node`，绑定只由 node/python workflow 编译，不经 lint/单测；建议增加绑定专用 lint/类型检查。 |
| L-11 | Low | `resolve_did` 仅按前缀判定有效性 | `src/lib.rs:79-88` 对任意 `did:key:*`/`did:peer:*` 字符串返回 `DidRecord`，不解析验证；与后续解析 API 行为不一致。建议先解码校验。 |
| L-12 | Low | VP 构建不验证 VC proof，verify_vc 不校验 issuanceDate | `build_vp`/`build_vp_selective` 可以直接签入未验证/已过期的 VC；`verify_vc` 只检查 expiration，不检查 issuanceDate 是否未来。建议提供 strict 构建选项/明确契约。 |
| L-13 | Low | `sign_delegation_authorization` 在 did:key 检查前询问用户 | `src/lib.rs:882-895` 先 `confirm_authorization`，随后才检查 signer 是否为 did:key；用户确认一个随后必然失败的操作。建议先做本地校验再触发 handler。 |

## 5. 测试与验证缺口

当前 `cargo test`、`cargo clippy`、Python/Node 测试以及契约金向量测试整体通过，但对以下安全边界缺少回归测试：

- 畸形 DID：`did:peer:`、`did:peer:é`、无文档 `did:peer:1`、非法 multibase。
- 过期时间：非法字符串、时区偏移、小数秒、边界相等；`issuanceDate` 未来时间。
- 签名语义：错误 holder/issuer 签名时的 reason、proof.type/verificationMethod 不匹配、多 key/多 controller DID 文档。
- 用户确认：未安装 handler、发行 VC 时 handler 拒绝、绑定回调。
- SD：盐长度错误、字符串/布尔/数字类型混淆、字段边界碰撞、跨 VC 同名属性、无 `_sd` 时的 `_sd_alg`。
- Self Identity：重启后 lineage/撤销状态、activate 已撤销 DID、通过 current self_id revoke 历史、restore 空 vault/篡改备份、并发 rotate/activate。
- KeyVault：同 namespace 文件交换、非法 namespace/algorithm 组合的 unlock、index 丢失/并发写、密码文件权限、错误密码的各入口行为。
- 发布/绑定：tag 与版本一致性、Node/Python 绑定 API 对拍、异常继承/类型声明、时间戳宽度、错误码。
- 建议增加基于 `proptest` 的 DID/VC/VP JSON 解析与验证属性测试，以及跨语言 VP-SD 全流程向量。

## 6. 已确认做得正确的部分

- **KeyVault 文件加密**：KVLT 文件使用 23 字节头作为 AEAD AAD、每文件随机 salt/nonce、Argon2id（64 MiB、t=3、p=1）、ChaCha20-Poly1305，解码校验 magic/version/namespace/algorithm/长度，并有 no-panic proptest。
- **密钥隔离**：没有私钥导出 API；`Keypair` 不实现 `Clone`/`Serialize`/`Debug`；`DerivedSecret` 不透明且析构清零；`sign_checked` 在正常生成/查询路径校验 namespace 与算法。
- **密码学原语**：Ed25519 使用 `verify_strict`；did:key 严格要求 0xED01 + 32 字节公钥；sr25519 的 `substrate` context 一致；BLAKE2b 向量正确；SS58 checksum 使用 BLAKE2b-512("SS58PRE" || prefix || account)[0..2]。
- **签名输入集中化**：VC/VP、授权、治理签名布局集中在 `keyvault_core::signing_input`，有 Rust/Python/Node 金向量；哈希函数有跨语言 parity 测试。
- **选择性披露基础原语**：16 字节 CSPRNG 盐、每属性独立盐、SHA-256 哈希公式、`_sd_alg` 精确匹配、VC 与 disclosures 同一加密信封；现有测试覆盖篡改和重复。
- **分层与依赖**：`keyvault-core` 已是 did-sdk 内部模块；未发现 chain/subxt 反向依赖；绑定/发布矩阵已覆盖 Rust/Python/Node × 4 平台。
- **现有测试**：Rust 核心测试、KeyVault 19 项测试、Python 10 项测试、Node 9 项测试和主要金向量均通过。

## 7. 建议修复顺序

1. **立即（阻止安全承诺继续被破坏）**：H-01（SD 哈希规范）、H-02（确认失败关闭）、H-03（VC 签发确认）、H-04（DID panic）、H-05/H-06（Self Identity 持久化与状态机/restore）。
2. **高优先级（发布前）**：H-07（host vault DID/key 绑定）、H-08（同步桥接）、H-09（绑定 API 补齐）、M-01/M-02/M-03/M-04/M-05。
3. **Next release 前**：M-06～M-16、KeyVault 并发/索引加固、配置示例与发布 workflow 一致性。
4. **持续**：L 类硬化、清理 Client/Server 残留、补充负向/并发/属性测试。

---

本报告基于截至 `7253016` 的代码与选定测试结果；临时探针测试未写入仓库。报告中的高/中/低分级按"对用户安全承诺、信任边界和发布正确性的影响"划分，不替代外部安全审计或正式威胁建模。
