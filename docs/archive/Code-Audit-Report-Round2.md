# did-sdk 修复后二次深度审计报告

| 项目 | 内容 |
|---|---|
| 审计对象 | `did-sdk` @ `7671aae`（版本 `0.5.0`，工作区干净） |
| 审计日期 | 2026-12-18 |
| 审计范围 | Rust core、`keyvault_core`、Self Identity、Python/Node 绑定、测试、CI/release、契约与互操作文档 |
| 审计方式 | 源码审查、已有测试/构建复跑、定向边界探针、并发/性能测量、文档与计划对照；本次只读审计未修改实现 |
| 结论 | **不建议以“修复完成/可生产发布”收口。** Critical 0；发现 **High 9**、**Medium 13**；另有若干 Low/工程卫生项。前次 38 项整改的代码修复基本存在，但存在新的绑定、用户确认、DID 文档、KeyVault 并发/缓存、钱包初始化、Self Identity 持久化和拒绝服务问题。 |
| 验证基线 | Rust 112 tests、Python 16 tests、Node 15 tests、`cargo fmt --check`、`cargo clippy --workspace --all-targets`、`scripts/cross-lang-vectors.sh` 均通过 |

> 说明：上述测试通过不代表修复闭环。本次发现的多个问题正好位于现有测试未覆盖的失败路径、并发路径和真实进程生命周期中。

## 1. 执行摘要

1. 前次 9 个 High 的代码修复均已出现；按代码/契约存在性，38 项中约 34 项已实现，4 项仍是 Partial（M-10、M-14、L-08、L-09）。但 M-05、M-15 在边界闭环上也只能算 Partial，且计划中多处声称存在的回归测试/向量文件并不存在。
2. 新发现的最严重问题集中在三处：
   - **Node 绑定 handler 桥接**：handler 抛出异常、返回 `undefined` 或非 JSON 值会直接杀死 Node 进程；仅安装 handler 也会使进程无法正常退出。
   - **用户确认内容不完整**：签名消息、`payload_summary`、VP domain/disclosures、授权 vc_hash/operator/timestamp、选择性签发被隐藏的属性都不在 handler 可见数据中。
   - **FileKeystore / VC 钱包 / Self Identity 的并发一致性**：跨实例缓存不复用磁盘最新索引，已删除 key 仍可签名；锁可在 10 秒后被盗用；钱包首次初始化存在密码/盐竞争；Self Identity 持久化无版本/CAS，旧备份或并发 manager 可以恢复已撤销身份。
3. 性能上存在实测瓶颈：FileKeystore 的 Argon2/fsync/等待锁在 async worker 上同步执行，过期锁可使 runtime 停顿超过 10 秒；`verify_vp` 的披露归属为 O(V×D) 且没有数量上限；Self Identity 每次读都全量 reconcile。
4. 未发现私钥直接导出、私钥未授权访问、或在没有密钥情况下伪造签名的 Critical 级问题；但 `did:peer:1` 的保留文档校验存在一项“额外 verification method”信任绕过，见 R2-H03。

## 2. 修复程度（对照前次 38 项）

### 2.1 已落地代码/契约

- H-01 SD v2 哈希、H-02 无 handler 失败关闭、H-03 `on_vc_issue`、H-04 DID 解析防 panic、H-05/H-06 Self Identity 状态与恢复框架、H-07 active DID/key 统一、H-08 去除 `block_on_future`、H-09 绑定补齐均有对应实现。
- M-01/M-03/M-04/M-05/M-06/M-07/M-08/M-09/M-11/M-12/M-13/M-16 的主要代码修复存在。
- L-01～L-13 的主要代码/脚本项存在（L-01 的终端无回显仍是已记录限制）。

### 2.2 仍为 Partial/未闭环

| 项 | 状态 | 证据 |
|---|---|---|
| M-05 | Partial | `build_vp_selective` 仍可为自己构造的 VP 生成 `verify_vp` 必然拒绝的结果（重复 VC/重复披露归属）。 |
| M-10 | Partial | 跨进程写锁已加，但读取仍使用进程启动时缓存的 index；`FileKeystore::new` 只加载一次（`src/keyvault_core/file_keystore/mod.rs:53-70`），`list_keys` 使用内存 index（`:444-457`）。 |
| M-14 | Partial | `proof.created` 不在签名输入中，也未做任何校验；`verify_vc` 仍对改变 `created` 的 VC 返回 verified。 |
| M-15 | Partial | `validate_did_field` 只检查 `did:` 前缀和无空白（`src/lib.rs:74-82`），拒绝不了 `did:`/`did:web:` 这类空方法；`delegate_operator` 未做 SS58 校验（`:1066-1068`）。 |
| L-08 | Partial | 旧 feature/注释/`.gitignore` 已清理，但仍有未使用的 `futures`、`anyhow`、`tracing-subscriber`、`serial_test` 等依赖。 |
| L-09 | Partial | `cross-lang` 已清理 wheel 并使用 `--locked`，但 `release.yml`/`python.yml` 的 `maturin` 构建参数仍未加 `--locked`；`cross-lang` 脚本也没有脚本内版本断言。 |

### 2.3 验证债务与计划过述

以下计划中列出的文件/用例实际不存在，或只部分覆盖：

- 声明存在但仓库不存在的测试文件：`tests/host_vault_async.rs`、`tests/keyvault_failures.rs`、`tests/verification_contract.rs`、`tests/fuzz_did_parse.rs`、`tests/fuzz_vc_vp.rs`。
- H-08 缺少真正依赖 runtime 的异步 host vault 测试；H-07 缺少自定义 `KeyId` 布局 host vault、空 active、并发测试；H-05/H-06 缺少 `import_existing_keys`、删除 key 后 refresh、并发 rotate、重复当前/当前在 history/篡改 lineage 测试。
- M-06 没有带真实 `vc_hash` 的跨语言 VP-SD 固定向量；`tests/vectors/signing_vectors.json` 的 `vp_sd_v1` 仍使用 `"dh"`/`"h1"`/`"h2"` 占位。
- 没有 SD v2 固定 digest 向量；`tests/sd_canonical.rs` 主要验证不等式/字段边界，无法防止 type tag/长度前缀被整体改动。
- 没有 Node handler 抛异常、返回 `undefined`/BigInt/Promise、进程退出测试；没有跨实例 FileKeystore 缓存一致性测试；没有 VC 钱包 `.vc_meta` 丢失/并发初始化测试。
- 计划第 185 行“D-01～D-09 已按当前版本直接覆盖实施，并使用 ... 测试验证”的表述，超出了实际测试覆盖。

## 3. 高优先级发现（High）

### R2-H01 — Node 绑定 handler 桥接可杀死进程或阻止进程退出

**位置**：`bindings/node/src/lib.rs:57`、`:65`、`:325-334`

Node 绑定使用 `ThreadsafeFunction<JsRequestHandlerEvent, ErrorStrategy::Fatal>`，并通过 `call_async` 等待 Js 回调结果；回调返回值又直接转换为 `serde_json::Value`。

- 回调抛出异常（例如 `throw new Error("boom")`）会触发 `threadsafe_function.rs:749` fatal path，进程以 `SIGABRT`/退出码 134 终止。
- 回调返回 `undefined`（常见于只做副作用、忘记 `return` 的 Js handler）同样会因不能转换为 `serde_json::Value` 而 abort。
- 返回包含 BigInt 等非 JSON 值的对象也会在转换时 panic/abort。
- 即使回调正常返回，`ThreadsafeFunction` 没有被 `unref`；在 Node 中安装 handler 后，完成 `signWithDidKey` 的脚本仍保持事件循环，无法自然退出。无 handler 的同一脚本会正常退出。

**影响**：任何 handler 异常、写错的返回值或普通 UI 回调遗漏 return，都可能杀死承载钱包/签名的宿主机进程；核心转储存在暴露解密后钱包材料的风险。handler 回调由调用方输入驱动，具备拒绝服务条件。

**建议**：不要对用户回调使用 `Fatal`；改用 `CalleeHandled` 或安装 JS 包装层把异常/无效值统一转为显式拒绝；接收 `JsUnknown` 后显式转换；必须管理 ThreadsafeFunction 生命周期（`unref`/替换/释放），并增加抛出异常、`undefined`、BigInt、Promise 和进程退出测试。

### R2-H02 — 用户确认回调没有绑定到被授权的数据

**位置**：`src/lib.rs:886-894`（签名确认）、`:232`/`:302`（VP 确认）、`:1005-1011`/`:1080-1086`（授权确认）、`src/core.rs:42-62`、`src/server_request.rs:47-73`、`src/types.rs:13-20`

当前 handler 能得到的信息不足以实施知情同意：

- 签名：`sign_with_key_id` 只传 `ctx.purpose` 和 `requestor`；`message` 和 `SigningContext.payload_summary` 均未传入。`payload_summary` 在 Rust、Python、Node 中都是死字段。
- VP：`on_vp_request` 只有 `credential_types` 和 `challenge`，没有 domain、holder、VC 列表、披露属性集合。
- 授权：`on_authorization_request` 只有字段名、purpose、requestor，没有 `vc_hash`、`delegate_operator`、`timestamp` 等实际签名值。
- 选择性与普通签发：`on_vc_issue` 在 `split_selective_claims` 之后调用，选择性属性已从 `credentialSubject` 移出，handler 只看到 `_sd` 哈希，看不到将要放入披露集合的属性名和值。

**影响**：虽然每个签名路径都会调用 handler，但 handler 无法区分“无害目的 + 恶意载荷”。调用方可以提供一个 UI 友好的 purpose，实际签名任意消息、任意 vc_hash、任意披露集合或任意委托字段。用户同意这一安全控制因此实质失效。

**建议**：把 handler 参数升级为结构化事件，包含 signer DID、purpose、requestor、payload_summary 与 message digest/bytes、VP holder/domain/challenge/VC 列表/披露属性、authorization 的实际字段值、VC 原始 claims 与派生 disclosures。同步更新 trait、契约、Python/Node 事件和测试。0.5.0 已是破坏性版本，应在此时完成。

### R2-H03 — `did:peer:1` 保留文档可加入未绑定 verification method

**位置**：`src/did.rs:98-116`、`:234-295`、`src/lib.rs:948-962`、`:437-441`

`did:peer:1` generator hash 只覆盖第一 verification method 的 `publicKeyMultibase`（`validate_peer1_document`），没有要求文档是规范的单 key 文档。保留文档中额外加入 attacker key、controller 指向 peer DID、并列入 `assertionMethod` 后，`register_did_document` 接受文档；使用该额外 VM 签名的 VC 通过了 `verify_vc`，`verified=true`。

**影响**：能提供或修改保留 `did:peer:1` 文档的一方，可以让一个与 generator key 无关的 key 被验证为合法 issuer。它破坏了“篡改的保留文档会被拒绝”的安全承诺；这属于本地文档信任绕过，不是私钥导出。

**建议**：要求 `did:peer:1` 文档严格等于规范的单 VM 文档：唯一 ID `{did}#key-1`、受支持的 Ed25519 类型、controller=DID、`publicKeyMultibase` 等于 generator 值、authentication/assertion 仅引用该 VM、无额外 VM/service；或改为对 canonical 全文文档做哈希。增加额外 VM、controller/type 修改和额外 assertion 引用测试。

### R2-H04 — FileKeystore 跨实例缓存导致删除的 key 仍可签名、新 key 不可见

**位置**：`src/keyvault_core/file_keystore/mod.rs:53-70`、`:263-286`、`:402-426`、`:444-457`、`:459-490`

- `FileKeystore::new` 只加载一次 index，`list_keys` 使用内存 index；另一个实例 `generate` 的 key 对 A 实例不可见。
- `unlocked` cache 在 hit 时直接返回（`ensure_unlocked`），`sign` 不重新检查磁盘 index。实例 A 已解锁 key 后，实例 B 删除该 key，A 仍能签名，且 `list_keys` 仍显示。
- 同实例 `delete` 与 `sign` 也存在缓存/删除时序窗口。

**影响**：跨进程撤销/删除不生效；新 key 不可见还会导致共享 Self Identity 状态的 manager 把仍存在的身份判为 missing 并标记 Revoked。`index.lock` 使读者误以为具备多进程一致性，但只保护写路径。

**建议**：读/签名前在文件锁下重载或校验 index；签名至少确认 key 仍存在于磁盘 index；`unlocked` cache 需要主动失效策略或明确限制 FileKeystore 只能单实例使用并删除多进程承诺。

### R2-H05 — FileKeystore index 锁可被错误地抢占

**位置**：`src/keyvault_core/fsutil.rs:17-19`、`:116-160`、`:162-193`

锁是普通文件 + mtime 过期判断：

- 持有者超过 10 秒未更新即被认为 stale，而总等待超时是 15 秒；无 heartbeat/lease 续期。
- `remove_stale_lock` 采用“读取-检查-删除”两步，删除前无原子 compare-and-delete/fencing；慢持有者可能被抢锁。
- 使用 `std::thread::sleep` 在 async worker 上等待，等待期间还可能持有异步 index write 锁。

**影响**：并发生成/删除可能丢失 index 更新，留下不可见 key 或让两个进程同时进入写区。实测构造一个遗留 `.index.lock` 后，`generate` 等待约 10,010ms，runtime ticker 停顿约 10,012ms。

**建议**：改用操作系统 advisory lock（或带续期/租约和 fencing token 的锁），将等待改为真正异步；或在同步 FileKeystore 前明确 single-process 限制。

### R2-H06 — VC 钱包首次初始化的密码/盐竞争，以及 `.vc_meta` 丢失时静默重建

**位置**：`src/vc.rs:256-277`（`.vc_password`）、`:292-314`（`.vc_meta`）

- `resolve_vc_password` 与 `load_or_create_salt` 都采用“先 `exists()` 再 `atomic_write` 覆盖”。两个进程同时首次初始化时可能各自生成不同的密码/盐，后写者覆盖先写者，随后写入的 VC 文件使用彼此不兼容的密钥，重启后部分或全部 VC 无法解密。
- 若 `.vc_meta` 丢失但钱包中已有 `.json` VC 文件，SDK 会静默创建新盐并继续运行；已有 VC 立即变成不可解密，且后续新 VC 会混用新盐。探针确认：删除 `.vc_meta` 后重新构造 SDK 不报错，`get_vc` 才返回 `VC decryption failed`，同时新 `.vc_meta` 已被创建。

**影响**：并发首次启动或元数据文件丢失可造成不可逆的钱包数据不可读；这是数据完整性问题，而非仅错误信息问题。

**建议**：首次创建应使用 `create_new` 原子创建并用竞争中胜出的值读回（KeyVault 密码路径已采用类似策略）；若发现已有 VC 文件而盐/密码元数据缺失，应直接失败并指示恢复路径。同步增加多进程初始化竞争和缺失 `.vc_meta` 测试。

### R2-H07 — Self Identity 持久化无跨进程锁/版本，恢复旧备份或并发 manager 可以复活已撤销身份

**位置**：`src/self_identity.rs:199-220`、`:233-240`、`:554-562`、`:810-819`

- `FileSelfIdentityStateStore` 只有单次读/原子写，没有锁或 revision/CAS；`SelfIdentityManager` 的 `mutations` mutex 是实例级的。
- 探针和审计确认：`backup()` 后 `revoke()`，再 `restore(old backup)` 可以把它恢复为 Active；两个 manager 共享同一文件时，一个 revoke、另一个基于旧快照 rotate/commit 可以覆盖撤销结果，使已撤销 DID 再次成为 Inactive/Active 历史。
- `restore` 在获取 `mutations` 锁之前就完成结构/绑定校验（`:554-562`），校验期间其他写操作可能改变状态，随后 backup 覆盖当前状态。
- 备份没有 HMAC/签名；如果备份来源不可信，`restore` 只验证 key/DID 绑定，不能验证历史/撤销事实的完整性。

**影响**：违反“Revoked 不能 activate”的状态机安全不变量；在共享文件或恢复旧备份的场景下，可以重新启用已撤销身份。

**建议**：为状态存储增加 revision/CAS 或跨进程排他锁，在每次 mutation 中重载并比对；恢复时把当前 Revoked 记录作为不可变 tombstone 合并/拒绝回退；视备份为不可信输入时增加认证。补充多 manager、并发 rotate/restore、撤销后恢复测试。

### R2-H08 — `verify_vp` 披露归属无上限且为 O(V×D)，可被大 VP 放大为拒绝服务

**位置**：`src/lib.rs:632-671`

当前验证对每个 disclosure 扫描全部 VC 的 `_sd` hash 集合，没有 VC 数量、disclosure 数量、JSON 大小或总工作预算上限。实测：

- 100 VCs / 8,000 disclosures：约 37.7ms（无 disclosures 约 7.0ms）；
- 500 VCs / 20,000 disclosures：约 305.6ms（约 276ms 花在归属扫描上，约 10M 次查找）；
- 单个 disclosure 的平均成本随 VC 数从约 1.9µs 上升到约 13.8µs。

**影响**：攻击者可以提交一个自身持有密钥签名的巨大 VP（每 VC 也自签），在验证方产生 CPU/内存放大，属于远程可触发的验证 DoS 面。

**建议**：加入 VC/disclosure/总字节数上限；建立 `hash -> [credential_index]` 映射使归属为 O(V+D) 或 O(D) 查找；在限制范围内保留重复/歧义拒绝语义；增加大输入基准和安全限制测试。

### R2-H09 — 内置 FileKeystore 在 async 路径中执行阻塞 Argon2、std::fs 与同步锁等待

**位置**：`src/keyvault_core/file_keystore/mod.rs:263-396`、`:459-490`；`src/keyvault_core/fsutil.rs:116-160`；`src/vc.rs:145-240`；`src/self_identity.rs:201-219`

`KeyVault` trait 是 async 的，但 FileKeystore/VC wallet/File state store 在 async 方法内部执行同步文件 IO、Argon2id 和 `std::thread::sleep`；生成后 `public_key` 还会触发第二次 Argon2 解锁。

实测：

- 当前线程 runtime 上 `generate` 约 129ms，期间 ticker 最大间隔约 132ms；
- 遗留 `.index.lock` 使 `generate` 等待约 10,010ms，runtime 同步停顿约 10,012ms；
- 10 个身份的 manager 冷启动约 1.02s；
- 两个并发冷解锁各自执行 KDF（约 110ms、各 64MiB），存在 thundering-herd。

**影响**：即使调用方没有使用 `block_on_future`，内置后端仍会在 Tokio worker 上阻塞，造成延迟抖动、并发吞吐下降，恶意或陈旧锁文件可放大为服务停顿。

**建议**：将 Argon2、文件 IO、锁等待整体 `spawn_blocking` 或改为异步文件 IO；为 FileKeystore 提供 singleflight/解锁缓存；在契约中明确 POC 限制，若面向服务器必须使用异步 host KeyVault。

## 4. 中优先级发现（Medium）

### R2-M01 — `build_vp_selective` 仍能构造自身验证器必然拒绝的 VP

**位置**：`src/lib.rs:258-295`、`:632-671`

传入同一已存 VC 两次（即使 `disclose` 列表不同）时，构建器生成两个 VC 副本和两个披露集合；验证阶段每个披露 hash 同时命中两个 VC 的 `_sd`，返回 `DisclosureAmbiguous`。探针已复现：`build_vp_selective` 成功，`verify_vp` 报 DisclosureAmbiguous。M-05 声称“构建器与验证器共用分组规则”未闭环。

**建议**：在构建前拒绝重复 credential（按 anchor_id/vc_hash）、合并重复请求，或预运行与验证器相同的归属算法；增加回归测试。

### R2-M02 — `proof.created` 仍不在签名输入中，且未明确声明为不可信

**位置**：`src/types.rs:473-484`、`src/vc.rs:575-609`、`src/lib.rs:434-460`

`IssuedVc-v1` 仅覆盖 `vc_hash_without_proof`；`verify_vc` 只检查 `proof.type`、`verificationMethod`、`jws`。任何把 `proof.created` 改成 0 或其他值的 VC 仍返回 verified=true（探针已确认）。契约未说明 `created` 是 advisory/untrusted。

**建议**：在 v2 签名对象中纳入 proof options（或至少明确并验证 `created`），或者在契约/API 中明确其不可信且从安全决策中排除，并增加变异测试。

### R2-M03 — Self Identity restore 的结构校验不完整

**位置**：`src/self_identity.rs:707-780`、`:730-778`

`validate_state_structure` 只验证 current 的 lineage 存在、history 条目的 lineage 映射一致、每条 lineage 至多一个当前身份；它没有要求每个被 history/identity 引用的 lineage 恰好有一个 current，也没有检查 lineage root 的存在性和自指关系。探针确认：把两个身份的 lineage 互指成环后，`restore` 仍成功。计划要求的“当前在 history/篡改 lineage/重复当前”负向测试也存在缺口。

**建议**：强制 lineage 根存在且自指、每个 lineage 恰好一个 current、所有引用可达且无环；在 `restore` 与 `open` 均执行；补齐结构负向测试。

### R2-M04 — `import_existing_keys` 吞掉 vault 错误，且同一 DID 的重复 key 可能产生重复记录

**位置**：`src/self_identity.rs:503-518`、`:491-501`

`did_for_key` 的任何错误都被 `Err(_) => continue` 忽略，包括 IO/解密/密码错误，而不是只跳过明确不支持的算法；`known_dids` 在循环前构建后不更新，两个 vault key 若解析到同一 DID，会都插入 `imported`，但 state 中后写覆盖前写。

**建议**：仅对明确 unsupported 情况跳过，其余错误传播；导入时同时更新 known key/DID 集合，拒绝重复 DID；增加失败 host vault 与别名 key 测试。

### R2-M05 — `[did_sdk]` TOML 和 Node 配置忽略未知字段/拼写错误

**位置**：`src/config.rs:12-27`、`:44-75`、`bindings/node/src/lib.rs:206-227`

Serde 默认忽略未知字段；`vc_storage_pth`、`[did_sdk.key_vault].wrong_field`、Node 的 `keyVaultPasswrod` 等拼写错误会静默回落到默认值（含默认 `allow_auto_generate_password = true`）。Python 绑定拒绝未知 override，Node 不拒绝，跨语言不一致。计划明确承诺 unknown-field 测试，但缺失。

**建议**：配置结构加 `#[serde(deny_unknown_fields)]`；Node override 校验并报错；补齐 TOML/Node/Python 负向测试。

### R2-M06 — 绑定缺少 `register_did_document`，且 Self Identity 完全不可用

**位置**：`bindings/python/python/did_sdk/_did_sdk.pyi:18-141`、`bindings/node/index.d.ts:32-74`、`src/lib.rs:948-962`、`src/self_identity.rs:233-820`、`docs/DidSdk-Interface-Contract.md:1061-1063`

Rust API 暴露了 `register_did_document`，且 L-07 将其作为重启恢复 `did:peer:1` 文档的正式途径；但 Python/Node 都没有该方法，也没有 SelfIdentityManager 绑定。契约声称绑定暴露单一 `DidSdk` surface，且只明确 host vault/resolver 为 Rust-only，未声明 Self Identity 缺失。

**建议**：为两个绑定补齐 `register_did_document`/`registerDidDocument` 与 Self Identity 生命周期（至少打开、generate/load/rotate/history），或在契约 §8.3 明确列为 Rust-only 并说明绑定无法恢复 `did:peer:1`。

### R2-M07 — `store_vc` 会丢弃已有 disclosures

**位置**：`src/lib.rs:146-148`、`src/vc.rs:165-167`

对同一 VC/anchor 先 `store_vc_with_disclosures` 再 `store_vc`，后者写入空 disclosures，`list_disclosable_attributes` 变空，`build_vp_selective` 后续返回 `DisclosureMissing`；无提示。

**建议**：同一 anchor 有既有 bundle 时保留 disclosures，或拒绝覆盖/显式提供替换语义；增加测试。

### R2-M08 — Self Identity 读路径持有全局 mutations 锁并对全部身份做 vault 校验

**位置**：`src/self_identity.rs:308-331`、`:461-462`、`:544-545`、`:600-705`、`:233-240`

`list`/`load`/`active_did`/`history`/`backup` 每次都会获得全局 `mutations` 锁，执行 `list_keys`，并对所有 current/history 记录逐一调用 `vault.public_key`；冷启动时首次调用 FileKeystore 会触发每个 key 的 Argon2 解锁。`active_did` 这样的单个查询也会做全量 reconcile。

**建议**：为 reconcile 增加 TTL/显式刷新模式，按需只验证目标身份，或缓存已验证的 key/DID 映射；读路径避免持有写互斥锁。

### R2-M09 — DID 解析没有 memoization，VP/VC 验证存在重复序列化

**位置**：`src/lib.rs` 验证路径、`src/vc.rs` 哈希函数

100 个相同 `did:web` VC 的验证产生了 101 次 resolver 调用（holder + 每 VC）；每个 VC 还经历 `vc_hash`、`vc_hash_without_proof`（clone）和 `_sd` 重复解析。大 VP 成本线性叠加。

**建议**：单次验证调用内缓存 DID document、VC hash 和 `_sd` 集合；避免为哈希而 clone 整个 VC；对同一 issuer 复用解析结果。

### R2-M10 — FileKeystore 每 key 重新加载整个 index，且生成路径有二次 KDF

**位置**：`src/keyvault_core/file_keystore/mod.rs:366-389`、`:459-490`、`src/keyvault_core/file_keystore/index.rs:222-225`、`src/lib.rs:733-741`/`:812-835`

实测 10k-key index 约 2.15MB、加载约 9.7ms、delete 总耗时约 35.8ms；每次 generate/delete 都重载/校验/pretty-save 全量 index，连续操作呈 O(N²)。此外 `generate` 返回后调用 `public_key` 触发解锁，FileKeystore 会再次 Argon2。 

**建议**：采用增量 index/每 key 索引，或把校验和写入分离；生成时直接缓存新 keypair 或返回公钥句柄，避免二次 KDF。

### R2-M11 — DID、哈希、操作员地址校验仍偏浅

**位置**：`src/lib.rs:74-82`、`:84-97`、`:1066-1068`、`src/types.rs:137-146`

`validate_did_field` 只要求以 `did:` 开头且无空白，`did:`/`did:web:` 均通过；`delegate_operator` 只要求非空且无换行，探针用非 SS58 字符串签名成功；`validate_hash_field` 同时接受 64 hex 与 `blake2b:<hex>`，不区分 API 期望的 canonical 形式。计划 M-15 要求的非法 SS58 拒绝未实现。

**建议**：对 DID 做真正的 method-specific 语法校验，对 operator 调用 `ss58_to_account_id`，对 issue/delegation 分别限定 hash 形式，并在 trait/API 处统一。

### R2-M12 — release workflow 将仓库写权限授予所有构建 job，且 action 未按 SHA 固定

**位置**：`.github/workflows/release.yml:14-15`、`:22-35`、`:65-67`、`:98-100`、`:139-143`、`:190-192`、`:248`

顶层 `permissions: contents: write`，`verify`、Python、Node、Rust 构建 job 都拿到写 token；构建 job 运行 `npm ci`、`maturin`、`cargo` 及第三方 action，action 仅按 mutable tag 引用；checkout 默认保留凭据。tag input 再被插入 shell 命令。 

**建议**：顶层只给 `contents: read`，仅 `publish` job 升为 write；构建 job `persist-credentials: false`；action 固定到 commit SHA；tag 通过 `env:` 传入并引用。

### R2-M13 — 回归测试/金向量覆盖与计划声明不符

见第 2.3 节。不能以当前测试通过证明修复完成；需要补固定 SD v2 向量、真实 VP-SD 向量、异步 host vault、跨实例 FileKeystore、Node handler 失败、Self Identity 并发/恢复、`.vc_meta`/钱包初始化等测试。

## 5. 低优先级与工程卫生项

- **Python 披露错误丢失稳定区分**：`bindings/python/src/lib.rs:54-58` 把五种 disclosure 错误映射为无 code 的通用 `DidSdkError`；Node 有独立 `err.code`，契约却声称绑定保留稳定错误语义。应补 Python 子类或 `.code`。
- **Node 构造器/静态方法错误无 stable `.code`**：`bindings/node/wrapper.js` 只包装原型方法；`new DidSdk({keyVaultScheme:"bogus"})` 和静态 helper 得到的 `err.code` 是 `GenericFailure`，与 wrapper 注释/契约不一致。
- **Node/Python 默认签名 purpose 不一致**：Node 默认 `"sign"`，Python 默认 `""`，同一调用传给 `on_challenge` 的值不同。
- **披露与明文 claim 来源歧义**：issuer 可同时签名 `credentialSubject.name = "Mallory"` 和匹配 `_sd` 的 `name:"Alice"` 披露；`verify_vp` 返回 verified=true，结果同时含两个冲突值。应在披露名已存在于 `credentialSubject` 时拒绝。
- **VC 钱包 `.vc_password` 未复用 KeyVault 密码硬化**：`src/vc.rs:256-271` 无权限检查、无大小上限、忽略 `VarError::NotUnicode`；group/world-readable 密码文件会被接受。
- **空密码可被接受**：直接 `resolved_password`/FileKeystore `Direct` 路径不拒绝空字符串，绑定 `key_vault_password=""` 可成功；与 env/file 路径不一致。
- **CSPRNG 失败时 VC id 回退可预测值**：`src/vc.rs:506-511` 用进程计数器+秒级时间，失败时不报错，存在 ID 可预测/冲突风险。
- **生成失败留下 orphan key**：Self Identity/`DidSdk` generate/rotate 在 `did_for_key`/store 保存失败后不删除已生成 key，后续 `import_existing_keys` 可能接纳它们。
- **rotate 的 `created_at` 沿用前驱**：`src/self_identity.rs:371` 使新 DID 的创建时间等于旧身份创建时间；应与语义/契约对齐并用时间戳测试。
- **死代码/死依赖/死测试**：`AddressStatus`/`IntegrityStatus` 无使用；`futures`、`anyhow`、`tracing-subscriber`、`serial_test` 未使用；`tests/common/mod.rs` 未被任何测试包含且代码仍用旧同步 API/无 handler；`src/lib.rs:996` 文档仍引用不存在的 `DidSdk::<Client>`。
- **契约示例与强制 local-id 格式冲突**：`docs/DidSdk-Interface-Contract.md:331-336` 的 `chain-account/...`、`participant-did/did_web...` 不符合新的 SS58/`did_key_` 校验；`:463-466` 的示例文件名也不对应新规则。
- **发布/CI 尾巴**：`release.yml`/`python.yml` 的 maturin 构建未加 `--locked`；`ci.yml:35` 的 `cargo test` 仍排除两个绑定 crate（测试功能由 cross-lang workflow 覆盖，但计划字面声称未对齐）；`scripts/cross-lang-vectors.sh` 无版本断言；无 `v0.5.0` tag；chain-sdk/chain-owner pin 仍为 v0.4.0。
- **Node 工具链依赖漏洞**：`npm ci` 在本轮输出 6 个 vulnerabilities（3 moderate、3 critical），网络 audit 在审计时不可用，未做可达性分析；Release 构建前应评估。
- **Python handler GIL 限制**：回调在 Tokio worker 上持 GIL 同步执行；回调查询同一 SDK 的 async future 可能死锁。Node 回调必须同步返回，返回 Promise/异步 UI 不满足契约；这些限制未在契约中明确。
- **缺省 POC 风险**：`account_id_to_ss58` 超范围前缀 panic、KeyVault 终端提示可能回显、`FileKeystore` 为 POC、`did:peer` 非标准；这些已在文档/代码注释中声明，不作为新缺陷，但不应在“生产可用”结论中忽略。

## 6. 性能测量摘要

| 场景 | 测量/现象 |
|---|---|
| 当前线程 runtime，FileKeystore `generate` | 约 129ms，ticker 最大间隔约 132ms |
| 遗留 `.index.lock` 下 `generate` | 约 10,010ms；runtime 停顿约 10,012ms |
| Node handler 安装后进程退出 | 无 handler 正常 exit 0；安装 handler 且完成签名后脚本超时无法退出 |
| `verify_vp` 100 VCs / 8,000 disclosures | 约 37.7ms；无 disclosures 约 7.0ms |
| `verify_vp` 500 VCs / 20,000 disclosures | 约 305.6ms；归属扫描约 276ms |
| 100 个相同 did:web VC 的验证 | 101 次 resolver 调用 |
| 10 个身份的 Self Identity manager 冷启动 | 约 1.02s |
| 10k-key FileKeystore index | 约 2.15MB；load 约 9.7ms；delete 约 35.8ms |
| 两个并发冷解锁 | 各自执行 64MiB Argon2，约 110ms/个，无 singleflight |

## 7. 仍保留的设计限制

- DID Peer 仍是 POC 简化实现，非标准兼容；`did:peer:1` 需本地保留文档。
- 自定义 host `KeyVault`/`DidResolver` 注入仍是 Rust-only 有限子集；绑定目前只能使用内置 keystore/DID 解析。
- `verify_vp` 没有 `expected_domain` 参数，调用方必须自行比较 `vp.domain`。
- KeyVault 终端密码提示仍可能回显；`FileKeystore`/VC 钱包的自动密码文件是 POC 便利策略。
- Self Identity 元数据并非加密存储；备份不带 MAC；状态存储在多个 manager 之间没有原生 CAS。
- 第三方互操作认证、外部安全审计、真实链/HSM 联调仍未执行；本轮是内部源码审查 + 本地探针/测量。
- 没有 `v0.5.0` tag/Release，chain-sdk/chain-owner pin 尚未升级。

## 8. 建议修复顺序

**P0（先修再谈 0.5.0 发布）**
1. R2-H01 Node handler 安全桥接（Fatal/unref/返回类型）。
2. R2-H02 将 consent 事件升级为包含被授权数据的结构化请求。
3. R2-H03 收紧 `did:peer:1` canonical 文档校验。
4. R2-H04/R2-H05 FileKeystore 缓存一致性和锁正确性（或明确 single-instance 限制）。
5. R2-H06 VC 钱包初始化竞态与缺失 `.vc_meta` fail-closed。
6. R2-H07 Self Identity 版本/锁与撤销 tombstone。

**P1（发布门禁前）**
7. R2-H08 VP 数量/大小上限及 hash→indices 归属算法。
8. R2-H09 将阻塞 KDF/IO 移出 async worker（或明确 POC 不使用 FileKeystore 服务端）。
9. R2-M01 `build_vp_selective` 与验证器共用归属规则。
10. R2-M02 proof options 签名/明确不可信策略。
11. R2-M03/M04/M05/M06/M07 的逻辑/配置/绑定/数据保留修复。
12. R2-M12 release 权限收敛与 action 固定。

**P2**
13. 补齐计划中缺失的测试与固定向量；对齐计划声明；清理低优先级/死代码；补迁移/发布说明。

## 9. 审计限制

- 本报告是只读审计，不包含实现修改；所有探针和基准均在仓库外/临时目录运行，仓库保持在 `7671aae` 干净状态。
- 未进行形式化验证、第三方密码学审计、真实链节点或真实 HSM 联调。
- 依赖漏洞扫描（cargo audit、npm audit）未完成：审计时 npm registry 网络不可用；Node 构建日志中的 vulnerabilities 未做可达性分析。
- 性能数字来自 Apple M1 Pro 本机 release harness；生产硬件、文件系统、Tokio runtime 配置会影响绝对值。
