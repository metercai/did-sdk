# did-sdk (Python)

`did-sdk` 的 Python 绑定，基于 PyO3 + maturin，提供 DID、VC 钱包和选择性披露能力，与 Rust
核心共享同一套签名对象、配置解析与错误映射。

## 构建

```bash
maturin build --release
pip install dist/*.whl
```

## 免配置示例

```python
import asyncio
from did_sdk import DidSdk

async def main():
    sdk = DidSdk()
    did = await sdk.generate_did_key()
    print(did)

asyncio.run(main())
```

完整文档见仓库根目录 [`README.md`](../../README.md)。

## 显式 Host runtime

Host state 不会自动创建；首次启动必须显式 initialize，后续进程显式 open 同一个 Host home。
首次 initialize 的 Host trust roots 来自 `trust_roots_file=<path>`（JSON 数组，元素为 Ed25519
`did:key` signer DID；指定后只读该文件，任何失败都不回退编译期 bundle）；不传时使用 did-sdk
编译期 bundle。首次写入成功后只读 Host store，可用 `await host.trust_roots()` 读取，只有 Host
main 可 `await host.replace_trust_roots([...])`。下面的示例省略了该参数；实际运行需传入有效
文件或确保编译期 bundle 非空。

```python
import asyncio
import json
import os
import tempfile
from did_sdk import HostRuntime

def trust_roots_file():
    path = os.path.join(tempfile.mkdtemp(), "host-trust-roots.json")
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(["did:key:z6MktULudTtAsAhRegYPiZ6631RV3viv12qd4GQF8z1xB22S"], handle)
    return path

async def main():
    host = await HostRuntime.initialize_main(
        tempfile.mkdtemp(), trust_roots_file=trust_roots_file()
    )
    print(host.host_id, host.host_did)

    host_ref = host.host_ref()
    proof = host.sign_execution("example.execution", b"payload")
    print(host_ref, proof)

    # Host main 进程可显式轮换 HostKeyBinding generation。
    binding = await host.rotate()
    print(binding["generation"], host.host_ref()["generation"])

    # 子进程通过受保护的父子通道继承当前 Host 身份，不能轮换。
    child_session = host.issue_child_session()
    child = HostRuntime.from_child_session(child_session)
    assert child.host_id == host.host_id and not child.is_main

asyncio.run(main())
```

## 授权侧 PrincipalHostBinding 签发

`HostRuntime` 也可以作为 authority Host 签发 `PrincipalHostBinding`，并提供签名校验。签发
需要 authority Host（`issuer_host`）和绑定 Host 的 acceptance proof；authority 私钥通过
callback 提供，签名字为 Ed25519 did:key，callback 返回 64 字节签名（`bytes` 或十六进制字符串）。

```python
import asyncio
import tempfile
from did_sdk import DidSdk, HostRuntime

AUTHORITY_DID = "did:key:..."
SEED = "..."  # Ed25519 authority seed; production signer should call a KeyVault/HSM instead


async def main():
    authority = await HostRuntime.initialize_main(tempfile.mkdtemp())
    bound = await HostRuntime.initialize_main(tempfile.mkdtemp())
    bound_ref = bound.host_ref()
    claims = {
        "issuer": AUTHORITY_DID,
        "subject_kind": "participant",
        "subject_id": "participant:1",
        "host_id": bound.host_id,
        "role": "operator",
        "scope": None,
        "workspace": None,
        "valid_from": 1_700_000_000,
        "valid_until": None,
        "binding_state": "active",
        "initial_host_key_binding_hash": bound_ref["host_key_binding_hash"],
        "initial_hkb_generation": bound_ref["generation"],
        "issuer_host": authority.host_ref(),
    }
    acceptance = bound.accept_principal_host_binding(claims)
    binding = await authority.issue_principal_host_binding(
        AUTHORITY_DID,
        claims,
        acceptance,
        lambda input_bytes: DidSdk.ed25519_sign_with_seed(SEED, input_bytes),
    )
    await DidSdk.verify_principal_host_binding(binding, AUTHORITY_DID)


asyncio.run(main())
```

签名校验覆盖 HostBinding 结构、authority proof 和两个 Host proof；chain-owner 的 authority
生命周期、Host key 与 identity currentness 策略仍由调用方/chain-owner 验证。当前只暴露
HostBinding 的授权侧签发；其它 Provider VC/Anchor 的授权侧签发仍在 Rust。

## Provider Credential 授权侧签发

`HostRuntime` 同时作为 authority Host 签发 `ServiceIdentityBinding` v1 和
`AuthorityDelegation` v2。两者使用 Sr25519 chain-account authority，`authority`/`issuer` 为
SS58；signer callback 接收 claims 规范化字节并返回 64 字节签名。校验只覆盖内建 proof，
authority 角色、registry、Participant 映射与 Host currentness 仍由 chain-owner / 调用方检查。

```python
# authority Host 已初始化；SEED 仅用于测试，生产应使用 KeyVault/HSM
sib = await authority.issue_service_identity_binding(
    AUTHORITY_SS58,
    sib_claims,
    lambda input_bytes: DidSdk.sr25519_sign_with_seed(SEED, input_bytes),
)
DidSdk.verify_service_identity_binding(sib)

delegation = await authority.issue_authority_delegation(
    AUTHORITY_SS58,
    ad_claims,
    lambda input_bytes: DidSdk.sr25519_sign_with_seed(SEED, input_bytes),
)
DidSdk.verify_authority_delegation_proofs(delegation)
```

`DidSdk.sr25519_sign_with_seed` 和 `ed25519_sign_with_seed` 是 golden vector/测试辅助函数。
当前 HostLicense v1 与 EmailBindingVC 的 HostContext 签发仍在 Rust。

## EmailBindingVC 签发

`DidSdk.issue_email_binding_vc` 接受 issuer Host handle、issuer DID、请求和 issuer signer callback，
由 issuer Host 附加 `host_proof`。请求 handler 必须批准 `vc_issue`；`credential_status` 引用既有的
EmailBinding anchor，不创建新 anchor。Python 请求字段使用 snake_case，Node 使用 camelCase。

```python
sdk.set_request_handler(lambda event: True)
issuer = await HostRuntime.initialize_main(tempfile.mkdtemp())

issued = await sdk.issue_email_binding_vc(
    issuer,
    ISSUER_DID,
    {
        "holder_did": HOLDER_DID,
        "email": "alice@example.com",
        "subject_host": issuer.host_id,
    },
    lambda input_bytes: DidSdk.ed25519_sign_with_seed(ISSUER_SEED, input_bytes),
)
verification = await sdk.verify_vc(issued["credential"])
```

返回 `{credential, disclosures, anchor_id, anchor_payload_hash}`。issuer authority、subject Host
的 active PrincipalHostBinding、anchor 状态与 EmailBindingVC 的 verifier 检查仍是调用方责任。
HostLicense v1 的 HostContext 签发仍在 Rust，等待 HostLicense 产品流程确认。

## ActorContext 校验

`HostRuntime.verify_actor_context(actor, binding, authority_did, role_authorizer)` 以当前 live Host
校验 ActorContext 与已签名 PrincipalHostBinding；`role_authorizer` 收到
`{principal, role, host, binding}` 并返回 bool。`DidSdk.principal_host_binding_hash` 可计算
ActorContext 所需的 binding hash。binding 的 authority 仅按 did:key 校验，chain-owner 的
authority 生命周期、registry 策略与全局 Host currentness 仍需调用方检查。
