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

```python
import asyncio
import tempfile
from did_sdk import HostRuntime

async def main():
    host = await HostRuntime.initialize_main(tempfile.mkdtemp())
    print(host.host_id, host.host_did)

    host_ref = host.host_ref()
    proof = host.sign_execution("example.execution", b"payload")
    print(host_ref, proof)

    # Host main 进程可显式轮换 HostKeyBinding generation。
    binding = host.rotate()
    print(binding["generation"], host.host_ref()["generation"])

    # 子进程通过受保护的父子通道继承当前 Host 身份，不能轮换。
    child_session = host.issue_child_session()
    child = HostRuntime.from_child_session(child_session)
    assert child.host_id == host.host_id and not child.is_main

asyncio.run(main())
```
