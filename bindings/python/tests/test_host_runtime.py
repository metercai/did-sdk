"""Python binding tests: explicit Host runtime initialization and signing."""

import asyncio
import tempfile

import pytest

from did_sdk import DidSdkError, HostRuntime


def test_host_runtime_initializes_and_signs():
    async def run():
        host = await HostRuntime.initialize_main(
            tempfile.mkdtemp(prefix="did-sdk-host-")
        )

        assert host.host_id.startswith("host_")
        assert host.host_did.startswith("did:key:")
        assert host.host_home
        assert host.is_main is True

        host_ref = host.host_ref()
        assert host_ref["host_id"] == host.host_id
        assert host_ref["host_did"] == host.host_did
        assert host_ref["generation"] == 1

        info = host.info()
        assert info["host_id"] == host.host_id
        assert info["host_did"] == host.host_did
        assert info["is_main"] is True

        assert len(host.sign_current(b"hello")) == 64

        proof = host.sign_execution("test.execution", b"payload")
        assert proof["purpose"] == "test.execution"
        assert proof["host_id"] == host.host_id
        assert proof["host_did"] == host.host_did

    asyncio.run(run())


def test_host_runtime_missing_home_fails():
    async def run():
        with pytest.raises(DidSdkError):
            await HostRuntime.open_main(
                tempfile.mkdtemp(prefix="missing-host-") + "/absent"
            )

    asyncio.run(run())


def test_host_runtime_rotates_generation():
    async def run():
        host = await HostRuntime.initialize_main(
            tempfile.mkdtemp(prefix="did-sdk-host-")
        )
        previous_did = host.host_did

        binding = host.rotate()
        assert binding["generation"] == 2
        assert host.host_did != previous_did
        assert host.host_ref()["generation"] == 2

        proof = host.sign_execution("test.execution", b"payload")
        assert proof["generation"] == 2
        assert proof["host_did"] == host.host_did
        assert (
            proof["host_key_binding_hash"]
            == host.host_ref()["host_key_binding_hash"]
        )

    asyncio.run(run())


def test_host_runtime_child_session_inherits_identity():
    async def run():
        parent = await HostRuntime.initialize_main(
            tempfile.mkdtemp(prefix="did-sdk-host-")
        )
        session = parent.issue_child_session()
        assert isinstance(session, bytes)

        child = HostRuntime.from_child_session(session)
        assert child.host_id == parent.host_id
        assert child.host_did == parent.host_did
        assert child.is_main is False

        proof = child.sign_execution("test.child", b"payload")
        assert proof["host_id"] == parent.host_id
        assert proof["host_did"] == parent.host_did
        with pytest.raises(DidSdkError):
            child.rotate()

    asyncio.run(run())
