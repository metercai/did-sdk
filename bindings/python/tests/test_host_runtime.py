"""Python binding tests: explicit Host runtime initialization and signing."""

import asyncio
import tempfile

import pytest

from did_sdk import DidSdkError, HostRuntime, InvalidArgumentError

from host_trust_roots import TEST_TRUST_ROOT_DID, trust_roots_file


def test_host_runtime_initializes_and_signs():
    async def run():
        host = await HostRuntime.initialize_main(
            tempfile.mkdtemp(prefix="did-sdk-host-"),
            store_root=tempfile.mkdtemp(prefix="did-sdk-host-store-"),
            password="did-sdk-host-store-password",
            trust_roots_file=trust_roots_file(),
        )

        assert host.host_id.startswith("did:key:z6Mk")
        assert host.host_home
        assert host.is_main is True
        assert not hasattr(host, "host_did")
        assert not hasattr(host, "rotate")

        host_ref = host.host_ref()
        assert set(host_ref) == {"host_id", "host_key_binding_hash"}
        assert host_ref["host_id"] == host.host_id

        info = host.info()
        assert info["host_id"] == host.host_id
        assert info["host_ref"] == host_ref
        assert info["is_main"] is True

        assert len(host.sign_current(b"hello")) == 64

        proof = host.sign_execution("test.execution", b"payload")
        assert proof["profile"] == "host.execution-proof/v2"
        assert proof["purpose"] == "test.execution"
        assert proof["host_id"] == host.host_id
        assert proof["host_key_binding_hash"] == host_ref["host_key_binding_hash"]
        assert "host_did" not in proof and "generation" not in proof

    asyncio.run(run())


def test_host_runtime_missing_home_fails():
    async def run():
        with pytest.raises(DidSdkError):
            await HostRuntime.open_main(
                tempfile.mkdtemp(prefix="missing-host-") + "/absent"
            )

    asyncio.run(run())


def test_host_runtime_has_no_rotation_api():
    async def run():
        host = await HostRuntime.initialize_main(
            tempfile.mkdtemp(prefix="did-sdk-host-"),
            store_root=tempfile.mkdtemp(prefix="did-sdk-host-store-"),
            password="did-sdk-host-store-password",
            trust_roots_file=trust_roots_file(),
        )
        assert not hasattr(host, "rotate")
        assert host.host_id == host.host_ref()["host_id"]

    asyncio.run(run())

def test_host_runtime_child_session_inherits_identity():
    async def run():
        parent = await HostRuntime.initialize_main(
            tempfile.mkdtemp(prefix="did-sdk-host-"),
            store_root=tempfile.mkdtemp(prefix="did-sdk-host-store-"),
            password="did-sdk-host-store-password",
            trust_roots_file=trust_roots_file(),
        )
        session = parent.issue_child_session()
        assert isinstance(session, bytes)

        child = HostRuntime.from_child_session(session)
        assert child.host_id == parent.host_id
        assert child.host_ref() == parent.host_ref()
        assert child.is_main is False

        proof = child.sign_execution("test.child", b"payload")
        assert proof["host_id"] == parent.host_id
        assert not hasattr(child, "rotate")

    asyncio.run(run())


def test_host_runtime_accepts_binding_and_signs_host_identity_anchor():
    async def run():
        host = await HostRuntime.initialize_main(
            tempfile.mkdtemp(prefix="did-sdk-host-"),
            store_root=tempfile.mkdtemp(prefix="did-sdk-host-store-"),
            password="did-sdk-host-store-password",
            trust_roots_file=trust_roots_file(),
        )
        host_ref = host.host_ref()
        claims = {
            "issuer": "did:key:z6MkTestAuthority",
            "subject_kind": "address",
            "subject_id": "alice@example.com",
            "host_id": host.host_id,
            "role": None,
            "scope": None,
            "workspace": None,
            "valid_from": 1_700_000_000,
            "valid_until": None,
            "binding_state": "active",
            "initial_host_key_binding_hash": host_ref["host_key_binding_hash"],
            "issuer_host": host_ref,
        }

        acceptance = host.accept_principal_host_binding(claims)
        assert acceptance["purpose"] == "host.principal-binding.accept"
        assert acceptance["host_id"] == host.host_id
        assert acceptance["host_key_binding_hash"] == host_ref["host_key_binding_hash"]
        assert "host_did" not in acceptance and "generation" not in acceptance
        assert not hasattr(host, "sign_host_identity_anchor_update")

        with pytest.raises(InvalidArgumentError):
            host.sign_initial_host_identity_anchor([])

    asyncio.run(run())


def test_host_runtime_reads_and_replaces_trust_roots():
    async def run():
        host = await HostRuntime.initialize_main(
            tempfile.mkdtemp(prefix="did-sdk-host-"),
            store_root=tempfile.mkdtemp(prefix="did-sdk-host-store-"),
            password="did-sdk-host-store-password",
            trust_roots_file=trust_roots_file(),
        )
        assert await host.trust_roots() == [TEST_TRUST_ROOT_DID]

        replacement = "did:key:z6MkehRgf7yJbgaGfYsdoAsKdBPE3dj2CYhowQdcjqSJgvVd"
        await host.replace_trust_roots([replacement])
        assert await host.trust_roots() == [replacement]

    asyncio.run(run())
