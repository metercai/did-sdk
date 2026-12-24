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
            tempfile.mkdtemp(prefix="did-sdk-host-"),
            store_root=tempfile.mkdtemp(prefix="did-sdk-host-store-"),
            password="did-sdk-host-store-password",
            trust_roots_file=trust_roots_file(),
        )
        previous_did = host.host_did

        binding = await host.rotate()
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
            tempfile.mkdtemp(prefix="did-sdk-host-"),
            store_root=tempfile.mkdtemp(prefix="did-sdk-host-store-"),
            password="did-sdk-host-store-password",
            trust_roots_file=trust_roots_file(),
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
            await child.rotate()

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
            "initial_hkb_generation": host_ref["generation"],
            "issuer_host": host_ref,
        }

        acceptance = host.accept_principal_host_binding(claims)
        assert acceptance["purpose"] == "host.principal-binding.accept"
        assert acceptance["host_id"] == host.host_id
        assert acceptance["host_did"] == host.host_did
        assert (
            acceptance["host_key_binding_hash"]
            == host_ref["host_key_binding_hash"]
        )

        anchor = host.sign_host_identity_anchor_update("anchor:previous")
        assert anchor["claim"]["profile"] == "host.identity-anchor/v1"
        assert anchor["claim"]["host_key_binding"]["host_id"] == host.host_id
        assert anchor["claim"]["previous_anchor_id"] == "anchor:previous"
        assert anchor["host_proof"]["purpose"] == "host.identity-anchor"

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
