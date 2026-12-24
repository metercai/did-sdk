"""Python binding tests: live Host ActorContext verification FFI."""

import asyncio
import tempfile

import pytest

from did_sdk import DidSdk, HostRuntime, InvalidArgumentError

from host_trust_roots import trust_roots_file

SEED = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
AUTHORITY_DID = "did:key:z6MkehRgf7yJbgaGfYsdoAsKdBPE3dj2CYhowQdcjqSJgvVd"


def signer(signing_input: bytes) -> bytes:
    return DidSdk.ed25519_sign_with_seed(SEED, signing_input)


async def binding_fixture():
    authority = await HostRuntime.initialize_main(
        tempfile.mkdtemp(prefix="did-sdk-actor-authority-"),
        store_root=tempfile.mkdtemp(prefix="did-sdk-host-store-"),
        password="did-sdk-host-store-password",
        trust_roots_file=trust_roots_file(),
    )
    bound = await HostRuntime.initialize_main(
        tempfile.mkdtemp(prefix="did-sdk-actor-bound-"),
        store_root=tempfile.mkdtemp(prefix="did-sdk-host-store-"),
        password="did-sdk-host-store-password",
        trust_roots_file=trust_roots_file(),
    )
    bound_ref = bound.host_ref()
    claims = {
        "issuer": AUTHORITY_DID,
        "subject_kind": "address",
        "subject_id": "alice@example.com",
        "host_id": bound.host_id,
        "role": "operator",
        "scope": "mail",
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
        AUTHORITY_DID, claims, acceptance, signer
    )
    return authority, bound, binding


def test_actor_context_verifies_with_live_host_and_role_callback():
    async def run():
        authority, bound, binding = await binding_fixture()
        binding_hash = DidSdk.principal_host_binding_hash(binding)
        actor = {
            "principal": {"kind": "address", "id": "alice@example.com"},
            "role": {"role": "operator", "scope": "mail"},
            "host": bound.host_ref(),
            "principal_host_binding": {"binding_hash": binding_hash},
        }
        seen = []

        def authorize(event):
            seen.append(event)
            return True

        verified = await bound.verify_actor_context(
            actor, binding, AUTHORITY_DID, authorize
        )
        assert verified["actor"]["principal"]["id"] == "alice@example.com"
        assert verified["principal_host_binding"]["subject_id"] == "alice@example.com"
        assert seen and seen[0]["principal"]["kind"] == "address"
        assert seen[0]["host"]["host_id"] == bound.host_id

        host_actor = {
            "principal": {"kind": "host", "id": bound.host_id},
            "host": bound.host_ref(),
        }
        verified = await bound.verify_actor_context(
            host_actor, None, AUTHORITY_DID, lambda event: True
        )
        assert verified["principal_host_binding"] is None

        with pytest.raises(InvalidArgumentError):
            await bound.verify_actor_context(
                actor, binding, AUTHORITY_DID, lambda event: False
            )
        with pytest.raises(InvalidArgumentError):
            await bound.verify_actor_context(
                actor,
                binding,
                "did:key:z6MkTestOtherAuthority",
                lambda event: True,
            )

    asyncio.run(run())
