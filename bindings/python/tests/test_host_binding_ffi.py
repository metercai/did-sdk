"""Python binding tests: authority-side PrincipalHostBinding issuance and verification."""

import asyncio
import tempfile

import pytest

from did_sdk import DidSdk, HostRuntime, InvalidArgumentError

from host_trust_roots import trust_roots_file

SEED = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
AUTHORITY_DID = "did:key:z6MkehRgf7yJbgaGfYsdoAsKdBPE3dj2CYhowQdcjqSJgvVd"
OTHER_DID = "did:key:z6MkTestOtherAuthority"


def binding_claims(authority: HostRuntime, bound: HostRuntime) -> dict:
    bound_ref = bound.host_ref()
    return {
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


def test_authority_host_issues_and_verifies_principal_host_binding():
    async def run():
        authority = await HostRuntime.initialize_main(
            tempfile.mkdtemp(prefix="did-sdk-authority-host-"),
            store_root=tempfile.mkdtemp(prefix="did-sdk-host-store-"),
            password="did-sdk-host-store-password",
            trust_roots_file=trust_roots_file(),
        )
        bound = await HostRuntime.initialize_main(
            tempfile.mkdtemp(prefix="did-sdk-bound-host-"),
            store_root=tempfile.mkdtemp(prefix="did-sdk-host-store-"),
            password="did-sdk-host-store-password",
            trust_roots_file=trust_roots_file(),
        )
        claims = binding_claims(authority, bound)
        acceptance = bound.accept_principal_host_binding(claims)

        binding = await authority.issue_principal_host_binding(
            AUTHORITY_DID,
            claims,
            acceptance,
            lambda signing_input: DidSdk.ed25519_sign_with_seed(SEED, signing_input),
        )

        assert binding["profile"] == "host.principal-binding/v1"
        assert binding["claims"]["issuer"] == AUTHORITY_DID
        assert binding["claims"]["host_id"] == bound.host_id
        assert binding["claims"]["issuer_host"] == authority.host_ref()
        assert binding["issuer_host_proof"]["host_id"] == authority.host_id
        assert binding["host_acceptance"]["host_id"] == bound.host_id

        await DidSdk.verify_principal_host_binding(binding, AUTHORITY_DID)
        with pytest.raises(InvalidArgumentError):
            await DidSdk.verify_principal_host_binding(binding, OTHER_DID)

        tampered = {**binding, "claims": {**binding["claims"], "role": "admin"}}
        with pytest.raises(InvalidArgumentError):
            await DidSdk.verify_principal_host_binding(tampered, AUTHORITY_DID)

    asyncio.run(run())


def test_authority_signer_accepts_hex_and_rejects_wrong_length():
    async def run():
        authority = await HostRuntime.initialize_main(
            tempfile.mkdtemp(prefix="did-sdk-authority-host-"),
            store_root=tempfile.mkdtemp(prefix="did-sdk-host-store-"),
            password="did-sdk-host-store-password",
            trust_roots_file=trust_roots_file(),
        )
        bound = await HostRuntime.initialize_main(
            tempfile.mkdtemp(prefix="did-sdk-bound-host-"),
            store_root=tempfile.mkdtemp(prefix="did-sdk-host-store-"),
            password="did-sdk-host-store-password",
            trust_roots_file=trust_roots_file(),
        )
        claims = binding_claims(authority, bound)
        acceptance = bound.accept_principal_host_binding(claims)

        hex_binding = await authority.issue_principal_host_binding(
            AUTHORITY_DID,
            claims,
            acceptance,
            lambda signing_input: DidSdk.ed25519_sign_with_seed(
                SEED, signing_input
            ).hex(),
        )
        await DidSdk.verify_principal_host_binding(hex_binding, AUTHORITY_DID)

        with pytest.raises(InvalidArgumentError):
            await authority.issue_principal_host_binding(
                AUTHORITY_DID,
                claims,
                acceptance,
                lambda _signing_input: b"\x01",
            )

    asyncio.run(run())
