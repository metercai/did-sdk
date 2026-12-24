"""Python binding tests: HostContext-consuming SIB/AD issuance FFI."""

import asyncio
import tempfile

import pytest

from did_sdk import DidSdk, HostRuntime, InvalidArgumentError

from host_trust_roots import trust_roots_file

SR25519_SEED = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
AUTHORITY_SS58 = "5HB7kpn92RS7uF9uWn8bXSvPVKFPg8kPUFDd5sbveGjX6Dbi"
DELEGATE_SS58 = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY"
OTHER_SS58 = "5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty"


def sib_claims(authority: HostRuntime) -> dict:
    return {
        "binding_id": "ffi-sib-1",
        "service_id": "service:ffi",
        "subject_did": "did:key:z6MkTestService",
        "binding_target": "service_did",
        "roles": ["service"],
        "scope_kind": "system",
        "scope_id": "service:ffi",
        "authority_kind": "chain_account",
        "authority": AUTHORITY_SS58,
        "issued_at": 1_700_000_000,
        "valid_from": 1_700_000_000,
        "epoch": 1,
        "issuer_host": authority.host_ref(),
    }


def ad_claims(authority: HostRuntime) -> dict:
    return {
        "issuer": AUTHORITY_SS58,
        "delegate": DELEGATE_SS58,
        "delegate_participant_id": 1,
        "delegation_mode": "platform_record",
        "service_kind": "base_gateway",
        "scope_id": "system:ffi",
        "issuer_host": authority.host_ref(),
    }


def signer(signing_input: bytes) -> bytes:
    return DidSdk.sr25519_sign_with_seed(SR25519_SEED, signing_input)


def test_authority_host_issues_and_verifies_service_identity_binding():
    async def run():
        authority = await HostRuntime.initialize_main(
            tempfile.mkdtemp(prefix="did-sdk-authority-host-"),
            store_root=tempfile.mkdtemp(prefix="did-sdk-host-store-"),
            password="did-sdk-host-store-password",
            trust_roots_file=trust_roots_file(),
        )
        claims = sib_claims(authority)
        binding = await authority.issue_service_identity_binding(
            AUTHORITY_SS58, claims, signer
        )
        DidSdk.verify_service_identity_binding(binding)
        assert binding["claims"]["binding_id"] == "ffi-sib-1"
        assert binding["claims"]["issuer_host"] == authority.host_ref()
        assert binding["authority_proof"]["data"]["signer"] == AUTHORITY_SS58

        tampered = {**binding, "claims": {**binding["claims"], "roles": ["service", "issuer"]}}
        with pytest.raises(InvalidArgumentError):
            DidSdk.verify_service_identity_binding(tampered)

        with pytest.raises(InvalidArgumentError):
            await authority.issue_service_identity_binding(
                OTHER_SS58, claims, signer
            )

        with pytest.raises(InvalidArgumentError):
            await authority.issue_service_identity_binding(
                AUTHORITY_SS58, claims, lambda _input: b"\x00"
            )

    asyncio.run(run())


def test_authority_host_issues_and_verifies_authority_delegation():
    async def run():
        authority = await HostRuntime.initialize_main(
            tempfile.mkdtemp(prefix="did-sdk-authority-host-"),
            store_root=tempfile.mkdtemp(prefix="did-sdk-host-store-"),
            password="did-sdk-host-store-password",
            trust_roots_file=trust_roots_file(),
        )
        claims = ad_claims(authority)
        binding = await authority.issue_authority_delegation(
            AUTHORITY_SS58, claims, signer
        )
        DidSdk.verify_authority_delegation_proofs(binding)
        assert binding["claims"]["delegate"] == DELEGATE_SS58
        assert binding["claims"]["delegation_mode"] == "platform_record"
        assert binding["claims"]["issuer_host"] == authority.host_ref()
        assert binding["authority_proof"]["data"]["signer"] == AUTHORITY_SS58

        tampered = {
            **binding,
            "claims": {**binding["claims"], "delegate_participant_id": 2},
        }
        with pytest.raises(InvalidArgumentError):
            DidSdk.verify_authority_delegation_proofs(tampered)

        with pytest.raises(InvalidArgumentError):
            await authority.issue_authority_delegation(OTHER_SS58, claims, signer)

    asyncio.run(run())
