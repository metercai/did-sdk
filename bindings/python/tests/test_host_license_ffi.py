"""HostLicense v1 grant: platform authors claims+authority proof, licensed Host completes."""

import asyncio
import tempfile

import pytest

from did_sdk import DidSdk, HostRuntime, InvalidArgumentError

from host_trust_roots import trust_roots_file

SR25519_SEED = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
ED25519_SEED = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
ISSUER_DID = "did:key:z6MkehRgf7yJbgaGfYsdoAsKdBPE3dj2CYhowQdcjqSJgvVd"
OTHER_DID = "did:key:z6MkiDEo4PaWoNPpymWpDMhwcjdovzcAMfn4QhefoSyxxhLc"
AUTHORITY_SS58 = "5HB7kpn92RS7uF9uWn8bXSvPVKFPg8kPUFDd5sbveGjX6Dbi"


def sr_signer(signing_input: bytes) -> bytes:
    return DidSdk.sr25519_sign_with_seed(SR25519_SEED, signing_input)


def ed_signer(signing_input: bytes) -> bytes:
    return DidSdk.ed25519_sign_with_seed(ED25519_SEED, signing_input)


def sib_claims(authority: HostRuntime) -> dict:
    return {
        "binding_id": "ffi-license-sib-1",
        "service_id": "service:advanced",
        "subject_did": ISSUER_DID,
        "binding_target": "issuer_did",
        "roles": ["issuer"],
        "scope_kind": "platform",
        "scope_id": "service:advanced",
        "authority_kind": "chain_account",
        "authority": AUTHORITY_SS58,
        "issued_at": 1_700_000_000,
        "valid_from": 1_700_000_000,
        "epoch": 1,
        "issuer_host": authority.host_ref(),
    }


def license_claims(licensed: HostRuntime, sib: dict) -> dict:
    ref = licensed.host_ref()
    return {
        "issuer": ISSUER_DID,
        "subject_host": ref["host_id"],
        "host_id": ref["host_id"],
        "machine_pubkey": "machine-key-1",
        "hostname": "advanced.example.test",
        "admin_email": "admin@example.test",
        "product_id": "aimail-advanced",
        "max_domains": 10,
        "max_addresses": 100,
        "max_daily_emails": 1000,
        "max_attachments": 10,
        "max_attachment_size": 25_000_000,
        "max_whitelist_entries": 50,
        "max_active_boards": 5,
        "archive_retention_days": 30,
        "expires_at": 4_000_000_000,
        "issuer_chain": {"issuer_binding": sib},
        "issuer_host": ref,
    }


def test_platform_grant_is_completed_by_the_licensed_host():
    async def run():
        authority = await HostRuntime.initialize_main(
            tempfile.mkdtemp(prefix="did-sdk-license-authority-"),
            store_root=tempfile.mkdtemp(prefix="did-sdk-host-store-"),
            password="did-sdk-host-store-password",
            trust_roots_file=trust_roots_file(),
        )
        licensed = await HostRuntime.initialize_main(
            tempfile.mkdtemp(prefix="did-sdk-license-host-"),
            store_root=tempfile.mkdtemp(prefix="did-sdk-host-store-"),
            password="did-sdk-host-store-password",
            trust_roots_file=trust_roots_file(),
        )
        other = await HostRuntime.initialize_main(
            tempfile.mkdtemp(prefix="did-sdk-license-other-"),
            store_root=tempfile.mkdtemp(prefix="did-sdk-host-store-"),
            password="did-sdk-host-store-password",
            trust_roots_file=trust_roots_file(),
        )
        sib = await authority.issue_host_license_issuer_binding(
            AUTHORITY_SS58, sib_claims(authority), sr_signer
        )
        claims = license_claims(licensed, sib)
        grant = await DidSdk.author_host_license_grant(ISSUER_DID, claims, ed_signer)
        assert grant["profile"] == "credential.host-license-grant/v1"
        assert grant["claims"]["issuer_host"] == licensed.host_ref()
        assert grant["authority_proof"]["data"]["signer"] == ISSUER_DID

        license = licensed.complete_host_license_grant(grant)
        assert license["profile"] == "credential.host-license/v1"
        assert license["claims"] == grant["claims"]
        assert license["authority_proof"] == grant["authority_proof"]
        assert license["issuer_host_proof"]["purpose"] == "credential.host-license.issue"
        DidSdk.verify_host_license_proofs(license)

        tampered = {
            **grant,
            "claims": {**grant["claims"], "hostname": "other.example.test"},
        }
        with pytest.raises(InvalidArgumentError):
            licensed.complete_host_license_grant(tampered)

        with pytest.raises(InvalidArgumentError):
            other.complete_host_license_grant(grant)

        with pytest.raises(InvalidArgumentError):
            await DidSdk.author_host_license_grant(OTHER_DID, claims, ed_signer)

        with pytest.raises(InvalidArgumentError):
            licensed.complete_host_license_grant(
                {**grant, "profile": "credential.host-license/v1"}
            )

    asyncio.run(run())
