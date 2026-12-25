"""Python binding tests: HostContext-consuming EmailBindingVC issuance FFI."""

import asyncio
import tempfile

import pytest

from did_sdk import ConfirmationUnavailableError, DidSdk, HostRuntime

from host_trust_roots import trust_roots_file

SEED = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
ISSUER_DID = "did:key:z6MkehRgf7yJbgaGfYsdoAsKdBPE3dj2CYhowQdcjqSJgvVd"
HOLDER_DID = "did:key:z6MkTestHolder"


def signer(signing_input: bytes) -> bytes:
    return DidSdk.ed25519_sign_with_seed(SEED, signing_input)


def test_issuer_host_issues_and_verifies_email_binding_vc():
    async def run():
        sdk = DidSdk(
            key_vault_scheme="memory-keystore",
            password="p",
            store_root=tempfile.mkdtemp(prefix="did-sdk-email-vc-"),
        )
        sdk.set_request_handler(lambda event: True)
        issuer = await HostRuntime.initialize_main(
            tempfile.mkdtemp(prefix="did-sdk-email-issuer-host-"),
            store_root=tempfile.mkdtemp(prefix="did-sdk-host-store-"),
            password="did-sdk-host-store-password",
            trust_roots_file=trust_roots_file(),
        )
        request = {
            "holder_did": HOLDER_DID,
            "email": "alice@example.com",
            "subject_host": issuer.host_id,
        }
        issued = await sdk.issue_email_binding_vc(
            issuer, ISSUER_DID, request, signer
        )

        credential = issued["credential"]
        assert (
            credential["credentialSubject"]["profile"]
            == "credential.email-binding-vc/v1"
        )
        assert credential["credentialSubject"]["issuer_host"] == issuer.host_ref()
        assert credential["credentialSubject"]["subject_host"] == issuer.host_id
        assert credential["host_proof"]["host_id"] == issuer.host_id
        assert credential["host_proof"]["profile"] == "host.execution-proof/v2"
        assert (
            credential["host_proof"]["host_key_binding_hash"]
            == issuer.host_ref()["host_key_binding_hash"]
        )
        assert "host_did" not in credential["host_proof"]

        verification = await sdk.verify_vc(credential)
        assert verification["verified"] is True

    asyncio.run(run())


def test_email_binding_vc_requires_confirmation_and_valid_signature():
    async def run():
        sdk = DidSdk(
            key_vault_scheme="memory-keystore",
            password="p",
            store_root=tempfile.mkdtemp(prefix="did-sdk-email-vc-"),
        )
        issuer = await HostRuntime.initialize_main(
            tempfile.mkdtemp(prefix="did-sdk-email-issuer-host-"),
            store_root=tempfile.mkdtemp(prefix="did-sdk-host-store-"),
            password="did-sdk-host-store-password",
            trust_roots_file=trust_roots_file(),
        )
        request = {
            "holder_did": HOLDER_DID,
            "email": "alice@example.com",
            "subject_host": issuer.host_id,
        }
        with pytest.raises(ConfirmationUnavailableError):
            await sdk.issue_email_binding_vc(issuer, ISSUER_DID, request, signer)

        sdk.set_request_handler(lambda event: True)
        issued = await sdk.issue_email_binding_vc(
            issuer,
            ISSUER_DID,
            request,
            lambda _input: b"\x00" * 64,
        )
        verification = await sdk.verify_vc(issued["credential"])
        assert verification["verified"] is False

    asyncio.run(run())
