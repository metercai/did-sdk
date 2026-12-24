"""Python binding tests: G8 and hosted-anchor claim verification helpers."""

import asyncio
import json
import tempfile

import pytest

from did_sdk import DidSdk, HostRuntime, InvalidArgumentError, TrustAnchorStore

from host_trust_roots import trust_roots_file

SEED = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
SIGNER_DID = "did:key:z6MkehRgf7yJbgaGfYsdoAsKdBPE3dj2CYhowQdcjqSJgvVd"
EMAIL = "alice@example.com"
DID = "did:key:z6MkTestDid"
ISSUER_DID = "did:key:z6MkTestIssuer"
EMAIL_BINDING_PROFILE = "anchor.email-binding/v2"
KEY_AGREEMENT_PUBLIC_KEY = "foWHoS3zKhJZPeXs5xtCqo157CAUMFqFKcMatb_uuhg"
EMAIL_BINDING_PAYLOAD_HASH = (
    "blake2b:458cca605f7cd490bed7707f79c839f9c1adcb423e4ce21c9f90b88901d99310"
)


def anchor_record():
    return {
        "anchor_id": "anchor:ffi-g8",
        "anchor_type": {"kind": "IssuedVc"},
        "submitter_id": 1,
        "issuer_did": "did:web:issuer.example",
        "delegated_by_did": None,
        "payload_hash": "blake2b:abc",
        "revoked": False,
        "created_at": 1,
        "valid_until": 0,
        "subject": None,
        "public_payload": None,
        "service_id": None,
        "profile": None,
        "issuer_host": None,
        "issuer_host_proof": None,
        "subject_host": None,
    }


def g8_fixture():
    anchor = anchor_record()
    anchor_json = json.dumps(anchor, separators=(",", ":"))
    nonce = "bm9uY2U"
    attested_at = 1_700_000_000
    preimage = f"AnchorAttestation-v1\n{nonce}\n{attested_at}\n{anchor_json}"
    signature = DidSdk.ed25519_sign_with_seed(SEED, preimage.encode())
    return {
        "anchor_json": anchor_json,
        "proof": {
            "version": 1,
            "nonce": nonce,
            "attested_at": attested_at,
            "signer": SIGNER_DID,
            "signature": signature.hex(),
        },
    }, nonce


def test_verify_attested_anchor_checks_signer_pinned_g8():
    attested, nonce = g8_fixture()

    record = DidSdk.verify_attested_anchor(
        attested, "anchor:ffi-g8", nonce, SIGNER_DID
    )
    assert record["anchor_id"] == "anchor:ffi-g8"
    with pytest.raises(InvalidArgumentError):
        DidSdk.verify_attested_anchor(
            attested, "anchor:ffi-g8", "other", SIGNER_DID
        )


def test_trust_anchor_store_verifies_by_source_and_supports_removals():
    attested, nonce = g8_fixture()
    store = TrustAnchorStore()
    store.insert_signer("source-a", SIGNER_DID)
    assert store.signers("source-a") == [SIGNER_DID]

    record = store.verify_attested_anchor(
        "source-a", attested, "anchor:ffi-g8", nonce
    )
    assert record["anchor_id"] == "anchor:ffi-g8"
    record = store.verify_attested_anchor_with_signer(
        "source-a", SIGNER_DID, attested, "anchor:ffi-g8", nonce
    )
    assert record["anchor_id"] == "anchor:ffi-g8"

    assert store.remove_signer("source-a", SIGNER_DID) is True
    with pytest.raises(InvalidArgumentError):
        store.verify_attested_anchor(
            "source-a", attested, "anchor:ffi-g8", nonce
        )


def test_verify_hosted_anchor_claim_checks_profile_host_evidence():
    async def run():
        host = await HostRuntime.initialize_main(
            tempfile.mkdtemp(prefix="did-sdk-anchor-"),
            store_root=tempfile.mkdtemp(prefix="did-sdk-host-store-"),
            password="did-sdk-host-store-password",
            trust_roots_file=trust_roots_file(),
        )
        issuer_host = host.host_ref()
        claims = {
            "anchor_type": {"kind": "EmailBinding"},
            "issuer_did": ISSUER_DID,
            "payload_hash": EMAIL_BINDING_PAYLOAD_HASH,
            "subject": {"kind": "Email", "value": EMAIL},
            "subject_host": host.host_id,
            "service_id": "service:test",
            "delegated_by_did": None,
            "public_payload": {
                "did": DID,
                "keyAgreementPublicKey": KEY_AGREEMENT_PUBLIC_KEY,
            },
            "issuer_host": issuer_host,
        }
        signing_input = DidSdk.anchor_host_evidence_v1_bytes(
            EMAIL_BINDING_PROFILE, claims
        )
        proof = host.sign_execution("anchor.email-binding.issue", signing_input)
        anchor = {
            **anchor_record(),
            "anchor_id": "anchor:hosted-ffi",
            "anchor_type": {"kind": "EmailBinding"},
            "issuer_did": ISSUER_DID,
            "payload_hash": EMAIL_BINDING_PAYLOAD_HASH,
            "subject": {"kind": "Email", "value": EMAIL},
            "service_id": "service:test",
            "profile": EMAIL_BINDING_PROFILE,
            "public_payload": {
                "did": DID,
                "keyAgreementPublicKey": KEY_AGREEMENT_PUBLIC_KEY,
            },
            "issuer_host": issuer_host,
            "issuer_host_proof": proof,
            "subject_host": host.host_id,
        }
        context = {
            "kind": "EmailBinding",
            "did": DID,
            "email": EMAIL,
            "key_agreement_public_key": KEY_AGREEMENT_PUBLIC_KEY,
        }

        DidSdk.verify_hosted_anchor_claim(anchor, context)
        with pytest.raises(InvalidArgumentError):
            DidSdk.verify_hosted_anchor_claim(
                {**anchor, "issuer_host_proof": None}, context
            )

    asyncio.run(run())
