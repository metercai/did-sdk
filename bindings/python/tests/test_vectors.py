"""Python 绑定测试：向量、DID 方法、异步 roundtrip。"""

import asyncio
import json
import pathlib
import tempfile

import pytest

from did_sdk import DidSdk, InvalidArgumentError, UserRejectedError

VECTORS = json.loads(
    (pathlib.Path(__file__).parents[3] / "tests/vectors/signing_vectors.json").read_text()
)


def test_issued_vc_v1_bytes():
    for case in VECTORS["issued_vc_v1"]:
        data = case["input"]
        out = DidSdk.issued_vc_v1_bytes(
            issuer_did=data["issuer_did"],
            subject_did=data["subject_did"],
            vc_type=data["vc_type"],
            vc_hash=data["vc_hash"],
        )
        assert out.decode() == case["expected_bytes_utf8"]


def test_vp_v1_bytes():
    for case in VECTORS["vp_v1"]:
        data = case["input"]
        out = DidSdk.vp_v1_bytes(
            holder=data["holder"],
            challenge=data["challenge"],
            domain=data["domain"],
            vc_hashes=data["vc_hashes"],
        )
        assert out.decode() == case["expected_bytes_utf8"]


def test_gateway_access_v1_bytes():
    for case in VECTORS["gateway_access_v1"]:
        data = case["input"]
        out = DidSdk.gateway_access_v1_bytes(
            data["did"], data["agent_email"], data["challenge"]
        )
        assert out.decode() == case["expected_bytes_utf8"]


def test_provider_credential_claims_v1_bytes():
    for case in VECTORS["provider_credential_claims_v1"]:
        data = case["input"]
        out = DidSdk.provider_credential_claims_v1_bytes(
            data["profile"], data["claims"]
        )
        assert out.decode() == case["expected_bytes_utf8"]


def test_anchor_host_evidence_v1_bytes():
    for case in VECTORS["anchor_host_evidence_v1"]:
        data = case["input"]
        out = DidSdk.anchor_host_evidence_v1_bytes(
            data["profile"], data["claims"]
        )
        assert out.decode() == case["expected_bytes_utf8"]


def test_vp_sd_v1_bytes():
    for case in VECTORS["vp_sd_v1"]:
        data = case["input"]
        out = DidSdk.vp_sd_v1_bytes(
            data["holder"],
            data["challenge"],
            data["domain"],
            data["disclosures_hash"],
            data["vc_hashes"],
        )
        assert out.decode() == case["expected_bytes_utf8"]


def test_governance_signing_inputs():
    out = DidSdk.participant_registration_v1_bytes(
        7,
        "did:web:issuer.example.com",
        "5Operator",
        "Issuer",
        ["EmailGateway", "Warrant"],
        ["example.com"],
    )
    assert out.decode() == (
        "ParticipantRegistration-v1\n7\ndid:web:issuer.example.com\n"
        "5Operator\nIssuer\nEmailGateway,Warrant\nexample.com"
    )
    assert DidSdk.operator_rotation_v1_bytes(7, "5New", 9).decode() == (
        "OperatorRotation-v1\n7\n5New\n9"
    )
    assert DidSdk.controller_did_rotation_v1_bytes(7, "did:web:new", 9).decode() == (
        "ControllerDidRotation-v1\n7\ndid:web:new\n9"
    )
    assert DidSdk.delegation_authorization_v1_bytes("h", "did:key:z", "op", 9).decode() == (
        "DelegationAuthorization-v1\nh\ndid:key:z\nop\n9"
    )


def test_fixed_seed_signature():
    for case in VECTORS["fixed_seed_signature"]:
        out = DidSdk.ed25519_sign_with_seed(
            case["seed_hex"], case["payload_utf8"].encode()
        )
        assert out.hex() == case["expected_signature_hex"]


def test_unknown_override_is_rejected():
    with pytest.raises(ValueError):
        DidSdk(not_a_real_option="x")


def test_async_roundtrip():
    async def run():
        with tempfile.TemporaryDirectory() as tmp:
            sdk = DidSdk(
                key_vault_scheme="memory-keystore",
                key_vault_password="test-password",
                vc_storage_path=tmp,
            )
            sdk.set_request_handler(lambda event: True)
            assert sdk.resolved_config()["key_vault"]["scheme"] == "memory-keystore"

            did = await sdk.generate_did_key()
            assert did.startswith("did:key:z")
            assert len(sdk.resolve_did_key(did)) == 32

            peer = await sdk.generate_did_peer("0")
            assert peer.startswith("did:peer:0")
            assert sdk.resolve_did_peer(peer)["id"] == peer

            signature = await sdk.sign_with_did_key(b"hello", purpose="test")
            assert len(signature) == 64

            record = await sdk.create_did()
            assert record["did"].startswith("did:key:z")
            assert record["method"] == "key"
            assert sdk.resolve_did(record["did"])["did"] == record["did"]

            vc = await sdk.issue_self_asserted_vc(
                {"name": "Alice", "type": "TestCredential"}
            )
            assert vc["issuer"] == record["did"]
            assert vc["proof"] is not None
            vc_hash = await sdk.store_vc(vc)
            loaded = await sdk.get_vc(vc_hash)
            assert loaded["id"] == vc["id"]
            assert len(await sdk.list_vcs()) == 1

            vp = await sdk.build_vp([vc], "challenge-1", "example.com")
            assert vp["holder"] == record["did"]
            assert vp["proof"]["jws"]

            auth = await sdk.sign_issue_authorization(
                record["did"], "TestCredential", "a" * 64, 1700000000
            )
            assert len(auth) == 64

            await sdk.remove_vc(vc_hash)
            assert await sdk.get_vc(vc_hash) is None

    asyncio.run(run())


def test_user_rejected_error_is_importable():
    assert issubclass(UserRejectedError, RuntimeError)
    assert issubclass(InvalidArgumentError, ValueError)
