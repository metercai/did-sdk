"""Python 绑定：确认处理、验证 API、委托授权与异常层次。"""

import asyncio
import copy
import hashlib
import tempfile

import pytest

from did_sdk import (
    ConfirmationUnavailableError,
    DecryptionFailedError,
    DidSdk,
    DidSdkError,
    DisclosureAmbiguousError,
    DisclosureDuplicateError,
    DisclosureHashMismatchError,
    DisclosureMissingError,
    InvalidArgumentError,
    InvalidKeyFormatError,
    InvalidPasswordError,
    KeystoreLockedError,
    NotFoundError,
    SdAlgUnsupportedError,
    UserRejectedError,
)

VC_HASH = "blake2b:" + "a" * 64
VALID_OPERATOR = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY"


def _sdk(tmp: str) -> DidSdk:
    return DidSdk(
        key_vault_scheme="memory-keystore",
        key_vault_password="p",
        vc_storage_path=tmp,
    )


def test_exception_hierarchy():
    assert issubclass(UserRejectedError, DidSdkError)
    assert issubclass(NotFoundError, DidSdkError)
    assert issubclass(ConfirmationUnavailableError, DidSdkError)
    assert issubclass(InvalidPasswordError, DidSdkError)
    assert issubclass(InvalidKeyFormatError, DidSdkError)
    assert issubclass(DecryptionFailedError, DidSdkError)
    assert issubclass(KeystoreLockedError, DidSdkError)
    assert issubclass(InvalidArgumentError, ValueError)


def test_fails_closed_without_request_handler():
    async def run():
        with tempfile.TemporaryDirectory() as tmp:
            sdk = _sdk(tmp)
            await sdk.generate_did_key()
            with pytest.raises(ConfirmationUnavailableError):
                await sdk.sign_with_did_key(b"no handler", purpose="test")
            with pytest.raises(ConfirmationUnavailableError):
                await sdk.issue_self_asserted_vc(
                    {"type": "TestCredential", "name": "Alice"}
                )

    asyncio.run(run())


def test_handler_events_verification_and_delegation():
    async def run():
        with tempfile.TemporaryDirectory() as tmp:
            sdk = _sdk(tmp)
            events = []

            def handler(event):
                events.append(event)
                if event["type"] == "vc_issue":
                    return {"approved": True, "reason": "ok"}
                if event["type"] == "authorization_request":
                    return {"approved": True}
                return True

            sdk.set_request_handler(handler)
            did = await sdk.generate_did_key()
            vc = await sdk.issue_self_asserted_vc(
                {"type": "TestCredential", "name": "Alice"}
            )
            vc_result = await sdk.verify_vc(vc)
            assert vc_result["verified"] is True
            assert vc_result["reason"] is None

            malformed = copy.deepcopy(vc)
            malformed["credentialSubject"]["claims"]["name"] = "Mallory"
            bad_result = await sdk.verify_vc(malformed)
            assert bad_result["verified"] is False
            assert bad_result["reason"] == "proof_invalid"

            signature = await sdk.sign_with_did_key(
                b"hello", purpose="challenge-demo", requestor="relying-party"
            )
            assert (
                await sdk.verify_with_did(did, b"hello", signature) is True
            )

            vp = await sdk.build_vp([vc], "challenge-1", "example.com")
            vp_result = await sdk.verify_vp(vp, "challenge-1")
            assert vp_result["verified"] is True
            assert vp_result["reason"] is None
            assert vp_result["credential_disclosures"] == [[]]
            assert vp_result["disclosure_count"] == 0

            wrong_challenge = await sdk.verify_vp(vp, "other")
            assert wrong_challenge["verified"] is False
            assert wrong_challenge["reason"] == "challenge_mismatch"

            timestamp = (1 << 32) + 7
            authorization = await sdk.sign_delegation_authorization(
                VC_HASH,
                "did:web:delegate.example.com",
                VALID_OPERATOR,
                timestamp,
            )
            assert authorization["version"] == 1
            assert authorization["timestamp"] == timestamp
            assert authorization["signer_did"] == did
            assert len(authorization["signature"]) == 64

            types = [event["type"] for event in events]
            assert types == [
                "vc_issue",
                "challenge",
                "vp_request",
                "authorization_request",
            ]
            vc_event = events[0]
            assert vc_event["issuer"] == did
            assert "TestCredential" in vc_event["credential_types"]
            assert vc_event["credential_subject"]["claims"]["name"] == "Alice"
            assert vc_event["claims"]["name"] == "Alice"
            assert vc_event["disclosures"] == []
            assert "anchor_id" not in vc_event
            assert vc_event["anchor_intent"] is None
            assert vc_event["anchor_payload_hash"] is None
            assert "challenge" not in events[1]
            assert events[1]["signer_did"] == did
            assert events[1]["purpose"] == "challenge-demo"
            assert events[1]["payload_summary"] == ""
            assert events[1]["message_digest"] == hashlib.blake2b(
                b"hello", digest_size=32
            ).hexdigest()
            assert events[1]["message_len"] == 5
            assert events[1]["requestor"] == "relying-party"
            assert events[2]["holder"] == did
            assert events[2]["challenge"] == "challenge-1"
            assert events[2]["domain"] == "example.com"
            assert events[2]["credentials"][0]["id"] == vc["id"]
            assert events[2]["disclosures"] == []
            assert events[2]["credential_types"] == [
                "TestCredential",
                "VerifiableCredential",
            ]
            assert events[2]["challenge"] == "challenge-1"
            assert events[3]["fields"] == ["DelegationAuthorization"]
            assert events[3]["purpose"] == "delegation"
            assert events[3]["requestor"] == "did:web:delegate.example.com"
            assert events[3]["values"] == {
                "version": 1,
                "signer_did": did,
                "vc_hash": VC_HASH,
                "delegate_did": "did:web:delegate.example.com",
                "delegate_operator": VALID_OPERATOR,
                "timestamp": timestamp,
            }

    asyncio.run(run())


def test_handler_rejects_and_returns_bool():
    async def run():
        with tempfile.TemporaryDirectory() as tmp:
            sdk = _sdk(tmp)
            await sdk.generate_did_key()
            sdk.set_request_handler(lambda event: {"approved": False, "reason": "no"})
            with pytest.raises(UserRejectedError):
                await sdk.sign_with_did_key(b"payload", purpose="test")
            sdk.set_request_handler(lambda event: False)
            with pytest.raises(UserRejectedError):
                await sdk.issue_self_asserted_vc(
                    {"type": "TestCredential", "name": "Alice"}
                )
            sdk.set_request_handler(lambda event: True)
            assert len(await sdk.sign_with_did_key(b"payload", purpose="test")) == 64

    asyncio.run(run())


def test_large_timestamps_and_delegation_signing_input():
    timestamp = (1 << 32) + 9
    data = DidSdk.delegation_authorization_v1_bytes(
        "blake2b:abc", "did:web:delegate.example.com", "5Operator", timestamp
    )
    assert data.decode() == (
        "DelegationAuthorization-v1\n"
        "blake2b:abc\n"
        "did:web:delegate.example.com\n"
        "5Operator\n"
        f"{timestamp}"
    )


def test_key_not_found_maps_to_not_found():
    async def run():
        with tempfile.TemporaryDirectory() as tmp:
            sdk = _sdk(tmp)
            sdk.set_request_handler(lambda event: True)
            with pytest.raises(NotFoundError):
                await sdk.sign_with_did(
                    "did:key:zMissing", b"payload", purpose="test"
                )

    asyncio.run(run())


def test_handler_default_purpose_is_sign():
    async def run():
        with tempfile.TemporaryDirectory() as tmp:
            sdk = _sdk(tmp)
            events = []
            sdk.set_request_handler(lambda event: events.append(event) or True)
            did = await sdk.generate_did_key()

            await sdk.sign_with_did_key(b"x")
            assert len(events) == 1
            assert events[0]["type"] == "challenge"
            assert events[0]["signer_did"] == did
            assert events[0]["purpose"] == "sign"
            assert events[0]["payload_summary"] == ""
            assert events[0]["message_len"] == 1
            assert events[0]["requestor"] is None

            await sdk.sign_with_did(did, b"yy")
            assert len(events) == 2
            assert events[1]["type"] == "challenge"
            assert events[1]["signer_did"] == did
            assert events[1]["purpose"] == "sign"
            assert events[1]["message_len"] == 2

    asyncio.run(run())


def test_handler_failures_are_signing_errors_not_user_rejections():
    async def run():
        with tempfile.TemporaryDirectory() as tmp:
            sdk = _sdk(tmp)
            await sdk.generate_did_key()

            def raising_handler(event):
                raise RuntimeError("boom")

            for handler in (
                raising_handler,
                lambda event: None,
                lambda event: {"approved": "yes"},
            ):
                sdk.set_request_handler(handler)
                with pytest.raises(DidSdkError) as exc_info:
                    await sdk.sign_with_did_key(b"x", purpose="test")
                assert not isinstance(exc_info.value, UserRejectedError)

    asyncio.run(run())


def test_register_did_document_restores_peer1_cache():
    async def run():
        with tempfile.TemporaryDirectory() as tmp:
            sdk = _sdk(tmp + "/issuer")
            peer = await sdk.generate_did_peer("1")
            document = sdk.resolve_did_peer(peer)

            fresh = _sdk(tmp + "/fresh")
            with pytest.raises(InvalidArgumentError):
                fresh.resolve_did_peer(peer)
            fresh.register_did_document(document)
            assert fresh.resolve_did_peer(peer)["id"] == peer

    asyncio.run(run())


def test_disclosure_errors_have_stable_subclasses():
    assert issubclass(DisclosureHashMismatchError, DidSdkError)
    assert issubclass(DisclosureDuplicateError, DidSdkError)
    assert issubclass(DisclosureAmbiguousError, DidSdkError)
    assert issubclass(DisclosureMissingError, DidSdkError)
    assert issubclass(SdAlgUnsupportedError, DidSdkError)

    async def run():
        with tempfile.TemporaryDirectory() as tmp:
            sdk = _sdk(tmp)
            sdk.set_request_handler(lambda event: True)
            await sdk.generate_did_key()
            issued = await sdk.issue_selective_vc(
                {
                    "type": "IDCardVC",
                    "name": "Alice",
                    "gender": "F",
                },
                ["name"],
            )
            vc, disclosures = issued["vc"], issued["disclosures"]
            await sdk.store_vc_with_disclosures(vc, disclosures)

            with pytest.raises(DisclosureMissingError):
                await sdk.build_vp_selective(
                    [{"credential": vc, "disclose": ["missing"]}],
                    "challenge",
                    "example.com",
                )

            with pytest.raises(DisclosureDuplicateError):
                await sdk.build_vp_selective(
                    [{"credential": vc, "disclose": ["name", "name"]}],
                    "challenge",
                    "example.com",
                )

            with pytest.raises(DisclosureAmbiguousError):
                await sdk.build_vp_selective(
                    [
                        {"credential": vc, "disclose": ["name"]},
                        {"credential": vc, "disclose": ["name"]},
                    ],
                    "challenge",
                    "example.com",
                )

            vp = await sdk.build_vp_selective(
                [{"credential": vc, "disclose": ["name"]}],
                "challenge",
                "example.com",
            )
            vp["disclosures"][0][2] = "Mallory"
            with pytest.raises(DisclosureHashMismatchError):
                await sdk.verify_vp(vp, "challenge")

            tampered = copy.deepcopy(vc)
            tampered["credentialSubject"]["_sd_alg"] = "sha-256"
            with pytest.raises(SdAlgUnsupportedError):
                await sdk.verify_vc(tampered)

    asyncio.run(run())
