"""Python 绑定：确认处理、验证 API、委托授权与异常层次。"""

import asyncio
import copy
import tempfile

import pytest

from did_sdk import (
    ConfirmationUnavailableError,
    DecryptionFailedError,
    DidSdk,
    DidSdkError,
    InvalidArgumentError,
    InvalidKeyFormatError,
    InvalidPasswordError,
    KeystoreLockedError,
    NotFoundError,
    UserRejectedError,
)

VC_HASH = "blake2b:" + "a" * 64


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
                "5Operator",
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
            assert events[1]["challenge"] == "challenge-demo"
            assert events[1]["requestor"] == "relying-party"
            assert events[2]["credential_types"] == [
                "TestCredential",
                "VerifiableCredential",
            ]
            assert events[2]["challenge"] == "challenge-1"
            assert events[3]["fields"] == ["DelegationAuthorization"]
            assert events[3]["purpose"] == "delegation"
            assert events[3]["requestor"] == "did:web:delegate.example.com"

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
