"""Python binding tests: ServiceIdentityBinding proof and activity verification."""

import copy
import json
import pathlib

import pytest

from did_sdk import DidSdk, InvalidArgumentError

FIXTURE = json.loads(
    (
        pathlib.Path(__file__).parents[3]
        / "tests/vectors/service_identity_binding_fixture.json"
    ).read_text()
)


def test_verify_service_identity_binding_fixture_and_validity():
    DidSdk.verify_service_identity_binding(FIXTURE)
    assert DidSdk.is_service_identity_binding_active(FIXTURE, 1_700_000_001)
    assert not DidSdk.is_service_identity_binding_active(FIXTURE, 1_800_000_001)


def test_verify_service_identity_binding_rejects_tampering():
    tampered = copy.deepcopy(FIXTURE)
    tampered["claims"]["binding_id"] = "binding-tampered"
    with pytest.raises(InvalidArgumentError):
        DidSdk.verify_service_identity_binding(tampered)
