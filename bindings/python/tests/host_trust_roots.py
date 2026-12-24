"""Test helper: dedicated first-provisioning Host trust-roots file."""

import json
import os
import tempfile

TEST_TRUST_ROOT_DID = "did:key:z6MktULudTtAsAhRegYPiZ6631RV3viv12qd4GQF8z1xB22S"


def trust_roots_file():
    """Return a JSON file containing one valid Ed25519 did:key test root."""
    directory = tempfile.mkdtemp(prefix="did-sdk-host-trust-roots-")
    path = os.path.join(directory, "trust-roots.json")
    with open(path, "w", encoding="utf-8") as handle:
        json.dump([TEST_TRUST_ROOT_DID], handle)
    return path
