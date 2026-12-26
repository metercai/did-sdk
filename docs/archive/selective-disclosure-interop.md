# Selective Disclosure Interoperability Contract

This document fixes the byte-level contract between `did-sdk` and `chain-sdk` for VC-native
salted-hash selective disclosure. Both sides must use the same primitives; no independent
implementations are permitted.

Related: [DidSdk Interface Contract](DidSdk-Interface-Contract.md) ·
[ChainSdk Interface Contract](https://github.com/metercai/chain-sdk/blob/main/docs/ChainSdk-Interface-Contract.md).

---

## 1. Disclosure

JSON array:

```json
["<base64url(salt)>", "<claim_name>", <claim_value>]
```

- `salt`: 16 bytes from a CSPRNG, stored as canonical base64url without padding. The canonical
  spelling is enforced: padding, non-canonical encodings and decoded lengths other than 16 bytes
  are rejected.
- `claim_name`: non-empty UTF-8 string.
- `claim_value`: any JSON value. The hash input distinguishes its type explicitly; see §2.

`Disclosure` lives in `did-sdk`; salt and hash primitives live in did-sdk's internal
`did_sdk::keyvault_core::sd` module.

---

## 2. `_sd` Hash

For a disclosure with raw 16-byte salt, UTF-8 name and JSON value:

```text
SHA-256(
    "did-sdk/sd/v2\0" ||
    u32be(salt_len) || salt(16 raw bytes) ||
    u32be(name_len) || UTF-8(name) ||
    type_tag || u32be(value_len) || value_bytes
)
```

- `u32be` is an unsigned 32-bit big-endian length in bytes. `name_len` is the UTF-8 byte length of
  the name, and `value_len` is the byte length of the encoded value.
- `type_tag` is one byte: `0` null, `1` false, `2` true, `3` number, `4` string, `5` array,
  `6` object.
- For `null`, `false` and `true`, `value_len` is `0` and there are no value bytes.
- For numbers, `value_bytes` is the number's JSON serialization as produced by `serde_json`.
- For strings, `value_bytes` is the raw UTF-8 bytes of the string (without JSON quotes).
- For arrays and objects, `value_bytes` is compact canonical JSON with object keys sorted at every
  level and no insignificant whitespace. Arrays preserve element order.
- The domain separator is the literal ASCII bytes `did-sdk/sd/v2` followed by one NUL byte.
- The disclosure's salt string is canonical base64url-decoded first; the hash input includes the
  resulting 16 raw bytes, never the base64url text.
- Salt length is a fixed-length field and must be exactly 16. The hash primitive rejects any other
  salt length.

`H` is the resulting 32-byte SHA-256 digest.

- `_sd` stores the canonical unpadded base64url of `H`;
- `credentialSubject._sd_alg = "sha-256-v2"`;
- each VC and each attribute has an independent 16-byte CSPRNG salt;
- verification rejects a disclosure whose salt is not canonical unpadded base64url or does not
  decode to exactly 16 bytes;
- `sha-256-v2` is the only supported `_sd_alg`.

---

## 3. `vp_sd_v1` Signing Input

```text
VP-SD-v1
{holder}
{challenge}
{domain}
{disclosures_hash}
{vc_hash_1}
{vc_hash_2}
...
```

- `vc_hash`: BLAKE2b-256 **lowercase hex** (64 characters, no `blake2b:` prefix) of the full VC's
  compact JSON (`serde_json::to_vec` representation, including its proof, `credentialStatus`
  (when present) and `anchor_id` fields
  when present);
- `disclosures_hash`: SHA-256 **lowercase hex** (64 characters) of the canonical JSON of the
  disclosure array. The canonical JSON is compact, sorts object keys recursively, preserves
  disclosure order, and keeps each disclosure as the three-element array
  `[salt, name, value]` with the canonical salt string;
- order of `vc_hash` matches `verifiableCredential`;
- no trailing newline.

The only implementation is `did_sdk::keyvault_core::signing_input::vp_sd_v1`; `chain-sdk` calls
it through `did_sdk::keyvault_core`.

---

## 4. VP Shape

```json
{
  "holder": "did:key:...",
  "verifiableCredential": [ ... ],
  "challenge": "...",
  "domain": "...",
  "disclosures": [ ["salt", "name", "value"] ],
  "proof": {
    "type": "Ed25519Signature2020",
    "verificationMethod": "...",
    "jws": "..."
  }
}
```

- if `disclosures` is present (including `[]`), the holder signs with `vp_sd_v1`;
- if `disclosures` is absent, the VP is an ordinary VP signed with `vp_v1` for backward
  compatibility;
- `proof.jws` is base58btc in the POC, consistent with `did-sdk`.
- each disclosure salt is stored in canonical unpadded base64url; a verifier rejects invalid
  encodings or a decoded length other than 16 bytes.

---

## 5. Verification Order and Shared Grouping

Before proof or disclosure processing, `verify_vp` rejects a VP with more than 256 credentials,
more than 8,192 disclosures, or a serialized JSON size above 16 MiB (16,777,216 bytes), and returns
`InvalidArgument`. These bounds are enforced by verification; the VP builders do not apply them.
The holder and each presented VC must still verify within those bounds.

1. `challenge` equals the expected value;
2. the holder DID resolves and the holder proof verifies over `vp_sd_v1` (or `vp_v1` when
   `disclosures` is absent), using the holder document's authentication method;
3. each VC verifies, including its issuer proof, dates, and selective-disclosure structure: an
   `_sd` array requires `_sd_alg = "sha-256-v2"`, and an unsupported or missing `_sd_alg` is
   rejected (`sd_alg_unsupported`);
4. every disclosure hash must match the `_sd` set of exactly one presented VC under the grouping
   rule below;
5. a disclosure hash matching no VC is `disclosure_hash_mismatch`, and one matching more than one
   VC is `disclosure_ambiguous`;
6. a duplicate name within the matched VC is rejected (`disclosure_duplicate`), while the same
   attribute name may be disclosed from different VCs when its hash resolves to each VC
   independently;
7. a disclosure name that also appears as a top-level plaintext property of the matched VC's
   `credentialSubject` is rejected with `InvalidArgument`; this is not a `disclosure_*` code;
8. anchor / revocation checks are performed by `chain-sdk` separately; `did-sdk` performs none.

**Shared grouping rule.** `build_vp_selective` and `verify_vp` invoke the same grouping routine.
The builder runs it before requesting confirmation and signing, so it does not produce a VP that
the verifier rejects for disclosure attribution. For each disclosure:

- its recomputed hash must appear in exactly one presented VC's `_sd` set (matching more than one
  is `disclosure_ambiguous`, matching none is `disclosure_hash_mismatch`);
- a repeated name within that VC is `disclosure_duplicate`;
- a disclosure name present in plaintext at the top level of that VC's `credentialSubject` is
  rejected with `InvalidArgument`.

The same name may be disclosed from different VCs when each disclosure's hash resolves to its own
VC. Repeating the same stored VC in a selective request can make identical `_sd` hashes match
multiple credential slots and is therefore rejected as ambiguous when a disclosure is being
attributed.

`did-sdk` returns matched disclosures per VC in `credential_disclosures`, aligned with the
`credentials` result array. A disclosure hash that matches no VC is `disclosure_hash_mismatch`; a
hash that matches more than one VC is `disclosure_ambiguous`.

The VP `domain` is included in the holder signing input, but `verify_vp` does not accept or check
an expected domain. Callers must compare `vp.domain` with their expected domain as part of
acceptance.

---

## 6. Error Codes

| Code | Meaning |
|---|---|
| `disclosure_hash_mismatch` | recomputed hash is not in `_sd` |
| `disclosure_duplicate` | same attribute disclosed twice within one VC |
| `disclosure_ambiguous` | recomputed hash matches more than one presented VC |
| `disclosure_missing` | requested/required disclosure is absent |
| `sd_alg_unsupported` | `_sd_alg` is missing or not `sha-256-v2` |

Plaintext/disclosure name overlap is rejected by the shared grouping rule as `InvalidArgument`
rather than a disclosure-named code. A missing or unsupported `_sd_alg` is reported as
`sd_alg_unsupported`.

---

## 7. Privacy Boundary

Selective disclosure prevents hidden-claim disclosure, forged claims, cross-VC linkage (distinct salts) and
dictionary attacks. It does **not** prevent linkability across presentations of the same VC,
colluding verifiers reconstructing attributes, or verifier retention of disclosed values.

BBS+ is not part of this contract. Any future upgrade must add a new, explicitly versioned
mechanism and `_sd_alg` value rather than changing the v2 hash input or `vp_sd_v1`.
