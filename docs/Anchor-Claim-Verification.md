# Anchor Claim Verification (did-sdk)

Status: implementation contract for the type-level Anchor claim layer.
Related design: `plans/2026-12-22-host-centric-credential-model-design.md` §6.1.
Related Host contract: `impl/did-sdk/docs/Host-Identity-Contract.md`.

Anchor verification has two distinct layers:

1. **Envelope / G8 attestation**: chain-owner signed the exact Anchor JSON, with a nonce and
   lifecycle metadata. `did_sdk::anchor::verify_attested_anchor` verifies this with a caller-pinned
   chain-owner signer/root. Product clients should use the built-in
   `trust::ChainOwnerTrustDomain` preload path; see `ChainOwner-Trust-Bundle.md`.
2. **Type-level claim**: the Anchor's type-specific payload hash must be rebuilt from the claim
   evidence. `did_sdk::anchor_claim` implements this layer.

Both layers are required. The type-level function does not decide trust roots, retrieve DNS, or
accept network replies.

Host-grounded core Anchor profiles (`anchor.email-binding/v2`, `anchor.domain-control/v1`) also
require the issuer Host evidence described in `Credential-Profile-Wire-Contract.md` §4.2:

- `AnchorRecord` carries optional `profile`, `issuer_host`, `issuer_host_proof` and `subject_host`
  fields;
- `AnchorHostEvidenceClaims::signing_input(profile)` is the exact `AnchorHostEvidence-v1` input
  signed by the Host proof;
- `verify_hosted_anchor_claim(record, context)` verifies the exact registered profile, subjectHost
  rule, record subject, Host proof and the type-level claim below;
- G8/envelope verification, issuer authority role, Host-key currentness and Address HostBinding
  currentness remain caller checks.

`verify_anchor_type_claim` remains the historical type-level verifier for hostless records.
Current acceptance of the three host-grounded profiles must use `verify_hosted_anchor_claim` and
must not downgrade to the legacy function. As a fail-closed guard, when `record.profile` is
present, `verify_anchor_type_claim` automatically enforces the same registered Host/profile
evidence before the type-level check and reports a failure as `AnchorClaimError::HostEvidence`; a
profile-bearing record cannot bypass Host evidence through the legacy entry point.

## API

```rust
use did_sdk::anchor_claim::{
    AnchorClaimContext, AnchorClaimError, verify_anchor_type_claim,
    email_binding_preimage, domain_control_preimage, payload_hash,
    decode_key_agreement_public_key, domain_control_txt_name, domain_control_txt_value,
};
```

### Claim types

| Anchor type | Evidence | Verification |
|---|---|---|
| `EmailBinding` anchor v2 | `did`, normalized email, `keyAgreementPublicKey` | Rebuild `EmailBinding-v2\n{did}\n{email}\n{issuer_did}\n{keyAgreementPublicKey}\n`, hash with BLAKE2b-256, compare `payload_hash`, and require `record.public_payload` to be exactly `{"did","keyAgreementPublicKey"}` matching the context |
| `DomainControl` | domain, resolved TXT records | Rebuild `DomainControl-v1\n...`, compare `payload_hash`, require `_email-verification.<domain>` = `ev-anchor=chain:<anchor_id>` |
| `IssuedVc` (extension) | VC | Reuse the existing VC anchor binding check (`anchor_id`, type, issuer, payload hash) |
| `HostIdentityAnchor` | full Host-signed anchor in `record.public_payload`; for updates also the previous anchor id and previous HostKeyBinding | Verify the Host proof, rebuild the claim hash, check the record issuer/subject, and for updates verify generation/previous-binding continuity |

Preimage bytes end in a trailing newline. Email is trimmed/lowercased and must contain exactly one
`@`; domain is trimmed/lowercased. Fields must not contain newlines.

EmailBinding anchor v2 wire form (the only accepted EmailBinding claim):

- profile `anchor.email-binding/v2`, anchor type `EmailBinding`, subject `Email(<email>)`;
- `record.public_payload` is exactly
  `{"did":"<did:key:...>","keyAgreementPublicKey":"<32-byte X25519 public key>"}`;
- `keyAgreementPublicKey` is the canonical **unpadded base64url** encoding of the 32-byte X25519
  public key (43 characters, no `=`); padded, standard-base64, wrong-length and all-zero values
  fail closed;
- `payload_hash` is `blake2b:` + lowercase hex BLAKE2b-256 of the five-line
  `EmailBinding-v2` preimage above. The preimage covers `did`, canonical `email`, the record
  issuer DID and `keyAgreementPublicKey`;
- the Host evidence claims include `public_payload` and `payload_hash`, so the issuer Host proof
  covers the key as well; the complete stored record is covered by the AnchorProof.

EmailBinding v1 and the retired `KeyEncryption` claim/profile are not accepted. There is no
separate address key-agreement proof type: the X25519 key belongs to the EmailBinding anchor v2
claim.

`verify_anchor_type_claim(record, context)`:

- rejects an evidence variant whose type differs from `record.anchor_type`;
- rejects a payload hash mismatch;
- for EmailBinding, additionally requires the exact v2 `public_payload` (`did` and
  `keyAgreementPublicKey`) to match the context;
- for DomainControl, additionally requires the supplied TXT evidence to contain the expected value;
- for IssuedVc, returns `InvalidIssuedVc` on binding failure;
- for HostIdentityAnchor, requires `record.public_payload`, verifies the embedded host proof, checks
  `record.issuer_did` and the `Host` subject, rebuilds the claim hash, and verifies update
  continuity when previous context is supplied.
- when `record.profile` is present, requires the exact registered host-grounded profile, its
  Host evidence and subjectHost rule before checking the type-level claim.

The caller must perform envelope/G8 verification and lifecycle checks (`verify_attested_anchor`,
`verify_anchor_active`) before relying on the result.

### Lifetime / status separation

`AnchorClaimError` covers malformed evidence, claim mismatch and, for profile-bearing records,
Host-evidence failure. It intentionally does not cover G8 proof signatures, nonces, trust roots,
revoked/expired state, or VC issuer authorization. Those remain in `anchor`/profile/application
validators.

### DomainControl TXT evidence

DNS resolution is a host/transport concern. The host supplies the TXT strings resolved for the
domain. The claim verifier requires one value equal to
`domain_control_txt_value(anchor.anchor_id)`. The expected DNS name is exposed by
`domain_control_txt_name(domain)` for logging/diagnostics without requiring DNS in the SDK.

### IssuedVc extension

`IssuedVc` remains an explicit extension, not part of the default core anchor catalog. The helper
calls the existing strict VC anchor-binding check and does not verify the VC's own proof or issuer
authorization.

### HostIdentityAnchor evidence

`HostIdentityAnchor` is special because its complete Host-signed claim is carried in
`record.public_payload`. The generic claim verifier parses that field, validates the Host proof via
`HostIdentityAnchor::verify_host_proof`, checks that the record issuer is the current HostDID and
the record subject is `Host(host_id)`, and compares `record.payload_hash` with the claim hash.

Use `AnchorClaimContext::HostIdentityAnchor` with:

- both previous fields `None` for an initial anchor; or
- `previous_anchor_id` and `previous_host_key_binding` for an update, which verifies the
  previous-anchor id and HostKeyBinding generation/previous-link continuity via
  `HostIdentityAnchor::verify_update`.

Initial authority HostBinding proof signatures, authority currentness, chain-owner current pointer,
and G8 lifecycle state are not checked by this synchronous claim layer. For initial anchors the
caller must also verify the authority HostBindings with
`HostIdentityAnchor::verify_initial` (or the chain-owner authority verifier) and verify the
authority currentness; the type-level check here only validates the embedded claim shape and Host
proof.

## Ownership boundary

- did-sdk: type-level claim preimage/hash checks, G8 envelope verification, local root checks.
- chain-owner: Anchor body/type registry, storage, lifecycle, G8 signer.
- chain-sdk/host: fetch attested evidence and resolve DNS/authority data; must not replace did-sdk
  trust roots or claim validation.

AIMail's `aimail-protocol` crate re-exports the three claim preimage builders, the DNS TXT
challenge helpers, `payload_hash` and `AnchorType` from this module; its former local
claim-encoding copies and narrow anchor-type definition were removed. Product repositories must
not reintroduce call-site-specific claim encoders or claim-type definitions.

`aimail-protocol::anchor::verify_attested_anchor` delegates G8 proof verification and the
canonical `AnchorRecord` parse to this module's `verify_attested_anchor` before mapping the result
to AIMail's wire DTO; its former local signature-verification copy was removed.

AIMail's pure mail verifier also calls `verify_anchor_type_claim` for EmailBinding claims, using a
small DTO adapter for the fields not needed by the type-level check; its former local
preimage/hash comparison was removed.

The Gateway's DID-Auth address verification and EmailBindingVC issuance validate the EmailBinding
type-level claim through `verify_anchor_type_claim`; its DomainControl write gate validates the
DomainControl claim through the same entry point. Their issuer, lifecycle, G8 and trust policy
checks remain separate caller responsibilities.

## Not yet implemented here

- Production root injection for the preloaded trust bundle is a release task; the mechanism is
  specified in `ChainOwner-Trust-Bundle.md`.

## Tests

The Rust implementation tests cover canonical preimages, hash matching, changed evidence,
DomainControl TXT presence/mismatch, type mismatch, IssuedVc binding, and HostIdentityAnchor
initial/update claim routing. Existing `tests/anchor_verification.rs` covers the G8 evidence layer.
