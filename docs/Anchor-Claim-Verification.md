# Anchor Claim Verification (did-sdk)

Status: implementation contract for the two-stage Anchor verification layer.
Related Host contract: `Host-Identity-Contract.md` (signed `host-trust-roots` document).

Anchor acceptance runs one fixed sequence owned by `did_sdk::AnchorVerifier`:

1. **Proof stage / AnchorProof-v1**: a registered `AnchorProofVerifier` checks the proof version,
   nonce, trusted signer root, exact signed `anchor_json` (`AnchorProof-v1` domain) and expected
   anchor id. The trusted set is an `AnchorProofRoots` any-of set of Ed25519 `did:key` DIDs read
   from the Host's signed `host-trust-roots` document. Nonce, signer, anchor-id and signature
   failures are `AnchorProofError`; the proof is never re-signed or re-serialized.
2. **Lifecycle**: `verify_anchor_active` rejects revoked or expired records at the caller's `now`.
3. **Claim stage**: an `AnchorClaimVerifier` selected by the exact
   `(AnchorType, Option<profile>)` key rebuilds the type-specific payload hash and verifies any
   host-grounded evidence.

The default registry is frozen to AnchorProof v1 plus:
`EmailBinding` + `anchor.email-binding/v2`, `DomainControl` + `anchor.domain-control/v1`, and
`HostIdentityAnchor` + `host.identity-anchor/v2`. `IssuedVc` is an explicit extension
(`IssuedVcClaimVerifier`) and is not accepted until registered. Removed legacy AnchorType kinds
no longer exist in the enum; unknown wire kinds fail to decode and unknown claim keys fail closed.

The old public evidence entry points and the source-bound trust store are removed. The
type-level and host-grounded claim helpers remain private and are used only by the registered
verifiers.

## API

```rust
use did_sdk::{
    AnchorClaimContext, AnchorEvidence, AnchorProofRoots, AnchorVerifier, Expectation,
};

let roots: AnchorProofRoots = host_context.trust_roots().await?;
let evidence = AnchorEvidence { anchor_json, proof };
let verified = AnchorVerifier::new(roots).verify(
    &evidence,
    &Expectation::new(anchor_id, nonce),
    &AnchorClaimContext::EmailBinding { did, email, key_agreement_public_key },
    now,
)?;
let record = verified.record();
```

The caller supplies the proof roots, expected anchor id/nonce, claim context and `now`. The
verifier performs no I/O. DomainControl TXT evidence and issuer authority/Host-key currentness
and Address HostBinding currentness remain caller checks after a successful claim verification.

### Claim types

| Anchor type | Evidence | Verification |
|---|---|---|
| `EmailBinding` anchor v2 | `did`, normalized email, `keyAgreementPublicKey` | Rebuild `EmailBinding-v2\n{did}\n{email}\n{issuer_did}\n{keyAgreementPublicKey}\n`, hash with BLAKE2b-256, compare `payload_hash`, and require `record.public_payload` to be exactly `{"did","keyAgreementPublicKey"}` matching the context |
| `DomainControl` | domain, resolved TXT records | Rebuild `DomainControl-v1\n...`, compare `payload_hash`, require `_email-verification.<domain>` = `ev-anchor=chain:<anchor_id>` |
| `IssuedVc` (extension) | VC | Explicit `IssuedVcClaimVerifier` opt-in; reuse the VC anchor binding check (`anchor_id`, type, issuer, payload hash) |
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

### Host-grounded core Anchor profiles

`EmailBinding` anchor v2 and `DomainControl` v1 carry `profile`, `issuer_host`,
`issuer_host_proof` and (for the Address profile) `subject_host` in `AnchorRecord`.
`AnchorHostEvidenceClaims::signing_input(profile)` defines the Host proof input
(`AnchorHostEvidence-v1`) over the immutable claim evidence. The registered claim verifiers
require the exact profile, subjectHost rule, record subject, Host proof and type-level claim.
EmailBinding v2 additionally requires the exact `public_payload` and includes the key in the
payload hash; EmailBinding v1 and `KeyEncryption` are not accepted.

The caller first runs `AnchorVerifier` and then verifies issuer authority, Host-key currentness
and Address HostBinding currentness. Typed claim access (`VerifiedAnchor::claim_as`) exposes
the verified claim only after all three stages succeeded.

### Lifetime / status separation

`AnchorClaimError` covers malformed evidence and claim mismatch; `AnchorProofError` covers proof
version/nonce/roots/signature/anchor-id failures; lifecycle errors are
`AnchorVerificationError::{AnchorRevoked, AnchorExpired}`. None of these includes VC issuer
authorization, service authorization or `credentialStatus`; those remain separate caller checks.

### DomainControl TXT evidence

DNS resolution is a host/transport concern. The host supplies the TXT strings resolved for the
domain. The claim verifier requires one value equal to
`domain_control_txt_value(anchor.anchor_id)`. The expected DNS name is exposed by
`domain_control_txt_name(domain)` for logging/diagnostics without requiring DNS in the SDK.

### IssuedVc extension

`IssuedVc` remains an explicit extension, not part of the default core anchor catalog. Callers
that accept it must register `IssuedVcClaimVerifier`; the helper calls the strict VC anchor
binding check and does not verify the VC's own proof or issuer authorization.

### HostIdentityAnchor evidence

`HostIdentityAnchor` is special because its complete Host-signed claim is carried in
`record.public_payload`. The registered claim verifier parses that field, validates the Host
proof via `HostIdentityAnchor::verify_host_proof`, checks that the record issuer is the current
HostDID and the record subject is `Host(host_id)`, and compares `record.payload_hash` with the
claim hash.

Use `AnchorClaimContext::HostIdentityAnchor` with:

- both previous fields `None` for an initial anchor; or
- `previous_anchor_id` and `previous_host_key_binding` for an update, which verifies the
  previous-anchor id and HostKeyBinding generation/previous-link continuity via
  `HostIdentityAnchor::verify_update`.

Initial authority HostBinding proof signatures, authority currentness, chain-owner current pointer,
and lifecycle state are not checked by the claim layer. For initial anchors the caller must also
verify the authority HostBindings with `HostIdentityAnchor::verify_initial` (or the chain-owner
authority verifier) and verify authority currentness; the claim check here only validates the
embedded claim shape and Host proof.

## Ownership boundary

- did-sdk: AnchorProof-v1 proof verification, lifecycle and type-level claim checks, local root
  and claim-registry checks.
- chain-owner: Anchor body/type registry, storage, lifecycle, AnchorProof signer.
- chain-sdk/host: fetch attested evidence and resolve DNS/authority data; must pass the Host's
  signed `AnchorProofRoots` to the did-sdk verifier and must not replace its trust roots or claim
  validation.

AIMail's `aimail-protocol` re-exports the claim preimage builders, DNS TXT challenge helpers,
`payload_hash` and `AnchorType` from did-sdk, and calls the same `AnchorVerifier` primitives.
Product repositories must not reintroduce call-site-specific claim encoders or claim-type
definitions.

## Tests

The Rust implementation tests cover canonical preimages, hash matching, changed evidence,
DomainControl TXT presence/mismatch, type mismatch, IssuedVc extension opt-in,
HostIdentityAnchor initial/update claims, root validation and proof failures. Integration tests
in `tests/anchor_verifier.rs` cover the fixed two-stage order, exact registry matching, unknown
claim fail-closed behavior and removed AnchorType wire kinds. The lifecycle and VC-binding tests
are in `tests/anchor_verification.rs`.
