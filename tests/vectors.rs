//! 三语言 golden vector 的 Rust 侧测试。

#![allow(clippy::unwrap_used, clippy::expect_used)]

use serde_json::Value;

const VECTORS: &str = include_str!("vectors/signing_vectors.json");
const SERVICE_IDENTITY_BINDING_FIXTURE: &str =
    include_str!("vectors/service_identity_binding_fixture.json");

fn vectors() -> Value {
    serde_json::from_str(VECTORS).expect("valid vector JSON")
}

fn hex_decode(value: &str) -> Vec<u8> {
    hex::decode(value).expect("valid hex")
}

#[test]
fn issued_vc_v1_bytes() {
    let json = vectors();
    for case in json["issued_vc_v1"].as_array().expect("array") {
        let input = &case["input"];
        let bytes = did_sdk::keyvault_core::signing_input::issued_vc_v1(
            input["issuer_did"].as_str().unwrap(),
            input["subject_did"].as_str().unwrap(),
            input["vc_type"].as_str().unwrap(),
            input["vc_hash"].as_str().unwrap(),
        );
        assert_eq!(
            String::from_utf8(bytes).unwrap(),
            case["expected_bytes_utf8"].as_str().unwrap()
        );
    }
}

#[test]
fn vp_v1_bytes() {
    let json = vectors();
    for case in json["vp_v1"].as_array().expect("array") {
        let input = &case["input"];
        let hashes = input["vc_hashes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|value| value.as_str().unwrap().to_string())
            .collect::<Vec<_>>();
        let bytes = did_sdk::keyvault_core::signing_input::vp_v1(
            input["holder"].as_str().unwrap(),
            input["challenge"].as_str().unwrap(),
            input["domain"].as_str().unwrap(),
            &hashes,
        );
        assert_eq!(
            String::from_utf8(bytes).unwrap(),
            case["expected_bytes_utf8"].as_str().unwrap()
        );
    }
}

#[test]
fn host_key_binding_v1_bytes() {
    let json = vectors();
    for case in json["host_key_binding_v1"].as_array().expect("array") {
        let input = &case["input"];
        let bytes = did_sdk::keyvault_core::signing_input::host_key_binding_v1(
            input["profile"].as_str().unwrap(),
            input["host_id"].as_str().unwrap(),
            input["host_did"].as_str().unwrap(),
            input["generation"].as_u64().unwrap(),
            input["previous_binding_id"].as_str(),
            input["previous_host_did"].as_str(),
            input["issued_at"].as_u64().unwrap(),
            input["valid_from"].as_u64(),
            input["valid_until"].as_u64(),
            input["key_nonce"].as_str().unwrap(),
            input["host_root_scheme"].as_u64().unwrap() as u32,
            input["host_fingerprint_provider"].as_str().unwrap(),
        );
        assert_eq!(
            String::from_utf8(bytes).unwrap(),
            case["expected_bytes_utf8"].as_str().unwrap()
        );
    }
}

#[test]
fn provider_credential_claims_v1_bytes() {
    let json = vectors();
    for case in json["provider_credential_claims_v1"]
        .as_array()
        .expect("array")
    {
        let input = &case["input"];
        let bytes = did_sdk::provider::claims_signing_input(
            input["profile"].as_str().unwrap(),
            &input["claims"],
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(bytes).unwrap(),
            case["expected_bytes_utf8"].as_str().unwrap()
        );
    }
}

#[test]
fn anchor_host_evidence_v1_bytes() {
    let json = vectors();
    for case in json["anchor_host_evidence_v1"].as_array().expect("array") {
        let input = &case["input"];
        let claims: did_sdk::AnchorHostEvidenceClaims =
            serde_json::from_value(input["claims"].clone()).expect("claims");
        let bytes = claims
            .signing_input(input["profile"].as_str().unwrap())
            .unwrap();
        assert_eq!(
            String::from_utf8(bytes).unwrap(),
            case["expected_bytes_utf8"].as_str().unwrap()
        );
    }
}

#[test]
fn service_identity_binding_fixture_verifies() {
    let binding: did_sdk::ServiceIdentityBinding =
        serde_json::from_str(SERVICE_IDENTITY_BINDING_FIXTURE).expect("SIB fixture");
    binding.verify_proofs().expect("SIB proofs verify");
    assert!(binding.is_active_at(1_700_000_001));
    assert!(!binding.is_active_at(1_800_000_001));
}

#[test]
fn fixed_seed_signature() {
    let json = vectors();
    for case in json["fixed_seed_signature"].as_array().expect("array") {
        let seed_bytes = hex_decode(case["seed_hex"].as_str().unwrap());
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&seed_bytes);
        let payload = case["payload_utf8"].as_str().unwrap().as_bytes();
        let signature = did_sdk::keyvault_core::crypto::ed25519::sign_with_seed(&seed, payload);
        assert_eq!(
            hex::encode(&signature),
            case["expected_signature_hex"].as_str().unwrap()
        );

        let signing_key = ed25519_dalek::SigningKey::from_bytes(&seed);
        let public_key = signing_key.verifying_key().to_bytes();
        assert!(did_sdk::keyvault_core::crypto::ed25519::verify(
            &public_key,
            payload,
            &signature
        ));
    }
}

#[test]
fn vp_sd_v1_hashes_come_from_real_source_material() {
    let json = vectors();
    for case in json["vp_sd_v1"].as_array().expect("array") {
        let source = &case["source"];
        let disclosures: Vec<did_sdk::Disclosure> =
            serde_json::from_value(source["disclosures"].clone()).unwrap();
        let credentials: Vec<did_sdk::VerifiableCredential> =
            serde_json::from_value(source["credentials"].clone()).unwrap();
        let hashes = credentials
            .iter()
            .map(did_sdk::vc_hash)
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(
            serde_json::Value::Array(
                hashes
                    .iter()
                    .cloned()
                    .map(serde_json::Value::String)
                    .collect()
            ),
            case["input"]["vc_hashes"]
        );
        assert_eq!(
            did_sdk::sd::disclosures_hash(&disclosures).unwrap(),
            case["input"]["disclosures_hash"].as_str().unwrap()
        );
        let signing_input = did_sdk::keyvault_core::signing_input::vp_sd_v1(
            case["input"]["holder"].as_str().unwrap(),
            case["input"]["challenge"].as_str().unwrap(),
            case["input"]["domain"].as_str().unwrap(),
            case["input"]["disclosures_hash"].as_str().unwrap(),
            &hashes,
        );
        assert_eq!(
            String::from_utf8(signing_input).unwrap(),
            case["expected_bytes_utf8"].as_str().unwrap()
        );
    }
}

#[test]
fn fixed_sd_disclosure_v2_digests() {
    let json = vectors();
    for case in json["sd_disclosure_v2"].as_array().expect("array") {
        let salt = hex_decode(case["salt_hex"].as_str().unwrap());
        let name = case["name"].as_str().unwrap();
        let value = &case["value"];
        assert_eq!(
            did_sdk::keyvault_core::sd::base64url_encode(&salt),
            case["salt_b64u"].as_str().unwrap()
        );
        let digest = did_sdk::keyvault_core::sd::disclosure_hash(&salt, name, value).unwrap();
        assert_eq!(
            hex::encode(digest),
            case["expected_hash_hex"].as_str().unwrap()
        );
        assert_eq!(
            did_sdk::keyvault_core::sd::disclosure_hash_string(&salt, name, value).unwrap(),
            case["expected_hash_b64u"].as_str().unwrap()
        );
    }
}

#[test]
fn governance_signing_inputs() {
    let json = vectors();
    for case in json["participant_registration_v1"]
        .as_array()
        .expect("array")
    {
        let input = &case["input"];
        let business_types = input["business_types"]
            .as_array()
            .unwrap()
            .iter()
            .map(|value| value.as_str().unwrap().to_string())
            .collect::<Vec<_>>();
        let authorized_domains = input["authorized_domains"]
            .as_array()
            .unwrap()
            .iter()
            .map(|value| value.as_str().unwrap().to_string())
            .collect::<Vec<_>>();
        let bytes = did_sdk::keyvault_core::signing_input::participant_registration_v1(
            input["participant_id"].as_u64().unwrap() as u32,
            input["controller_did"].as_str().unwrap(),
            input["operator"].as_str().unwrap(),
            input["chain_role"].as_str().unwrap(),
            &business_types,
            &authorized_domains,
        );
        assert_eq!(
            String::from_utf8(bytes).unwrap(),
            case["expected_bytes_utf8"].as_str().unwrap()
        );
    }
    for case in json["operator_rotation_v1"].as_array().expect("array") {
        let input = &case["input"];
        let bytes = did_sdk::keyvault_core::signing_input::operator_rotation_v1(
            input["participant_id"].as_u64().unwrap() as u32,
            input["new_operator"].as_str().unwrap(),
            input["timestamp"].as_u64().unwrap(),
        );
        assert_eq!(
            String::from_utf8(bytes).unwrap(),
            case["expected_bytes_utf8"].as_str().unwrap()
        );
    }
    for case in json["controller_did_rotation_v1"]
        .as_array()
        .expect("array")
    {
        let input = &case["input"];
        let bytes = did_sdk::keyvault_core::signing_input::controller_did_rotation_v1(
            input["participant_id"].as_u64().unwrap() as u32,
            input["new_controller_did"].as_str().unwrap(),
            input["timestamp"].as_u64().unwrap(),
        );
        assert_eq!(
            String::from_utf8(bytes).unwrap(),
            case["expected_bytes_utf8"].as_str().unwrap()
        );
    }
    for case in json["delegation_authorization_v1"]
        .as_array()
        .expect("array")
    {
        let input = &case["input"];
        let bytes = did_sdk::keyvault_core::signing_input::delegation_authorization_v1(
            input["vc_hash"].as_str().unwrap(),
            input["delegate_did"].as_str().unwrap(),
            input["delegate_operator"].as_str().unwrap(),
            input["timestamp"].as_u64().unwrap(),
        );
        assert_eq!(
            String::from_utf8(bytes).unwrap(),
            case["expected_bytes_utf8"].as_str().unwrap()
        );
    }
}

#[test]
fn gateway_access_v1_bytes() {
    let json = vectors();
    for case in json["gateway_access_v1"].as_array().expect("array") {
        let input = &case["input"];
        let bytes = did_sdk::keyvault_core::signing_input::gateway_access_v1(
            input["did"].as_str().unwrap(),
            input["agent_email"].as_str().unwrap(),
            input["challenge"].as_str().unwrap(),
        );
        assert_eq!(
            String::from_utf8(bytes).unwrap(),
            case["expected_bytes_utf8"].as_str().unwrap()
        );
    }
}

#[test]
fn vp_sd_v1_bytes() {
    let json = vectors();
    for case in json["vp_sd_v1"].as_array().expect("array") {
        let input = &case["input"];
        let hashes = input["vc_hashes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|value| value.as_str().unwrap().to_string())
            .collect::<Vec<_>>();
        let bytes = did_sdk::keyvault_core::signing_input::vp_sd_v1(
            input["holder"].as_str().unwrap(),
            input["challenge"].as_str().unwrap(),
            input["domain"].as_str().unwrap(),
            input["disclosures_hash"].as_str().unwrap(),
            &hashes,
        );
        assert_eq!(
            String::from_utf8(bytes).unwrap(),
            case["expected_bytes_utf8"].as_str().unwrap()
        );
    }
}
