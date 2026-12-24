//! did-sdk end-to-end example.
//!
//! Shows a host-provided `KeyVault`, did:key generation, signing with the local DID,
//! VC issuance and encrypted wallet storage, and a selective disclosure presentation
//! with verification.

use std::sync::Arc;

use did_sdk::keyvault_core::{KeyVault, MemoryKeystore};
use did_sdk::{
    AutoConfirmHandler, DidSdkConfig, SelectiveVpRequest, SigningContext,
    build_did_sdk_with_vault,
};
use secrecy::SecretString;
use serde_json::json;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let vault: Arc<dyn KeyVault> = Arc::new(MemoryKeystore::new());

    let config = DidSdkConfig {
        store_root: dir.path().join("store"),
        resolved_password: Some(SecretString::from("self-identity-demo".to_owned())),
        ..DidSdkConfig::default()
    };
    let sdk = build_did_sdk_with_vault(&config, vault.clone())?;
    sdk.set_request_handler(Arc::new(AutoConfirmHandler));

    // One local did:key identity for signing; did:key is derived from the KeyVault key.
    let active_did = sdk.generate_did_key().await?;

    let signing_context = SigningContext {
        purpose: "self-identity-demo".into(),
        payload_summary: "sign a message with the process identity".into(),
        requestor: None,
    };
    let signature = sdk
        .sign_with_did(&active_did, b"hello did:key", signing_context)
        .await?;
    let signature_verified = sdk
        .verify_with_did(&active_did, b"hello did:key", &signature.0)
        .await?;

    // VC wallet: issue a credential with two disclosable claims and store it encrypted.
    let claims = json!({
        "type": "ContactCredential",
        "credentialSubject": {
            "id": active_did,
            "name": "Alice",
            "email": "alice@example.com"
        }
    });
    let (vc, disclosures) = sdk
        .issue_selective_vc(claims, &["name".into(), "email".into()])
        .await?;
    let vc_verification = sdk.verify_vc(&vc).await?;
    let vc_hash = sdk
        .store_vc_with_disclosures(vc.clone(), disclosures)
        .await?;
    let disclosable = sdk.list_disclosable_attributes(&vc_hash).await?;

    // Selective disclosure: reveal only `name`; `email` remains hidden.
    let vp = sdk
        .build_vp_selective(
            vec![SelectiveVpRequest {
                credential: vc,
                disclose: vec!["name".into()],
            }],
            "challenge-demo",
            "example.com",
        )
        .await?;
    let vp_verification = sdk.verify_vp(&vp, "challenge-demo").await?;

    println!("active_did={active_did}");
    println!("signature_verified={signature_verified}");
    println!("vc_verified={}", vc_verification.verified);
    println!("stored_vc_hash={vc_hash}");
    println!("disclosable_attributes={}", disclosable.join(","));
    println!("vp_verified={}", vp_verification.verified);
    println!("disclosed_claim_count={}", vp_verification.disclosure_count);

    Ok(())
}
