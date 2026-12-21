//! Self Identity end-to-end example.
//!
//! Shows a host-provided `KeyVault`, Self Identity bootstrap and DID rotation, signing
//! with the derived DID, VC issuance and encrypted wallet storage, and a selective
//! disclosure presentation with verification.

use std::sync::Arc;

use did_sdk::keyvault_core::{KeyNamespace, KeyVault, MemoryKeystore};
use did_sdk::{
    AutoConfirmHandler, DidSdkConfig, FileSelfIdentityStateStore, SelectiveVpRequest,
    SelfIdentityManager, SigningContext, build_did_sdk_with_vault,
};
use secrecy::SecretString;
use serde_json::json;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let vault: Arc<dyn KeyVault> = Arc::new(MemoryKeystore::new());

    let config = DidSdkConfig {
        vc_storage_path: dir.path().join("vc-store"),
        resolved_password: Some(SecretString::from("self-identity-demo".to_owned())),
        ..DidSdkConfig::default()
    };
    let sdk = build_did_sdk_with_vault(&config, vault.clone())?;
    sdk.set_request_handler(Arc::new(AutoConfirmHandler));

    // Self Identity: bootstrap an identity in the same KeyVault, then rotate its DID.
    let manager = SelfIdentityManager::open(
        vault.clone(),
        KeyNamespace::ClientDid,
        None,
        Arc::new(FileSelfIdentityStateStore::new(
            dir.path().join("self-identity.json"),
        )),
    )
    .await?;
    let host_home = did_sdk::canonical_host_home(dir.path())?;
    let host_id = did_sdk::derive_host_self_id(&host_home, "example-machine")?;
    let initial = manager.create(&host_id, Some("mail-service")).await?;
    let identity = manager.rotate(&initial.self_id).await?;
    let history = manager.history(&identity.self_id).await?;
    let vault_keys = vault.list_keys(Some(KeyNamespace::ClientDid)).await?;

    // Use the active Self Identity DID as the SDK's local signing DID.
    let local = sdk
        .attach_did_key(
            &identity.active_did,
            identity.key_id.clone(),
            Some("mail-service".into()),
        )
        .await?;
    sdk.set_active_did(&local.did)?;

    let signing_context = SigningContext {
        purpose: "self-identity-demo".into(),
        payload_summary: "sign a message with the process identity".into(),
        requestor: None,
    };
    let signature = sdk
        .sign_with_did(
            &identity.active_did,
            b"hello self identity",
            signing_context,
        )
        .await?;
    let signature_verified = sdk
        .verify_with_did(&identity.active_did, b"hello self identity", &signature.0)
        .await?;

    // VC wallet: issue a credential with two disclosable claims and store it encrypted.
    let claims = json!({
        "type": "ContactCredential",
        "credentialSubject": {
            "id": identity.active_did,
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

    println!("self_id={}", identity.self_id);
    println!("active_did={}", identity.active_did);
    println!("did_rotation_history={}", history.len());
    println!("keyvault_keys={}", vault_keys.len());
    println!("signature_verified={signature_verified}");
    println!("vc_verified={}", vc_verification.verified);
    println!("stored_vc_hash={vc_hash}");
    println!("disclosable_attributes={}", disclosable.join(","));
    println!("vp_verified={}", vp_verification.verified);
    println!("disclosed_claim_count={}", vp_verification.disclosure_count);

    Ok(())
}
