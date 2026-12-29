//! Live Person Backup Service roundtrip smoke test (ignored by default).
//!
//! Run only against a disposable test deployment:
//! `PERSON_BACKUP_SMOKE_URL=http://127.0.0.1:18092 \
//!   cargo test --test person_backup_live_smoke -- --ignored --nocapture`
//!
//! Every authority and passphrase is generated ephemeral for the test and is never printed.
//! The backup is retired with an owner-authenticated DELETE at the end.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::io::Write as _;
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use did_sdk::backup::{
    BackupAccessAuthority, BackupScope, PersonBackupEnvelope, RecoveryPassphrase,
};
use did_sdk::crypto::ed25519::{public_key_from_seed, sign_with_seed};
use did_sdk::crypto::encode_did_key;
use serde_json::Value;
use sha2::{Digest as _, Sha256};

const REQUEST_AUTH_DOMAIN: &str = "aimail.person-backup.request/v1";
const CREATED_AT: &str = "2026-12-30T00:00:00Z";

struct HttpReply {
    status: u16,
    body: String,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).expect("OS entropy");
    bytes
}

fn signed_headers<F>(method: &str, target: &str, signer: &str, sign: &F, body: &[u8]) -> Vec<String>
where
    F: Fn(&[u8]) -> Vec<u8>,
{
    let timestamp = now_unix();
    let nonce = hex::encode(random_bytes::<16>());
    let body_sha256 = hex::encode(Sha256::digest(body));
    let text = format!(
        "{REQUEST_AUTH_DOMAIN}\n{method}\n{target}\n{signer}\n{timestamp}\n{nonce}\n{body_sha256}"
    );
    let signature = hex::encode(sign(text.as_bytes()));
    vec![
        format!("x-person-backup-signer: {signer}"),
        format!("x-person-backup-timestamp: {timestamp}"),
        format!("x-person-backup-nonce: {nonce}"),
        format!("x-person-backup-signature: {signature}"),
    ]
}

fn curl(method: &str, url: &str, headers: &[String], body: Option<&[u8]>) -> HttpReply {
    let mut command = Command::new("curl");
    command
        .arg("-sS")
        .arg("--max-time")
        .arg("30")
        .arg("--noproxy")
        .arg("*")
        .arg("--request")
        .arg(method);
    for header in headers {
        command.arg("-H").arg(header);
    }
    if body.is_some() {
        command
            .arg("-H")
            .arg("content-type: application/json")
            .arg("--data-binary")
            .arg("@-")
            .stdin(Stdio::piped());
    } else {
        command.stdin(Stdio::null());
    }
    command
        .arg("--write-out")
        .arg("\n__HTTP_STATUS__:%{http_code}")
        .arg(url)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().expect("spawn curl");
    if let Some(body) = body {
        let mut stdin = child.stdin.take().expect("curl stdin");
        stdin.write_all(body).expect("write curl request body");
    }
    let output = child.wait_with_output().expect("curl wait");
    assert!(
        output.status.success(),
        "curl failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8_lossy(&output.stdout);
    let marker = "\n__HTTP_STATUS__:";
    let marker_at = text.rfind(marker).expect("curl status marker");
    let status = text[marker_at + marker.len()..]
        .trim()
        .parse::<u16>()
        .expect("curl HTTP status");
    let body_text = text[..marker_at]
        .strip_suffix('\n')
        .unwrap_or(&text[..marker_at])
        .to_string();
    HttpReply {
        status,
        body: body_text,
    }
}

fn signed_request<F>(
    method: &str,
    url: &str,
    target: &str,
    signer: &str,
    sign: &F,
    body: Option<&[u8]>,
) -> HttpReply
where
    F: Fn(&[u8]) -> Vec<u8>,
{
    let body_bytes = body.unwrap_or(&[]);
    let headers = signed_headers(method, target, signer, sign, body_bytes);
    curl(method, url, &headers, body)
}

fn expect_error(reply: &HttpReply, status: u16, code: &str, label: &str) {
    assert_eq!(
        reply.status, status,
        "{label}: unexpected HTTP {}; body={}",
        reply.status, reply.body
    );
    let value: Value = serde_json::from_str(&reply.body)
        .unwrap_or_else(|error| panic!("{label}: malformed error JSON ({error}): {}", reply.body));
    assert_eq!(
        value["error"].as_str(),
        Some(code),
        "{label}: unexpected error body: {}",
        reply.body
    );
    println!("{label}: status={status} error={code}");
}

#[test]
#[ignore = "live Person Backup Service smoke; set PERSON_BACKUP_SMOKE_URL and use --ignored"]
fn live_person_backup_service_roundtrip_smoke() {
    let base_url = std::env::var("PERSON_BACKUP_SMOKE_URL")
        .expect("set PERSON_BACKUP_SMOKE_URL to the disposable live service")
        .trim_end_matches('/')
        .to_string();
    assert!(!base_url.is_empty());

    // Ephemeral owner authority: only its public DID is printed.
    let owner_seed = random_bytes::<32>();
    let owner_did = encode_did_key(&public_key_from_seed(&owner_seed));
    let passphrase = RecoveryPassphrase::new(hex::encode(random_bytes::<32>()))
        .expect("ephemeral recovery passphrase");
    let suffix = hex::encode(random_bytes::<8>());
    let backup_id = format!("person-backup-smoke-{}-{suffix}", now_unix());
    let plaintext = format!("person-backup-live-smoke-plaintext-{suffix}").into_bytes();

    let mut envelope = PersonBackupEnvelope::seal(
        BackupScope::Identity,
        &backup_id,
        1,
        CREATED_AT,
        &plaintext,
        &passphrase,
    )
    .expect("seal identity envelope");
    let access = BackupAccessAuthority::derive(&passphrase, &backup_id).expect("derive access");
    assert_eq!(
        envelope.backup_access_authority.as_deref(),
        Some(access.did()),
        "seal must set the derived access authority"
    );
    let owner_input = envelope
        .owner_signing_input(&owner_did)
        .expect("owner signing input");
    let owner_signature = sign_with_seed(&owner_seed, &owner_input);
    envelope
        .set_owner_signature(&owner_did, &owner_signature)
        .expect("set owner signature");
    let envelope_body = serde_json::to_vec(&envelope).expect("serialize envelope");

    let target = format!("/person-backups/{backup_id}");
    let url = format!("{base_url}{target}");
    let list_target = format!("{target}/revisions");
    let list_url = format!("{base_url}{list_target}");
    let owner_sign = |message: &[u8]| sign_with_seed(&owner_seed, message);
    let access_sign = |message: &[u8]| access.sign(message).to_vec();

    println!("backup_id={backup_id}");
    println!("owner_did={owner_did}");
    println!("backup_access_authority={}", access.did());
    println!("owner_signing_input_len={}", owner_input.len());
    println!("envelope_bytes={}", envelope_body.len());

    let put = signed_request(
        "PUT",
        &url,
        &target,
        &owner_did,
        &owner_sign,
        Some(&envelope_body),
    );
    assert_eq!(
        put.status, 201,
        "owner PUT failed: {} {}",
        put.status, put.body
    );
    let put_json: Value = serde_json::from_str(&put.body).expect("PUT response JSON");
    assert_eq!(put_json["revision"].as_u64(), Some(1));
    assert_eq!(
        put_json["owner_authority"].as_str(),
        Some(owner_did.as_str())
    );
    assert_eq!(
        put_json["backup_access_authority"].as_str(),
        Some(access.did())
    );
    println!("PUT owner: status=201 revision=1 owner_and_access_pinned=true");

    let anonymous_get = curl("GET", &url, &[], None);
    expect_error(&anonymous_get, 401, "missing_request_auth", "GET anonymous");

    let get = signed_request("GET", &url, &target, access.did(), &access_sign, None);
    assert_eq!(
        get.status, 200,
        "access GET failed: {} {}",
        get.status, get.body
    );
    let get_json: Value = serde_json::from_str(&get.body).expect("GET response JSON");
    let fetched: PersonBackupEnvelope =
        serde_json::from_value(get_json["envelope"].clone()).expect("GET envelope");
    assert_eq!(fetched, envelope);
    assert_eq!(
        get_json["backup_access_authority"].as_str(),
        Some(access.did())
    );
    let opened = fetched.open(&passphrase).expect("decrypt fetched envelope");
    assert_eq!(opened, plaintext);
    println!(
        "GET access: status=200 plaintext_match=true bytes={}",
        opened.len()
    );

    let list = signed_request(
        "GET",
        &list_url,
        &list_target,
        access.did(),
        &access_sign,
        None,
    );
    assert_eq!(
        list.status, 200,
        "access revisions list failed: {} {}",
        list.status, list.body
    );
    let list_json: Value = serde_json::from_str(&list.body).expect("list response JSON");
    assert_eq!(list_json["latest_revision"].as_u64(), Some(1));
    assert_eq!(
        list_json["revisions"].as_array().map(Vec::len),
        Some(1),
        "expected one revision in list"
    );
    println!("GET access revisions: status=200 latest_revision=1");

    let access_put = signed_request(
        "PUT",
        &url,
        &target,
        access.did(),
        &access_sign,
        Some(&envelope_body),
    );
    expect_error(
        &access_put,
        403,
        "not_authorized_for_backup",
        "PUT with access authority",
    );

    let access_delete = signed_request("DELETE", &url, &target, access.did(), &access_sign, None);
    expect_error(
        &access_delete,
        403,
        "not_authorized_for_backup",
        "DELETE with access authority",
    );

    let owner_delete = signed_request("DELETE", &url, &target, &owner_did, &owner_sign, None);
    assert_eq!(
        owner_delete.status, 200,
        "owner DELETE failed: {} {}",
        owner_delete.status, owner_delete.body
    );
    let delete_json: Value = serde_json::from_str(&owner_delete.body).expect("DELETE JSON");
    assert!(delete_json["retired_at"].as_u64().is_some());
    println!("DELETE owner: status=200 retired=true");

    let after_retire = signed_request("GET", &url, &target, access.did(), &access_sign, None);
    expect_error(
        &after_retire,
        410,
        "backup_retired",
        "GET access after retire",
    );
    println!("SMOKE_OK");
}
