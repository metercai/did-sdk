//! DID 方法与 DID 文档辅助（did:key / did:peer）。

use std::collections::HashMap;

use crate::keyvault_core::crypto::{blake2::blake2b256, decode_did_key_pubkey, encode_did_key};
use multibase::Base;

use crate::{DidDocument, DidSdkError, PeerNumalgo, VerificationMethod};

fn split_peer_numalgo(did: &str) -> Result<(u8, &str), DidSdkError> {
    let rest = did
        .strip_prefix("did:peer:")
        .ok_or_else(|| DidSdkError::DidResolutionFailed(format!("not a did:peer: {did}")))?;
    let mut chars = rest.chars();
    let first = chars
        .next()
        .ok_or_else(|| DidSdkError::DidResolutionFailed("empty did:peer identifier".into()))?;
    if !first.is_ascii_digit() {
        return Err(DidSdkError::UnsupportedDidMethod(format!(
            "did:peer numalgo {first}"
        )));
    }
    let encoded = &rest[first.len_utf8()..];
    if encoded.is_empty() {
        return Err(DidSdkError::DidResolutionFailed(
            "did:peer identifier has no encoded value".into(),
        ));
    }
    Ok((first as u8 - b'0', encoded))
}

/// 构造 did:key 文档。
pub fn did_key_document(pubkey: &[u8; 32]) -> DidDocument {
    let did = encode_did_key(pubkey);
    let multibase = did.strip_prefix("did:key:").unwrap_or_default().to_string();
    DidDocument {
        id: did.clone(),
        also_known_as: Vec::new(),
        verification_method: vec![VerificationMethod {
            id: format!("{did}#key-1"),
            type_: "Ed25519VerificationKey2020".into(),
            controller: did.clone(),
            public_key_multibase: Some(multibase),
            public_key_jwk: None,
        }],
        authentication: vec![format!("{did}#key-1")],
        assertion_method: vec![format!("{did}#key-1")],
        service: Vec::new(),
    }
}

/// 构造 did:peer 及其文档。
///
/// **POC 简化格式（不是 DID Peer 标准的完整实现，不宣称标准兼容）**：
/// - numalgo 0：`did:peer:0z<multibase(0xED01||key)>`
/// - numalgo 1：`did:peer:1z<base58btc(blake2b256(generator JSON))>`，generator 为
///   `{"publicKeyMultibase":"..."}`，文档由本地保存
/// - numalgo 2：`did:peer:2z<multibase(0xED01||key)>`（POC 简化编码）
pub fn encode_peer_did(pubkey: &[u8; 32], numalgo: PeerNumalgo) -> (String, DidDocument) {
    let multibase = encode_did_key(pubkey)
        .strip_prefix("did:key:")
        .unwrap_or_default()
        .to_string();
    let mut data = Vec::with_capacity(34);
    data.extend_from_slice(&[0xED, 0x01]);
    data.extend_from_slice(pubkey);
    let encoded = multibase::encode(Base::Base58Btc, &data);
    match numalgo {
        PeerNumalgo::Zero => {
            let did = format!("did:peer:0{encoded}");
            (did.clone(), document_for_peer(&did, &multibase))
        }
        PeerNumalgo::Two => {
            let did = format!("did:peer:2{encoded}");
            (did.clone(), document_for_peer(&did, &multibase))
        }
        PeerNumalgo::One => {
            let json = peer1_generator(&multibase);
            let hash = blake2b256(&json);
            let did = format!("did:peer:1{}", multibase::encode(Base::Base58Btc, hash));
            let mut doc = document_for_peer(&did, &multibase);
            doc.id = did.clone();
            doc.verification_method[0].id = format!("{did}#key-1");
            doc.verification_method[0].controller = did.clone();
            doc.authentication = vec![format!("{did}#key-1")];
            doc.assertion_method = vec![format!("{did}#key-1")];
            (did, doc)
        }
    }
}

fn peer1_generator(multibase: &str) -> Vec<u8> {
    serde_json::json!({ "publicKeyMultibase": multibase })
        .to_string()
        .into_bytes()
}

fn validate_peer1_document(did: &str, document: &DidDocument) -> Result<(), DidSdkError> {
    let (numalgo, encoded) = split_peer_numalgo(did)?;
    if numalgo != 1 {
        return Ok(());
    }
    let method_id = format!("{did}#key-1");
    if document.id != did
        || !document.also_known_as.is_empty()
        || !document.service.is_empty()
        || document.verification_method.len() != 1
        || document.authentication.len() != 1
        || document.authentication[0] != method_id
        || document.assertion_method.len() != 1
        || document.assertion_method[0] != method_id
    {
        return Err(DidSdkError::DidResolutionFailed(
            "did:peer:1 retained document must be the canonical single-key document".into(),
        ));
    }
    let method = &document.verification_method[0];
    if method.id != method_id
        || method.controller != did
        || !matches!(
            method.type_.as_str(),
            "Ed25519VerificationKey2020" | "Ed25519VerificationKey2018"
        )
        || method.public_key_jwk.is_some()
    {
        return Err(DidSdkError::DidResolutionFailed(
            "did:peer:1 retained document has an invalid verification method".into(),
        ));
    }
    let multibase = method.public_key_multibase.as_deref().ok_or_else(|| {
        DidSdkError::DidResolutionFailed("did:peer:1 document has no public key".into())
    })?;
    let expected = multibase::encode(Base::Base58Btc, blake2b256(&peer1_generator(multibase)));
    if expected != encoded {
        return Err(DidSdkError::DidResolutionFailed(
            "did:peer:1 document hash mismatch".into(),
        ));
    }
    Ok(())
}

fn document_for_peer(did: &str, multibase: &str) -> DidDocument {
    DidDocument {
        id: did.to_string(),
        also_known_as: Vec::new(),
        verification_method: vec![VerificationMethod {
            id: format!("{did}#key-1"),
            type_: "Ed25519VerificationKey2020".into(),
            controller: did.to_string(),
            public_key_multibase: Some(multibase.to_string()),
            public_key_jwk: None,
        }],
        authentication: vec![format!("{did}#key-1")],
        assertion_method: vec![format!("{did}#key-1")],
        service: Vec::new(),
    }
}

/// 解析 did:peer。numalgo 1 需要调用方提供本地文档缓存。
pub fn resolve_peer(
    did: &str,
    docs: &HashMap<String, DidDocument>,
) -> Result<DidDocument, DidSdkError> {
    if let Some(document) = docs.get(did) {
        if did.starts_with("did:peer:1") {
            validate_peer1_document(did, document)?;
        }
        return Ok(document.clone());
    }
    let (numalgo, encoded) = split_peer_numalgo(did)?;
    let _public_key = decode_multibase_key(encoded)?;
    match numalgo {
        0 | 2 => Ok(document_for_peer(did, encoded)),
        1 => Err(DidSdkError::DidResolutionFailed(
            "did:peer:1 requires the accompanying DID document".into(),
        )),
        other => Err(DidSdkError::UnsupportedDidMethod(format!(
            "did:peer numalgo {other}"
        ))),
    }
}

/// 从多 base58/multibase 字符串解析 Ed25519 公钥。
pub fn decode_multibase_key(encoded: &str) -> Result<[u8; 32], DidSdkError> {
    let (base, data) = multibase::decode(encoded)
        .map_err(|error| DidSdkError::DidResolutionFailed(format!("invalid multibase: {error}")))?;
    if base != Base::Base58Btc {
        return Err(DidSdkError::DidResolutionFailed(format!(
            "unsupported multibase: {base:?}"
        )));
    }
    let key_bytes = match data.as_slice() {
        [0xED, 0x01, rest @ ..] if rest.len() == 32 => rest,
        bytes if bytes.len() == 32 => bytes,
        _ => {
            return Err(DidSdkError::DidResolutionFailed(
                "unsupported DID key multicodec".into(),
            ));
        }
    };
    let mut key = [0u8; 32];
    key.copy_from_slice(key_bytes);
    Ok(key)
}

/// 从 DID 文档中取第一个 Ed25519 公钥。
pub fn document_public_key(document: &DidDocument) -> Result<[u8; 32], DidSdkError> {
    for method in &document.verification_method {
        if let Ok(key) = verification_method_public_key(method) {
            return Ok(key);
        }
    }
    Err(DidSdkError::DidResolutionFailed(
        "DID document has no Ed25519 public key".into(),
    ))
}

fn verification_method_public_key(method: &VerificationMethod) -> Result<[u8; 32], DidSdkError> {
    if let Some(encoded) = &method.public_key_multibase {
        return decode_multibase_key(encoded);
    }
    if let Some(jwk) = &method.public_key_jwk {
        if let (Some("OKP"), Some("Ed25519"), Some(x)) = (
            jwk.get("kty").and_then(|value| value.as_str()),
            jwk.get("crv").and_then(|value| value.as_str()),
            jwk.get("x").and_then(|value| value.as_str()),
        ) {
            let bytes = base64url_decode(x)?;
            if bytes.len() == 32 {
                let mut key = [0u8; 32];
                key.copy_from_slice(&bytes);
                return Ok(key);
            }
        }
    }
    Err(DidSdkError::DidResolutionFailed(
        "verification method has no Ed25519 public key".into(),
    ))
}

/// Resolve a DID document from built-in method material and local did:peer:1 documents.
pub fn resolve_document(
    did: &str,
    docs: &HashMap<String, DidDocument>,
) -> Result<DidDocument, DidSdkError> {
    if did.starts_with("did:key:") {
        return did_key_document_from_did(did);
    }
    if did.starts_with("did:peer:") {
        return resolve_peer(did, docs);
    }
    Err(DidSdkError::UnsupportedDidMethod(did.to_string()))
}

/// Select the verification method named by a proof and validate its controller and
/// purpose relationship with the DID document.
pub fn select_verification_method<'a>(
    document: &'a DidDocument,
    verification_method_id: &str,
    purpose: &str,
) -> Result<&'a VerificationMethod, DidSdkError> {
    let method = document
        .verification_method
        .iter()
        .find(|method| method.id == verification_method_id)
        .ok_or_else(|| {
            DidSdkError::DidResolutionFailed(format!(
                "verification method not found: {verification_method_id}"
            ))
        })?;
    if method.controller != document.id {
        return Err(DidSdkError::DidResolutionFailed(format!(
            "verification method controller mismatch: {}",
            method.controller
        )));
    }
    if !matches!(
        method.type_.as_str(),
        "Ed25519VerificationKey2020" | "Ed25519VerificationKey2018"
    ) {
        return Err(DidSdkError::DidResolutionFailed(format!(
            "unsupported verification method type: {}",
            method.type_
        )));
    }
    let authorized = match purpose {
        "assertion" => document
            .assertion_method
            .iter()
            .any(|reference| reference == verification_method_id),
        "authentication" => document
            .authentication
            .iter()
            .any(|reference| reference == verification_method_id),
        other => {
            return Err(DidSdkError::InvalidArgument(format!(
                "unknown verification purpose: {other}"
            )));
        }
    };
    if !authorized {
        return Err(DidSdkError::DidResolutionFailed(format!(
            "verification method is not authorized for {purpose}: {verification_method_id}"
        )));
    }
    Ok(method)
}

/// Return the Ed25519 public key of the named verification method after
/// validating its controller and purpose relationship with the document.
pub fn selected_public_key(
    document: &DidDocument,
    verification_method_id: &str,
    purpose: &str,
) -> Result<[u8; 32], DidSdkError> {
    let method = select_verification_method(document, verification_method_id, purpose)?;
    verification_method_public_key(method)
}

/// 解析 did:key 文档。
pub fn did_key_document_from_did(did: &str) -> Result<DidDocument, DidSdkError> {
    let pubkey = decode_did_key_pubkey(did)
        .map_err(|error| DidSdkError::DidResolutionFailed(error.to_string()))?;
    Ok(did_key_document(&pubkey))
}

fn base64url_decode(value: &str) -> Result<Vec<u8>, DidSdkError> {
    multibase::decode(format!("u{value}"))
        .map(|(_, data)| data)
        .map_err(|error| DidSdkError::DidResolutionFailed(format!("invalid base64url: {error}")))
}

/// 从 did:key / did:peer:0 / did:peer:2 直接解析公钥。
pub fn public_key_from_did(did: &str) -> Result<[u8; 32], DidSdkError> {
    if did.starts_with("did:key:") {
        return decode_did_key_pubkey(did)
            .map_err(|error| DidSdkError::DidResolutionFailed(error.to_string()));
    }
    if did.starts_with("did:peer:") {
        let (numalgo, encoded) = split_peer_numalgo(did)?;
        if matches!(numalgo, 0 | 2) {
            return decode_multibase_key(encoded);
        }
    }
    Err(DidSdkError::UnsupportedDidMethod(did.to_string()))
}

/// 从 DID 解析公钥；did:peer:1 需要本地文档缓存。
pub fn public_key_from_did_with_docs(
    did: &str,
    docs: &HashMap<String, DidDocument>,
) -> Result<[u8; 32], DidSdkError> {
    if did.starts_with("did:peer:1") {
        let document = resolve_peer(did, docs)?;
        return document_public_key(&document);
    }
    public_key_from_did(did)
}
