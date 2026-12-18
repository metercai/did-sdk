//! selective disclosure 选择性披露原语：盐值、base64url、盐化哈希。
//!
//! v2 哈希输入（无歧义版本）：
//!
//! ```text
//! SHA-256(
//!   "did-sdk/sd/v2\0" ||
//!   u32be(len(salt)) || salt ||
//!   u32be(len(name)) || UTF8(name) ||
//!   type_tag(value) || u32be(len(value_bytes)) || value_bytes
//! )
//! ```
//!
//! - `salt` 必须是恰好 16 字节；
//! - `salt` 在 `Disclosure` 中使用无 padding 的规范 base64url；
//! - `value` 的 `type_tag` 区分 JSON 类型，字符串使用原始 UTF-8，数组/对象使用
//!   键按 Unicode 码点排序、无多余空白的紧凑 JSON 编码。

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::keyvault_core::KeyVaultError;

/// 默认盐长度（字节）。
pub const SALT_LENGTH: usize = 16;

/// v2 选择性披露算法标识。
pub const SD_ALG: &str = "sha-256-v2";

const DOMAIN: &[u8] = b"did-sdk/sd/v2\0";

/// 生成 16 字节 CSPRNG 盐。
pub fn generate_salt() -> Result<[u8; SALT_LENGTH], KeyVaultError> {
    let mut salt = [0u8; SALT_LENGTH];
    getrandom::fill(&mut salt)
        .map_err(|error| KeyVaultError::SigningFailed(format!("entropy: {error}")))?;
    Ok(salt)
}

/// base64url（无 padding）。
pub fn base64url_encode(data: &[u8]) -> String {
    multibase::encode(multibase::Base::Base64Url, data)
        .split_once('u')
        .map(|(_, value)| value.to_string())
        .unwrap_or_default()
}

/// base64url 解码（无 padding）。
pub fn base64url_decode(value: &str) -> Result<Vec<u8>, KeyVaultError> {
    let (_, bytes) = multibase::decode(format!("u{value}"))
        .map_err(|error| KeyVaultError::SerializationError(format!("base64url: {error}")))?;
    Ok(bytes)
}

/// 解码并要求输入是规范的、无 padding 的 base64url。
pub fn canonical_base64url_decode(value: &str) -> Result<Vec<u8>, KeyVaultError> {
    let bytes = base64url_decode(value)?;
    if base64url_encode(&bytes) != value {
        return Err(KeyVaultError::InvalidKeyFormat(
            "non-canonical base64url encoding".into(),
        ));
    }
    Ok(bytes)
}

/// 返回键按 Unicode 码点排序、无多余空白的紧凑 JSON。
pub fn canonical_json(value: &Value) -> String {
    match value {
        Value::Null => "null".to_string(),
        Value::Bool(value) => value.to_string(),
        Value::Number(value) => value.to_string(),
        Value::String(value) => serde_json::to_string(value).unwrap_or_default(),
        Value::Array(items) => {
            let mut out = String::from("[");
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                out.push_str(&canonical_json(item));
            }
            out.push(']');
            out
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut out = String::from("{");
            for (index, key) in keys.into_iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(key).unwrap_or_default());
                out.push(':');
                if let Some(item) = map.get(key) {
                    out.push_str(&canonical_json(item));
                }
            }
            out.push('}');
            out
        }
    }
}

fn encode_value(value: &Value) -> (u8, Vec<u8>) {
    match value {
        Value::Null => (0x00, Vec::new()),
        Value::Bool(false) => (0x01, Vec::new()),
        Value::Bool(true) => (0x02, Vec::new()),
        Value::Number(number) => (0x03, number.to_string().into_bytes()),
        Value::String(text) => (0x04, text.as_bytes().to_vec()),
        Value::Array(_) => (0x05, canonical_json(value).into_bytes()),
        Value::Object(_) => (0x06, canonical_json(value).into_bytes()),
    }
}

/// 用盐字节计算 Disclosure 的 SHA-256（返回原始 32 字节）。
pub fn disclosure_hash(salt: &[u8], name: &str, value: &Value) -> Result<[u8; 32], KeyVaultError> {
    if salt.len() != SALT_LENGTH {
        return Err(KeyVaultError::InvalidKeyFormat(format!(
            "disclosure salt must be {SALT_LENGTH} bytes"
        )));
    }
    if name.is_empty() {
        return Err(KeyVaultError::InvalidKeyFormat(
            "disclosure name must not be empty".into(),
        ));
    }
    let mut input = Vec::new();
    input.extend_from_slice(DOMAIN);
    input.extend_from_slice(&(salt.len() as u32).to_be_bytes());
    input.extend_from_slice(salt);
    input.extend_from_slice(&(name.len() as u32).to_be_bytes());
    input.extend_from_slice(name.as_bytes());
    let (tag, bytes) = encode_value(value);
    input.push(tag);
    input.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    input.extend_from_slice(&bytes);
    let mut hasher = Sha256::new();
    hasher.update(&input);
    Ok(hasher.finalize().into())
}

/// 用 base64url 盐字符串计算 Disclosure 哈希。
pub fn disclosure_hash_b64(
    salt_b64: &str,
    name: &str,
    value: &Value,
) -> Result<[u8; 32], KeyVaultError> {
    let salt = canonical_base64url_decode(salt_b64)?;
    disclosure_hash(&salt, name, value)
}

/// 计算 Disclosure 哈希的 base64url 表示（写入 `_sd`）。
pub fn disclosure_hash_string(
    salt: &[u8],
    name: &str,
    value: &Value,
) -> Result<String, KeyVaultError> {
    Ok(base64url_encode(&disclosure_hash(salt, name, value)?))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn hash_formula_is_stable() {
        let value = serde_json::json!("Alice");
        let first = disclosure_hash_string(b"salt-16-bytes-xx", "name", &value).unwrap();
        let second = disclosure_hash_string(b"salt-16-bytes-xx", "name", &value).unwrap();
        assert_eq!(first, second);
        assert_ne!(
            first,
            disclosure_hash_string(b"salt-16-bytes-xy", "name", &value).unwrap()
        );
    }

    #[test]
    fn rejects_non_16_byte_salt() {
        assert!(disclosure_hash(b"short", "name", &Value::Null).is_err());
        assert!(disclosure_hash(&[0u8; 17], "name", &Value::Null).is_err());
    }

    #[test]
    fn encodes_field_boundaries_and_json_types() {
        let salt = [7u8; 16];
        assert_ne!(
            disclosure_hash(&salt, "foo", &serde_json::json!("Alice")).unwrap(),
            disclosure_hash(&salt, "fooAli", &serde_json::json!("ce")).unwrap()
        );
        assert_ne!(
            disclosure_hash(&salt, "flag", &serde_json::json!("false")).unwrap(),
            disclosure_hash(&salt, "flag", &serde_json::json!(false)).unwrap()
        );
        assert_ne!(
            disclosure_hash(&salt, "value", &serde_json::json!("0")).unwrap(),
            disclosure_hash(&salt, "value", &serde_json::json!(0)).unwrap()
        );
    }

    #[test]
    fn base64url_roundtrip() {
        let data = [0u8, 1, 2, 250, 251, 252];
        let encoded = base64url_encode(&data);
        assert!(!encoded.contains('='));
        assert_eq!(base64url_decode(&encoded).unwrap(), data);
        assert_eq!(canonical_base64url_decode(&encoded).unwrap(), data);
    }
}
