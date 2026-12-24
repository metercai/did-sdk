//! `DidSdkConfig` TOML loading regressions.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};

use did_sdk::{DidSdkConfig, DidSdkError, StoreScope};

#[test]
fn from_toml_file_loads_did_sdk_table() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("did-sdk.toml");
    let scope = "ab".repeat(32);
    std::fs::write(
        &path,
        format!(
            r#"
[did_sdk]
store_root = "/tmp/did-sdk-store"
store_scope = "{scope}"
key_vault_scheme = "memory-keystore"
password_env = "CUSTOM_DID_SDK_PASSWORD"
password_file = "/tmp/did-sdk-password"
allow_auto_generate_password = false
password_prompt = true
"#
        ),
    )
    .unwrap();

    let config = DidSdkConfig::from_toml_file(&path).unwrap();
    assert_eq!(config.store_root, PathBuf::from("/tmp/did-sdk-store"));
    assert_eq!(config.store_scope, StoreScope::from_hex(&scope).unwrap());
    assert_eq!(config.key_vault_scheme, "memory-keystore");
    assert_eq!(config.password_env, "CUSTOM_DID_SDK_PASSWORD");
    assert_eq!(config.password_file, PathBuf::from("/tmp/did-sdk-password"));
    assert!(!config.allow_auto_generate_password);
    assert!(config.password_prompt);
    assert!(config.resolved_password.is_none());
}

#[test]
fn repository_example_config_loads() {
    let example = Path::new(env!("CARGO_MANIFEST_DIR")).join("did-sdk.toml.example");
    let config = DidSdkConfig::from_toml_file(example).unwrap();
    assert_eq!(config.store_root, PathBuf::from("./did-store"));
    assert_eq!(config.store_scope, StoreScope::default_client());
    assert_eq!(config.key_vault_scheme, "file-keystore");
    assert_eq!(config.password_env, "DID_SDK_STORE_PASSWORD");
    assert_eq!(config.password_file, PathBuf::from("./store.password"));
    assert!(config.allow_auto_generate_password);
    assert!(!config.password_prompt);
}

#[test]
fn from_toml_file_reports_missing_or_invalid_files() {
    let dir = tempfile::tempdir().unwrap();
    assert!(matches!(
        DidSdkConfig::from_toml_file(dir.path().join("missing.toml")),
        Err(DidSdkError::ConfigError(_))
    ));

    let malformed = dir.path().join("malformed.toml");
    std::fs::write(&malformed, "[did_sdk\nstore_root = \"x\"").unwrap();
    assert!(matches!(
        DidSdkConfig::from_toml_file(&malformed),
        Err(DidSdkError::ConfigError(_))
    ));

    let missing_table = dir.path().join("missing-table.toml");
    std::fs::write(&missing_table, "store_root = \"/tmp/store\"\n").unwrap();
    assert!(matches!(
        DidSdkConfig::from_toml_file(&missing_table),
        Err(DidSdkError::ConfigError(_))
    ));
}

#[test]
fn from_toml_str_rejects_unknown_fields() {
    for text in [
        "[did_sdk]\nstore_rout = \"/tmp/store\"\n",
        "[did_sdk]\nstore_root = \"/tmp/store\"\nunknown = true\n",
        "[did_sdk]\nstore_root = \"/tmp/store\"\nkey_vault_scheme = 1\n",
        "[did_sdk]\nstore_root = \"/tmp/store\"\n[unexpected]\nfoo = 1\n",
        "[did_sdk]\nstore_root = \"/tmp/store\"\nstore_scope = \"not-hex\"\n",
    ] {
        assert!(
            matches!(
                DidSdkConfig::from_toml_str(text),
                Err(DidSdkError::ConfigError(_))
            ),
            "unknown field must be rejected for input: {text}"
        );
    }
}

#[test]
fn old_separate_paths_and_key_vault_table_are_rejected() {
    for text in [
        "[did_sdk]\nvc_storage_path = \"/tmp/vc\"\n",
        "[did_sdk]\n[store]\n",
        "[did_sdk]\nstore_root = \"/tmp/store\"\n[did_sdk.key_vault]\nscheme = \"file-keystore\"\n",
    ] {
        assert!(
            matches!(
                DidSdkConfig::from_toml_str(text),
                Err(DidSdkError::ConfigError(_))
            ),
            "legacy configuration must be rejected: {text}"
        );
    }
}
