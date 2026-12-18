//! `DidSdkConfig` TOML loading regressions.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};

use did_sdk::{DidSdkConfig, DidSdkError};

#[test]
fn from_toml_file_loads_did_sdk_table() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("did-sdk.toml");
    std::fs::write(
        &path,
        r#"
[did_sdk]
vc_storage_path = "/tmp/did-sdk-vc"

[did_sdk.key_vault]
scheme = "memory-keystore"
path = "/tmp/did-sdk-keys"
password_env = "CUSTOM_DID_SDK_PASSWORD"
password_file = "/tmp/did-sdk-password"
allow_auto_generate_password = false
password_prompt = true
"#,
    )
    .unwrap();

    let config = DidSdkConfig::from_toml_file(&path).unwrap();
    assert_eq!(config.vc_storage_path, PathBuf::from("/tmp/did-sdk-vc"));
    assert_eq!(config.key_vault.scheme, "memory-keystore");
    assert_eq!(config.key_vault.path, PathBuf::from("/tmp/did-sdk-keys"));
    assert_eq!(config.key_vault.password_env, "CUSTOM_DID_SDK_PASSWORD");
    assert_eq!(
        config.key_vault.password_file,
        PathBuf::from("/tmp/did-sdk-password")
    );
    assert!(!config.key_vault.allow_auto_generate_password);
    assert!(config.key_vault.password_prompt);
    assert!(config.resolved_password.is_none());
}

#[test]
fn repository_example_config_loads() {
    let example = Path::new(env!("CARGO_MANIFEST_DIR")).join("did-sdk.toml.example");
    let config = DidSdkConfig::from_toml_file(example).unwrap();
    assert_eq!(config.vc_storage_path, PathBuf::from("./vc_store"));
    assert_eq!(config.key_vault.scheme, "file-keystore");
    assert_eq!(config.key_vault.path, PathBuf::from("./identity-keys"));
    assert_eq!(config.key_vault.password_env, "DID_SDK_KEYVAULT_PASSWORD");
    assert_eq!(
        config.key_vault.password_file,
        PathBuf::from("./keyvault.password")
    );
}

#[test]
fn from_toml_file_reports_missing_or_invalid_files() {
    let dir = tempfile::tempdir().unwrap();
    assert!(matches!(
        DidSdkConfig::from_toml_file(dir.path().join("missing.toml")),
        Err(DidSdkError::ConfigError(_))
    ));

    let malformed = dir.path().join("malformed.toml");
    std::fs::write(&malformed, "[did_sdk\nvc_storage_path = \"x\"").unwrap();
    assert!(matches!(
        DidSdkConfig::from_toml_file(&malformed),
        Err(DidSdkError::ConfigError(_))
    ));

    let missing_table = dir.path().join("missing-table.toml");
    std::fs::write(&missing_table, "vc_storage_path = \"/tmp/vc\"\n").unwrap();
    assert!(matches!(
        DidSdkConfig::from_toml_file(&missing_table),
        Err(DidSdkError::ConfigError(_))
    ));
}

#[test]
fn from_toml_str_rejects_unknown_fields() {
    for text in [
        "[did_sdk]\nvc_storage_pth = \"/tmp/vc\"\n",
        "[did_sdk]\nvc_storage_path = \"/tmp/vc\"\nunknown = true\n",
        "[did_sdk]\nvc_storage_path = \"/tmp/vc\"\n[did_sdk.key_vault]\nwrong_field = 1\n",
        "[did_sdk]\nvc_storage_path = \"/tmp/vc\"\n[unexpected]\nfoo = 1\n",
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
