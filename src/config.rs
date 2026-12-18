//! Target configuration and factories for the single did-sdk base.

use std::path::PathBuf;
use std::sync::Arc;

use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};

use crate::DidSdkError;

/// KeyVault configuration for the built-in POC keystore.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct KeyVaultConfig {
    /// Scheme (`file-keystore` or `memory-keystore`).
    pub scheme: String,
    /// Keystore directory.
    pub path: PathBuf,
    /// Password environment variable.
    pub password_env: String,
    /// Password file.
    pub password_file: PathBuf,
    /// Allow automatic password generation for the POC.
    pub allow_auto_generate_password: bool,
    /// Interactive password prompt.
    pub password_prompt: bool,
}

impl Default for KeyVaultConfig {
    fn default() -> Self {
        let home = default_home();
        Self {
            scheme: "file-keystore".into(),
            path: home.join("identity-keys"),
            password_env: "DID_SDK_KEYVAULT_PASSWORD".into(),
            password_file: home.join("keyvault.password"),
            allow_auto_generate_password: true,
            password_prompt: false,
        }
    }
}

/// Target base SDK configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DidSdkConfig {
    /// VC wallet storage directory.
    pub vc_storage_path: PathBuf,
    /// KeyVault configuration for the built-in POC.
    pub key_vault: KeyVaultConfig,
    /// Resolved password (not serialized).
    #[serde(skip)]
    pub resolved_password: Option<SecretString>,
}

impl DidSdkConfig {
    /// 从 `[did_sdk]` TOML 文件加载配置。
    pub fn from_toml_file(path: impl AsRef<std::path::Path>) -> Result<Self, DidSdkError> {
        let path = path.as_ref();
        let text = std::fs::read_to_string(path).map_err(|error| {
            DidSdkError::ConfigError(format!("read config {}: {error}", path.display()))
        })?;
        Self::from_toml_str(&text)
    }

    /// 从 `[did_sdk]` TOML 文本加载配置。
    pub fn from_toml_str(text: &str) -> Result<Self, DidSdkError> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct ConfigFile {
            did_sdk: DidSdkConfig,
        }
        let file: ConfigFile = toml::from_str(text)
            .map_err(|error| DidSdkError::ConfigError(format!("parse config: {error}")))?;
        Ok(file.did_sdk)
    }
}

impl Default for DidSdkConfig {
    fn default() -> Self {
        let home = default_home();
        Self {
            vc_storage_path: home.join("vc_store"),
            key_vault: KeyVaultConfig::default(),
            resolved_password: None,
        }
    }
}

fn default_home() -> PathBuf {
    std::env::var("DID_SDK_HOME")
        .ok()
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .or_else(dirs::home_dir)
        .unwrap_or_else(|| PathBuf::from("."))
        .join("did-sdk")
}

fn resolve_keyvault_password(config: &KeyVaultConfig) -> Result<SecretString, DidSdkError> {
    use crate::keyvault_core::{PasswordSource, resolve_password as kv_resolve};

    if config.password_prompt {
        return kv_resolve(&PasswordSource::Prompt)
            .map_err(|error| DidSdkError::ConfigError(error.to_string()));
    }
    match std::env::var(&config.password_env) {
        Ok(password) if !password.is_empty() => {
            return Ok(SecretString::from(password));
        }
        Ok(_) | Err(std::env::VarError::NotPresent) => {}
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(DidSdkError::ConfigError(format!(
                "environment variable {} is not valid Unicode",
                config.password_env
            )));
        }
    }
    let source = if config.password_file.exists() {
        PasswordSource::File(config.password_file.clone())
    } else if config.allow_auto_generate_password {
        PasswordSource::AutoGenerate {
            target_file: config.password_file.clone(),
        }
    } else {
        return Err(DidSdkError::ConfigError(
            "keystore password unavailable: set DID_SDK_KEYVAULT_PASSWORD or password_file".into(),
        ));
    };
    kv_resolve(&source).map_err(|error| DidSdkError::ConfigError(error.to_string()))
}

fn build_vault_with(
    config: &KeyVaultConfig,
    password: &SecretString,
) -> Result<Arc<dyn crate::keyvault_core::KeyVault>, DidSdkError> {
    match config.scheme.as_str() {
        "file-keystore" => {
            let password = SecretString::from(password.expose_secret().to_owned());
            let vault = crate::keyvault_core::FileKeystore::new(config.path.clone(), password)
                .map_err(|error| DidSdkError::ConfigError(error.to_string()))?;
            Ok(Arc::new(vault))
        }
        "memory-keystore" => Ok(Arc::new(crate::keyvault_core::MemoryKeystore::new())),
        other => Err(DidSdkError::Unsupported(format!(
            "key_vault.scheme = {other}"
        ))),
    }
}

fn target_password(config: &DidSdkConfig) -> Result<SecretString, DidSdkError> {
    match &config.resolved_password {
        Some(password) => Ok(password.clone()),
        None => resolve_keyvault_password(&config.key_vault),
    }
}

fn build_target_with_vault(
    config: &DidSdkConfig,
    vault: Arc<dyn crate::keyvault_core::KeyVault>,
    vc_password: Option<SecretString>,
    resolver: Option<Arc<dyn crate::DidResolver>>,
    credential_store: Option<Arc<dyn crate::CredentialStore>>,
) -> Result<Arc<crate::DidSdk>, DidSdkError> {
    let credential_store = credential_store.unwrap_or_else(|| {
        Arc::new(crate::FileCredentialStore::new(
            config.vc_storage_path.clone(),
            vc_password,
        ))
    });
    Ok(Arc::new(crate::DidSdk::new(
        Some(vault),
        credential_store,
        resolver,
    )?))
}

/// Build the unified base SDK with the built-in POC keystore.
pub fn build_did_sdk(config: &DidSdkConfig) -> Result<Arc<crate::DidSdk>, DidSdkError> {
    let password = target_password(config)?;
    let vault = build_vault_with(&config.key_vault, &password)?;
    build_target_with_vault(config, vault, Some(password), None, None)
}

/// Build the unified base SDK with a host-provided `KeyVault`.
pub fn build_did_sdk_with_vault(
    config: &DidSdkConfig,
    vault: Arc<dyn crate::keyvault_core::KeyVault>,
) -> Result<Arc<crate::DidSdk>, DidSdkError> {
    build_target_with_vault(config, vault, config.resolved_password.clone(), None, None)
}

/// Build the unified base SDK with a host vault and non-native DID resolver.
pub fn build_did_sdk_with_vault_and_resolver(
    config: &DidSdkConfig,
    vault: Arc<dyn crate::keyvault_core::KeyVault>,
    resolver: Arc<dyn crate::DidResolver>,
) -> Result<Arc<crate::DidSdk>, DidSdkError> {
    build_target_with_vault(
        config,
        vault,
        config.resolved_password.clone(),
        Some(resolver),
        None,
    )
}

/// Build the unified base SDK with a host `KeyVault` and a host-injected
/// credential store.
pub fn build_did_sdk_with_vault_and_credential_store(
    config: &DidSdkConfig,
    vault: Arc<dyn crate::keyvault_core::KeyVault>,
    credential_store: Arc<dyn crate::CredentialStore>,
) -> Result<Arc<crate::DidSdk>, DidSdkError> {
    build_target_with_vault(config, vault, None, None, Some(credential_store))
}

/// Build the unified base SDK with host `KeyVault`, credential store and
/// non-native DID resolver.
pub fn build_did_sdk_with_vault_credential_store_and_resolver(
    config: &DidSdkConfig,
    vault: Arc<dyn crate::keyvault_core::KeyVault>,
    credential_store: Arc<dyn crate::CredentialStore>,
    resolver: Arc<dyn crate::DidResolver>,
) -> Result<Arc<crate::DidSdk>, DidSdkError> {
    build_target_with_vault(config, vault, None, Some(resolver), Some(credential_store))
}
