//! Target configuration and factories for the single did-sdk base.

use std::path::PathBuf;
use std::sync::Arc;

use secrecy::SecretString;
use serde::{Deserialize, Serialize};

use crate::DidSdkError;
use crate::store::{StoreConfig, StoreScope};

/// Target base SDK configuration.
///
/// One [`StoreConfig`] (root + owner scope) and one password source unlock the
/// KeyVault, credentials and documents of this SDK instance.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DidSdkConfig {
    /// Unified store root (keys, credentials and documents).
    pub store_root: PathBuf,
    /// The single owner scope used below `store_root`.
    pub store_scope: StoreScope,
    /// Built-in KeyVault scheme (`file-keystore` or `memory-keystore`).
    pub key_vault_scheme: String,
    /// Store password environment variable.
    pub password_env: String,
    /// Store password file.
    pub password_file: PathBuf,
    /// Allow automatic password generation for the POC.
    pub allow_auto_generate_password: bool,
    /// Interactive password prompt.
    pub password_prompt: bool,
    /// Resolved store password (not serialized).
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

    /// The unified store location and owner scope for this configuration.
    #[must_use]
    pub fn store_config(&self) -> StoreConfig {
        StoreConfig {
            root: self.store_root.clone(),
            scope: self.store_scope.clone(),
        }
    }

    /// Open the unified store described by this configuration.
    ///
    /// This uses the configured password source and KeyVault scheme. The caller may override
    /// `store_scope` first (for example with `StoreScope::for_host_home`) to open a Host store.
    pub fn open_store(&self) -> Result<crate::DidStore, DidSdkError> {
        let password = target_password(self)?;
        let keys: Option<Arc<dyn crate::keyvault_core::KeyVault>> =
            match self.key_vault_scheme.as_str() {
                "file-keystore" => None,
                "memory-keystore" => Some(Arc::new(crate::keyvault_core::MemoryKeystore::new())),
                other => {
                    return Err(DidSdkError::Unsupported(format!(
                        "key_vault_scheme = {other}"
                    )));
                }
            };
        crate::DidStore::open_file_with_ports(&self.store_config(), &password, keys, None)
    }
}

impl Default for DidSdkConfig {
    fn default() -> Self {
        let home = default_home();
        Self {
            store_root: home.join("store"),
            store_scope: StoreScope::default_client(),
            key_vault_scheme: "file-keystore".into(),
            password_env: "DID_SDK_STORE_PASSWORD".into(),
            password_file: home.join("store.password"),
            allow_auto_generate_password: true,
            password_prompt: false,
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

const STORE_PASSWORD_INIT_RETRIES: u32 = 50;
const STORE_PASSWORD_INIT_RETRY_DELAY: std::time::Duration = std::time::Duration::from_millis(2);

fn read_store_password_file(path: &std::path::Path) -> Result<SecretString, DidSdkError> {
    use crate::keyvault_core::{KeyVaultError, PasswordSource, resolve_password as kv_resolve};

    let mut last_error = None;
    for attempt in 0..STORE_PASSWORD_INIT_RETRIES {
        match kv_resolve(&PasswordSource::File(path.to_path_buf())) {
            Ok(password) => return Ok(password),
            Err(KeyVaultError::InvalidPassword) if attempt + 1 < STORE_PASSWORD_INIT_RETRIES => {
                last_error = Some("password file is empty or incomplete".to_string());
            }
            Err(error) => {
                return Err(DidSdkError::ConfigError(format!(
                    "read store password file {}: {error}",
                    path.display()
                )));
            }
        }
        std::thread::sleep(STORE_PASSWORD_INIT_RETRY_DELAY);
    }
    Err(DidSdkError::ConfigError(format!(
        "read store password file {}: {}",
        path.display(),
        last_error.unwrap_or_else(|| "invalid password file".into())
    )))
}

fn auto_generate_store_password(config: &DidSdkConfig) -> Result<SecretString, DidSdkError> {
    use crate::keyvault_core::fsutil::create_private_file;

    let mut random = zeroize::Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut random[..])
        .map_err(|error| DidSdkError::ConfigError(format!("entropy: {error}")))?;
    let password = bs58::encode(&random[..]).into_string();
    let created =
        create_private_file(&config.password_file, password.as_bytes()).map_err(|error| {
            DidSdkError::ConfigError(format!(
                "create store password file {}: {error}",
                config.password_file.display()
            ))
        })?;
    if created {
        Ok(SecretString::from(password))
    } else {
        // Another process won the create_new race; use its password.
        read_store_password_file(&config.password_file)
    }
}

fn resolve_store_password(config: &DidSdkConfig) -> Result<SecretString, DidSdkError> {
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
    if config.password_file.exists() {
        return read_store_password_file(&config.password_file);
    }
    if config.allow_auto_generate_password {
        if config.store_root.join("manifest.json").exists() {
            return Err(DidSdkError::ConfigError(format!(
                "store password unavailable for existing store {}: set {} or restore {}",
                config.store_root.display(),
                config.password_env,
                config.password_file.display()
            )));
        }
        return auto_generate_store_password(config);
    }
    Err(DidSdkError::ConfigError(format!(
        "store password unavailable: set {} or restore {}",
        config.password_env,
        config.password_file.display()
    )))
}

fn target_password(config: &DidSdkConfig) -> Result<SecretString, DidSdkError> {
    match &config.resolved_password {
        Some(password) => Ok(password.clone()),
        None => resolve_store_password(config),
    }
}

fn build_target(
    config: &DidSdkConfig,
    password: &SecretString,
    keys: Option<Arc<dyn crate::keyvault_core::KeyVault>>,
    credential_store: Option<Arc<dyn crate::CredentialStore>>,
    resolver: Option<Arc<dyn crate::DidResolver>>,
) -> Result<Arc<crate::DidSdk>, DidSdkError> {
    let store = Arc::new(crate::DidStore::open_file_with_ports(
        &config.store_config(),
        password,
        keys,
        credential_store,
    )?);
    let sdk = futures::executor::block_on(crate::DidSdk::from_store(store, resolver))?;
    Ok(Arc::new(sdk))
}

/// Build the unified base SDK with the built-in POC keystore.
pub fn build_did_sdk(config: &DidSdkConfig) -> Result<Arc<crate::DidSdk>, DidSdkError> {
    let password = target_password(config)?;
    let keys: Option<Arc<dyn crate::keyvault_core::KeyVault>> =
        match config.key_vault_scheme.as_str() {
            "file-keystore" => None,
            "memory-keystore" => Some(Arc::new(crate::keyvault_core::MemoryKeystore::new())),
            other => {
                return Err(DidSdkError::Unsupported(format!(
                    "key_vault_scheme = {other}"
                )));
            }
        };
    build_target(config, &password, keys, None, None)
}

/// Build the unified base SDK with a host-provided `KeyVault`.
pub fn build_did_sdk_with_vault(
    config: &DidSdkConfig,
    vault: Arc<dyn crate::keyvault_core::KeyVault>,
) -> Result<Arc<crate::DidSdk>, DidSdkError> {
    let password = target_password(config)?;
    build_target(config, &password, Some(vault), None, None)
}

/// Build the unified base SDK with a host vault and non-native DID resolver.
pub fn build_did_sdk_with_vault_and_resolver(
    config: &DidSdkConfig,
    vault: Arc<dyn crate::keyvault_core::KeyVault>,
    resolver: Arc<dyn crate::DidResolver>,
) -> Result<Arc<crate::DidSdk>, DidSdkError> {
    let password = target_password(config)?;
    build_target(config, &password, Some(vault), None, Some(resolver))
}

/// Build the unified base SDK with a host `KeyVault` and a host-injected
/// credential store.
pub fn build_did_sdk_with_vault_and_credential_store(
    config: &DidSdkConfig,
    vault: Arc<dyn crate::keyvault_core::KeyVault>,
    credential_store: Arc<dyn crate::CredentialStore>,
) -> Result<Arc<crate::DidSdk>, DidSdkError> {
    let password = target_password(config)?;
    build_target(config, &password, Some(vault), Some(credential_store), None)
}

/// Build the unified base SDK with host `KeyVault`, credential store and
/// non-native DID resolver.
pub fn build_did_sdk_with_vault_credential_store_and_resolver(
    config: &DidSdkConfig,
    vault: Arc<dyn crate::keyvault_core::KeyVault>,
    credential_store: Arc<dyn crate::CredentialStore>,
    resolver: Arc<dyn crate::DidResolver>,
) -> Result<Arc<crate::DidSdk>, DidSdkError> {
    let password = target_password(config)?;
    build_target(
        config,
        &password,
        Some(vault),
        Some(credential_store),
        Some(resolver),
    )
}
