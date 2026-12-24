//! VC 静态加密测试。

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::field_reassign_with_default
)]

use std::path::{Path, PathBuf};
use std::sync::Arc;

use did_sdk::keyvault_core::MemoryKeystore;
use did_sdk::server_request::AutoConfirmHandler;
use did_sdk::{DidSdk, DidSdkConfig, DidSdkError, build_did_sdk, build_did_sdk_with_vault};
use secrecy::SecretString;

const STORE_PASSWORD_ENV: &str = "DID_SDK_STORE_PASSWORD";
const ABSENT_VC_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn client_config(dir: &Path) -> DidSdkConfig {
    let mut config = DidSdkConfig::default();
    config.store_root = dir.join("client-store");
    config.password_file = dir.join("store.password");
    config.key_vault_scheme = "memory-keystore".into();
    config.resolved_password = Some(SecretString::from("test".to_string()));
    config
}

fn auto_client_config(dir: &Path) -> DidSdkConfig {
    let mut config = client_config(dir);
    config.resolved_password = None;
    config
}

fn sdk_with_memory_vault(config: &DidSdkConfig) -> Arc<DidSdk> {
    build_did_sdk_with_vault(config, Arc::new(MemoryKeystore::new())).unwrap()
}

async fn initialize_vc_store(config: &DidSdkConfig) {
    let sdk = sdk_with_memory_vault(config);
    sdk.get_vc(ABSENT_VC_HASH).await.unwrap();
}

async fn vc_store_error_async(config: &DidSdkConfig) -> DidSdkError {
    let sdk = sdk_with_memory_vault(config);
    match sdk.get_vc(ABSENT_VC_HASH).await {
        Ok(_) => panic!("expected lazy VC wallet initialization to fail"),
        Err(error) => error,
    }
}

fn credentials_dir(config: &DidSdkConfig) -> PathBuf {
    config.store_config().scope_dir().join("credentials")
}

fn build_error(config: &DidSdkConfig) -> DidSdkError {
    match build_did_sdk_with_vault(config, Arc::new(MemoryKeystore::new())) {
        Ok(_) => panic!("expected SDK store initialization to fail"),
        Err(error) => error,
    }
}

fn write_private(path: &Path, bytes: &[u8]) {
    std::fs::write(path, bytes).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

fn write_meta(path: &Path, salt: [u8; 16]) {
    let mut bytes = Vec::with_capacity(21);
    bytes.extend_from_slice(b"DVCM");
    bytes.push(1);
    bytes.extend_from_slice(&salt);
    write_private(path, &bytes);
}

fn assert_mode_0600(path: &Path) {
    #[cfg(not(unix))]
    let _ = path;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "{} must be 0600, got {mode:o}", path.display());
    }
}

fn json_files(dir: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(dir)
        .unwrap()
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| {
            path.is_file() && path.extension().and_then(|ext| ext.to_str()) == Some("json")
        })
        .collect()
}

async fn issue_and_store(sdk: &DidSdk, name: &str) {
    sdk.set_request_handler(Arc::new(AutoConfirmHandler));
    sdk.generate_did_key().await.unwrap();
    let vc = sdk
        .issue_self_asserted_vc(serde_json::json!({"type": "TestCredential", "name": name}))
        .await
        .unwrap();
    sdk.store_vc(vc).await.unwrap();
}

async fn build_concurrently(config: &DidSdkConfig, count: usize) -> Vec<Arc<DidSdk>> {
    let barrier = Arc::new(std::sync::Barrier::new(count));
    let mut handles = Vec::with_capacity(count);
    for _ in 0..count {
        let barrier = barrier.clone();
        let config = config.clone();
        handles.push(tokio::task::spawn_blocking(move || {
            barrier.wait();
            build_did_sdk_with_vault(&config, Arc::new(MemoryKeystore::new()))
        }));
    }
    let mut sdks = Vec::with_capacity(count);
    for handle in handles {
        let joined = match handle.await {
            Ok(result) => result,
            Err(error) => panic!("concurrent VC wallet initialization task failed: {error}"),
        };
        let sdk = match joined {
            Ok(sdk) => sdk,
            Err(error) => panic!("concurrent VC wallet initialization failed: {error}"),
        };
        sdks.push(sdk);
    }
    sdks
}

fn run_async<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

fn vc_file(config: &DidSdkConfig, vc_hash: &str) -> std::path::PathBuf {
    credentials_dir(config).join(format!("{vc_hash}.json"))
}

#[tokio::test]
async fn client_vc_is_stored_as_ciphertext_and_reloads() {
    let dir = tempfile::tempdir().unwrap();
    let config = client_config(dir.path());
    let sdk = build_did_sdk(&config).unwrap();
    sdk.set_request_handler(Arc::new(AutoConfirmHandler));
    sdk.generate_did_key().await.unwrap();
    let vc = sdk
        .issue_self_asserted_vc(serde_json::json!({"name": "Alice", "email": "alice@example.com"}))
        .await
        .unwrap();
    let vc_hash = did_sdk::vc_hash(&vc).unwrap();
    let stored_key = sdk.store_vc(vc.clone()).await.unwrap();
    assert_eq!(stored_key, vc_hash);

    let bytes = std::fs::read(vc_file(&config, &vc_hash)).unwrap();
    assert!(bytes.starts_with(b"DVCS"), "VC file must be encrypted");
    let text = String::from_utf8_lossy(&bytes);
    assert!(!text.contains("Alice"));
    assert!(!text.contains("alice@example.com"));
    assert!(!text.contains(&vc.id));
    assert!(!text.contains("issuer"));

    // 重新打开（自动密码文件 + meta salt）仍可解密。
    let reopened = build_did_sdk(&config).unwrap();
    let loaded = reopened.get_vc(&vc_hash).await.unwrap().unwrap();
    assert_eq!(loaded.id, vc.id);
    assert_eq!(loaded.credential_subject["claims"]["name"], "Alice");
}

#[tokio::test]
async fn client_vc_key_follows_store_password() {
    let dir = tempfile::tempdir().unwrap();
    let config = client_config(dir.path());
    let sdk = build_did_sdk(&config).unwrap();
    sdk.set_request_handler(Arc::new(AutoConfirmHandler));
    sdk.generate_did_key().await.unwrap();
    let vc = sdk
        .issue_self_asserted_vc(serde_json::json!({"name": "Alice"}))
        .await
        .unwrap();
    let vc_hash = did_sdk::vc_hash(&vc).unwrap();
    sdk.store_vc(vc).await.unwrap();

    let mut wrong = config.clone();
    wrong.resolved_password = Some(SecretString::from("wrong-password".to_string()));
    let reopened = build_did_sdk(&wrong).unwrap();
    assert!(reopened.get_vc(&vc_hash).await.is_err());
}

#[test]
fn empty_explicit_vc_password_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = client_config(dir.path());
    config.resolved_password = Some(SecretString::from(String::new()));
    let error = build_error(&config);
    assert!(
        matches!(error, DidSdkError::ConfigError(_)),
        "empty store password must fail closed, got {error:?}"
    );
    let vc_dir = credentials_dir(&config);
    assert!(!vc_dir.join(".vc_meta").exists());
    assert!(!config.password_file.exists());
}

#[test]
fn first_run_creates_private_password_and_meta_files() {
    let dir = tempfile::tempdir().unwrap();
    let config = auto_client_config(dir.path());
    temp_env::with_var(STORE_PASSWORD_ENV, None::<&str>, || {
        run_async(async {
            let vc_dir = credentials_dir(&config);
            let password_path = config.password_file.clone();
            let meta_path = vc_dir.join(".vc_meta");
            assert!(!password_path.exists());
            assert!(!meta_path.exists());
            let sdk = sdk_with_memory_vault(&config);
            let password = std::fs::read_to_string(&password_path).unwrap();
            assert!(!password.is_empty());
            assert!(!meta_path.exists());
            sdk.get_vc(ABSENT_VC_HASH).await.unwrap();

            assert_eq!(std::fs::read(&meta_path).unwrap().len(), 21);
            assert_mode_0600(&password_path);
            assert_mode_0600(&meta_path);

            drop(sdk);
            let reopened = sdk_with_memory_vault(&config);
            reopened.get_vc(ABSENT_VC_HASH).await.unwrap();
            drop(reopened);
            assert_eq!(std::fs::read_to_string(&password_path).unwrap(), password);
            assert_eq!(std::fs::read(&meta_path).unwrap().len(), 21);
        });
    });
}

#[test]
fn existing_password_and_meta_are_not_overwritten() {
    let dir = tempfile::tempdir().unwrap();
    let config = auto_client_config(dir.path());
    temp_env::with_var(STORE_PASSWORD_ENV, None::<&str>, || {
        run_async(initialize_vc_store(&config));
        let vc_dir = credentials_dir(&config);
        let password_path = config.password_file.clone();
        let meta_path = vc_dir.join(".vc_meta");
        let password_before = std::fs::read(&password_path).unwrap();
        let meta_before = std::fs::read(&meta_path).unwrap();

        run_async(initialize_vc_store(&config));
        assert_eq!(
            std::fs::read(&password_path).unwrap(),
            password_before,
            "store password file must not be overwritten"
        );
        assert_eq!(
            std::fs::read(&meta_path).unwrap(),
            meta_before,
            ".vc_meta must not be overwritten"
        );
    });
}

#[test]
fn concurrent_first_run_initializes_password_and_meta_safely() {
    let dir = tempfile::tempdir().unwrap();
    let config = auto_client_config(dir.path());
    temp_env::with_var(STORE_PASSWORD_ENV, None::<&str>, || {
        run_async(async {
            let sdks = build_concurrently(&config, 4).await;
            for (index, sdk) in sdks.iter().enumerate() {
                issue_and_store(sdk.as_ref(), &format!("Alice{index}")).await;
            }
            let reader = sdk_with_memory_vault(&config);
            assert_eq!(reader.list_vcs().await.unwrap().len(), sdks.len());

            let vc_dir = credentials_dir(&config);
            let password_path = config.password_file.clone();
            let meta_path = vc_dir.join(".vc_meta");
            assert!(!std::fs::read_to_string(&password_path).unwrap().is_empty());
            assert_eq!(std::fs::read(&meta_path).unwrap().len(), 21);
            assert_mode_0600(&password_path);
            assert_mode_0600(&meta_path);
        });
    });
}

#[test]
fn concurrent_meta_initialization_uses_one_winner() {
    let dir = tempfile::tempdir().unwrap();
    let config = auto_client_config(dir.path());
    write_private(&config.password_file, b"shared-password");
    let vc_dir = credentials_dir(&config);

    temp_env::with_var(STORE_PASSWORD_ENV, None::<&str>, || {
        run_async(async {
            let sdks = build_concurrently(&config, 4).await;
            for (index, sdk) in sdks.iter().enumerate() {
                issue_and_store(sdk.as_ref(), &format!("Bob{index}")).await;
            }
            let reader = sdk_with_memory_vault(&config);
            assert_eq!(reader.list_vcs().await.unwrap().len(), sdks.len());
            assert_eq!(
                std::fs::read_to_string(&config.password_file).unwrap(),
                "shared-password"
            );
            assert_eq!(std::fs::read(vc_dir.join(".vc_meta")).unwrap().len(), 21);
            assert_mode_0600(&vc_dir.join(".vc_meta"));
        });
    });
}

#[test]
fn concurrent_password_initialization_uses_one_winner() {
    let dir = tempfile::tempdir().unwrap();
    let config = auto_client_config(dir.path());
    let vc_dir = credentials_dir(&config);
    std::fs::create_dir_all(&vc_dir).unwrap();
    write_meta(&vc_dir.join(".vc_meta"), [9u8; 16]);
    let meta_before = std::fs::read(vc_dir.join(".vc_meta")).unwrap();

    temp_env::with_var(STORE_PASSWORD_ENV, None::<&str>, || {
        run_async(async {
            let sdks = build_concurrently(&config, 4).await;
            for (index, sdk) in sdks.iter().enumerate() {
                issue_and_store(sdk.as_ref(), &format!("Carol{index}")).await;
            }
            let reader = sdk_with_memory_vault(&config);
            assert_eq!(reader.list_vcs().await.unwrap().len(), sdks.len());
            assert_eq!(std::fs::read(vc_dir.join(".vc_meta")).unwrap(), meta_before);
            assert_mode_0600(&config.password_file);
        });
    });
}

#[test]
fn missing_meta_with_existing_vc_fails_closed() {
    let dir = tempfile::tempdir().unwrap();
    let config = auto_client_config(dir.path());
    temp_env::with_var(STORE_PASSWORD_ENV, None::<&str>, || {
        run_async(async {
            let sdk = sdk_with_memory_vault(&config);
            issue_and_store(sdk.as_ref(), "Alice").await;
            drop(sdk);

            let vc_dir = credentials_dir(&config);
            assert_eq!(json_files(&vc_dir).len(), 1);
            let meta_path = vc_dir.join(".vc_meta");
            std::fs::remove_file(&meta_path).unwrap();

            let error = vc_store_error_async(&config).await;
            assert!(matches!(error, DidSdkError::ConfigError(_)));
            assert!(
                error.to_string().contains(".vc_meta"),
                "unexpected error: {error}"
            );
            assert!(
                !meta_path.exists(),
                "failed initialization must not create a new salt"
            );
        });
    });
}

#[test]
fn missing_password_with_existing_vc_fails_closed() {
    let dir = tempfile::tempdir().unwrap();
    let config = auto_client_config(dir.path());
    temp_env::with_var(STORE_PASSWORD_ENV, None::<&str>, || {
        run_async(async {
            let sdk = sdk_with_memory_vault(&config);
            issue_and_store(sdk.as_ref(), "Alice").await;
            drop(sdk);

            let vc_dir = credentials_dir(&config);
            assert_eq!(json_files(&vc_dir).len(), 1);
            let password_path = config.password_file.clone();
            std::fs::remove_file(&password_path).unwrap();

            let error = build_error(&config);
            assert!(matches!(error, DidSdkError::ConfigError(_)));
            assert!(
                error.to_string().contains("store.password"),
                "unexpected error: {error}"
            );
            assert!(
                !password_path.exists(),
                "failed initialization must not create a new password"
            );
        });
    });
}

#[cfg(unix)]
#[test]
fn group_or_world_readable_password_file_is_rejected() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let config = auto_client_config(dir.path());
    temp_env::with_var(STORE_PASSWORD_ENV, None::<&str>, || {
        run_async(initialize_vc_store(&config));
        let password_path = config.password_file.clone();
        let mut permissions = std::fs::metadata(&password_path).unwrap().permissions();
        permissions.set_mode(0o644);
        std::fs::set_permissions(&password_path, permissions).unwrap();

        let error = build_error(&config);
        assert!(matches!(error, DidSdkError::ConfigError(_)));
        assert!(
            error.to_string().contains("0600"),
            "unexpected error: {error}"
        );
    });
}

#[test]
fn oversized_password_file_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let config = auto_client_config(dir.path());
    temp_env::with_var(STORE_PASSWORD_ENV, None::<&str>, || {
        run_async(initialize_vc_store(&config));
        let password_path = config.password_file.clone();
        write_private(&password_path, &vec![b'a'; 64 * 1024 + 1]);

        let error = build_error(&config);
        assert!(matches!(error, DidSdkError::ConfigError(_)));
        assert!(
            error.to_string().contains("too large"),
            "unexpected error: {error}"
        );
    });
}

#[cfg(unix)]
#[test]
fn non_unicode_password_env_is_rejected() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;

    let dir = tempfile::tempdir().unwrap();
    let config = auto_client_config(dir.path());
    let value = OsString::from_vec(vec![0xff, 0xfe]);
    temp_env::with_var(STORE_PASSWORD_ENV, Some(value), || {
        let error = build_error(&config);
        assert!(matches!(error, DidSdkError::ConfigError(_)));
        assert!(
            error.to_string().contains("not valid Unicode"),
            "unexpected error: {error}"
        );
    });
}
