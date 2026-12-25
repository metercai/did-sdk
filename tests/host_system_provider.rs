//! Manual platform smoke test for the production Host fingerprint provider chain.
//!
//! Run explicitly on a target machine:
//! `cargo test --test host_system_provider -- --ignored --nocapture`
//!
//! It prints only the selected provider ID, never the hardware, volume or instance identifier.
//! In a container the selected provider is the per-instance+host-hardware composite provider.
//! CI container jobs set `AIMAIL_HOST_EXPECT_CONTAINER=1` and provide a deterministic host
//! hardware fixture at `CONTAINER_HOST_HARDWARE_FILE`; real deployments mount the host's
//! read-only fingerprint file there.

#![allow(clippy::expect_used)]

use did_sdk::host::{HostRuntime, host_id_from_key_seed};
use did_sdk::{DidStore, StoreConfig, StoreScope, TrustRootSource};
use secrecy::SecretString;

#[tokio::test]
#[ignore = "requires a real platform hardware/system-volume provider"]
async fn initialize_and_reopen_with_system_provider() {
    let root = tempfile::tempdir().expect("temp root");
    let home = root.path().join("home");
    std::fs::create_dir_all(&home).expect("create Host home");
    let password = SecretString::from("host-system-provider-test".to_string());
    let config = StoreConfig {
        root: root.path().join("store"),
        scope: StoreScope::for_host_home(&home).expect("Host scope"),
    };
    let store = DidStore::open_file(&config, &password).expect("open Host store");
    let trust_roots_file = root.path().join("host-trust-roots.json");
    let trust_root = host_id_from_key_seed(&[0x41; 32]);
    std::fs::write(
        &trust_roots_file,
        serde_json::to_vec(&[trust_root]).expect("serialize trust roots"),
    )
    .expect("write trust-roots file");
    let runtime = HostRuntime::initialize_main_with_store_and_trust_roots(
        &home,
        &store,
        TrustRootSource::File(trust_roots_file),
    )
    .await
    .expect("Host initialization with system provider");
    let provider = runtime.current_host_key_binding().host_fingerprint_provider;
    let container_provider = provider == did_sdk::host::CONTAINER_INSTANCE_HARDWARE_PROVIDER;
    if std::env::var("AIMAIL_HOST_EXPECT_CONTAINER")
        .is_ok_and(|value| matches!(value.to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
    {
        assert!(
            container_provider,
            "container Host provider was not selected: {provider}"
        );
    }
    #[cfg(target_os = "macos")]
    assert!(
        container_provider || provider.starts_with("darwin."),
        "unexpected provider: {provider}"
    );
    #[cfg(target_os = "windows")]
    assert!(
        container_provider || provider.starts_with("windows."),
        "unexpected provider: {provider}"
    );
    #[cfg(target_os = "linux")]
    assert!(
        container_provider || provider.starts_with("linux."),
        "unexpected provider: {provider}"
    );
    println!("host provider_id={provider}");
    let host_id = runtime.host_id().to_string();
    drop(runtime);
    drop(store);

    let store = DidStore::open_file(&config, &password).expect("reopen Host store");
    let reopened = HostRuntime::open_main_with_store(&home, &store)
        .await
        .expect("Host reopen with recorded provider");
    assert_eq!(reopened.host_id(), host_id);
}
