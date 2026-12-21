//! Stable Host ID helpers.
//!
//! The Host identity itself is [`crate::SelfIdentity`]; these helpers only derive the
//! stable `self_id` from a canonical Host home and a machine fingerprint. There is no
//! separate HostIdentity type or Host identity manager.

use std::path::Path;

use sha2::{Digest, Sha256};

use crate::DidSdkError;

const HOST_ID_DOMAIN: &[u8] = b"AIMailHostID-v1";
const MACHINE_DOMAIN: &[u8] = b"AIMailMachine-v1";

/// Canonicalize a Host home for Host ID derivation.
///
/// The directory must exist; deriving an ID from a non-existent or later-recreated home
/// would silently create a different Host identity.
pub fn canonical_host_home(path: impl AsRef<Path>) -> Result<String, DidSdkError> {
    let path = path.as_ref();
    let canonical = std::fs::canonicalize(path).map_err(|error| {
        DidSdkError::BackendUnavailable(format!(
            "canonicalize host home {}: {error}",
            path.display()
        ))
    })?;
    canonical
        .to_str()
        .map(str::to_owned)
        .ok_or_else(|| DidSdkError::InvalidArgument("host home is not valid UTF-8".into()))
}

/// Return the stable machine fingerprint used by Host ID derivation.
///
/// `AIMAIL_HARDWARE_FINGERPRINT` overrides the platform collector for tests/enterprise
/// deployments. The platform collector uses a stable OS machine identifier (Linux
/// machine-id, macOS IOPlatformUUID, Windows MachineGuid) and never the current hostname,
/// a network address or a removable disk identifier.
pub fn machine_fingerprint() -> Result<String, DidSdkError> {
    if let Ok(override_value) = std::env::var("AIMAIL_HARDWARE_FINGERPRINT") {
        let value = override_value.trim();
        if !value.is_empty() {
            validate_fingerprint(value)?;
            return Ok(value.to_string());
        }
    }
    let machine_id = platform_machine_id()?;
    let mut digest = Sha256::new();
    digest.update(MACHINE_DOMAIN);
    digest.update([0]);
    digest.update(std::env::consts::OS.as_bytes());
    digest.update([0]);
    digest.update(machine_id.as_bytes());
    Ok(hex::encode(digest.finalize()))
}

/// Derive a stable HostID from a canonical Host home and machine fingerprint.
///
/// The result is `host_` followed by 64 lowercase hex characters. It is an identifier,
/// not a key or an authentication credential.
pub fn derive_host_self_id(
    canonical_host_home: &str,
    machine_fingerprint: &str,
) -> Result<String, DidSdkError> {
    let home = canonical_host_home.trim();
    if home.is_empty() {
        return Err(DidSdkError::InvalidArgument(
            "canonical host home must be non-empty".into(),
        ));
    }
    validate_input_text("canonical_host_home", home)?;
    let fingerprint = machine_fingerprint.trim();
    if fingerprint.is_empty() {
        return Err(DidSdkError::InvalidArgument(
            "machine fingerprint must be non-empty".into(),
        ));
    }
    validate_fingerprint(fingerprint)?;

    let mut digest = Sha256::new();
    digest.update(HOST_ID_DOMAIN);
    digest.update([0]);
    digest.update(home.as_bytes());
    digest.update([0]);
    digest.update(fingerprint.as_bytes());
    Ok(format!("host_{}", hex::encode(digest.finalize())))
}

fn validate_input_text(field: &str, value: &str) -> Result<(), DidSdkError> {
    if value.len() > 4096 || value.chars().any(|ch| ch == '\0' || ch.is_control()) {
        return Err(DidSdkError::InvalidArgument(format!(
            "{field} must be at most 4096 bytes and contain no NUL/control characters"
        )));
    }
    Ok(())
}

fn validate_fingerprint(value: &str) -> Result<(), DidSdkError> {
    if value.len() > 512 || value.chars().any(|ch| ch == '\0' || ch.is_control()) {
        return Err(DidSdkError::InvalidArgument(
            "machine fingerprint must be at most 512 bytes and contain no NUL/control characters"
                .into(),
        ));
    }
    Ok(())
}

fn platform_machine_id() -> Result<String, DidSdkError> {
    #[cfg(target_os = "linux")]
    {
        for path in ["/etc/machine-id", "/var/lib/dbus/machine-id"] {
            if let Ok(value) = std::fs::read_to_string(path) {
                let value = value.trim();
                if !value.is_empty() {
                    return Ok(value.to_ascii_lowercase());
                }
            }
        }
        return Err(DidSdkError::BackendUnavailable(
            "stable Linux machine-id is unavailable".into(),
        ));
    }

    #[cfg(target_os = "macos")]
    {
        let output = std::process::Command::new("ioreg")
            .args(["-rd1", "-c", "IOPlatformExpertDevice"])
            .output()
            .map_err(|error| {
                DidSdkError::BackendUnavailable(format!("read macOS IOPlatformUUID: {error}"))
            })?;
        if !output.status.success() {
            return Err(DidSdkError::BackendUnavailable(
                "ioreg failed while reading macOS IOPlatformUUID".into(),
            ));
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        let value = stdout
            .lines()
            .find_map(|line| {
                if !line.contains("IOPlatformUUID") {
                    return None;
                }
                line.split_once('=')
                    .map(|(_, value)| value.trim().trim_matches('"').to_string())
            })
            .filter(|value| !value.is_empty());
        value
            .map(|value| value.to_ascii_lowercase())
            .ok_or_else(|| {
                DidSdkError::BackendUnavailable(
                    "macOS IOPlatformUUID is unavailable (set AIMAIL_HARDWARE_FINGERPRINT to override)"
                        .into(),
                )
            })
    }

    #[cfg(target_os = "windows")]
    {
        let output = std::process::Command::new("reg")
            .args([
                "query",
                r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Cryptography",
                "/v",
                "MachineGuid",
            ])
            .output()
            .map_err(|error| {
                DidSdkError::BackendUnavailable(format!("read Windows MachineGuid: {error}"))
            })?;
        if !output.status.success() {
            return Err(DidSdkError::BackendUnavailable(
                "reg query failed while reading Windows MachineGuid".into(),
            ));
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        let value = stdout.lines().find_map(|line| {
            if !line.contains("MachineGuid") {
                return None;
            }
            line.split_whitespace()
                .last()
                .filter(|value| !value.is_empty())
                .map(str::to_string)
        });
        return value
            .map(|value| value.to_ascii_lowercase())
            .ok_or_else(|| {
                DidSdkError::BackendUnavailable(
                "Windows MachineGuid is unavailable (set AIMAIL_HARDWARE_FINGERPRINT to override)"
                    .into(),
            )
            });
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        Err(DidSdkError::Unsupported(
            "machine fingerprint collector is not implemented for this platform".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    #[test]
    fn host_id_is_stable_and_home_sensitive() {
        let first = derive_host_self_id("/srv/aimail", "machine-a").expect("host id");
        let second = derive_host_self_id("/srv/aimail", "machine-a").expect("host id");
        assert_eq!(first, second);
        assert!(first.starts_with("host_"));
        assert_eq!(first.len(), "host_".len() + 64);
        assert_ne!(
            first,
            derive_host_self_id("/srv/aimail", "machine-b").expect("host id")
        );
        assert_ne!(
            first,
            derive_host_self_id("/srv/other", "machine-a").expect("host id")
        );
    }

    #[test]
    fn empty_inputs_are_rejected() {
        assert!(derive_host_self_id("", "machine-a").is_err());
        assert!(derive_host_self_id("/srv/aimail", "").is_err());
    }

    #[test]
    fn canonical_home_uses_existing_path() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = canonical_host_home(dir.path()).expect("canonical");
        assert!(!home.is_empty());
    }

    #[test]
    fn fingerprint_env_override_is_used() {
        temp_env::with_var(
            "AIMAIL_HARDWARE_FINGERPRINT",
            Some("machine-test-value"),
            || {
                assert_eq!(
                    machine_fingerprint().expect("fingerprint"),
                    "machine-test-value"
                );
            },
        );
    }
}
