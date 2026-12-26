//! Host hardware/system-volume fingerprint providers.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use sha2::{Digest, Sha256};

use crate::DidSdkError;

/// macOS IOPlatformUUID provider.
pub const DARWIN_IOKIT_PROVIDER: &str = "darwin.iokit.io-platform-uuid";
/// macOS system-volume UUID fallback provider.
pub const DARWIN_SYSTEM_VOLUME_PROVIDER: &str = "darwin.system-volume-uuid";
/// Windows SMBIOS Type 1 system UUID provider.
pub const WINDOWS_SMBIOS_PROVIDER: &str = "windows.smbios.system-uuid";
/// Windows system-volume GUID fallback provider.
pub const WINDOWS_SYSTEM_VOLUME_PROVIDER: &str = "windows.system-volume-guid";
/// Linux DMI product UUID provider.
pub const LINUX_DMI_PROVIDER: &str = "linux.dmi.system-uuid";
/// Linux device-tree serial provider.
pub const LINUX_DEVICETREE_PROVIDER: &str = "linux.devicetree.serial-number";
/// Linux root-filesystem UUID fallback provider.
pub const LINUX_ROOT_FS_PROVIDER: &str = "linux.root-filesystem-uuid";
/// Container Host fingerprint provider that combines a persisted per-instance ID with a
/// host-hardware provider.
pub const CONTAINER_INSTANCE_HARDWARE_PROVIDER: &str = "container.instance-id-host-hardware";
/// Deployment-provided host hardware fingerprint file for containers whose process cannot read
/// host DMI/device-tree directly. It must be mounted read-only by the host/container runtime.
pub const CONTAINER_HOST_HARDWARE_FILE: &str = "/run/aimail-host/hardware-fingerprint";

const CONTAINER_HOST_HARDWARE_FILE_PROVIDER: &str = "container.host-hardware-fingerprint";

/// A selected Host fingerprint and the provider that produced it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostFingerprint {
    /// Stable provider ID recorded in HostKeyBinding state.
    pub provider_id: String,
    /// Normalized provider value. Never exposed in public credentials.
    pub value: String,
}

/// A platform-specific Host fingerprint provider.
///
/// Implementations must return a normalized identifier or a raw value that
/// [`HostFingerprint::from_provider_value`] can normalize. Provider IDs are stable and are recorded
/// in HostKeyBinding; the selection order is owned by [`default_provider_chain`].
pub trait HostFingerprintProvider: Send + Sync {
    /// Stable provider ID.
    fn provider_id(&self) -> &str;

    /// Read a fingerprint from this provider.
    fn read(&self) -> Result<String, DidSdkError>;

    /// Read the provider value in the context of an explicit Host home.
    ///
    /// Providers that do not need host-home state use their normal `read` implementation.
    fn read_for_host(&self, _host_home: &Path) -> Result<String, DidSdkError> {
        self.read()
    }

    /// Whether this provider requires the `host_instance_id` stored in HostState.
    fn requires_host_instance_id(&self) -> bool {
        false
    }

    /// Read the provider value using the HostState `host_instance_id`, when present.
    ///
    /// Providers that don't require an instance id ignore it and use `read_for_host`.
    fn read_for_host_with_instance_id(
        &self,
        host_home: &Path,
        host_instance_id: Option<&str>,
    ) -> Result<String, DidSdkError> {
        let _ = host_instance_id;
        self.read_for_host(host_home)
    }

    /// Prepare provider state for an explicit first Host initialization.
    ///
    /// This is called only while creating a new Host. Providers without persistent state use the
    /// no-op default. A provider must never use this hook on `open_main`.
    fn prepare_for_initialize(&self, _host_home: &Path) -> Result<(), DidSdkError> {
        Ok(())
    }
}

impl HostFingerprint {
    /// Normalize a provider result into a Host fingerprint.
    pub fn from_provider_value(provider_id: &str, raw_value: &str) -> Result<Self, DidSdkError> {
        crate::validate_field("host_fingerprint_provider", provider_id)?;
        let value = normalize_provider_value(provider_id, raw_value)?;
        Ok(Self {
            provider_id: provider_id.to_string(),
            value,
        })
    }
}

/// Return the platform provider chain in the required priority order.
///
/// Providers are tried in this exact order during initial bootstrap only. Existing Hosts resolve
/// the single provider recorded in their Host state and never search this chain for a fallback.
pub(crate) fn default_provider_chain() -> Vec<Arc<dyn HostFingerprintProvider>> {
    if is_containerized() {
        return vec![Arc::new(ContainerInstanceHardwareProvider::platform())];
    }
    platform_provider_chain()
}

fn platform_provider_chain() -> Vec<Arc<dyn HostFingerprintProvider>> {
    #[cfg(target_os = "macos")]
    {
        vec![
            Arc::new(DarwinIoPlatformProvider),
            Arc::new(DarwinSystemVolumeProvider),
        ]
    }
    #[cfg(target_os = "windows")]
    {
        vec![
            Arc::new(WindowsSmbiosProvider),
            Arc::new(WindowsSystemVolumeProvider),
        ]
    }
    #[cfg(target_os = "linux")]
    {
        vec![
            Arc::new(LinuxDmiProvider),
            Arc::new(LinuxDeviceTreeProvider),
            Arc::new(LinuxRootFilesystemProvider),
        ]
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        Vec::new()
    }
}

/// Primary hardware providers for container composition.
///
/// Container fingerprints use host hardware only; the host-filesystem volume fallback is not
/// used because a container root filesystem is not the host system volume.
fn platform_hardware_provider_chain() -> Vec<Arc<dyn HostFingerprintProvider>> {
    #[cfg(target_os = "macos")]
    {
        vec![Arc::new(DarwinIoPlatformProvider)]
    }
    #[cfg(target_os = "windows")]
    {
        vec![Arc::new(WindowsSmbiosProvider)]
    }
    #[cfg(target_os = "linux")]
    {
        vec![
            Arc::new(LinuxDmiProvider),
            Arc::new(LinuxDeviceTreeProvider),
        ]
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        Vec::new()
    }
}

fn is_containerized() -> bool {
    if Path::new("/.dockerenv").exists()
        || Path::new("/run/.containerenv").exists()
        || Path::new("/run/systemd/container").exists()
    {
        return true;
    }
    if std::env::var_os("KUBERNETES_SERVICE_HOST").is_some_and(|value| !value.is_empty()) {
        return true;
    }
    if let Ok(cgroup) = std::fs::read_to_string("/proc/1/cgroup") {
        let cgroup = cgroup.to_ascii_lowercase();
        if [
            "docker",
            "kubepods",
            "containerd",
            "lxc",
            "libpod",
            "podman",
        ]
        .iter()
        .any(|marker| cgroup.contains(marker))
        {
            return true;
        }
    }
    false
}

/// The initial fingerprint and any HostState instance id it requires.
pub(crate) struct SelectedHostFingerprint {
    pub(crate) fingerprint: HostFingerprint,
    pub(crate) host_instance_id: Option<String>,
}

/// Whether a HostState `host_instance_id` has the canonical 64 lowercase hex shape.
pub(crate) fn is_valid_host_instance_id(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn generate_host_instance_id() -> Result<String, DidSdkError> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|error| {
        DidSdkError::HostFingerprintUnavailable(format!(
            "generate container Host instance ID: {error}"
        ))
    })?;
    Ok(hex::encode(bytes))
}

/// Select the first valid provider for a new Host.
///
/// A provider that requires a HostState instance id gets a fresh 64 lowercase hex id, which the
/// caller stores in the HostState document. The id is not persisted here; failed candidates are
/// discarded.
pub(crate) fn select_initial_fingerprint(
    providers: &[Arc<dyn HostFingerprintProvider>],
    host_home: &Path,
) -> Result<SelectedHostFingerprint, DidSdkError> {
    if providers.is_empty() {
        return Err(DidSdkError::HostFingerprintUnavailable(
            "no Host fingerprint providers are configured for this platform".into(),
        ));
    }
    for provider in providers {
        let provider_id = provider.provider_id();
        if provider.prepare_for_initialize(host_home).is_err() {
            continue;
        }
        let host_instance_id = if provider.requires_host_instance_id() {
            Some(generate_host_instance_id()?)
        } else {
            None
        };
        if let Ok(raw) =
            provider.read_for_host_with_instance_id(host_home, host_instance_id.as_deref())
        {
            if let Ok(fingerprint) = HostFingerprint::from_provider_value(provider_id, &raw) {
                return Ok(SelectedHostFingerprint {
                    fingerprint,
                    host_instance_id,
                });
            }
        }
    }
    Err(DidSdkError::HostFingerprintUnavailable(
        "no Host fingerprint provider produced a valid value".into(),
    ))
}

/// Resolve the one provider recorded for an existing Host.
///
/// Missing, unavailable or invalid recorded providers fail closed; this function never tries a
/// later provider.
pub(crate) fn resolve_selected_fingerprint(
    provider_id: &str,
    providers: &[Arc<dyn HostFingerprintProvider>],
    host_home: &Path,
    host_instance_id: Option<&str>,
) -> Result<HostFingerprint, DidSdkError> {
    let provider = providers
        .iter()
        .find(|provider| provider.provider_id() == provider_id)
        .ok_or_else(|| {
            DidSdkError::HostFingerprintUnavailable(format!(
                "recorded provider {provider_id} is not available"
            ))
        })?;
    let raw = provider
        .read_for_host_with_instance_id(host_home, host_instance_id)
        .map_err(|error| {
            DidSdkError::HostFingerprintUnavailable(format!(
                "recorded provider {provider_id} failed: {error}"
            ))
        })?;
    HostFingerprint::from_provider_value(provider_id, &raw).map_err(|error| {
        DidSdkError::HostFingerprintUnavailable(format!(
            "recorded provider {provider_id} returned an invalid value: {error}"
        ))
    })
}

struct ContainerInstanceHardwareProvider {
    hardware_providers: Vec<Arc<dyn HostFingerprintProvider>>,
    host_hardware_file: Option<PathBuf>,
}

impl ContainerInstanceHardwareProvider {
    fn platform() -> Self {
        Self {
            hardware_providers: platform_hardware_provider_chain(),
            host_hardware_file: Some(PathBuf::from(CONTAINER_HOST_HARDWARE_FILE)),
        }
    }

    #[cfg(test)]
    fn with_hardware_providers(hardware_providers: Vec<Arc<dyn HostFingerprintProvider>>) -> Self {
        Self {
            hardware_providers,
            host_hardware_file: None,
        }
    }

    #[cfg(test)]
    fn with_host_hardware_file(
        hardware_providers: Vec<Arc<dyn HostFingerprintProvider>>,
        path: impl Into<PathBuf>,
    ) -> Self {
        Self {
            hardware_providers,
            host_hardware_file: Some(path.into()),
        }
    }
}

impl HostFingerprintProvider for ContainerInstanceHardwareProvider {
    fn provider_id(&self) -> &str {
        CONTAINER_INSTANCE_HARDWARE_PROVIDER
    }

    fn read(&self) -> Result<String, DidSdkError> {
        Err(DidSdkError::HostFingerprintUnavailable(
            "container fingerprint requires an explicit Host home".into(),
        ))
    }

    fn requires_host_instance_id(&self) -> bool {
        true
    }

    fn read_for_host(&self, _host_home: &Path) -> Result<String, DidSdkError> {
        Err(DidSdkError::HostFingerprintUnavailable(
            "container Host fingerprint requires the host_instance_id from HostState".into(),
        ))
    }

    fn read_for_host_with_instance_id(
        &self,
        host_home: &Path,
        host_instance_id: Option<&str>,
    ) -> Result<String, DidSdkError> {
        let instance_id = host_instance_id.ok_or_else(|| {
            DidSdkError::HostFingerprintUnavailable(
                "container Host state is missing host_instance_id".into(),
            )
        })?;
        if !is_valid_host_instance_id(instance_id) {
            return Err(DidSdkError::HostFingerprintUnavailable(
                "container Host host_instance_id must be 64 lowercase hex characters".into(),
            ));
        }
        let hardware = match &self.host_hardware_file {
            Some(path) => match read_optional_host_hardware_file(path)? {
                Some(fingerprint) => fingerprint,
                None => select_hardware_fingerprint(&self.hardware_providers, host_home)?,
            },
            None => select_hardware_fingerprint(&self.hardware_providers, host_home)?,
        };
        Ok(combine_container_fingerprint(instance_id, &hardware))
    }
}

fn read_host_hardware_file(path: &Path) -> Result<HostFingerprint, DidSdkError> {
    let metadata = std::fs::metadata(path).map_err(|error| {
        DidSdkError::HostFingerprintUnavailable(format!(
            "read container host hardware fingerprint metadata {}: {error}",
            path.display()
        ))
    })?;
    if metadata.len() > 1_024 {
        return Err(DidSdkError::HostFingerprintUnavailable(format!(
            "container host hardware fingerprint file {} is larger than 1024 bytes",
            path.display()
        )));
    }
    let raw = std::fs::read_to_string(path).map_err(|error| {
        DidSdkError::HostFingerprintUnavailable(format!(
            "read container host hardware fingerprint {}: {error}",
            path.display()
        ))
    })?;
    HostFingerprint::from_provider_value(CONTAINER_HOST_HARDWARE_FILE_PROVIDER, raw.trim())
}

fn read_optional_host_hardware_file(path: &Path) -> Result<Option<HostFingerprint>, DidSdkError> {
    match std::fs::metadata(path) {
        Ok(_) => read_host_hardware_file(path).map(Some),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(DidSdkError::HostFingerprintUnavailable(format!(
            "read container host hardware fingerprint metadata {}: {error}",
            path.display()
        ))),
    }
}

fn select_hardware_fingerprint(
    providers: &[Arc<dyn HostFingerprintProvider>],
    host_home: &Path,
) -> Result<HostFingerprint, DidSdkError> {
    for provider in providers {
        let provider_id = provider.provider_id();
        if let Ok(raw) = provider.read_for_host(host_home) {
            if let Ok(fingerprint) = HostFingerprint::from_provider_value(provider_id, &raw) {
                return Ok(fingerprint);
            }
        }
    }
    Err(DidSdkError::HostFingerprintUnavailable(format!(
        "container Host hardware fingerprint is unavailable; expose host DMI, SMBIOS or device-tree identity, or mount a valid read-only host hardware fingerprint file at {CONTAINER_HOST_HARDWARE_FILE}"
    )))
}

fn combine_container_fingerprint(instance_id: &str, hardware: &HostFingerprint) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"AimailContainerHostHardware-v1");
    hasher.update([0]);
    hasher.update(instance_id.as_bytes());
    hasher.update([0]);
    hasher.update(hardware.provider_id.as_bytes());
    hasher.update([0]);
    hasher.update(hardware.value.as_bytes());
    format!("sha256:{}", hex::encode(hasher.finalize()))
}

#[cfg(target_os = "macos")]
struct DarwinIoPlatformProvider;

#[cfg(target_os = "macos")]
impl HostFingerprintProvider for DarwinIoPlatformProvider {
    fn provider_id(&self) -> &str {
        DARWIN_IOKIT_PROVIDER
    }

    fn read(&self) -> Result<String, DidSdkError> {
        let stdout = run_stdout("/usr/sbin/ioreg", &["-rd1", "-c", "IOPlatformExpertDevice"])?;
        parse_ioreg_platform_uuid(&stdout).ok_or_else(|| {
            DidSdkError::HostFingerprintUnavailable("IOPlatformUUID is missing".into())
        })
    }
}

#[cfg(target_os = "macos")]
struct DarwinSystemVolumeProvider;

#[cfg(target_os = "macos")]
impl HostFingerprintProvider for DarwinSystemVolumeProvider {
    fn provider_id(&self) -> &str {
        DARWIN_SYSTEM_VOLUME_PROVIDER
    }

    fn read(&self) -> Result<String, DidSdkError> {
        for mount in ["/System/Volumes/Data", "/"] {
            if let Ok(stdout) = run_stdout("/usr/sbin/diskutil", &["info", mount]) {
                if let Some(uuid) = parse_diskutil_volume_uuid(&stdout) {
                    return Ok(uuid);
                }
            }
        }
        Err(DidSdkError::HostFingerprintUnavailable(
            "system volume UUID is unavailable".into(),
        ))
    }
}

#[cfg(target_os = "windows")]
struct WindowsSmbiosProvider;

#[cfg(target_os = "windows")]
impl HostFingerprintProvider for WindowsSmbiosProvider {
    fn provider_id(&self) -> &str {
        WINDOWS_SMBIOS_PROVIDER
    }

    fn read(&self) -> Result<String, DidSdkError> {
        if let Ok(value) = did_sdk_host_platform::smbios_system_uuid() {
            return Ok(value);
        }
        let powershell = windows_powershell();
        let stdout = run_stdout(
            &powershell,
            &[
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "(Get-CimInstance Win32_ComputerSystemProduct).UUID",
            ],
        )?;
        first_nonempty_line(&stdout).ok_or_else(|| {
            DidSdkError::HostFingerprintUnavailable("SMBIOS system UUID is missing".into())
        })
    }
}

#[cfg(target_os = "windows")]
struct WindowsSystemVolumeProvider;

#[cfg(target_os = "windows")]
impl HostFingerprintProvider for WindowsSystemVolumeProvider {
    fn provider_id(&self) -> &str {
        WINDOWS_SYSTEM_VOLUME_PROVIDER
    }

    fn read(&self) -> Result<String, DidSdkError> {
        let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());
        if !drive
            .strip_suffix(':')
            .is_some_and(|letter| letter.len() == 1 && letter.as_bytes()[0].is_ascii_alphabetic())
        {
            return Err(DidSdkError::HostFingerprintUnavailable(
                "Windows SystemDrive is invalid".into(),
            ));
        }
        let mount_point = format!("{drive}\\");
        if let Ok(value) = did_sdk_host_platform::system_volume_guid(&mount_point) {
            return Ok(value);
        }
        let powershell = windows_powershell();
        let command =
            format!("(Get-CimInstance Win32_Volume -Filter \"DriveLetter='{drive}'\").DeviceID");
        let stdout = run_stdout(
            &powershell,
            &["-NoProfile", "-NonInteractive", "-Command", &command],
        )?;
        first_nonempty_line(&stdout).ok_or_else(|| {
            DidSdkError::HostFingerprintUnavailable("Windows system volume GUID is missing".into())
        })
    }
}

#[cfg(target_os = "windows")]
fn windows_powershell() -> String {
    match std::env::var("SystemRoot") {
        Ok(root) if !root.is_empty() => {
            format!("{root}\\System32\\WindowsPowerShell\\v1.0\\powershell.exe")
        }
        _ => "powershell.exe".to_string(),
    }
}

#[cfg(target_os = "linux")]
struct LinuxDmiProvider;

#[cfg(target_os = "linux")]
impl HostFingerprintProvider for LinuxDmiProvider {
    fn provider_id(&self) -> &str {
        LINUX_DMI_PROVIDER
    }

    fn read(&self) -> Result<String, DidSdkError> {
        if let Ok(value) = std::fs::read_to_string("/sys/class/dmi/id/product_uuid") {
            if let Ok(value) = normalize_uuid(&value) {
                return Ok(value);
            }
        }
        read_hostnamed_product_uuid()
    }
}

#[cfg(target_os = "linux")]
struct LinuxDeviceTreeProvider;

#[cfg(target_os = "linux")]
impl HostFingerprintProvider for LinuxDeviceTreeProvider {
    fn provider_id(&self) -> &str {
        LINUX_DEVICETREE_PROVIDER
    }

    fn read(&self) -> Result<String, DidSdkError> {
        for path in [
            "/sys/firmware/devicetree/base/serial-number",
            "/proc/device-tree/serial-number",
        ] {
            if let Ok(bytes) = std::fs::read(path) {
                if let Ok(value) = std::str::from_utf8(&bytes) {
                    if !value.trim_matches('\0').trim().is_empty() {
                        return Ok(value.to_string());
                    }
                }
            }
        }
        Err(DidSdkError::HostFingerprintUnavailable(
            "device-tree hardware serial is unavailable".into(),
        ))
    }
}

#[cfg(target_os = "linux")]
struct LinuxRootFilesystemProvider;

#[cfg(target_os = "linux")]
impl HostFingerprintProvider for LinuxRootFilesystemProvider {
    fn provider_id(&self) -> &str {
        LINUX_ROOT_FS_PROVIDER
    }

    fn read(&self) -> Result<String, DidSdkError> {
        for candidate in ["/usr/bin/findmnt", "/bin/findmnt"] {
            if !std::path::Path::new(candidate).exists() {
                continue;
            }
            if let Ok(stdout) = run_stdout(candidate, &["-n", "-o", "UUID", "/"]) {
                if let Some(value) = first_nonempty_line(&stdout) {
                    return Ok(value);
                }
            }
        }
        Err(DidSdkError::HostFingerprintUnavailable(
            "root filesystem UUID is unavailable".into(),
        ))
    }
}

#[cfg(target_os = "linux")]
fn read_hostnamed_product_uuid() -> Result<String, DidSdkError> {
    for candidate in ["/usr/bin/busctl", "/bin/busctl"] {
        if !std::path::Path::new(candidate).exists() {
            continue;
        }
        let stdout = run_stdout(
            candidate,
            &[
                "call",
                "org.freedesktop.hostname1",
                "/org/freedesktop/hostname1",
                "org.freedesktop.hostname1",
                "GetProductUUID",
                "b",
                "false",
            ],
        )?;
        if let Some(value) = parse_busctl_byte_array(&stdout)? {
            return format_uuid_from_bytes(&value);
        }
    }
    Err(DidSdkError::HostFingerprintUnavailable(
        "systemd-hostnamed GetProductUUID is unavailable".into(),
    ))
}

fn run_stdout(program: &str, args: &[&str]) -> Result<String, DidSdkError> {
    let output = std::process::Command::new(program)
        .args(args)
        .output()
        .map_err(|error| {
            DidSdkError::HostFingerprintUnavailable(format!(
                "failed to execute fingerprint helper {program}: {error}"
            ))
        })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(DidSdkError::HostFingerprintUnavailable(format!(
            "fingerprint helper {program} failed: {}",
            stderr.trim()
        )));
    }
    String::from_utf8(output.stdout).map_err(|error| {
        DidSdkError::HostFingerprintUnavailable(format!(
            "fingerprint helper {program} returned invalid UTF-8: {error}"
        ))
    })
}

#[cfg(any(target_os = "windows", target_os = "linux"))]
fn first_nonempty_line(value: &str) -> Option<String> {
    value
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map(str::to_string)
}

fn normalize_provider_value(provider_id: &str, raw: &str) -> Result<String, DidSdkError> {
    match provider_id {
        DARWIN_IOKIT_PROVIDER
        | DARWIN_SYSTEM_VOLUME_PROVIDER
        | WINDOWS_SMBIOS_PROVIDER
        | WINDOWS_SYSTEM_VOLUME_PROVIDER
        | LINUX_DMI_PROVIDER
        | LINUX_ROOT_FS_PROVIDER => normalize_uuid(raw),
        LINUX_DEVICETREE_PROVIDER => normalize_serial(raw),
        CONTAINER_INSTANCE_HARDWARE_PROVIDER => normalize_sha256_digest(raw),
        _ => normalize_generic_fingerprint(raw),
    }
}

fn normalize_sha256_digest(raw: &str) -> Result<String, DidSdkError> {
    let trimmed = raw.trim();
    let Some(hex) = trimmed.strip_prefix("sha256:") else {
        return Err(DidSdkError::HostFingerprintUnavailable(
            "container Host fingerprint is not a sha256 digest".into(),
        ));
    };
    if hex.len() != 64
        || !hex
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(DidSdkError::HostFingerprintUnavailable(
            "container Host fingerprint digest must be 64 lowercase hex characters".into(),
        ));
    }
    Ok(trimmed.to_string())
}

fn normalize_generic_fingerprint(raw: &str) -> Result<String, DidSdkError> {
    let value = raw.trim();
    if value.is_empty()
        || value.len() > 512
        || value
            .chars()
            .any(|character| character == '\0' || character.is_control())
    {
        return Err(DidSdkError::HostFingerprintUnavailable(
            "fingerprint value is empty, too long or contains control characters".into(),
        ));
    }
    Ok(value.to_string())
}

fn normalize_serial(raw: &str) -> Result<String, DidSdkError> {
    let value = raw.trim_matches('\0').trim();
    if value.is_empty()
        || value.len() > 512
        || value.chars().any(|character| character.is_control())
        || value
            .bytes()
            .all(|byte| byte == b'0' || byte == b'f' || byte == b'F')
    {
        return Err(DidSdkError::HostFingerprintUnavailable(
            "device-tree serial is empty, invalid or a placeholder".into(),
        ));
    }
    Ok(value.to_string())
}

fn normalize_uuid(raw: &str) -> Result<String, DidSdkError> {
    let trimmed = raw.trim();
    let without_prefix = trimmed.strip_prefix(r"\\?\Volume{").unwrap_or(trimmed);
    let without_suffix = without_prefix.strip_suffix(r"}\").unwrap_or(without_prefix);
    let candidate = without_suffix.trim_matches(['{', '}']);
    let mut hex = String::with_capacity(32);
    for character in candidate.chars() {
        if character.is_ascii_hexdigit() {
            hex.push(character.to_ascii_lowercase());
        } else if character == '-' || character.is_whitespace() {
            // Canonical separators are discarded before length validation.
        } else {
            return Err(DidSdkError::HostFingerprintUnavailable(
                "fingerprint value is not a UUID".into(),
            ));
        }
    }
    if hex.len() != 32
        || hex.bytes().all(|byte| byte == b'0')
        || hex.bytes().all(|byte| byte == b'f')
    {
        return Err(DidSdkError::HostFingerprintUnavailable(
            "fingerprint value is not a valid UUID".into(),
        ));
    }
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    ))
}

#[cfg(target_os = "macos")]
fn parse_ioreg_platform_uuid(stdout: &str) -> Option<String> {
    stdout.lines().find_map(|line| {
        if !line.contains("IOPlatformUUID") {
            return None;
        }
        line.split_once('=')
            .map(|(_, value)| value.trim().trim_matches('"').to_string())
    })
}

#[cfg(target_os = "macos")]
fn parse_diskutil_volume_uuid(stdout: &str) -> Option<String> {
    stdout.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        if key.trim() != "Volume UUID" {
            return None;
        }
        let value = value.trim();
        (!value.is_empty()).then_some(value.to_string())
    })
}

#[cfg(target_os = "linux")]
fn parse_busctl_byte_array(stdout: &str) -> Result<Option<Vec<u8>>, DidSdkError> {
    let tokens: Vec<&str> = stdout.split_whitespace().collect();
    if tokens.is_empty() {
        return Ok(None);
    }
    if tokens[0] != "ay" {
        return Err(DidSdkError::HostFingerprintUnavailable(
            "hostnamed returned an unexpected D-Bus signature".into(),
        ));
    }
    let length: usize = tokens
        .get(1)
        .ok_or_else(|| {
            DidSdkError::HostFingerprintUnavailable("hostnamed returned no length".into())
        })?
        .parse()
        .map_err(|_| {
            DidSdkError::HostFingerprintUnavailable("hostnamed returned an invalid length".into())
        })?;
    if tokens.len() != 2 + length {
        return Err(DidSdkError::HostFingerprintUnavailable(
            "hostnamed returned an invalid byte array".into(),
        ));
    }
    let mut bytes = Vec::with_capacity(length);
    for token in &tokens[2..] {
        let byte = if let Some(hex) = token.strip_prefix("0x") {
            u8::from_str_radix(hex, 16)
        } else {
            token.parse::<u8>()
        }
        .map_err(|_| {
            DidSdkError::HostFingerprintUnavailable("hostnamed returned an invalid byte".into())
        })?;
        bytes.push(byte);
    }
    Ok(Some(bytes))
}

#[cfg(target_os = "linux")]
fn format_uuid_from_bytes(bytes: &[u8]) -> Result<String, DidSdkError> {
    if bytes.len() != 16
        || bytes.iter().all(|byte| *byte == 0)
        || bytes.iter().all(|byte| *byte == 0xff)
    {
        return Err(DidSdkError::HostFingerprintUnavailable(
            "hostnamed returned an invalid UUID".into(),
        ));
    }
    let hex = hex::encode(bytes);
    normalize_uuid(&hex)
}

/// Test-only constructor for a container provider with injected host-hardware providers.
#[cfg(test)]
#[allow(dead_code)]
pub(crate) fn test_container_provider(
    hardware_providers: Vec<Arc<dyn HostFingerprintProvider>>,
) -> Arc<dyn HostFingerprintProvider> {
    Arc::new(ContainerInstanceHardwareProvider::with_hardware_providers(
        hardware_providers,
    ))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    struct FakeProvider {
        id: &'static str,
        result: Result<&'static str, ()>,
    }

    impl HostFingerprintProvider for FakeProvider {
        fn provider_id(&self) -> &str {
            self.id
        }

        fn read(&self) -> Result<String, DidSdkError> {
            self.result
                .map(str::to_string)
                .map_err(|_| DidSdkError::HostFingerprintUnavailable(format!("{} failed", self.id)))
        }
    }

    fn fake(
        id: &'static str,
        result: Result<&'static str, ()>,
    ) -> Arc<dyn HostFingerprintProvider> {
        Arc::new(FakeProvider { id, result })
    }

    #[test]
    fn select_uses_first_valid_provider_in_order() {
        let providers = vec![
            fake("test.first", Err(())),
            fake("test.second", Ok("second")),
            fake("test.third", Ok("third")),
        ];
        let selected = select_initial_fingerprint(&providers, Path::new(".")).expect("selected");
        assert_eq!(selected.fingerprint.provider_id, "test.second");
        assert_eq!(selected.fingerprint.value, "second");
        assert!(selected.host_instance_id.is_none());
    }

    #[test]
    fn select_does_not_skip_a_valid_provider() {
        let providers = vec![
            fake("test.first", Ok("first")),
            fake("test.second", Ok("second")),
        ];
        let selected = select_initial_fingerprint(&providers, Path::new(".")).expect("selected");
        assert_eq!(selected.fingerprint.provider_id, "test.first");
    }

    #[test]
    fn resolve_does_not_fall_back_to_later_provider() {
        let providers = vec![
            fake("test.first", Err(())),
            fake("test.second", Ok("second")),
        ];
        let error = resolve_selected_fingerprint("test.first", &providers, Path::new("."), None)
            .expect_err("must fail");
        assert!(matches!(error, DidSdkError::HostFingerprintUnavailable(_)));
    }

    struct CountingProvider {
        prepared: AtomicUsize,
    }

    impl HostFingerprintProvider for CountingProvider {
        fn provider_id(&self) -> &str {
            "test.counting"
        }

        fn read(&self) -> Result<String, DidSdkError> {
            Ok("counted".into())
        }

        fn prepare_for_initialize(&self, _host_home: &Path) -> Result<(), DidSdkError> {
            self.prepared.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    #[test]
    fn select_prepares_a_new_host_but_resolve_does_not() {
        let provider = Arc::new(CountingProvider {
            prepared: AtomicUsize::new(0),
        });
        let providers: Vec<Arc<dyn HostFingerprintProvider>> = vec![provider.clone()];
        select_initial_fingerprint(&providers, Path::new(".")).expect("initial select");
        assert_eq!(provider.prepared.load(Ordering::SeqCst), 1);
        resolve_selected_fingerprint("test.counting", &providers, Path::new("."), None)
            .expect("recorded resolve");
        assert_eq!(provider.prepared.load(Ordering::SeqCst), 1);
    }

    fn instance_id(byte: u8) -> String {
        format!("{byte:02x}").repeat(32)
    }

    #[test]
    fn container_provider_combines_instance_id_and_host_hardware() {
        let home = tempfile::tempdir().unwrap();
        let hardware_a = fake("test.hardware", Ok("hardware-a"));
        let provider =
            ContainerInstanceHardwareProvider::with_hardware_providers(vec![Arc::clone(
                &hardware_a,
            )]);
        let id = instance_id(0xab);
        assert!(provider.read_for_host(home.path()).is_err());
        assert!(
            provider
                .read_for_host_with_instance_id(home.path(), None)
                .is_err()
        );

        let value = provider
            .read_for_host_with_instance_id(home.path(), Some(&id))
            .unwrap();
        let fingerprint =
            HostFingerprint::from_provider_value(provider.provider_id(), &value).unwrap();
        assert_eq!(
            fingerprint.provider_id,
            CONTAINER_INSTANCE_HARDWARE_PROVIDER
        );
        assert!(fingerprint.value.starts_with("sha256:"));
        assert_eq!(
            provider
                .read_for_host_with_instance_id(home.path(), Some(&id))
                .unwrap(),
            value
        );

        let other_hardware =
            ContainerInstanceHardwareProvider::with_hardware_providers(vec![fake(
                "test.hardware",
                Ok("hardware-b"),
            )]);
        assert_ne!(
            other_hardware
                .read_for_host_with_instance_id(home.path(), Some(&id))
                .unwrap(),
            value
        );

        let other_id = instance_id(0xcd);
        assert_ne!(
            provider
                .read_for_host_with_instance_id(home.path(), Some(&other_id))
                .unwrap(),
            value
        );
        assert!(
            !home
                .path()
                .join(".did_host")
                .join("host-instance-id")
                .exists()
        );
    }

    #[test]
    fn container_provider_requires_instance_id_and_host_hardware() {
        let home = tempfile::tempdir().unwrap();
        let id = instance_id(0x11);
        let hardware = ContainerInstanceHardwareProvider::with_hardware_providers(vec![fake(
            "test.hardware",
            Ok("hardware-a"),
        )]);
        assert!(hardware.read_for_host(home.path()).is_err());
        assert!(
            hardware
                .read_for_host_with_instance_id(home.path(), None)
                .is_err()
        );
        let no_hardware = ContainerInstanceHardwareProvider::with_hardware_providers(vec![fake(
            "test.hardware",
            Err(()),
        )]);
        assert!(
            no_hardware
                .read_for_host_with_instance_id(home.path(), Some(&id))
                .is_err()
        );
        assert!(
            hardware
                .read_for_host_with_instance_id(home.path(), Some(&id))
                .is_ok()
        );
    }

    #[test]
    fn container_provider_rejects_a_bad_instance_id() {
        let home = tempfile::tempdir().unwrap();
        let provider = ContainerInstanceHardwareProvider::with_hardware_providers(vec![fake(
            "test.hardware",
            Ok("hardware-a"),
        )]);
        for bad in ["", "abc", &"a".repeat(63), &"a".repeat(65)] {
            assert!(
                provider
                    .read_for_host_with_instance_id(home.path(), Some(bad))
                    .is_err()
            );
        }
        assert!(
            provider
                .read_for_host_with_instance_id(home.path(), Some(&"A".repeat(64)))
                .is_err()
        );
        assert!(
            provider
                .read_for_host_with_instance_id(home.path(), Some(&"g".repeat(64)))
                .is_err()
        );
        assert!(is_valid_host_instance_id(&instance_id(0x42)));
    }

    #[test]
    fn container_provider_uses_host_hardware_file_over_direct_discovery() {
        let home = tempfile::tempdir().unwrap();
        let id = instance_id(0x22);
        let direct = ContainerInstanceHardwareProvider::with_hardware_providers(vec![fake(
            "test.hardware",
            Ok("direct-hardware"),
        )]);
        let direct_value = direct
            .read_for_host_with_instance_id(home.path(), Some(&id))
            .unwrap();

        let hardware_file = home.path().join("host-hardware");
        std::fs::write(&hardware_file, "injected-host-hardware\n").unwrap();
        let parsed = read_host_hardware_file(&hardware_file).unwrap();
        assert_eq!(parsed.provider_id, CONTAINER_HOST_HARDWARE_FILE_PROVIDER);
        assert_eq!(parsed.value, "injected-host-hardware");

        let injected = ContainerInstanceHardwareProvider::with_host_hardware_file(
            vec![fake("test.hardware", Ok("direct-hardware"))],
            &hardware_file,
        );
        assert_ne!(
            injected
                .read_for_host_with_instance_id(home.path(), Some(&id))
                .unwrap(),
            direct_value
        );
    }

    #[test]
    fn container_provider_fails_closed_on_an_invalid_host_hardware_file() {
        let home = tempfile::tempdir().unwrap();
        let id = instance_id(0x33);
        let hardware_file = home.path().join("host-hardware");
        std::fs::write(&hardware_file, "\n").unwrap();
        let injected = ContainerInstanceHardwareProvider::with_host_hardware_file(
            vec![fake("test.hardware", Ok("direct-hardware"))],
            &hardware_file,
        );
        assert!(
            injected
                .read_for_host_with_instance_id(home.path(), Some(&id))
                .is_err()
        );
    }

    #[test]
    fn uuid_normalization_accepts_standard_and_windows_volume_forms() {
        let expected = "01234567-89ab-cdef-0123-456789abcdef";
        assert_eq!(
            normalize_uuid("0123456789ABCDEF0123456789ABCDEF").unwrap(),
            expected
        );
        assert_eq!(
            normalize_uuid(r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\").unwrap(),
            expected
        );
    }

    #[test]
    fn uuid_placeholders_are_rejected() {
        assert!(normalize_uuid("00000000-0000-0000-0000-000000000000").is_err());
        assert!(normalize_uuid("ffffffff-ffff-ffff-ffff-ffffffffffff").is_err());
    }

    #[test]
    fn serial_placeholders_are_rejected() {
        assert!(normalize_serial("000000000000").is_err());
        assert!(normalize_serial("FFFFFFFF").is_err());
        assert_eq!(
            normalize_serial(" device-serial\0").unwrap(),
            "device-serial"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn ioreg_parser_reads_platform_uuid_without_logging_it() {
        let synthetic = "  \"IOPlatformUUID\" = \"01234567-89AB-CDEF-0123-456789ABCDEF\"";
        let parsed = parse_ioreg_platform_uuid(synthetic).unwrap();
        assert_eq!(parsed, "01234567-89AB-CDEF-0123-456789ABCDEF");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn diskutil_parser_reads_volume_uuid() {
        let synthetic = "   Volume UUID:               01234567-89AB-CDEF-0123-456789ABCDEF";
        let parsed = parse_diskutil_volume_uuid(synthetic).unwrap();
        assert_eq!(parsed, "01234567-89AB-CDEF-0123-456789ABCDEF");
    }

    #[cfg(target_os = "macos")]
    #[test]
    #[ignore = "reads the real macOS system volume UUID"]
    fn macos_system_volume_provider_smoke() {
        let provider = DarwinSystemVolumeProvider;
        let value = provider.read().expect("system volume provider");
        assert!(normalize_uuid(&value).is_ok());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn busctl_parser_reads_ay_output() {
        let parsed = parse_busctl_byte_array(
            "ay 16 1 35 69 103 137 171 205 239 1 35 69 103 137 171 205 239\n",
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            format_uuid_from_bytes(&parsed).unwrap(),
            "01234567-89ab-cdef-0123-456789abcdef"
        );
    }
}
