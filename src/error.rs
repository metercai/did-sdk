//! `did-sdk` 统一错误类型。

/// SDK 对外错误。
#[derive(Debug, thiserror::Error)]
pub enum DidSdkError {
    /// key 生成失败。
    #[error("Key generation failed: {0}")]
    KeyGenerationFailed(String),
    /// 签名失败。
    #[error("Signing failed: {0}")]
    SigningFailed(String),
    /// 用户拒绝签名。
    #[error("User rejected signing")]
    UserRejected,
    /// 用户确认超时。
    #[error("User confirmation timeout")]
    Timeout,
    /// 未安装请求处理器，无法取得用户确认。
    #[error("No request handler is installed")]
    ConfirmationUnavailable,
    /// KeyVault 密码错误。
    #[error("KeyVault password is invalid")]
    InvalidPassword,
    /// KeyVault 密钥文件/索引格式非法。
    #[error("Invalid KeyVault key format: {0}")]
    InvalidKeyFormat(String),
    /// KeyVault 密钥文件解密失败。
    #[error("KeyVault decryption failed")]
    DecryptionFailed,
    /// KeyVault 处于锁定状态。
    #[error("KeyVault is locked")]
    KeystoreLocked,
    /// key 不存在。
    #[error("Key not found: {0}")]
    KeyNotFound(String),
    /// VC 不存在。
    #[error("VC not found: {0}")]
    VcNotFound(String),
    /// 不支持该 DID 方法。
    #[error("DID method not supported: {0}")]
    UnsupportedDidMethod(String),
    /// DID 解析失败。
    #[error("DID resolution failed: {0}")]
    DidResolutionFailed(String),
    /// VC 验证失败。
    #[error("VC verification failed: {0}")]
    VcVerificationFailed(String),
    /// Disclosure 哈希不匹配。
    #[error("disclosure_hash_mismatch: {0}")]
    DisclosureHashMismatch(String),
    /// 同一属性重复披露。
    #[error("disclosure_duplicate: {0}")]
    DisclosureDuplicate(String),
    /// 披露哈希匹配到多个凭证，归属不唯一。
    #[error("disclosure_ambiguous: {0}")]
    DisclosureAmbiguous(String),
    /// 请求/缺少必要的 Disclosure。
    #[error("disclosure_missing: {0}")]
    DisclosureMissing(String),
    /// 不支持的 `_sd_alg`。
    #[error("sd_alg_unsupported: {0}")]
    SdAlgUnsupported(String),
    /// 后端/存储不可用。
    #[error("Backend unavailable: {0}")]
    BackendUnavailable(String),
    /// 参数非法。
    #[error("Invalid argument: {0}")]
    InvalidArgument(String),
    /// 当前平台不支持。
    #[error("Operation not supported on this platform: {0}")]
    Unsupported(String),
    /// 配置错误。
    #[error("Configuration error: {0}")]
    ConfigError(String),
    /// Host 硬件/系统卷指纹 provider 均不可用。
    #[error("Host fingerprint provider is unavailable: {0}")]
    HostFingerprintUnavailable(String),
    /// Host home 已被另一个 Host 主进程或活动子进程占用。
    #[error("Host home is already in use: {0}")]
    HostHomeInUse(String),
    /// Host state 缺失、损坏、版本不符或与当前环境不一致。
    #[error("Host state is invalid: {0}")]
    HostStateInvalid(String),
    /// HostSeed 缺失或不可用。
    #[error("Host seed is unavailable: {0}")]
    HostSeedUnavailable(String),
    /// HostKeyBinding 字段、签名或 chain 无效。
    #[error("HostKeyBinding is invalid: {0}")]
    HostKeyBindingInvalid(String),
    /// Host 子进程 session 无效。
    #[error("Host child session is invalid: {0}")]
    HostChildSessionInvalid(String),
    /// Host 子进程不能执行轮换或写 Host state。
    #[error("Host child process cannot rotate Host identity")]
    HostRotationNotAllowed,
    /// Host trust-roots document 缺失、损坏、未签名或 signer 不在 HostState 的 HKB chain 中。
    #[error("Host trust roots are invalid: {0}")]
    HostTrustRootsInvalid(String),
    /// Host 子进程不能修改 trust roots。
    #[error("Host child process cannot change trust roots")]
    HostTrustRootsNotAllowed,
    /// Host execution proof 字段、签名或 HKB 绑定无效。
    #[error("Host execution proof is invalid: {0}")]
    HostProofInvalid(String),
    /// Anchor creation succeeded but the credential could not be completed and compensating
    /// (revoking) the created anchor also failed.
    #[error("Anchor compensation failed: {0}")]
    AnchorCompensationFailed(String),
    /// The issuer-side VC issuance policy denied issuance or was unavailable.
    #[error(transparent)]
    IssuancePolicy(#[from] crate::issuance_policy::IssuancePolicyError),
}
