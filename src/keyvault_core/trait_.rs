use async_trait::async_trait;
use ed25519_dalek::SigningKey;
use schnorrkel::SecretKey;
use zeroize::Zeroizing;

/// namespace 前缀，用于强制隔离三类密钥。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyNamespace {
    /// 服务端链账户密钥（sr25519）。
    ChainAccount,
    /// 服务端参与方 did:web 密钥（ed25519）。
    ParticipantDid,
    /// 客户端 DID 密钥（ed25519）。
    ClientDid,
    /// 服务实例身份密钥（ed25519）。
    ServiceDid,
    /// 服务 anchor issuer 密钥（ed25519）。
    IssuerDid,
    /// chain-owner attestation signer 密钥（ed25519）。
    Attestation,
    /// Host 根秘密（HostSeed）的 namespace。该 namespace 只能通过 secret API 存取，
    /// 不是签名 key namespace。
    HostRoot,
    /// 地址 X25519 子钥（由同一地址的 Ed25519 key 域分离派生）。
    AddressKeyAgreement,
}

impl KeyNamespace {
    /// KeyId 前缀。
    pub fn prefix(self) -> &'static str {
        match self {
            Self::ChainAccount => "chain-account/",
            Self::ParticipantDid => "participant-did/",
            Self::ClientDid => "client-did/",
            Self::ServiceDid => "service-did/",
            Self::IssuerDid => "issuer-did/",
            Self::Attestation => "attestation/",
            Self::HostRoot => "host-root/",
            Self::AddressKeyAgreement => "address-key-agreement/",
        }
    }

    /// 物理子目录名（不含斜杠）。
    pub fn dir_name(self) -> &'static str {
        match self {
            Self::ChainAccount => "chain-account",
            Self::ParticipantDid => "participant-did",
            Self::ClientDid => "client-did",
            Self::ServiceDid => "service-did",
            Self::IssuerDid => "issuer-did",
            Self::Attestation => "attestation",
            Self::HostRoot => "host-root",
            Self::AddressKeyAgreement => "address-key-agreement",
        }
    }

    /// 从 KeyId 字符串解析 namespace。
    pub fn from_key_id(key_id: &str) -> Option<Self> {
        if key_id.starts_with(Self::ChainAccount.prefix()) {
            Some(Self::ChainAccount)
        } else if key_id.starts_with(Self::ParticipantDid.prefix()) {
            Some(Self::ParticipantDid)
        } else if key_id.starts_with(Self::ClientDid.prefix()) {
            Some(Self::ClientDid)
        } else if key_id.starts_with(Self::ServiceDid.prefix()) {
            Some(Self::ServiceDid)
        } else if key_id.starts_with(Self::IssuerDid.prefix()) {
            Some(Self::IssuerDid)
        } else if key_id.starts_with(Self::Attestation.prefix()) {
            Some(Self::Attestation)
        } else if key_id.starts_with(Self::AddressKeyAgreement.prefix()) {
            Some(Self::AddressKeyAgreement)
        } else if key_id.starts_with(Self::HostRoot.prefix()) {
            Some(Self::HostRoot)
        } else {
            None
        }
    }

    /// 文件中使用的单字节表示。
    pub fn as_u8(self) -> u8 {
        match self {
            Self::ChainAccount => 0x01,
            Self::ParticipantDid => 0x02,
            Self::ClientDid => 0x03,
            Self::ServiceDid => 0x04,
            Self::IssuerDid => 0x05,
            Self::Attestation => 0x06,
            Self::AddressKeyAgreement => 0x08,
            Self::HostRoot => 0x09,
        }
    }

    /// 从文件字节解析。
    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            0x01 => Some(Self::ChainAccount),
            0x02 => Some(Self::ParticipantDid),
            0x03 => Some(Self::ClientDid),
            0x04 => Some(Self::ServiceDid),
            0x05 => Some(Self::IssuerDid),
            0x06 => Some(Self::Attestation),
            0x08 => Some(Self::AddressKeyAgreement),
            0x09 => Some(Self::HostRoot),
            _ => None,
        }
    }

    /// 该 namespace 唯一允许的算法。
    pub fn allowed_algorithm(self) -> KeyAlgorithm {
        match self {
            Self::ChainAccount => KeyAlgorithm::Sr25519,
            Self::ParticipantDid
            | Self::ClientDid
            | Self::ServiceDid
            | Self::IssuerDid
            | Self::Attestation => KeyAlgorithm::Ed25519,
            Self::AddressKeyAgreement => KeyAlgorithm::X25519,
            // HostRoot is a secret namespace, not a signing namespace. The placeholder keeps
            // the infallible mapping; secret entry validation never calls this method.
            Self::HostRoot => KeyAlgorithm::Ed25519,
        }
    }

    /// Whether this namespace stores opaque secrets instead of signing keys.
    #[must_use]
    pub fn is_secret(self) -> bool {
        matches!(self, Self::HostRoot)
    }
}

/// 密钥算法。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyAlgorithm {
    /// Ed25519。
    Ed25519,
    /// sr25519。
    Sr25519,
    /// X25519（地址 key-agreement 子钥）。
    X25519,
}

impl KeyAlgorithm {
    /// 文件中使用的单字节表示。
    pub fn as_u8(self) -> u8 {
        match self {
            Self::Ed25519 => 0x01,
            Self::Sr25519 => 0x02,
            Self::X25519 => 0x03,
        }
    }

    /// 从文件字节解析。
    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            0x01 => Some(Self::Ed25519),
            0x02 => Some(Self::Sr25519),
            0x03 => Some(Self::X25519),
            _ => None,
        }
    }
}

/// 密钥标识。格式为 `"{namespace_prefix}{local_id}"`。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct KeyId(pub String);

impl KeyId {
    /// 构造带 namespace 前缀的 KeyId。
    pub fn new(namespace: KeyNamespace, local_id: &str) -> Self {
        Self(format!("{}{}", namespace.prefix(), local_id))
    }

    /// 解析 namespace。
    pub fn namespace(&self) -> Option<KeyNamespace> {
        KeyNamespace::from_key_id(&self.0)
    }

    /// 去掉 namespace 前缀后的局部 id。
    pub fn local_id(&self) -> Option<&str> {
        self.namespace()
            .map(|namespace| self.0.strip_prefix(namespace.prefix()).unwrap_or(""))
    }
}

/// 原始签名字节。编码方式由调用方决定。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature(pub Vec<u8>);

/// 从 KeyVault 中 key 派生出的对称秘密。
///
/// 故意不实现 `Clone` / `Debug` / `Serialize`，并在析构时清零。
pub struct DerivedSecret(Zeroizing<Vec<u8>>);

impl DerivedSecret {
    /// 构造派生秘密；长度由调用方的 derive 请求决定。
    pub(crate) fn new(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Construct a derived secret returned by an external [`KeyVault`] implementation.
    ///
    /// The bytes stay owned by this value, are never serializable, and are zeroized on drop.
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        Self::new(bytes)
    }

    /// 只读访问派生秘密字节。
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// 派生秘密长度。
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// 派生秘密是否为空（合法 derive 不会产生空结果）。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// 公钥枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublicKey {
    /// Ed25519 公钥。
    Ed25519([u8; 32]),
    /// sr25519 公钥。
    Sr25519([u8; 32]),
    /// X25519 公钥。
    X25519([u8; 32]),
}

/// Stable X25519 address key-agreement result from
/// [`KeyVault::ensure_address_key_agreement`].
///
/// Carries only the key's [`KeyId`] and public key; private key bytes never leave the KeyVault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressKeyAgreementKey {
    key_id: KeyId,
    public_key: [u8; 32],
}

impl AddressKeyAgreementKey {
    /// Constructs a validated address key-agreement result.
    ///
    /// `key_id` must live in [`KeyNamespace::AddressKeyAgreement`] and `public_key` must not be
    /// the all-zero X25519 public key. Platform KeyVault implementations that override
    /// [`KeyVault::ensure_address_key_agreement`] should build the result through this
    /// constructor.
    pub fn new(key_id: KeyId, public_key: [u8; 32]) -> Result<Self, KeyVaultError> {
        let namespace = key_id.namespace().ok_or_else(|| {
            KeyVaultError::InvalidKeyFormat(format!("missing namespace prefix: {}", key_id.0))
        })?;
        if namespace != KeyNamespace::AddressKeyAgreement {
            return Err(KeyVaultError::NamespaceViolation {
                key: key_id.0.clone(),
                actual: namespace,
                expected: KeyNamespace::AddressKeyAgreement,
            });
        }
        if public_key.iter().all(|byte| *byte == 0) {
            return Err(KeyVaultError::InvalidKeyFormat(
                "address key-agreement public key must not be all-zero".into(),
            ));
        }
        Ok(Self { key_id, public_key })
    }

    /// Stable KeyId in the `address-key-agreement/` namespace.
    #[must_use]
    pub fn key_id(&self) -> &KeyId {
        &self.key_id
    }

    /// 32-byte X25519 public key.
    #[must_use]
    pub fn public_key(&self) -> &[u8; 32] {
        &self.public_key
    }

    /// Consumes the value and returns the stable KeyId and public key.
    #[must_use]
    pub fn into_parts(self) -> (KeyId, [u8; 32]) {
        (self.key_id, self.public_key)
    }
}

/// 私钥对枚举。故意不实现 `Clone` / `Serialize` / `Debug`。
pub enum Keypair {
    /// Ed25519 私钥。
    Ed25519(SigningKey),
    /// sr25519 私钥。
    Sr25519(SecretKey),
    /// X25519 私钥。
    X25519(x25519_dalek::StaticSecret),
}

/// KeyVault 错误。
#[derive(Debug, thiserror::Error)]
pub enum KeyVaultError {
    /// 指定 key 不存在。
    #[error("Key not found: {0}")]
    KeyNotFound(String),
    /// 指定 key 已存在。
    #[error("Key already exists: {0}")]
    KeyAlreadyExists(String),
    /// 密码错误或无法解密。
    #[error("Invalid password")]
    InvalidPassword,
    /// 密钥库处于锁定状态。
    #[error("KeyVault locked")]
    Locked,
    /// 签名操作失败。
    #[error("Signing failed: {0}")]
    SigningFailed(String),
    /// 文件系统 I/O 错误。
    #[error("IO error: {0}")]
    IoError(String),
    /// 密钥格式非法。
    #[error("Invalid key format: {0}")]
    InvalidKeyFormat(String),
    /// 解密失败。
    #[error("Decryption failed")]
    DecryptionFailed,
    /// JSON 序列化错误。
    #[error("Serialization error: {0}")]
    SerializationError(String),
    /// 当前平台不支持。
    #[error("Operation not supported on this platform")]
    Unsupported,
    /// 密钥派生失败。
    #[error("Key derivation failed: {0}")]
    DerivationFailed(String),
    /// X25519 key agreement 失败（包含非贡献对端公钥）。
    #[error("Key agreement failed: {0}")]
    AgreementFailed(String),
    /// 用户拒绝签名（为未来设备安全区预留）。
    #[error("User rejected signing")]
    UserRejected,
    /// 跨 namespace 使用密钥。
    #[error("Namespace violation: key {key} is {actual:?}, expected {expected:?}")]
    NamespaceViolation {
        /// KeyId。
        key: String,
        /// 实际 namespace。
        actual: KeyNamespace,
        /// 期望 namespace。
        expected: KeyNamespace,
    },
    /// 算法不匹配。
    #[error("Algorithm mismatch: key {key} is {actual:?}, expected {expected:?}")]
    AlgorithmMismatch {
        /// KeyId。
        key: String,
        /// 实际算法。
        actual: KeyAlgorithm,
        /// 期望算法。
        expected: KeyAlgorithm,
    },
}

impl From<std::io::Error> for KeyVaultError {
    fn from(error: std::io::Error) -> Self {
        Self::IoError(error.to_string())
    }
}

impl From<serde_json::Error> for KeyVaultError {
    fn from(error: serde_json::Error) -> Self {
        Self::SerializationError(error.to_string())
    }
}

/// 私钥管理抽象。
#[async_trait]
pub trait KeyVault: Send + Sync {
    /// 生成密钥对；algorithm 必须符合 namespace 映射。
    async fn generate(
        &self,
        namespace: KeyNamespace,
        algorithm: KeyAlgorithm,
    ) -> Result<KeyId, KeyVaultError>;

    /// 加载密钥。
    async fn load(&self, key_id: &KeyId) -> Result<(), KeyVaultError>;

    /// 签名；实现会校验 KeyId 前缀与存储记录一致。
    async fn sign(&self, key_id: &KeyId, payload: &[u8]) -> Result<Signature, KeyVaultError>;

    /// 公钥。
    async fn public_key(&self, key_id: &KeyId) -> Result<PublicKey, KeyVaultError>;

    /// 列出密钥，可按 namespace 过滤。
    async fn list_keys(&self, namespace: Option<KeyNamespace>)
    -> Result<Vec<KeyId>, KeyVaultError>;

    /// 删除密钥。
    async fn delete(&self, key_id: &KeyId) -> Result<(), KeyVaultError>;

    /// 带 namespace + algorithm 预期校验的签名入口。
    async fn sign_checked(
        &self,
        key_id: &KeyId,
        payload: &[u8],
        expected_namespace: KeyNamespace,
        expected_algorithm: KeyAlgorithm,
    ) -> Result<Signature, KeyVaultError>;

    /// 从指定 key 派生一个 domain-separated 对称秘密。
    ///
    /// 当前实现仅支持 `ServiceDid` / Ed25519。派生材料不离开 KeyVault；
    /// 返回的 [`DerivedSecret`] 只允许调用方按字节使用，不可序列化/打印。
    ///
    /// 默认实现返回 `Unsupported`，以便未实现派生能力的嵌入后端保持兼容；
    /// 需要派生能力的 FileKeystore/MemoryKeystore 必须显式实现。
    async fn derive_key(
        &self,
        key_id: &KeyId,
        expected_namespace: KeyNamespace,
        context: &[u8],
        length: usize,
    ) -> Result<DerivedSecret, KeyVaultError> {
        let _ = (key_id, expected_namespace, context, length);
        Err(KeyVaultError::Unsupported)
    }

    /// 从地址 Ed25519 key 派生并保存 X25519 key-agreement 子钥。
    ///
    /// 只接受 `client-did/` 下的 Ed25519 地址 key。子钥在 KeyVault 内部用
    /// HKDF-SHA-256（`info = "did-ddk/address-key-agreement/v1"`）从 Ed25519 seed 派生，
    /// 存放在 `address-key-agreement/` namespace；Ed25519 seed 不离开 KeyVault。
    /// 同一地址 key 重复派生是幂等的，返回同一个 [`KeyId`]。
    ///
    /// 包内 FileKeystore/MemoryKeystore 使用此 seed 派生路径。不能访问 Ed25519 seed 的平台
    /// KeyVault（例如 Android Keystore）应覆盖 [`KeyVault::ensure_address_key_agreement`]
    /// 提供平台不可导出 X25519 key，而不是伪造 seed 派生。
    ///
    /// 默认实现返回 `Unsupported`。
    async fn derive_x25519(&self, address_key_id: &KeyId) -> Result<KeyId, KeyVaultError> {
        let _ = address_key_id;
        Err(KeyVaultError::Unsupported)
    }

    /// Ensure and return the stable X25519 address key-agreement key for an address Ed25519 key.
    ///
    /// Returns the stable [`KeyId`] (in [`KeyNamespace::AddressKeyAgreement`]) and the X25519
    /// public key; no private key material is returned. Repeated calls for the same
    /// `address_key_id` must return the same KeyId and public key until the agreement key is
    /// deleted. The returned KeyId is used with [`KeyVault::x25519_agree`].
    ///
    /// The default implementation preserves the bundled FileKeystore/MemoryKeystore behavior:
    /// it calls [`KeyVault::derive_x25519`] and reads the child public key through
    /// [`KeyVault::public_key`]. An embedded platform KeyVault that cannot derive from a
    /// non-exportable Ed25519 seed (for example Android Keystore, where the platform supplies a
    /// non-exportable X25519 key) overrides this method to create/load such a key associated
    /// with `address_key_id`. It must not export the private key and must implement
    /// [`KeyVault::x25519_agree`] for the returned KeyId.
    async fn ensure_address_key_agreement(
        &self,
        address_key_id: &KeyId,
    ) -> Result<AddressKeyAgreementKey, KeyVaultError> {
        let key_id = self.derive_x25519(address_key_id).await?;
        let public_key = match self.public_key(&key_id).await? {
            PublicKey::X25519(public_key) => public_key,
            PublicKey::Ed25519(_) => {
                return Err(KeyVaultError::AlgorithmMismatch {
                    key: key_id.0.clone(),
                    actual: KeyAlgorithm::Ed25519,
                    expected: KeyAlgorithm::X25519,
                });
            }
            PublicKey::Sr25519(_) => {
                return Err(KeyVaultError::AlgorithmMismatch {
                    key: key_id.0.clone(),
                    actual: KeyAlgorithm::Sr25519,
                    expected: KeyAlgorithm::X25519,
                });
            }
        };
        AddressKeyAgreementKey::new(key_id, public_key)
    }

    /// 用本地 X25519 key-agreement key 与对端公钥做 X25519，返回 32 字节共享秘密。
    ///
    /// 只接受 `address-key-agreement/` 下的 X25519 key。共享秘密非贡献（对端为低阶/全零）
    /// 时 fail closed。返回值不可序列化/打印，并在析构时清零。
    ///
    /// 默认实现返回 `Unsupported`。
    async fn x25519_agree(
        &self,
        key_id: &KeyId,
        peer_public_key: &[u8; 32],
    ) -> Result<DerivedSecret, KeyVaultError> {
        let _ = (key_id, peer_public_key);
        Err(KeyVaultError::Unsupported)
    }

    /// Store an opaque secret item in a secret namespace (currently [`KeyNamespace::HostRoot`]).
    ///
    /// Implementations must persist only ciphertext, must reject a non-secret namespace and must
    /// not overwrite an existing item. The default implementation returns `Unsupported` so
    /// embedded KeyVault implementations opt in explicitly.
    async fn store_secret(&self, key_id: &KeyId, secret: &[u8]) -> Result<(), KeyVaultError> {
        let _ = (key_id, secret);
        Err(KeyVaultError::Unsupported)
    }

    /// Load an opaque secret item. Missing items return [`KeyVaultError::KeyNotFound`].
    ///
    /// The returned bytes are zeroized on drop.
    async fn load_secret(&self, key_id: &KeyId) -> Result<Zeroizing<Vec<u8>>, KeyVaultError> {
        let _ = key_id;
        Err(KeyVaultError::Unsupported)
    }

    /// Delete an opaque secret item if it exists.
    async fn delete_secret(&self, key_id: &KeyId) -> Result<(), KeyVaultError> {
        let _ = key_id;
        Err(KeyVaultError::Unsupported)
    }
}
