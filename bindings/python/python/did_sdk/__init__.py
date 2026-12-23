"""did-sdk Python 绑定。

与 Rust 核心共享同一套签名对象、配置解析与错误映射。
"""

from ._did_sdk import (
    ConfirmationUnavailableError,
    DecryptionFailedError,
    DidSdk,
    DidSdkError,
    DisclosureAmbiguousError,
    DisclosureDuplicateError,
    DisclosureHashMismatchError,
    DisclosureMissingError,
    HostRuntime,
    InvalidArgumentError,
    InvalidKeyFormatError,
    InvalidPasswordError,
    KeystoreLockedError,
    NotFoundError,
    SdAlgUnsupportedError,
    TrustAnchorStore,
    UserRejectedError,
    __version__,
)

__all__ = [
    "ConfirmationUnavailableError",
    "DecryptionFailedError",
    "DidSdk",
    "DidSdkError",
    "DisclosureAmbiguousError",
    "DisclosureDuplicateError",
    "DisclosureHashMismatchError",
    "DisclosureMissingError",
    "HostRuntime",
    "InvalidArgumentError",
    "InvalidKeyFormatError",
    "InvalidPasswordError",
    "KeystoreLockedError",
    "NotFoundError",
    "SdAlgUnsupportedError",
    "TrustAnchorStore",
    "UserRejectedError",
    "__version__",
]
