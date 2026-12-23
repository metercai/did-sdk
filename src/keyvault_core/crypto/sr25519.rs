//! sr25519（schnorrkel）验签。
//!
//! 签名上下文固定为 `b"substrate"`，与 Substrate 生态一致。

use schnorrkel::{ExpansionMode, MiniSecretKey, PublicKey, Signature, signing_context};

/// 验证 sr25519 签名。任何解析失败都返回 `false`，不 panic。
pub fn verify(pubkey: &[u8; 32], msg: &[u8], sig: &[u8]) -> bool {
    let Ok(public_key) = PublicKey::from_bytes(pubkey) else {
        return false;
    };
    let Ok(signature) = Signature::from_bytes(sig) else {
        return false;
    };
    let context = signing_context(b"substrate");
    public_key.verify(context.bytes(msg), &signature).is_ok()
}

/// 用固定 32 字节种子做确定性 Sr25519 签名（仅用于 golden vector 与测试）。
///
/// 签名上下文与 KeyVault 的链账户签名一致，固定为 `b"substrate"`。
#[allow(clippy::expect_used)]
pub fn sign_with_seed(seed: &[u8; 32], msg: &[u8]) -> Vec<u8> {
    let mini = MiniSecretKey::from_bytes(seed).expect("32-byte sr25519 seed");
    let secret = mini.expand(ExpansionMode::Ed25519);
    let public = secret.to_public();
    secret
        .sign_simple(b"substrate", msg, &public)
        .to_bytes()
        .to_vec()
}
