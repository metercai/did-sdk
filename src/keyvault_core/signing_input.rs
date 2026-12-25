//! 签名对象构造：纯函数，不涉及存储。
//!
//! 三语言共享 `tests/vectors/signing_vectors.json` 作为唯一事实源；
//! 行序、分隔符与是否带尾随换行都必须逐字节一致。

/// 构造 `IssuedVc-v1` 的待签名字节。
///
/// 格式：
/// ```text
/// IssuedVc-v1
/// {issuer_did}
/// {subject_did}
/// {vc_type}
/// {vc_hash}
/// ```
pub fn issued_vc_v1(issuer_did: &str, subject_did: &str, vc_type: &str, vc_hash: &str) -> Vec<u8> {
    format!("IssuedVc-v1\n{issuer_did}\n{subject_did}\n{vc_type}\n{vc_hash}").into_bytes()
}

/// 构造 `GatewayAccess-v1` 的待签名字节。
///
/// 格式：
/// ```text
/// GatewayAccess-v1
/// {did}
/// {agent_email}
/// {challenge}
/// ```
pub fn gateway_access_v1(did: &str, agent_email: &str, challenge: &str) -> Vec<u8> {
    format!("GatewayAccess-v1\n{did}\n{agent_email}\n{challenge}").into_bytes()
}

/// 构造 `VP-v1` 的待签名字节（规格未定义，评审决策 D-06 新增）。
///
/// 格式：
/// ```text
/// VP-v1
/// {holder}
/// {challenge}
/// {domain}
/// {vc_hash_1}
/// ...
/// {vc_hash_n}
/// ```
/// `vc_hashes` 为空时保留前三行；每个 hash 单独一行，末尾不带换行。
pub fn vp_v1(holder: &str, challenge: &str, domain: &str, vc_hashes: &[String]) -> Vec<u8> {
    let mut out = format!("VP-v1\n{holder}\n{challenge}\n{domain}");
    for hash in vc_hashes {
        out.push('\n');
        out.push_str(hash);
    }
    out.into_bytes()
}

/// 选择性披露 VP 的签名对象（selective disclosure 扩展）。
///
/// 格式：
/// ```text
/// VP-SD-v1
/// {holder}
/// {challenge}
/// {domain}
/// {disclosures_hash}
/// {vc_hash_1}
/// {vc_hash_2}
/// ...
/// ```
///
/// `vc_hash` 是完整 VC JSON 的 BLAKE2b-256（小写 hex）；`disclosures_hash` 是
/// Disclosures 数组 canonical JSON 的 SHA-256（小写 hex）。
pub fn vp_sd_v1(
    holder: &str,
    challenge: &str,
    domain: &str,
    disclosures_hash: &str,
    vc_hashes: &[String],
) -> Vec<u8> {
    let mut out = format!("VP-SD-v1\n{holder}\n{challenge}\n{domain}\n{disclosures_hash}");
    for hash in vc_hashes {
        out.push('\n');
        out.push_str(hash);
    }
    out.into_bytes()
}

/// 参与方注册绑定声明（服务端 ChainOwner 治理）。
///
/// 格式（POC 约定；字段顺序与 `ParticipantRecord` 一致）：
/// ```text
/// ParticipantRegistration-v1
/// {participant_id}
/// {controller_did}
/// {operator}
/// {chain_role}
/// {business_types joined by ","}
/// {authorized_domains joined by ","}
/// ```
pub fn participant_registration_v1(
    participant_id: u32,
    controller_did: &str,
    operator: &str,
    chain_role: &str,
    business_types: &[String],
    authorized_domains: &[String],
) -> Vec<u8> {
    format!(
        "ParticipantRegistration-v1\n{participant_id}\n{controller_did}\n{operator}\n{chain_role}\n{}\n{}",
        business_types.join(","),
        authorized_domains.join(",")
    )
    .into_bytes()
}

/// operator 轮换声明。
///
/// 格式：
/// ```text
/// OperatorRotation-v1
/// {participant_id}
/// {new_operator}
/// {timestamp}
/// ```
pub fn operator_rotation_v1(participant_id: u32, new_operator: &str, timestamp: u64) -> Vec<u8> {
    format!("OperatorRotation-v1\n{participant_id}\n{new_operator}\n{timestamp}").into_bytes()
}

/// controller_did 轮换声明。
///
/// 格式：
/// ```text
/// ControllerDidRotation-v1
/// {participant_id}
/// {new_controller_did}
/// {timestamp}
/// ```
pub fn controller_did_rotation_v1(
    participant_id: u32,
    new_controller_did: &str,
    timestamp: u64,
) -> Vec<u8> {
    format!("ControllerDidRotation-v1\n{participant_id}\n{new_controller_did}\n{timestamp}")
        .into_bytes()
}

/// 委托锚定授权声明（路径三，用户 A 签）。
///
/// 格式：
/// ```text
/// DelegationAuthorization-v1
/// {vc_hash}
/// {delegate_did}
/// {delegate_operator}
/// {timestamp}
/// ```
pub fn delegation_authorization_v1(
    vc_hash: &str,
    delegate_did: &str,
    delegate_operator: &str,
    timestamp: u64,
) -> Vec<u8> {
    format!(
        "DelegationAuthorization-v1\n{vc_hash}\n{delegate_did}\n{delegate_operator}\n{timestamp}"
    )
    .into_bytes()
}

/// 构造 `HostKeyBinding-v1` 的待签名字节。
///
/// 这是 HostKeyBinding issuer proof 与 rotation proof 共用的签名对象；两个 proof 分别
/// 由当前 HostDID 和上一代 HostDID 对同一组 HostKeyBinding 字段签名。可选字段使用 `-`
/// 作为空值标记，调用方必须保证实际字段值不会与 `-` 相同。
///
/// 格式：
/// ```text
/// HostKeyBinding-v1
/// {profile}
/// {host_id}
/// {host_did}
/// {generation}
/// {previous_binding_id | -}
/// {previous_host_did | -}
/// {issued_at}
/// {valid_from | -}
/// {valid_until | -}
/// {key_nonce}
/// {host_root_scheme}
/// {host_fingerprint_provider}
/// ```
#[allow(clippy::too_many_arguments)]
pub fn host_key_binding_v1(
    profile: &str,
    host_id: &str,
    host_did: &str,
    generation: u64,
    previous_binding_id: Option<&str>,
    previous_host_did: Option<&str>,
    issued_at: u64,
    valid_from: Option<u64>,
    valid_until: Option<u64>,
    key_nonce: &str,
    host_root_scheme: u32,
    host_fingerprint_provider: &str,
) -> Vec<u8> {
    let valid_from = valid_from
        .map(|value| value.to_string())
        .unwrap_or_else(|| "-".to_string());
    let valid_until = valid_until
        .map(|value| value.to_string())
        .unwrap_or_else(|| "-".to_string());
    format!(
        "HostKeyBinding-v1\n{profile}\n{host_id}\n{host_did}\n{generation}\n{}\n{}\n{issued_at}\n{valid_from}\n{valid_until}\n{key_nonce}\n{host_root_scheme}\n{host_fingerprint_provider}",
        previous_binding_id.unwrap_or("-"),
        previous_host_did.unwrap_or("-"),
    )
    .into_bytes()
}

/// 构造 `HostExecutionProof-v1` 的待签名字节。
///
/// Host 证明绑定用途、被证明 payload 的 BLAKE2b 摘要、当前 HostID/HostDID、
/// HostKeyBinding hash/generation 和新鲜 nonce。时间戳/nonce 的新鲜度检查由调用方
/// 或 profile 策略负责；nonce 不参与防重放的自动判断。
///
/// 格式：
/// ```text
/// HostExecutionProof-v1
/// {profile}
/// {purpose}
/// {payload_hash}
/// {host_id}
/// {host_did}
/// {host_key_binding_hash}
/// {generation}
/// {issued_at}
/// {nonce}
/// ```
#[allow(clippy::too_many_arguments)]
pub fn host_execution_proof_v1(
    profile: &str,
    purpose: &str,
    payload_hash: &str,
    host_id: &str,
    host_did: &str,
    host_key_binding_hash: &str,
    generation: u64,
    issued_at: u64,
    nonce: &str,
) -> Vec<u8> {
    format!(
        "HostExecutionProof-v1\n{profile}\n{purpose}\n{payload_hash}\n{host_id}\n{host_did}\n{host_key_binding_hash}\n{generation}\n{issued_at}\n{nonce}"
    )
    .into_bytes()
}

/// v8 HostKeyBinding bytes (single fixed HostKey, HostID = did:key).
pub fn host_key_binding_v2(
    profile: &str,
    host_id: &str,
    issued_at: u64,
    valid_from: Option<u64>,
    valid_until: Option<u64>,
    host_root_scheme: u32,
    host_fingerprint_provider: &str,
) -> Vec<u8> {
    let valid_from = valid_from.map(|v| v.to_string()).unwrap_or_else(|| "-".into());
    let valid_until = valid_until.map(|v| v.to_string()).unwrap_or_else(|| "-".into());
    format!(
        "HostKeyBinding-v2\n{profile}\n{host_id}\n{issued_at}\n{valid_from}\n{valid_until}\n{host_root_scheme}\n{host_fingerprint_provider}"
    )
    .into_bytes()
}

/// v8 HostExecutionProof bytes: HostID is the verification key, no separate host_did/generation.
#[allow(clippy::too_many_arguments)]
pub fn host_execution_proof_v2(
    profile: &str,
    purpose: &str,
    payload_hash: &str,
    host_id: &str,
    host_key_binding_hash: &str,
    issued_at: u64,
    nonce: &str,
) -> Vec<u8> {
    format!(
        "HostExecutionProof-v2\n{profile}\n{purpose}\n{payload_hash}\n{host_id}\n{host_key_binding_hash}\n{issued_at}\n{nonce}"
    )
    .into_bytes()
}

/// v8 Host trust-roots document bytes: signed by HostID, no separate host_did/generation.
pub fn host_trust_roots_v2(host_id: &str, root_dids: &[String]) -> Vec<u8> {
    let mut out = format!("HostTrustRoots-v2\n{host_id}");
    for root_did in root_dids {
        out.push('\n');
        out.push_str(root_did);
    }
    out.into_bytes()
}

/// 构造 chain-owner currentness 状态的待签名字节。
///
/// 这是独立的 currentness G8 proof 域，不能使用普通 AnchorAttestation 的签名域。
/// `status_json` 必须是 chain-owner 要证明的精确 UTF-8 JSON 文本。
pub fn host_identity_status_v1(nonce: &str, attested_at: u64, status_json: &str) -> Vec<u8> {
    format!("HostIdentityStatus-v1\n{nonce}\n{attested_at}\n{status_json}").into_bytes()
}

/// 构造 Host trust-roots document 的待签名字节。
///
/// 这是 HostDID 签名的 `host-trust-roots` 文档域。`root_dids` 必须按字典序排列
/// （`AnchorProofRoots` 的集合迭代顺序），末尾不带换行。
///
/// 格式：
/// ```text
/// HostTrustRoots-v1
/// {host_id}
/// {host_did}
/// {generation}
/// {root_did_1}
/// ...
/// {root_did_n}
/// ```
pub fn host_trust_roots_v1(
    host_id: &str,
    host_did: &str,
    generation: u64,
    root_dids: &[String],
) -> Vec<u8> {
    let mut out = format!("HostTrustRoots-v1\n{host_id}\n{host_did}\n{generation}");
    for root_did in root_dids {
        out.push('\n');
        out.push_str(root_did);
    }
    out.into_bytes()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn governance_inputs_have_stable_layout() {
        let registration = participant_registration_v1(
            7,
            "did:web:issuer.example.com",
            "5GrwvaEF5zXb26Fz9rcQpDWSZ",
            "Issuer",
            &["EmailGateway".into(), "Warrant".into()],
            &["example.com".into()],
        );
        assert_eq!(
            String::from_utf8(registration).unwrap(),
            "ParticipantRegistration-v1\n7\ndid:web:issuer.example.com\n5GrwvaEF5zXb26Fz9rcQpDWSZ\nIssuer\nEmailGateway,Warrant\nexample.com"
        );
        assert_eq!(
            String::from_utf8(operator_rotation_v1(7, "5New", 9)).unwrap(),
            "OperatorRotation-v1\n7\n5New\n9"
        );
        assert_eq!(
            String::from_utf8(controller_did_rotation_v1(7, "did:web:new", 9)).unwrap(),
            "ControllerDidRotation-v1\n7\ndid:web:new\n9"
        );
        assert_eq!(
            String::from_utf8(delegation_authorization_v1("h", "did:key:z", "op", 9)).unwrap(),
            "DelegationAuthorization-v1\nh\ndid:key:z\nop\n9"
        );
    }

    #[test]
    fn vp_sd_layout() {
        let bytes = vp_sd_v1("d", "c", "x", "dh", &["h1".into(), "h2".into()]);
        assert_eq!(
            String::from_utf8(bytes).unwrap(),
            "VP-SD-v1\nd\nc\nx\ndh\nh1\nh2"
        );
    }

    #[test]
    fn vp_hashes_are_one_per_line() {
        let bytes = vp_v1("d", "c", "x", &["h1".into(), "h2".into()]);
        assert_eq!(String::from_utf8(bytes).unwrap(), "VP-v1\nd\nc\nx\nh1\nh2");
    }

    #[test]
    fn host_key_binding_layout() {
        let bytes = host_key_binding_v1(
            "host.key-binding/v2",
            "host_abc",
            "did:key:zExample",
            2,
            Some("blake2b:prev"),
            Some("did:key:zPrev"),
            10,
            Some(10),
            None,
            "001122",
            1,
            "test.provider",
        );
        assert_eq!(
            String::from_utf8(bytes).unwrap(),
            "HostKeyBinding-v1\nhost.key-binding/v2\nhost_abc\ndid:key:zExample\n2\nblake2b:prev\ndid:key:zPrev\n10\n10\n-\n001122\n1\ntest.provider"
        );
    }

    #[test]
    fn host_execution_proof_layout() {
        let bytes = host_execution_proof_v1(
            "host.execution-proof/v2",
            "credential.issue",
            "blake2b:abc",
            "host_abc",
            "did:key:zExample",
            "blake2b:binding",
            2,
            100,
            "001122",
        );
        assert_eq!(
            String::from_utf8(bytes).unwrap(),
            "HostExecutionProof-v1\nhost.execution-proof/v2\ncredential.issue\nblake2b:abc\nhost_abc\ndid:key:zExample\nblake2b:binding\n2\n100\n001122"
        );
    }

    #[test]
    fn host_identity_status_layout() {
        let bytes = host_identity_status_v1("nonce-1", 100, "{\"host_id\":\"host_a\"}");
        assert_eq!(
            String::from_utf8(bytes).unwrap(),
            "HostIdentityStatus-v1\nnonce-1\n100\n{\"host_id\":\"host_a\"}"
        );
    }

    #[test]
    fn host_trust_roots_layout() {
        let bytes = host_trust_roots_v1(
            "host_abc",
            "did:key:zHost",
            2,
            &["did:key:zRootA".into(), "did:key:zRootB".into()],
        );
        assert_eq!(
            String::from_utf8(bytes).unwrap(),
            "HostTrustRoots-v1\nhost_abc\ndid:key:zHost\n2\ndid:key:zRootA\ndid:key:zRootB"
        );
    }
}
