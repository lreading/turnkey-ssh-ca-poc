use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature as P256Signature, SigningKey};
use std::fs;
use std::process::Command;
use turnkey_ssh_ca_poc::openssh_cert::{
    UserCertTemplate, ca_public_key_from_p256_hex, read_subject_public_key,
};
use turnkey_ssh_ca_poc::signature::encode_ecdsa_p256_signature;

#[test]
fn assembles_parseable_ecdsa_ca_certificate() {
    let tmp = tempfile::tempdir().unwrap();
    let user_key = tmp.path().join("user_key");
    let output = Command::new("ssh-keygen")
        .arg("-t")
        .arg("ed25519")
        .arg("-N")
        .arg("")
        .arg("-f")
        .arg(&user_key)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let ca_signing_key = SigningKey::from_slice(&[7u8; 32]).unwrap();
    let ca_public_hex = hex::encode(
        ca_signing_key
            .verifying_key()
            .to_sec1_point(false)
            .as_bytes(),
    );

    let subject = read_subject_public_key(&user_key.with_extension("pub")).unwrap();
    let ca_public_key = ca_public_key_from_p256_hex(&ca_public_hex).unwrap();
    let mut template = UserCertTemplate::new(
        subject,
        ca_public_key,
        "leo".to_string(),
        1_700_000_000,
        4_100_000_000,
    );
    template.key_id = "test-cert".to_string();

    let tbs = template.bytes_to_be_signed().unwrap();
    let p256_sig: P256Signature = ca_signing_key.sign(&tbs);
    let parts = turnkey_ssh_ca_poc::signature::EcdsaSignatureParts {
        r: p256_sig.r().to_bytes().to_vec(),
        s: p256_sig.s().to_bytes().to_vec(),
    };
    let signature = encode_ecdsa_p256_signature(&parts).unwrap();
    let cert = template.assemble(tbs, signature).unwrap();

    let cert_path = tmp.path().join("user_key-cert.pub");
    fs::write(&cert_path, cert.openssh_line).unwrap();

    let parsed = ssh_key::Certificate::read_file(&cert_path).unwrap();
    let ca_fingerprint = parsed.signature_key().fingerprint(Default::default());
    parsed
        .validate_at(1_800_000_000, [&ca_fingerprint])
        .expect("certificate should verify");
    assert_eq!(parsed.key_id(), "test-cert");
    assert_eq!(parsed.valid_principals(), ["leo"]);
}
