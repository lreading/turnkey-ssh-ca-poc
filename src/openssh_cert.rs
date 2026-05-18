use crate::openssh_wire::{
    name_list_blob, options_blob, split_first_string, write_string, write_string_str, write_u32,
    write_u64,
};
use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use p256::ecdsa::VerifyingKey;
use rand::RngCore;
use rand::rngs::OsRng;
use ssh_key::PublicKey;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

const CERT_SUFFIX: &str = "-cert-v01@openssh.com";
const CERT_TYPE_USER: u32 = 1;
const ECDSA_SHA2_NISTP256: &str = "ecdsa-sha2-nistp256";
const NISTP256: &str = "nistp256";

#[derive(Clone, Debug)]
pub struct SubjectPublicKey {
    pub algorithm: String,
    pub key_data: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct OpenSshUserCert {
    pub cert_key_type: String,
    pub tbs: Vec<u8>,
    pub blob: Vec<u8>,
    pub openssh_line: String,
}

#[derive(Clone, Debug)]
pub struct UserCertTemplate {
    pub user_public_key: SubjectPublicKey,
    pub ca_public_key: Vec<u8>,
    pub serial: u64,
    pub key_id: String,
    pub principals: Vec<String>,
    pub valid_after: u64,
    pub valid_before: u64,
    pub critical_options: BTreeMap<String, String>,
    pub extensions: BTreeMap<String, String>,
    pub comment: String,
}

impl UserCertTemplate {
    pub fn new(
        user_public_key: SubjectPublicKey,
        ca_public_key: Vec<u8>,
        principal: String,
        valid_after: u64,
        valid_before: u64,
    ) -> Self {
        Self {
            user_public_key,
            ca_public_key,
            serial: rand::random(),
            key_id: "turnkey-ssh-ca-poc".to_string(),
            principals: vec![principal],
            valid_after,
            valid_before,
            critical_options: BTreeMap::new(),
            extensions: BTreeMap::new(),
            comment: "turnkey-ssh-ca-poc".to_string(),
        }
    }

    pub fn bytes_to_be_signed(&self) -> Result<Vec<u8>> {
        if self.principals.is_empty() {
            bail!("at least one principal is required for this POC");
        }

        let cert_key_type = cert_key_type(&self.user_public_key.algorithm)?;
        let mut nonce = [0u8; 32];
        OsRng.fill_bytes(&mut nonce);

        let mut out = Vec::new();
        write_string_str(&mut out, &cert_key_type)?;
        write_string(&mut out, &nonce)?;
        out.extend_from_slice(&self.user_public_key.key_data);
        write_u64(&mut out, self.serial);
        write_u32(&mut out, CERT_TYPE_USER);
        write_string_str(&mut out, &self.key_id)?;
        write_string(&mut out, &name_list_blob(&self.principals)?)?;
        write_u64(&mut out, self.valid_after);
        write_u64(&mut out, self.valid_before);
        write_string(&mut out, &options_blob(&self.critical_options)?)?;
        write_string(&mut out, &options_blob(&self.extensions)?)?;
        write_string(&mut out, &[])?;
        write_string(&mut out, &self.ca_public_key)?;
        Ok(out)
    }

    pub fn assemble(&self, tbs: Vec<u8>, signature: Vec<u8>) -> Result<OpenSshUserCert> {
        let cert_key_type = cert_key_type(&self.user_public_key.algorithm)?;
        let mut blob = tbs.clone();
        write_string(&mut blob, &signature)?;
        let openssh_line = format!(
            "{} {} {}\n",
            cert_key_type,
            STANDARD.encode(&blob),
            self.comment
        );
        Ok(OpenSshUserCert {
            cert_key_type,
            tbs,
            blob,
            openssh_line,
        })
    }
}

pub fn read_subject_public_key(path: &Path) -> Result<SubjectPublicKey> {
    let text = fs::read_to_string(path)
        .with_context(|| format!("failed to read user public key {}", path.display()))?;
    let key = PublicKey::from_openssh(&text).context("failed to parse OpenSSH user public key")?;
    let bytes = key.to_bytes()?;
    let (algorithm, key_data) = split_first_string(&bytes)?;
    if algorithm.contains(CERT_SUFFIX) {
        bail!("user-public-key must be a plain SSH public key, not a certificate");
    }

    Ok(SubjectPublicKey {
        algorithm: algorithm.to_string(),
        key_data: key_data.to_vec(),
    })
}

pub fn ca_public_key_from_p256_hex(hex_value: &str) -> Result<Vec<u8>> {
    let point = normalized_uncompressed_p256_point(hex_value)?;
    let mut out = Vec::new();
    write_string_str(&mut out, ECDSA_SHA2_NISTP256)?;
    write_string_str(&mut out, NISTP256)?;
    write_string(&mut out, &point)?;
    Ok(out)
}

pub fn ca_public_key_openssh_line(hex_value: &str, comment: &str) -> Result<String> {
    let key_blob = ca_public_key_from_p256_hex(hex_value)?;
    Ok(format!(
        "{} {} {}\n",
        ECDSA_SHA2_NISTP256,
        STANDARD.encode(key_blob),
        comment
    ))
}

pub fn write_cert(path: &Path, cert: &OpenSshUserCert) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, cert.openssh_line.as_bytes())
        .with_context(|| format!("failed to write certificate {}", path.display()))
}

fn cert_key_type(public_key_algorithm: &str) -> Result<String> {
    if public_key_algorithm.is_empty() {
        bail!("empty user public key algorithm");
    }
    Ok(format!("{public_key_algorithm}{CERT_SUFFIX}"))
}

fn normalized_uncompressed_p256_point(hex_value: &str) -> Result<Vec<u8>> {
    let hex_value = hex_value.trim();
    let hex_value = hex_value.strip_prefix("0x").unwrap_or(hex_value);
    let mut bytes = hex::decode(hex_value).context("TURNKEY_CA_PUBLIC_KEY_HEX is not hex")?;
    if bytes.len() == 64 {
        let mut uncompressed = Vec::with_capacity(65);
        uncompressed.push(0x04);
        uncompressed.extend(bytes);
        bytes = uncompressed;
    }

    let key = VerifyingKey::from_sec1_bytes(&bytes)
        .context("TURNKEY_CA_PUBLIC_KEY_HEX is not a valid P-256 SEC1 public key")?;
    Ok(key.to_sec1_point(false).as_bytes().to_vec())
}
