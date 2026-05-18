use anyhow::{Context, Result, anyhow, bail};
use std::env;
use turnkey_client::generated::immutable::common::v1::{HashFunction, PayloadEncoding};

#[derive(Clone, Debug)]
pub struct Config {
    pub base_url: String,
    pub organization_id: String,
    pub api_public_key: Option<String>,
    pub api_private_key: String,
    pub ca_private_key_id: String,
    pub ca_public_key_hex: String,
    pub payload_encoding: PayloadEncoding,
    pub hash_function: HashFunction,
}

impl Config {
    pub fn load() -> Result<Self> {
        let _ = dotenvy::dotenv();

        let api_private_key = required_env("TURNKEY_API_PRIVATE_KEY")?;
        if api_private_key.contains(':') {
            bail!(
                "TURNKEY_API_PRIVATE_KEY must be bare hex; strip any trailing curve suffix such as :p256"
            );
        }

        Ok(Self {
            base_url: required_env("TURNKEY_BASE_URL")?,
            organization_id: required_env("TURNKEY_ORGANIZATION_ID")?,
            api_public_key: optional_env("TURNKEY_API_PUBLIC_KEY"),
            api_private_key,
            ca_private_key_id: required_env("TURNKEY_CA_PRIVATE_KEY_ID")?,
            ca_public_key_hex: required_env("TURNKEY_CA_PUBLIC_KEY_HEX")?,
            payload_encoding: parse_payload_encoding(&required_env("TURNKEY_PAYLOAD_ENCODING")?)?,
            hash_function: parse_hash_function(&required_env("TURNKEY_HASH_FUNCTION")?)?,
        })
    }

    pub fn validate_default_p256_path(&self) -> Result<()> {
        if self.payload_encoding != PayloadEncoding::Hexadecimal {
            bail!(
                "default P-256 path requires TURNKEY_PAYLOAD_ENCODING=PAYLOAD_ENCODING_HEXADECIMAL"
            );
        }

        if self.hash_function != HashFunction::Sha256 {
            bail!("default P-256 path requires TURNKEY_HASH_FUNCTION=HASH_FUNCTION_SHA256");
        }

        Ok(())
    }
}

fn required_env(name: &str) -> Result<String> {
    let value = env::var(name).with_context(|| format!("{name} is required"))?;
    let value = value.trim().to_string();
    if value.is_empty() || (value.starts_with('<') && value.ends_with('>')) {
        return Err(anyhow!("{name} is empty or still contains a placeholder"));
    }
    Ok(value)
}

fn optional_env(name: &str) -> Option<String> {
    env::var(name)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty() && !(v.starts_with('<') && v.ends_with('>')))
}

fn parse_payload_encoding(value: &str) -> Result<PayloadEncoding> {
    PayloadEncoding::from_str_name(value)
        .ok_or_else(|| anyhow!("unsupported TURNKEY_PAYLOAD_ENCODING={value}"))
}

fn parse_hash_function(value: &str) -> Result<HashFunction> {
    HashFunction::from_str_name(value)
        .ok_or_else(|| anyhow!("unsupported TURNKEY_HASH_FUNCTION={value}"))
}
