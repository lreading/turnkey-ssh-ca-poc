use crate::openssh_wire::{mpint_positive, write_string, write_string_str};
use anyhow::{Context, Result, bail};

pub const ECDSA_SHA2_NISTP256: &str = "ecdsa-sha2-nistp256";

#[derive(Clone, Debug)]
pub struct EcdsaSignatureParts {
    pub r: Vec<u8>,
    pub s: Vec<u8>,
}

impl EcdsaSignatureParts {
    pub fn from_turnkey(r: &str, s: &str) -> Result<Self> {
        Ok(Self {
            r: decode_component(r).context("invalid Turnkey r component")?,
            s: decode_component(s).context("invalid Turnkey s component")?,
        })
    }
}

pub fn encode_ecdsa_p256_signature(parts: &EcdsaSignatureParts) -> Result<Vec<u8>> {
    let mut ecdsa_blob = Vec::new();
    ecdsa_blob.extend(mpint_positive(&parts.r)?);
    ecdsa_blob.extend(mpint_positive(&parts.s)?);

    let mut signature = Vec::new();
    write_string_str(&mut signature, ECDSA_SHA2_NISTP256)?;
    write_string(&mut signature, &ecdsa_blob)?;
    Ok(signature)
}

fn decode_component(value: &str) -> Result<Vec<u8>> {
    let value = value.trim();
    let value = value.strip_prefix("0x").unwrap_or(value);
    if value.is_empty() {
        bail!("empty signature component");
    }

    let padded;
    let value = if value.len() % 2 == 0 {
        value
    } else {
        padded = format!("0{value}");
        &padded
    };

    Ok(hex::decode(value)?)
}
