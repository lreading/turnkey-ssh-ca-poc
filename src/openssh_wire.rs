use anyhow::{Result, anyhow, bail};
use std::collections::BTreeMap;

pub fn write_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_be_bytes());
}

pub fn write_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_be_bytes());
}

pub fn write_string(out: &mut Vec<u8>, value: &[u8]) -> Result<()> {
    let len = u32::try_from(value.len()).map_err(|_| anyhow!("SSH string is too large"))?;
    write_u32(out, len);
    out.extend_from_slice(value);
    Ok(())
}

pub fn write_string_str(out: &mut Vec<u8>, value: &str) -> Result<()> {
    write_string(out, value.as_bytes())
}

pub fn string(value: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    write_string(&mut out, value)?;
    Ok(out)
}

pub fn string_str(value: &str) -> Result<Vec<u8>> {
    string(value.as_bytes())
}

pub fn name_list_blob(values: &[String]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    for value in values {
        write_string_str(&mut out, value)?;
    }
    Ok(out)
}

pub fn options_blob(options: &BTreeMap<String, String>) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    for (name, data) in options {
        write_string_str(&mut out, name)?;
        write_string_str(&mut out, data)?;
    }
    Ok(out)
}

pub fn split_first_string(bytes: &[u8]) -> Result<(&str, &[u8])> {
    let (alg, rest) = read_string(bytes)?;
    let alg = std::str::from_utf8(alg)?;
    Ok((alg, rest))
}

pub fn read_string(bytes: &[u8]) -> Result<(&[u8], &[u8])> {
    if bytes.len() < 4 {
        bail!("short SSH string length");
    }
    let len = u32::from_be_bytes(bytes[..4].try_into().expect("length checked")) as usize;
    let end = 4usize
        .checked_add(len)
        .ok_or_else(|| anyhow!("SSH string length overflow"))?;
    if bytes.len() < end {
        bail!("short SSH string payload");
    }
    Ok((&bytes[4..end], &bytes[end..]))
}

pub fn mpint_positive(value: &[u8]) -> Result<Vec<u8>> {
    let mut trimmed = value;
    while let Some((0, rest)) = trimmed.split_first() {
        trimmed = rest;
    }

    if trimmed.is_empty() {
        return string(&[]);
    }

    let mut payload = Vec::with_capacity(trimmed.len() + 1);
    if trimmed[0] & 0x80 != 0 {
        payload.push(0);
    }
    payload.extend_from_slice(trimmed);
    string(&payload)
}
