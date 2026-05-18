use crate::config::Config;
use crate::signature::EcdsaSignatureParts;
use anyhow::{Context, Result};
use turnkey_client::TurnkeyClient;
use turnkey_client::TurnkeyP256ApiKey;
use turnkey_client::generated::SignRawPayloadIntentV2;
use turnkey_client::generated::services::coordinator::public::v1::GetWhoamiRequest;

pub fn client(config: &Config) -> Result<TurnkeyClient<TurnkeyP256ApiKey>> {
    let api_key = TurnkeyP256ApiKey::from_strings(
        config.api_private_key.as_str(),
        config.api_public_key.as_deref(),
    )
    .context("failed to construct Turnkey P-256 API key stamper")?;

    TurnkeyClient::builder()
        .api_key(api_key)
        .base_url(config.base_url.clone())
        .build()
        .context("failed to construct Turnkey client")
}

pub async fn doctor(config: &Config) -> Result<String> {
    let client = client(config)?;
    let whoami = client
        .get_whoami(GetWhoamiRequest {
            organization_id: config.organization_id.clone(),
        })
        .await
        .context("Turnkey whoami failed")?;

    Ok(format!(
        "Turnkey whoami OK: org={} org_name={} user_id={} username={}",
        whoami.organization_id, whoami.organization_name, whoami.user_id, whoami.username
    ))
}

pub async fn sign_cert_payload(
    config: &Config,
    bytes_to_sign: &[u8],
) -> Result<EcdsaSignatureParts> {
    let client = client(config)?;
    let result = client
        .sign_raw_payload(
            config.organization_id.clone(),
            client.current_timestamp(),
            SignRawPayloadIntentV2 {
                sign_with: config.ca_private_key_id.clone(),
                payload: hex::encode(bytes_to_sign),
                encoding: config.payload_encoding,
                hash_function: config.hash_function,
            },
        )
        .await
        .context("Turnkey sign_raw_payload failed")?;

    EcdsaSignatureParts::from_turnkey(&result.result.r, &result.result.s)
}
