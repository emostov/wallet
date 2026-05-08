//! Turnkey remote signer — thin wrapper around [`turnkey_client`] that
//! implements the alloy [`Signer`](alloy::signers::Signer) trait.
//!
//! The private key never leaves Turnkey's secure infrastructure; signing
//! requests are forwarded to the Turnkey API and the resulting ECDSA
//! signature is returned in alloy-compatible form.

use std::sync::Arc;

use alloy::{
    primitives::{Address, ChainId, Signature, B256},
    signers,
};
use k256::ecdsa::VerifyingKey;
use turnkey_client::{
    generated::{
        immutable::common::v1::{HashFunction, PayloadEncoding},
        SignRawPayloadIntentV2,
    },
    TurnkeyClient, TurnkeyP256ApiKey,
};

use crate::error::{KeyError, TempoError};

/// Configuration required to construct a [`TurnkeySigner`].
///
/// All fields can be sourced from environment variables:
///
/// | Field               | Env var                      |
/// |---------------------|------------------------------|
/// | `api_private_key`   | `TURNKEY_API_PRIVATE_KEY`    |
/// | `api_public_key`    | `TURNKEY_API_PUBLIC_KEY`     |
/// | `organization_id`   | `TURNKEY_ORGANIZATION_ID`    |
/// | `private_key_id`    | `TURNKEY_PRIVATE_KEY_ID`     |
#[derive(Clone)]
pub struct TurnkeyConfig {
    /// Hex-encoded P-256 private key used to stamp API requests.
    pub api_private_key: String,
    /// Optional hex-encoded P-256 public key (derived automatically when `None`).
    pub api_public_key: Option<String>,
    /// Turnkey organization (or sub-organization) UUID.
    pub organization_id: String,
    /// Turnkey private key resource ID (the remote key to sign with).
    pub private_key_id: String,
}

impl TurnkeyConfig {
    /// Load configuration from well-known environment variables.
    ///
    /// Returns `None` when `TURNKEY_API_PRIVATE_KEY` is not set (i.e. Turnkey
    /// is not configured). Returns an error when some but not all required
    /// variables are present.
    pub fn from_env() -> Result<Option<Self>, TempoError> {
        let api_private_key = match std::env::var("TURNKEY_API_PRIVATE_KEY") {
            Ok(v) if !v.is_empty() => v,
            _ => return Ok(None),
        };

        let api_public_key = std::env::var("TURNKEY_API_PUBLIC_KEY").ok().filter(|s| !s.is_empty());

        let organization_id = std::env::var("TURNKEY_ORGANIZATION_ID").map_err(|_| {
            KeyError::InvalidKey(
                "TURNKEY_ORGANIZATION_ID must be set when TURNKEY_API_PRIVATE_KEY is set"
                    .to_string(),
            )
        })?;

        let private_key_id = std::env::var("TURNKEY_PRIVATE_KEY_ID").map_err(|_| {
            KeyError::InvalidKey(
                "TURNKEY_PRIVATE_KEY_ID must be set when TURNKEY_API_PRIVATE_KEY is set"
                    .to_string(),
            )
        })?;

        Ok(Some(Self {
            api_private_key,
            api_public_key,
            organization_id,
            private_key_id,
        }))
    }
}

/// Remote Ethereum signer backed by Turnkey.
///
/// Holds a [`TurnkeyClient`] internally and delegates every `sign_hash` call
/// to [`sign_raw_payload`](TurnkeyClient::sign_raw_payload).  The Ethereum
/// address is derived from the *compressed* public key returned by the
/// Turnkey API during construction ([`TurnkeySigner::connect`]).
pub struct TurnkeySigner {
    client: Arc<TurnkeyClient<TurnkeyP256ApiKey>>,
    organization_id: String,
    private_key_id: String,
    address: Address,
    chain_id: Option<ChainId>,
}

// Manual Clone – Arc is cheap to clone.
impl Clone for TurnkeySigner {
    fn clone(&self) -> Self {
        Self {
            client: Arc::clone(&self.client),
            organization_id: self.organization_id.clone(),
            private_key_id: self.private_key_id.clone(),
            address: self.address,
            chain_id: self.chain_id,
        }
    }
}

impl std::fmt::Debug for TurnkeySigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TurnkeySigner")
            .field("address", &self.address)
            .field("organization_id", &self.organization_id)
            .field("private_key_id", &self.private_key_id)
            .field("chain_id", &self.chain_id)
            .finish()
    }
}

impl TurnkeySigner {
    /// Build a signer from [`TurnkeyConfig`].
    ///
    /// This calls [`get_private_key`](TurnkeyClient::get_private_key) once to
    /// fetch the public key and derive the Ethereum address.
    ///
    /// # Errors
    ///
    /// Returns an error when the API key is invalid, the Turnkey API is
    /// unreachable, or the returned public key cannot be parsed.
    pub async fn connect(config: &TurnkeyConfig) -> Result<Self, TempoError> {
        let api_key = TurnkeyP256ApiKey::from_strings(
            &config.api_private_key,
            config.api_public_key.as_ref(),
        )
        .map_err(|e| KeyError::InvalidKey(format!("Turnkey API key: {e}")))?;

        let client = TurnkeyClient::builder()
            .api_key(api_key)
            .build()
            .map_err(|e| KeyError::InvalidKey(format!("Turnkey client: {e}")))?;

        // Fetch the public key from Turnkey to derive the Ethereum address.
        let resp = client
            .get_private_key(turnkey_client::generated::GetPrivateKeyRequest {
                organization_id: config.organization_id.clone(),
                private_key_id: config.private_key_id.clone(),
            })
            .await
            .map_err(|e| KeyError::InvalidKey(format!("Turnkey get_private_key: {e}")))?;

        let pk = resp.private_key.ok_or_else(|| {
            KeyError::InvalidKey("Turnkey get_private_key returned no key".to_string())
        })?;

        // The uncompressed public key is returned by Turnkey as hex.
        let pub_key_hex = pk.public_key.as_str();

        let address = public_key_hex_to_address(pub_key_hex)?;

        Ok(Self {
            client: Arc::new(client),
            organization_id: config.organization_id.clone(),
            private_key_id: config.private_key_id.clone(),
            address,
            chain_id: None,
        })
    }

    /// Sign a raw 32-byte hash via the Turnkey API.
    async fn sign_hash_inner(&self, hash: &B256) -> Result<Signature, signers::Error> {
        let payload_hex = hex::encode(hash.as_slice());

        let result = self
            .client
            .sign_raw_payload(
                self.organization_id.clone(),
                self.client.current_timestamp(),
                SignRawPayloadIntentV2 {
                    sign_with: self.private_key_id.clone(),
                    payload: payload_hex,
                    encoding: PayloadEncoding::Hexadecimal,
                    hash_function: HashFunction::NoOp, // already hashed
                },
            )
            .await
            .map_err(|e| signers::Error::Other(Box::new(e)))?;

        let sig_result = &result.result;

        // Turnkey returns r, s as hex strings and v as a string ("0" or "1").
        let r_hex = sig_result.r.strip_prefix("0x").unwrap_or(&sig_result.r);
        let s_hex = sig_result.s.strip_prefix("0x").unwrap_or(&sig_result.s);

        let r_bytes: [u8; 32] = hex::decode(r_hex)
            .map_err(|e| signers::Error::Other(Box::new(e)))?
            .try_into()
            .map_err(|_| {
                signers::Error::Other(Box::<dyn std::error::Error + Send + Sync>::from(
                    "invalid r length",
                ))
            })?;

        let s_bytes: [u8; 32] = hex::decode(s_hex)
            .map_err(|e| signers::Error::Other(Box::new(e)))?
            .try_into()
            .map_err(|_| {
                signers::Error::Other(Box::<dyn std::error::Error + Send + Sync>::from(
                    "invalid s length",
                ))
            })?;

        let v_str = sig_result.v.strip_prefix("0x").unwrap_or(&sig_result.v);
        let v: bool = match v_str {
            "00" | "0" => false,
            "01" | "1" => true,
            other => {
                // Interpret as integer, map 27 -> false, 28 -> true.
                let val = u8::from_str_radix(other, 16).map_err(|e| {
                    signers::Error::Other(Box::new(e))
                })?;
                match val {
                    0 | 27 => false,
                    1 | 28 => true,
                    _ => {
                        return Err(signers::Error::Other(
                            Box::<dyn std::error::Error + Send + Sync>::from(format!(
                                "unexpected v value: {val}"
                            )),
                        ));
                    }
                }
            }
        };

        let r = alloy::primitives::U256::from_be_bytes(r_bytes);
        let s = alloy::primitives::U256::from_be_bytes(s_bytes);

        Ok(Signature::new(r, s, v))
    }
}

#[async_trait::async_trait]
impl signers::Signer for TurnkeySigner {
    async fn sign_hash(&self, hash: &B256) -> signers::Result<Signature> {
        self.sign_hash_inner(hash).await
    }

    fn address(&self) -> Address {
        self.address
    }

    fn chain_id(&self) -> Option<ChainId> {
        self.chain_id
    }

    fn set_chain_id(&mut self, chain_id: Option<ChainId>) {
        self.chain_id = chain_id;
    }
}

/// Derive an Ethereum [`Address`] from a hex-encoded (un)compressed
/// secp256k1 public key as returned by the Turnkey API.
fn public_key_hex_to_address(hex_str: &str) -> Result<Address, TempoError> {
    let hex_clean = hex_str.strip_prefix("0x").unwrap_or(hex_str);
    let bytes = hex::decode(hex_clean)
        .map_err(|_| KeyError::InvalidKey("invalid public key hex from Turnkey".to_string()))?;

    let vk = VerifyingKey::from_sec1_bytes(&bytes)
        .map_err(|e| KeyError::InvalidKey(format!("invalid secp256k1 public key: {e}")))?;

    // Uncompressed encoding: 0x04 || x (32) || y (32) = 65 bytes.
    let uncompressed = vk.to_encoded_point(false);
    let pub_bytes = &uncompressed.as_bytes()[1..]; // strip 0x04 prefix

    let hash = alloy::primitives::keccak256(pub_bytes);
    Ok(Address::from_slice(&hash[12..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_public_key_hex_to_address_uncompressed() {
        // Well-known test key pair (Hardhat account #0):
        // private key: 0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80
        // public key (uncompressed, no 04 prefix):
        //   8318535b54105d4a7aae60c08fc45f9687181b4fdfc625bd1a753fa7397fed753547f11ca8696646f2f3acb08e31016afac23e630c5d11f59f61fef57b0d2aa5
        // address: 0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266
        let pubkey = "048318535b54105d4a7aae60c08fc45f9687181b4fdfc625bd1a753fa7397fed753547f11ca8696646f2f3acb08e31016afac23e630c5d11f59f61fef57b0d2aa5";
        let address = public_key_hex_to_address(pubkey).unwrap();
        assert_eq!(
            format!("{address:#x}"),
            "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266"
        );
    }

    #[test]
    fn test_public_key_hex_to_address_with_0x_prefix() {
        let pubkey = "0x048318535b54105d4a7aae60c08fc45f9687181b4fdfc625bd1a753fa7397fed753547f11ca8696646f2f3acb08e31016afac23e630c5d11f59f61fef57b0d2aa5";
        let address = public_key_hex_to_address(pubkey).unwrap();
        assert_eq!(
            format!("{address:#x}"),
            "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266"
        );
    }

    #[test]
    fn test_public_key_hex_to_address_compressed() {
        // Same key, compressed form (33 bytes, starts with 02 or 03).
        let compressed = "038318535b54105d4a7aae60c08fc45f9687181b4fdfc625bd1a753fa7397fed75";
        let address = public_key_hex_to_address(compressed).unwrap();
        assert_eq!(
            format!("{address:#x}"),
            "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266"
        );
    }

    #[test]
    fn test_public_key_hex_to_address_invalid() {
        assert!(public_key_hex_to_address("not-hex").is_err());
        assert!(public_key_hex_to_address("deadbeef").is_err());
    }

    #[test]
    fn test_turnkey_config_from_env_not_set() {
        // When TURNKEY_API_PRIVATE_KEY is not set, should return Ok(None).
        std::env::remove_var("TURNKEY_API_PRIVATE_KEY");
        let result = TurnkeyConfig::from_env().unwrap();
        assert!(result.is_none());
    }
}
