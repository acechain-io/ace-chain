//! Thin JSON-RPC helpers for wallet-signed deploy/invoke.

use ace_runtime::crypto::attestation::{
    auth_public_key_from_ml_dsa_44_seed, auth_public_key_from_seed, make_credential_for_algorithm,
};
use ace_runtime::crypto::SignatureAlgorithm;
use ace_runtime::types::attestation::Domain;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::time::{sleep, Duration, Instant};

pub type DynError = Box<dyn std::error::Error + Send + Sync>;

pub struct Wallet {
    pub idcom: [u8; 32],
    pub auth_seed: [u8; 32],
    pub algo: SignatureAlgorithm,
}

impl Wallet {
    pub fn pubkey_hex(&self) -> Result<String, DynError> {
        let pk = match self.algo {
            SignatureAlgorithm::Ed25519 => auth_public_key_from_seed(&self.auth_seed),
            SignatureAlgorithm::MlDsa44 => auth_public_key_from_ml_dsa_44_seed(&self.auth_seed),
            other => return Err(format!("unsupported algo: {other:?}").into()),
        };
        Ok(hex::encode(&pk.bytes))
    }
}

pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(bytes);
    h.finalize().into()
}

pub fn derive_devnet_auth_signing_seed(id_com: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"ACE-DEVNET-AUTH-SIGN");
    h.update(id_com);
    h.finalize().into()
}

pub async fn rpc(
    http: &reqwest::Client,
    url: &str,
    method: &str,
    params: Value,
) -> Result<Value, DynError> {
    let body = json!({ "jsonrpc": "2.0", "method": method, "params": params, "id": 1 });
    let resp: Value = http.post(url).json(&body).send().await?.json().await?;
    if let Some(err) = resp.get("error").filter(|e| !e.is_null()) {
        return Err(format!("{method} failed: {err}").into());
    }
    Ok(resp.get("result").cloned().unwrap_or(Value::Null))
}

pub async fn submit_signed(
    http: &reqwest::Client,
    rpc_url: &str,
    chain_id: u32,
    wallet: &Wallet,
    payload: &[u8],
) -> Result<String, DynError> {
    let idcom_hex = hex::encode(wallet.idcom);
    let pubkey_hex = wallet.pubkey_hex()?;
    let status = rpc(http, rpc_url, "ace_getNetworkStatus", json!([])).await?;
    let slot = status["latest_block_slot"]
        .as_u64()
        .or_else(|| status["current_slot"].as_u64())
        .unwrap_or(0) as u32;
    let obj_hash = sha256(payload);
    let credential = make_credential_for_algorithm(
        &wallet.auth_seed,
        &obj_hash,
        &wallet.idcom,
        &Domain::new(chain_id, slot),
        &[0u8; 16],
        wallet.algo,
    )
    .map_err(|e| -> DynError { e.into() })?;

    let result = rpc(
        http,
        rpc_url,
        "ace_submitSignedPayload",
        json!([
            idcom_hex,
            hex::encode(payload),
            hex::encode(credential.bytes),
            pubkey_hex,
            chain_id,
            slot,
            Value::Null,
        ]),
    )
    .await?;
    Ok(result.as_str().unwrap_or_default().to_string())
}

/// Wait up to 90s for a successful receipt (production default).
pub async fn wait_for_receipt_success(
    http: &reqwest::Client,
    rpc_url: &str,
    tx_hash: &str,
    label: &str,
) -> Result<(), DynError> {
    wait_for_receipt_success_with_timeout(
        http,
        rpc_url,
        tx_hash,
        label,
        Duration::from_secs(90),
        Duration::from_millis(500),
    )
    .await
}

/// Wait for a successful receipt with explicit poll budget (used by tests).
pub async fn wait_for_receipt_success_with_timeout(
    http: &reqwest::Client,
    rpc_url: &str,
    tx_hash: &str,
    label: &str,
    timeout: Duration,
    poll: Duration,
) -> Result<(), DynError> {
    if tx_hash.is_empty() {
        return Err(format!("{label}: empty tx hash").into());
    }
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        let receipt = rpc(http, rpc_url, "ace_getTransactionReceipt", json!([tx_hash])).await?;
        if !receipt.is_null() {
            if receipt["status"].as_bool() == Some(true) {
                return Ok(());
            }
            return Err(format!("{label} failed on chain: {receipt}").into());
        }
        sleep(poll).await;
    }
    Err(format!("timed out waiting for {label}: {tx_hash}").into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use wiremock::matchers::{body_string_contains, method};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn ed_wallet() -> Wallet {
        Wallet {
            idcom: [0x22; 32],
            auth_seed: derive_devnet_auth_signing_seed(&[0x22; 32]),
            algo: SignatureAlgorithm::Ed25519,
        }
    }

    #[test]
    fn sha256_and_devnet_seed_are_stable() {
        let digest = sha256(b"ace");
        let mut expected = Sha256::new();
        expected.update(b"ace");
        assert_eq!(digest, expected.finalize().as_slice());
        let id = [0x11u8; 32];
        let a = derive_devnet_auth_signing_seed(&id);
        let b = derive_devnet_auth_signing_seed(&id);
        assert_eq!(a, b);
        assert_ne!(a, id);
    }

    #[test]
    fn wallet_ed25519_pubkey_is_hex() {
        let pk = ed_wallet().pubkey_hex().unwrap();
        assert_eq!(pk.len(), 64);
        assert!(hex::decode(&pk).is_ok());
    }

    #[test]
    fn wallet_rejects_unsupported_algo() {
        let w = Wallet {
            idcom: [0x22; 32],
            auth_seed: [0x33; 32],
            algo: SignatureAlgorithm::HmacSha256,
        };
        let err = w.pubkey_hex().unwrap_err().to_string();
        assert!(err.contains("unsupported algo"), "{err}");
    }

    #[tokio::test]
    async fn rpc_surfaces_jsonrpc_error() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(body_string_contains("ace_getNetworkStatus"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "jsonrpc": "2.0",
                "id": 1,
                "error": { "code": -32000, "message": "boom" }
            })))
            .mount(&server)
            .await;
        let http = reqwest::Client::new();
        let err = rpc(&http, &server.uri(), "ace_getNetworkStatus", json!([]))
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("ace_getNetworkStatus failed"), "{err}");
        assert!(err.contains("boom"), "{err}");
    }

    #[tokio::test]
    async fn submit_signed_happy_path_uses_latest_block_slot() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(body_string_contains("ace_getNetworkStatus"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": { "latest_block_slot": 77 }
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(body_string_contains("ace_submitSignedPayload"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": "aabbccdd"
            })))
            .mount(&server)
            .await;

        let http = reqwest::Client::new();
        let tx = submit_signed(&http, &server.uri(), 122_766, &ed_wallet(), &[0x20, 0x01])
            .await
            .unwrap();
        assert_eq!(tx, "aabbccdd");
    }

    #[tokio::test]
    async fn submit_signed_falls_back_to_current_slot() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(body_string_contains("ace_getNetworkStatus"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": { "current_slot": 9 }
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(body_string_contains("ace_submitSignedPayload"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": "deadbeef"
            })))
            .mount(&server)
            .await;

        let http = reqwest::Client::new();
        let tx = submit_signed(&http, &server.uri(), 1, &ed_wallet(), b"payload")
            .await
            .unwrap();
        assert_eq!(tx, "deadbeef");
    }

    #[tokio::test]
    async fn wait_for_receipt_success_and_failure_paths() {
        let http = reqwest::Client::new();
        let err = wait_for_receipt_success_with_timeout(
            &http,
            "http://127.0.0.1:1",
            "",
            "Deploy",
            Duration::from_millis(10),
            Duration::from_millis(1),
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(err.contains("empty tx hash"), "{err}");

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(body_string_contains("ace_getTransactionReceipt"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": { "status": true, "tx_hash": "ok1" }
            })))
            .mount(&server)
            .await;
        wait_for_receipt_success_with_timeout(
            &http,
            &server.uri(),
            "ok1",
            "Deploy",
            Duration::from_secs(2),
            Duration::from_millis(10),
        )
        .await
        .unwrap();

        let server_fail = MockServer::start().await;
        Mock::given(method("POST"))
            .and(body_string_contains("ace_getTransactionReceipt"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": { "status": false, "error": "revert" }
            })))
            .mount(&server_fail)
            .await;
        let fail = wait_for_receipt_success_with_timeout(
            &http,
            &server_fail.uri(),
            "bad1",
            "Invoke",
            Duration::from_secs(2),
            Duration::from_millis(10),
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(fail.contains("failed on chain"), "{fail}");
    }

    #[tokio::test]
    async fn wait_for_receipt_times_out_when_null() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(body_string_contains("ace_getTransactionReceipt"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": null
            })))
            .mount(&server)
            .await;
        let http = reqwest::Client::new();
        let err = wait_for_receipt_success_with_timeout(
            &http,
            &server.uri(),
            "pending",
            "Deploy",
            Duration::from_millis(80),
            Duration::from_millis(20),
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(err.contains("timed out waiting for Deploy"), "{err}");
    }
}
