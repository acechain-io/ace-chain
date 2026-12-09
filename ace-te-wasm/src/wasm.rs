//! wasm-bindgen exports.

use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

#[wasm_bindgen]
extern "C" {
    /// Web Crypto `crypto.getRandomValues` (browser window and workers, Node.js 19 and
    /// later). The only randomness source of this crate; there is no fallback.
    #[wasm_bindgen(js_namespace = crypto, js_name = getRandomValues, catch)]
    fn get_random_values(buf: &mut [u8]) -> Result<(), JsValue>;
}

/// An encrypted envelope awaiting the payer's credential.
#[wasm_bindgen]
pub struct SealedEnvelope {
    envelope: Vec<u8>,
    signing_message: Vec<u8>,
}

#[wasm_bindgen]
impl SealedEnvelope {
    /// Canonical encoding without the credential (`ace_te::Envelope::encode`).
    #[wasm_bindgen(getter)]
    pub fn envelope(&self) -> Vec<u8> {
        self.envelope.clone()
    }

    /// The message the payer signs to form the credential (4.1, 4.2).
    #[wasm_bindgen(getter, js_name = signingMessage)]
    pub fn signing_message(&self) -> Vec<u8> {
        self.signing_message.clone()
    }
}

/// A committee that passed [`verify_committee_proof`]. Only that function creates
/// one, and [`encrypt_envelope`] accepts nothing else, so the wallet cannot encrypt to a committee
/// taken from the RPC unchecked.
#[wasm_bindgen]
pub struct VerifiedCommittee {
    inner: crate::proof::VerifiedCommittee,
}

#[wasm_bindgen]
impl VerifiedCommittee {
    /// The committee in the `ace_getEncryptionCommittee` shape, as JSON.
    #[wasm_bindgen(js_name = committeeJson)]
    pub fn committee_json(&self) -> String {
        crate::committee_to_json(&self.inner.committee).to_string()
    }

    /// `committee_root`, as hex.
    #[wasm_bindgen(getter, js_name = committeeRoot)]
    pub fn committee_root(&self) -> String {
        hex::encode(self.inner.committee.root())
    }

    /// Height of the chain head the proof was verified up to.
    #[wasm_bindgen(getter, js_name = headHeight)]
    pub fn head_height(&self) -> u64 {
        self.inner.head_height
    }

    /// Timestamp of that head, in Unix milliseconds.
    #[wasm_bindgen(getter, js_name = headTimestampMs)]
    pub fn head_timestamp_ms(&self) -> u64 {
        self.inner.head_timestamp_ms
    }

    /// Length of the envelope `encrypt_envelope` returns for `size_bucket` with this committee
    /// (without the credential), known before anything is encrypted or signed.
    #[wasm_bindgen(js_name = envelopeLen)]
    pub fn envelope_len(&self, size_bucket: u8) -> Result<u32, JsError> {
        crate::envelope_len(self.inner.committee.n(), size_bucket)
            .map(|len| len as u32)
            .ok_or_else(|| JsError::new("unknown size bucket"))
    }
}

/// Encrypts `payload` to `committee` under a fresh `k` from `crypto.getRandomValues` (4.3
/// step 1). `size_bucket` is the bucket number (0 = 512 B … 4 = 128 KiB). `k` never leaves this
/// function.
#[wasm_bindgen]
pub fn encrypt_envelope(
    committee: &VerifiedCommittee,
    payer: &[u8],
    nonce: u64,
    size_bucket: u8,
    payload: &[u8],
) -> Result<SealedEnvelope, JsError> {
    let payer: [u8; 32] = payer
        .try_into()
        .map_err(|_| JsError::new("payer must be 32 bytes"))?;
    let mut k = Zeroizing::new([0u8; ace_te::SECRET_LEN]);
    get_random_values(&mut k[..]).map_err(|_| JsError::new("crypto.getRandomValues is unavailable"))?;
    let envelope = ace_te::encrypt(&committee.inner.committee, payer, nonce, size_bucket, &k, payload)
        .map_err(|e| JsError::new(&format!("encrypt: {e}")))?;
    Ok(SealedEnvelope {
        envelope: envelope.encode(),
        signing_message: envelope.signing_message(),
    })
}

/// `env_hash` of a complete `EncryptedEnvelope` encoding, the envelope followed by the payer's
/// credential ([`crate::envelope_hash`]).
#[wasm_bindgen]
pub fn envelope_hash(encoding: &[u8]) -> Vec<u8> {
    crate::envelope_hash(encoding).to_vec()
}

/// Verifies the committee proof. `checkpoint_json` is the wallet's built-in
/// checkpoint; `pages_json` is a JSON array of the `ace_getCommitteeProof` results from
/// `checkpoint.height + 1` onward, in order; `now_ms` is the local clock in Unix milliseconds.
/// Returns the [`VerifiedCommittee`], or throws why the proof was refused.
#[wasm_bindgen]
pub fn verify_committee_proof(checkpoint_json: &str, pages_json: &str, now_ms: u64) -> Result<VerifiedCommittee, JsError> {
    let checkpoint = crate::proof::parse_checkpoint(checkpoint_json).map_err(|e| JsError::new(&e.to_string()))?;
    let pages: Vec<serde_json::Value> =
        serde_json::from_str(pages_json).map_err(|e| JsError::new(&format!("committee proof pages: {e}")))?;
    let pages: Vec<String> = pages.iter().map(|p| p.to_string()).collect();
    let pages: Vec<&str> = pages.iter().map(String::as_str).collect();
    let inner = crate::proof::verify_committee_proof(&checkpoint, &pages, now_ms)
        .map_err(|e| JsError::new(&e.to_string()))?;
    Ok(VerifiedCommittee { inner })
}

/// The inner payload of a protected EVM call and its size bucket.
#[wasm_bindgen]
pub struct ProtectedEvmCall {
    payload: Vec<u8>,
    size_bucket: u8,
    gas_limit: u64,
}

#[wasm_bindgen]
impl ProtectedEvmCall {
    /// `0x10 ‖ to ‖ value(u64 LE) ‖ gas_limit(u64 LE) ‖ data`.
    #[wasm_bindgen(getter)]
    pub fn payload(&self) -> Vec<u8> {
        self.payload.clone()
    }

    /// Size bucket number for `encrypt_envelope`.
    #[wasm_bindgen(getter, js_name = sizeBucket)]
    pub fn size_bucket(&self) -> u8 {
        self.size_bucket
    }

    /// Gas limit the payload carries.
    #[wasm_bindgen(getter, js_name = gasLimit)]
    pub fn gas_limit(&self) -> u64 {
        self.gas_limit
    }
}

/// Builds the inner payload of a protected EVM call. `to` is 20 bytes; `value_wei`
/// is the value in wei, big-endian, at most 32 bytes, and must be a whole number of ACE base
/// units; `gas` is the call's gas limit, or undefined for the gas cap of the smallest bucket
/// that holds the payload; `size_buckets_json` is the genesis table `[{ bytes, gasLimit }]`.
#[wasm_bindgen]
pub fn build_protected_evm_call(
    to: &[u8],
    value_wei: &[u8],
    data: &[u8],
    gas: Option<u64>,
    size_buckets_json: &str,
) -> Result<ProtectedEvmCall, JsError> {
    let to: [u8; 20] = to.try_into().map_err(|_| JsError::new("to must be 20 bytes"))?;
    let gas_caps = crate::evm_call::parse_size_buckets(size_buckets_json).map_err(|e| JsError::new(&e))?;
    let call = crate::evm_call::build_protected_evm_call(&to, value_wei, data, gas, &gas_caps)
        .map_err(|e| JsError::new(&e))?;
    Ok(ProtectedEvmCall { payload: call.payload, size_bucket: call.size_bucket, gas_limit: call.gas_limit })
}
