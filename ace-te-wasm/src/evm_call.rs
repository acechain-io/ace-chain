//! Inner EVM contract calls of the encrypted lane.
//!
//! The wallet builds the canonical internal EVM call payload
//! `0x10 ‖ to(20) ‖ value(u64 LE) ‖ gas_limit(u64 LE) ‖ data`, byte for byte what
//! `ace_n_vm::raw_evm::canonical_evm_payload_from_raw` produces for a signed call under the
//! 2026-11-20 rules (tests/evm_call.rs), and picks the envelope's size bucket: the smallest
//! bucket whose payload capacity holds the payload and whose genesis gas cap covers the call's
//! gas limit, which for the genesis bucket table is the higher of the two buckets.

use ace_te::{max_payload_len, SIZE_BUCKETS};
use serde::Deserialize;

/// Opcode of the internal EVM call payload (`build_evm_payload`, ace-n-vm/src/raw_evm.rs).
pub const OP_EVM_CALL: u8 = 0x10;

/// Wei per ACE base unit in the EVM under the 2026-11-20 rules
/// (`ace_n_vm::evm::database::WEI_PER_BASE_UNIT`).
pub const WEI_PER_BASE_UNIT: u128 = 1_000_000_000;

/// One genesis size bucket (`mev_ace_encrypted.size_buckets`).
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SizeBucketJson {
    bytes: u64,
    gas_limit: u64,
}

/// Parses the genesis size-bucket table, `[{ bytes, gasLimit }]` in `size_bucket` order, into
/// the gas cap of each bucket. The byte lengths must be exactly `ace_te::SIZE_BUCKETS`, as
/// genesis validation requires.
pub fn parse_size_buckets(json: &str) -> Result<Vec<u64>, String> {
    let buckets: Vec<SizeBucketJson> = serde_json::from_str(json).map_err(|e| format!("size buckets: {e}"))?;
    if !buckets.iter().map(|b| b.bytes).eq(SIZE_BUCKETS.iter().map(|b| *b as u64)) {
        return Err(format!("size buckets: byte lengths must be {SIZE_BUCKETS:?}"));
    }
    Ok(buckets.iter().map(|b| b.gas_limit).collect())
}

/// The EVM `value` in ACE base units. `value_wei_be` is the call's value in wei, big-endian, at
/// most 32 bytes; it must be a whole number of base units no larger than `u64::MAX`, as
/// `evm_value_to_base_units` requires of a signed call.
pub fn value_to_base_units(value_wei_be: &[u8]) -> Result<u64, String> {
    if value_wei_be.len() > 32 {
        return Err("value exceeds 32 bytes".into());
    }
    let split = value_wei_be.len().saturating_sub(16);
    if value_wei_be[..split].iter().any(|b| *b != 0) {
        return Err("value exceeds u64::MAX base units".into());
    }
    let wei = value_wei_be[split..].iter().fold(0u128, |acc, b| (acc << 8) | u128::from(*b));
    if wei % WEI_PER_BASE_UNIT != 0 {
        return Err(format!(
            "value {wei} wei is not a whole number of ACE base units (1 base unit = {WEI_PER_BASE_UNIT} wei)"
        ));
    }
    u64::try_from(wei / WEI_PER_BASE_UNIT).map_err(|_| "value exceeds u64::MAX base units".to_string())
}

/// `0x10 ‖ to ‖ value(u64 LE) ‖ gas_limit(u64 LE) ‖ data`, with `value` in base units.
pub fn evm_call_payload(to: &[u8; 20], value: u64, gas_limit: u64, data: &[u8]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(1 + 20 + 8 + 8 + data.len());
    payload.push(OP_EVM_CALL);
    payload.extend_from_slice(to);
    payload.extend_from_slice(&value.to_le_bytes());
    payload.extend_from_slice(&gas_limit.to_le_bytes());
    payload.extend_from_slice(data);
    payload
}

/// The smallest bucket that holds `payload_len` bytes and whose gas cap (`gas_caps`, from
/// [`parse_size_buckets`]) is at least `gas_limit`.
pub fn select_size_bucket(payload_len: usize, gas_limit: u64, gas_caps: &[u64]) -> Result<u8, String> {
    (0..SIZE_BUCKETS.len() as u8)
        .find(|&b| {
            max_payload_len(b).is_some_and(|max| payload_len <= max)
                && gas_caps.get(usize::from(b)).is_some_and(|cap| gas_limit <= *cap)
        })
        .ok_or_else(|| {
            format!("no size bucket holds a {payload_len}-byte payload with a gas limit of {gas_limit}")
        })
}

/// A protected EVM call: the inner payload, its size bucket and the gas limit it carries.
#[derive(Debug, PartialEq, Eq)]
pub struct ProtectedEvmCall {
    pub payload: Vec<u8>,
    pub size_bucket: u8,
    pub gas_limit: u64,
}

/// Builds the inner payload of a protected call `{to, value, data, gas}` and selects its bucket.
/// Without `gas` the call carries the gas cap of the smallest bucket that holds the payload
/// (the wallet does not estimate gas, and the inclusion fee covers the bucket's cap
/// in any case). `gas = 0` is refused: the node executes a zero gas limit as
/// `DEFAULT_GAS_LIMIT` (`parse_call`, ace-n-vm/src/evm/engine.rs), above the bucket's cap, so the
/// call would fail at execution after the inclusion fee is charged.
pub fn build_protected_evm_call(
    to: &[u8; 20],
    value_wei_be: &[u8],
    data: &[u8],
    gas: Option<u64>,
    gas_caps: &[u64],
) -> Result<ProtectedEvmCall, String> {
    if gas == Some(0) {
        return Err("gas must be greater than 0".into());
    }
    let value = value_to_base_units(value_wei_be)?;
    let payload_len = 1 + 20 + 8 + 8 + data.len();
    let (size_bucket, gas_limit) = match gas {
        Some(gas_limit) => (select_size_bucket(payload_len, gas_limit, gas_caps)?, gas_limit),
        None => {
            let b = select_size_bucket(payload_len, 0, gas_caps)?;
            (b, gas_caps[usize::from(b)])
        }
    };
    Ok(ProtectedEvmCall { payload: evm_call_payload(to, value, gas_limit, data), size_bucket, gas_limit })
}
