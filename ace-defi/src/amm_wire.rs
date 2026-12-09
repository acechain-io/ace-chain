//! Consensus wire for state-persisted AMM operations.

use ace_model::account::AccountId;
use bincode::Options;
use serde::{Deserialize, Serialize};

use crate::error::{BridgeError, SwapError};

pub const OP_AMM_CREATE_POOL: u8 = 0x21;
pub const OP_AMM_ADD_LIQUIDITY: u8 = 0x22;
pub const OP_AMM_REMOVE_LIQUIDITY: u8 = 0x23;
pub const OP_AMM_SWAP: u8 = 0x24;
const MAX_AMM_PAYLOAD: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AmmCreatePoolRequest {
    pub nonce: u64,
    pub token_a: AccountId,
    pub token_b: AccountId,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AmmAddLiquidityRequest {
    pub nonce: u64,
    pub token_a: AccountId,
    pub token_b: AccountId,
    pub amount_a: u64,
    pub amount_b: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AmmRemoveLiquidityRequest {
    pub nonce: u64,
    pub token_a: AccountId,
    pub token_b: AccountId,
    pub lp_amount: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AmmSwapRequest {
    pub nonce: u64,
    pub token_in: AccountId,
    pub token_out: AccountId,
    pub amount_in: u64,
    pub min_amount_out: u64,
}

pub fn build_amm_payload<T: Serialize>(opcode: u8, request: &T) -> Result<Vec<u8>, BridgeError> {
    if !matches!(
        opcode,
        OP_AMM_CREATE_POOL | OP_AMM_ADD_LIQUIDITY | OP_AMM_REMOVE_LIQUIDITY | OP_AMM_SWAP
    ) {
        return Err(BridgeError::Serialization("invalid AMM opcode".into()));
    }
    let encoded = bincode::options()
        .with_fixint_encoding()
        .with_limit(MAX_AMM_PAYLOAD as u64)
        .serialize(request)
        .map_err(|e| BridgeError::Serialization(e.to_string()))?;
    let mut payload = Vec::with_capacity(5 + encoded.len());
    payload.push(opcode);
    payload.extend_from_slice(&(encoded.len() as u32).to_le_bytes());
    payload.extend_from_slice(&encoded);
    Ok(payload)
}

fn decode_amm_payload<T: serde::de::DeserializeOwned>(
    payload: &[u8],
    opcode: u8,
) -> Result<T, BridgeError> {
    if payload.len() < 5 || payload[0] != opcode {
        return Err(BridgeError::Serialization("wrong AMM opcode".into()));
    }
    let len = u32::from_le_bytes(payload[1..5].try_into().unwrap()) as usize;
    if len > MAX_AMM_PAYLOAD || payload.len() != 5 + len {
        return Err(BridgeError::Serialization(
            "invalid AMM payload length".into(),
        ));
    }
    bincode::options()
        .with_fixint_encoding()
        .with_limit(MAX_AMM_PAYLOAD as u64)
        .reject_trailing_bytes()
        .deserialize(&payload[5..])
        .map_err(|e| BridgeError::Serialization(e.to_string()))
}

pub fn is_amm_length_framed(payload: &[u8]) -> bool {
    if payload.len() < 5
        || !matches!(
            payload[0],
            OP_AMM_CREATE_POOL | OP_AMM_ADD_LIQUIDITY | OP_AMM_REMOVE_LIQUIDITY | OP_AMM_SWAP
        )
    {
        return false;
    }
    let len = u32::from_le_bytes(payload[1..5].try_into().unwrap()) as usize;
    len <= MAX_AMM_PAYLOAD && payload.len() == 5 + len
}

pub fn is_amm_payload(payload: &[u8]) -> bool {
    // Require a successful decode — first-byte matching alone collides with
    // SVM/Solana System transfer (`0x21` + fixed 41/49-byte layouts).
    match payload.first().copied() {
        Some(OP_AMM_CREATE_POOL) => decode_amm_create_pool(payload).is_ok(),
        Some(OP_AMM_ADD_LIQUIDITY) => decode_amm_add_liquidity(payload).is_ok(),
        Some(OP_AMM_REMOVE_LIQUIDITY) => decode_amm_remove_liquidity(payload).is_ok(),
        Some(OP_AMM_SWAP) => decode_amm_swap(payload).is_ok(),
        _ => false,
    }
}

pub fn decode_amm_create_pool(payload: &[u8]) -> Result<AmmCreatePoolRequest, BridgeError> {
    decode_amm_payload(payload, OP_AMM_CREATE_POOL)
}
pub fn decode_amm_add_liquidity(payload: &[u8]) -> Result<AmmAddLiquidityRequest, BridgeError> {
    decode_amm_payload(payload, OP_AMM_ADD_LIQUIDITY)
}
pub fn decode_amm_remove_liquidity(
    payload: &[u8],
) -> Result<AmmRemoveLiquidityRequest, BridgeError> {
    decode_amm_payload(payload, OP_AMM_REMOVE_LIQUIDITY)
}
pub fn decode_amm_swap(payload: &[u8]) -> Result<AmmSwapRequest, BridgeError> {
    decode_amm_payload(payload, OP_AMM_SWAP)
}

pub fn map_swap_err(err: SwapError) -> String {
    err.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_amm_payload_excludes_sbpf_deploy_opcode() {
        // SBPF deploy lives at 0x25; must not be claimed by AMM interception.
        assert!(!is_amm_payload(&[0x25]));
        assert!(!is_amm_payload(&[OP_AMM_ADD_LIQUIDITY])); // opcode alone is not enough
    }

    #[test]
    fn is_amm_payload_excludes_svm_and_solana_transfer_layouts() {
        // Legacy Solana SystemProgram transfer: [0x21][recipient:32][amount:8]
        let mut solana_xfer = vec![OP_AMM_CREATE_POOL];
        solana_xfer.extend_from_slice(&[0xAB; 32]);
        solana_xfer.extend_from_slice(&100u64.to_le_bytes());
        assert_eq!(solana_xfer.len(), 41);
        assert!(!is_amm_payload(&solana_xfer));

        // Native SVM transfer: [0x21][nonce:8][to:32][amount:8]
        let mut svm_xfer = vec![OP_AMM_CREATE_POOL];
        svm_xfer.extend_from_slice(&1u64.to_le_bytes());
        svm_xfer.extend_from_slice(&[0xCD; 32]);
        svm_xfer.extend_from_slice(&50u64.to_le_bytes());
        assert_eq!(svm_xfer.len(), 49);
        assert!(!is_amm_payload(&svm_xfer));
    }

    #[test]
    fn create_pool_payload_round_trips() {
        let req = AmmCreatePoolRequest {
            nonce: 7,
            token_a: AccountId::from_bytes([1; 32]),
            token_b: AccountId::from_bytes([2; 32]),
        };
        let payload = build_amm_payload(OP_AMM_CREATE_POOL, &req).unwrap();
        assert!(is_amm_payload(&payload));
        assert!(is_amm_length_framed(&payload));
        assert_eq!(decode_amm_create_pool(&payload).unwrap(), req);
    }

    #[test]
    fn length_framed_invalid_amm_is_not_an_svm_layout() {
        // Opcode + claimed length + 1-byte body: framed, but not a valid AMM struct.
        let mut framed = vec![OP_AMM_CREATE_POOL];
        framed.extend_from_slice(&1u32.to_le_bytes());
        framed.push(0x00);
        assert!(is_amm_length_framed(&framed));
        assert!(!is_amm_payload(&framed));
        // Fixed SVM transfer sizes must not look length-framed.
        assert!(!is_amm_length_framed(&vec![OP_AMM_CREATE_POOL; 41]));
        assert!(!is_amm_length_framed(&vec![OP_AMM_CREATE_POOL; 49]));
    }

    #[test]
    fn is_amm_payload_rejects_length_mismatches_and_near_miss_sizes() {
        let req = AmmCreatePoolRequest {
            nonce: 1,
            token_a: AccountId::from_bytes([3; 32]),
            token_b: AccountId::from_bytes([4; 32]),
        };
        let mut good = build_amm_payload(OP_AMM_CREATE_POOL, &req).unwrap();
        assert!(is_amm_payload(&good));

        // Trailing byte breaks reject_trailing_bytes / length check.
        let mut trailing = good.clone();
        trailing.push(0xFF);
        assert!(!is_amm_payload(&trailing));

        // Claimed length longer than body.
        good[1..5].copy_from_slice(&(10_000u32.to_le_bytes()));
        assert!(!is_amm_payload(&good));

        // Opcode-only / truncated header.
        assert!(!is_amm_payload(&[OP_AMM_CREATE_POOL]));
        assert!(!is_amm_payload(&[OP_AMM_CREATE_POOL, 0, 0, 0, 0]));

        // Near-miss fixed transfer sizes must stay non-AMM.
        for len in [40usize, 42, 48, 50] {
            let buf = vec![OP_AMM_CREATE_POOL; len];
            assert!(!is_amm_payload(&buf), "len {len} must not decode as AMM");
        }
    }

    #[test]
    fn add_liquidity_and_swap_payloads_round_trip() {
        let add = AmmAddLiquidityRequest {
            nonce: 2,
            token_a: AccountId::from_bytes([5; 32]),
            token_b: AccountId::from_bytes([6; 32]),
            amount_a: 10,
            amount_b: 20,
        };
        let swap = AmmSwapRequest {
            nonce: 3,
            token_in: AccountId::from_bytes([5; 32]),
            token_out: AccountId::from_bytes([6; 32]),
            amount_in: 7,
            min_amount_out: 1,
        };
        let p_add = build_amm_payload(OP_AMM_ADD_LIQUIDITY, &add).unwrap();
        let p_swap = build_amm_payload(OP_AMM_SWAP, &swap).unwrap();
        assert!(is_amm_payload(&p_add));
        assert!(is_amm_payload(&p_swap));
        assert_eq!(decode_amm_add_liquidity(&p_add).unwrap(), add);
        assert_eq!(decode_amm_swap(&p_swap).unwrap(), swap);
    }

    #[test]
    fn is_amm_payload_length_property_loop_0_to_64() {
        // Fixed-size Solana/SVM transfer layouts (41/49) and randomish bodies of
        // lengths 0..=64 must not be accepted as AMM; a real length-framed create
        // still is.
        let create = build_amm_payload(
            OP_AMM_CREATE_POOL,
            &AmmCreatePoolRequest {
                nonce: 99,
                token_a: AccountId::from_bytes([0x11; 32]),
                token_b: AccountId::from_bytes([0x22; 32]),
            },
        )
        .unwrap();
        assert!(is_amm_payload(&create));

        for len in 0usize..=64 {
            // Deterministic "randomish" body: mix of opcode + patterned bytes.
            let mut body = Vec::with_capacity(len);
            for i in 0..len {
                body.push(((i as u8).wrapping_mul(37).wrapping_add(0xA5)) ^ (len as u8));
            }
            if len > 0 {
                body[0] = OP_AMM_CREATE_POOL;
            }
            if len == 41 || len == 49 {
                assert!(
                    !is_amm_payload(&body),
                    "fixed-size transfer layout len={len} must not be AMM"
                );
            } else if body.as_slice() == create.as_slice() {
                assert!(is_amm_payload(&body));
            } else {
                // Randomish bodies of other lengths should not decode as create.
                // (A lucky collision with a valid framed payload is vanishingly
                // unlikely for our patterned bytes; still skip exact create match.)
                assert!(
                    !is_amm_payload(&body),
                    "randomish body len={len} unexpectedly decoded as AMM"
                );
            }
        }
    }

    /// `integration/uniswap-v4/scripts/seed-pools.mjs` builds these payloads by hand.
    #[test]
    fn create_and_add_liquidity_bytes_match_the_seed_script_encoding() {
        let a = AccountId::from_bytes([0x0A; 32]);
        let b = AccountId::from_bytes([0x0B; 32]);
        let create = build_amm_payload(
            OP_AMM_CREATE_POOL,
            &AmmCreatePoolRequest { nonce: 3, token_a: a, token_b: b },
        )
        .unwrap();
        let mut expected = vec![OP_AMM_CREATE_POOL];
        expected.extend_from_slice(&72u32.to_le_bytes());
        expected.extend_from_slice(&3u64.to_le_bytes());
        expected.extend_from_slice(a.as_bytes());
        expected.extend_from_slice(b.as_bytes());
        assert_eq!(create, expected);

        let add = build_amm_payload(
            OP_AMM_ADD_LIQUIDITY,
            &AmmAddLiquidityRequest { nonce: 4, token_a: a, token_b: b, amount_a: 5, amount_b: 6 },
        )
        .unwrap();
        let mut expected = vec![OP_AMM_ADD_LIQUIDITY];
        expected.extend_from_slice(&88u32.to_le_bytes());
        expected.extend_from_slice(&4u64.to_le_bytes());
        expected.extend_from_slice(a.as_bytes());
        expected.extend_from_slice(b.as_bytes());
        expected.extend_from_slice(&5u64.to_le_bytes());
        expected.extend_from_slice(&6u64.to_le_bytes());
        assert_eq!(add, expected);
    }
}
