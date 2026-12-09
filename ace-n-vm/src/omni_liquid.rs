//! Consensus-facing ABI for the EVM ↔ OmniLiquid bridge.
//!
//! The precompile never mutates native state while revm is executing.  Swap
//! requests are quoted during EVM execution and committed by the host only
//! after the complete EVM transaction succeeds.  This preserves call-frame
//! rollback semantics across the VM boundary.

use std::sync::Arc;

use ace_model::{account::AccountId, state_tree::StateTree};

/// Reserved ACE precompile address: `0x0000000000000000000000000000000000000108`.
pub const OMNI_LIQUID_PRECOMPILE: u16 = 0x0108;

/// Quote without scheduling a state transition.
pub const OP_QUOTE_EXACT_IN: u8 = 0x01;
/// Quote and schedule an exact-input swap for atomic post-EVM commit.
pub const OP_SWAP_EXACT_IN: u8 = 0x02;
/// Register one ERC-20 alias and its per-transaction input cap.
pub const OP_SET_ASSET: u8 = 0x11;
/// Register the dynamic fee schedule for a canonical pair.
pub const OP_SET_PAIR: u8 = 0x12;
/// Pause or resume every OmniLiquid EVM route.
pub const OP_SET_PAUSED: u8 = 0x13;

const QUOTE_REQUEST_LEN: usize = 1 + 32 + 32 + 8;
const SWAP_REQUEST_LEN: usize = QUOTE_REQUEST_LEN + 8;

/// Fixed-width request used by the Solidity adapter.
///
/// Integer fields are big-endian so Solidity can encode them with
/// `abi.encodePacked(bytes8(value))` without byte reversal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OmniLiquidRequest {
    pub operation: u8,
    pub token_in: AccountId,
    pub token_out: AccountId,
    pub amount_in: u64,
    pub min_amount_out: u64,
}

impl OmniLiquidRequest {
    pub fn decode(input: &[u8]) -> Result<Self, String> {
        let operation = *input.first().ok_or("empty OmniLiquid request")?;
        let expected = match operation {
            OP_QUOTE_EXACT_IN => QUOTE_REQUEST_LEN,
            OP_SWAP_EXACT_IN => SWAP_REQUEST_LEN,
            _ => {
                return Err(format!(
                    "unsupported OmniLiquid operation 0x{operation:02x}"
                ))
            }
        };
        if input.len() != expected {
            return Err(format!(
                "invalid OmniLiquid request length: expected {expected}, got {}",
                input.len()
            ));
        }

        let mut token_in = [0u8; 32];
        token_in.copy_from_slice(&input[1..33]);
        let mut token_out = [0u8; 32];
        token_out.copy_from_slice(&input[33..65]);
        let amount_in = u64::from_be_bytes(input[65..73].try_into().unwrap());
        let min_amount_out = if operation == OP_SWAP_EXACT_IN {
            u64::from_be_bytes(input[73..81].try_into().unwrap())
        } else {
            0
        };
        if amount_in == 0 {
            return Err("OmniLiquid amount_in must be non-zero".into());
        }
        if token_in == token_out {
            return Err("OmniLiquid token pair must be distinct".into());
        }
        Ok(Self {
            operation,
            token_in: AccountId::from_bytes(token_in),
            token_out: AccountId::from_bytes(token_out),
            amount_in,
            min_amount_out,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let capacity = if self.operation == OP_SWAP_EXACT_IN {
            SWAP_REQUEST_LEN
        } else {
            QUOTE_REQUEST_LEN
        };
        let mut out = Vec::with_capacity(capacity);
        out.push(self.operation);
        out.extend_from_slice(self.token_in.as_bytes());
        out.extend_from_slice(self.token_out.as_bytes());
        out.extend_from_slice(&self.amount_in.to_be_bytes());
        if self.operation == OP_SWAP_EXACT_IN {
            out.extend_from_slice(&self.min_amount_out.to_be_bytes());
        }
        out
    }
}

/// Native implementation injected by the node, keeping `ace-n-vm` independent
/// from the higher-level `ace-defi` crate.
pub trait OmniLiquidHost: Send + Sync {
    fn quote(&self, state: &StateTree, request: &OmniLiquidRequest) -> Result<u64, String>;

    fn apply(
        &self,
        state: &mut StateTree,
        caller: &AccountId,
        request: &OmniLiquidRequest,
    ) -> Result<u64, String>;

    /// Commit one admin log after the EVM transaction has succeeded.
    fn apply_admin(
        &self,
        _state: &mut StateTree,
        _caller: &AccountId,
        _payload: &[u8],
    ) -> Result<(), String> {
        Err("OmniLiquid admin operation is not supported by this host".into())
    }
}

pub type SharedOmniLiquidHost = Arc<dyn OmniLiquidHost>;

const SET_ASSET_LEN: usize = 1 + 20 + 32 + 8 + 1;
const SET_PAIR_LEN: usize = 1 + 32 + 32 + 4 + 4 + 1 + 1;
const SET_PAUSED_LEN: usize = 2;

/// Admin operation mirrored from `AceOmniLiquidHook` into consensus state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OmniAdminOp {
    SetAsset {
        erc20: [u8; 20],
        asset_id: AccountId,
        max_amount_in: u64,
        enabled: bool,
    },
    SetPair {
        asset_a: AccountId,
        asset_b: AccountId,
        base_fee_ppm: u32,
        max_fee_ppm: u32,
        enabled: bool,
        paused: bool,
    },
    SetPaused {
        paused: bool,
    },
}

impl OmniAdminOp {
    pub fn decode(input: &[u8]) -> Result<Self, String> {
        let operation = *input.first().ok_or("empty OmniLiquid admin request")?;
        match operation {
            OP_SET_ASSET if input.len() == SET_ASSET_LEN => {
                let mut erc20 = [0u8; 20];
                erc20.copy_from_slice(&input[1..21]);
                let mut asset_id = [0u8; 32];
                asset_id.copy_from_slice(&input[21..53]);
                Ok(Self::SetAsset {
                    erc20,
                    asset_id: AccountId::from_bytes(asset_id),
                    max_amount_in: u64::from_be_bytes(input[53..61].try_into().unwrap()),
                    enabled: flag(input[61])?,
                })
            }
            OP_SET_PAIR if input.len() == SET_PAIR_LEN => {
                let mut asset_a = [0u8; 32];
                asset_a.copy_from_slice(&input[1..33]);
                let mut asset_b = [0u8; 32];
                asset_b.copy_from_slice(&input[33..65]);
                Ok(Self::SetPair {
                    asset_a: AccountId::from_bytes(asset_a),
                    asset_b: AccountId::from_bytes(asset_b),
                    base_fee_ppm: u32::from_be_bytes(input[65..69].try_into().unwrap()),
                    max_fee_ppm: u32::from_be_bytes(input[69..73].try_into().unwrap()),
                    enabled: flag(input[73])?,
                    paused: flag(input[74])?,
                })
            }
            OP_SET_PAUSED if input.len() == SET_PAUSED_LEN => Ok(Self::SetPaused {
                paused: flag(input[1])?,
            }),
            OP_SET_ASSET | OP_SET_PAIR | OP_SET_PAUSED => Err(format!(
                "invalid OmniLiquid admin request length: {}",
                input.len()
            )),
            _ => Err(format!(
                "unsupported OmniLiquid admin operation 0x{operation:02x}"
            )),
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::SetAsset {
                erc20,
                asset_id,
                max_amount_in,
                enabled,
            } => {
                let mut out = Vec::with_capacity(SET_ASSET_LEN);
                out.push(OP_SET_ASSET);
                out.extend_from_slice(erc20);
                out.extend_from_slice(asset_id.as_bytes());
                out.extend_from_slice(&max_amount_in.to_be_bytes());
                out.push(u8::from(*enabled));
                out
            }
            Self::SetPair {
                asset_a,
                asset_b,
                base_fee_ppm,
                max_fee_ppm,
                enabled,
                paused,
            } => {
                let mut out = Vec::with_capacity(SET_PAIR_LEN);
                out.push(OP_SET_PAIR);
                out.extend_from_slice(asset_a.as_bytes());
                out.extend_from_slice(asset_b.as_bytes());
                out.extend_from_slice(&base_fee_ppm.to_be_bytes());
                out.extend_from_slice(&max_fee_ppm.to_be_bytes());
                out.push(u8::from(*enabled));
                out.push(u8::from(*paused));
                out
            }
            Self::SetPaused { paused } => vec![OP_SET_PAUSED, u8::from(*paused)],
        }
    }
}

fn flag(value: u8) -> Result<bool, String> {
    match value {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(format!("invalid OmniLiquid boolean flag {value}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_width_requests_round_trip() {
        for operation in [OP_QUOTE_EXACT_IN, OP_SWAP_EXACT_IN] {
            let request = OmniLiquidRequest {
                operation,
                token_in: AccountId::from_bytes([0x11; 32]),
                token_out: AccountId::from_bytes([0x22; 32]),
                amount_in: 42,
                min_amount_out: if operation == OP_SWAP_EXACT_IN { 37 } else { 0 },
            };
            assert_eq!(
                OmniLiquidRequest::decode(&request.encode()).unwrap(),
                request
            );
        }
    }

    #[test]
    fn malformed_requests_fail_closed() {
        assert!(OmniLiquidRequest::decode(&[]).is_err());
        assert!(OmniLiquidRequest::decode(&[0xff]).is_err());
        assert!(OmniLiquidRequest::decode(&[OP_SWAP_EXACT_IN; 80]).is_err());

        let zero = OmniLiquidRequest {
            operation: OP_QUOTE_EXACT_IN,
            token_in: AccountId::from_bytes([1; 32]),
            token_out: AccountId::from_bytes([2; 32]),
            amount_in: 0,
            min_amount_out: 0,
        };
        assert!(OmniLiquidRequest::decode(&zero.encode()).is_err());
    }

    #[test]
    fn admin_operations_round_trip() {
        let ops = [
            OmniAdminOp::SetAsset {
                erc20: [0xab; 20],
                asset_id: AccountId::from_bytes([0x11; 32]),
                max_amount_in: 1_000,
                enabled: true,
            },
            OmniAdminOp::SetPair {
                asset_a: AccountId::from_bytes([0x11; 32]),
                asset_b: AccountId::from_bytes([0x22; 32]),
                base_fee_ppm: 3_000,
                max_fee_ppm: 10_000,
                enabled: true,
                paused: false,
            },
            OmniAdminOp::SetPaused { paused: true },
        ];
        for op in ops {
            assert_eq!(OmniAdminOp::decode(&op.encode()).unwrap(), op);
        }
        assert!(OmniAdminOp::decode(&[OP_SET_ASSET, 0x02]).is_err());
        assert!(OmniAdminOp::decode(&[OP_SET_PAUSED, 0x02]).is_err());
    }
}
