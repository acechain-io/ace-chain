//! Error types for the RPC layer.

use ace_mempool::error::MempoolError as AdmissionError;

#[derive(Debug, thiserror::Error)]
pub enum RpcError {
    #[error("invalid hex: {0}")]
    InvalidHex(String),

    #[error("account not found: {0}")]
    AccountNotFound(String),

    #[error("block not found")]
    BlockNotFound,

    #[error("mempool error: {0}")]
    MempoolError(String),

    #[error("overloaded: {0}")]
    Overloaded(String),

    #[error("server error: {0}")]
    ServerError(String),

    #[error("invalid parameter: {0}")]
    InvalidParameter(String),

    /// A call reverted. Returned as Ethereum nodes return it (code 3, the revert data in `data`), so clients can
    /// tell a revert from a malformed request and decode the contract's error.
    #[error("execution reverted{}", revert_reason(.0).map(|r| format!(": {r}")).unwrap_or_default())]
    ExecutionReverted(Vec<u8>),
}

/// The message of a Solidity `Error(string)` revert, if the data is one.
fn revert_reason(data: &[u8]) -> Option<String> {
    let body = data.strip_prefix(&[0x08, 0xc3, 0x79, 0xa0][..])?;
    let len_word = body.get(32..64)?;
    if len_word[..24].iter().any(|b| *b != 0) {
        return None;
    }
    let len = u64::from_be_bytes(len_word[24..32].try_into().ok()?) as usize;
    String::from_utf8(body.get(64..64usize.checked_add(len)?)?.to_vec()).ok()
}

impl From<RpcError> for jsonrpsee::types::ErrorObjectOwned {
    fn from(e: RpcError) -> Self {
        match e {
            RpcError::InvalidHex(_) | RpcError::InvalidParameter(_) => {
                jsonrpsee::types::ErrorObject::owned(-32602, e.to_string(), None::<()>)
            }
            RpcError::AccountNotFound(_) | RpcError::BlockNotFound => {
                jsonrpsee::types::ErrorObject::owned(-32001, e.to_string(), None::<()>)
            }
            RpcError::Overloaded(_) => {
                jsonrpsee::types::ErrorObject::owned(-32005, e.to_string(), None::<()>)
            }
            RpcError::ExecutionReverted(ref data) => {
                let data = format!("0x{}", hex::encode(data));
                jsonrpsee::types::ErrorObject::owned(3, e.to_string(), Some(data))
            }
            _ => jsonrpsee::types::ErrorObject::owned(-32603, e.to_string(), None::<()>),
        }
    }
}

impl RpcError {
    pub fn from_mempool_error(error: AdmissionError) -> Self {
        match error {
            AdmissionError::Overloaded { .. }
            | AdmissionError::PoolFull { .. }
            | AdmissionError::EncryptedMempoolFull { .. }
            | AdmissionError::PayerEnvelopeLimit { .. } => Self::Overloaded(error.to_string()),
            AdmissionError::StaleNonce { .. }
            | AdmissionError::FutureNonceGap { .. }
            | AdmissionError::InsufficientEnvelopeBalance { .. }
            | AdmissionError::FutureQueueFull { .. }
            | AdmissionError::SenderNonceConflict { .. }
            | AdmissionError::DuplicateTransaction(_) => Self::InvalidParameter(error.to_string()),
            _ => Self::MempoolError(error.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::RpcError;

    /// 2026-11-18: a revert came back as -32602 "invalid parameter" with its data in the text, so clients could not
    /// tell it from a malformed request nor decode the contract's error. It is code 3 with the data in `data`.
    #[test]
    fn a_revert_is_code_3_with_its_reason_and_data() {
        // Error("nope")
        let data = hex::decode(concat!(
            "08c379a0",
            "0000000000000000000000000000000000000000000000000000000000000020",
            "0000000000000000000000000000000000000000000000000000000000000004",
            "6e6f706500000000000000000000000000000000000000000000000000000000"
        ))
        .unwrap();
        let object = jsonrpsee::types::ErrorObjectOwned::from(RpcError::ExecutionReverted(data.clone()));
        assert_eq!(object.code(), 3);
        assert_eq!(object.message(), "execution reverted: nope");
        assert_eq!(object.data().map(|d| d.get().to_string()), Some(format!("\"0x{}\"", hex::encode(&data))));

        // A custom error has no text: the data alone tells it.
        let custom = jsonrpsee::types::ErrorObjectOwned::from(RpcError::ExecutionReverted(vec![0xfb, 0xd0, 0x65, 0x6a]));
        assert_eq!(custom.message(), "execution reverted");
        assert_eq!(custom.data().map(|d| d.get().to_string()), Some("\"0xfbd0656a\"".to_string()));
    }

    /// `ace_sendEncryptedTransaction` (rpc-docs): a full encrypted mempool and the per-payer envelope limit are
    /// -32005; a nonce gap and insufficient balance for inclusion fees are -32602. They were all -32603.
    #[test]
    fn envelope_admission_errors_map_to_the_documented_codes() {
        use ace_mempool::error::MempoolError;
        let code = |e: MempoolError| jsonrpsee::types::ErrorObjectOwned::from(RpcError::from_mempool_error(e)).code();
        assert_eq!(code(MempoolError::EncryptedMempoolFull { max_bytes: 1 }), -32005);
        assert_eq!(code(MempoolError::PayerEnvelopeLimit { payer: [0; 32], max: 16 }), -32005);
        assert_eq!(code(MempoolError::InsufficientEnvelopeBalance { balance: 0, reserved: 0, fee: 1 }), -32602);
        assert_eq!(
            code(MempoolError::FutureNonceGap { sender: [0; 32], expected: 1, got: 2, max_gap: 0 }),
            -32602
        );
    }
}
