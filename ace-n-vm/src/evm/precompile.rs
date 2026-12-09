//! ACE-GF EVM precompiles (addresses 0x0100–0x0107).
//!
//! With feature `mock-precompile`: return a mock marker for stub precompiles
//! (0x0100–0x0105) so existing dev/test flows keep working.
//!
//! Without it (Phase-1 honest behavior):
//! - `0x0101 ContextDerive` and `0x0104 MultisigDerive` are real SHA-256 derives
//! - crypto-verify ops (`0x0100`, `0x0102`, `0x0103`, `0x0105`) parse a minimal
//!   ABI then fail closed with a stable "unavailable" / "not configured" error
//! - **0x0106 (CrossVmCall)** and **0x0107 (ResolveSvmAddress)** perform
//!   stateless, deterministic SHA-256 address derivation via
//!   [`crate::cross_vm::AddressResolver`].

use crate::cross_vm::{execute_cross_vm_address_ops, AddressResolver};
use ace_model::account::AccountId;
use revm::primitives::{
    db::Database, Address, Bytes, Env, Precompile, PrecompileError, PrecompileErrors,
    PrecompileOutput, PrecompileResult, StatefulPrecompile,
};
use revm::ContextPrecompile;
use sha2::{Digest, Sha256};

/// Precompile address range start.
pub const PRECOMPILE_BASE: u16 = 0x0100;

/// Domain separator for context_derive.
const CONTEXT_DERIVE_DOMAIN: &[u8] = b"ace:context_derive:v1";
/// Domain separator for multisig_derive.
const MULTISIG_DERIVE_DOMAIN: &[u8] = b"ace:multisig_derive:v1";

/// Mock marker returned when `mock-precompile` is enabled.
#[cfg(feature = "mock-precompile")]
const MOCK_MARKER: &[u8] = &[0xFF, 0x00];

/// Trait for an ACE-GF EVM precompile.
pub trait AcePrecompile: Send + Sync {
    /// Precompile address (0x0100–0x0107).
    fn address(&self) -> u16;
    /// Human-readable name.
    fn name(&self) -> &str;
    /// Execute the precompile. Returns output bytes on success.
    fn execute(&self, input: &[u8]) -> Result<Vec<u8>, String>;
}

/// Fail-closed helper: reject empty / truncated input, then Err (never Ok).
#[cfg(not(feature = "mock-precompile"))]
fn fail_closed_verify(name: &str, input: &[u8], min_len: usize) -> Result<Vec<u8>, String> {
    if input.is_empty() {
        return Err(format!("{name}: empty input"));
    }
    if input.len() < min_len {
        return Err(format!(
            "{name}: truncated input (expected at least {min_len} bytes, got {})",
            input.len()
        ));
    }
    Err(format!(
        "ACE precompile {name} unavailable (not configured)"
    ))
}

/// `SHA-256("ace:context_derive:v1" || input)` → last 20 bytes (EVM address).
pub fn context_derive_hash(input: &[u8]) -> [u8; 20] {
    let mut hasher = Sha256::new();
    hasher.update(CONTEXT_DERIVE_DOMAIN);
    hasher.update(input);
    let digest = hasher.finalize();
    let mut out = [0u8; 20];
    out.copy_from_slice(&digest[12..32]);
    out
}

/// Parse multisig_derive input and return the 32-byte commitment.
///
/// Wire format: `[threshold:u8][chain:u8][n:u8][n * 32 id_coms]`.
/// id_coms are sorted lexicographically before hashing:
/// `SHA-256("ace:multisig_derive:v1" || threshold || chain || sorted ids)`.
pub fn multisig_derive_hash(input: &[u8]) -> Result<[u8; 32], String> {
    if input.len() < 3 {
        return Err(format!(
            "multisig_derive: truncated header (expected at least 3 bytes, got {})",
            input.len()
        ));
    }
    let threshold = input[0];
    let chain = input[1];
    let n = input[2] as usize;
    let expected = 3 + n * 32;
    if input.len() != expected {
        return Err(format!(
            "multisig_derive: expected {expected} bytes for n={n}, got {}",
            input.len()
        ));
    }
    let mut ids: Vec<[u8; 32]> = Vec::with_capacity(n);
    for i in 0..n {
        let start = 3 + i * 32;
        let mut id = [0u8; 32];
        id.copy_from_slice(&input[start..start + 32]);
        ids.push(id);
    }
    ids.sort_unstable();

    let mut hasher = Sha256::new();
    hasher.update(MULTISIG_DERIVE_DOMAIN);
    hasher.update([threshold]);
    hasher.update([chain]);
    for id in &ids {
        hasher.update(id);
    }
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Ok(out)
}

/// 0x0100: Verify an identity commitment (fail-closed until verifier wired).
pub struct IdComVerify;
impl AcePrecompile for IdComVerify {
    fn address(&self) -> u16 {
        0x0100
    }
    fn name(&self) -> &str {
        "id_com_verify"
    }
    fn execute(&self, input: &[u8]) -> Result<Vec<u8>, String> {
        #[cfg(feature = "mock-precompile")]
        {
            let _ = input;
            tracing::warn!("mock precompile id_com_verify — NOT production safe");
            return Ok(MOCK_MARKER.to_vec());
        }
        #[cfg(not(feature = "mock-precompile"))]
        {
            // Minimal ABI: id_com (32 bytes); proof may follow.
            fail_closed_verify("id_com_verify", input, 32)
        }
    }
}

/// 0x0101: Derive context address from inputs.
pub struct ContextDerive;
impl AcePrecompile for ContextDerive {
    fn address(&self) -> u16 {
        0x0101
    }
    fn name(&self) -> &str {
        "context_derive"
    }
    fn execute(&self, input: &[u8]) -> Result<Vec<u8>, String> {
        #[cfg(feature = "mock-precompile")]
        {
            let _ = input;
            tracing::warn!("mock precompile context_derive — NOT production safe");
            return Ok(MOCK_MARKER.to_vec());
        }
        #[cfg(not(feature = "mock-precompile"))]
        {
            Ok(context_derive_hash(input).to_vec())
        }
    }
}

/// 0x0102: Check admin factor credentials (fail-closed until verifier wired).
pub struct AdminFactorCheck;
impl AcePrecompile for AdminFactorCheck {
    fn address(&self) -> u16 {
        0x0102
    }
    fn name(&self) -> &str {
        "admin_factor_check"
    }
    fn execute(&self, input: &[u8]) -> Result<Vec<u8>, String> {
        #[cfg(feature = "mock-precompile")]
        {
            let _ = input;
            tracing::warn!("mock precompile admin_factor_check — NOT production safe");
            return Ok(MOCK_MARKER.to_vec());
        }
        #[cfg(not(feature = "mock-precompile"))]
        {
            // Minimal ABI: non-empty path_id.
            fail_closed_verify("admin_factor_check", input, 1)
        }
    }
}

/// 0x0103: Batch verify zkACE proofs (fail-closed until verifier wired).
pub struct ZkAceBatchVerify;
impl AcePrecompile for ZkAceBatchVerify {
    fn address(&self) -> u16 {
        0x0103
    }
    fn name(&self) -> &str {
        "zkace_batch_verify"
    }
    fn execute(&self, input: &[u8]) -> Result<Vec<u8>, String> {
        #[cfg(feature = "mock-precompile")]
        {
            let _ = input;
            tracing::warn!("mock precompile zkace_batch_verify — NOT production safe");
            return Ok(MOCK_MARKER.to_vec());
        }
        #[cfg(not(feature = "mock-precompile"))]
        {
            // Minimal ABI: at least one 32-byte commitment/proof chunk.
            fail_closed_verify("zkace_batch_verify", input, 32)
        }
    }
}

/// 0x0104: Derive multi-signature commitment.
pub struct MultisigDerive;
impl AcePrecompile for MultisigDerive {
    fn address(&self) -> u16 {
        0x0104
    }
    fn name(&self) -> &str {
        "multisig_derive"
    }
    fn execute(&self, input: &[u8]) -> Result<Vec<u8>, String> {
        #[cfg(feature = "mock-precompile")]
        {
            let _ = input;
            tracing::warn!("mock precompile multisig_derive — NOT production safe");
            return Ok(MOCK_MARKER.to_vec());
        }
        #[cfg(not(feature = "mock-precompile"))]
        {
            Ok(multisig_derive_hash(input)?.to_vec())
        }
    }
}

/// 0x0105: Verify multi-signature (fail-closed until verifier wired).
pub struct MultisigVerify;
impl AcePrecompile for MultisigVerify {
    fn address(&self) -> u16 {
        0x0105
    }
    fn name(&self) -> &str {
        "multisig_verify"
    }
    fn execute(&self, input: &[u8]) -> Result<Vec<u8>, String> {
        #[cfg(feature = "mock-precompile")]
        {
            let _ = input;
            tracing::warn!("mock precompile multisig_verify — NOT production safe");
            return Ok(MOCK_MARKER.to_vec());
        }
        #[cfg(not(feature = "mock-precompile"))]
        {
            // Minimal ABI: multisig commitment address (32 bytes); attestations may follow.
            fail_closed_verify("multisig_verify", input, 32)
        }
    }
}

/// 0x0106: Cross-VM address resolution precompile.
///
/// Stateless, deterministic address derivation between EVM, ACE, and SVM
/// address spaces. See [`execute_cross_vm_address_ops`].
pub struct CrossVmCall;
impl AcePrecompile for CrossVmCall {
    fn address(&self) -> u16 {
        0x0106
    }
    fn name(&self) -> &str {
        "cross_vm_call"
    }
    fn execute(&self, input: &[u8]) -> Result<Vec<u8>, String> {
        execute_cross_vm_address_ops(input)
    }
}

/// 0x0107: Resolve an id_com (32 bytes) to its SVM program address (32 bytes).
///
/// Input:  `[u8; 32]` — ACE AccountId (id_com).
/// Output: `[u8; 32]` — deterministic SVM address via `SHA-256("svm:" || id_com)`.
pub struct ResolveSvmAddress;
impl AcePrecompile for ResolveSvmAddress {
    fn address(&self) -> u16 {
        0x0107
    }
    fn name(&self) -> &str {
        "resolve_svm_address"
    }
    fn execute(&self, input: &[u8]) -> Result<Vec<u8>, String> {
        if input.len() != 32 {
            return Err(format!(
                "resolve_svm_address: expected 32 bytes, got {}",
                input.len()
            ));
        }
        let mut id_bytes = [0u8; 32];
        id_bytes.copy_from_slice(input);
        let ace_id = AccountId(id_bytes);
        let svm_addr = AddressResolver::to_svm_address(&ace_id);
        Ok(svm_addr.to_vec())
    }
}

/// All 8 ACE-GF EVM precompiles.
pub fn all_precompiles() -> Vec<Box<dyn AcePrecompile>> {
    vec![
        Box::new(IdComVerify),
        Box::new(ContextDerive),
        Box::new(AdminFactorCheck),
        Box::new(ZkAceBatchVerify),
        Box::new(MultisigDerive),
        Box::new(MultisigVerify),
        Box::new(CrossVmCall),
        Box::new(ResolveSvmAddress),
    ]
}

/// Gas cost: 100 base + 3 per input byte.
const ACE_PRECOMPILE_BASE_GAS: u64 = 100;
const ACE_PRECOMPILE_PER_BYTE_GAS: u64 = 3;

/// Wrapper that adapts an [`AcePrecompile`] to revm's [`StatefulPrecompile`].
struct AcePrecompileAdapter {
    inner: Box<dyn AcePrecompile>,
}

impl StatefulPrecompile for AcePrecompileAdapter {
    fn call(&self, bytes: &Bytes, gas_limit: u64, _env: &Env) -> PrecompileResult {
        let gas_cost = ACE_PRECOMPILE_BASE_GAS + ACE_PRECOMPILE_PER_BYTE_GAS * bytes.len() as u64;
        if gas_cost > gas_limit {
            return Err(PrecompileErrors::Error(PrecompileError::OutOfGas));
        }
        match self.inner.execute(bytes) {
            Ok(output) => Ok(PrecompileOutput::new(gas_cost, Bytes::from(output))),
            Err(msg) => Err(PrecompileErrors::Error(PrecompileError::other(msg))),
        }
    }
}

/// The ACE precompiles at their EVM addresses, as revm registers them. Transaction
/// execution and the eth_call / eth_estimateGas simulation both register this set,
/// so a simulation runs the same precompiles as the transaction it predicts.
pub fn revm_precompiles<DB: Database>() -> Vec<(Address, ContextPrecompile<DB>)> {
    all_precompiles()
        .into_iter()
        .map(|p| {
            let mut addr_bytes = [0u8; 20];
            let raw = p.address();
            addr_bytes[18] = (raw >> 8) as u8;
            addr_bytes[19] = raw as u8;
            let adapter = AcePrecompileAdapter { inner: p };
            (
                Address::from(addr_bytes),
                ContextPrecompile::Ordinary(Precompile::new_stateful(adapter)),
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(not(feature = "mock-precompile"))]
    fn context_derive_golden_vector() {
        let input = b"tuple-v1";
        let mut hasher = Sha256::new();
        hasher.update(b"ace:context_derive:v1");
        hasher.update(input);
        let digest = hasher.finalize();
        let expected = &digest[12..32];

        let out = ContextDerive.execute(input).unwrap();
        assert_eq!(out.len(), 20);
        assert_eq!(out, expected);
        // Deterministic.
        assert_eq!(ContextDerive.execute(input).unwrap(), out);
    }

    #[test]
    #[cfg(not(feature = "mock-precompile"))]
    fn multisig_derive_golden_vector_sorts_ids() {
        let id_a = [0x01u8; 32];
        let id_b = [0x02u8; 32];
        // Unsorted on the wire (b then a); hash must use sorted order (a then b).
        let mut input = vec![2u8, 1u8, 2u8]; // threshold=2, chain=1, n=2
        input.extend_from_slice(&id_b);
        input.extend_from_slice(&id_a);

        let mut hasher = Sha256::new();
        hasher.update(b"ace:multisig_derive:v1");
        hasher.update([2u8]);
        hasher.update([1u8]);
        hasher.update(id_a);
        hasher.update(id_b);
        let expected = hasher.finalize().to_vec();

        let out = MultisigDerive.execute(&input).unwrap();
        assert_eq!(out.len(), 32);
        assert_eq!(out, expected);

        // Same set in already-sorted order must match.
        let mut sorted_input = vec![2u8, 1u8, 2u8];
        sorted_input.extend_from_slice(&id_a);
        sorted_input.extend_from_slice(&id_b);
        assert_eq!(MultisigDerive.execute(&sorted_input).unwrap(), out);
    }

    #[test]
    #[cfg(not(feature = "mock-precompile"))]
    fn multisig_derive_rejects_truncated() {
        let err = MultisigDerive.execute(&[1, 0]).unwrap_err();
        assert!(
            err.contains("truncated") || err.contains("expected"),
            "{err}"
        );

        let err = MultisigDerive.execute(&[1, 0, 1]).unwrap_err(); // n=1 but missing id
        assert!(err.contains("expected"), "{err}");
    }

    #[test]
    #[cfg(not(feature = "mock-precompile"))]
    fn verify_ops_fail_closed_never_ok() {
        let cases: &[(&dyn AcePrecompile, &[u8])] = &[
            (&IdComVerify, &[0xAA; 32]),
            (&IdComVerify, &[0xAA; 64]),
            (&AdminFactorCheck, &[0x01]),
            (&ZkAceBatchVerify, &[0xBB; 32]),
            (&MultisigVerify, &[0xCC; 32]),
        ];
        for (pc, input) in cases {
            let err = pc.execute(input).unwrap_err();
            assert!(
                err.contains("unavailable") || err.contains("not configured"),
                "{}: {err}",
                pc.name()
            );
        }
    }

    #[test]
    #[cfg(not(feature = "mock-precompile"))]
    fn verify_ops_reject_empty_and_truncated() {
        assert!(IdComVerify.execute(&[]).unwrap_err().contains("empty"));
        assert!(IdComVerify
            .execute(&[0u8; 16])
            .unwrap_err()
            .contains("truncated"));
        assert!(AdminFactorCheck.execute(&[]).unwrap_err().contains("empty"));
        assert!(ZkAceBatchVerify.execute(&[]).unwrap_err().contains("empty"));
        assert!(ZkAceBatchVerify
            .execute(&[0u8; 8])
            .unwrap_err()
            .contains("truncated"));
        assert!(MultisigVerify.execute(&[]).unwrap_err().contains("empty"));
        assert!(MultisigVerify
            .execute(&[0u8; 8])
            .unwrap_err()
            .contains("truncated"));
    }
}
