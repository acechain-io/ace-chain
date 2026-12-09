//! ACE-GF SVM syscalls.
//!
//! With feature `mock-precompile`: return a mock marker for all syscalls.
//! Without it (Phase-1 honest behavior):
//! - `ResolveEvmAddress` derives a 20-byte EVM address via [`AddressResolver`]
//! - `CrossVmCallSyscall` supports the same 0x01/0x02/0x03 address-mapping ops
//!   as the EVM CrossVmCall precompile
//! - `AttestCheck` and `IdComVerifySyscall` fail closed after rejecting empty input

#[cfg(not(feature = "mock-precompile"))]
use crate::cross_vm::{execute_cross_vm_address_ops, AddressResolver};
#[cfg(not(feature = "mock-precompile"))]
use ace_model::account::AccountId;

/// Mock marker returned when `mock-precompile` is enabled.
#[cfg(feature = "mock-precompile")]
const MOCK_MARKER: &[u8] = &[0xFF, 0x00];

/// Trait for an ACE-GF SVM syscall.
pub trait AceSyscall: Send + Sync {
    /// Syscall name (used for logging and dispatch).
    fn name(&self) -> &str;
    /// Execute the syscall. Returns output bytes on success.
    fn execute(&self, input: &[u8]) -> Result<Vec<u8>, String>;
}

/// Fail-closed helper: reject empty input, then Err (never Ok for crypto verify).
#[cfg(not(feature = "mock-precompile"))]
fn fail_closed_syscall(name: &str, input: &[u8]) -> Result<Vec<u8>, String> {
    if input.is_empty() {
        return Err(format!("{name}: empty input"));
    }
    Err(format!("ACE syscall {name} unavailable (not configured)"))
}

/// Verify an attestation check within an SVM program.
pub struct AttestCheck;
impl AceSyscall for AttestCheck {
    fn name(&self) -> &str {
        "attest_check"
    }
    fn execute(&self, input: &[u8]) -> Result<Vec<u8>, String> {
        #[cfg(feature = "mock-precompile")]
        {
            let _ = input;
            tracing::warn!("mock syscall attest_check — NOT production safe");
            return Ok(MOCK_MARKER.to_vec());
        }
        #[cfg(not(feature = "mock-precompile"))]
        {
            fail_closed_syscall("attest_check", input)
        }
    }
}

/// Verify an identity commitment within an SVM program.
pub struct IdComVerifySyscall;
impl AceSyscall for IdComVerifySyscall {
    fn name(&self) -> &str {
        "id_com_verify"
    }
    fn execute(&self, input: &[u8]) -> Result<Vec<u8>, String> {
        #[cfg(feature = "mock-precompile")]
        {
            let _ = input;
            tracing::warn!("mock syscall id_com_verify — NOT production safe");
            return Ok(MOCK_MARKER.to_vec());
        }
        #[cfg(not(feature = "mock-precompile"))]
        {
            fail_closed_syscall("id_com_verify", input)
        }
    }
}

/// Cross-VM call bridge from SVM (address-mapping ops 0x01/0x02/0x03).
pub struct CrossVmCallSyscall;
impl AceSyscall for CrossVmCallSyscall {
    fn name(&self) -> &str {
        "cross_vm_call"
    }
    fn execute(&self, input: &[u8]) -> Result<Vec<u8>, String> {
        #[cfg(feature = "mock-precompile")]
        {
            let _ = input;
            tracing::warn!("mock syscall cross_vm_call — NOT production safe");
            return Ok(MOCK_MARKER.to_vec());
        }
        #[cfg(not(feature = "mock-precompile"))]
        {
            execute_cross_vm_address_ops(input)
        }
    }
}

/// Resolve an id_com to an EVM address from SVM context.
pub struct ResolveEvmAddress;
impl AceSyscall for ResolveEvmAddress {
    fn name(&self) -> &str {
        "resolve_evm_address"
    }
    fn execute(&self, input: &[u8]) -> Result<Vec<u8>, String> {
        #[cfg(feature = "mock-precompile")]
        {
            let _ = input;
            tracing::warn!("mock syscall resolve_evm_address — NOT production safe");
            return Ok(MOCK_MARKER.to_vec());
        }
        #[cfg(not(feature = "mock-precompile"))]
        {
            if input.len() != 32 {
                return Err(format!(
                    "resolve_evm_address: expected 32-byte id_com, got {}",
                    input.len()
                ));
            }
            let mut id_bytes = [0u8; 32];
            id_bytes.copy_from_slice(input);
            let ace_id = AccountId(id_bytes);
            let evm_addr = AddressResolver::to_evm_address(&ace_id);
            Ok(evm_addr.to_vec())
        }
    }
}

/// All 4 ACE-GF SVM syscalls.
pub fn all_syscalls() -> Vec<Box<dyn AceSyscall>> {
    vec![
        Box::new(AttestCheck),
        Box::new(IdComVerifySyscall),
        Box::new(CrossVmCallSyscall),
        Box::new(ResolveEvmAddress),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(not(feature = "mock-precompile"))]
    fn resolve_evm_matches_address_resolver() {
        let id_com = [0x42u8; 32];
        let ace_id = AccountId(id_com);
        let expected = AddressResolver::to_evm_address(&ace_id);

        let out = ResolveEvmAddress.execute(&id_com).unwrap();
        assert_eq!(out.len(), 20);
        assert_eq!(out, expected.to_vec());
        assert_eq!(ResolveEvmAddress.execute(&id_com).unwrap(), out);
    }

    #[test]
    #[cfg(not(feature = "mock-precompile"))]
    fn resolve_evm_rejects_bad_length() {
        let err = ResolveEvmAddress.execute(&[]).unwrap_err();
        assert!(err.contains("expected 32-byte"), "{err}");
        let err = ResolveEvmAddress.execute(&[0u8; 20]).unwrap_err();
        assert!(err.contains("expected 32-byte"), "{err}");
    }

    #[test]
    #[cfg(not(feature = "mock-precompile"))]
    fn attest_and_id_com_fail_closed() {
        let err = AttestCheck.execute(&[0x01]).unwrap_err();
        assert!(
            err.contains("unavailable") || err.contains("not configured"),
            "{err}"
        );
        assert!(AttestCheck.execute(&[]).unwrap_err().contains("empty"));

        let err = IdComVerifySyscall.execute(&[0xAA; 32]).unwrap_err();
        assert!(
            err.contains("unavailable") || err.contains("not configured"),
            "{err}"
        );
        assert!(IdComVerifySyscall
            .execute(&[])
            .unwrap_err()
            .contains("empty"));
    }

    #[test]
    #[cfg(not(feature = "mock-precompile"))]
    fn cross_vm_call_syscall_address_ops() {
        let mut input = vec![0x01];
        input.extend_from_slice(&[0xAA; 20]);
        let ace = CrossVmCallSyscall.execute(&input).unwrap();
        assert_eq!(ace.len(), 32);

        let mut input2 = vec![0x02];
        input2.extend_from_slice(&ace);
        let evm = CrossVmCallSyscall.execute(&input2).unwrap();
        assert_eq!(evm.len(), 20);

        let err = CrossVmCallSyscall.execute(&[0xFF]).unwrap_err();
        assert!(err.contains("unknown op"), "{err}");
    }
}
