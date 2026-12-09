//! Cross-VM address resolution.
//!
//! Maps a unified ACE id_com (32 bytes) to VM-specific addresses:
//! - EVM:  20-byte address = SHA-256("evm:"  || id_com)[12..32]
//! - TRON: 20-byte address = SHA-256("tron:" || id_com)[12..32]
//! - SVM:  32-byte address = SHA-256("svm:"  || id_com)

use ace_model::account::AccountId;
use ace_model::state_tree::{derive_evm_address, derive_tron_address};
use sha2::{Digest, Sha256};

/// Resolves id_com to VM-specific addresses.
pub struct AddressResolver;

impl AddressResolver {
    /// Derive a 20-byte EVM address from an id_com.
    ///
    /// `SHA-256("evm:" || id_com)[12..32]`
    ///
    /// Delegates to [`ace_model::state_tree::derive_evm_address`] — single
    /// source of truth shared with the incremental index inside StateTree.
    pub fn to_evm_address(id_com: &AccountId) -> [u8; 20] {
        derive_evm_address(id_com)
    }

    /// Derive a 20-byte TRON address from an id_com.
    ///
    /// `SHA-256("tron:" || id_com)[12..32]`
    ///
    /// Delegates to [`ace_model::state_tree::derive_tron_address`].
    pub fn to_tron_address(id_com: &AccountId) -> [u8; 20] {
        derive_tron_address(id_com)
    }

    /// Derive a 32-byte SVM address from an id_com.
    ///
    /// `SHA-256("svm:" || id_com)`
    pub fn to_svm_address(id_com: &AccountId) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"svm:");
        hasher.update(id_com.as_bytes());
        let result = hasher.finalize();

        let mut addr = [0u8; 32];
        addr.copy_from_slice(&result);
        addr
    }

    /// Derive a canonical ACE AccountId from a 20-byte EVM address.
    ///
    /// `SHA-256("ace_from_evm:" || evm_address)`
    ///
    /// This is a deterministic mapping used by the CrossVmCall precompile
    /// so EVM contracts can obtain the ACE-side identity for an EVM address.
    pub fn ace_id_from_evm(evm_address: &[u8; 20]) -> AccountId {
        let mut hasher = Sha256::new();
        hasher.update(b"ace_from_evm:");
        hasher.update(evm_address);
        let result = hasher.finalize();

        let mut id = [0u8; 32];
        id.copy_from_slice(&result);
        AccountId(id)
    }
}

/// Shared Cross-VM address-mapping ops used by EVM precompile `0x0106` and
/// the SVM `cross_vm_call` syscall.
///
/// Input is a one-byte opcode followed by the address payload:
///
/// | Op   | Input (after op byte)           | Output                        |
/// |------|---------------------------------|-------------------------------|
/// | 0x01 | `[u8; 20]` EVM address          | ACE AccountId (32 bytes)      |
/// | 0x02 | `[u8; 32]` ACE AccountId        | EVM address   (20 bytes)      |
/// | 0x03 | `[u8; 32]` ACE AccountId        | SVM address   (32 bytes)      |
pub fn execute_cross_vm_address_ops(input: &[u8]) -> Result<Vec<u8>, String> {
    if input.is_empty() {
        return Err("cross_vm_call: empty input".into());
    }
    match input[0] {
        // 0x01 + [u8; 20] EVM address → ACE AccountId (32 bytes)
        0x01 => {
            if input.len() != 1 + 20 {
                return Err(format!(
                    "cross_vm_call(0x01): expected 21 bytes, got {}",
                    input.len()
                ));
            }
            let mut evm_addr = [0u8; 20];
            evm_addr.copy_from_slice(&input[1..21]);
            let ace_id = AddressResolver::ace_id_from_evm(&evm_addr);
            Ok(ace_id.as_bytes().to_vec())
        }
        // 0x02 + [u8; 32] ACE AccountId → EVM address (20 bytes)
        0x02 => {
            if input.len() != 1 + 32 {
                return Err(format!(
                    "cross_vm_call(0x02): expected 33 bytes, got {}",
                    input.len()
                ));
            }
            let mut id_bytes = [0u8; 32];
            id_bytes.copy_from_slice(&input[1..33]);
            let ace_id = AccountId(id_bytes);
            let evm_addr = AddressResolver::to_evm_address(&ace_id);
            Ok(evm_addr.to_vec())
        }
        // 0x03 + [u8; 32] ACE AccountId → SVM address (32 bytes)
        0x03 => {
            if input.len() != 1 + 32 {
                return Err(format!(
                    "cross_vm_call(0x03): expected 33 bytes, got {}",
                    input.len()
                ));
            }
            let mut id_bytes = [0u8; 32];
            id_bytes.copy_from_slice(&input[1..33]);
            let ace_id = AccountId(id_bytes);
            let svm_addr = AddressResolver::to_svm_address(&ace_id);
            Ok(svm_addr.to_vec())
        }
        op => Err(format!("cross_vm_call: unknown op 0x{op:02x}")),
    }
}
