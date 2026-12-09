//! Re-export of VM abstractions from ace-engine.
//!
//! The n-VM dispatcher uses the trait definitions from ace-engine,
//! allowing any crate to implement VmEngine without circular dependencies.

pub use ace_engine::{ExecutionHook, VmEngine, VmExecutionError, VmId, VmLog, VmReceipt};

/// HFI Pay hook — for backward compatibility.
/// Re-export ExecutionHook as HfiPayHook for existing code.
pub use ace_engine::ExecutionHook as HfiPayHook;

/// Consensus hook for the native Private Note opcode.
///
/// The hook owns the production proof verifier. Keeping it outside the generic
/// native executor guarantees that opaque Note proof bytes can never mutate
/// state unless a node explicitly configures the consensus-approved verifier.
pub trait PrivateNoteHook: Send + Sync {
    fn execute(
        &self,
        state: &mut ace_model::state_tree::StateTree,
        tx: &ace_runtime::types::transaction::Transaction,
    ) -> Result<VmReceipt, String>;
}
