//! Optional token ledger backend for native Move entrypoints.
//!
//! `ace-mvm` cannot depend on `ace-n-vm` (cycle: n-vm registers Move). The
//! dispatcher injects a [`TokenLedger`] that forwards to `token_runtime`.

use ace_engine::receipt::StateChange;
use ace_model::account::AccountId;
use ace_model::state_tree::StateTree;

/// Fail-closed oAsset transfer surface used by Move `token_transfer`.
pub trait TokenLedger: Send + Sync {
    fn transfer_between_owners(
        &self,
        state: &mut StateTree,
        mint: &[u8; 32],
        from: &AccountId,
        to: &AccountId,
        amount: u64,
    ) -> Result<Vec<StateChange>, String>;
}
