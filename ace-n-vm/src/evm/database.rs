//! revm Database adapter over ACE StateTree.
//!
//! Maps EVM 20-byte addresses to ACE 32-byte AccountIds via the
//! incremental EVM index maintained inside StateTree, and serves
//! account info / storage from the StateTree.

use std::convert::Infallible;

use ace_model::state_tree::StateTree;
use revm::primitives::{keccak256, AccountInfo, Address, Bytecode, Bytes, B256, KECCAK_EMPTY, U256};
use revm::Database;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressNamespace {
    Evm,
    Tron,
}

/// Wei per ACE base unit in the EVM address space. The EVM presents ACE with 18 decimals, as Ethereum
/// wallets and contracts expect, while the ledger keeps 9.
pub const WEI_PER_BASE_UNIT: u64 = 1_000_000_000;

/// VM units per ledger base unit of native ACE for one execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NativeUnits(U256);

impl NativeUnits {
    /// 10^9 wei per base unit in the EVM address space under the 2026-11-20 rules
    /// (`ace_runtime::config::rules_2026_11_20_active`); base units otherwise, and always in the Tron address space.
    pub fn new(namespace: AddressNamespace, rules_2026_11_20: bool) -> Self {
        match (namespace, rules_2026_11_20) {
            (AddressNamespace::Evm, true) => Self(U256::from(WEI_PER_BASE_UNIT)),
            _ => Self(U256::from(1u64)),
        }
    }

    /// A ledger amount of native ACE as the VM sees it.
    pub fn to_vm_amount(self, base_units: u64) -> U256 {
        U256::from(base_units) * self.0
    }

    /// A VM amount of native ACE as the ledger keeps it. Only exact division: an amount that is not a
    /// whole number of base units is refused, never rounded, because rounding would change a signed
    /// amount or create or destroy value.
    pub fn to_base_units(self, amount: U256) -> Result<u64, String> {
        let unit = self.0;
        if amount % unit != U256::ZERO {
            return Err(format!(
                "native amount {amount} is not a whole number of ACE base units (1 base unit = {unit} in this VM)"
            ));
        }
        u64::try_from(amount / unit).map_err(|_| "native amount exceeds u64::MAX base units".to_string())
    }
}

/// Read-only adapter presenting an ACE StateTree as a revm Database.
///
/// Does not modify state — use `Evm::transact()` (not `transact_commit`)
/// and apply the resulting diff to StateTree manually.
///
/// Address resolution uses the O(1) incremental EVM index inside StateTree
/// (no separate AddressIndex build step required).
pub struct AceStateDb<'a> {
    state: &'a StateTree,
    namespace: AddressNamespace,
    units: NativeUnits,
}

impl<'a> AceStateDb<'a> {
    pub fn new(state: &'a StateTree, units: NativeUnits) -> Self {
        Self::with_namespace(state, AddressNamespace::Evm, units)
    }

    pub fn with_namespace(state: &'a StateTree, namespace: AddressNamespace, units: NativeUnits) -> Self {
        Self { state, namespace, units }
    }

    fn resolve_account_id(&self, address: &[u8; 20]) -> Option<ace_model::account::AccountId> {
        match self.namespace {
            AddressNamespace::Evm => self.state.resolve_evm_account_id(address),
            AddressNamespace::Tron => self.state.resolve_tron_account_id(address),
        }
    }
}

impl<'a> Database for AceStateDb<'a> {
    type Error = Infallible;

    fn basic(&mut self, address: Address) -> Result<Option<AccountInfo>, Self::Error> {
        let evm_bytes: [u8; 20] = address.0 .0;
        if crate::token_runtime::mint_for_runtime_erc20_address(self.state, &evm_bytes).is_some() {
            let code = Bytes::from_static(crate::evm::runtime_erc20::RUNTIME_ERC20_STUB);
            return Ok(Some(AccountInfo {
                balance: U256::ZERO,
                nonce: 1,
                code_hash: keccak256(&code),
                code: Some(Bytecode::new_raw(code)),
            }));
        }
        let Some(ace_id) = self.resolve_account_id(&evm_bytes) else {
            return Ok(None);
        };
        let Some(acct) = self.state.get(&ace_id) else {
            return Ok(None);
        };

        let code_hash = acct.code_hash.map(B256::from).unwrap_or(KECCAK_EMPTY);

        let code = acct
            .code
            .as_ref()
            .map(|c| Bytecode::new_raw(c.clone().into()));

        Ok(Some(AccountInfo {
            balance: self.units.to_vm_amount(acct.balance),
            nonce: acct.nonce,
            code_hash,
            code,
        }))
    }

    fn code_by_hash(&mut self, _code_hash: B256) -> Result<Bytecode, Self::Error> {
        // We always provide code in AccountInfo::code, so this is a fallback.
        Ok(Bytecode::new())
    }

    fn storage(&mut self, address: Address, index: U256) -> Result<U256, Self::Error> {
        let evm_bytes: [u8; 20] = address.0 .0;
        let Some(ace_id) = self.resolve_account_id(&evm_bytes) else {
            return Ok(U256::ZERO);
        };

        let slot: [u8; 32] = index.to_be_bytes();
        let value = self.state.get_storage(&ace_id, &slot);
        Ok(U256::from_be_bytes(value))
    }

    fn block_hash(&mut self, number: u64) -> Result<B256, Self::Error> {
        // Deterministic non-zero block hash derived from block number.
        // Prevents EVM contracts from observing an all-zero BLOCKHASH,
        // which could be exploited as a distinguisher or entropy source.
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(b"ACE-BLOCK-HASH-V1");
        hasher.update(number.to_le_bytes());
        let hash = hasher.finalize();
        Ok(B256::from_slice(&hash))
    }
}
