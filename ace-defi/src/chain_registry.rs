//! External chain registry.
//!
//! The single source of truth for every chain ACE bridges to. The seven original chains (Ethereum, Solana, Bitcoin,
//! Tron, BSC, Base, Aptos) are built-in records: constants in this file, never written to state, so a chain that
//! registers nothing behaves exactly as before. Every other chain is a [`ChainRecord`] the genesis founder registers
//! with a `BridgeAdmin` transaction and that lives in the state tree from that block on.
//!
//! Records are immutable once registered; only the pause
//! flags change, and they are kept in a separate overlay so built-in chains can be paused too.

use std::sync::OnceLock;

use ace_model::account::AccountId;
use ace_model::state_tree::StateTree;
use serde::{Deserialize, Serialize};

use crate::canonical::{domain_slot, get_record, put_record};
use crate::destination::{
    DestinationRegistry, LEAF_SCHEME_WORD32, SIG_SCHEME_ED25519, SIG_SCHEME_SECP256K1, TX_HASH_SCHEME_RAW,
    TX_HASH_SCHEME_SHA256_SIGNATURE,
};
use crate::error::BridgeError;
use crate::types::{ExternalAsset, ExternalChain};

/// `BRIDGE_ADMIN` kinds 1 to 9 are taken (assets, relayers, destinations, AMM controls, intents).
pub const BRIDGE_ADMIN_REGISTER_CHAIN: u8 = 10;
pub const BRIDGE_ADMIN_SET_CHAIN_FLAGS: u8 = 11;
/// Kinds 12 to 14 are taken (account freeze, relayer risk and revocation).
pub const BRIDGE_ADMIN_SET_CHAIN_VAULT: u8 = 15;
/// The founder records that a chain's vault froze, with its last committed withdrawals root.
pub const BRIDGE_ADMIN_SET_VAULT_FROZEN: u8 = 16;

/// IDs 1 to 7 are the built-in chains, 8 to 99 are reserved for future built-ins, dynamic chains start here.
pub const FIRST_DYNAMIC_CHAIN_ID: u32 = 100;
pub const MAX_DYNAMIC_CHAINS: usize = 1024;
pub const MAX_ASSET_KINDS: usize = 8;
pub const MAX_CHAIN_NAME_LEN: usize = 24;

/// Leaf scheme for the built-in 20-byte EVM layout. Never stored in a destination profile.
pub const LEAF_SCHEME_EVM20: u8 = 1;

const CHAIN_RECORD_DOMAIN: &[u8] = b"ace-defi:chain-record:v1:";
const CHAIN_FLAGS_DOMAIN: &[u8] = b"ace-defi:chain-flags:v1:";
const CHAIN_VAULT_DOMAIN: &[u8] = b"ace-defi:chain-vault:v1:";
const CHAIN_FROZEN_VAULT_DOMAIN: &[u8] = b"ace-defi:chain-frozen-vault:v1:";
const CHAIN_NAME_DOMAIN: &[u8] = b"ace-defi:chain-name:v1:";
const CHAIN_INDEX_DOMAIN: &[u8] = b"ace-defi:chain-index:v1";

/// Numeric identity of an external chain: immutable, unique, and the only chain input to a minted asset's id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ChainId(pub u32);

impl ChainId {
    pub fn is_builtin(self) -> bool {
        (1..=7).contains(&self.0)
    }
}

/// How a chain's vault encodes Phase B leaves and what its addresses look like.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChainFamily {
    /// 20-byte addresses; `AceEvmVault` leaves and the shared EVM L2 statement.
    Evm20,
    /// 32-byte address words; `LEAF_SCHEME_WORD32`, statement domain given by the record.
    Word32,
    /// Built-in only: Tron (its own statement and 21-byte base58 form).
    Tron,
    /// Built-in only: Bitcoin (not a vault chain; destinations are scripts).
    Bitcoin,
}

/// One kind of asset a chain can hold. `kind` 0 is always the native coin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetKindSpec {
    pub kind: u8,
    /// Display name only (`erc20`, `spl`); it never enters an asset's label.
    pub label: String,
    /// Length of the asset identifier in bytes: 0 for the native coin, 20 or 32 for a token.
    pub id_len: u8,
    /// External decimals of the native coin. Tokens leave this empty: their mapping carries the decimals.
    pub native_decimals: Option<u8>,
    /// True when an original `ExternalAsset` variant already writes this asset (so the generic form is refused).
    pub legacy: bool,
}

/// Phase B parameters of a destination vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhaseBSpec {
    pub leaf_scheme: u8,
    pub statement_domain: [u8; 32],
    pub sig_scheme: u8,
    pub tx_hash_scheme: u8,
    pub deposit_tree: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainRecord {
    pub id: ChainId,
    /// `^[a-z][a-z0-9-]{1,23}$`. Feeds the Phase B destination domain; never a minted asset's id.
    pub name: String,
    pub family: ChainFamily,
    /// Withdrawal destination length in bytes. 0 means a Bitcoin script (built-in Bitcoin only).
    pub address_len: u8,
    pub asset_kinds: Vec<AssetKindSpec>,
    /// `None` for chains whose Phase B parameters are not carried here: built-in Word32 chains read the destination
    /// profile registered for them (as before), Tron and Bitcoin are fixed in code.
    pub phase_b: Option<PhaseBSpec>,
    pub deposit_paused: bool,
    pub withdraw_paused: bool,
    /// Block the chain was registered in (0 for built-ins). Display and audit only.
    pub registered_slot: u64,
    pub builtin: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
struct ChainFlags {
    deposit_paused: bool,
    withdraw_paused: bool,
}

/// A chain's vault after it froze: the last withdrawals root it committed and the number of leaves
/// under that root. Leaves at or past `leaf_count` can never be paid by the vault and are refundable on ACE.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrozenVault {
    pub withdrawals_root: [u8; 32],
    pub leaf_count: u64,
}

/// What a withdrawal destination must look like.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressRule {
    Fixed(usize),
    BitcoinScript,
}

fn keccak256(data: &[u8]) -> [u8; 32] {
    use tiny_keccak::{Hasher, Keccak};
    let mut hasher = Keccak::v256();
    hasher.update(data);
    let mut out = [0u8; 32];
    hasher.finalize(&mut out);
    out
}

/// The statement domain every EVM L2 vault shares.
pub fn evm_statement_domain() -> [u8; 32] {
    keccak256(crate::phase_b_egress::ETH_L2_STATEMENT_DOMAIN_STR)
}

fn kind(kind: u8, label: &str, id_len: u8, native_decimals: Option<u8>, legacy: bool) -> AssetKindSpec {
    AssetKindSpec { kind, label: label.to_string(), id_len, native_decimals, legacy }
}

fn builtin(
    id: u32,
    name: &str,
    family: ChainFamily,
    address_len: u8,
    asset_kinds: Vec<AssetKindSpec>,
    phase_b: Option<PhaseBSpec>,
) -> ChainRecord {
    ChainRecord {
        id: ChainId(id),
        name: name.to_string(),
        family,
        address_len,
        asset_kinds,
        phase_b,
        deposit_paused: false,
        withdraw_paused: false,
        registered_slot: 0,
        builtin: true,
    }
}

fn evm_phase_b() -> PhaseBSpec {
    PhaseBSpec {
        leaf_scheme: LEAF_SCHEME_EVM20,
        statement_domain: evm_statement_domain(),
        sig_scheme: SIG_SCHEME_SECP256K1,
        tx_hash_scheme: TX_HASH_SCHEME_RAW,
        deposit_tree: true,
    }
}

/// The seven original chains. Their values are checked against the legacy functions by the equivalence tests.
fn builtin_table() -> &'static [ChainRecord] {
    static TABLE: OnceLock<Vec<ChainRecord>> = OnceLock::new();
    TABLE.get_or_init(|| {
        vec![
            builtin(1, "ethereum", ChainFamily::Evm20, 20, vec![kind(0, "native", 0, Some(18), true), kind(1, "erc20", 20, None, true)], Some(evm_phase_b())),
            builtin(2, "solana", ChainFamily::Word32, 32, vec![kind(0, "native", 0, Some(9), true), kind(2, "spl", 32, None, true)], None),
            builtin(3, "bitcoin", ChainFamily::Bitcoin, 0, vec![kind(0, "native", 0, Some(8), true)], None),
            builtin(4, "tron", ChainFamily::Tron, 20, vec![kind(0, "native", 0, Some(6), true), kind(3, "trc20", 20, None, true)], None),
            builtin(5, "bsc", ChainFamily::Evm20, 20, vec![kind(0, "native", 0, Some(18), true), kind(4, "bep20", 20, None, true)], Some(evm_phase_b())),
            // Base has no original token variant: its ERC-20s are written with the generic `Registered` form.
            builtin(6, "base", ChainFamily::Evm20, 20, vec![kind(0, "native", 0, Some(18), true), kind(1, "erc20", 20, None, false)], Some(evm_phase_b())),
            builtin(7, "aptos", ChainFamily::Word32, 32, vec![kind(0, "native", 0, Some(8), true), kind(5, "aptosfa", 32, None, true)], None),
        ]
    })
}

/// Short names accepted in genesis files and tools for the built-in chains. They never reach the chain.
const BUILTIN_ALIASES: &[(&str, u32)] =
    &[("eth", 1), ("sol", 2), ("btc", 3), ("trx", 4), ("bnb", 5), ("apt", 7)];

pub fn builtin_chains() -> &'static [ChainRecord] {
    builtin_table()
}

/// The built-in record for an original chain variant.
pub fn builtin_record(chain: ExternalChain) -> Option<&'static ChainRecord> {
    let id = chain.id();
    builtin_table().iter().find(|record| record.id == id)
}

/// How a chain id is written into a hash: one byte for ids up to 255 (as `chain as u8` was), otherwise `0x00 ‖ u32`.
/// `0` is not a valid id, so the two forms cannot collide.
pub fn chain_id_hash_bytes(id: ChainId) -> Vec<u8> {
    if (1..=255).contains(&id.0) {
        vec![id.0 as u8]
    } else {
        let mut bytes = vec![0u8];
        bytes.extend_from_slice(&id.0.to_be_bytes());
        bytes
    }
}

pub fn valid_chain_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    (2..=MAX_CHAIN_NAME_LEN).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase()
        && bytes.iter().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

fn is_reserved_name(name: &str) -> bool {
    builtin_table().iter().any(|record| record.name == name) || BUILTIN_ALIASES.iter().any(|(alias, _)| *alias == name)
}

fn bad<T>(why: impl std::fmt::Display) -> Result<T, BridgeError> {
    Err(BridgeError::Serialization(format!("chain registry: {why}")))
}

impl ChainRecord {
    /// Everything `register` checks, without touching state.
    pub fn validate_new(&self) -> Result<(), BridgeError> {
        if self.builtin {
            return bad("a registered chain cannot be built-in");
        }
        if self.id.0 < FIRST_DYNAMIC_CHAIN_ID {
            return bad(format!("chain id {} is reserved (dynamic ids start at {FIRST_DYNAMIC_CHAIN_ID})", self.id.0));
        }
        if !valid_chain_name(&self.name) {
            return bad(format!("invalid name `{}`: use 2 to {MAX_CHAIN_NAME_LEN} of a-z, 0-9, - starting with a letter", self.name));
        }
        if is_reserved_name(&self.name) {
            return bad(format!("name `{}` is a built-in chain or alias", self.name));
        }
        if self.deposit_paused || self.withdraw_paused || self.registered_slot != 0 {
            return bad("flags and registration slot are set by the chain, not the request");
        }
        let spec = match (self.family, self.address_len) {
            (ChainFamily::Evm20, 20) => (20u8, LEAF_SCHEME_EVM20),
            (ChainFamily::Word32, 32) => (32u8, LEAF_SCHEME_WORD32),
            (ChainFamily::Evm20, _) | (ChainFamily::Word32, _) => return bad("address_len does not match the family"),
            _ => return bad("only the Evm20 and Word32 families can be registered"),
        };
        let (token_len, leaf_scheme) = spec;
        if self.asset_kinds.is_empty() || self.asset_kinds.len() > MAX_ASSET_KINDS {
            return bad(format!("asset_kinds must hold 1 to {MAX_ASSET_KINDS} entries"));
        }
        let mut seen_kinds = std::collections::BTreeSet::new();
        let mut seen_labels = std::collections::BTreeSet::new();
        let mut has_native = false;
        for spec in &self.asset_kinds {
            if !seen_kinds.insert(spec.kind) || !seen_labels.insert(spec.label.clone()) {
                return bad("asset kinds and labels must be unique");
            }
            let label = spec.label.as_bytes();
            if !(2..=16).contains(&label.len())
                || !label[0].is_ascii_lowercase()
                || !label.iter().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            {
                return bad("asset kind label must be 2 to 16 of a-z, 0-9 starting with a letter");
            }
            if spec.legacy {
                return bad("a registered chain has no legacy asset variants");
            }
            if spec.kind == 0 {
                has_native = true;
                if spec.id_len != 0 || spec.native_decimals.is_none() {
                    return bad("the native kind (0) has no identifier and needs its decimals");
                }
            } else if spec.id_len != token_len || spec.native_decimals.is_some() {
                return bad(format!("a token kind needs an identifier of {token_len} bytes and no native decimals"));
            }
        }
        if !has_native {
            return bad("asset_kinds must include the native coin (kind 0)");
        }
        let Some(phase_b) = &self.phase_b else {
            return bad("a registered chain must carry its Phase B parameters");
        };
        if phase_b.leaf_scheme != leaf_scheme {
            return bad("leaf scheme does not match the family");
        }
        match self.family {
            ChainFamily::Evm20 if phase_b.statement_domain != evm_statement_domain() => {
                return bad("an Evm20 chain shares the EVM L2 statement domain");
            }
            ChainFamily::Word32 if phase_b.statement_domain == [0u8; 32] => {
                return bad("a Word32 chain needs a statement domain");
            }
            _ => {}
        }
        if !matches!(phase_b.sig_scheme, SIG_SCHEME_SECP256K1 | SIG_SCHEME_ED25519) {
            return bad("unknown signature scheme");
        }
        if !matches!(phase_b.tx_hash_scheme, TX_HASH_SCHEME_RAW | TX_HASH_SCHEME_SHA256_SIGNATURE) {
            return bad("unknown transaction hash scheme");
        }
        Ok(())
    }

    pub fn kind_spec(&self, kind: u8) -> Option<&AssetKindSpec> {
        self.asset_kinds.iter().find(|spec| spec.kind == kind)
    }

    pub fn native_decimals(&self) -> Option<u8> {
        self.kind_spec(0).and_then(|spec| spec.native_decimals)
    }

    /// The destination vault's Phase B domain.
    pub fn destination_domain(&self) -> [u8; 32] {
        crate::phase_b_egress::phase_b_destination_domain(&self.name)
    }
}

fn record_slot(id: ChainId) -> [u8; 32] {
    domain_slot(CHAIN_RECORD_DOMAIN, &id.0.to_be_bytes())
}
fn flags_slot(id: ChainId) -> [u8; 32] {
    domain_slot(CHAIN_FLAGS_DOMAIN, &id.0.to_be_bytes())
}
fn vault_slot(id: ChainId) -> [u8; 32] {
    domain_slot(CHAIN_VAULT_DOMAIN, &id.0.to_be_bytes())
}
fn frozen_vault_slot(id: ChainId) -> [u8; 32] {
    domain_slot(CHAIN_FROZEN_VAULT_DOMAIN, &id.0.to_be_bytes())
}
fn name_slot(name: &str) -> [u8; 32] {
    domain_slot(CHAIN_NAME_DOMAIN, name.as_bytes())
}
fn index_slot() -> [u8; 32] {
    domain_slot(CHAIN_INDEX_DOMAIN, &[])
}

pub struct ChainRegistry;

impl ChainRegistry {
    fn index(state: &StateTree) -> Result<Vec<u32>, BridgeError> {
        Ok(get_record::<Vec<u32>>(state, &index_slot())?.unwrap_or_default())
    }

    fn flags(state: &StateTree, id: ChainId) -> Result<ChainFlags, BridgeError> {
        Ok(get_record::<ChainFlags>(state, &flags_slot(id))?.unwrap_or_default())
    }

    /// The record for `id`, built-in or registered, with its current pause flags.
    pub fn get(state: &StateTree, id: ChainId) -> Result<Option<ChainRecord>, BridgeError> {
        let base = if id.is_builtin() {
            builtin_table().iter().find(|record| record.id == id).cloned()
        } else if id.0 >= FIRST_DYNAMIC_CHAIN_ID {
            get_record::<ChainRecord>(state, &record_slot(id))?
        } else {
            None
        };
        let Some(mut record) = base else { return Ok(None) };
        let flags = Self::flags(state, id)?;
        record.deposit_paused = flags.deposit_paused;
        record.withdraw_paused = flags.withdraw_paused;
        Ok(Some(record))
    }

    /// Look a chain up by its name; built-in aliases (`eth`, `sol`, ...) resolve too.
    pub fn get_by_name(state: &StateTree, name: &str) -> Result<Option<ChainRecord>, BridgeError> {
        let name = name.to_ascii_lowercase();
        if let Some(record) = builtin_table().iter().find(|record| record.name == name) {
            return Self::get(state, record.id);
        }
        if let Some((_, id)) = BUILTIN_ALIASES.iter().find(|(alias, _)| *alias == name) {
            return Self::get(state, ChainId(*id));
        }
        match get_record::<ChainId>(state, &name_slot(&name))? {
            Some(id) => Self::get(state, id),
            None => Ok(None),
        }
    }

    /// The built-in chains by id, then the registered ones in registration order.
    pub fn list(state: &StateTree) -> Result<Vec<ChainRecord>, BridgeError> {
        let mut out = Vec::new();
        for record in builtin_table() {
            out.extend(Self::get(state, record.id)?);
        }
        for id in Self::index(state)? {
            out.extend(Self::get(state, ChainId(id))?);
        }
        Ok(out)
    }

    /// Register a chain. Registering the identical record again is a no-op; a different record for the same id or
    /// name is refused. The three writes happen together or not at all.
    pub fn register(state: &mut StateTree, request: &ChainRecord, current_slot: u64) -> Result<(), BridgeError> {
        request.validate_new()?;
        let mut record = request.clone();
        record.registered_slot = current_slot;
        if let Some(existing) = Self::get(state, record.id)? {
            let same = ChainRecord {
                registered_slot: 0,
                deposit_paused: false,
                withdraw_paused: false,
                ..existing
            };
            return if same == *request { Ok(()) } else { bad(format!("chain id {} is already registered differently", record.id.0)) };
        }
        if Self::get_by_name(state, &record.name)?.is_some() {
            return bad(format!("name `{}` is already taken", record.name));
        }
        let mut index = Self::index(state)?;
        if index.len() >= MAX_DYNAMIC_CHAINS {
            return bad("the registry is full");
        }
        // The word32 destination profile table is keyed by name; a registered chain carries its own parameters.
        if DestinationRegistry::get(state, &record.name)?.is_some() {
            return bad("a destination profile already exists under this name");
        }
        let snapshot = state.snapshot();
        let result = (|| {
            put_record(state, &record_slot(record.id), &record)?;
            put_record(state, &name_slot(&record.name), &record.id)?;
            index.push(record.id.0);
            put_record(state, &index_slot(), &index)
        })();
        if result.is_err() {
            state.rollback(snapshot);
        }
        result
    }

    /// Set the pause flags of any chain (built-in chains included). Nothing else about a chain can change.
    pub fn set_flags(
        state: &mut StateTree,
        id: ChainId,
        deposit_paused: bool,
        withdraw_paused: bool,
    ) -> Result<(), BridgeError> {
        if Self::get(state, id)?.is_none() {
            return bad(format!("chain id {} is not registered", id.0));
        }
        put_record(state, &flags_slot(id), &ChainFlags { deposit_paused, withdraw_paused })
    }

    /// Record the Phase B vault instance of chain `id`: the `phase_b_vault_id` every statement
    /// and withdrawal key for this chain binds. Built-in and registered chains alike. One vault per destination chain
    /// per chain state: the withdrawals tree is keyed by the destination
    /// domain alone, so a second vault would release withdrawals the first one already paid. Setting the same vault
    /// again is a no-op; a different vault is refused.
    pub fn set_vault(state: &mut StateTree, id: ChainId, vault_id: [u8; 32]) -> Result<(), BridgeError> {
        if Self::get(state, id)?.is_none() {
            return bad(format!("chain id {} is not registered", id.0));
        }
        if vault_id == [0u8; 32] {
            return bad("vault id must not be zero");
        }
        match Self::vault_id(state, id)? {
            Some(existing) if existing == vault_id => Ok(()),
            Some(_) => bad(format!("chain id {} already has a vault; it cannot be replaced without a chain reset", id.0)),
            None => put_record(state, &vault_slot(id), &vault_id),
        }
    }

    /// The Phase B vault instance registered for chain `id`, if any.
    pub fn vault_id(state: &StateTree, id: ChainId) -> Result<Option<[u8; 32]>, BridgeError> {
        get_record::<[u8; 32]>(state, &vault_slot(id))
    }

    /// Record that chain `id`'s vault froze with `withdrawals_root` as its last committed withdrawals root.
    /// ACE cannot see the external chain, so the founder attests the freeze; ACE only accepts a root its
    /// own withdrawals tree for this chain has had, which fixes the leaf count. A frozen vault never commits again, so
    /// the record is final: the same root again is a no-op, a different root is refused.
    pub fn set_vault_frozen(state: &mut StateTree, id: ChainId, withdrawals_root: [u8; 32]) -> Result<(), BridgeError> {
        let Some(record) = Self::get(state, id)? else {
            return bad(format!("chain id {} is not registered", id.0));
        };
        if Self::vault_id(state, id)?.is_none() {
            return bad(format!("chain id {} has no registered vault", id.0));
        }
        let Some(leaf_count) =
            crate::phase_b_accumulator::withdrawal_count_for_root(state, &record.destination_domain(), &withdrawals_root)
        else {
            return bad(format!("0x{} is not a withdrawals root of chain id {}", hex::encode(withdrawals_root), id.0));
        };
        match Self::frozen_vault(state, id)? {
            Some(existing) if existing.withdrawals_root == withdrawals_root => Ok(()),
            Some(_) => bad(format!("chain id {} is already frozen at another root", id.0)),
            None => put_record(state, &frozen_vault_slot(id), &FrozenVault { withdrawals_root, leaf_count }),
        }
    }

    /// The frozen-vault record of chain `id`, if its vault froze.
    pub fn frozen_vault(state: &StateTree, id: ChainId) -> Result<Option<FrozenVault>, BridgeError> {
        get_record::<FrozenVault>(state, &frozen_vault_slot(id))
    }

    /// [`Self::vault_id`] by chain name (aliases resolve); zero when the chain or its vault is not registered.
    pub fn vault_id_by_name(state: &StateTree, name: &str) -> Result<[u8; 32], BridgeError> {
        match Self::get_by_name(state, name)? {
            Some(record) => Ok(Self::vault_id(state, record.id)?.unwrap_or([0u8; 32])),
            None => Ok([0u8; 32]),
        }
    }

    pub fn name(state: &StateTree, chain: ExternalChain) -> Result<Option<String>, BridgeError> {
        Ok(Self::get(state, chain.id())?.map(|record| record.name))
    }

    /// The registered chain an asset lives on, or an error when the chain is unknown.
    pub fn chain_of(state: &StateTree, asset: &ExternalAsset) -> Result<ChainRecord, BridgeError> {
        Self::get(state, asset.chain().id())?
            .ok_or_else(|| BridgeError::Serialization(format!("chain registry: chain {} is not registered", asset.chain().id().0)))
    }

    /// Refuses an asset that is not in canonical form, or whose chain, kind or identifier length is not registered.
    pub fn check_asset(state: &StateTree, asset: &ExternalAsset) -> Result<(), BridgeError> {
        let record = Self::chain_of(state, asset)?;
        match asset {
            ExternalAsset::Native(chain) => {
                if let ExternalChain::Registered(id) = chain {
                    if id.is_builtin() {
                        return bad("a built-in chain's native coin is written with its own variant");
                    }
                }
                if record.native_decimals().is_none() {
                    return bad(format!("chain `{}` has no native coin", record.name));
                }
                Ok(())
            }
            ExternalAsset::Registered { chain, kind, id } => {
                if *kind == 0 {
                    return bad("kind 0 is the native coin; write it as Native(chain)");
                }
                let Some(spec) = record.kind_spec(*kind) else {
                    return bad(format!("chain `{}` has no asset kind {kind}", record.name));
                };
                if spec.legacy {
                    return bad(format!("{} on `{}` is written with its own variant", spec.label, record.name));
                }
                if id.len() != spec.id_len as usize {
                    return bad(format!("{} identifiers are {} bytes", spec.label, spec.id_len));
                }
                if record.id != *chain {
                    return bad("asset chain mismatch");
                }
                Ok(())
            }
            // The original token variants always name a built-in chain that supports them.
            _ => Ok(()),
        }
    }

    /// Withdrawal destination rule for an asset's chain.
    pub fn address_rule(state: &StateTree, asset: &ExternalAsset) -> Result<AddressRule, BridgeError> {
        let record = Self::chain_of(state, asset)?;
        Ok(if record.address_len == 0 { AddressRule::BitcoinScript } else { AddressRule::Fixed(record.address_len as usize) })
    }

    pub fn deposit_open(state: &StateTree, asset: &ExternalAsset) -> Result<bool, BridgeError> {
        Ok(!Self::chain_of(state, asset)?.deposit_paused)
    }

    /// A chain whose vault froze stays closed to withdrawals whatever its pause flag says.
    pub fn withdraw_open(state: &StateTree, asset: &ExternalAsset) -> Result<bool, BridgeError> {
        let record = Self::chain_of(state, asset)?;
        Ok(!record.withdraw_paused && Self::frozen_vault(state, record.id)?.is_none())
    }
}

/// Tag byte of a registered chain's token in the hand-written asset encoding: `0x07 ‖ chain_id (u32 BE) ‖ kind ‖ id_len ‖ id`.
pub const TAG_REGISTERED_TOKEN: u8 = 0x07;
/// Tag byte of a registered chain's native coin: `0x08 ‖ chain_id (u32 BE)`.
pub const TAG_REGISTERED_NATIVE: u8 = 0x08;

/// The tagged bytes of an asset on a registered chain; `None` for the original asset variants.
pub fn encode_registered_asset(asset: &ExternalAsset) -> Option<Vec<u8>> {
    match asset {
        ExternalAsset::Native(ExternalChain::Registered(id)) => {
            let mut out = vec![TAG_REGISTERED_NATIVE];
            out.extend_from_slice(&id.0.to_be_bytes());
            Some(out)
        }
        ExternalAsset::Registered { chain, kind, id } => {
            let mut out = vec![TAG_REGISTERED_TOKEN];
            out.extend_from_slice(&chain.0.to_be_bytes());
            out.push(*kind);
            out.push(u8::try_from(id.len()).unwrap_or(u8::MAX));
            out.extend_from_slice(id);
            Some(out)
        }
        _ => None,
    }
}

/// Decode a registered asset when `data` starts with one of its tags. `Ok(None)` means the tag is not ours.
/// The result still has to pass [`ChainRegistry::check_asset`]: this is a pure parse and knows no chains.
pub fn decode_registered_asset(data: &[u8]) -> Result<Option<(ExternalAsset, usize)>, String> {
    let chain_at = |data: &[u8]| -> Result<ChainId, String> {
        let bytes: [u8; 4] = data.get(1..5).ok_or("registered asset truncated")?.try_into().expect("4 bytes");
        let id = u32::from_be_bytes(bytes);
        if id == 0 || (8..FIRST_DYNAMIC_CHAIN_ID).contains(&id) {
            return Err(format!("chain id {id} is not usable"));
        }
        Ok(ChainId(id))
    };
    match data.first().copied() {
        Some(TAG_REGISTERED_NATIVE) => {
            let chain = chain_at(data)?;
            if chain.is_builtin() {
                return Err("a built-in chain's native coin has its own tag".into());
            }
            Ok(Some((ExternalAsset::Native(ExternalChain::Registered(chain)), 5)))
        }
        Some(TAG_REGISTERED_TOKEN) => {
            let chain = chain_at(data)?;
            let kind = *data.get(5).ok_or("registered asset truncated")?;
            let id_len = *data.get(6).ok_or("registered asset truncated")? as usize;
            if id_len == 0 || id_len > 32 {
                return Err("registered asset identifier must be 1 to 32 bytes".into());
            }
            let id = data.get(7..7 + id_len).ok_or("registered asset truncated")?.to_vec();
            Ok(Some((ExternalAsset::Registered { chain, kind, id }, 7 + id_len)))
        }
        _ => Ok(None),
    }
}

/// Founder-only request carried by `OP_BRIDGE_ADMIN` with `kind = 10`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainAdminRequest {
    pub nonce: u64,
    pub kind: u8,
    pub record: ChainRecord,
}

impl ChainAdminRequest {
    pub fn register(nonce: u64, record: ChainRecord) -> Self {
        Self { nonce, kind: BRIDGE_ADMIN_REGISTER_CHAIN, record }
    }
}

/// Founder-only request carried by `OP_BRIDGE_ADMIN` with `kind = 11`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainFlagsRequest {
    pub nonce: u64,
    pub kind: u8,
    pub chain: ChainId,
    pub deposit_paused: bool,
    pub withdraw_paused: bool,
}

impl ChainFlagsRequest {
    pub fn set(nonce: u64, chain: ChainId, deposit_paused: bool, withdraw_paused: bool) -> Self {
        Self { nonce, kind: BRIDGE_ADMIN_SET_CHAIN_FLAGS, chain, deposit_paused, withdraw_paused }
    }
}

/// Founder-only request carried by `OP_BRIDGE_ADMIN` with `kind = 15`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainVaultRequest {
    pub nonce: u64,
    pub kind: u8,
    pub chain: ChainId,
    pub vault_id: [u8; 32],
}

impl ChainVaultRequest {
    pub fn set(nonce: u64, chain: ChainId, vault_id: [u8; 32]) -> Self {
        Self { nonce, kind: BRIDGE_ADMIN_SET_CHAIN_VAULT, chain, vault_id }
    }
}

pub fn build_chain_vault_payload(request: &ChainVaultRequest) -> Result<Vec<u8>, BridgeError> {
    crate::wire::build_bitcoin_system_payload(crate::wire::OP_BRIDGE_ADMIN, request)
}

/// Founder-only request carried by `OP_BRIDGE_ADMIN` with `kind = 16`: `withdrawals_root` is the
/// frozen vault's last committed withdrawals root, read from the vault after its `frozen()` turned true.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultFrozenRequest {
    pub nonce: u64,
    pub kind: u8,
    pub chain: ChainId,
    pub withdrawals_root: [u8; 32],
}

impl VaultFrozenRequest {
    pub fn set(nonce: u64, chain: ChainId, withdrawals_root: [u8; 32]) -> Self {
        Self { nonce, kind: BRIDGE_ADMIN_SET_VAULT_FROZEN, chain, withdrawals_root }
    }
}

pub fn build_vault_frozen_payload(request: &VaultFrozenRequest) -> Result<Vec<u8>, BridgeError> {
    crate::wire::build_bitcoin_system_payload(crate::wire::OP_BRIDGE_ADMIN, request)
}

pub fn apply_vault_frozen(
    state: &mut StateTree,
    sender: &AccountId,
    founder: Option<AccountId>,
    request: &VaultFrozenRequest,
) -> Result<(), BridgeError> {
    require_founder(sender, founder)?;
    match request.kind {
        BRIDGE_ADMIN_SET_VAULT_FROZEN => ChainRegistry::set_vault_frozen(state, request.chain, request.withdrawals_root),
        _ => bad("unknown bridge admin kind"),
    }
}

pub fn apply_chain_vault(
    state: &mut StateTree,
    sender: &AccountId,
    founder: Option<AccountId>,
    request: &ChainVaultRequest,
) -> Result<(), BridgeError> {
    require_founder(sender, founder)?;
    match request.kind {
        BRIDGE_ADMIN_SET_CHAIN_VAULT => ChainRegistry::set_vault(state, request.chain, request.vault_id),
        _ => bad("unknown bridge admin kind"),
    }
}

pub fn build_chain_admin_payload(request: &ChainAdminRequest) -> Result<Vec<u8>, BridgeError> {
    crate::wire::build_bitcoin_system_payload(crate::wire::OP_BRIDGE_ADMIN, request)
}

pub fn build_chain_flags_payload(request: &ChainFlagsRequest) -> Result<Vec<u8>, BridgeError> {
    crate::wire::build_bitcoin_system_payload(crate::wire::OP_BRIDGE_ADMIN, request)
}

fn require_founder(sender: &AccountId, founder: Option<AccountId>) -> Result<(), BridgeError> {
    let founder = founder.ok_or(BridgeError::AuthorityMismatch)?;
    if sender != &founder {
        return Err(BridgeError::AuthorityMismatch);
    }
    Ok(())
}

pub fn apply_chain_admin(
    state: &mut StateTree,
    sender: &AccountId,
    founder: Option<AccountId>,
    request: &ChainAdminRequest,
    current_slot: u64,
) -> Result<(), BridgeError> {
    require_founder(sender, founder)?;
    match request.kind {
        BRIDGE_ADMIN_REGISTER_CHAIN => ChainRegistry::register(state, &request.record, current_slot),
        _ => bad("unknown bridge admin kind"),
    }
}

pub fn apply_chain_flags(
    state: &mut StateTree,
    sender: &AccountId,
    founder: Option<AccountId>,
    request: &ChainFlagsRequest,
) -> Result<(), BridgeError> {
    require_founder(sender, founder)?;
    match request.kind {
        BRIDGE_ADMIN_SET_CHAIN_FLAGS => {
            ChainRegistry::set_flags(state, request.chain, request.deposit_paused, request.withdraw_paused)
        }
        _ => bad("unknown bridge admin kind"),
    }
}

/// The external decimals a deposit or withdrawal of `asset` is accounted in, where the registry can tell.
/// Registered tokens have none here: their canonical mapping carries the decimals and there is no default.
pub fn external_decimals(state: &StateTree, asset: &ExternalAsset) -> Result<Option<u8>, BridgeError> {
    match asset {
        ExternalAsset::Native(chain) => Ok(ChainRegistry::get(state, chain.id())?.and_then(|record| record.native_decimals())),
        ExternalAsset::Erc20(_) | ExternalAsset::Bep20(_) => Ok(Some(18)),
        ExternalAsset::SplToken(_) => Ok(Some(9)),
        ExternalAsset::Trc20(_) => Ok(Some(6)),
        ExternalAsset::AptosFa(_) => Ok(Some(8)),
        ExternalAsset::Registered { .. } => Ok(None),
    }
}

/// Phase B parameters of a chain: the record's own for registered chains and the EVM built-ins, the stored
/// destination profile for the built-in Word32 chains (unchanged behaviour), nothing for Tron and Bitcoin.
pub fn phase_b_spec(state: &StateTree, record: &ChainRecord) -> Result<Option<PhaseBSpec>, BridgeError> {
    if let Some(spec) = record.phase_b {
        return Ok(Some(spec));
    }
    if record.family == ChainFamily::Word32 && record.builtin {
        return Ok(DestinationRegistry::get(state, &record.name)?.map(|profile| PhaseBSpec {
            leaf_scheme: profile.leaf_scheme,
            statement_domain: profile.statement_domain,
            sig_scheme: profile.sig_scheme,
            tx_hash_scheme: profile.tx_hash_scheme,
            deposit_tree: profile.deposit_tree,
        }));
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn evm_record(id: u32, name: &str) -> ChainRecord {
        ChainRecord {
            id: ChainId(id),
            name: name.into(),
            family: ChainFamily::Evm20,
            address_len: 20,
            asset_kinds: vec![kind(0, "native", 0, Some(18), false), kind(1, "erc20", 20, None, false)],
            phase_b: Some(evm_phase_b()),
            deposit_paused: false,
            withdraw_paused: false,
            registered_slot: 0,
            builtin: false,
        }
    }

    fn word32_record(id: u32, name: &str) -> ChainRecord {
        ChainRecord {
            id: ChainId(id),
            name: name.into(),
            family: ChainFamily::Word32,
            address_len: 32,
            asset_kinds: vec![kind(0, "native", 0, Some(9), false), kind(2, "token", 32, None, false)],
            phase_b: Some(PhaseBSpec {
                leaf_scheme: LEAF_SCHEME_WORD32,
                statement_domain: keccak256(b"ACE-TEST-L2-COMMIT-V1"),
                sig_scheme: SIG_SCHEME_ED25519,
                tx_hash_scheme: TX_HASH_SCHEME_RAW,
                deposit_tree: true,
            }),
            deposit_paused: false,
            withdraw_paused: false,
            registered_slot: 0,
            builtin: false,
        }
    }

    #[test]
    fn builtin_chains_are_ids_one_to_seven_in_order() {
        let ids: Vec<u32> = builtin_chains().iter().map(|r| r.id.0).collect();
        assert_eq!(ids, vec![1, 2, 3, 4, 5, 6, 7]);
        assert!(builtin_chains().iter().all(|r| r.builtin && r.registered_slot == 0));
    }

    #[test]
    fn registering_is_idempotent_and_refuses_conflicts() {
        let mut state = StateTree::new();
        let chain = evm_record(100, "arbitrum");
        ChainRegistry::register(&mut state, &chain, 9).unwrap();
        ChainRegistry::register(&mut state, &chain, 10).unwrap();
        let stored = ChainRegistry::get(&state, ChainId(100)).unwrap().unwrap();
        assert_eq!(stored.registered_slot, 9, "the first registration slot is kept");
        assert!(ChainRegistry::register(&mut state, &evm_record(100, "other"), 11).is_err(), "same id, different record");
        assert!(ChainRegistry::register(&mut state, &evm_record(101, "arbitrum"), 11).is_err(), "name already taken");
        assert_eq!(ChainRegistry::list(&state).unwrap().len(), 8);
    }

    #[test]
    fn names_and_ids_are_validated() {
        for name in ["Ethereum", "eth", "ethereum", "a", "1abc", "has space", "has:colon", "this-name-is-far-too-long-to-use"] {
            assert!(evm_record(100, name).validate_new().is_err(), "{name} must be refused");
        }
        for id in [0u32, 1, 7, 8, 99] {
            assert!(evm_record(id, "good-name").validate_new().is_err(), "id {id} must be refused");
        }
        assert!(evm_record(100, "good-name").validate_new().is_ok());
    }

    #[test]
    fn family_and_phase_b_must_agree() {
        let mut wrong_len = evm_record(100, "chain-a");
        wrong_len.address_len = 32;
        assert!(wrong_len.validate_new().is_err());

        let mut wrong_domain = evm_record(100, "chain-a");
        wrong_domain.phase_b.as_mut().unwrap().statement_domain = [9u8; 32];
        assert!(wrong_domain.validate_new().is_err(), "an Evm20 chain cannot choose its statement domain");

        let mut empty_domain = word32_record(101, "chain-b");
        empty_domain.phase_b.as_mut().unwrap().statement_domain = [0u8; 32];
        assert!(empty_domain.validate_new().is_err());

        let mut tron = evm_record(100, "chain-a");
        tron.family = ChainFamily::Tron;
        assert!(tron.validate_new().is_err(), "built-in families cannot be registered");
        assert!(word32_record(101, "chain-b").validate_new().is_ok());
    }

    #[test]
    fn asset_kinds_are_validated() {
        let mut no_native = evm_record(100, "chain-a");
        no_native.asset_kinds.remove(0);
        assert!(no_native.validate_new().is_err());

        let mut dup = evm_record(100, "chain-a");
        dup.asset_kinds.push(kind(1, "other", 20, None, false));
        assert!(dup.validate_new().is_err());

        let mut wrong_len = evm_record(100, "chain-a");
        wrong_len.asset_kinds[1].id_len = 32;
        assert!(wrong_len.validate_new().is_err());

        let mut legacy = evm_record(100, "chain-a");
        legacy.asset_kinds[1].legacy = true;
        assert!(legacy.validate_new().is_err());
    }

    #[test]
    fn pausing_works_for_builtin_and_registered_chains() {
        let mut state = StateTree::new();
        ChainRegistry::register(&mut state, &evm_record(100, "arbitrum"), 1).unwrap();
        ChainRegistry::set_flags(&mut state, ChainId(2), true, false).unwrap();
        ChainRegistry::set_flags(&mut state, ChainId(100), false, true).unwrap();
        assert!(ChainRegistry::get(&state, ChainId(2)).unwrap().unwrap().deposit_paused);
        assert!(ChainRegistry::get(&state, ChainId(100)).unwrap().unwrap().withdraw_paused);
        assert!(ChainRegistry::set_flags(&mut state, ChainId(555), true, true).is_err());
    }

    #[test]
    fn lookup_by_name_and_alias() {
        let mut state = StateTree::new();
        ChainRegistry::register(&mut state, &evm_record(100, "arbitrum"), 1).unwrap();
        for (name, id) in [("ethereum", 1), ("ETH", 1), ("sol", 2), ("btc", 3), ("trx", 4), ("bnb", 5), ("base", 6), ("apt", 7), ("arbitrum", 100)] {
            assert_eq!(ChainRegistry::get_by_name(&state, name).unwrap().unwrap().id.0, id, "{name}");
        }
        assert!(ChainRegistry::get_by_name(&state, "nowhere").unwrap().is_none());
    }

    #[test]
    fn chain_id_hash_bytes_keep_the_single_byte_form_for_small_ids() {
        for id in 1u32..=255 {
            assert_eq!(chain_id_hash_bytes(ChainId(id)), vec![id as u8]);
        }
        assert_eq!(chain_id_hash_bytes(ChainId(256)), vec![0, 0, 0, 1, 0]);
        assert_ne!(chain_id_hash_bytes(ChainId(1)), chain_id_hash_bytes(ChainId(256)));
    }
}
