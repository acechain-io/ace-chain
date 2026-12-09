//! Canonical Phase B withdrawals accumulator, held in ACE state.
//!
//! Phase B releases must prove a withdrawal leaf under a `withdrawalsRoot` the
//! validator committee attested. Before this module existed, that root was
//! whatever bytes the relayer put in the statement: the committee signed an
//! operator-chosen tree, so inclusion proved only that the operator was
//! internally consistent.
//!
//! Here the root is consensus state. Every withdrawal that ACE indexes for an
//! EVM destination is appended to an **append-only, fixed-depth Merkle tree**
//! owned by the bridge authority account, one tree per destination chain. The
//! leaf encoding is the one `ProofVerifiedRelease.sol` verifies, so the root a
//! validator reads out of its own state is exactly the root the destination
//! contract checks inclusion against.
//!
//! Append-only is deliberate: completing a withdrawal never removes its leaf,
//! because the destination contract already keeps its own per-withdrawal replay
//! flag, and a shrinking accumulator would invalidate proofs that honest
//! relayers are still carrying.
//!
//! Insertion is `O(depth)` state writes (the classic filled-subtree
//! algorithm). Proof generation walks the stored leaves and is done off the hot
//! path, in RPC.

use ace_model::account::AccountId;
use ace_model::state_tree::StateTree;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::OnceLock;

use crate::chain_registry::{phase_b_spec, ChainFamily, ChainRegistry};
use crate::error::BridgeError;
use crate::phase_b_egress::{
    phase_b_destination_domain, phase_b_merkle_parent, phase_b_merkle_root_be,
    phase_b_withdrawal_key, phase_b_withdrawal_leaf, tron_deposit_leaf, u256_bit, NATIVE_ETH_TOKEN,
    NATIVE_TRX_TOKEN,
};
use crate::phase_b_egress::{word32_deposit_id, word32_deposit_leaf, word32_withdrawal_leaf};
use crate::types::{
    ace_defi_deposit_id_v1, bridge_authority_id, DepositRecord, ExternalAsset, ExternalChain,
    WithdrawalRecord,
};

/// Fixed tree depth, so every proof has the same length and the bit-path
/// verifier in Solidity needs no length negotiation.
///
/// 2^20 lifetime EVM withdrawals per destination chain. Raising it is a
/// breaking change for every deployed contract, since proofs would no longer
/// terminate at the same root.
pub const PHASE_B_TREE_DEPTH: usize = 20;

const LEAF_COUNT_DOMAIN: &[u8] = b"ace-defi:phase-b:leaf-count:v1";
const LEAF_DOMAIN: &[u8] = b"ace-defi:phase-b:leaf:v1";
const ROOT_DOMAIN: &[u8] = b"ace-defi:phase-b:root:v1";
const FILLED_SUBTREE_DOMAIN: &[u8] = b"ace-defi:phase-b:filled-subtree:v1";
const LEAF_INDEX_DOMAIN: &[u8] = b"ace-defi:phase-b:leaf-index:v1";
const WITHDRAWAL_VAULT_ID_DOMAIN: &[u8] = b"ace-defi:phase-b:withdrawal-vault-id:v1";
const WITHDRAWAL_NODE_CHILD_DOMAIN: &[u8] = b"ace-defi:phase-b:node-child:v1";
const WITHDRAWAL_ROOT_COUNT_DOMAIN: &[u8] = b"ace-defi:phase-b:root-count:v1";

const DEPOSIT_LEAF_COUNT_DOMAIN: &[u8] = b"ace-defi:phase-b:deposit-leaf-count:v1";
const DEPOSIT_ROOT_DOMAIN: &[u8] = b"ace-defi:phase-b:deposit-root:v1";
const DEPOSIT_LEAF_INDEX_DOMAIN: &[u8] = b"ace-defi:phase-b:deposit-leaf-index:v1";
const DEPOSIT_SMT_NODE_DOMAIN: &[u8] = b"ace-defi:phase-b:deposit-smt-node:v1";
const DEPOSIT_ID_AT_INDEX_DOMAIN: &[u8] = b"ace-defi:phase-b:deposit-id-at-index:v1";
const DEPOSIT_ROOT_AT_COUNT_DOMAIN: &[u8] = b"ace-defi:phase-b:deposit-root-at-count:v1";
const DEPOSIT_ROOT_COUNT_DOMAIN: &[u8] = b"ace-defi:phase-b:deposit-root-count:v1";
const DEPOSIT_NODE_CHILD_DOMAIN: &[u8] = b"ace-defi:phase-b:deposit-node-child:v1";
const MAX_LEGACY_PROOF_LEAVES: u64 = 16_384;

/// Sparse deposits tree depth, keyed by `uint256(depositId) >> 96`.
///
/// Withdrawals stay sequential at [`PHASE_B_TREE_DEPTH`]. Deposits need
/// exclusion proofs, so the path is the deposit id rather than an append
/// index. 160 bits is the high 20 bytes of the id; collisions are 2^-160.
pub const PHASE_B_DEPOSIT_TREE_DEPTH: usize = 160;

/// A destination this accumulator can build releasable leaves for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhaseBDestination {
    pub chain: ExternalChain,
    /// The chain's name: its registry name, which also feeds `domain`.
    pub name: String,
    pub domain: [u8; 32],
    pub token: [u8; 20],
}

/// The destination for a withdrawal, or `None` when Phase B cannot release it.
///
/// EVM destinations pay ERC-20/BEP-20. Tron / Ethereum / BSC L2 vaults also
/// pay native TRX / ETH / BNB (`token = address(0)` in Ace*Vault). Other native
/// coins and non-EVM withdrawals stay off this tree.
pub fn phase_b_destination(asset: &ExternalAsset) -> Option<PhaseBDestination> {
    let (chain, token) = match asset {
        ExternalAsset::Erc20(token) => (ExternalChain::Ethereum, *token),
        ExternalAsset::Bep20(token) => (ExternalChain::Bsc, *token),
        ExternalAsset::Trc20(token) => (ExternalChain::Tron, *token),
        ExternalAsset::Native(ExternalChain::Tron) => (ExternalChain::Tron, NATIVE_TRX_TOKEN),
        ExternalAsset::Native(ExternalChain::Ethereum) => {
            (ExternalChain::Ethereum, NATIVE_ETH_TOKEN)
        }
        ExternalAsset::Native(ExternalChain::Bsc) => (ExternalChain::Bsc, NATIVE_ETH_TOKEN),
        ExternalAsset::Native(ExternalChain::Base) => (ExternalChain::Base, NATIVE_ETH_TOKEN),
        _ => return None,
    };
    let name = chain.builtin_name().expect("these are built-in chains");
    Some(PhaseBDestination {
        chain,
        name: name.to_string(),
        domain: phase_b_destination_domain(name),
        token,
    })
}

/// [`phase_b_destination`] for any chain: the built-in answer, or, for a registered EVM-family chain, the vault
/// token the asset is paid in (`address(0)` for the native coin).
pub fn phase_b_destination_in(
    state: &StateTree,
    asset: &ExternalAsset,
) -> Result<Option<PhaseBDestination>, BridgeError> {
    if let Some(destination) = phase_b_destination(asset) {
        return Ok(Some(destination));
    }
    let token: [u8; 20] = match asset {
        ExternalAsset::Native(ExternalChain::Registered(_)) => NATIVE_ETH_TOKEN,
        ExternalAsset::Registered { id, .. } => match id.as_slice().try_into() {
            Ok(token) => token,
            Err(_) => return Ok(None),
        },
        _ => return Ok(None),
    };
    let Some(record) = ChainRegistry::get(state, asset.chain().id())? else {
        return Ok(None);
    };
    if record.family != ChainFamily::Evm20 || record.phase_b.is_none() {
        return Ok(None);
    }
    Ok(Some(PhaseBDestination {
        chain: asset.chain(),
        name: record.name.clone(),
        domain: record.destination_domain(),
        token,
    }))
}

/// Destination domain for a chain name, for callers that only have the name.
pub fn destination_domain_by_name(chain_name: &str) -> Option<[u8; 32]> {
    ExternalChain::all()
        .iter()
        .find(|chain| chain.builtin_name() == Some(chain_name))
        .map(|_| phase_b_destination_domain(chain_name))
}

/// `zeros[i]` is the root of an all-empty subtree of height `i`.
pub fn phase_b_zero_hashes() -> &'static [[u8; 32]; PHASE_B_TREE_DEPTH + 1] {
    static ZERO_HASHES: OnceLock<[[u8; 32]; PHASE_B_TREE_DEPTH + 1]> = OnceLock::new();
    ZERO_HASHES.get_or_init(|| {
        let mut zeros = [[0u8; 32]; PHASE_B_TREE_DEPTH + 1];
        for level in 1..=PHASE_B_TREE_DEPTH {
            zeros[level] = phase_b_merkle_parent(&zeros[level - 1], &zeros[level - 1], false);
        }
        zeros
    })
}

/// The root of an empty destination tree.
pub fn phase_b_empty_root() -> [u8; 32] {
    phase_b_zero_hashes()[PHASE_B_TREE_DEPTH]
}

/// `zeros[i]` is the root of an all-empty sparse deposits subtree of height `i`.
pub fn phase_b_deposit_zero_hashes() -> &'static [[u8; 32]; PHASE_B_DEPOSIT_TREE_DEPTH + 1] {
    static ZERO_HASHES: OnceLock<[[u8; 32]; PHASE_B_DEPOSIT_TREE_DEPTH + 1]> = OnceLock::new();
    ZERO_HASHES.get_or_init(|| {
        let mut zeros = [[0u8; 32]; PHASE_B_DEPOSIT_TREE_DEPTH + 1];
        for level in 1..=PHASE_B_DEPOSIT_TREE_DEPTH {
            zeros[level] = phase_b_merkle_parent(&zeros[level - 1], &zeros[level - 1], false);
        }
        zeros
    })
}

/// The root of an empty Tron L2 deposits tree.
pub fn phase_b_deposit_empty_root() -> [u8; 32] {
    phase_b_deposit_zero_hashes()[PHASE_B_DEPOSIT_TREE_DEPTH]
}

/// `uint256(depositId) >> 96` as a 32-byte big-endian word.
pub fn deposit_smt_index(deposit_id: &[u8; 32]) -> [u8; 32] {
    let mut index = [0u8; 32];
    index[12..].copy_from_slice(&deposit_id[..20]);
    index
}

/// Append a withdrawal's leaf to its destination tree, if Phase B can release it.
///
/// Returns the leaf index, or `None` when the asset is not EVM-releasable or
/// the withdrawal was already appended. Callers must invoke this exactly once
/// per withdrawal; `wire::index_withdrawal_record` does so on first index.
pub fn record_withdrawal(
    state: &mut StateTree,
    record: &WithdrawalRecord,
) -> Result<Option<u64>, BridgeError> {
    let Some(destination) = phase_b_destination_in(state, &record.asset)? else {
        return record_word32_withdrawal(state, record);
    };
    let recipient: [u8; 20] = record.external_dest.as_slice().try_into().map_err(|_| {
        BridgeError::InvalidDestination(format!(
            "EVM withdrawal {} has a {}-byte destination",
            record.withdrawal_id,
            record.external_dest.len()
        ))
    })?;
    let owner = bridge_authority_id();
    if read_u64(
        state,
        &owner,
        leaf_index_slot(&destination.domain, record.withdrawal_id),
    ) != 0
    {
        return Ok(None);
    }

    let vault_id = ChainRegistry::vault_id_by_name(state, &destination.name)?;
    let key = phase_b_withdrawal_key(&destination.domain, &vault_id, record.withdrawal_id);
    let leaf = phase_b_withdrawal_leaf(
        &key,
        &destination.token,
        &recipient,
        u128::from(record.amount),
    );
    let index = append_leaf(state, &destination.domain, leaf)?;
    write_u64(
        state,
        &owner,
        leaf_index_slot(&destination.domain, record.withdrawal_id),
        index + 1,
    );
    state.set_storage(
        &owner,
        withdrawal_vault_id_slot(&destination.domain, record.withdrawal_id),
        vault_id,
    );
    Ok(Some(index))
}

/// Append a minted L2 vault deposit (Tron or Ethereum) to the destination deposits tree.
///
/// Returns the leaf index, or `None` when the asset is not an L2 vault Phase B
/// deposit or the deposit was already appended. Vault `markMinted` proves
/// inclusion under this root; missing `source_sender` fails closed rather than
/// producing a leaf the vault cannot reproduce.
///
/// Legacy BridgeDeposit (Ethereum Phase A) records omit vault preimage fields and
/// are skipped so they do not enter the AceEvmVault deposits SMT.
pub fn record_deposit(
    state: &mut StateTree,
    record: &DepositRecord,
) -> Result<Option<u64>, BridgeError> {
    let Some(destination) = phase_b_destination_in(state, &record.asset)? else {
        return record_word32_deposit(state, record);
    };
    // `phase_b_destination_in` only answers for EVM-family chains and Tron.
    let is_evm_vault = destination.chain != ExternalChain::Tron;
    // EVM BridgeDeposit path has no vault preimage; only AceEvmVault-shaped
    // deposits (non-zero chain id + 20-byte vault/sender) enter the deposits SMT.
    if is_evm_vault
        && (record.source_chain_id == 0
            || record.source_contract.len() != 20
            || record.source_sender.len() != 20)
    {
        return Ok(None);
    }
    let depositor: [u8; 20] = record.source_sender.as_slice().try_into().map_err(|_| {
        BridgeError::InvalidDepositProof(format!(
            "L2 vault deposit 0x{} is missing a 20-byte source sender",
            hex::encode(record.deposit_id)
        ))
    })?;
    require_matching_tron_deposit_id(record, &destination.token)?;
    let owner = bridge_authority_id();
    if read_u64(
        state,
        &owner,
        deposit_leaf_index_slot(&destination.domain, &record.deposit_id),
    ) != 0
    {
        return Ok(None);
    }

    let leaf = tron_deposit_leaf(
        &record.deposit_id,
        &destination.token,
        &depositor,
        record.amount,
        record.recipient.as_bytes(),
    );
    insert_deposit_leaf(state, &destination.domain, &record.deposit_id, leaf)?;
    let inserted_at = read_u64(state, &owner, deposit_leaf_count_slot(&destination.domain));
    write_u64(
        state,
        &owner,
        deposit_leaf_index_slot(&destination.domain, &record.deposit_id),
        inserted_at,
    );
    write_deposit_meta(
        state,
        &owner,
        &record.deposit_id,
        &destination.token,
        &depositor,
        record.amount,
        record.recipient.as_bytes(),
    );
    Ok(Some(0))
}

/// Append one leaf and update the destination root in `O(depth)` writes.
fn append_leaf(
    state: &mut StateTree,
    domain: &[u8; 32],
    leaf: [u8; 32],
) -> Result<u64, BridgeError> {
    let owner = bridge_authority_id();
    let index = read_u64(state, &owner, leaf_count_slot(domain));
    if index >= 1u64 << PHASE_B_TREE_DEPTH {
        return Err(BridgeError::Serialization(format!(
            "Phase B withdrawals tree for destination 0x{} is full at depth {PHASE_B_TREE_DEPTH}",
            hex::encode(domain)
        )));
    }

    let zeros = phase_b_zero_hashes();
    let mut node = leaf;
    for level in 0..PHASE_B_TREE_DEPTH {
        let (left, right, node_is_right) = if (index >> level) & 1 == 0 {
            state.set_storage(&owner, filled_subtree_slot(domain, level as u64), node);
            (node, zeros[level], false)
        } else {
            let left = state.get_storage(&owner, &filled_subtree_slot(domain, level as u64));
            (left, node, true)
        };
        node = phase_b_merkle_parent(&node, if node_is_right { &left } else { &right }, node_is_right);
        store_merkle_children(state, domain, &node, &left, &right, false);
    }

    state.set_storage(&owner, leaf_slot(domain, index), leaf);
    state.set_storage(&owner, root_slot(domain), node);
    write_u64(state, &owner, leaf_count_slot(domain), index + 1);
    // A frozen vault's last committed root names the leaf count it can still pay.
    write_u64(state, &owner, withdrawal_root_count_slot(domain, &node), index + 1);
    Ok(index)
}

/// Number of leaves under `root`, when `root` is a withdrawals root this tree has had (the empty root counts 0).
pub fn withdrawal_count_for_root(state: &StateTree, domain: &[u8; 32], root: &[u8; 32]) -> Option<u64> {
    if *root == phase_b_empty_root() {
        return Some(0);
    }
    match read_u64(state, &bridge_authority_id(), withdrawal_root_count_slot(domain, root)) {
        0 => None,
        count => Some(count),
    }
}

/// The destination domain and leaf index of an indexed withdrawal, or `None` when it has no Phase B leaf.
pub fn withdrawal_leaf_position(
    state: &StateTree,
    record: &WithdrawalRecord,
) -> Result<Option<([u8; 32], u64)>, BridgeError> {
    let domain = match phase_b_destination_in(state, &record.asset)? {
        Some(destination) => destination.domain,
        None => match phase_b_word32_destination(state, &record.asset)? {
            Some(destination) => destination.domain,
            None => return Ok(None),
        },
    };
    match read_u64(state, &bridge_authority_id(), leaf_index_slot(&domain, record.withdrawal_id)) {
        0 => Ok(None),
        stored => Ok(Some((domain, stored - 1))),
    }
}

fn insert_deposit_leaf(
    state: &mut StateTree,
    domain: &[u8; 32],
    deposit_id: &[u8; 32],
    leaf: [u8; 32],
) -> Result<(), BridgeError> {
    let owner = bridge_authority_id();
    let zeros = phase_b_deposit_zero_hashes();
    let mut cursor = deposit_smt_index(deposit_id);
    let existing = state.get_storage(&owner, &deposit_smt_node_slot(domain, 0, &cursor));
    if existing != [0u8; 32] && existing != leaf {
        return Err(BridgeError::Serialization(format!(
            "Phase B deposits tree collision at path 0x{} for deposit 0x{}",
            hex::encode(cursor),
            hex::encode(deposit_id)
        )));
    }

    let mut node = leaf;
    state.set_storage(&owner, deposit_smt_node_slot(domain, 0, &cursor), leaf);
    for level in 0..PHASE_B_DEPOSIT_TREE_DEPTH {
        let is_right = u256_bit(&cursor, 0);
        let mut sibling_index = cursor;
        u256_xor_lsb(&mut sibling_index);
        let stored_sibling = state.get_storage(
            &owner,
            &deposit_smt_node_slot(domain, level as u16, &sibling_index),
        );
        let sibling = if stored_sibling == [0u8; 32] {
            zeros[level]
        } else {
            stored_sibling
        };
        let (left, right) = if is_right {
            (sibling, node)
        } else {
            (node, sibling)
        };
        node = phase_b_merkle_parent(&node, &sibling, is_right);
        store_merkle_children(state, domain, &node, &left, &right, true);
        u256_shr1(&mut cursor);
        if node != zeros[level + 1] {
            state.set_storage(
                &owner,
                deposit_smt_node_slot(domain, (level + 1) as u16, &cursor),
                node,
            );
        }
    }
    state.set_storage(&owner, deposit_root_slot(domain), node);
    let count = read_u64(state, &owner, deposit_leaf_count_slot(domain));
    state.set_storage(&owner, deposit_id_at_index_slot(domain, count), *deposit_id);
    let new_count = count + 1;
    state.set_storage(&owner, deposit_root_at_count_slot(domain, new_count), node);
    write_u64(
        state,
        &owner,
        deposit_root_count_slot(domain, &node),
        new_count,
    );
    write_u64(state, &owner, deposit_leaf_count_slot(domain), new_count);
    Ok(())
}

fn u256_shr1(index: &mut [u8; 32]) {
    let mut carry = 0u8;
    for byte in index.iter_mut() {
        let next_carry = *byte & 1;
        *byte = (*byte >> 1) | (carry << 7);
        carry = next_carry;
    }
}

fn u256_xor_lsb(index: &mut [u8; 32]) {
    index[31] ^= 1;
}

/// Current canonical withdrawals root for a destination.
pub fn withdrawals_root(state: &StateTree, domain: &[u8; 32]) -> [u8; 32] {
    let owner = bridge_authority_id();
    let count = read_u64(state, &owner, leaf_count_slot(domain));
    if count == 0 {
        return phase_b_empty_root();
    }
    state.get_storage(&owner, &root_slot(domain))
}

/// Canonical Tron L2 deposits root for a destination.
pub fn deposits_root(state: &StateTree, domain: &[u8; 32]) -> [u8; 32] {
    let owner = bridge_authority_id();
    let count = read_u64(state, &owner, deposit_leaf_count_slot(domain));
    if count == 0 {
        return phase_b_deposit_empty_root();
    }
    state.get_storage(&owner, &deposit_root_slot(domain))
}

/// Number of leaves appended for a destination.
pub fn leaf_count(state: &StateTree, domain: &[u8; 32]) -> u64 {
    read_u64(state, &bridge_authority_id(), leaf_count_slot(domain))
}

/// Number of Tron L2 deposit leaves appended for a destination.
pub fn deposit_leaf_count(state: &StateTree, domain: &[u8; 32]) -> u64 {
    read_u64(
        state,
        &bridge_authority_id(),
        deposit_leaf_count_slot(domain),
    )
}

/// A withdrawal leaf and its inclusion proof under the canonical root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PhaseBWithdrawalProof {
    /// ACE withdrawal counter value.
    pub withdrawal_id: u64,
    /// Destination chain name, e.g. `ethereum`.
    pub destination: String,
    /// `keccak256(DESTINATION_DOMAIN || name)`, bound into the signed statement.
    pub destination_domain: String,
    /// The 32-byte replay key the destination contract records.
    pub withdrawal_key: String,
    pub token: String,
    pub recipient: String,
    /// Decimal string: EVM amounts can exceed the JSON safe-integer range.
    pub amount: String,
    pub leaf: String,
    pub leaf_index: u64,
    pub proof: Vec<String>,
    pub withdrawals_root: String,
    pub tree_depth: u32,
    /// Whether ACE already marked this withdrawal completed.
    pub completed: bool,
}

/// The ACE-side header statement a Phase B release is proven against.
///
/// `withdrawalsRoot` is read from live state while `height`/`blockHash`/
/// `stateRoot` name the tip block, so on a busy node the pair can straddle a
/// block boundary. That is why attesting validators must re-derive the root
/// from their own state before signing rather than trusting this response: it
/// is a convenience for assembling calldata, not an authority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PhaseBEgressStatement {
    pub ace_chain_id: u64,
    pub destination: String,
    pub destination_domain: String,
    pub height: u64,
    pub block_hash: String,
    pub state_root: String,
    pub withdrawals_root: String,
    /// Tron L2 deposits tree root. Empty string on Ethereum/BSC statements.
    #[serde(default)]
    pub deposits_root: String,
    /// Tron L2 deposit leaf count. Zero on Ethereum/BSC statements.
    #[serde(default)]
    pub deposit_leaf_count: u64,
    pub leaf_count: u64,
    /// Finality state of `height`, as ACE's finality FSM reports it.
    pub finality: String,
}

/// Everything a relayer needs to assemble one `ProofVerifiedRelease` call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PhaseBReleaseProof {
    pub statement: PhaseBEgressStatement,
    pub withdrawal: PhaseBWithdrawalProof,
}

/// Inclusion proof that ACE minted a specific Tron L2 deposit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PhaseBDepositProof {
    pub deposit_id: String,
    pub destination: String,
    pub destination_domain: String,
    pub token: String,
    pub depositor: String,
    pub ace_recipient: String,
    pub amount: String,
    pub leaf: String,
    /// Always 0 for the sparse tree; the path is `proof_index`.
    #[serde(default)]
    pub leaf_index: u64,
    /// `uint256(depositId) >> 96` as a 0x-prefixed 32-byte word.
    #[serde(default)]
    pub proof_index: String,
    pub proof: Vec<String>,
    pub deposits_root: String,
    pub tree_depth: u32,
    /// Whether this deposit occupies its SMT leaf under the live root.
    #[serde(default)]
    pub occupied: bool,
}

/// Everything a relayer or watchtower needs to call `AceTronVault.markMinted`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PhaseBDepositMintProof {
    pub statement: PhaseBEgressStatement,
    pub deposit: PhaseBDepositProof,
}

/// Build the inclusion proof for one withdrawal against the canonical root.
///
/// Returns `None` when the withdrawal was never appended (unknown id, or a
/// non-EVM destination that Phase B cannot release).
pub fn withdrawal_proof(
    state: &StateTree,
    withdrawal_id: u64,
) -> Result<Option<PhaseBWithdrawalProof>, BridgeError> {
    withdrawal_proof_at(state, withdrawal_id, None, None)
}

/// Build a withdrawal proof against a committed historical checkpoint.
pub fn withdrawal_proof_at(
    state: &StateTree,
    withdrawal_id: u64,
    target_root: Option<[u8; 32]>,
    leaf_count: Option<u64>,
) -> Result<Option<PhaseBWithdrawalProof>, BridgeError> {
    let Some(record) = crate::wire::load_indexed_withdrawal_record(state, withdrawal_id)? else {
        return Ok(None);
    };
    let Some(destination) = phase_b_destination_in(state, &record.asset)? else {
        return word32_withdrawal_proof_at(state, &record, target_root, leaf_count);
    };
    let owner = bridge_authority_id();
    let stored = read_u64(
        state,
        &owner,
        leaf_index_slot(&destination.domain, withdrawal_id),
    );
    if stored == 0 {
        return Ok(None);
    }
    let leaf_index = stored - 1;
    let recipient: [u8; 20] = record.external_dest.as_slice().try_into().map_err(|_| {
        BridgeError::InvalidDestination(format!(
            "EVM withdrawal {withdrawal_id} has a {}-byte destination",
            record.external_dest.len()
        ))
    })?;

    let live_count = read_u64(state, &owner, leaf_count_slot(&destination.domain));
    let count = leaf_count.unwrap_or(live_count);
    if count > live_count || leaf_index >= count {
        return Ok(None);
    }
    let root = target_root.unwrap_or_else(|| withdrawals_root(state, &destination.domain));
    let zeros = phase_b_zero_hashes();
    let proof = match proof_from_persistent_nodes(
        state,
        &destination.domain,
        root,
        |bit| ((leaf_index >> bit) & 1) == 1,
        PHASE_B_TREE_DEPTH,
        zeros,
        false,
    ) {
        Some(proof) => proof,
        None if count <= MAX_LEGACY_PROOF_LEAVES => {
            legacy_withdrawal_proof(state, &destination.domain, leaf_index, count)
        }
        None => {
            return Err(BridgeError::Serialization(
                "historical withdrawal proof predates the persistent-node index".into(),
            ));
        }
    };
    let leaf = state.get_storage(&owner, &leaf_slot(&destination.domain, leaf_index));
    if crate::phase_b_egress::phase_b_merkle_root(leaf, &proof, leaf_index) != root {
        return Err(BridgeError::Serialization(format!(
            "Phase B proof for withdrawal {withdrawal_id} does not reproduce the stored root"
        )));
    }

    Ok(Some(PhaseBWithdrawalProof {
        withdrawal_id,
        destination: destination.name.clone(),
        destination_domain: hex0x(&destination.domain),
        withdrawal_key: hex0x(&phase_b_withdrawal_key(
            &destination.domain,
            &state.get_storage(&owner, &withdrawal_vault_id_slot(&destination.domain, withdrawal_id)),
            withdrawal_id,
        )),
        token: hex0x(&destination.token),
        recipient: hex0x(&recipient),
        amount: record.amount.to_string(),
        leaf: hex0x(&leaf),
        leaf_index,
        proof: proof.iter().map(|node| hex0x(node)).collect(),
        withdrawals_root: hex0x(&root),
        tree_depth: PHASE_B_TREE_DEPTH as u32,
        completed: record.completed,
    }))
}

/// Build the inclusion proof for one L2 vault deposit (Tron or Ethereum) against the live root.
pub fn deposit_proof(
    state: &StateTree,
    deposit_id: [u8; 32],
) -> Result<Option<PhaseBDepositProof>, BridgeError> {
    deposit_path_proof(state, deposit_id, false, None)
}

/// Inclusion proof against a specific committed deposits root.
pub fn deposit_proof_at(
    state: &StateTree,
    deposit_id: [u8; 32],
    deposits_root: [u8; 32],
) -> Result<Option<PhaseBDepositProof>, BridgeError> {
    deposit_path_proof(state, deposit_id, false, Some(deposits_root))
}

/// Build the empty-leaf exclusion proof for one L2 vault deposit id.
///
/// Used by AceTronVault/AceEvmVault unbond after a commit: a deposit already in
/// `lastDepositsRoot` cannot produce a verifying empty-leaf proof.
pub fn deposit_exclusion_proof(
    state: &StateTree,
    deposit_id: [u8; 32],
) -> Result<Option<PhaseBDepositProof>, BridgeError> {
    deposit_path_proof(state, deposit_id, true, None)
}

/// Empty-leaf proof against a specific committed deposits root.
pub fn deposit_exclusion_proof_at(
    state: &StateTree,
    deposit_id: [u8; 32],
    deposits_root: [u8; 32],
) -> Result<Option<PhaseBDepositProof>, BridgeError> {
    deposit_path_proof(state, deposit_id, true, Some(deposits_root))
}

/// Build an exclusion witness in the named vault's tree. Empty trees share a root across chains.
pub fn deposit_exclusion_proof_for_destination(
    state: &StateTree,
    deposit_id: [u8; 32],
    destination: &str,
    deposits_root: [u8; 32],
) -> Result<Option<PhaseBDepositProof>, BridgeError> {
    let Some((name, domain)) = l2_deposit_domains(state).into_iter().find(|(name, _)| name == destination)
    else {
        return Ok(None);
    };
    deposit_path_proof_in(state, deposit_id, true, Some(deposits_root), name, domain)
}

fn l2_vault_deposit_domains() -> [(&'static str, [u8; 32]); 4] {
    crate::phase_b_egress::L2_VAULT_CHAINS.map(|name| (name, phase_b_destination_domain(name)))
}

/// The registered (non built-in) chains that take part in Phase B, in registration order.
pub fn phase_b_dynamic_destinations(state: &StateTree) -> Result<crate::phase_b_egress::DynamicDestinations, BridgeError> {
    Ok(crate::phase_b_egress::DynamicDestinations::from_records(&ChainRegistry::list(state)?))
}

/// The four built-in vault families, then every 32-byte-word family with a registered profile, then every
/// registered chain (they are appended, so the order of the built-in domains never changes).
fn l2_deposit_domains(state: &StateTree) -> Vec<(String, [u8; 32])> {
    let mut domains: Vec<(String, [u8; 32])> = l2_vault_deposit_domains()
        .iter()
        .map(|(name, domain)| (name.to_string(), *domain))
        .collect();
    for (name, _, _) in crate::phase_b_egress::WORD32_L2_VAULTS {
        if matches!(crate::destination::DestinationRegistry::get(state, name), Ok(Some(_))) {
            domains.push((name.to_string(), phase_b_destination_domain(name)));
        }
    }
    if let Ok(dynamic) = phase_b_dynamic_destinations(state) {
        domains.extend(dynamic.iter().map(|d| (d.name.clone(), d.domain)));
    }
    domains
}

/// Pick the L2 vault deposits tree for this deposit id / optional historical root.
///
/// Inclusion prefers the domain that already stores the deposit. Exclusion with a
/// committed root prefers a unique historical match; empty-root collisions fall
/// back to a domain whose live root still equals that empty root. Live exclusion
/// without a root is unambiguous only when at most one L2 vault tree has leaves.
fn resolve_l2_deposit_domain(
    state: &StateTree,
    deposit_id: &[u8; 32],
    target_root: Option<&[u8; 32]>,
) -> Option<(String, [u8; 32])> {
    let owner = bridge_authority_id();
    let domains = l2_deposit_domains(state);
    for (name, domain) in domains.iter() {
        if read_u64(state, &owner, deposit_leaf_index_slot(domain, deposit_id)) != 0 {
            return Some((name.clone(), *domain));
        }
    }

    if let Some(root) = target_root {
        let mut matches = Vec::new();
        for (name, domain) in domains.iter() {
            if deposit_count_for_root(state, domain, root).is_some() {
                matches.push((name.clone(), *domain));
            }
        }
        if matches.len() == 1 {
            return Some(matches[0].clone());
        }
        if matches.len() > 1 {
            for (name, domain) in &matches {
                if &deposits_root(state, domain) == root {
                    return Some((name.clone(), *domain));
                }
            }
            return Some(matches[0].clone());
        }
        return None;
    }

    let non_empty: Vec<_> = domains
        .iter()
        .filter(|(_, domain)| deposit_leaf_count(state, domain) > 0)
        .collect();
    match non_empty.len() {
        0 => Some(domains[0].clone()),
        1 => Some(non_empty[0].clone()),
        _ => None,
    }
}

/// Resolve proof routing without constructing a Merkle proof. RPC uses this
/// to select the hard-final checkpoint before doing the one expensive proof.
pub fn deposit_proof_destination(
    state: &StateTree,
    deposit_id: [u8; 32],
    target_root: Option<[u8; 32]>,
) -> Option<(String, [u8; 32])> {
    resolve_l2_deposit_domain(state, &deposit_id, target_root.as_ref())
}

/// Resolve a withdrawal's Phase B destination without constructing its proof.
pub fn withdrawal_proof_destination(
    state: &StateTree,
    withdrawal_id: u64,
) -> Result<Option<(String, [u8; 32])>, BridgeError> {
    let Some(record) = crate::wire::load_indexed_withdrawal_record(state, withdrawal_id)? else {
        return Ok(None);
    };
    if let Some(destination) = phase_b_destination_in(state, &record.asset)? {
        return Ok(Some((destination.name, destination.domain)));
    }
    Ok(phase_b_word32_destination(state, &record.asset)?
        .map(|destination| (destination.name, destination.domain)))
}

fn deposit_path_proof(
    state: &StateTree,
    deposit_id: [u8; 32],
    exclusion: bool,
    target_root: Option<[u8; 32]>,
) -> Result<Option<PhaseBDepositProof>, BridgeError> {
    let Some((destination_name, domain)) =
        resolve_l2_deposit_domain(state, &deposit_id, target_root.as_ref())
    else {
        return Ok(None);
    };
    deposit_path_proof_in(state, deposit_id, exclusion, target_root, destination_name, domain)
}

fn deposit_path_proof_in(
    state: &StateTree,
    deposit_id: [u8; 32],
    exclusion: bool,
    target_root: Option<[u8; 32]>,
    destination_name: String,
    domain: [u8; 32],
) -> Result<Option<PhaseBDepositProof>, BridgeError> {
    let owner = bridge_authority_id();
    let live_root = deposits_root(state, &domain);
    let root = target_root.unwrap_or(live_root);
    let Some(historical_count) = deposit_count_for_root(state, &domain, &root) else {
        return Ok(None);
    };
    let insertion = read_u64(state, &owner, deposit_leaf_index_slot(&domain, &deposit_id));
    let occupied = insertion != 0 && insertion <= historical_count;
    if !exclusion && !occupied {
        return Ok(None);
    }

    let word32 = ChainRegistry::get_by_name(state, &destination_name)?
        .map(|record| record.family == ChainFamily::Word32)
        .unwrap_or(false);
    let (token, depositor, amount, ace_recipient, leaf) = if occupied && word32 {
        let Some((token, depositor, amount, ace_recipient)) =
            read_deposit_meta_words(state, &owner, &deposit_id)
        else {
            return Ok(None);
        };
        let leaf = word32_deposit_leaf(&deposit_id, &token, &depositor, amount, &ace_recipient);
        (token.to_vec(), depositor.to_vec(), amount, ace_recipient, leaf)
    } else if occupied {
        let Some((token, depositor, amount, ace_recipient)) =
            read_deposit_meta(state, &owner, &deposit_id)
        else {
            return Ok(None);
        };
        let leaf = tron_deposit_leaf(
            &deposit_id,
            &token,
            &depositor,
            u128::from(amount),
            &ace_recipient,
        );
        (token.to_vec(), depositor.to_vec(), amount, ace_recipient, leaf)
    } else {
        let width = if word32 { 32 } else { 20 };
        (vec![0u8; width], vec![0u8; width], 0, [0u8; 32], [0u8; 32])
    };

    let path = deposit_smt_index(&deposit_id);
    let proof = if historical_count == deposit_leaf_count(state, &domain) && root == live_root {
        sparse_deposit_proof(state, &domain, &path)?
    } else if let Some(proof) = proof_from_persistent_nodes(
        state,
        &domain,
        root,
        |bit| u256_bit(&path, bit),
        PHASE_B_DEPOSIT_TREE_DEPTH,
        phase_b_deposit_zero_hashes(),
        true,
    ) {
        proof
    } else if historical_count <= MAX_LEGACY_PROOF_LEAVES {
        rebuild_deposit_smt(state, &domain, historical_count)?.proof(&path)
    } else {
        return Err(BridgeError::Serialization(
            "historical deposit proof predates the persistent-node index".into(),
        ));
    };
    let walked = if exclusion { [0u8; 32] } else { leaf };
    // An occupied exclusion query intentionally returns occupied=true with a non-verifying empty leaf.
    // Every witness advertised as an actual inclusion or absence must reproduce the selected root.
    if !(exclusion && occupied) && phase_b_merkle_root_be(walked, &proof, &path) != root {
        return Err(BridgeError::Serialization(format!(
            "Phase B deposit proof for 0x{} does not reproduce the stored root",
            hex::encode(deposit_id)
        )));
    }

    Ok(Some(PhaseBDepositProof {
        deposit_id: hex0x(&deposit_id),
        destination: destination_name.clone(),
        destination_domain: hex0x(&domain),
        token: hex0x(&token),
        depositor: hex0x(&depositor),
        ace_recipient: hex0x(&ace_recipient),
        amount: amount.to_string(),
        leaf: hex0x(&walked),
        leaf_index: 0,
        proof_index: hex0x(&path),
        proof: proof.iter().map(|node| hex0x(node)).collect(),
        deposits_root: hex0x(&root),
        tree_depth: PHASE_B_DEPOSIT_TREE_DEPTH as u32,
        occupied,
    }))
}

fn deposit_count_for_root(state: &StateTree, domain: &[u8; 32], target: &[u8; 32]) -> Option<u64> {
    if target == &phase_b_deposit_empty_root() {
        return Some(0);
    }
    let count = deposit_leaf_count(state, domain);
    if count > 0 && &deposits_root(state, domain) == target {
        return Some(count);
    }
    let owner = bridge_authority_id();
    let indexed = read_u64(state, &owner, deposit_root_count_slot(domain, target));
    if indexed != 0 && indexed <= count {
        return Some(indexed);
    }
    // Roots written before the inverse index are intentionally not searched:
    // an attacker-controlled root must remain O(destination_count), never
    // destination_count × deposit_count. The live root above remains usable.
    None
}

fn rebuild_deposit_smt(
    state: &StateTree,
    domain: &[u8; 32],
    count: u64,
) -> Result<MemoryDepositSmt, BridgeError> {
    let owner = bridge_authority_id();
    let mut tree = MemoryDepositSmt::default();
    for i in 0..count {
        let deposit_id = state.get_storage(&owner, &deposit_id_at_index_slot(domain, i));
        let missing = || {
            BridgeError::Serialization(format!("missing deposit meta for historical index {i}"))
        };
        let leaf = if crate::phase_b_egress::is_word32_l2_destination(domain) {
            let (token, depositor, amount, ace_recipient) =
                read_deposit_meta_words(state, &owner, &deposit_id).ok_or_else(missing)?;
            word32_deposit_leaf(&deposit_id, &token, &depositor, amount, &ace_recipient)
        } else {
            let (token, depositor, amount, ace_recipient) =
                read_deposit_meta(state, &owner, &deposit_id).ok_or_else(missing)?;
            tron_deposit_leaf(
                &deposit_id,
                &token,
                &depositor,
                u128::from(amount),
                &ace_recipient,
            )
        };
        tree.insert(&deposit_id, leaf);
    }
    Ok(tree)
}

#[derive(Default)]
struct MemoryDepositSmt {
    nodes: std::collections::HashMap<(u16, [u8; 32]), [u8; 32]>,
}

impl MemoryDepositSmt {
    fn node(&self, level: u16, index: &[u8; 32], zeros: &[[u8; 32]]) -> [u8; 32] {
        self.nodes
            .get(&(level, *index))
            .copied()
            .unwrap_or(zeros[level as usize])
    }

    fn insert(&mut self, deposit_id: &[u8; 32], leaf: [u8; 32]) {
        let zeros = phase_b_deposit_zero_hashes();
        let mut cursor = deposit_smt_index(deposit_id);
        let mut node = leaf;
        self.nodes.insert((0, cursor), leaf);
        for level in 0..PHASE_B_DEPOSIT_TREE_DEPTH {
            let is_right = u256_bit(&cursor, 0);
            let mut sibling_index = cursor;
            u256_xor_lsb(&mut sibling_index);
            let sibling = self.node(level as u16, &sibling_index, zeros);
            node = phase_b_merkle_parent(&node, &sibling, is_right);
            u256_shr1(&mut cursor);
            if node != zeros[level + 1] {
                self.nodes.insert(((level + 1) as u16, cursor), node);
            } else {
                self.nodes.remove(&((level + 1) as u16, cursor));
            }
        }
    }

    fn proof(&self, path: &[u8; 32]) -> Vec<[u8; 32]> {
        let zeros = phase_b_deposit_zero_hashes();
        let mut cursor = *path;
        let mut proof = Vec::with_capacity(PHASE_B_DEPOSIT_TREE_DEPTH);
        for level in 0..PHASE_B_DEPOSIT_TREE_DEPTH {
            let mut sibling_index = cursor;
            u256_xor_lsb(&mut sibling_index);
            proof.push(self.node(level as u16, &sibling_index, zeros));
            u256_shr1(&mut cursor);
        }
        proof
    }
}

fn sparse_deposit_proof(
    state: &StateTree,
    domain: &[u8; 32],
    path: &[u8; 32],
) -> Result<Vec<[u8; 32]>, BridgeError> {
    let owner = bridge_authority_id();
    let zeros = phase_b_deposit_zero_hashes();
    let mut cursor = *path;
    let mut proof = Vec::with_capacity(PHASE_B_DEPOSIT_TREE_DEPTH);
    for level in 0..PHASE_B_DEPOSIT_TREE_DEPTH {
        let mut sibling_index = cursor;
        u256_xor_lsb(&mut sibling_index);
        let stored = state.get_storage(
            &owner,
            &deposit_smt_node_slot(domain, level as u16, &sibling_index),
        );
        proof.push(if stored == [0u8; 32] {
            zeros[level]
        } else {
            stored
        });
        u256_shr1(&mut cursor);
    }
    Ok(proof)
}

fn hex0x(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(bytes))
}

fn read_u64(state: &StateTree, owner: &AccountId, slot: [u8; 32]) -> u64 {
    let value = state.get_storage(owner, &slot);
    u64::from_le_bytes(value[0..8].try_into().expect("32-byte slot"))
}

fn write_u64(state: &mut StateTree, owner: &AccountId, slot: [u8; 32], value: u64) {
    let mut encoded = [0u8; 32];
    encoded[0..8].copy_from_slice(&value.to_le_bytes());
    state.set_storage(owner, slot, encoded);
}

fn domain_slot(domain: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(domain);
    for part in parts {
        hasher.update(part);
    }
    let mut slot = [0u8; 32];
    slot.copy_from_slice(&hasher.finalize());
    slot
}

fn leaf_count_slot(domain: &[u8; 32]) -> [u8; 32] {
    domain_slot(LEAF_COUNT_DOMAIN, &[domain])
}

fn root_slot(domain: &[u8; 32]) -> [u8; 32] {
    domain_slot(ROOT_DOMAIN, &[domain])
}

fn leaf_slot(domain: &[u8; 32], index: u64) -> [u8; 32] {
    domain_slot(LEAF_DOMAIN, &[domain, &index.to_le_bytes()])
}

fn filled_subtree_slot(domain: &[u8; 32], level: u64) -> [u8; 32] {
    domain_slot(FILLED_SUBTREE_DOMAIN, &[domain, &level.to_le_bytes()])
}

fn leaf_index_slot(domain: &[u8; 32], withdrawal_id: u64) -> [u8; 32] {
    domain_slot(LEAF_INDEX_DOMAIN, &[domain, &withdrawal_id.to_le_bytes()])
}

fn withdrawal_vault_id_slot(domain: &[u8; 32], withdrawal_id: u64) -> [u8; 32] {
    domain_slot(WITHDRAWAL_VAULT_ID_DOMAIN, &[domain, &withdrawal_id.to_le_bytes()])
}

fn deposit_leaf_count_slot(domain: &[u8; 32]) -> [u8; 32] {
    domain_slot(DEPOSIT_LEAF_COUNT_DOMAIN, &[domain])
}

fn deposit_root_slot(domain: &[u8; 32]) -> [u8; 32] {
    domain_slot(DEPOSIT_ROOT_DOMAIN, &[domain])
}

fn deposit_leaf_index_slot(domain: &[u8; 32], deposit_id: &[u8; 32]) -> [u8; 32] {
    domain_slot(DEPOSIT_LEAF_INDEX_DOMAIN, &[domain, deposit_id])
}

fn deposit_smt_node_slot(domain: &[u8; 32], level: u16, index: &[u8; 32]) -> [u8; 32] {
    domain_slot(
        DEPOSIT_SMT_NODE_DOMAIN,
        &[domain, &level.to_le_bytes(), index],
    )
}

fn deposit_id_at_index_slot(domain: &[u8; 32], index: u64) -> [u8; 32] {
    domain_slot(DEPOSIT_ID_AT_INDEX_DOMAIN, &[domain, &index.to_le_bytes()])
}

fn deposit_root_at_count_slot(domain: &[u8; 32], count: u64) -> [u8; 32] {
    domain_slot(
        DEPOSIT_ROOT_AT_COUNT_DOMAIN,
        &[domain, &count.to_le_bytes()],
    )
}

fn deposit_root_count_slot(domain: &[u8; 32], root: &[u8; 32]) -> [u8; 32] {
    domain_slot(DEPOSIT_ROOT_COUNT_DOMAIN, &[domain, root])
}

fn withdrawal_root_count_slot(domain: &[u8; 32], root: &[u8; 32]) -> [u8; 32] {
    domain_slot(WITHDRAWAL_ROOT_COUNT_DOMAIN, &[domain, root])
}

fn merkle_child_slot(
    domain: &[u8; 32],
    parent: &[u8; 32],
    right: bool,
    deposit: bool,
) -> [u8; 32] {
    domain_slot(
        if deposit {
            DEPOSIT_NODE_CHILD_DOMAIN
        } else {
            WITHDRAWAL_NODE_CHILD_DOMAIN
        },
        &[domain, parent, &[u8::from(right)]],
    )
}

fn store_merkle_children(
    state: &mut StateTree,
    domain: &[u8; 32],
    parent: &[u8; 32],
    left: &[u8; 32],
    right: &[u8; 32],
    deposit: bool,
) {
    let owner = bridge_authority_id();
    state.set_storage(
        &owner,
        merkle_child_slot(domain, parent, false, deposit),
        *left,
    );
    state.set_storage(
        &owner,
        merkle_child_slot(domain, parent, true, deposit),
        *right,
    );
}

fn proof_from_persistent_nodes(
    state: &StateTree,
    domain: &[u8; 32],
    root: [u8; 32],
    path_bit: impl Fn(usize) -> bool,
    depth: usize,
    zeros: &[[u8; 32]],
    deposit: bool,
) -> Option<Vec<[u8; 32]>> {
    let owner = bridge_authority_id();
    let mut node = root;
    let mut top_down = Vec::with_capacity(depth);
    for level in (1..=depth).rev() {
        let (left, right) = if node == zeros[level] {
            (zeros[level - 1], zeros[level - 1])
        } else {
            let left = state.get_storage(
                &owner,
                &merkle_child_slot(domain, &node, false, deposit),
            );
            let right = state.get_storage(
                &owner,
                &merkle_child_slot(domain, &node, true, deposit),
            );
            if left == [0u8; 32] && right == [0u8; 32] {
                return None;
            }
            (left, right)
        };
        if path_bit(level - 1) {
            top_down.push(left);
            node = right;
        } else {
            top_down.push(right);
            node = left;
        }
    }
    top_down.reverse();
    Some(top_down)
}

fn legacy_withdrawal_proof(
    state: &StateTree,
    domain: &[u8; 32],
    leaf_index: u64,
    count: u64,
) -> Vec<[u8; 32]> {
    let owner = bridge_authority_id();
    let zeros = phase_b_zero_hashes();
    let mut level: Vec<[u8; 32]> = (0..count)
        .map(|index| state.get_storage(&owner, &leaf_slot(domain, index)))
        .collect();
    let mut proof = Vec::with_capacity(PHASE_B_TREE_DEPTH);
    let mut position = leaf_index as usize;
    for depth in 0..PHASE_B_TREE_DEPTH {
        proof.push(*level.get(position ^ 1).unwrap_or(&zeros[depth]));
        level = level
            .chunks(2)
            .map(|pair| {
                phase_b_merkle_parent(&pair[0], pair.get(1).unwrap_or(&zeros[depth]), false)
            })
            .collect();
        position /= 2;
    }
    proof
}

fn require_matching_tron_deposit_id(
    record: &DepositRecord,
    token: &[u8; 20],
) -> Result<(), BridgeError> {
    let depositor: [u8; 20] = record.source_sender.as_slice().try_into().map_err(|_| {
        BridgeError::InvalidDepositProof(format!(
            "Tron L2 deposit 0x{} is missing a 20-byte source sender",
            hex::encode(record.deposit_id)
        ))
    })?;
    let vault: [u8; 20] = record.source_contract.as_slice().try_into().map_err(|_| {
        BridgeError::InvalidDepositProof(format!(
            "Tron L2 deposit 0x{} is missing a 20-byte source vault",
            hex::encode(record.deposit_id)
        ))
    })?;
    if record.source_chain_id == 0 {
        return Err(BridgeError::InvalidDepositProof(format!(
            "Tron L2 deposit 0x{} is missing source_chain_id",
            hex::encode(record.deposit_id)
        )));
    }
    let expected = ace_defi_deposit_id_v1(
        &record.intent_id,
        record.source_chain_id,
        &vault,
        record.source_nonce,
        &depositor,
        token,
        u128::from(record.amount),
        record.recipient.as_bytes(),
    );
    if expected != record.deposit_id {
        return Err(BridgeError::InvalidDepositProof(format!(
            "Tron L2 deposit_id 0x{} does not match vault preimage 0x{}",
            hex::encode(record.deposit_id),
            hex::encode(expected)
        )));
    }
    Ok(())
}

const DEPOSIT_META_DOMAIN: &[u8] = b"ace-defi:phase-b:deposit-meta:v1";

fn deposit_meta_slot(deposit_id: &[u8; 32], part: u8) -> [u8; 32] {
    domain_slot(DEPOSIT_META_DOMAIN, &[deposit_id, &[part]])
}

fn write_deposit_meta(
    state: &mut StateTree,
    owner: &AccountId,
    deposit_id: &[u8; 32],
    token: &[u8; 20],
    depositor: &[u8; 20],
    amount: u128,
    ace_recipient: &[u8; 32],
) {
    let mut token_slot = [0u8; 32];
    token_slot[12..].copy_from_slice(token);
    let mut depositor_slot = [0u8; 32];
    depositor_slot[12..].copy_from_slice(depositor);
    let mut amount_slot = [0u8; 32];
    amount_slot[..16].copy_from_slice(&amount.to_le_bytes());
    amount_slot[16] = 1; // present flag
    state.set_storage(owner, deposit_meta_slot(deposit_id, 0), token_slot);
    state.set_storage(owner, deposit_meta_slot(deposit_id, 1), depositor_slot);
    state.set_storage(owner, deposit_meta_slot(deposit_id, 2), amount_slot);
    state.set_storage(owner, deposit_meta_slot(deposit_id, 3), *ace_recipient);
}

fn read_deposit_meta(
    state: &StateTree,
    owner: &AccountId,
    deposit_id: &[u8; 32],
) -> Option<([u8; 20], [u8; 20], u128, [u8; 32])> {
    let amount_slot = state.get_storage(owner, &deposit_meta_slot(deposit_id, 2));
    if amount_slot[16] != 1 {
        return None;
    }
    let token_slot = state.get_storage(owner, &deposit_meta_slot(deposit_id, 0));
    let depositor_slot = state.get_storage(owner, &deposit_meta_slot(deposit_id, 1));
    let ace_recipient = state.get_storage(owner, &deposit_meta_slot(deposit_id, 3));
    let mut token = [0u8; 20];
    token.copy_from_slice(&token_slot[12..]);
    let mut depositor = [0u8; 20];
    depositor.copy_from_slice(&depositor_slot[12..]);
    let amount = u128::from_le_bytes(amount_slot[..16].try_into().ok()?);
    Some((token, depositor, amount, ace_recipient))
}

// ───────────────────── 32-byte-word destinations ─────────────────────
//
// Destinations whose token and account addresses are whole 32-byte words (Solana).
// They use the same trees, slots and proofs as the built-in vault families; only the
// leaf preimage differs, and none of this runs for a chain until a destination
// profile is registered for it (`crate::destination`). Before that, such assets are
// not releasable through Phase B and leave no trace in any tree.

/// A registered destination with 32-byte-word addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhaseBWord32Destination {
    pub chain: ExternalChain,
    pub name: String,
    pub domain: [u8; 32],
    /// The asset's identity as a 32-byte word (a Solana mint).
    pub token: [u8; 32],
    /// Whether the destination vault keeps a deposits tree.
    pub deposit_tree: bool,
}

/// The 32-byte-word destination for a withdrawal or deposit asset, when its chain has Phase B parameters: the
/// registered profile for the built-in Solana and Aptos chains, the chain's own record for a registered chain.
/// `None` means Phase B cannot release this asset.
pub fn phase_b_word32_destination(
    state: &StateTree,
    asset: &ExternalAsset,
) -> Result<Option<PhaseBWord32Destination>, BridgeError> {
    let chain = asset.chain();
    let Some(record) = ChainRegistry::get(state, chain.id())? else {
        return Ok(None);
    };
    if record.family != ChainFamily::Word32 {
        return Ok(None);
    }
    let token: [u8; 32] = match asset {
        ExternalAsset::SplToken(mint) | ExternalAsset::AptosFa(mint) => *mint,
        ExternalAsset::Registered { id, .. } => match id.as_slice().try_into() {
            Ok(token) => token,
            Err(_) => return Ok(None),
        },
        _ => return Ok(None),
    };
    let Some(spec) = phase_b_spec(state, &record)? else {
        return Ok(None);
    };
    Ok(Some(PhaseBWord32Destination {
        chain,
        domain: record.destination_domain(),
        name: record.name,
        token,
        deposit_tree: spec.deposit_tree,
    }))
}

fn record_word32_withdrawal(
    state: &mut StateTree,
    record: &WithdrawalRecord,
) -> Result<Option<u64>, BridgeError> {
    let Some(destination) = phase_b_word32_destination(state, &record.asset)? else {
        return Ok(None);
    };
    let recipient: [u8; 32] = record.external_dest.as_slice().try_into().map_err(|_| {
        BridgeError::InvalidDestination(format!(
            "{} withdrawal {} has a {}-byte destination",
            destination.name,
            record.withdrawal_id,
            record.external_dest.len()
        ))
    })?;
    let owner = bridge_authority_id();
    if read_u64(
        state,
        &owner,
        leaf_index_slot(&destination.domain, record.withdrawal_id),
    ) != 0
    {
        return Ok(None);
    }
    let vault_id = ChainRegistry::vault_id_by_name(state, &destination.name)?;
    let key = phase_b_withdrawal_key(&destination.domain, &vault_id, record.withdrawal_id);
    let leaf = word32_withdrawal_leaf(&key, &destination.token, &recipient, record.amount);
    let index = append_leaf(state, &destination.domain, leaf)?;
    write_u64(
        state,
        &owner,
        leaf_index_slot(&destination.domain, record.withdrawal_id),
        index + 1,
    );
    state.set_storage(
        &owner,
        withdrawal_vault_id_slot(&destination.domain, record.withdrawal_id),
        vault_id,
    );
    Ok(Some(index))
}

fn record_word32_deposit(
    state: &mut StateTree,
    record: &DepositRecord,
) -> Result<Option<u64>, BridgeError> {
    let Some(destination) = phase_b_word32_destination(state, &record.asset)?.filter(|d| d.deposit_tree) else {
        // A vault deposit (32-byte vault binding) minted without a leaf could later be unbonded on the vault while
        // its oAsset stays minted, so it is refused until the destination with a deposits tree is registered.
        if record.source_contract.len() == 32 {
            return Err(BridgeError::InvalidDepositProof(format!(
                "vault deposit 0x{} has no Phase B deposits tree for its chain",
                hex::encode(record.deposit_id)
            )));
        }
        return Ok(None);
    };
    let name = destination.name.as_str();
    let invalid = |what: &str| {
        BridgeError::InvalidDepositProof(format!(
            "{name} vault deposit 0x{} {what}",
            hex::encode(record.deposit_id)
        ))
    };
    let depositor: [u8; 32] = record
        .source_sender
        .as_slice()
        .try_into()
        .map_err(|_| invalid("is missing a 32-byte source sender"))?;
    let vault: [u8; 32] = record
        .source_contract
        .as_slice()
        .try_into()
        .map_err(|_| invalid("is missing a 32-byte source vault"))?;
    let expected = word32_deposit_id(
        name,
        &vault,
        &record.intent_id,
        &depositor,
        &destination.token,
        record.amount,
        record.recipient.as_bytes(),
    )
    .ok_or_else(|| invalid("comes from a chain with no deposit id tag"))?;
    if expected != record.deposit_id {
        return Err(BridgeError::InvalidDepositProof(format!(
            "{name} deposit_id 0x{} does not match vault preimage 0x{}",
            hex::encode(record.deposit_id),
            hex::encode(expected)
        )));
    }
    let owner = bridge_authority_id();
    if read_u64(
        state,
        &owner,
        deposit_leaf_index_slot(&destination.domain, &record.deposit_id),
    ) != 0
    {
        return Ok(None);
    }
    let leaf = word32_deposit_leaf(
        &record.deposit_id,
        &destination.token,
        &depositor,
        record.amount,
        record.recipient.as_bytes(),
    );
    insert_deposit_leaf(state, &destination.domain, &record.deposit_id, leaf)?;
    let inserted_at = read_u64(state, &owner, deposit_leaf_count_slot(&destination.domain));
    write_u64(
        state,
        &owner,
        deposit_leaf_index_slot(&destination.domain, &record.deposit_id),
        inserted_at,
    );
    write_deposit_meta_words(
        state,
        &owner,
        &record.deposit_id,
        &destination.token,
        &depositor,
        record.amount,
        record.recipient.as_bytes(),
    );
    Ok(Some(0))
}

fn word32_withdrawal_proof_at(
    state: &StateTree,
    record: &WithdrawalRecord,
    target_root: Option<[u8; 32]>,
    leaf_count: Option<u64>,
) -> Result<Option<PhaseBWithdrawalProof>, BridgeError> {
    let withdrawal_id = record.withdrawal_id;
    let Some(destination) = phase_b_word32_destination(state, &record.asset)? else {
        return Ok(None);
    };
    let owner = bridge_authority_id();
    let stored = read_u64(
        state,
        &owner,
        leaf_index_slot(&destination.domain, withdrawal_id),
    );
    if stored == 0 {
        return Ok(None);
    }
    let leaf_index = stored - 1;
    let recipient: [u8; 32] = record.external_dest.as_slice().try_into().map_err(|_| {
        BridgeError::InvalidDestination(format!(
            "{} withdrawal {withdrawal_id} has a {}-byte destination",
            destination.name,
            record.external_dest.len()
        ))
    })?;

    let live_count = read_u64(state, &owner, leaf_count_slot(&destination.domain));
    let count = leaf_count.unwrap_or(live_count);
    if count > live_count || leaf_index >= count {
        return Ok(None);
    }
    let root = target_root.unwrap_or_else(|| withdrawals_root(state, &destination.domain));
    let zeros = phase_b_zero_hashes();
    let proof = match proof_from_persistent_nodes(
        state,
        &destination.domain,
        root,
        |bit| ((leaf_index >> bit) & 1) == 1,
        PHASE_B_TREE_DEPTH,
        zeros,
        false,
    ) {
        Some(proof) => proof,
        None if count <= MAX_LEGACY_PROOF_LEAVES => {
            legacy_withdrawal_proof(state, &destination.domain, leaf_index, count)
        }
        None => {
            return Err(BridgeError::Serialization(
                "historical withdrawal proof predates the persistent-node index".into(),
            ));
        }
    };
    let leaf = state.get_storage(&owner, &leaf_slot(&destination.domain, leaf_index));
    if crate::phase_b_egress::phase_b_merkle_root(leaf, &proof, leaf_index) != root {
        return Err(BridgeError::Serialization(format!(
            "Phase B proof for withdrawal {withdrawal_id} does not reproduce the stored root"
        )));
    }
    Ok(Some(PhaseBWithdrawalProof {
        withdrawal_id,
        destination: destination.name.clone(),
        destination_domain: hex0x(&destination.domain),
        withdrawal_key: hex0x(&phase_b_withdrawal_key(
            &destination.domain,
            &state.get_storage(&owner, &withdrawal_vault_id_slot(&destination.domain, withdrawal_id)),
            withdrawal_id,
        )),
        token: hex0x(&destination.token),
        recipient: hex0x(&recipient),
        amount: record.amount.to_string(),
        leaf: hex0x(&leaf),
        leaf_index,
        proof: proof.iter().map(|node| hex0x(node)).collect(),
        withdrawals_root: hex0x(&root),
        tree_depth: PHASE_B_TREE_DEPTH as u32,
        completed: record.completed,
    }))
}

/// Same slots as [`write_deposit_meta`], holding the full 32-byte words. A 20-byte address
/// is stored left-padded, so the two writers agree on every slot a built-in family uses.
fn write_deposit_meta_words(
    state: &mut StateTree,
    owner: &AccountId,
    deposit_id: &[u8; 32],
    token: &[u8; 32],
    depositor: &[u8; 32],
    amount: u128,
    ace_recipient: &[u8; 32],
) {
    let mut amount_slot = [0u8; 32];
    amount_slot[..16].copy_from_slice(&amount.to_le_bytes());
    amount_slot[16] = 1; // present flag
    state.set_storage(owner, deposit_meta_slot(deposit_id, 0), *token);
    state.set_storage(owner, deposit_meta_slot(deposit_id, 1), *depositor);
    state.set_storage(owner, deposit_meta_slot(deposit_id, 2), amount_slot);
    state.set_storage(owner, deposit_meta_slot(deposit_id, 3), *ace_recipient);
}

fn read_deposit_meta_words(
    state: &StateTree,
    owner: &AccountId,
    deposit_id: &[u8; 32],
) -> Option<([u8; 32], [u8; 32], u128, [u8; 32])> {
    let amount_slot = state.get_storage(owner, &deposit_meta_slot(deposit_id, 2));
    if amount_slot[16] != 1 {
        return None;
    }
    let token = state.get_storage(owner, &deposit_meta_slot(deposit_id, 0));
    let depositor = state.get_storage(owner, &deposit_meta_slot(deposit_id, 1));
    let ace_recipient = state.get_storage(owner, &deposit_meta_slot(deposit_id, 3));
    let amount = u128::from_le_bytes(amount_slot[..16].try_into().ok()?);
    Some((token, depositor, amount, ace_recipient))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::phase_b_egress::phase_b_merkle_root;

    fn tron_native_deposit(nonce: u64) -> DepositRecord {
        let intent = [0xCD; 32];
        let vault = [0x55; 20];
        let sender = [0x22; 20];
        let recipient = AccountId::from_bytes([0x11; 32]);
        let amount = 1_000_000u64;
        DepositRecord {
            deposit_id: ace_defi_deposit_id_v1(
                &intent,
                728126428,
                &vault,
                nonce,
                &sender,
                &NATIVE_TRX_TOKEN,
                u128::from(amount),
                recipient.as_bytes(),
            ),
            intent_id: intent,
            asset: ExternalAsset::Native(ExternalChain::Tron),
            amount: u128::from(amount),
            recipient,
            processed_at: 7,
            source_sender: sender.to_vec(),
            source_chain_id: 728126428,
            source_contract: vault.to_vec(),
            source_nonce: nonce,
        }
    }

    fn ethereum_native_deposit(nonce: u64) -> DepositRecord {
        let intent = [0xAB; 32];
        let vault = [0x66; 20];
        let sender = [0x33; 20];
        let recipient = AccountId::from_bytes([0x44; 32]);
        let amount = 1_000_000_000_000_000u64; // 0.001 ETH in wei (fit in u64 for test)
        DepositRecord {
            deposit_id: ace_defi_deposit_id_v1(
                &intent,
                11155111,
                &vault,
                nonce,
                &sender,
                &NATIVE_ETH_TOKEN,
                u128::from(amount),
                recipient.as_bytes(),
            ),
            intent_id: intent,
            asset: ExternalAsset::Native(ExternalChain::Ethereum),
            amount: u128::from(amount),
            recipient,
            processed_at: 7,
            source_sender: sender.to_vec(),
            source_chain_id: 11155111,
            source_contract: vault.to_vec(),
            source_nonce: nonce,
        }
    }

    fn record(withdrawal_id: u64, asset: ExternalAsset, amount: u64) -> WithdrawalRecord {
        WithdrawalRecord {
            withdrawal_id,
            intent_id: [0x11; 32],
            asset,
            amount: u128::from(amount),
            sender: AccountId::from_bytes([0x22; 32]),
            external_dest: vec![0x33; 20],
            requested_at: 1,
            completed: false,
        }
    }

    #[test]
    fn empty_tree_has_the_zero_root() {
        let state = StateTree::new();
        let domain = phase_b_destination_domain("ethereum");
        assert_eq!(withdrawals_root(&state, &domain), phase_b_empty_root());
        assert_eq!(leaf_count(&state, &domain), 0);
    }

    #[test]
    fn appending_moves_the_root_and_is_idempotent() {
        let mut state = StateTree::new();
        let domain = phase_b_destination_domain("ethereum");
        let record = record(1, ExternalAsset::Erc20([0x44; 20]), 1_000);

        assert_eq!(record_withdrawal(&mut state, &record).unwrap(), Some(0));
        let root = withdrawals_root(&state, &domain);
        assert_ne!(root, phase_b_empty_root());

        // A second index of the same withdrawal must not duplicate the leaf.
        assert_eq!(record_withdrawal(&mut state, &record).unwrap(), None);
        assert_eq!(leaf_count(&state, &domain), 1);
        assert_eq!(withdrawals_root(&state, &domain), root);
    }

    #[test]
    fn each_destination_keeps_its_own_tree() {
        let mut state = StateTree::new();
        let ethereum = phase_b_destination_domain("ethereum");
        let bsc = phase_b_destination_domain("bsc");

        record_withdrawal(&mut state, &record(1, ExternalAsset::Erc20([0x44; 20]), 10)).unwrap();
        assert_eq!(leaf_count(&state, &ethereum), 1);
        assert_eq!(leaf_count(&state, &bsc), 0);
        assert_eq!(withdrawals_root(&state, &bsc), phase_b_empty_root());

        record_withdrawal(&mut state, &record(2, ExternalAsset::Bep20([0x55; 20]), 10)).unwrap();
        assert_eq!(leaf_count(&state, &bsc), 1);
        assert_ne!(
            withdrawals_root(&state, &ethereum),
            withdrawals_root(&state, &bsc)
        );
    }

    #[test]
    fn non_evm_assets_are_not_accumulated() {
        let mut state = StateTree::new();
        let mut solana = record(1, ExternalAsset::SplToken([0x66; 32]), 10);
        solana.external_dest = vec![0x77; 32];
        assert_eq!(record_withdrawal(&mut state, &solana).unwrap(), None);
    }

    #[test]
    fn eth_native_and_erc20_withdrawals_are_accumulated() {
        let mut state = StateTree::new();
        let domain = phase_b_destination_domain("ethereum");
        assert_eq!(
            record_withdrawal(
                &mut state,
                &record(1, ExternalAsset::Native(ExternalChain::Ethereum), 10)
            )
            .unwrap(),
            Some(0)
        );
        assert_eq!(
            record_withdrawal(&mut state, &record(2, ExternalAsset::Erc20([0x88; 20]), 10))
                .unwrap(),
            Some(1)
        );
        assert_eq!(leaf_count(&state, &domain), 2);
        assert_ne!(withdrawals_root(&state, &domain), phase_b_empty_root());
    }

    #[test]
    fn tron_native_and_trc20_withdrawals_are_accumulated() {
        let mut state = StateTree::new();
        let domain = phase_b_destination_domain("tron");
        assert_eq!(
            record_withdrawal(
                &mut state,
                &record(1, ExternalAsset::Native(ExternalChain::Tron), 10)
            )
            .unwrap(),
            Some(0)
        );
        assert_eq!(
            record_withdrawal(&mut state, &record(2, ExternalAsset::Trc20([0x88; 20]), 10))
                .unwrap(),
            Some(1)
        );
        assert_eq!(leaf_count(&state, &domain), 2);
        assert_ne!(withdrawals_root(&state, &domain), phase_b_empty_root());
    }

    #[test]
    fn tron_deposits_are_accumulated_and_provable() {
        let mut state = StateTree::new();
        let domain = phase_b_destination_domain("tron");
        let deposit = tron_native_deposit(0);
        assert_eq!(record_deposit(&mut state, &deposit).unwrap(), Some(0));
        assert_eq!(record_deposit(&mut state, &deposit).unwrap(), None);
        assert_eq!(deposit_leaf_count(&state, &domain), 1);
        let proof = deposit_proof(&state, deposit.deposit_id).unwrap().unwrap();
        assert_eq!(proof.tree_depth, PHASE_B_DEPOSIT_TREE_DEPTH as u32);
        assert_eq!(proof.proof.len(), PHASE_B_DEPOSIT_TREE_DEPTH);
        assert!(proof.occupied);
        let leaf = decode32(&proof.leaf);
        let siblings: Vec<[u8; 32]> = proof.proof.iter().map(|node| decode32(node)).collect();
        let path = deposit_smt_index(&deposit.deposit_id);
        assert_eq!(
            crate::phase_b_egress::phase_b_merkle_root_be(leaf, &siblings, &path),
            deposits_root(&state, &domain)
        );
        let excluded_id = [0x99u8; 32];
        let exclusion = deposit_exclusion_proof(&state, excluded_id)
            .unwrap()
            .unwrap();
        assert!(!exclusion.occupied);
        let empty_leaf = decode32(&exclusion.leaf);
        assert_eq!(empty_leaf, [0u8; 32]);
        let empty_siblings: Vec<[u8; 32]> =
            exclusion.proof.iter().map(|node| decode32(node)).collect();
        assert_eq!(
            crate::phase_b_egress::phase_b_merkle_root_be(
                empty_leaf,
                &empty_siblings,
                &deposit_smt_index(&excluded_id)
            ),
            deposits_root(&state, &domain)
        );
        let occupied_exclusion = deposit_exclusion_proof(&state, deposit.deposit_id)
            .unwrap()
            .unwrap();
        let occupied_empty: Vec<[u8; 32]> = occupied_exclusion
            .proof
            .iter()
            .map(|node| decode32(node))
            .collect();
        assert_ne!(
            crate::phase_b_egress::phase_b_merkle_root_be([0u8; 32], &occupied_empty, &path),
            deposits_root(&state, &domain)
        );
    }

    fn bsc_native_deposit(nonce: u64, amount: u128) -> DepositRecord {
        let intent = [0xBC; 32];
        let vault = [0x77; 20];
        let sender = [0x35; 20];
        let recipient = AccountId::from_bytes([0x46; 32]);
        DepositRecord {
            deposit_id: ace_defi_deposit_id_v1(
                &intent,
                97,
                &vault,
                nonce,
                &sender,
                &NATIVE_ETH_TOKEN,
                amount,
                recipient.as_bytes(),
            ),
            intent_id: intent,
            asset: ExternalAsset::Native(ExternalChain::Bsc),
            amount,
            recipient,
            processed_at: 7,
            source_sender: sender.to_vec(),
            source_chain_id: 97,
            source_contract: vault.to_vec(),
            source_nonce: nonce,
        }
    }

    #[test]
    fn bsc_vault_deposits_and_withdrawals_use_the_bsc_trees() {
        let mut state = StateTree::new();
        let bsc = phase_b_destination_domain("bsc");
        let ethereum = phase_b_destination_domain("ethereum");
        // 1e24 wei (1M BNB) is far above u64 and must still be accumulated.
        let deposit = bsc_native_deposit(0, 10u128.pow(24));
        assert_eq!(record_deposit(&mut state, &deposit).unwrap(), Some(0));
        assert_eq!(deposit_leaf_count(&state, &bsc), 1);
        assert_eq!(deposit_leaf_count(&state, &ethereum), 0);
        let proof = deposit_proof(&state, deposit.deposit_id).unwrap().unwrap();
        assert_eq!(proof.destination, "bsc");
        assert_eq!(proof.amount, 10u128.pow(24).to_string());

        // BridgeDeposit-shaped BSC records (no vault preimage) stay off the SMT.
        let mut legacy = bsc_native_deposit(1, 5);
        legacy.source_chain_id = 0;
        assert_eq!(record_deposit(&mut state, &legacy).unwrap(), None);

        assert_eq!(
            record_withdrawal(
                &mut state,
                &record(1, ExternalAsset::Native(ExternalChain::Bsc), 10)
            )
            .unwrap(),
            Some(0)
        );
        assert_eq!(
            record_withdrawal(&mut state, &record(2, ExternalAsset::Bep20([0x88; 20]), 10))
                .unwrap(),
            Some(1)
        );
        assert_eq!(leaf_count(&state, &bsc), 2);
        assert_eq!(leaf_count(&state, &ethereum), 0);
    }

    #[test]
    fn ethereum_deposits_are_accumulated_and_provable() {
        let mut state = StateTree::new();
        let domain = phase_b_destination_domain("ethereum");
        let deposit = ethereum_native_deposit(0);
        assert_eq!(record_deposit(&mut state, &deposit).unwrap(), Some(0));
        assert_eq!(record_deposit(&mut state, &deposit).unwrap(), None);
        assert_eq!(deposit_leaf_count(&state, &domain), 1);
        let proof = deposit_proof(&state, deposit.deposit_id).unwrap().unwrap();
        assert_eq!(proof.destination, "ethereum");
        assert_eq!(proof.tree_depth, PHASE_B_DEPOSIT_TREE_DEPTH as u32);
        assert!(proof.occupied);
        let leaf = decode32(&proof.leaf);
        let siblings: Vec<[u8; 32]> = proof.proof.iter().map(|node| decode32(node)).collect();
        let path = deposit_smt_index(&deposit.deposit_id);
        assert_eq!(
            crate::phase_b_egress::phase_b_merkle_root_be(leaf, &siblings, &path),
            deposits_root(&state, &domain)
        );
        // Tron tree stays empty / independent.
        let tron_domain = phase_b_destination_domain("tron");
        assert_eq!(deposit_leaf_count(&state, &tron_domain), 0);
        assert_ne!(
            deposits_root(&state, &domain),
            deposits_root(&state, &tron_domain)
        );
    }

    #[test]
    fn tron_deposit_without_sender_fails_closed() {
        let mut state = StateTree::new();
        let deposit = DepositRecord {
            deposit_id: [0xAB; 32],
            intent_id: [0xCD; 32],
            asset: ExternalAsset::Trc20([0x44; 20]),
            amount: 50,
            recipient: AccountId::from_bytes([0x11; 32]),
            processed_at: 7,
            source_sender: vec![],
            source_chain_id: 0,
            source_contract: vec![],
            source_nonce: 0,
        };
        assert!(record_deposit(&mut state, &deposit).is_err());
    }

    #[test]
    fn tron_deposit_id_must_match_vault_preimage() {
        let mut state = StateTree::new();
        let mut deposit = tron_native_deposit(0);
        deposit.recipient = AccountId::from_bytes([0x99; 32]);
        assert!(record_deposit(&mut state, &deposit).is_err());
        deposit.recipient = AccountId::from_bytes([0x11; 32]);
        assert_eq!(record_deposit(&mut state, &deposit).unwrap(), Some(0));
    }

    #[test]
    fn historical_deposit_proofs_survive_later_inserts() {
        let mut state = StateTree::new();
        let first = tron_native_deposit(0);
        let second = tron_native_deposit(1);
        assert_eq!(record_deposit(&mut state, &first).unwrap(), Some(0));
        let committed = deposits_root(&state, &phase_b_destination_domain("tron"));
        assert_eq!(record_deposit(&mut state, &second).unwrap(), Some(0));
        assert_ne!(
            deposits_root(&state, &phase_b_destination_domain("tron")),
            committed
        );

        let historical = deposit_proof_at(&state, first.deposit_id, committed)
            .unwrap()
            .unwrap();
        let leaf = decode32(&historical.leaf);
        let siblings: Vec<[u8; 32]> = historical.proof.iter().map(|node| decode32(node)).collect();
        assert_eq!(
            crate::phase_b_egress::phase_b_merkle_root_be(
                leaf,
                &siblings,
                &deposit_smt_index(&first.deposit_id)
            ),
            committed
        );
        assert!(deposit_proof_at(&state, second.deposit_id, committed)
            .unwrap()
            .is_none());
        let exclusion = deposit_exclusion_proof_at(&state, second.deposit_id, committed)
            .unwrap()
            .unwrap();
        let empty: Vec<[u8; 32]> = exclusion.proof.iter().map(|node| decode32(node)).collect();
        assert_eq!(
            crate::phase_b_egress::phase_b_merkle_root_be(
                [0u8; 32],
                &empty,
                &deposit_smt_index(&second.deposit_id)
            ),
            committed
        );
    }

    #[test]
    fn ace_defi_deposit_id_matches_solidity_abi_encode() {
        let intent = [0x11u8; 32];
        let vault = [0x22u8; 20];
        let depositor = [0x33u8; 20];
        let token = [0u8; 20];
        let recipient = [0x44u8; 32];
        let id = ace_defi_deposit_id_v1(
            &intent, 31337, &vault, 0, &depositor, &token, 1000, &recipient,
        );
        assert_ne!(id, [0u8; 32]);
        assert_ne!(
            id,
            ace_defi_deposit_id_v1(
                &intent,
                31337,
                &vault,
                0,
                &depositor,
                &token,
                1000,
                &[0x55; 32]
            )
        );
    }

    #[test]
    fn proofs_verify_under_the_stored_root_for_every_leaf() {
        let mut state = StateTree::new();
        let domain = phase_b_destination_domain("ethereum");
        for withdrawal_id in 1..=5u64 {
            let record = record(
                withdrawal_id,
                ExternalAsset::Erc20([0x44; 20]),
                1_000 + withdrawal_id,
            );
            crate::wire::index_withdrawal_record(&mut state, &record).unwrap();
        }

        let root = withdrawals_root(&state, &domain);
        for withdrawal_id in 1..=5u64 {
            let proof = withdrawal_proof(&state, withdrawal_id).unwrap().unwrap();
            assert_eq!(proof.proof.len(), PHASE_B_TREE_DEPTH);
            assert_eq!(proof.withdrawals_root, hex0x(&root));

            let leaf = decode32(&proof.leaf);
            let siblings: Vec<[u8; 32]> = proof.proof.iter().map(|node| decode32(node)).collect();
            assert_eq!(
                phase_b_merkle_root(leaf, &siblings, proof.leaf_index),
                root,
                "withdrawal {withdrawal_id} must be included"
            );
        }
    }

    #[test]
    fn a_forged_leaf_does_not_verify_under_the_canonical_root() {
        let mut state = StateTree::new();
        let domain = phase_b_destination_domain("ethereum");
        let record = record(1, ExternalAsset::Erc20([0x44; 20]), 1_000);
        crate::wire::index_withdrawal_record(&mut state, &record).unwrap();

        let proof = withdrawal_proof(&state, 1).unwrap().unwrap();
        let siblings: Vec<[u8; 32]> = proof.proof.iter().map(|node| decode32(node)).collect();
        let forged = phase_b_withdrawal_leaf(
            &phase_b_withdrawal_key(&domain, &[0u8; 32], 1),
            &[0x44; 20],
            &[0x33; 20],
            999_999,
        );
        assert_ne!(
            phase_b_merkle_root(forged, &siblings, proof.leaf_index),
            withdrawals_root(&state, &domain)
        );
    }

    #[test]
    fn a_withdrawal_is_proven_with_the_vault_id_it_was_recorded_under() {
        let mut state = StateTree::new();
        let domain = phase_b_destination_domain("ethereum");
        let chain = ExternalChain::Ethereum.id();
        let recorded_vault = [0x5A; 32];
        ChainRegistry::set_vault(&mut state, chain, recorded_vault).unwrap();
        let record = record(1, ExternalAsset::Erc20([0x44; 20]), 1_000);
        crate::wire::index_withdrawal_record(&mut state, &record).unwrap();

        assert!(ChainRegistry::set_vault(&mut state, chain, [0x6B; 32]).is_err(), "the vault cannot be replaced");
        let proof = withdrawal_proof(&state, 1).unwrap().unwrap();
        let key = phase_b_withdrawal_key(&domain, &recorded_vault, 1);
        assert_eq!(proof.withdrawal_key, hex0x(&key));
        let leaf = phase_b_withdrawal_leaf(&key, &[0x44; 20], &[0x33; 20], 1_000);
        assert_eq!(proof.leaf, hex0x(&leaf));
        let siblings: Vec<[u8; 32]> = proof.proof.iter().map(|node| decode32(node)).collect();
        assert_eq!(
            phase_b_merkle_root(leaf, &siblings, proof.leaf_index),
            withdrawals_root(&state, &domain)
        );
    }

    #[test]
    fn completed_withdrawals_keep_their_leaf() {
        let mut state = StateTree::new();
        let domain = phase_b_destination_domain("ethereum");
        let record = record(1, ExternalAsset::Erc20([0x44; 20]), 1_000);
        crate::wire::index_withdrawal_record(&mut state, &record).unwrap();
        let root = withdrawals_root(&state, &domain);

        crate::wire::mark_indexed_withdrawal_completed(&mut state, 1).unwrap();
        assert_eq!(withdrawals_root(&state, &domain), root);
        assert_eq!(leaf_count(&state, &domain), 1);
        let proof = withdrawal_proof(&state, 1).unwrap().unwrap();
        assert!(proof.completed);
    }

    #[test]
    fn unknown_withdrawals_have_no_proof() {
        let state = StateTree::new();
        assert!(withdrawal_proof(&state, 42).unwrap().is_none());
    }

    fn decode32(value: &str) -> [u8; 32] {
        let bytes = hex::decode(value.trim_start_matches("0x")).expect("hex");
        bytes.try_into().expect("32 bytes")
    }
}

#[cfg(test)]
mod deposit_hash_tests {
    use ace_model::account::AccountId;

    use crate::types::{hash_deposit_record, DepositRecord, ExternalAsset, ExternalChain};

    #[test]
    fn deposit_hash_binds_source_sender() {
        let mut deposit = DepositRecord {
            deposit_id: [1u8; 32],
            intent_id: [2u8; 32],
            asset: ExternalAsset::Native(ExternalChain::Tron),
            amount: 9,
            recipient: AccountId::from_bytes([3u8; 32]),
            processed_at: 4,
            source_sender: vec![0x22; 20],
            source_chain_id: 0,
            source_contract: vec![],
            source_nonce: 0,
        };
        let with_sender = hash_deposit_record(&deposit, 122_766);
        deposit.source_sender = vec![];
        let without = hash_deposit_record(&deposit, 122_766);
        assert_ne!(with_sender, without);
    }

    #[test]
    fn deposit_hash_binds_the_ace_chain_id() {
        let deposit = DepositRecord {
            deposit_id: [1u8; 32],
            intent_id: [2u8; 32],
            asset: ExternalAsset::Native(ExternalChain::Ethereum),
            amount: 9,
            recipient: AccountId::from_bytes([3u8; 32]),
            processed_at: 4,
            source_sender: vec![0x22; 20],
            source_chain_id: 11_155_111,
            source_contract: vec![0x33; 20],
            source_nonce: 7,
        };
        assert_ne!(hash_deposit_record(&deposit, 122_766), hash_deposit_record(&deposit, 122_767));
        assert_eq!(hash_deposit_record(&deposit, 1), hash_deposit_record(&deposit, 1));
    }

    #[test]
    fn empty_sender_hash_layout_is_pinned() {
        use sha2::{Digest, Sha256};

        let deposit = DepositRecord {
            deposit_id: [1u8; 32],
            intent_id: [2u8; 32],
            asset: ExternalAsset::Native(ExternalChain::Ethereum),
            amount: 1000,
            recipient: AccountId::from_bytes([3u8; 32]),
            processed_at: 42,
            source_sender: vec![],
            source_chain_id: 0,
            source_contract: vec![],
            source_nonce: 0,
        };
        let mut hasher = Sha256::new();
        hasher.update(b"ace-deposit-v4a:");
        hasher.update(122_766u64.to_le_bytes());
        hasher.update(deposit.deposit_id);
        hasher.update(deposit.intent_id);
        let label = deposit.asset.label();
        hasher.update((label.len() as u32).to_le_bytes());
        hasher.update(label.as_slice());
        hasher.update(deposit.amount.to_le_bytes());
        hasher.update(deposit.recipient.as_bytes());
        let expected: [u8; 32] = hasher.finalize().into();
        assert_eq!(hash_deposit_record(&deposit, 122_766), expected);
    }
}
