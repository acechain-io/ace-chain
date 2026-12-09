//! Phase B proof-verified egress encoders (IBC-lite+).
//!
//! Encoding must stay byte-identical to
//! `ace-defi-contracts/ethereum/contracts/ProofVerifiedRelease.sol`.
//!
//! The statement shape mirrors the finality certificates ACE already
//! materializes (`ace_runtime::types::finality`): validators are named by
//! their ACE id, each attestation signs a domain-separated message that names
//! its voter — as `btc_hard_finality_signing_message` does — and the quorum is
//! stake-weighted. The one deviation is the signature scheme, since EVM
//! verification needs `ecrecover`; see the contract's header comment for what
//! that substitution costs.

use sha3::{Digest, Keccak256};
use std::collections::HashMap;

/// Domain tag matching Solidity `STATEMENT_DOMAIN`.
pub const STATEMENT_DOMAIN_STR: &[u8] = b"ACE-PHASE-B-EGRESS-V2";

/// Domain tag matching Solidity `ATTESTATION_DOMAIN`.
pub const ATTESTATION_DOMAIN_STR: &[u8] = b"ACE-PHASE-B-ATTESTATION-V2";

/// Domain tag for the destination identifier bound into every statement.
pub const DESTINATION_DOMAIN_STR: &[u8] = b"ACE-PHASE-B-DESTINATION-V1";

/// Domain tag for the canonical 32-byte withdrawal id used as a tree leaf key.
pub const WITHDRAWAL_ID_DOMAIN_STR: &[u8] = b"ACE-PHASE-B-WITHDRAWAL-ID-V1";

/// Tron L2 vault statement. Same fields as Phase B V2 plus the deposits root
/// that binds hatch/unbond to ACE minting.
pub const TRON_L2_STATEMENT_DOMAIN_STR: &[u8] = b"ACE-TRON-L2-COMMIT-V1";

/// EVM L2 vault statement (`AceEvmVault` on Ethereum and BSC). Same shape as
/// Tron L2: V2 fields plus `depositsRoot`; the destination domain separates chains.
pub const ETH_L2_STATEMENT_DOMAIN_STR: &[u8] = b"ACE-ETH-L2-COMMIT-V1";

/// Chains settled through `AceEvmVault`.
pub const EVM_L2_VAULT_CHAINS: [&str; 3] = ["ethereum", "bsc", "base"];

/// Every destination whose attested header binds `depositsRoot` (Ace*Vault).
pub const L2_VAULT_CHAINS: [&str; 4] = ["tron", "ethereum", "bsc", "base"];

/// Vault families whose token and account addresses are whole 32-byte words
/// (`DestinationProfile` leaf scheme 2): chain name, statement domain tag signed by
/// the validators, and the deposit-id preimage tag. The destination vault hardcodes
/// the same tags. These chains only take part in Phase B once a destination profile
/// is registered for them (`crate::destination`).
pub const WORD32_L2_VAULTS: [(&str, &[u8], &[u8]); 2] = [
    ("solana", b"ACE-SOL-L2-COMMIT-V1", b"ACE_DEFI_DEPOSIT_SOL_V1"),
    ("aptos", b"ACE-APT-L2-COMMIT-V1", b"ACE_DEFI_DEPOSIT_APT_V1"),
];

/// Native TRX / ETH in L2 vaults / Phase B leaves is `address(0)`.
pub const NATIVE_TRX_TOKEN: [u8; 20] = [0u8; 20];
/// Alias for Ethereum native coin in `AceEvmVault` leaves.
pub const NATIVE_ETH_TOKEN: [u8; 20] = NATIVE_TRX_TOKEN;

fn keccak(data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&Keccak256::digest(data));
    out
}

/// Domain tag of [`phase_b_vault_id`].
pub const VAULT_ID_DOMAIN_STR: &[u8] = b"ACE-PHASE-B-VAULT-ID-V1";

/// `keccak256(abi.encode(keccak256(VAULT_ID_DOMAIN), chainWord, addressWord))`: the identity of one destination vault
/// instance. EVM and Tron vaults use `block.chainid` and `address(this)`; the Solana vault its
/// program id and vault PDA; the Aptos vault `chain_id::get()` and its address.
pub fn phase_b_vault_id(chain_word: &[u8; 32], address_word: &[u8; 32]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(32 * 3);
    buf.extend_from_slice(&keccak(VAULT_ID_DOMAIN_STR));
    buf.extend_from_slice(chain_word);
    buf.extend_from_slice(address_word);
    keccak(&buf)
}

/// What every Phase B statement binds besides the roots: the ACE chain instance, the
/// destination vault instance, and the attested block's time. A certificate is valid for one vault on one ACE chain
/// only, and the time lets a vault prove ACE has passed a deadline without the block header preimage.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PhaseBVaultBinding {
    /// Hash of the ACE genesis block.
    pub ace_genesis_hash: [u8; 32],
    /// [`phase_b_vault_id`] of the destination vault, as registered in the chain registry.
    pub vault_id: [u8; 32],
    /// The attested ACE block's header time, Unix milliseconds.
    pub ace_timestamp_ms: u64,
}

/// `keccak256(abi.encodePacked(DESTINATION_DOMAIN, chainName))`
///
/// Every destination chain keeps its own withdrawals tree, and the destination
/// is part of the signed statement. Without it, an inclusion proof built for
/// one chain's `ProofVerifiedRelease` would verify against another's, because
/// a Merkle proof says nothing about which chain the leaf was meant for.
pub fn phase_b_destination_domain(chain_name: &str) -> [u8; 32] {
    let mut buf = Vec::with_capacity(DESTINATION_DOMAIN_STR.len() + chain_name.len());
    buf.extend_from_slice(DESTINATION_DOMAIN_STR);
    buf.extend_from_slice(chain_name.as_bytes());
    keccak(&buf)
}

/// `keccak256(abi.encode(STATEMENT_DOMAIN, aceChainId, aceGenesisHash, destinationDomain, vaultId, epoch, height, blockHash, stateRoot, withdrawalsRoot, aceTimestampMs))`
///
/// Solidity `abi.encode` left-pads each static arg to 32 bytes.
///
/// `epoch` is the committee epoch. Because it is inside the digest, an
/// attestation produced by a rotated-out committee cannot be replayed once the
/// destination contract advances its epoch.
pub fn phase_b_header_digest(
    ace_chain_id: u64,
    destination_domain: &[u8; 32],
    epoch: u64,
    height: u64,
    block_hash: &[u8; 32],
    state_root: &[u8; 32],
    withdrawals_root: &[u8; 32],
    binding: &PhaseBVaultBinding,
) -> [u8; 32] {
    let domain = keccak(STATEMENT_DOMAIN_STR);
    let mut buf = Vec::with_capacity(32 * 11);
    buf.extend_from_slice(&domain);
    buf.extend_from_slice(&u256_be(ace_chain_id));
    buf.extend_from_slice(&binding.ace_genesis_hash);
    buf.extend_from_slice(destination_domain);
    buf.extend_from_slice(&binding.vault_id);
    buf.extend_from_slice(&u256_be(epoch));
    buf.extend_from_slice(&u256_be(height));
    buf.extend_from_slice(block_hash);
    buf.extend_from_slice(state_root);
    buf.extend_from_slice(withdrawals_root);
    buf.extend_from_slice(&u256_be(binding.ace_timestamp_ms));
    keccak(&buf)
}

/// Shared L2 vault header digest: V2 fields + `depositsRoot`, under `statement_domain`.
fn l2_vault_header_digest(
    statement_domain: &[u8],
    ace_chain_id: u64,
    destination_domain: &[u8; 32],
    epoch: u64,
    height: u64,
    block_hash: &[u8; 32],
    state_root: &[u8; 32],
    withdrawals_root: &[u8; 32],
    deposits_root: &[u8; 32],
    binding: &PhaseBVaultBinding,
) -> [u8; 32] {
    l2_vault_header_digest_hashed(
        keccak(statement_domain),
        ace_chain_id,
        destination_domain,
        epoch,
        height,
        block_hash,
        state_root,
        withdrawals_root,
        deposits_root,
        binding,
    )
}

/// [`l2_vault_header_digest`] for a statement domain that is already hashed (a registered chain carries it so).
fn l2_vault_header_digest_hashed(
    domain: [u8; 32],
    ace_chain_id: u64,
    destination_domain: &[u8; 32],
    epoch: u64,
    height: u64,
    block_hash: &[u8; 32],
    state_root: &[u8; 32],
    withdrawals_root: &[u8; 32],
    deposits_root: &[u8; 32],
    binding: &PhaseBVaultBinding,
) -> [u8; 32] {
    let mut buf = Vec::with_capacity(32 * 12);
    buf.extend_from_slice(&domain);
    buf.extend_from_slice(&u256_be(ace_chain_id));
    buf.extend_from_slice(&binding.ace_genesis_hash);
    buf.extend_from_slice(destination_domain);
    buf.extend_from_slice(&binding.vault_id);
    buf.extend_from_slice(&u256_be(epoch));
    buf.extend_from_slice(&u256_be(height));
    buf.extend_from_slice(block_hash);
    buf.extend_from_slice(state_root);
    buf.extend_from_slice(withdrawals_root);
    buf.extend_from_slice(deposits_root);
    buf.extend_from_slice(&u256_be(binding.ace_timestamp_ms));
    keccak(&buf)
}

/// `keccak256(abi.encode(TRON_L2_STATEMENT_DOMAIN, aceChainId, destinationDomain, epoch, height, blockHash, stateRoot, withdrawalsRoot, depositsRoot))`
pub fn tron_l2_header_digest(
    ace_chain_id: u64,
    destination_domain: &[u8; 32],
    epoch: u64,
    height: u64,
    block_hash: &[u8; 32],
    state_root: &[u8; 32],
    withdrawals_root: &[u8; 32],
    deposits_root: &[u8; 32],
    binding: &PhaseBVaultBinding,
) -> [u8; 32] {
    l2_vault_header_digest(
        TRON_L2_STATEMENT_DOMAIN_STR,
        ace_chain_id,
        destination_domain,
        epoch,
        height,
        block_hash,
        state_root,
        withdrawals_root,
        deposits_root,
        binding,
    )
}

/// `keccak256(abi.encode(ETH_L2_STATEMENT_DOMAIN, ... depositsRoot))` for `AceEvmVault`.
pub fn eth_l2_header_digest(
    ace_chain_id: u64,
    destination_domain: &[u8; 32],
    epoch: u64,
    height: u64,
    block_hash: &[u8; 32],
    state_root: &[u8; 32],
    withdrawals_root: &[u8; 32],
    deposits_root: &[u8; 32],
    binding: &PhaseBVaultBinding,
) -> [u8; 32] {
    l2_vault_header_digest(
        ETH_L2_STATEMENT_DOMAIN_STR,
        ace_chain_id,
        destination_domain,
        epoch,
        height,
        block_hash,
        state_root,
        withdrawals_root,
        deposits_root,
        binding,
    )
}

/// True when `domain` is the Phase B destination identifier for Tron.
pub fn is_tron_l2_destination(domain: &[u8; 32]) -> bool {
    domain == &phase_b_destination_domain("tron")
}

/// True when `domain` is an `AceEvmVault` destination (Ethereum or BSC).
pub fn is_evm_l2_destination(domain: &[u8; 32]) -> bool {
    EVM_L2_VAULT_CHAINS
        .iter()
        .any(|name| domain == &phase_b_destination_domain(name))
}

/// The 32-byte-word vault family a destination domain belongs to, if any.
pub fn word32_l2_chain_for_domain(domain: &[u8; 32]) -> Option<&'static str> {
    WORD32_L2_VAULTS
        .iter()
        .map(|(name, _, _)| *name)
        .find(|name| domain == &phase_b_destination_domain(name))
}

/// True when `domain` is a 32-byte-word vault destination (for example Solana).
pub fn is_word32_l2_destination(domain: &[u8; 32]) -> bool {
    word32_l2_chain_for_domain(domain).is_some()
}

/// True when `chain_name` settles through a 32-byte-word vault.
pub fn is_word32_l2_chain(chain_name: &str) -> bool {
    WORD32_L2_VAULTS.iter().any(|(name, _, _)| *name == chain_name)
}

/// Statement domain tag the validators sign for a 32-byte-word vault chain.
pub fn word32_statement_domain_str(chain_name: &str) -> Option<&'static [u8]> {
    WORD32_L2_VAULTS
        .iter()
        .find(|(name, _, _)| *name == chain_name)
        .map(|(_, statement, _)| *statement)
}

/// Destinations that bind `depositsRoot` into the attested header (Ace*Vault).
pub fn is_l2_vault_destination(domain: &[u8; 32]) -> bool {
    is_tron_l2_destination(domain) || is_evm_l2_destination(domain) || is_word32_l2_destination(domain)
}

/// Header digest the destination contract actually checks.
///
/// - **Tron L2** (`AceTronVault`): always the L2 statement (binds `depositsRoot`).
/// - **Ethereum / BSC L2** (`AceEvmVault`): L2 statement when `deposits_root`
///   is set (ACE always supplies the deposits tree root for EVM vault mode).
///   A zero `deposits_root` keeps the legacy V2 digest so
///   `ProofVerifiedRelease` / Solidity parity vectors stay byte-stable.
/// - **Other**: V2 statement (no deposits root).
pub fn phase_b_header_digest_for_destination(
    ace_chain_id: u64,
    destination_domain: &[u8; 32],
    epoch: u64,
    height: u64,
    block_hash: &[u8; 32],
    state_root: &[u8; 32],
    withdrawals_root: &[u8; 32],
    deposits_root: &[u8; 32],
    binding: &PhaseBVaultBinding,
) -> [u8; 32] {
    phase_b_header_digest_for_destination_with(
        &DynamicDestinations::none(),
        ace_chain_id,
        destination_domain,
        epoch,
        height,
        block_hash,
        state_root,
        withdrawals_root,
        deposits_root,
        binding,
    )
}

/// A destination vault that is not one of the built-in families: a chain from the chain registry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DynamicDestination {
    pub name: String,
    pub domain: [u8; 32],
    pub family: crate::chain_registry::ChainFamily,
    /// Already hashed: the statement domain the validators sign for this chain.
    pub statement_domain: [u8; 32],
}

/// The registered chains whose Phase B digests this process can compute. The built-in families are known to the
/// code; everything else comes from the chain registry and is passed in explicitly, never read from a global.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DynamicDestinations {
    destinations: Vec<DynamicDestination>,
    by_domain: HashMap<[u8; 32], usize>,
}

impl DynamicDestinations {
    pub fn none() -> Self {
        Self::default()
    }

    /// From registry records (built-in records and chains without Phase B parameters are skipped).
    pub fn from_records(records: &[crate::chain_registry::ChainRecord]) -> Self {
        use crate::chain_registry::ChainFamily;
        let destinations: Vec<_> = records
            .iter()
            .filter(|record| {
                !record.builtin
                    && matches!(record.family, ChainFamily::Evm20 | ChainFamily::Word32)
            })
            .filter_map(|record| {
                record.phase_b.map(|spec| DynamicDestination {
                    name: record.name.clone(),
                    domain: record.destination_domain(),
                    family: record.family,
                    statement_domain: spec.statement_domain,
                })
            })
            .collect();
        let by_domain = destinations
            .iter()
            .enumerate()
            .map(|(index, destination)| (destination.domain, index))
            .collect();
        Self {
            destinations,
            by_domain,
        }
    }

    pub fn find(&self, domain: &[u8; 32]) -> Option<&DynamicDestination> {
        self.by_domain
            .get(domain)
            .and_then(|index| self.destinations.get(*index))
    }

    pub fn iter(&self) -> impl Iterator<Item = &DynamicDestination> {
        self.destinations.iter()
    }

    /// `is_l2_vault_destination`, extended with the registered chains.
    pub fn is_l2_vault(&self, domain: &[u8; 32]) -> bool {
        is_l2_vault_destination(domain) || self.find(domain).is_some()
    }
}

/// [`phase_b_header_digest_for_destination`] that also knows the registered chains. With no registered chains it
/// returns exactly what the plain function does.
pub fn phase_b_header_digest_for_destination_with(
    dynamic: &DynamicDestinations,
    ace_chain_id: u64,
    destination_domain: &[u8; 32],
    epoch: u64,
    height: u64,
    block_hash: &[u8; 32],
    state_root: &[u8; 32],
    withdrawals_root: &[u8; 32],
    deposits_root: &[u8; 32],
    binding: &PhaseBVaultBinding,
) -> [u8; 32] {
    if let Some(chain) = dynamic.find(destination_domain) {
        use crate::chain_registry::ChainFamily;
        // A registered Word32 vault, like Solana, always binds `depositsRoot`; a registered EVM vault does when it
        // has one (same rule as AceEvmVault).
        if chain.family == ChainFamily::Word32 || *deposits_root != [0u8; 32] {
            return l2_vault_header_digest_hashed(
                chain.statement_domain,
                ace_chain_id,
                destination_domain,
                epoch,
                height,
                block_hash,
                state_root,
                withdrawals_root,
                deposits_root,
                binding,
            );
        }
        return phase_b_header_digest(
            ace_chain_id,
            destination_domain,
            epoch,
            height,
            block_hash,
            state_root,
            withdrawals_root,
            binding,
        );
    }
    if is_tron_l2_destination(destination_domain) {
        tron_l2_header_digest(
            ace_chain_id,
            destination_domain,
            epoch,
            height,
            block_hash,
            state_root,
            withdrawals_root,
            deposits_root,
            binding,
        )
    } else if let Some(chain) = word32_l2_chain_for_domain(destination_domain) {
        // Like Tron, always the L2 statement: the vault binds `depositsRoot` unconditionally.
        l2_vault_header_digest(
            word32_statement_domain_str(chain).expect("listed chain has a statement domain"),
            ace_chain_id,
            destination_domain,
            epoch,
            height,
            block_hash,
            state_root,
            withdrawals_root,
            deposits_root,
            binding,
        )
    } else if is_evm_l2_destination(destination_domain) && *deposits_root != [0u8; 32] {
        eth_l2_header_digest(
            ace_chain_id,
            destination_domain,
            epoch,
            height,
            block_hash,
            state_root,
            withdrawals_root,
            deposits_root,
            binding,
        )
    } else {
        phase_b_header_digest(
            ace_chain_id,
            destination_domain,
            epoch,
            height,
            block_hash,
            state_root,
            withdrawals_root,
            binding,
        )
    }
}

/// Matches `AceTronVault.depositLeaf` / `AceEvmVault.depositLeaf`.
/// `aceRecipient` is the 32-byte ACE AccountId stored at peg-in.
pub fn tron_deposit_leaf(
    deposit_id: &[u8; 32],
    token: &[u8; 20],
    depositor: &[u8; 20],
    amount: u128,
    ace_recipient: &[u8; 32],
) -> [u8; 32] {
    let mut buf = Vec::with_capacity(32 * 5);
    buf.extend_from_slice(deposit_id);
    buf.extend_from_slice(&address_word(token));
    buf.extend_from_slice(&address_word(depositor));
    buf.extend_from_slice(&u256_be(amount));
    buf.extend_from_slice(ace_recipient);
    keccak(&buf)
}

/// Same leaf encoding as Tron — `AceEvmVault` reuses the identical abi.encode layout.
pub fn eth_deposit_leaf(
    deposit_id: &[u8; 32],
    token: &[u8; 20],
    depositor: &[u8; 20],
    amount: u128,
    ace_recipient: &[u8; 32],
) -> [u8; 32] {
    tron_deposit_leaf(deposit_id, token, depositor, amount, ace_recipient)
}

/// Withdrawal leaf with 32-byte token and recipient words:
/// `keccak256(key ‖ token32 ‖ recipient32 ‖ u256(amount))`. For addresses left-padded
/// with zeros this is exactly [`phase_b_withdrawal_leaf`].
pub fn word32_withdrawal_leaf(
    withdrawal_key: &[u8; 32],
    token: &[u8; 32],
    recipient: &[u8; 32],
    amount: u128,
) -> [u8; 32] {
    let mut buf = Vec::with_capacity(32 * 4);
    buf.extend_from_slice(withdrawal_key);
    buf.extend_from_slice(token);
    buf.extend_from_slice(recipient);
    buf.extend_from_slice(&u256_be(amount));
    keccak(&buf)
}

/// Deposit leaf with 32-byte words: `keccak256(id ‖ token32 ‖ depositor32 ‖ u256(amount) ‖ aceRecipient32)`.
/// For left-padded addresses this is exactly [`tron_deposit_leaf`].
pub fn word32_deposit_leaf(
    deposit_id: &[u8; 32],
    token: &[u8; 32],
    depositor: &[u8; 32],
    amount: u128,
    ace_recipient: &[u8; 32],
) -> [u8; 32] {
    let mut buf = Vec::with_capacity(32 * 5);
    buf.extend_from_slice(deposit_id);
    buf.extend_from_slice(token);
    buf.extend_from_slice(depositor);
    buf.extend_from_slice(&u256_be(amount));
    buf.extend_from_slice(ace_recipient);
    keccak(&buf)
}

/// Deposit id of a 32-byte-word vault:
/// `keccak256(tag ‖ vault32 ‖ intent ‖ depositor32 ‖ token32 ‖ u256(amount) ‖ aceRecipient32)`. `vault` is the
/// deposit's source vault (the Solana program id, the Aptos vault address), which binds the id to one vault
/// deployment. `chain_name` selects the vault family's tag; unknown chains have no
/// deposit id.
pub fn word32_deposit_id(
    chain_name: &str,
    vault: &[u8; 32],
    intent_id: &[u8; 32],
    depositor: &[u8; 32],
    token: &[u8; 32],
    amount: u128,
    ace_recipient: &[u8; 32],
) -> Option<[u8; 32]> {
    let (_, _, tag) = WORD32_L2_VAULTS.iter().find(|(name, _, _)| *name == chain_name)?;
    let mut buf = Vec::with_capacity(tag.len() + 32 * 6);
    buf.extend_from_slice(tag);
    buf.extend_from_slice(vault);
    buf.extend_from_slice(intent_id);
    buf.extend_from_slice(depositor);
    buf.extend_from_slice(token);
    buf.extend_from_slice(&u256_be(amount));
    buf.extend_from_slice(ace_recipient);
    Some(keccak(&buf))
}

/// `keccak256(abi.encode(ATTESTATION_DOMAIN, headerDigest, voter))`
///
/// One digest per voter, so a signature harvested from another validator's
/// attestation cannot be re-submitted under a different validator id.
pub fn phase_b_attestation_digest(header_digest: &[u8; 32], voter: &[u8; 32]) -> [u8; 32] {
    let domain = keccak(ATTESTATION_DOMAIN_STR);
    let mut buf = Vec::with_capacity(32 * 3);
    buf.extend_from_slice(&domain);
    buf.extend_from_slice(header_digest);
    buf.extend_from_slice(voter);
    keccak(&buf)
}

/// `keccak256(abi.encode(WITHDRAWAL_ID_DOMAIN, destinationDomain, vaultId, withdrawalId))`
///
/// The contract treats the withdrawal id as an opaque replay key, so ACE is
/// free to domain-separate it. Doing so keeps two chains' trees from ever
/// sharing a leaf key for the same ACE withdrawal counter value, and binds the
/// key to the vault instance it was recorded for: a
/// relayer pays only leaves keyed to its own vault.
pub fn phase_b_withdrawal_key(destination_domain: &[u8; 32], vault_id: &[u8; 32], withdrawal_id: u64) -> [u8; 32] {
    let domain = keccak(WITHDRAWAL_ID_DOMAIN_STR);
    let mut buf = Vec::with_capacity(32 * 4);
    buf.extend_from_slice(&domain);
    buf.extend_from_slice(destination_domain);
    buf.extend_from_slice(vault_id);
    buf.extend_from_slice(&u256_be(withdrawal_id));
    keccak(&buf)
}

/// `keccak256(abi.encode(withdrawalId, token, recipient, amount))`
pub fn phase_b_withdrawal_leaf(
    withdrawal_id: &[u8; 32],
    token: &[u8; 20],
    recipient: &[u8; 20],
    amount: u128,
) -> [u8; 32] {
    let mut buf = Vec::with_capacity(32 * 4);
    buf.extend_from_slice(withdrawal_id);
    buf.extend_from_slice(&address_word(token));
    buf.extend_from_slice(&address_word(recipient));
    buf.extend_from_slice(&u256_be(amount));
    keccak(&buf)
}

/// Binary Merkle proof (keccak of packed left||right), matching the Solidity helper.
pub fn phase_b_merkle_root(leaf: [u8; 32], proof: &[[u8; 32]], index: u64) -> [u8; 32] {
    let mut node = leaf;
    for (i, sib) in proof.iter().enumerate() {
        node = phase_b_merkle_parent(&node, sib, ((index >> i) & 1) == 1);
    }
    node
}

/// Same walk as [`phase_b_merkle_root`], but the path is a big-endian `uint256`
/// so sparse trees deeper than 64 bits (Tron L2 deposits) verify identically
/// to `AceTronVault._verifyMerkle`.
pub fn phase_b_merkle_root_be(leaf: [u8; 32], proof: &[[u8; 32]], index: &[u8; 32]) -> [u8; 32] {
    let mut node = leaf;
    for (i, sib) in proof.iter().enumerate() {
        node = phase_b_merkle_parent(&node, sib, u256_bit(index, i));
    }
    node
}

/// Bit `i` of a big-endian `uint256`, matching Solidity `(index >> i) & 1`.
pub fn u256_bit(index: &[u8; 32], bit: usize) -> bool {
    let byte = 31 - bit / 8;
    let offset = bit % 8;
    (index[byte] >> offset) & 1 == 1
}

/// One level of the tree: `keccak256(left || right)`.
///
/// `node_is_right` selects which side the walked node sits on.
pub fn phase_b_merkle_parent(node: &[u8; 32], sibling: &[u8; 32], node_is_right: bool) -> [u8; 32] {
    let mut pair = [0u8; 64];
    if node_is_right {
        pair[..32].copy_from_slice(sibling);
        pair[32..].copy_from_slice(node);
    } else {
        pair[..32].copy_from_slice(node);
        pair[32..].copy_from_slice(sibling);
    }
    keccak(&pair)
}

fn u256_be(v: impl Into<u128>) -> [u8; 32] {
    let v = v.into();
    let mut out = [0u8; 32];
    out[16..].copy_from_slice(&v.to_be_bytes());
    out
}

fn address_word(addr: &[u8; 20]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[12..].copy_from_slice(addr);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `AceEvmVault.unbond` reads the ACE block time from the header preimage of the attested block hash
    /// (292 bytes, time as little-endian Unix ms at offset 212). Pin that layout to `BlockHeader::hash`.
    #[test]
    fn ace_header_preimage_matches_the_vault_layout() {
        use sha2::Digest;
        let header = ace_runtime::types::block::BlockHeader {
            slot: 0x0102_0304_0506_0708,
            parent_hash: [1; 32],
            state_root: [2; 32],
            tx_merkle_root: [3; 32],
            attest_merkle_root: [4; 32],
            poh_hash: [5; 32],
            leader_idcom: [6; 32],
            timestamp: 1_790_000_000_123,
            tx_count: 9,
            round: 7,
            next_committee_root: [7; 32],
            mev_ace_material_hash: [8; 32],
        };
        let mut preimage = b"ACE-BLOCK-V1".to_vec();
        preimage.extend_from_slice(&header.slot.to_le_bytes());
        for root in [1u8, 2, 3, 4, 5, 6] {
            preimage.extend_from_slice(&[root; 32]);
        }
        preimage.extend_from_slice(&header.timestamp.to_le_bytes());
        preimage.extend_from_slice(&header.tx_count.to_le_bytes());
        preimage.extend_from_slice(&header.round.to_le_bytes());
        preimage.extend_from_slice(&header.next_committee_root);
        preimage.extend_from_slice(&header.mev_ace_material_hash);
        assert_eq!(preimage.len(), 292);
        assert_eq!(&preimage[212..220], &header.timestamp.to_le_bytes());
        let hash: [u8; 32] = sha2::Sha256::digest(&preimage).into();
        assert_eq!(hash, header.hash());
    }

    fn digest(chain: u64, epoch: u64, height: u64) -> [u8; 32] {
        phase_b_header_digest(
            chain,
            &phase_b_destination_domain("ethereum"),
            epoch,
            height,
            &[1u8; 32],
            &[2u8; 32],
            &[3u8; 32],
            &PhaseBVaultBinding::default(),
        )
    }

    #[test]
    fn header_digest_is_domain_separated() {
        let a = digest(1, 4, 10);
        assert_ne!(a, digest(1, 4, 11));
        assert_ne!(a, digest(2, 4, 10));
        assert_ne!(a, digest(1, 5, 10));
        assert_eq!(a, digest(1, 4, 10));
    }

    #[test]
    fn header_digest_separates_destinations() {
        let ethereum = digest(1, 4, 10);
        let bsc = phase_b_header_digest(
            1,
            &phase_b_destination_domain("bsc"),
            4,
            10,
            &[1u8; 32],
            &[2u8; 32],
            &[3u8; 32],
            &PhaseBVaultBinding::default(),
        );
        assert_ne!(ethereum, bsc);
    }

    /// The statement bound neither the ACE chain instance nor the vault instance, so a certificate
    /// was valid on every vault of the destination and across ACE genesis resets; it now also carries the block time.
    #[test]
    fn statement_binds_genesis_vault_and_time() {
        let domain = phase_b_destination_domain("ethereum");
        let base = PhaseBVaultBinding { ace_genesis_hash: [1; 32], vault_id: [2; 32], ace_timestamp_ms: 3 };
        let variants = [
            PhaseBVaultBinding { ace_genesis_hash: [9; 32], ..base },
            PhaseBVaultBinding { vault_id: [9; 32], ..base },
            PhaseBVaultBinding { ace_timestamp_ms: 4, ..base },
        ];
        let l2 = |b: &PhaseBVaultBinding| eth_l2_header_digest(1, &domain, 4, 10, &[1; 32], &[2; 32], &[3; 32], &[4; 32], b);
        let v2 = |b: &PhaseBVaultBinding| phase_b_header_digest(1, &domain, 4, 10, &[1; 32], &[2; 32], &[3; 32], b);
        for other in &variants {
            assert_ne!(l2(&base), l2(other));
            assert_ne!(v2(&base), v2(other));
        }
        assert_ne!(phase_b_vault_id(&[1; 32], &[2; 32]), phase_b_vault_id(&[1; 32], &[3; 32]));
        assert_ne!(
            phase_b_withdrawal_key(&domain, &[2; 32], 7),
            phase_b_withdrawal_key(&domain, &[3; 32], 7),
            "a withdrawal key names its vault"
        );
    }

    #[test]
    fn attestation_digest_names_the_voter() {
        let header = digest(1, 4, 10);
        let a = phase_b_attestation_digest(&header, &[0xAA; 32]);
        let b = phase_b_attestation_digest(&header, &[0xBB; 32]);
        assert_ne!(a, b);
        assert_ne!(a, header);
    }

    #[test]
    fn withdrawal_keys_do_not_collide_across_destinations() {
        let ethereum = phase_b_withdrawal_key(&phase_b_destination_domain("ethereum"), &[0u8; 32], 7);
        let bsc = phase_b_withdrawal_key(&phase_b_destination_domain("bsc"), &[0u8; 32], 7);
        assert_ne!(ethereum, bsc);
        assert_ne!(
            ethereum,
            phase_b_withdrawal_key(&phase_b_destination_domain("ethereum"), &[0u8; 32], 8)
        );
    }

    #[test]
    fn merkle_single_leaf_is_itself() {
        let leaf = phase_b_withdrawal_leaf(&[9u8; 32], &[0x11; 20], &[0x22; 20], 1_000);
        assert_eq!(phase_b_merkle_root(leaf, &[], 0), leaf);
    }

    #[test]
    fn merkle_two_leaves_order_matters() {
        let a = [0xAAu8; 32];
        let b = [0xBBu8; 32];
        let root0 = phase_b_merkle_root(a, &[b], 0);
        let root1 = phase_b_merkle_root(b, &[a], 1);
        assert_eq!(root0, root1);
        assert_ne!(phase_b_merkle_root(a, &[b], 1), root0);
    }

    #[test]
    fn tron_l2_digest_binds_deposits_root_and_is_not_v2() {
        let domain = phase_b_destination_domain("tron");
        assert!(is_tron_l2_destination(&domain));
        assert!(!is_tron_l2_destination(&phase_b_destination_domain(
            "ethereum"
        )));
        let v2 = phase_b_header_digest(1, &domain, 4, 10, &[1u8; 32], &[2u8; 32], &[3u8; 32], &PhaseBVaultBinding::default());
        let l2 = tron_l2_header_digest(
            1, &domain, 4, 10, &[1u8; 32], &[2u8; 32], &[3u8; 32], &[4u8; 32],
            &PhaseBVaultBinding::default(),
        );
        let dispatched = phase_b_header_digest_for_destination(
            1, &domain, 4, 10, &[1u8; 32], &[2u8; 32], &[3u8; 32], &[4u8; 32],
            &PhaseBVaultBinding::default(),
        );
        assert_ne!(v2, l2);
        assert_eq!(l2, dispatched);
        assert_ne!(
            l2,
            tron_l2_header_digest(
                1, &domain, 4, 10, &[1u8; 32], &[2u8; 32], &[3u8; 32], &[5u8; 32],
                &PhaseBVaultBinding::default(),
            )
        );
    }

    #[test]
    fn eth_l2_digest_binds_deposits_root_and_differs_from_tron() {
        let eth = phase_b_destination_domain("ethereum");
        let tron = phase_b_destination_domain("tron");
        let bsc = phase_b_destination_domain("bsc");
        assert!(is_evm_l2_destination(&eth));
        assert!(is_evm_l2_destination(&bsc));
        assert!(is_l2_vault_destination(&eth));
        assert!(is_l2_vault_destination(&bsc));
        assert!(is_l2_vault_destination(&tron));
        assert!(!is_evm_l2_destination(&tron));
        assert_ne!(
            eth_l2_header_digest(1, &eth, 4, 10, &[1u8; 32], &[2u8; 32], &[3u8; 32], &[4u8; 32], &PhaseBVaultBinding::default()),
            eth_l2_header_digest(1, &bsc, 4, 10, &[1u8; 32], &[2u8; 32], &[3u8; 32], &[4u8; 32], &PhaseBVaultBinding::default()),
        );

        let eth_l2 = eth_l2_header_digest(
            1, &eth, 4, 10, &[1u8; 32], &[2u8; 32], &[3u8; 32], &[4u8; 32],
            &PhaseBVaultBinding::default(),
        );
        let tron_l2 = tron_l2_header_digest(
            1, &tron, 4, 10, &[1u8; 32], &[2u8; 32], &[3u8; 32], &[4u8; 32],
            &PhaseBVaultBinding::default(),
        );
        // Same fields, different destination + statement domain → different digest.
        assert_ne!(eth_l2, tron_l2);
        assert_eq!(
            eth_l2,
            phase_b_header_digest_for_destination(
                1, &eth, 4, 10, &[1u8; 32], &[2u8; 32], &[3u8; 32], &[4u8; 32],
                &PhaseBVaultBinding::default(),
            )
        );
        // V2 ethereum digest (no depositsRoot) must not equal L2 vault digest.
        let eth_v2 = phase_b_header_digest(1, &eth, 4, 10, &[1u8; 32], &[2u8; 32], &[3u8; 32], &PhaseBVaultBinding::default());
        assert_ne!(eth_v2, eth_l2);
        // Zero deposits_root keeps the V2 dispatcher path for legacy parity.
        assert_eq!(
            eth_v2,
            phase_b_header_digest_for_destination(
                1, &eth, 4, 10, &[1u8; 32], &[2u8; 32], &[3u8; 32], &[0u8; 32],
                &PhaseBVaultBinding::default(),
            )
        );
        assert_eq!(
            eth_deposit_leaf(&[1u8; 32], &[2u8; 20], &[3u8; 20], 100, &[4u8; 32]),
            tron_deposit_leaf(&[1u8; 32], &[2u8; 20], &[3u8; 20], 100, &[4u8; 32])
        );
    }

    #[test]
    fn tron_deposit_leaf_is_separated_by_every_field() {
        let base = tron_deposit_leaf(&[1u8; 32], &[2u8; 20], &[3u8; 20], 100, &[4u8; 32]);
        assert_ne!(
            base,
            tron_deposit_leaf(&[9u8; 32], &[2u8; 20], &[3u8; 20], 100, &[4u8; 32])
        );
        assert_ne!(
            base,
            tron_deposit_leaf(&[1u8; 32], &[9u8; 20], &[3u8; 20], 100, &[4u8; 32])
        );
        assert_ne!(
            base,
            tron_deposit_leaf(&[1u8; 32], &[2u8; 20], &[9u8; 20], 100, &[4u8; 32])
        );
        assert_ne!(
            base,
            tron_deposit_leaf(&[1u8; 32], &[2u8; 20], &[3u8; 20], 101, &[4u8; 32])
        );
        assert_ne!(
            base,
            tron_deposit_leaf(&[1u8; 32], &[2u8; 20], &[3u8; 20], 100, &[9u8; 32])
        );
    }
}

#[cfg(test)]
mod word32_tests {
    use super::*;

    fn pad(addr: &[u8; 20]) -> [u8; 32] {
        let mut word = [0u8; 32];
        word[12..].copy_from_slice(addr);
        word
    }

    #[test]
    fn word32_leaves_generalise_the_evm_leaves() {
        let (key, token, party, recipient) = ([1u8; 32], [2u8; 20], [3u8; 20], [4u8; 32]);
        assert_eq!(
            word32_withdrawal_leaf(&key, &pad(&token), &pad(&party), 77),
            phase_b_withdrawal_leaf(&key, &token, &party, 77)
        );
        assert_eq!(
            word32_deposit_leaf(&key, &pad(&token), &pad(&party), 77, &recipient),
            tron_deposit_leaf(&key, &token, &party, 77, &recipient)
        );
    }

    #[test]
    fn solana_header_matches_the_vault_program_statement() {
        // The ace-sol-vault program computes keccak(keccak("ACE-SOL-L2-COMMIT-V1") ‖ …).
        let domain = phase_b_destination_domain("solana");
        let header = phase_b_header_digest_for_destination(5, &domain, 1, 2, &[3; 32], &[4; 32], &[5; 32], &[6; 32], &PhaseBVaultBinding::default());
        let expected = l2_vault_header_digest(b"ACE-SOL-L2-COMMIT-V1", 5, &domain, 1, 2, &[3; 32], &[4; 32], &[5; 32], &[6; 32], &PhaseBVaultBinding::default());
        assert_eq!(header, expected);
        assert!(is_l2_vault_destination(&domain));
        assert!(is_word32_l2_destination(&domain));
        // It never falls back to the V2 digest, even with an empty deposits root.
        assert_ne!(
            phase_b_header_digest_for_destination(5, &domain, 1, 2, &[3; 32], &[4; 32], &[5; 32], &[0; 32], &PhaseBVaultBinding::default()),
            phase_b_header_digest(5, &domain, 1, 2, &[3; 32], &[4; 32], &[5; 32], &PhaseBVaultBinding::default())
        );
        // The built-in families are unaffected.
        assert!(!is_word32_l2_destination(&phase_b_destination_domain("ethereum")));
        assert!(!is_word32_l2_destination(&phase_b_destination_domain("tron")));
    }

    #[test]
    fn word32_deposit_id_binds_every_field_and_knows_its_chain() {
        let base = word32_deposit_id("solana", &[5; 32], &[1; 32], &[2; 32], &[3; 32], 9, &[4; 32]).unwrap();
        assert_ne!(base, word32_deposit_id("solana", &[6; 32], &[1; 32], &[2; 32], &[3; 32], 9, &[4; 32]).unwrap(), "L9: vault");
        assert_ne!(base, word32_deposit_id("solana", &[5; 32], &[9; 32], &[2; 32], &[3; 32], 9, &[4; 32]).unwrap());
        assert_ne!(base, word32_deposit_id("solana", &[5; 32], &[1; 32], &[2; 32], &[3; 32], 10, &[4; 32]).unwrap());
        assert_eq!(word32_deposit_id("ethereum", &[5; 32], &[1; 32], &[2; 32], &[3; 32], 9, &[4; 32]), None);
    }
}
