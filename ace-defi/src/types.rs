//! Core types for the dual-mode VM bridge.

use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;

use ace_model::account::AccountId;

/// An external L1 chain that ACE Chain bridges to.
///
/// The first seven variants are the original built-in chains; `Registered` names any other chain by its id in the
/// chain registry ([`crate::chain_registry`]). Variants are only ever appended: the serialized form is the variant
/// index, so appending leaves every stored value unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ExternalChain {
    Ethereum,
    Solana,
    Bitcoin,
    Tron,
    Bsc,
    /// Base (OP-stack). Native ETH maps to the same canonical oETH as Ethereum.
    Base,
    /// Aptos. Only fungible assets settle through the vault; the native APT coin is not bridged.
    Aptos,
    /// A chain registered in the chain registry (ids from 100). Never used for ids 1 to 7.
    Registered(crate::chain_registry::ChainId),
}

impl ExternalChain {
    /// The registry id: 1 to 7 for the built-in chains, the registered id otherwise.
    pub fn id(self) -> crate::chain_registry::ChainId {
        use crate::chain_registry::ChainId;
        match self {
            Self::Ethereum => ChainId(1),
            Self::Solana => ChainId(2),
            Self::Bitcoin => ChainId(3),
            Self::Tron => ChainId(4),
            Self::Bsc => ChainId(5),
            Self::Base => ChainId(6),
            Self::Aptos => ChainId(7),
            Self::Registered(id) => id,
        }
    }

    /// The built-in chain with registry id `id` (1 to 7), if any.
    pub fn from_builtin_id(id: u32) -> Option<ExternalChain> {
        Some(match id {
            1 => Self::Ethereum,
            2 => Self::Solana,
            3 => Self::Bitcoin,
            4 => Self::Tron,
            5 => Self::Bsc,
            6 => Self::Base,
            7 => Self::Aptos,
            _ => return None,
        })
    }

    /// The chain value for any registry id: the built-in variant for 1 to 7, `Registered` otherwise.
    pub fn from_id(id: crate::chain_registry::ChainId) -> ExternalChain {
        Self::from_builtin_id(id.0).unwrap_or(Self::Registered(id))
    }

    /// Name of a built-in chain. A registered chain's name lives in the registry, not in the binary.
    pub fn builtin_name(self) -> Option<&'static str> {
        Some(match self {
            Self::Ethereum => "ethereum",
            Self::Solana => "solana",
            Self::Bitcoin => "bitcoin",
            Self::Tron => "tron",
            Self::Bsc => "bsc",
            Self::Base => "base",
            Self::Aptos => "aptos",
            Self::Registered(_) => return None,
        })
    }

    /// The seven built-in chains. Registered chains are listed by the registry.
    pub fn all() -> &'static [ExternalChain] {
        &[
            Self::Ethereum,
            Self::Solana,
            Self::Bitcoin,
            Self::Tron,
            Self::Bsc,
            Self::Base,
            Self::Aptos,
        ]
    }
}

impl std::fmt::Display for ExternalChain {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.builtin_name() {
            Some(name) => write!(f, "{name}"),
            None => write!(f, "chain-{}", self.id().0),
        }
    }
}

/// Identifies a specific asset on an external chain.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ExternalAsset {
    /// The chain's native token (ETH, SOL, BTC, TRX).
    Native(ExternalChain),
    /// An ERC-20 token on Ethereum, identified by contract address.
    Erc20([u8; 20]),
    /// A BEP-20 token on BSC, identified by contract address.
    Bep20([u8; 20]),
    /// An SPL token on Solana, identified by mint address.
    SplToken([u8; 32]),
    /// A TRC-20 token on Tron, identified by contract address.
    Trc20([u8; 20]),
    /// An Aptos fungible asset, identified by its metadata object address.
    AptosFa([u8; 32]),
    /// A token on a chain from the registry: kind and identifier as the chain's record defines them. Appended
    /// after the original variants so stored assets keep their serialized form.
    Registered {
        chain: crate::chain_registry::ChainId,
        kind: u8,
        id: Vec<u8>,
    },
}

impl ExternalAsset {
    pub fn chain(&self) -> ExternalChain {
        match self {
            Self::Native(c) => *c,
            Self::Erc20(_) => ExternalChain::Ethereum,
            Self::Bep20(_) => ExternalChain::Bsc,
            Self::SplToken(_) => ExternalChain::Solana,
            Self::Trc20(_) => ExternalChain::Tron,
            Self::AptosFa(_) => ExternalChain::Aptos,
            Self::Registered { chain, .. } => ExternalChain::from_id(*chain),
        }
    }

    /// Canonical label used in domain separators.
    pub fn label(&self) -> Vec<u8> {
        match self {
            // A registered chain is named by its id, not its registry name, so a minted asset's id never depends
            // on anything that is looked up.
            Self::Native(ExternalChain::Registered(id)) => format!("chain-{}:native", id.0).into_bytes(),
            Self::Native(c) => format!("{}:native", c.builtin_name().expect("built-in chain has a name")).into_bytes(),
            Self::Erc20(addr) => {
                let mut v = b"ethereum:erc20:".to_vec();
                v.extend_from_slice(addr);
                v
            }
            Self::Bep20(addr) => {
                let mut v = b"bsc:bep20:".to_vec();
                v.extend_from_slice(addr);
                v
            }
            Self::SplToken(mint) => {
                let mut v = b"solana:spl:".to_vec();
                v.extend_from_slice(mint);
                v
            }
            Self::Trc20(addr) => {
                let mut v = b"tron:trc20:".to_vec();
                v.extend_from_slice(addr);
                v
            }
            Self::AptosFa(metadata) => {
                let mut v = b"aptos:fa:".to_vec();
                v.extend_from_slice(metadata);
                v
            }
            Self::Registered { chain, kind, id } => {
                let mut v = format!("chain-{}:{}:", chain.0, kind).into_bytes();
                v.extend_from_slice(id);
                v
            }
        }
    }
}

/// Derive the ACE Chain mint AccountId for a wrapped external asset.
///
/// `SHA-256("ace-wrapped:" || asset_label)`
pub fn wrapped_mint_id(asset: &ExternalAsset) -> AccountId {
    let mut hasher = Sha256::new();
    hasher.update(b"ace-wrapped:");
    hasher.update(asset.label());
    let result = hasher.finalize();
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&result);
    AccountId::from_bytes(hash)
}

/// The bridge authority AccountId — has mint/burn authority over all wrapped assets.
///
/// `SHA-256("ace-bridge-authority")`
pub fn bridge_authority_id() -> AccountId {
    let mut hasher = Sha256::new();
    hasher.update(b"ace-bridge-authority");
    let result = hasher.finalize();
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&result);
    AccountId::from_bytes(hash)
}

/// Record of a verified deposit from an external chain.
#[derive(Debug, Clone, Serialize)]
pub struct DepositRecord {
    /// Unique deposit identifier (external chain tx hash or similar).
    pub deposit_id: [u8; 32],
    /// User-authorized conversion intent this deposit funds.
    pub intent_id: [u8; 32],
    /// Which external asset was deposited.
    pub asset: ExternalAsset,
    /// Amount in the external asset's smallest unit (e.g. wei). `u128` so
    /// 18-decimal assets are never capped by the ACE-side `u64` balance type.
    pub amount: u128,
    /// Recipient's ACE Chain AccountId (derived from their address on the
    /// external chain — same address, dual mode).
    pub recipient: AccountId,
    /// Slot at which the deposit was processed on ACE Chain.
    pub processed_at: u64,
    /// External-chain sender (20 bytes on Tron/EVM). Required for Tron L2
    /// deposit-tree leaves so hatch close cannot be attributed to another
    /// depositor. Empty for pre-L2 records.
    pub source_sender: Vec<u8>,
    /// Vault `block.chainid` used to bind `deposit_id`. Zero on pre-L2 records.
    pub source_chain_id: u64,
    /// 20-byte vault/bridge contract. Empty on pre-L2 records.
    pub source_contract: Vec<u8>,
    /// Vault `depositNonce` included in `deposit_id`. Zero on pre-L2 records.
    pub source_nonce: u64,
}

impl Default for DepositRecord {
    fn default() -> Self {
        Self {
            deposit_id: [0; 32],
            intent_id: [0; 32],
            asset: ExternalAsset::Native(ExternalChain::Ethereum),
            amount: 0,
            recipient: AccountId::ZERO,
            processed_at: 0,
            source_sender: Vec::new(),
            source_chain_id: 0,
            source_contract: Vec::new(),
            source_nonce: 0,
        }
    }
}

impl<'de> Deserialize<'de> for DepositRecord {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        const FIELDS: &[&str] = &[
            "deposit_id",
            "intent_id",
            "asset",
            "amount",
            "recipient",
            "processed_at",
            "source_sender",
            "source_chain_id",
            "source_contract",
            "source_nonce",
        ];
        deserializer.deserialize_struct("DepositRecord", FIELDS, DepositRecordVisitor)
    }
}

struct DepositRecordVisitor;

impl<'de> Visitor<'de> for DepositRecordVisitor {
    type Value = DepositRecord;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("DepositRecord")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        Ok(DepositRecord {
            deposit_id: seq
                .next_element()?
                .ok_or_else(|| de::Error::invalid_length(0, &self))?,
            intent_id: seq
                .next_element()?
                .ok_or_else(|| de::Error::invalid_length(1, &self))?,
            asset: seq
                .next_element()?
                .ok_or_else(|| de::Error::invalid_length(2, &self))?,
            amount: seq
                .next_element()?
                .ok_or_else(|| de::Error::invalid_length(3, &self))?,
            recipient: seq
                .next_element()?
                .ok_or_else(|| de::Error::invalid_length(4, &self))?,
            processed_at: seq
                .next_element()?
                .ok_or_else(|| de::Error::invalid_length(5, &self))?,
            source_sender: seq
                .next_element()?
                .ok_or_else(|| de::Error::invalid_length(6, &self))?,
            source_chain_id: seq
                .next_element()?
                .ok_or_else(|| de::Error::invalid_length(7, &self))?,
            source_contract: seq
                .next_element()?
                .ok_or_else(|| de::Error::invalid_length(8, &self))?,
            source_nonce: seq
                .next_element()?
                .ok_or_else(|| de::Error::invalid_length(9, &self))?,
        })
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut deposit_id = None;
        let mut intent_id = None;
        let mut asset = None;
        let mut amount = None;
        let mut recipient = None;
        let mut processed_at = None;
        let mut source_sender = None;
        let mut source_chain_id = None;
        let mut source_contract = None;
        let mut source_nonce = None;
        while let Some(key) = map.next_key::<String>()? {
            match key.as_str() {
                "deposit_id" => deposit_id = Some(map.next_value()?),
                "intent_id" => intent_id = Some(map.next_value()?),
                "asset" => asset = Some(map.next_value()?),
                "amount" => amount = Some(map.next_value()?),
                "recipient" => recipient = Some(map.next_value()?),
                "processed_at" => processed_at = Some(map.next_value()?),
                "source_sender" => source_sender = Some(map.next_value()?),
                "source_chain_id" => source_chain_id = Some(map.next_value()?),
                "source_contract" => source_contract = Some(map.next_value()?),
                "source_nonce" => source_nonce = Some(map.next_value()?),
                _ => {
                    let _: de::IgnoredAny = map.next_value()?;
                }
            }
        }
        Ok(DepositRecord {
            deposit_id: deposit_id.ok_or_else(|| de::Error::missing_field("deposit_id"))?,
            intent_id: intent_id.ok_or_else(|| de::Error::missing_field("intent_id"))?,
            asset: asset.ok_or_else(|| de::Error::missing_field("asset"))?,
            amount: amount.ok_or_else(|| de::Error::missing_field("amount"))?,
            recipient: recipient.ok_or_else(|| de::Error::missing_field("recipient"))?,
            processed_at: processed_at.ok_or_else(|| de::Error::missing_field("processed_at"))?,
            source_sender: source_sender.unwrap_or_default(),
            source_chain_id: source_chain_id.unwrap_or(0),
            source_contract: source_contract.unwrap_or_default(),
            source_nonce: source_nonce.unwrap_or(0),
        })
    }
}

/// Serde helper for `[u8; 64]` — serializes as a list of bytes.
mod serde_bytes_64 {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(data: &[u8; 64], ser: S) -> Result<S::Ok, S::Error> {
        data.as_slice().serialize(ser)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(de: D) -> Result<[u8; 64], D::Error> {
        let v: Vec<u8> = Vec::deserialize(de)?;
        v.try_into().map_err(|v: Vec<u8>| {
            serde::de::Error::custom(format!("expected 64 bytes, got {}", v.len()))
        })
    }
}

/// A deposit record signed by an approved relayer.
///
/// The relayer attests that the deposit was observed and verified on the
/// external chain. The signature covers `hash_deposit_record(&deposit, ace_chain_id)`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedDepositRecord {
    pub deposit: DepositRecord,
    /// Ed25519 public key of the relayer that signed this attestation.
    pub relayer_pubkey: [u8; 32],
    /// Ed25519 signature over `signed_deposit_digest(&deposit, mint_deadline, ace_chain_id)`.
    #[serde(with = "serde_bytes_64")]
    pub relayer_signature: [u8; 64],
    /// Unix seconds after which ACE refuses to mint this deposit; 0 means none (records signed before the field
    /// existed). The relayer sets it inside the vault's unbond delay, so a late or replayed record cannot mint a
    /// deposit the depositor may already have unbonded.
    #[serde(default)]
    pub mint_deadline: u64,
}

/// Relayer-signed proof that a withdrawal was completed on the destination chain.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WithdrawalCompletionRecord {
    pub withdrawal_id: u64,
    pub destination_chain: ExternalChain,
    pub external_tx_hash: [u8; 32],
    /// Hash of the exact ACE withdrawal record that the external release
    /// transaction is expected to satisfy.
    pub withdrawal_record_hash: [u8; 32],
    /// External token/gateway recipient/amount observed in the destination
    /// chain release event. ACE verifies these fields against the pending
    /// withdrawal record before finalizing reserve accounting.
    pub released_asset: ExternalAsset,
    pub released_recipient: Vec<u8>,
    pub released_amount: u128,
    pub gateway_address: Vec<u8>,
    /// Ed25519 public key of the relayer that observed the external receipt.
    pub relayer_pubkey: [u8; 32],
    /// Ed25519 signature over `hash_withdrawal_completion(&record, ace_chain_id)`.
    #[serde(with = "serde_bytes_64")]
    pub relayer_signature: [u8; 64],
}

/// Compute deterministic hash of a deposit record for signing/verification.
///
/// The signature is bound to the ACE network it is meant for: `ace_chain_id` (the chain id of the network that mints
/// the deposit) is mixed in right after the version tag. A relayer signature made for one ACE network therefore
/// fails on any other, even if the same relayer key is approved on both.
///
/// Pre-L2 records (empty sender and empty vault binding) hash
/// `SHA-256("ace-deposit-v4a:" || ace_chain_id_le || deposit_id || intent_id || label_len_le || chain_label || amount_le || recipient)`.
/// Tron L2 records that only bind the sender use
/// `SHA-256("ace-deposit-v4b:" || ace_chain_id_le || …v4a fields… || sender_len_le || source_sender)`.
/// Records that also bind vault/chain/nonce use
/// `SHA-256("ace-deposit-v4c:" || ace_chain_id_le || …v4b fields… || chain_id_le || contract_len_le || contract || nonce_le)`.
pub fn hash_deposit_record(deposit: &DepositRecord, ace_chain_id: u64) -> [u8; 32] {
    let mut hasher = Sha256::new();
    let has_vault_binding = deposit.source_chain_id != 0
        || !deposit.source_contract.is_empty()
        || deposit.source_nonce != 0;
    if has_vault_binding {
        hasher.update(b"ace-deposit-v4c:");
    } else if deposit.source_sender.is_empty() {
        hasher.update(b"ace-deposit-v4a:");
    } else {
        hasher.update(b"ace-deposit-v4b:");
    }
    hasher.update(ace_chain_id.to_le_bytes());
    hasher.update(deposit.deposit_id);
    hasher.update(deposit.intent_id);
    let label = deposit.asset.label();
    hasher.update((label.len() as u32).to_le_bytes());
    hasher.update(label.as_slice());
    hasher.update(deposit.amount.to_le_bytes());
    hasher.update(deposit.recipient.as_bytes());
    if !deposit.source_sender.is_empty() || has_vault_binding {
        hasher.update((deposit.source_sender.len() as u32).to_le_bytes());
        hasher.update(&deposit.source_sender);
    }
    if has_vault_binding {
        hasher.update(deposit.source_chain_id.to_le_bytes());
        hasher.update((deposit.source_contract.len() as u32).to_le_bytes());
        hasher.update(&deposit.source_contract);
        hasher.update(deposit.source_nonce.to_le_bytes());
    }
    let result = hasher.finalize();
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&result);
    hash
}

/// The digest a relayer signs for a [`SignedDepositRecord`]: `hash_deposit_record` when there is no mint deadline,
/// otherwise `SHA-256("ace-deposit-v4d:" || hash_deposit_record || mint_deadline_le)`.
pub fn signed_deposit_digest(deposit: &DepositRecord, mint_deadline: u64, ace_chain_id: u64) -> [u8; 32] {
    let inner = hash_deposit_record(deposit, ace_chain_id);
    if mint_deadline == 0 {
        return inner;
    }
    let mut hasher = Sha256::new();
    hasher.update(b"ace-deposit-v4d:");
    hasher.update(inner);
    hasher.update(mint_deadline.to_le_bytes());
    hasher.finalize().into()
}

/// Solidity `abi.encode` + `keccak256` of AceTronVault's deposit id preimage.
///
/// Matches `keccak256(abi.encode("ACE_DEFI_DEPOSIT_V1", intentId, chainid,
/// vault, nonce, depositor, token, amount, aceRecipient))`.
pub fn ace_defi_deposit_id_v1(
    intent_id: &[u8; 32],
    chain_id: u64,
    vault: &[u8; 20],
    nonce: u64,
    depositor: &[u8; 20],
    token: &[u8; 20],
    amount: u128,
    ace_recipient: &[u8; 32],
) -> [u8; 32] {
    fn word_u256(value: u128) -> [u8; 32] {
        let mut word = [0u8; 32];
        word[16..].copy_from_slice(&value.to_be_bytes());
        word
    }
    fn word_address(addr: &[u8; 20]) -> [u8; 32] {
        let mut word = [0u8; 32];
        word[12..].copy_from_slice(addr);
        word
    }
    const TAG: &[u8] = b"ACE_DEFI_DEPOSIT_V1";
    let mut encoded = Vec::with_capacity(11 * 32);
    encoded.extend_from_slice(&word_u256(288));
    encoded.extend_from_slice(intent_id);
    encoded.extend_from_slice(&word_u256(u128::from(chain_id)));
    encoded.extend_from_slice(&word_address(vault));
    encoded.extend_from_slice(&word_u256(u128::from(nonce)));
    encoded.extend_from_slice(&word_address(depositor));
    encoded.extend_from_slice(&word_address(token));
    encoded.extend_from_slice(&word_u256(amount));
    encoded.extend_from_slice(ace_recipient);
    encoded.extend_from_slice(&word_u256(TAG.len() as u128));
    let mut tag_word = [0u8; 32];
    tag_word[..TAG.len()].copy_from_slice(TAG);
    encoded.extend_from_slice(&tag_word);
    {
        use sha3::Digest;
        sha3::Keccak256::digest(&encoded).into()
    }
}

/// Compute deterministic hash of a withdrawal completion for relayer signing.
///
/// `SHA-256("ace-withdrawal-completed-v2:" || ace_chain_id_le || withdrawal_id || chain || external_tx_hash || withdrawal_record_hash || released_asset || recipient || amount || gateway || relayer_pubkey)`
pub fn hash_withdrawal_completion(
    completion: &WithdrawalCompletionRecord,
    ace_chain_id: u64,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"ace-withdrawal-completed-v2:");
    hasher.update(ace_chain_id.to_le_bytes());
    hasher.update(completion.withdrawal_id.to_le_bytes());
    hasher.update(crate::chain_registry::chain_id_hash_bytes(completion.destination_chain.id()));
    hasher.update(completion.external_tx_hash);
    hasher.update(completion.withdrawal_record_hash);
    let label = completion.released_asset.label();
    hasher.update((label.len() as u32).to_le_bytes());
    hasher.update(label);
    hasher.update((completion.released_recipient.len() as u32).to_le_bytes());
    hasher.update(&completion.released_recipient);
    hasher.update(completion.released_amount.to_le_bytes());
    hasher.update((completion.gateway_address.len() as u32).to_le_bytes());
    hasher.update(&completion.gateway_address);
    hasher.update(completion.relayer_pubkey);
    let result = hasher.finalize();
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&result);
    hash
}

/// Record of a pending withdrawal to an external chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WithdrawalRecord {
    /// Sequential withdrawal ID.
    pub withdrawal_id: u64,
    /// User-authorized conversion intent this withdrawal completes.
    pub intent_id: [u8; 32],
    /// Which wrapped asset is being unwrapped.
    pub asset: ExternalAsset,
    /// Amount released on the external chain, in the external asset's
    /// smallest unit.
    pub amount: u128,
    /// Requester's ACE Chain AccountId.
    pub sender: AccountId,
    /// Destination address on the external chain (raw bytes).
    pub external_dest: Vec<u8>,
    /// Slot at which the withdrawal was requested.
    pub requested_at: u64,
    /// Whether the withdrawal has been finalized on the external chain.
    pub completed: bool,
}

/// Decimals for well-known native tokens.
///
/// Built-in chains only: a registered chain's native decimals are in its registry record
/// ([`crate::chain_registry::external_decimals`]), so asking for them here is a programming error.
pub fn native_decimals(chain: ExternalChain) -> u8 {
    crate::chain_registry::builtin_record(chain)
        .and_then(|record| record.native_decimals())
        .expect("native_decimals is only defined for the built-in chains")
}
