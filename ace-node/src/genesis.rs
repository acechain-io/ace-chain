//! Genesis state initialization.

use sha2::{Digest, Sha256};

use ace_model::account::{Account, AccountId};
use ace_model::block_store::InMemoryBlockStore;
use ace_model::sharded_state::ShardedState;
use ace_model::state_tree::StateTree;
use ace_runtime::crypto::{network_for_chain_id, parse_account_id_str, TaggedPubkey};
use ace_runtime::types::capability::ValidatorCapabilities;
use serde::{Deserialize, Serialize};

use crate::config::DEFAULT_CHAIN_ID;

/// Native token metadata (symbol and decimals) for display and tooling.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NativeTokenMeta {
    /// Token symbol, e.g. "ACE".
    pub symbol: String,
    /// Number of decimals for human-readable amounts (e.g. 9 => 1 token = 10^9 base units).
    pub decimals: u8,
}

impl Default for NativeTokenMeta {
    fn default() -> Self {
        Self {
            symbol: "ACE".to_string(),
            decimals: 9,
        }
    }
}

/// Minimum protocol version this binary requires in the genesis file.
///
/// Bumped to 3 for the RegisterAddresses opcode remapping (`0x05` → `0x64`)
/// so mixed-version networks cannot silently disagree on native opcode meaning.
///
/// Version history:
///   1 — original tx_hash (SHA-256 of full wire bytes including credential)
///   2 — AR-ACE tx_hash (credential-independent; raw_chain bytes included)
///   3 — `OP_REGISTER_ADDRESSES` remapped to `0x64`; `0x05` is CrossVmSettle only
pub const MIN_PROTOCOL_VERSION: u32 = 3;

/// Genesis configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GenesisConfig {
    /// Protocol version.  Must be >= MIN_PROTOCOL_VERSION for this binary to
    /// start.  Old genesis files that omit this field deserialize as 0 and are
    /// rejected, preventing accidental mixed-version network formation.
    #[serde(default)]
    pub protocol_version: u32,
    /// Initial accounts with balances.
    pub accounts: Vec<GenesisAccount>,
    /// Validator set definition. If empty, all accounts are treated as
    /// validators with stake=100 (backward compatible single-node default).
    #[serde(default)]
    pub validators: Vec<GenesisValidator>,
    /// Validator bond in base units, required on every chain. Genesis locks it from each
    /// genesis validator's account and admission locks it from each admitted validator's
    /// account; double signing and downtime are slashed only from it.
    pub validator_bond: u64,
    /// Genesis timestamp in milliseconds since Unix epoch.
    /// If 0, uses current system time.
    pub genesis_time_ms: u64,
    /// Chain identifier.
    pub chain_id: u32,
    /// Native token metadata for RPC/explorer display. If absent, defaults to ACE/9.
    #[serde(default)]
    pub native_token: Option<NativeTokenMeta>,
    /// Genesis affiliate assignments used for operator fee settlement.
    #[serde(default)]
    pub affiliates: Vec<GenesisAffiliate>,
    /// Founder native account. Bech32m `acet1q…` / `ace1q…` / `aced1q…`, or
    /// 32-byte `id_com` hex (internal encoding). Empty disables admission.
    #[serde(default)]
    pub founder_id_com: String,
    /// Validator admission public-key policy.
    ///
    /// `devnet-derived` requires `signing_pubkey` to match the deterministic
    /// devnet ML-DSA-44 key derived from `candidate_id_com`.
    /// `founder-provided` accepts the founder-supplied signing key after normal
    /// duplicate and shape checks.
    #[serde(default = "default_validator_admission_policy")]
    pub validator_admission_policy: String,
    /// ACE DeFi relayer Ed25519 public keys approved at genesis.
    ///
    /// These keys may submit Phase A bridge deposit attestations. Production
    /// deployments should keep this explicit and rotate via a future
    /// governance-controlled relayer set transaction.
    #[serde(default)]
    pub ace_defi_approved_relayers: Vec<String>,
    /// OmniLiquid canonical oAssets to register at genesis (oETH, oBTC, oUSDT,
    /// …) together with their external-asset mappings.
    ///
    /// Only the asset **registry** (mint metadata, decimals, risk compartment,
    /// reserves initialized to zero) is created — never any backed balance.
    /// oAsset units can only ever be minted by real bridge deposits.
    ///
    /// `skip_serializing_if` keeps the field invisible when empty, so genesis
    /// files that predate it hash identically (no chain-identity change).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub canonical_assets: Vec<GenesisCanonicalAsset>,
    /// External chains to register at genesis, besides the seven built-in ones (chain registry).
    /// A live chain registers chains with a `BridgeAdmin`
    /// transaction instead. Invisible when empty, so existing genesis files hash identically.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub external_chains: Vec<ace_defi::ChainRecord>,
    /// Word32 vault profiles needed to index deposits and withdrawals from the first block.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub phase_b_destination_profiles: Vec<ace_defi::DestinationProfile>,
    /// If set to a canonical symbol (e.g. "oUSDT"), an empty CLOB market is
    /// created at genesis for every other canonical asset quoted in it, so
    /// trading pairs exist from block 0. The quote symbol must appear in
    /// `canonical_assets`.
    ///
    /// `skip_serializing_if` keeps pre-existing genesis files hashing
    /// identically when this is absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oasset_market_quote: Option<String>,
    /// Governance authority native account allowed to mark tokens `verified`.
    /// Token issuers can never self-certify; only this authority may call SVM
    /// `SetVerified`. If absent, verification is disabled.
    ///
    /// `skip_serializing_if` keeps pre-existing genesis files hashing
    /// identically when this is absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_verification_authority: Option<String>,
    /// Bitcoin header light-client parameters. When absent, Bitcoin peg
    /// operations are disabled. This is consensus-critical genesis data.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bitcoin_light_client: Option<ace_defi::bitcoin::BitcoinLightClientConfig>,
    /// Active Bitcoin vault descriptor. Requires the Bitcoin light client.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bitcoin_vault: Option<ace_defi::bitcoin::BitcoinVaultDescriptor>,
    /// Consensus-enforced Bitcoin bridge pause domains and global TVL cap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bitcoin_bridge_controls: Option<ace_defi::bitcoin::BitcoinBridgeControls>,
    /// Confidential-pool consensus switches. Absent means the pool stays closed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_note_controls: Option<ace_engine::private_note::PrivateNoteControls>,
    /// When true alongside enabled `private_note_controls`, native ACE is admitted
    /// into the pool at genesis.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_note_admit_native_ace: Option<bool>,
    /// First block requiring delivery-bound private-note proofs. Omission preserves legacy genesis.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_note_v9_activation_slot: Option<u64>,
    /// Use Tron addresses for native-signed TVM transactions. Absent on legacy chains.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tvm_tron_namespace: Option<bool>,
    /// Authorized HFI-Pay claim relay native account (Bech32m or id_com hex).
    /// Consensus-critical: every validator must share the same value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hfi_claim_relay: Option<String>,
    /// Consensus-shared salt for `claim_tag = SHA-256(intent_id || salt)`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hfi_claim_salt: Option<String>,
    /// Ed25519 public key (32-byte hex) of the OTP identifier issuer.
    /// Consensus-critical: every validator must share the same value or
    /// `0x0B` validity diverges. Same treatment as `hfi_claim_salt`.
    /// Breaking with the attested `0x0B` wire: testnet genesis that adds this
    /// field must be published together with a state reset (old 0x0B payloads
    /// cannot replay).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hfi_identifier_issuer_pubkey: Option<String>,
    /// Optional allowlist of N-VM execution surfaces (`native`, `evm`, `svm`,
    /// `bvm`, `tvm`, `move`). Absent or empty = all registered surfaces enabled
    /// (legacy / testnet). When non-empty, opcodes targeting a surface outside
    /// the list fail closed at execution (`SurfaceDisabled`). Consensus-critical.
    /// Non-empty lists must include `native`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled_vm_surfaces: Option<Vec<String>>,
    /// ACE Liquid order-book switch. Absent = enabled (testnet unchanged).
    /// When `false`, the Liquid native opcode `0x0F` (including market
    /// creation) fails closed at execution and genesis may not seed markets.
    /// Consensus-critical. `skip_serializing_if` keeps pre-existing genesis
    /// files hashing identically when this is absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub liquid_markets_enabled: Option<bool>,
    /// Campus Bootstrap dual-layer parameters. Absent = Bootstrap
    /// opcodes refuse closed (`bootstrap disabled`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bootstrap: Option<BootstrapParams>,
    /// Encrypted-lane parameter group,
    /// in force
    /// from genesis. Consensus-critical. Absent keeps pre-existing genesis files hashing identically.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mev_ace_encrypted: Option<MevAceEncryptedParams>,
}

/// One plaintext size bucket of the encrypted lane and its public gas limit.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EncryptedSizeBucket {
    /// Padded plaintext length in bytes.
    pub bytes: u64,
    /// Gas limit of the inner transaction of an envelope in this bucket (placeholder value).
    pub gas_limit: u64,
}

/// Genesis parameter group `mev_ace_encrypted`. The threshold `t` follows
/// from the committee size and is not a parameter.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MevAceEncryptedParams {
    /// Slots per ML-KEM key period: `period(B) = slot(B) / kem_period_blocks`.
    pub kem_period_blocks: u64,
    /// Upper bound on the committee, which is the whole validator set (F6).
    pub max_committee_size: u32,
    /// Bytes of envelopes one block may carry, at most `MAX_BLOCK_BYTES`.
    pub max_encrypted_bytes_per_block: u64,
    /// Bound on `B_N × n`, the ML-KEM re-encapsulations needed to verify one block.
    pub reencap_budget_per_block: u64,
    /// Pending envelopes per paying account in the encrypted mempool.
    pub max_pending_envelopes_per_payer: u32,
    /// Total bytes of the encrypted mempool.
    pub max_encrypted_mempool_bytes: u64,
    /// Size buckets in `size_bucket` order; their byte lengths are `ace_te::SIZE_BUCKETS`.
    pub size_buckets: Vec<EncryptedSizeBucket>,
    /// Inclusion fee per envelope byte, in base units.
    pub encrypted_byte_fee: u64,
}

/// A genesis validator's period-0 ML-KEM-768 encapsulation key and its registration
/// signature.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GenesisKemKey {
    /// Encapsulation key hex (`ace_te::EK_LEN` = 1184 bytes), derived by ACE-GF for period 0.
    pub ek: String,
    /// ML-DSA-44 signature hex (2420 bytes) by the validator's consensus key over
    /// `ace_te::kem_register_signing_message(genesis_hash, chain_id, 0, id_com, ek)`, where
    /// `genesis_hash` is the genesis state root returned by [`initialize_genesis`].
    pub signature: String,
}

/// Validate the `mev_ace_encrypted` parameters against the constraints of design section 8.
pub fn validate_mev_ace_encrypted(params: &MevAceEncryptedParams) -> anyhow::Result<()> {
    let p = params;
    anyhow::ensure!(
        p.kem_period_blocks > 0,
        "mev_ace_encrypted.kem_period_blocks must be positive"
    );
    // ace-te builds committees of at most MAX_COMMITTEE_SIZE members (F6, F10).
    anyhow::ensure!(
        (1..=ace_te::MAX_COMMITTEE_SIZE as u32).contains(&p.max_committee_size),
        "mev_ace_encrypted.max_committee_size must be between 1 and {}",
        ace_te::MAX_COMMITTEE_SIZE
    );
    anyhow::ensure!(
        0 < p.max_encrypted_bytes_per_block
            && p.max_encrypted_bytes_per_block <= ace_runtime::config::MAX_BLOCK_BYTES as u64,
        "mev_ace_encrypted.max_encrypted_bytes_per_block must be positive and at most MAX_BLOCK_BYTES ({} bytes)",
        ace_runtime::config::MAX_BLOCK_BYTES
    );
    anyhow::ensure!(
        p.reencap_budget_per_block >= u64::from(p.max_committee_size),
        "mev_ace_encrypted.reencap_budget_per_block must be at least max_committee_size"
    );
    anyhow::ensure!(
        p.max_pending_envelopes_per_payer > 0,
        "mev_ace_encrypted.max_pending_envelopes_per_payer must be positive"
    );
    anyhow::ensure!(
        p.max_encrypted_mempool_bytes >= p.max_encrypted_bytes_per_block,
        "mev_ace_encrypted.max_encrypted_mempool_bytes must be at least max_encrypted_bytes_per_block"
    );
    // The envelope's size_bucket indexes ace_te::SIZE_BUCKETS, which are strictly increasing,
    // so genesis must list exactly those lengths.
    anyhow::ensure!(
        p.size_buckets.iter().map(|b| b.bytes).eq(ace_te::SIZE_BUCKETS.iter().map(|b| *b as u64)),
        "mev_ace_encrypted.size_buckets bytes must be {:?}",
        ace_te::SIZE_BUCKETS
    );
    let largest = ace_te::SIZE_BUCKETS[ace_te::SIZE_BUCKETS.len() - 1] as u64;
    anyhow::ensure!(
        largest + (ace_te::MAX_COMMITTEE_SIZE * ace_te::ENTRY_LEN) as u64
            <= p.max_encrypted_bytes_per_block,
        "mev_ace_encrypted.size_buckets: the largest bucket plus {} entries must fit in max_encrypted_bytes_per_block",
        ace_te::MAX_COMMITTEE_SIZE
    );
    // An envelope's inner transaction is an ordinary transaction, bounded by DEFAULT_GAS_LIMIT.
    anyhow::ensure!(
        p.size_buckets
            .iter()
            .all(|b| 0 < b.gas_limit && b.gas_limit <= ace_n_vm::evm::engine::DEFAULT_GAS_LIMIT),
        "mev_ace_encrypted.size_buckets gas_limit must be positive and at most DEFAULT_GAS_LIMIT ({})",
        ace_n_vm::evm::engine::DEFAULT_GAS_LIMIT
    );
    anyhow::ensure!(
        p.encrypted_byte_fee > 0,
        "mev_ace_encrypted.encrypted_byte_fee must be positive"
    );
    // Block N+1 must carry the resolution of block N's envelopes, and
    // the compact proposal carrying it is one consensus message.
    let worst = worst_case_compact_proposal_bytes(p);
    anyhow::ensure!(
        worst < ace_p2p::MAX_CONSENSUS_MSG_BYTES as u64,
        "mev_ace_encrypted: the worst-case compact proposal of {worst} bytes (from \
         max_encrypted_bytes_per_block, reencap_budget_per_block and max_committee_size) does \
         not fit in MAX_CONSENSUS_MSG_BYTES ({} bytes)",
        ace_p2p::MAX_CONSENSUS_MSG_BYTES
    );
    Ok(())
}

/// The largest compact proposal the parameters allow, as
/// sent: its bincode encoding plus the four-byte DirectVote tag. It holds the header,
/// an ML-DSA-44 proposal signature, the resolution of the parent block's envelopes,
/// this block's `encrypted_hashes` and one plaintext transaction (the proposer halves
/// the plaintext transactions until the proposal fits, down to one). Over every
/// committee size `n` up to `max_committee_size`, a block holds at most `B_N`
/// envelopes, bounded by `reencap_budget_per_block / n`, by
/// `max_encrypted_bytes_per_block` over the smallest envelope for `n` (smallest
/// bucket, no credential) and by `MAX_TXS_PER_BLOCK`; the parent and this block have
/// the same committee when the parent has envelopes. In the resolution,
/// every verdict but one is `Invalid` with `t` shares, and one `Undecryptable` brings
/// the shared set `R` of `n` responses, each with `B_N` shares and an ML-DSA-44
/// signature.
/// The block also carries [`crate::governance::max_round_timeouts`]`(n)` timeout
/// certificates of `n` ML-DSA-44 votes each.
fn worst_case_compact_proposal_bytes(p: &MevAceEncryptedParams) -> u64 {
    use ace_runtime::crypto::sig_algo::{SignatureAlgorithm, TaggedSignature};
    let signature = SignatureAlgorithm::MlDsa44.signature_len() as u64;
    let empty = ace_p2p::CompactNetworkProposal {
        height: 0,
        round: 0,
        header: ace_runtime::types::block::BlockHeader {
            slot: 0,
            parent_hash: [0; 32],
            state_root: [0; 32],
            tx_merkle_root: [0; 32],
            attest_merkle_root: [0; 32],
            poh_hash: [0; 32],
            leader_idcom: [0; 32],
            timestamp: 0,
            tx_count: 0,
            round: 0,
            next_committee_root: [0; 32],
            mev_ace_material_hash: [0; 32],
        },
        tx_hashes: vec![],
        tx_wire_hashes: vec![],
        mev_ace: Default::default(),
        encrypted_hashes: vec![],
        round_timeouts: vec![],
        valid_round: Some(0),
        proposer: [0; 32],
        signature: TaggedSignature {
            algorithm: SignatureAlgorithm::MlDsa44,
            bytes: vec![0; signature as usize],
        },
        chain_id: 0,
        proposer_peer_id: None,
    };
    // The empty resolution encodes as two zero counts.
    let fixed = bincode::serialized_size(&empty).expect("compact proposal encodes") + 4 - 8;
    let one_transaction = 2 * 32;
    // A RoundTimeoutVote: voter, then the TaggedSignature's tag and length-prefixed bytes.
    let signature_wire = bincode::serialized_size(&TaggedSignature {
        algorithm: SignatureAlgorithm::MlDsa44,
        bytes: vec![0; signature as usize],
    })
    .expect("signature encodes");
    let lists = (1..=u64::from(p.max_committee_size))
        .map(|n| {
            let smallest_envelope = (ace_te::HEADER_LEN + 4 + 4 + ace_te::SIZE_BUCKETS[0] + ace_te::AEAD_TAG_LEN + 1 + 4)
                as u64
                + n * ace_te::ENTRY_LEN as u64;
            let envelopes = (p.reencap_budget_per_block / n)
                .min(p.max_encrypted_bytes_per_block / smallest_envelope)
                .min(ace_runtime::config::MAX_TXS_PER_BLOCK as u64);
            let t = ace_te::threshold(n as usize) as u64;
            let verdicts = 4 + envelopes * (1 + 4 + 33 * t);
            let response = 4 + 8 + 32 + 1 + 4 + envelopes * 33 + 4 + signature;
            let resolution = verdicts + 4 + n * (4 + response);
            let certificate = 4 + 8 + n * (32 + signature_wire);
            let timeouts = crate::governance::max_round_timeouts(n as usize) as u64 * certificate;
            resolution + envelopes * 32 + timeouts
        })
        .max()
        .unwrap_or(0);
    fixed + one_transaction + lists
}

/// Parse a genesis validator's period-0 key: the encapsulation key and the signature bytes.
pub fn parse_genesis_kem_key(
    validator: &GenesisValidator,
) -> anyhow::Result<([u8; ace_te::EK_LEN], Vec<u8>)> {
    let kem = validator.kem_key.as_ref().ok_or_else(|| {
        anyhow::anyhow!(
            "mev_ace_encrypted: genesis validator '{}' needs a period-0 kem_key",
            validator.id_com
        )
    })?;
    let ek: [u8; ace_te::EK_LEN] = hex::decode(&kem.ek)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "mev_ace_encrypted: genesis validator '{}' kem_key.ek must be {} bytes of hex",
                validator.id_com,
                ace_te::EK_LEN
            )
        })?;
    let signature = hex::decode(&kem.signature).map_err(|e| {
        anyhow::anyhow!(
            "mev_ace_encrypted: genesis validator '{}' kem_key.signature is not hex: {e}",
            validator.id_com
        )
    })?;
    Ok((ek, signature))
}

/// Genesis validator checks of the encrypted lane: at most
/// `max_committee_size` validators, each with stake `APPROVED_VALIDATOR_STAKE`, an
/// explicit ML-DSA-44 consensus key and a period-0 encapsulation key whose registration
/// signature verifies over `genesis_hash` (the genesis state root).
fn validate_genesis_kem_keys(
    config: &GenesisConfig,
    params: &MevAceEncryptedParams,
    genesis_hash: &[u8; 32],
) -> anyhow::Result<()> {
    anyhow::ensure!(
        config.validators.len() <= params.max_committee_size as usize,
        "mev_ace_encrypted: {} genesis validators exceed max_committee_size {}",
        config.validators.len(),
        params.max_committee_size
    );
    for gv in &config.validators {
        anyhow::ensure!(
            gv.stake == crate::governance::APPROVED_VALIDATOR_STAKE,
            "mev_ace_encrypted: genesis validator '{}' stake must equal APPROVED_VALIDATOR_STAKE ({})",
            gv.id_com,
            crate::governance::APPROVED_VALIDATOR_STAKE
        );
        let signing_pubkey = hex::decode(&gv.signing_pubkey)
            .ok()
            .filter(|bytes| bytes.len() == 1312)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "mev_ace_encrypted: genesis validator '{}' needs a 1312-byte ML-DSA-44 signing_pubkey",
                    gv.id_com
                )
            })?;
        let (ek, signature) = parse_genesis_kem_key(gv).map_err(|e| {
            anyhow::anyhow!("{e} (registrations sign genesis hash {})", hex::encode(genesis_hash))
        })?;
        let id = parse_account_id_field(&gv.id_com, config.chain_id)?;
        crate::governance::verify_kem_registration(
            &TaggedPubkey::ml_dsa_44(signing_pubkey),
            genesis_hash,
            config.chain_id,
            0,
            &id,
            &ek,
            &signature,
        )
        .map_err(|e| {
            anyhow::anyhow!(
                "mev_ace_encrypted: genesis validator '{}' kem_key, period 0, genesis hash {}: {e}",
                gv.id_com,
                hex::encode(genesis_hash)
            )
        })?;
    }
    Ok(())
}

/// System account that holds every validator bond: `SHA-256("ace-validator-bond")`.
/// Its balance is the sum of all bonds; it has no auth key, so nothing can spend it by signature.
pub fn validator_bond_account_id() -> AccountId {
    AccountId(Sha256::digest(b"ace-validator-bond").into())
}

/// Storage slot of one validator's bond in [`validator_bond_account_id`]; the value holds the
/// bond as a little-endian `u64` in its first 8 bytes.
pub fn validator_bond_slot(validator: &AccountId) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"ace-validator-bond:v1");
    hasher.update(validator.0);
    hasher.finalize().into()
}

/// Each genesis validator has its own `id_com` and its own `signing_pubkey`. Both
/// are compared decoded, because one account and one key each have several text encodings.
/// An empty `signing_pubkey` (devnet-derived from `id_com`) is unique when `id_com` is.
fn validate_unique_genesis_validators(config: &GenesisConfig) -> anyhow::Result<()> {
    let mut ids = std::collections::BTreeSet::new();
    let mut keys = std::collections::BTreeSet::new();
    for gv in &config.validators {
        let id = parse_account_id_field(&gv.id_com, config.chain_id)?;
        anyhow::ensure!(ids.insert(id), "duplicate genesis validator id_com {}", gv.id_com);
        let raw = gv.signing_pubkey.trim();
        if raw.is_empty() {
            continue;
        }
        let key = hex::decode(raw).map_err(|e| {
            anyhow::anyhow!("invalid validator signing_pubkey hex for {}: {e}", gv.id_com)
        })?;
        anyhow::ensure!(
            keys.insert(key),
            "duplicate genesis validator signing_pubkey for {}",
            gv.id_com
        );
    }
    Ok(())
}

/// Lock `validator_bond` from each genesis validator's genesis account into the bond account.
fn lock_genesis_validator_bonds(
    state: &mut StateTree,
    config: &GenesisConfig,
    bond: u64,
) -> anyhow::Result<()> {
    anyhow::ensure!(bond > 0, "validator_bond must be positive");
    anyhow::ensure!(
        !config.validators.is_empty(),
        "genesis requires an explicit genesis validator list (each validator posts validator_bond)"
    );
    let mut bonds: std::collections::BTreeMap<AccountId, u64> = std::collections::BTreeMap::new();
    for gv in &config.validators {
        let id = parse_account_id_field(&gv.id_com, config.chain_id)?;
        let Some(account) = state.get_mut(&id) else {
            anyhow::bail!(
                "genesis validator '{}' needs a genesis account holding its bond",
                gv.id_com
            );
        };
        account.balance = account.balance.checked_sub(bond).ok_or_else(|| {
            anyhow::anyhow!(
                "genesis validator '{}' balance {} is below validator_bond {bond}",
                gv.id_com,
                account.balance
            )
        })?;
        *bonds.entry(id).or_default() += bond;
    }
    let escrow = validator_bond_account_id();
    let mut account = Account::new(escrow);
    account.balance = bonds
        .values()
        .try_fold(0u64, |sum, amount| sum.checked_add(*amount))
        .ok_or_else(|| anyhow::anyhow!("total genesis validator bond overflows u64"))?;
    state.insert(account);
    for (id, amount) in bonds {
        let mut value = [0u8; 32];
        value[..8].copy_from_slice(&amount.to_le_bytes());
        state.set_storage(&escrow, validator_bond_slot(&id), value);
    }
    Ok(())
}

/// On-chain Bootstrap cold-start parameters.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BootstrapParams {
    /// Master switch. When false, `OP_BOOTSTRAP_*` refuse closed.
    #[serde(default)]
    pub enabled: bool,
    /// Maximum core-tier seats (non-student).
    #[serde(default = "default_bootstrap_core_cap")]
    pub core_seat_cap: u32,
    /// Maximum student-tier seats.
    #[serde(default = "default_bootstrap_student_cap")]
    pub student_seat_cap: u32,
    /// Default student term length in epochs when admit omits / uses 0.
    #[serde(default = "default_bootstrap_student_term")]
    pub student_term_epochs: u64,
    /// Student voting-power cap as basis points of total stake (e.g. 2500 = 25%).
    /// Soft policy signal for operators; consensus remains stake-weighted.
    #[serde(default = "default_bootstrap_student_vp_cap_bps")]
    pub student_voting_power_cap_bps: u16,
}

fn default_bootstrap_core_cap() -> u32 {
    21
}
fn default_bootstrap_student_cap() -> u32 {
    32
}
fn default_bootstrap_student_term() -> u64 {
    90
}
fn default_bootstrap_student_vp_cap_bps() -> u16 {
    2500
}

impl Default for BootstrapParams {
    fn default() -> Self {
        Self {
            enabled: false,
            core_seat_cap: default_bootstrap_core_cap(),
            student_seat_cap: default_bootstrap_student_cap(),
            student_term_epochs: default_bootstrap_student_term(),
            student_voting_power_cap_bps: default_bootstrap_student_vp_cap_bps(),
        }
    }
}

/// A canonical oAsset to register at genesis, plus the external assets that map
/// into it (the OmniLiquid "many wrappers → one canonical asset" model).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GenesisCanonicalAsset {
    /// Canonical symbol, e.g. "oETH", "oUSDT".
    pub symbol: String,
    /// Canonical decimals.
    pub decimals: u8,
    /// Risk tier (`Tier1` | `Tier2` | `Tier3` | `Experimental`).
    #[serde(default = "default_genesis_risk_tier")]
    pub risk_tier: ace_defi::RiskTier,
    /// External representations that map into this canonical asset.
    #[serde(default)]
    pub mappings: Vec<GenesisExternalMapping>,
}

/// One external-asset → canonical mapping for a genesis canonical asset.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GenesisExternalMapping {
    /// Source chain: `ethereum` | `solana` | `bitcoin` | `tron` | `bsc`.
    pub chain: String,
    /// Asset kind: `native` | `erc20` | `bep20` | `spl` | `trc20`.
    pub kind: String,
    /// Contract / mint address as hex (optional `0x`). Empty for `native`.
    /// 20 bytes for erc20/bep20/trc20, 32 bytes for spl.
    #[serde(default)]
    pub address: String,
    /// Decimals of the external asset on its source chain.
    pub external_decimals: u8,
}

fn default_genesis_risk_tier() -> ace_defi::RiskTier {
    ace_defi::RiskTier::Tier2
}

/// An account in genesis state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GenesisAccount {
    /// Native account id: Bech32m address, or 32-byte `id_com` hex.
    pub id_com: String,
    /// Initial balance.
    pub balance: u64,
    /// Explicit verification key hex (32-byte Ed25519 or 1312-byte ML-DSA-44).
    ///
    /// Production deployments should set this explicitly instead of relying on
    /// the backward-compatible devnet derivation.
    #[serde(default, alias = "auth_key")]
    pub auth_pubkey: Option<String>,
    /// Additional auth keys (other algorithms) installed at genesis.
    ///
    /// Used by load-test accounts so Classic (Ed25519) and PQC (ML-DSA-44) both
    /// work from block 0 without an on-chain AddAuthKey prepare step.
    #[serde(default)]
    pub auth_keys: Vec<String>,
}

/// A validator in the genesis validator set.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GenesisValidator {
    /// Native account id: Bech32m address, or 32-byte `id_com` hex.
    pub id_com: String,
    /// Stake weight for leader election and vote weighting.
    pub stake: u64,
    /// Ed25519 signing public key (hex, 32 bytes). If empty, derived from id_com in dev mode.
    #[serde(default)]
    pub signing_pubkey: String,
    /// Static capability flags used by the minimal execution-committee path.
    #[serde(default)]
    pub capabilities: ValidatorCapabilities,
    /// Bootstrap seat tier: `core` | `student` | `open`. Absent = core/legacy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bootstrap_tier: Option<String>,
    /// Bootstrap term end epoch (student seats). Absent = no term limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bootstrap_term_end_epoch: Option<u64>,
    /// Period-0 ML-KEM-768 key and registration signature; required with `mev_ace_encrypted`.
    /// Absent keeps pre-existing genesis files hashing identically.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kem_key: Option<GenesisKemKey>,
}

/// An affiliate assigned to an operator at genesis.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GenesisAffiliate {
    /// Affiliate native account (Bech32m or id_com hex).
    pub id_com: String,
    /// Operator native account (Bech32m or id_com hex).
    pub operator_id_com: String,
    /// Registration timestamp in Unix ms. If 0, uses genesis_time_ms.
    #[serde(default)]
    pub registered_at_ms: u64,
}

impl Default for GenesisConfig {
    fn default() -> Self {
        // Default: single validator with 1B native units (1 ACE if decimals=9)
        let default_id = "01".repeat(32);
        Self {
            protocol_version: MIN_PROTOCOL_VERSION,
            accounts: vec![GenesisAccount {
                id_com: default_id.clone(),
                balance: 1_000_000_000,
                auth_pubkey: None,
                auth_keys: vec![],
            }],
            validators: vec![GenesisValidator {
                id_com: default_id,
                stake: 100,
                signing_pubkey: String::new(),
                capabilities: ValidatorCapabilities::default(),
                bootstrap_tier: None,
                bootstrap_term_end_epoch: None,
                kem_key: None,
            }],
            validator_bond: 1,
            genesis_time_ms: 0,
            chain_id: DEFAULT_CHAIN_ID,
            native_token: Some(NativeTokenMeta::default()),
            affiliates: vec![],
            founder_id_com: String::new(),
            validator_admission_policy: default_validator_admission_policy(),
            ace_defi_approved_relayers: vec![],
            canonical_assets: vec![],
            external_chains: vec![],
            phase_b_destination_profiles: vec![],
            oasset_market_quote: None,
            token_verification_authority: None,
            bitcoin_light_client: None,
            bitcoin_vault: None,
            bitcoin_bridge_controls: None,
            private_note_controls: None,
            private_note_admit_native_ace: None,
            private_note_v9_activation_slot: None,
            tvm_tron_namespace: None,
            hfi_claim_relay: None,
            hfi_claim_salt: None,
            hfi_identifier_issuer_pubkey: None,
            enabled_vm_surfaces: None,
            liquid_markets_enabled: None,
            bootstrap: None,
            mev_ace_encrypted: None,
        }
    }
}

pub fn default_validator_admission_policy() -> String {
    "devnet-derived".to_string()
}

/// Parse a genesis native account field (Bech32m address or id_com hex).
pub fn parse_account_id_field(raw: &str, chain_id: u32) -> anyhow::Result<AccountId> {
    let id = parse_account_id_str(raw, network_for_chain_id(chain_id))
        .map_err(|e| anyhow::anyhow!("{e}: '{raw}'"))?;
    Ok(AccountId(id))
}

/// Parse optional founder identity from genesis config.
///
/// This is an ace-gf `native_identity` Poseidon id_com (account id), **not** an
/// Ed25519 pubkey and not the BTC bridge/system signer domain seed.
pub fn parse_founder_id_com(config: &GenesisConfig) -> anyhow::Result<Option<AccountId>> {
    if config.founder_id_com.trim().is_empty() {
        return Ok(None);
    }
    Ok(Some(parse_account_id_field(
        &config.founder_id_com,
        config.chain_id,
    )?))
}

/// Native ACE issued at genesis that counts against `MAX_SUPPLY` together with the epoch rewards.
/// The rule is the same on every
/// network, so the testnet follows the mainnet rule.
pub fn genesis_capped_supply(config: &GenesisConfig) -> u128 {
    config.accounts.iter().map(|ga| u128::from(ga.balance)).sum()
}

/// Ensure a configured founder is a real, explicitly keyed genesis account.
///
/// Even on `devnet`, the founder row must not fall back to
/// `derive_devnet_auth_pubkey` — governance must match an unlockable wallet
/// (Portal ace-gf mnemonic → ML-DSA-44 auth).
pub fn validate_founder_in_genesis(config: &GenesisConfig) -> anyhow::Result<()> {
    let Some(founder) = parse_founder_id_com(config)? else {
        return Ok(());
    };
    let founder_hex = hex::encode(founder.0);
    let Some(ga) = config.accounts.iter().find(|a| {
        parse_account_id_field(&a.id_com, config.chain_id)
            .ok()
            .is_some_and(|id| id == founder)
    }) else {
        anyhow::bail!(
            "founder_id_com '{founder_hex}' must appear in genesis accounts \
             (governance identity cannot be implicit)"
        );
    };
    let Some(raw) = ga.auth_pubkey.as_deref() else {
        anyhow::bail!(
            "founder account '{founder_hex}' requires an explicit auth_pubkey \
             (devnet id_com derivation is not allowed for the founder)"
        );
    };
    let _ = parse_auth_pubkey(raw, &ga.id_com)?;
    if ga.balance == 0 {
        tracing::warn!(
            founder = %founder_hex,
            "genesis founder account has zero balance; governance txs may fail fee payment"
        );
    }
    Ok(())
}

/// Parse optional HFI claim relay id_com from genesis.
pub fn parse_hfi_claim_relay(config: &GenesisConfig) -> anyhow::Result<Option<AccountId>> {
    let Some(raw) = config.hfi_claim_relay.as_deref() else {
        return Ok(None);
    };
    let raw = raw.trim();
    if raw.is_empty() {
        return Ok(None);
    }
    Ok(Some(parse_account_id_field(raw, config.chain_id)?))
}

/// Parse optional HFI claim salt from genesis (trimmed non-empty string).
pub fn parse_hfi_claim_salt(config: &GenesisConfig) -> Option<String> {
    config
        .hfi_claim_salt
        .as_ref()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Parse optional HFI identifier-issuer Ed25519 pubkey from genesis.
pub fn parse_hfi_identifier_issuer(config: &GenesisConfig) -> anyhow::Result<Option<[u8; 32]>> {
    let Some(raw) = config.hfi_identifier_issuer_pubkey.as_deref() else {
        return Ok(None);
    };
    let raw = raw.trim();
    if raw.is_empty() {
        return Ok(None);
    }
    let bytes = hex::decode(raw.trim_start_matches("0x"))
        .map_err(|e| anyhow::anyhow!("invalid hfi_identifier_issuer_pubkey hex '{raw}': {e}"))?;
    if bytes.len() != 32 {
        anyhow::bail!(
            "hfi_identifier_issuer_pubkey must be 32 bytes, got {}",
            bytes.len()
        );
    }
    let mut pk = [0u8; 32];
    pk.copy_from_slice(&bytes);
    reject_dev_identifier_issuer(&pk)?;
    Ok(Some(pk))
}

/// Parse optional genesis VM-surface allowlist.
///
/// Returns `None` when the field is absent or empty (all registered surfaces
/// stay enabled). Non-empty lists must include `native` and use known surface
/// names only.
pub fn parse_enabled_vm_surfaces(
    config: &GenesisConfig,
) -> anyhow::Result<Option<std::collections::HashSet<ace_n_vm::VmId>>> {
    let Some(names) = config.enabled_vm_surfaces.as_ref() else {
        return Ok(None);
    };
    if names.is_empty() {
        return Ok(None);
    }
    let mut set = std::collections::HashSet::new();
    for name in names {
        let vm = ace_n_vm::VmId::from_surface_name(name)
            .map_err(|e| anyhow::anyhow!("enabled_vm_surfaces: {e}"))?;
        set.insert(vm);
    }
    if !set.contains(&ace_n_vm::VmId::AceNative) {
        anyhow::bail!(
            "enabled_vm_surfaces must include 'native' when set (system opcodes, \
             HFI Pay, private notes, and validator exit require the native surface)"
        );
    }
    Ok(Some(set))
}

/// Refuse the well-known devnet issuer key outside `devnet` builds.
///
/// `DEV_IDENTIFIER_ISSUER_SEED` is a public constant in `ace-hfi-pay`, so a
/// genesis that pins its public key makes the `0x0B` OTP attestation forgeable
/// by anyone: they can bind any email to their own xid and take every payment
/// parked for that address. Present-but-dev is worse than absent, because
/// absent fails closed.
fn reject_dev_identifier_issuer(pk: &[u8; 32]) -> anyhow::Result<()> {
    if *pk != ace_hfi_pay::onchain::dev_identifier_issuer_pubkey() {
        return Ok(());
    }
    #[cfg(feature = "devnet")]
    {
        tracing::warn!(
            "genesis hfi_identifier_issuer_pubkey is the well-known devnet key; \
             0x0B attestations are forgeable. devnet only."
        );
        Ok(())
    }
    #[cfg(not(feature = "devnet"))]
    {
        anyhow::bail!(
            "genesis hfi_identifier_issuer_pubkey is the well-known devnet key \
             (public seed DEV_IDENTIFIER_ISSUER_SEED). Anyone could forge the \
             0x0B OTP attestation and steal parked email payments. Generate a \
             real Ed25519 keypair, put its public key in genesis, and keep the \
             seed in ACE_OTP_ISSUER_PRIVATE_KEY_HEX on the RPC node only."
        )
    }
}

/// Initialize genesis state from configuration.
///
/// Returns the sharded state, block store, genesis hash, and resolved genesis time.
pub fn initialize_genesis(
    config: &GenesisConfig,
) -> anyhow::Result<(ShardedState, InMemoryBlockStore, [u8; 32], u64)> {
    let state = genesis_state_tree(config)?;
    let genesis_hash = state.compute_root();
    // The registrations sign the genesis hash; the keys live in governance, not in the state root.
    if let Some(params) = config.mev_ace_encrypted.as_ref() {
        validate_genesis_kem_keys(config, params, &genesis_hash)?;
    }
    let state = ShardedState::from_state_tree(state);
    let block_store = InMemoryBlockStore::new();

    let genesis_time_ms = if config.genesis_time_ms == 0 {
        #[cfg(feature = "devnet")]
        {
            tracing::warn!(
                "genesis_time_ms is 0; using current system time. Set explicitly for production deployments."
            );
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("system time before Unix epoch")
                .as_millis() as u64
        }
        #[cfg(not(feature = "devnet"))]
        {
            anyhow::bail!(
                "genesis_time_ms must be set explicitly in non-devnet builds for deterministic chain identity"
            );
        }
    } else {
        config.genesis_time_ms
    };

    Ok((state, block_store, genesis_hash, genesis_time_ms))
}

/// The genesis hash (genesis state root) that the period-0 key registrations sign.
/// The keys are not part of the state, so a genesis file can be built
/// first and its validators' registrations added afterwards without changing this value.
pub fn genesis_state_root(config: &GenesisConfig) -> anyhow::Result<[u8; 32]> {
    Ok(genesis_state_tree(config)?.compute_root())
}

/// The genesis state tree, before the key-registration check of [`initialize_genesis`].
fn genesis_state_tree(config: &GenesisConfig) -> anyhow::Result<StateTree> {
    if config.accounts.is_empty() {
        anyhow::bail!("genesis config must have at least one account");
    }
    validate_founder_in_genesis(config)?;
    // Validate surface names early so a bad genesis fails before state init.
    let _ = parse_enabled_vm_surfaces(config)?;

    let founder_id = parse_founder_id_com(config)?;
    let mut state = StateTree::new();

    for ga in &config.accounts {
        let account_id = parse_account_id_field(&ga.id_com, config.chain_id)?;
        let id = account_id.0;
        let is_founder = founder_id.as_ref().is_some_and(|f| f.0 == id);

        let auth_pubkey = match &ga.auth_pubkey {
            Some(raw) => parse_auth_pubkey(raw, &ga.id_com)?,
            None if is_founder => {
                anyhow::bail!(
                    "founder account '{}' requires an explicit auth_pubkey \
                     (devnet id_com derivation is not allowed for the founder)",
                    ga.id_com
                );
            }
            None => {
                #[cfg(not(feature = "devnet"))]
                anyhow::bail!(
                    "genesis account '{}' requires an explicit auth_pubkey in non-devnet builds",
                    ga.id_com
                );
                #[cfg(feature = "devnet")]
                {
                    tracing::warn!(
                        "DEVNET: deriving auth_pubkey for '{}' from id_com — NOT SAFE FOR PRODUCTION",
                        ga.id_com
                    );
                    derive_devnet_auth_pubkey(&id)
                }
            }
        };
        let mut account = Account::with_auth(account_id, ga.balance, auth_pubkey);
        for (i, raw) in ga.auth_keys.iter().enumerate() {
            let secondary = parse_auth_pubkey(raw, &ga.id_com).map_err(|e| {
                anyhow::anyhow!("genesis account '{}' auth_keys[{}]: {}", ga.id_com, i, e)
            })?;
            account.add_auth_key(secondary).map_err(|e| {
                anyhow::anyhow!("genesis account '{}' auth_keys[{}]: {}", ga.id_com, i, e)
            })?;
        }
        state.insert(account);
    }

    if let Some(params) = config.mev_ace_encrypted.as_ref() {
        validate_mev_ace_encrypted(params)?;
    }
    validate_unique_genesis_validators(config)?;
    lock_genesis_validator_bonds(&mut state, config, config.validator_bond)?;

    // Deposit signatures are bound to this network's chain id; a bridge without one rejects every deposit.
    ace_defi::set_bridge_chain_id(&mut state, u64::from(config.chain_id));

    for relayer in &config.ace_defi_approved_relayers {
        let bytes = hex::decode(relayer.trim()).map_err(|e| {
            anyhow::anyhow!(
                "invalid ace_defi_approved_relayers pubkey '{}': {}",
                relayer,
                e
            )
        })?;
        if bytes.len() != 32 {
            anyhow::bail!(
                "ace_defi_approved_relayers pubkey must be 32 bytes, got {} for '{}'",
                bytes.len(),
                relayer
            );
        }
        let mut pubkey = [0u8; 32];
        pubkey.copy_from_slice(&bytes);
        ace_defi::approve_relayer_in_state(&mut state, pubkey);
    }

    for chain in &config.external_chains {
        ace_defi::ChainRegistry::register(&mut state, chain, 0)
            .map_err(|e| anyhow::anyhow!("genesis external chain '{}': {e}", chain.name))?;
    }
    for profile in &config.phase_b_destination_profiles {
        ace_defi::DestinationRegistry::register(&mut state, profile)
            .map_err(|e| anyhow::anyhow!("genesis destination profile '{}': {e}", profile.chain_name))?;
    }
    let canonical_assets = canonical_assets_for_seed(config);
    seed_canonical_assets(&mut state, &canonical_assets)?;
    // Faucet-enabled operator builds (shared testnet validators with `faucet`,
    // or full local `devnet`) need a signable bridge authority so
    // `ace_faucetToken` and peg-in claim tooling can mint oAssets. Public
    // full-node images omit `faucet` and keep the unsignable zero key.
    #[cfg(any(feature = "devnet", feature = "faucet"))]
    install_devnet_bridge_authority_auth(&mut state);
    if config.liquid_markets_enabled == Some(false) && config.oasset_market_quote.is_some() {
        anyhow::bail!("oasset_market_quote requires liquid_markets_enabled");
    }
    seed_oasset_markets(
        &mut state,
        &canonical_assets,
        config.oasset_market_quote.as_deref(),
    )?;

    if let Some(bitcoin_config) = config.bitcoin_light_client.clone() {
        ace_defi::bitcoin::BitcoinLightClient::initialize(&mut state, bitcoin_config).map_err(
            |error| anyhow::anyhow!("failed to initialize Bitcoin light client: {error}"),
        )?;
    }
    if let Some(vault) = config.bitcoin_vault.as_ref() {
        ace_defi::bitcoin::set_active_vault(&mut state, vault)
            .map_err(|error| anyhow::anyhow!("failed to initialize Bitcoin vault: {error}"))?;
    }
    if config.bitcoin_bridge_controls.is_some() && config.bitcoin_light_client.is_none() {
        anyhow::bail!("bitcoin_bridge_controls requires bitcoin_light_client");
    }
    if config.bitcoin_light_client.is_some() {
        ace_defi::bitcoin::set_bridge_controls(
            &mut state,
            config
                .bitcoin_bridge_controls
                .as_ref()
                .unwrap_or(&Default::default()),
        )?;
    }

    if config.tvm_tron_namespace == Some(true) {
        ace_n_vm::tvm::enable_tron_namespace_at_genesis(&mut state);
    }
    if let Some(slot) = config.private_note_v9_activation_slot {
        ace_engine::private_note::set_v9_activation_slot(&mut state, slot)?;
    }
    if let Some(controls) = config.private_note_controls.as_ref() {
        ace_engine::private_note::ensure_private_note_controls_openable(
            &state,
            controls,
            Some((&ace_runtime::types::attestation::Domain::new(config.chain_id, 0), 0)),
        )
        .map_err(|error| anyhow::anyhow!("invalid genesis private_note_controls: {error}"))?;
        ace_engine::private_note::set_private_note_controls(&mut state, controls);
        if controls.enabled && config.private_note_admit_native_ace.unwrap_or(true) {
            ace_engine::private_note::admit_private_asset(
                &mut state,
                ace_runtime::types::private_note::PrivateAssetId::NATIVE_ACE,
                true,
            )
            .map_err(|error| {
                anyhow::anyhow!("failed to admit native ACE to private pool: {error}")
            })?;
        }
    }

    if let Some(auth) = config.token_verification_authority.as_deref() {
        let authority = parse_account_id_field(auth, config.chain_id)?;
        ace_n_vm::token_runtime::set_verification_authority(&mut state, &authority.0);
    }
    Ok(state)
}

/// Assets written at genesis. Local `devnet` builds seed the default oETH/oBTC/…
/// set when genesis JSON leaves `canonical_assets` empty so email-pay of BTC
/// has a real `(id_com, mint)` ledger. Non-devnet (and the empty-list hash
/// guard) keep a blank registry.
fn canonical_assets_for_seed(config: &GenesisConfig) -> Vec<GenesisCanonicalAsset> {
    if !config.canonical_assets.is_empty() {
        return config.canonical_assets.clone();
    }
    #[cfg(feature = "devnet")]
    {
        tracing::info!(
            "devnet genesis: seeding default canonical oAssets (oBTC, oETH, oSOL, oUSDT, oUSDC)"
        );
        default_canonical_assets()
    }
    #[cfg(not(feature = "devnet"))]
    {
        Vec::new()
    }
}

/// Register the genesis canonical oAssets and their external mappings into
/// `state`. Reserves are initialized to zero by the registry; no backed balance
/// is ever created here.
fn seed_canonical_assets(
    state: &mut StateTree,
    assets: &[GenesisCanonicalAsset],
) -> anyhow::Result<()> {
    use ace_defi::CanonicalAssetRegistry;

    for ca in assets {
        let canonical = CanonicalAssetRegistry::register_canonical_asset(
            state,
            &ca.symbol,
            ca.decimals,
            ca.risk_tier,
        )
        .map_err(|e| anyhow::anyhow!("genesis canonical asset '{}': {e}", ca.symbol))?;

        for m in &ca.mappings {
            let external = parse_external_asset(state, m)
                .map_err(|e| anyhow::anyhow!("genesis mapping for '{}': {e}", ca.symbol))?;
            CanonicalAssetRegistry::map_external_asset(
                state,
                external,
                canonical.id,
                m.external_decimals,
                risk_config_for_tier(ca.risk_tier),
            )
            .map_err(|e| {
                anyhow::anyhow!(
                    "genesis mapping {}:{} -> '{}': {e}",
                    m.chain,
                    m.kind,
                    ca.symbol
                )
            })?;
        }
    }
    Ok(())
}

/// Faucet/devnet only: the bridge authority is the mint authority of genesis
/// oAssets. `ace_faucetToken` submits a real SVM `MintToOwner` that must verify
/// against this account's auth key (`ACE-DEVNET-AUTH-SIGN`) **and pay native
/// ACE fees**. Production genesis keeps the unsignable zero key and a zero
/// balance so nobody can mint from RPC.
#[cfg(any(feature = "devnet", feature = "faucet"))]
fn install_devnet_bridge_authority_auth(state: &mut StateTree) {
    let bridge = ace_defi::bridge_authority_id();
    // 1e6 ACE — covers many MintToOwner faucet drips (20_000 base fee each).
    const BRIDGE_FEE_FLOAT: u64 = 1_000_000 * 1_000_000_000;
    let pubkey = derive_devnet_auth_pubkey(bridge.as_bytes());
    if let Some(account) = state.get_mut(&bridge) {
        if account.auth_pubkey.is_zero() {
            account.auth_pubkey = pubkey;
        }
        if account.balance < BRIDGE_FEE_FLOAT {
            account.balance = BRIDGE_FEE_FLOAT;
        }
    } else {
        let mut account = Account::new(bridge);
        account.auth_pubkey = pubkey;
        account.balance = BRIDGE_FEE_FLOAT;
        state.insert(account);
    }
}

/// Create an empty CLOB market for every canonical asset quoted in
/// `quote_symbol`, so trading pairs exist from block 0. No-op when the quote is
/// unset.
fn seed_oasset_markets(
    state: &mut StateTree,
    assets: &[GenesisCanonicalAsset],
    quote_symbol: Option<&str>,
) -> anyhow::Result<()> {
    use ace_defi::{canonical_asset_id, oasset_mint_id};

    let quote_symbol = match quote_symbol {
        Some(s) => s,
        None => return Ok(()),
    };
    let quote = assets
        .iter()
        .find(|a| a.symbol == quote_symbol)
        .ok_or_else(|| {
            anyhow::anyhow!("oasset_market_quote '{quote_symbol}' is not in canonical_assets")
        })?;
    let quote_id = canonical_asset_id(&quote.symbol, quote.decimals)
        .map_err(|e| anyhow::anyhow!("quote '{quote_symbol}': {e}"))?;
    let quote_mint = oasset_mint_id(&quote_id);

    for base in assets {
        if base.symbol == quote_symbol {
            continue;
        }
        let base_id = canonical_asset_id(&base.symbol, base.decimals)
            .map_err(|e| anyhow::anyhow!("base '{}': {e}", base.symbol))?;
        let base_mint = oasset_mint_id(&base_id);
        let market = ace_liquid::types::Market::new(base_mint, quote_mint);
        ace_liquid::state::put_market(state, &market)
            .map_err(|e| anyhow::anyhow!("genesis market {}/{}: {e}", base.symbol, quote.symbol))?;
    }
    Ok(())
}

/// Parse a [`GenesisExternalMapping`] into an [`ace_defi::ExternalAsset`].
fn parse_external_asset(
    state: &StateTree,
    m: &GenesisExternalMapping,
) -> anyhow::Result<ace_defi::ExternalAsset> {
    use ace_defi::{ExternalAsset, ExternalChain};

    // A chain registered at genesis is written with the kinds its own record defines.
    if let Some(record) = ace_defi::ChainRegistry::get_by_name(state, &m.chain)
        .map_err(|e| anyhow::anyhow!("chain registry: {e}"))?
        .filter(|record| !record.builtin)
    {
        let chain = ExternalChain::from_id(record.id);
        let kind = m.kind.to_lowercase();
        if kind == "native" {
            return Ok(ExternalAsset::Native(chain));
        }
        let spec = record
            .asset_kinds
            .iter()
            .find(|spec| spec.label == kind)
            .ok_or_else(|| anyhow::anyhow!("chain '{}' has no asset kind '{kind}'", record.name))?;
        let raw = m.address.trim().strip_prefix("0x").unwrap_or(m.address.trim());
        let id = hex::decode(raw).map_err(|e| anyhow::anyhow!("invalid address hex '{}': {e}", m.address))?;
        anyhow::ensure!(id.len() == spec.id_len as usize, "address must be {} bytes, got {}", spec.id_len, id.len());
        return Ok(ExternalAsset::Registered { chain: record.id, kind: spec.kind, id });
    }

    let chain = match m.chain.to_lowercase().as_str() {
        "ethereum" | "eth" => ExternalChain::Ethereum,
        "solana" | "sol" => ExternalChain::Solana,
        "bitcoin" | "btc" => ExternalChain::Bitcoin,
        "tron" | "trx" => ExternalChain::Tron,
        "bsc" | "bnb" => ExternalChain::Bsc,
        "base" => ExternalChain::Base,
        "aptos" | "apt" => ExternalChain::Aptos,
        other => anyhow::bail!("unknown chain '{other}'"),
    };

    let hex_bytes = |n: usize| -> anyhow::Result<Vec<u8>> {
        let raw = m
            .address
            .trim()
            .strip_prefix("0x")
            .unwrap_or(m.address.trim());
        let bytes = hex::decode(raw)
            .map_err(|e| anyhow::anyhow!("invalid address hex '{}': {e}", m.address))?;
        if bytes.len() != n {
            anyhow::bail!("address must be {n} bytes, got {}", bytes.len());
        }
        Ok(bytes)
    };

    let asset = match m.kind.to_lowercase().as_str() {
        "native" => ExternalAsset::Native(chain),
        "erc20" => {
            let b = hex_bytes(20)?;
            ExternalAsset::Erc20(b.try_into().unwrap())
        }
        "bep20" => {
            let b = hex_bytes(20)?;
            ExternalAsset::Bep20(b.try_into().unwrap())
        }
        "trc20" => {
            let b = hex_bytes(20)?;
            ExternalAsset::Trc20(b.try_into().unwrap())
        }
        "spl" => {
            let b = hex_bytes(32)?;
            ExternalAsset::SplToken(b.try_into().unwrap())
        }
        "aptos_fa" => {
            let b = hex_bytes(32)?;
            ExternalAsset::AptosFa(b.try_into().unwrap())
        }
        other => anyhow::bail!("unknown asset kind '{other}'"),
    };
    Ok(asset)
}

/// Map a risk tier to a conservative [`ace_defi::RiskConfig`] for genesis
/// external-asset mappings.
fn risk_config_for_tier(tier: ace_defi::RiskTier) -> ace_defi::RiskConfig {
    use ace_defi::{RiskConfig, RiskTier};
    match tier {
        RiskTier::Tier1 => RiskConfig::tier1_stablecoin(),
        RiskTier::Tier2 => RiskConfig {
            deposit_paused: false,
            withdraw_paused: false,
            max_single_deposit: u64::MAX,
            max_single_withdrawal: u64::MAX,
            daily_deposit_limit: u64::MAX,
            daily_withdrawal_limit: u64::MAX,
            finality_blocks: 128,
            required_relayer_quorum: 1,
        },
        RiskTier::Tier3 | RiskTier::Experimental => RiskConfig {
            deposit_paused: false,
            withdraw_paused: false,
            max_single_deposit: u64::MAX,
            max_single_withdrawal: u64::MAX,
            daily_deposit_limit: u64::MAX,
            daily_withdrawal_limit: u64::MAX,
            finality_blocks: 256,
            required_relayer_quorum: 1,
        },
    }
}

/// A recommended baseline set of canonical oAssets covering the major assets of
/// the external chains the bridge supports (Ethereum, Solana, Bitcoin, Tron,
/// BSC). Native coins map 1:1; stablecoins demonstrate the multi-wrapper →
/// single canonical model. SPL/TRC-20 mappings are intentionally left to be
/// supplied via genesis JSON (their addresses are chain-specific and best kept
/// as deployment data, not hard-coded).
pub fn default_canonical_assets() -> Vec<GenesisCanonicalAsset> {
    use ace_defi::RiskTier;

    // `dec` is the ACE-side precision; `external_dec` is the source chain's.
    // 18-decimal coins settle at 9 decimals on ACE so `u64` balances hold
    // any realistic supply (vaults refund sub-gwei dust at deposit time).
    let native =
        |symbol: &str, dec: u8, external_dec: u8, chain: &str, tier| GenesisCanonicalAsset {
            symbol: symbol.to_string(),
            decimals: dec,
            risk_tier: tier,
            mappings: vec![GenesisExternalMapping {
                chain: chain.to_string(),
                kind: "native".to_string(),
                address: String::new(),
                external_decimals: external_dec,
            }],
        };

    vec![
        // Ethereum + Base native ETH → same oETH mint.
        GenesisCanonicalAsset {
            symbol: "oETH".to_string(),
            decimals: 9,
            risk_tier: RiskTier::Tier2,
            mappings: vec![
                GenesisExternalMapping {
                    chain: "ethereum".to_string(),
                    kind: "native".to_string(),
                    address: String::new(),
                    external_decimals: 18,
                },
                GenesisExternalMapping {
                    chain: "base".to_string(),
                    kind: "native".to_string(),
                    address: String::new(),
                    external_decimals: 18,
                },
            ],
        },
        native("oBTC", 8, 8, "bitcoin", RiskTier::Tier2),
        native("oSOL", 9, 9, "solana", RiskTier::Tier2),
        native("oTRX", 6, 6, "tron", RiskTier::Tier3),
        native("oBNB", 9, 18, "bsc", RiskTier::Tier3),
        // WBTC (ERC-20) — wrapped BTC on Ethereum.
        GenesisCanonicalAsset {
            symbol: "oWBTC".to_string(),
            decimals: 8,
            risk_tier: RiskTier::Tier2,
            mappings: vec![GenesisExternalMapping {
                chain: "ethereum".to_string(),
                kind: "erc20".to_string(),
                address: "0x2260FAC5E5542a773Aa44fBCfeDf7C193bc2C599".to_string(),
                external_decimals: 8,
            }],
        },
        // oUSDT — one canonical stablecoin fed by multiple chains' USDT.
        GenesisCanonicalAsset {
            symbol: "oUSDT".to_string(),
            decimals: 6,
            risk_tier: RiskTier::Tier1,
            mappings: vec![
                GenesisExternalMapping {
                    chain: "ethereum".to_string(),
                    kind: "erc20".to_string(),
                    address: "0xdAC17F958D2ee523a2206206994597C13D831ec7".to_string(),
                    external_decimals: 6,
                },
                GenesisExternalMapping {
                    chain: "bsc".to_string(),
                    kind: "bep20".to_string(),
                    address: "0x55d398326f99059fF775485246999027B3197955".to_string(),
                    external_decimals: 18,
                },
            ],
        },
        // oUSDC — same model.
        GenesisCanonicalAsset {
            symbol: "oUSDC".to_string(),
            decimals: 6,
            risk_tier: RiskTier::Tier1,
            mappings: vec![
                GenesisExternalMapping {
                    chain: "ethereum".to_string(),
                    kind: "erc20".to_string(),
                    address: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48".to_string(),
                    external_decimals: 6,
                },
                GenesisExternalMapping {
                    chain: "bsc".to_string(),
                    kind: "bep20".to_string(),
                    address: "0x8AC76a51cc950d9822D68b83fE1Ad97B32Cd580d".to_string(),
                    external_decimals: 18,
                },
            ],
        },
    ]
}

/// Derive a deterministic devnet attestation signing seed from an id_com.
///
/// seed = SHA-256("ACE-DEVNET-AUTH-SIGN" || id_com).
///
/// **NOT for production** — in production, private attestation keys stay
/// inside the wallet session and remain local to the signer.
pub fn derive_devnet_auth_signing_seed(id_com: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"ACE-DEVNET-AUTH-SIGN");
    hasher.update(id_com);
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&hasher.finalize());
    seed
}

/// Derive the corresponding devnet attestation public key from an id_com.
/// Uses ML-DSA-44 by default for post-quantum security.
pub fn derive_devnet_auth_pubkey(id_com: &[u8; 32]) -> TaggedPubkey {
    let seed = derive_devnet_auth_signing_seed(id_com);
    ace_runtime::crypto::attestation::auth_public_key_from_ml_dsa_44_seed(&seed)
}

/// Hash the resolved genesis configuration so persisted state can detect
/// incompatible restarts before entering the sync loop.
pub fn genesis_config_hash(config: &GenesisConfig) -> anyhow::Result<[u8; 32]> {
    let encoded = serde_json::to_vec(config)
        .map_err(|e| anyhow::anyhow!("failed to serialize genesis config: {e}"))?;
    let mut hasher = Sha256::new();
    hasher.update(b"ACE-GENESIS-CONFIG");
    hasher.update(&encoded);
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&hasher.finalize());
    Ok(hash)
}

fn parse_auth_pubkey(raw: &str, id_com: &str) -> anyhow::Result<TaggedPubkey> {
    let bytes = hex::decode(raw)
        .map_err(|e| anyhow::anyhow!("invalid genesis auth_pubkey hex for '{}': {}", id_com, e))?;
    match bytes.len() {
        32 => {
            let mut auth_pubkey = [0u8; 32];
            auth_pubkey.copy_from_slice(&bytes);
            if auth_pubkey == [0u8; 32] {
                anyhow::bail!("genesis auth_pubkey for '{}' must be non-zero", id_com);
            }
            Ok(TaggedPubkey::ed25519(auth_pubkey))
        }
        1312 => {
            if bytes.iter().all(|&b| b == 0) {
                anyhow::bail!("genesis auth_pubkey for '{}' must be non-zero", id_com);
            }
            Ok(TaggedPubkey::ml_dsa_44(bytes))
        }
        other => {
            anyhow::bail!(
                "genesis auth_pubkey has unsupported length {} for '{}' (expected 32 for Ed25519 or 1312 for ML-DSA-44)",
                other,
                id_com
            );
        }
    }
}

/// Derive a deterministic devnet relayer signing seed from the genesis hash.
pub fn derive_devnet_relayer_seed(genesis_hash: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"ACE-DEVNET-RELAYER");
    hasher.update(genesis_hash);
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&hasher.finalize());
    seed
}

/// Deterministic Ed25519 seed for the public testnet relayer (`RELAYER_PRIVATE_KEY`).
pub fn derive_testnet_relayer_seed(chain_id: u64) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"ACE-TESTNET-RELAYER-v1");
    hasher.update(chain_id.to_le_bytes());
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&hasher.finalize());
    seed
}

/// Derive a deterministic devnet ed25519 signing keypair seed from an id_com.
///
/// seed = SHA-256("ACE-DEVNET-SIGN" || id_com).
/// The seed is used to derive a deterministic ed25519 keypair.
pub fn derive_devnet_signing_seed(id_com: &[u8; 32]) -> [u8; 32] {
    ace_engine::admission::derive_devnet_signing_seed(id_com)
}

/// Encrypted-lane genesis fixtures shared by the genesis and governance tests.
#[cfg(test)]
pub(crate) mod encrypted_test_support {
    use super::*;
    use ace_runtime::crypto::sig_algo::LocalSigningKey;
    use ace_runtime::crypto::SignatureAlgorithm;

    /// The checked-in mainnet template's group, which the generator test pins to the generator's values.
    pub(crate) fn template_params() -> MevAceEncryptedParams {
        let template: serde_json::Value = serde_json::from_str(include_str!(
            "../../networks/mainnet/templates/genesis.fail-closed.example.json"
        ))
        .unwrap();
        serde_json::from_value(template["mev_ace_encrypted"].clone()).unwrap()
    }

    /// Validator `i`'s ML-DSA-44 consensus key.
    pub(crate) fn signing_key(i: u8) -> LocalSigningKey {
        LocalSigningKey::from_seed(&[0x40 + i; 32], SignatureAlgorithm::MlDsa44).unwrap()
    }

    /// Validator `i`'s ML-KEM key for `period`, derived by ACE-GF from its identity root, and
    /// `signer`'s signature over the registration message.
    pub(crate) fn signed_kem_key(
        i: u8,
        signer: u8,
        genesis_hash: &[u8; 32],
        chain_id: u32,
        period: u64,
    ) -> ([u8; ace_te::EK_LEN], Vec<u8>) {
        let (ek, _) = ace_te::derive_member_keypair(&[0x80 + i; 32], genesis_hash, chain_id, period);
        let message = ace_te::kem_register_signing_message(genesis_hash, chain_id, period, &[i; 32], &ek);
        (ek, signing_key(signer).sign(&message).bytes)
    }

    /// A valid encrypted-lane genesis with validators `1..=n` (id `[i; 32]`, an account that
    /// carries the bond, an ML-DSA-44 key and a signed period-0 ML-KEM key); validator 1 is
    /// the founder. Returns the config and its genesis hash.
    pub(crate) fn encrypted_genesis(n: u8) -> (GenesisConfig, [u8; 32]) {
        encrypted_genesis_with_bond(n, 1)
    }

    /// [`encrypted_genesis`] with `validator_bond` = `bond`, which changes the genesis hash.
    pub(crate) fn encrypted_genesis_with_bond(n: u8, bond: u64) -> (GenesisConfig, [u8; 32]) {
        let mut config = GenesisConfig {
            genesis_time_ms: 1_000,
            founder_id_com: hex::encode([1u8; 32]),
            validator_admission_policy: "founder-provided".into(),
            validator_bond: bond,
            mev_ace_encrypted: Some(template_params()),
            ..GenesisConfig::default()
        };
        config.accounts = (1..=n)
            .map(|i| GenesisAccount {
                id_com: hex::encode([i; 32]),
                balance: 1_000_000_000,
                auth_pubkey: Some("11".repeat(32)),
                auth_keys: vec![],
            })
            .collect();
        config.validators = (1..=n)
            .map(|i| GenesisValidator {
                id_com: hex::encode([i; 32]),
                stake: 100,
                signing_pubkey: hex::encode(signing_key(i).public_key().bytes),
                capabilities: ValidatorCapabilities::default(),
                bootstrap_tier: None,
                bootstrap_term_end_epoch: None,
                kem_key: None,
            })
            .collect();
        let genesis_hash = genesis_state_root(&config).unwrap();
        let chain_id = config.chain_id;
        for (i, gv) in (1..=n).zip(config.validators.iter_mut()) {
            let (ek, signature) = signed_kem_key(i, i, &genesis_hash, chain_id, 0);
            gv.kem_key = Some(GenesisKemKey {
                ek: hex::encode(ek),
                signature: hex::encode(signature),
            });
        }
        (config, genesis_hash)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn genesis_seeds_default_canonical_assets_with_zero_reserves() {
        use ace_defi::{canonical_asset_id, CanonicalAssetRegistry, ExternalAsset, ExternalChain};

        let mut config = GenesisConfig::default();
        config.accounts[0].auth_pubkey = Some("11".repeat(32));
        config.genesis_time_ms = 1_000;
        config.canonical_assets = default_canonical_assets();
        config.oasset_market_quote = Some("oUSDT".to_string());

        let (state, _, _, _) = initialize_genesis(&config).unwrap();
        let shard = state.default_shard();

        // Empty oETH/oUSDT market exists from genesis.
        {
            use ace_defi::{canonical_asset_id, oasset_mint_id};
            use ace_liquid::types::{derive_market_id, Market};
            let base = oasset_mint_id(&canonical_asset_id("oETH", 9).unwrap());
            let quote = oasset_mint_id(&canonical_asset_id("oUSDT", 6).unwrap());
            let market_id = derive_market_id(&base, &quote);
            let market: Market = ace_liquid::state::get_market(shard, &market_id)
                .unwrap()
                .expect("oETH/oUSDT market must exist");
            assert!(market.active);
            assert_eq!(market.base_mint, base);
            assert_eq!(market.quote_mint, quote);
        }

        // Canonical oAssets exist with their declared decimals.
        for (sym, dec) in [("oETH", 9u8), ("oBTC", 8), ("oUSDT", 6), ("oUSDC", 6)] {
            let id = canonical_asset_id(sym, dec).unwrap();
            let asset = CanonicalAssetRegistry::get_canonical_asset(shard, &id)
                .unwrap()
                .unwrap_or_else(|| panic!("{sym} must be registered"));
            assert_eq!(asset.decimals, dec);
            assert!(asset.active);
        }

        // Multi-chain stablecoin mappings both resolve to the same canonical id.
        let usdt = canonical_asset_id("oUSDT", 6).unwrap();
        let eth_usdt = ExternalAsset::Native(ExternalChain::Ethereum); // sanity: native distinct
        let _ = eth_usdt;
        for ext in [
            ExternalAsset::Erc20(
                hex::decode("dAC17F958D2ee523a2206206994597C13D831ec7")
                    .unwrap()
                    .try_into()
                    .unwrap(),
            ),
            ExternalAsset::Bep20(
                hex::decode("55d398326f99059fF775485246999027B3197955")
                    .unwrap()
                    .try_into()
                    .unwrap(),
            ),
        ] {
            let mapping = CanonicalAssetRegistry::get_mapping(shard, &ext)
                .unwrap()
                .expect("USDT mapping must exist");
            assert_eq!(mapping.canonical_asset, usdt);
            assert!(mapping.mint_enabled);
        }
    }

    #[test]
    fn empty_canonical_assets_do_not_change_genesis_hash() {
        // Backward-compat guard: a config without canonical_assets must hash
        // identically to one with an explicitly-empty list.
        let mut a = GenesisConfig::default();
        a.accounts[0].auth_pubkey = Some("11".repeat(32));
        a.genesis_time_ms = 1_000;
        let mut b = a.clone();
        b.canonical_assets = vec![];

        assert_eq!(
            genesis_config_hash(&a).unwrap(),
            genesis_config_hash(&b).unwrap()
        );
        // And the serialized form must not contain the new key when empty.
        let json = serde_json::to_string(&a).unwrap();
        assert!(!json.contains("canonical_assets"));
    }

    #[cfg(feature = "devnet")]
    #[test]
    fn empty_canonical_assets_seed_defaults_on_devnet() {
        use ace_defi::{canonical_asset_id, CanonicalAssetRegistry};

        let mut config = GenesisConfig::default();
        config.accounts[0].auth_pubkey = Some("11".repeat(32));
        config.genesis_time_ms = 1_000;
        config.canonical_assets = vec![];

        let (state, _, _, _) = initialize_genesis(&config).unwrap();
        let shard = state.default_shard();
        let id = canonical_asset_id("oBTC", 8).unwrap();
        let asset = CanonicalAssetRegistry::get_canonical_asset(shard, &id)
            .unwrap()
            .expect("devnet empty genesis JSON must still register oBTC");
        assert_eq!(asset.decimals, 8);
        assert!(asset.active);
        assert!(ace_n_vm::token_runtime::get_mint_meta(shard, asset.mint.as_bytes()).is_some());
    }

    #[test]
    fn testnet_relayer_seed_is_stable() {
        assert_eq!(
            hex::encode(derive_testnet_relayer_seed(122766)),
            "8dd59725c64b851011ec0752842393ae2564bcec1e9c115fa374291c28b86aad"
        );
    }

    #[test]
    fn genesis_registers_ace_defi_approved_relayers() {
        let relayer_pubkey = [0xB7; 32];
        let mut config = GenesisConfig::default();
        config.accounts[0].auth_pubkey = Some("11".repeat(32));
        config.genesis_time_ms = 1_000;
        config.ace_defi_approved_relayers = vec![hex::encode(relayer_pubkey)];

        let (state, _, _, _) = initialize_genesis(&config).unwrap();
        assert!(ace_defi::is_relayer_approved_in_state(
            state.default_shard(),
            &relayer_pubkey
        ));
    }

    #[test]
    fn genesis_initializes_configured_bitcoin_network() {
        let mut config = GenesisConfig::default();
        config.accounts[0].auth_pubkey = Some("11".repeat(32));
        config.genesis_time_ms = 1_000;
        config.bitcoin_light_client = Some(ace_defi::bitcoin::BitcoinLightClientConfig {
            checkpoint: None,
            network: ace_defi::bitcoin::BitcoinNetwork::Regtest,
            confirmation_depth: 6,
            max_reorg_depth: 12,
        });

        let (state, _, _, _) = initialize_genesis(&config).unwrap();
        let tip = ace_defi::bitcoin::BitcoinLightClient::tip(state.default_shard())
            .unwrap()
            .expect("Bitcoin light client tip");
        assert_eq!(tip.height, 0);
        assert_eq!(
            ace_defi::bitcoin::BitcoinLightClient::config(state.default_shard()).unwrap(),
            config.bitcoin_light_client
        );
    }

    #[test]
    fn genesis_rejects_malformed_ace_defi_relayer_pubkey() {
        let mut config = GenesisConfig::default();
        config.accounts[0].auth_pubkey = Some("11".repeat(32));
        config.genesis_time_ms = 1_000;
        config.ace_defi_approved_relayers = vec!["abcd".to_string()];

        match initialize_genesis(&config) {
            Ok(_) => panic!("short relayer key must fail"),
            Err(err) => assert!(err.to_string().contains("ace_defi_approved_relayers")),
        }
    }

    #[test]
    fn tvm_tron_namespace_is_committed_only_when_enabled() {
        let mut config = GenesisConfig::default();
        config.genesis_time_ms = 1_000;
        config.accounts[0].auth_pubkey = Some("11".repeat(32));
        assert!(!serde_json::to_string(&config).unwrap().contains("tvm_tron_namespace"));
        let (legacy, _, old_root, _) = initialize_genesis(&config).unwrap();
        assert!(!ace_n_vm::tvm::tron_namespace_enabled(legacy.default_shard()));
        config.tvm_tron_namespace = Some(true);
        let (enabled, _, new_root, _) = initialize_genesis(&config).unwrap();
        assert!(ace_n_vm::tvm::tron_namespace_enabled(enabled.default_shard()));
        assert_ne!(new_root, old_root);
    }

    #[test]
    fn private_note_v9_genesis_preserves_legacy_state_and_commits_the_fork_point() {
        let mut config = GenesisConfig::default();
        config.genesis_time_ms = 1_000;
        config.accounts[0].auth_pubkey = Some("11".repeat(32));
        assert!(!serde_json::to_string(&config).unwrap().contains("private_note_v9_activation_slot"));
        let (legacy, _, _, _) = initialize_genesis(&config).unwrap();
        let old = ace_runtime::types::private_note::PRIVATE_NOTE_ZKACE_STARK_CIRCUIT_ID;
        let new = ace_runtime::types::private_note::PRIVATE_NOTE_V9_CIRCUIT_ID;
        let circuit = ace_engine::private_note::private_note_circuit_at;
        assert_eq!(circuit(legacy.default_shard(), u64::MAX), old);
        let old_hash = genesis_config_hash(&config).unwrap();
        config.private_note_v9_activation_slot = Some(0);
        let (enabled, _, _, _) = initialize_genesis(&config).unwrap();
        assert_ne!(genesis_config_hash(&config).unwrap(), old_hash);
        assert_eq!(circuit(enabled.default_shard(), 0), new);
        config.private_note_controls = Some(ace_engine::private_note::PrivateNoteControls {
            enabled: true,
            shield_paused: false,
            transfer_paused: false,
            unshield_paused: false,
            ..Default::default()
        });
        // Opening the pool at genesis needs PNS10 in force, on the testnet too (2026-11-20 rules from genesis).
        assert!(initialize_genesis(&config).is_err());
    }

    #[test]
    fn liquid_markets_enabled_absent_keeps_hash_and_false_forbids_seeded_markets() {
        let mut absent = GenesisConfig::default();
        absent.accounts[0].auth_pubkey = Some("11".repeat(32));
        absent.genesis_time_ms = 1_000;
        let json = serde_json::to_string(&absent).unwrap();
        assert!(!json.contains("liquid_markets_enabled"));
        let reparsed: GenesisConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(
            genesis_config_hash(&absent).unwrap(),
            genesis_config_hash(&reparsed).unwrap()
        );

        let mut disabled = absent.clone();
        disabled.liquid_markets_enabled = Some(false);
        assert!(serde_json::to_string(&disabled)
            .unwrap()
            .contains("\"liquid_markets_enabled\":false"));
        disabled.canonical_assets = default_canonical_assets();
        initialize_genesis(&disabled).expect("disabled Liquid without seeded markets");
        disabled.oasset_market_quote = Some("oUSDT".to_string());
        match initialize_genesis(&disabled) {
            Ok(_) => panic!("seeded markets must fail when Liquid is disabled"),
            Err(err) => assert!(err.to_string().contains("liquid_markets_enabled")),
        }
    }

    #[test]
    fn founder_missing_from_accounts_fails_initialize() {
        let mut config = GenesisConfig::default();
        config.accounts[0].auth_pubkey = Some("11".repeat(32));
        config.genesis_time_ms = 1_000;
        config.founder_id_com = "aa".repeat(32);

        match initialize_genesis(&config) {
            Ok(_) => panic!("missing founder account must fail"),
            Err(err) => assert!(err.to_string().contains("must appear in genesis accounts")),
        }
    }

    use super::encrypted_test_support::{
        encrypted_genesis, encrypted_genesis_with_bond, signed_kem_key, template_params,
    };

    #[test]
    fn mev_ace_encrypted_template_parameters_validate() {
        let params = template_params();
        validate_mev_ace_encrypted(&params).unwrap();
        assert_eq!(params.kem_period_blocks, 216_000);
        assert_eq!(params.max_committee_size, 64);
        assert_eq!(params.max_encrypted_bytes_per_block, 4 * 1024 * 1024);
        assert_eq!(params.reencap_budget_per_block, 8192);
        assert_eq!(params.max_pending_envelopes_per_payer, 16);
        assert_eq!(params.max_encrypted_mempool_bytes, 256 * 1024 * 1024);
        assert!(params
            .size_buckets
            .iter()
            .map(|b| b.bytes)
            .eq(ace_te::SIZE_BUCKETS.iter().map(|b| *b as u64)));
        // Each bound passes at its edge; the rejection test covers one step beyond.
        let mut edge = params.clone();
        edge.max_encrypted_bytes_per_block = ace_runtime::config::MAX_BLOCK_BYTES as u64;
        edge.max_encrypted_mempool_bytes = edge.max_encrypted_bytes_per_block;
        edge.reencap_budget_per_block = u64::from(edge.max_committee_size);
        validate_mev_ace_encrypted(&edge).unwrap();
        edge.max_encrypted_bytes_per_block = (128 * 1024 + 64 * ace_te::ENTRY_LEN) as u64;
        edge.max_committee_size = 1;
        edge.reencap_budget_per_block = 1;
        edge.max_pending_envelopes_per_payer = 1;
        edge.kem_period_blocks = 1;
        edge.encrypted_byte_fee = 1;
        for bucket in &mut edge.size_buckets {
            bucket.gas_limit = 1;
        }
        validate_mev_ace_encrypted(&edge).unwrap();
        for bucket in &mut edge.size_buckets {
            bucket.gas_limit = ace_n_vm::evm::engine::DEFAULT_GAS_LIMIT;
        }
        validate_mev_ace_encrypted(&edge).unwrap();
    }

    /// For every committee size up to `ace_te::MAX_COMMITTEE_SIZE` a
    /// block carries at most `MAX_COMMITTEE_SIZE` timeout votes, and the worst-case compact
    /// proposal of the mainnet template, which counts them, fits in one consensus message.
    #[test]
    fn worst_case_compact_proposal_counts_the_timeout_certificates() {
        for n in 4..=ace_te::MAX_COMMITTEE_SIZE {
            let certificates = crate::governance::max_round_timeouts(n);
            assert!(certificates >= 1 && certificates * n <= ace_te::MAX_COMMITTEE_SIZE, "n = {n}");
        }
        let params = encrypted_test_support::template_params();
        assert_eq!(params.max_committee_size as usize, ace_te::MAX_COMMITTEE_SIZE);
        let worst = worst_case_compact_proposal_bytes(&params);
        let votes = (ace_te::MAX_COMMITTEE_SIZE * (32 + 4 + 8 + 2420)) as u64;
        assert!(worst > votes, "{worst}");
        assert!(worst < ace_p2p::MAX_CONSENSUS_MSG_BYTES as u64, "{worst}");
        validate_mev_ace_encrypted(&params).unwrap();
    }

    #[test]
    fn mev_ace_encrypted_rejects_parameters_outside_section_8() {
        type Edit = fn(&mut MevAceEncryptedParams);
        let cases: [(&str, Edit); 18] = [
            ("kem_period_blocks", |p| p.kem_period_blocks = 0),
            ("max_committee_size", |p| p.max_committee_size = 0),
            ("max_committee_size", |p| p.max_committee_size = 65),
            ("max_encrypted_bytes_per_block", |p| p.max_encrypted_bytes_per_block = 0),
            ("max_encrypted_bytes_per_block", |p| {
                p.max_encrypted_bytes_per_block = ace_runtime::config::MAX_BLOCK_BYTES as u64 + 1
            }),
            ("reencap_budget_per_block", |p| {
                p.reencap_budget_per_block = u64::from(p.max_committee_size) - 1
            }),
            ("max_pending_envelopes_per_payer", |p| p.max_pending_envelopes_per_payer = 0),
            ("max_encrypted_mempool_bytes", |p| {
                p.max_encrypted_mempool_bytes = p.max_encrypted_bytes_per_block - 1
            }),
            ("size_buckets", |p| {
                p.size_buckets.pop();
            }),
            ("size_buckets", |p| p.size_buckets.swap(0, 1)),
            ("size_buckets", |p| p.size_buckets[0].bytes = 256),
            ("size_buckets", |p| {
                p.size_buckets.push(EncryptedSizeBucket { bytes: 512 * 1024, gas_limit: 1 })
            }),
            // The largest bucket plus 64 entries no longer fits in a block.
            ("size_buckets", |p| {
                p.max_encrypted_bytes_per_block = (128 * 1024 + 64 * ace_te::ENTRY_LEN) as u64 - 1
            }),
            ("encrypted_byte_fee", |p| p.encrypted_byte_fee = 0),
            // Each bucket's gas limit is in (0, DEFAULT_GAS_LIMIT].
            ("gas_limit", |p| p.size_buckets[0].gas_limit = 0),
            ("gas_limit", |p| {
                p.size_buckets[4].gas_limit = ace_n_vm::evm::engine::DEFAULT_GAS_LIMIT + 1
            }),
            // 32 MiB of envelopes and 16384 re-encapsulations allow a
            // resolution of about 1.1 MiB, beyond one consensus message.
            ("worst-case compact proposal", |p| {
                p.max_encrypted_bytes_per_block = ace_runtime::config::MAX_BLOCK_BYTES as u64;
                p.reencap_budget_per_block = 16_384;
            }),
            // With 9,000,000 bytes of envelopes the resolution alone fits, but with
            // this block's encrypted_hashes the compact proposal does not.
            ("worst-case compact proposal", |p| p.max_encrypted_bytes_per_block = 9_000_000),
        ];
        for (field, edit) in cases {
            let mut params = template_params();
            edit(&mut params);
            let err = validate_mev_ace_encrypted(&params).expect_err(field).to_string();
            assert!(err.contains(field), "{field}: {err}");
        }
        // The same check runs when genesis is initialized.
        let (mut config, _) = encrypted_genesis(1);
        config.mev_ace_encrypted.as_mut().unwrap().kem_period_blocks = 0;
        let err = initialize_genesis(&config).err().expect("kem_period_blocks 0").to_string();
        assert!(err.contains("kem_period_blocks"), "{err}");
    }

    /// Every genesis validator has stake `APPROVED_VALIDATOR_STAKE`, an
    /// ML-DSA-44 key and a period-0 key whose registration checks pass.
    #[test]
    fn mev_ace_encrypted_genesis_validators_need_ml_dsa_44_full_stake_and_a_signed_period_0_key() {
        let (config, genesis_hash) = encrypted_genesis(3);
        let (_, _, root, _) = initialize_genesis(&config).unwrap();
        // The keys are not in the state, so the hash they sign is the genesis hash.
        assert_eq!(root, genesis_hash);
        let chain_id = config.chain_id;

        type Edit = Box<dyn Fn(&mut GenesisConfig)>;
        let resign = |period: u64, chain_id: u32, hash: [u8; 32], signer: u8| -> Edit {
            Box::new(move |c: &mut GenesisConfig| {
                let (ek, signature) = signed_kem_key(2, signer, &hash, chain_id, period);
                c.validators[1].kem_key = Some(GenesisKemKey {
                    ek: hex::encode(ek),
                    signature: hex::encode(signature),
                });
            })
        };
        let cases: Vec<(&str, Edit)> = vec![
            ("ML-DSA-44 signing_pubkey", Box::new(|c| c.validators[1].signing_pubkey = "22".repeat(32))),
            ("ML-DSA-44 signing_pubkey", Box::new(|c| c.validators[1].signing_pubkey.clear())),
            ("APPROVED_VALIDATOR_STAKE", Box::new(|c| c.validators[1].stake = 99)),
            ("APPROVED_VALIDATOR_STAKE", Box::new(|c| c.validators[1].stake = 101)),
            ("needs a period-0 kem_key", Box::new(|c| c.validators[1].kem_key = None)),
            ("1184 bytes", Box::new(|c| c.validators[1].kem_key.as_mut().unwrap().ek.truncate(10))),
            ("FIPS 203", Box::new(|c| {
                let ek = &mut c.validators[1].kem_key.as_mut().unwrap().ek;
                ek.replace_range(0..4, "ff0f");
            })),
            ("not hex", Box::new(|c| c.validators[1].kem_key.as_mut().unwrap().signature = "zz".into())),
            ("does not verify", Box::new(|c| c.validators[1].kem_key.as_mut().unwrap().signature.truncate(100))),
            // Replays: another chain, another genesis (reset), another period, another signer.
            ("does not verify", resign(0, chain_id + 1, genesis_hash, 2)),
            ("does not verify", resign(0, chain_id, [0x5A; 32], 2)),
            ("does not verify", resign(1, chain_id, genesis_hash, 2)),
            ("does not verify", resign(0, chain_id, genesis_hash, 3)),
            ("exceed max_committee_size", Box::new(|c| {
                c.mev_ace_encrypted.as_mut().unwrap().max_committee_size = 2
            })),
        ];
        for (expected, edit) in cases {
            let mut config = config.clone();
            edit(&mut config);
            let err = initialize_genesis(&config).err().expect(expected).to_string();
            assert!(err.contains(expected), "{expected}: {err}");
        }
    }

    #[test]
    fn genesis_locks_each_genesis_validator_bond_with_or_without_the_encrypted_lane() {
        let bond = 300_000_000;
        let (config, _) = encrypted_genesis_with_bond(1, bond);
        let (state, _, root, _) = initialize_genesis(&config).unwrap();
        let shard = state.default_shard();
        let validator = parse_account_id_field(&config.validators[0].id_com, config.chain_id).unwrap();
        let escrow = validator_bond_account_id();
        assert_eq!(shard.get(&validator).unwrap().balance, 1_000_000_000 - bond);
        assert_eq!(shard.get(&escrow).unwrap().balance, bond);
        let slot = shard.get_storage(&escrow, &validator_bond_slot(&validator));
        assert_eq!(u64::from_le_bytes(slot[..8].try_into().unwrap()), bond);
        assert!(slot[8..].iter().all(|b| *b == 0));

        // A chain without the encrypted lane locks the same bond.
        let mut without = config.clone();
        without.mev_ace_encrypted = None;
        for validator in &mut without.validators {
            validator.kem_key = None;
        }
        let (plain, _, plain_root, _) = initialize_genesis(&without).unwrap();
        assert_eq!(plain_root, root);
        let plain = plain.default_shard();
        assert_eq!(plain.get(&validator).unwrap().balance, 1_000_000_000 - bond);
        assert_eq!(plain.get(&escrow).unwrap().balance, bond);
        let json = serde_json::to_string(&without).unwrap();
        assert!(!json.contains("mev_ace_encrypted") && !json.contains("kem_key"));
    }

    #[test]
    fn genesis_fails_when_a_validator_cannot_post_its_bond() {
        let (mut config, _) = encrypted_genesis(1);
        config.validator_bond = 1_000_000_001;
        let err = initialize_genesis(&config).err().expect("balance below bond").to_string();
        assert!(err.contains("below validator_bond"), "{err}");

        let (mut config, _) = encrypted_genesis(1);
        config.validators[0].id_com = "02".repeat(32);
        let err = initialize_genesis(&config).err().expect("validator without account").to_string();
        assert!(err.contains("needs a genesis account"), "{err}");

        let (mut config, _) = encrypted_genesis(1);
        config.validators.clear();
        let err = initialize_genesis(&config).err().expect("implicit validators").to_string();
        assert!(err.contains("explicit genesis validator list"), "{err}");

        // The bond is required and positive on every chain, with or without the encrypted lane.
        for lane in [true, false] {
            let (mut config, _) = encrypted_genesis(1);
            if !lane {
                config.mev_ace_encrypted = None;
                config.validators[0].kem_key = None;
            }
            config.validator_bond = 0;
            let err = initialize_genesis(&config).err().expect("zero bond").to_string();
            assert!(err.contains("validator_bond must be positive"), "{err}");
        }
        let mut json = serde_json::to_value(GenesisConfig::default()).unwrap();
        json.as_object_mut().unwrap().remove("validator_bond");
        let err = serde_json::from_value::<GenesisConfig>(json).expect_err("missing bond");
        assert!(err.to_string().contains("validator_bond"), "{err}");
    }

    #[test]
    fn founder_without_explicit_auth_pubkey_fails_even_on_devnet() {
        let mut config = GenesisConfig::default();
        config.accounts[0].auth_pubkey = None;
        config.genesis_time_ms = 1_000;
        config.founder_id_com = config.accounts[0].id_com.clone();

        match initialize_genesis(&config) {
            Ok(_) => panic!("founder needs explicit auth"),
            Err(err) => assert!(err.to_string().contains("explicit auth_pubkey")),
        }
    }

    /// Two genesis validators may not share an `id_com` or a `signing_pubkey`,
    /// whatever text encoding each one uses.
    #[test]
    fn genesis_rejects_duplicate_validator_id_com_and_signing_pubkey() {
        let mut config = GenesisConfig::default();
        config.accounts[0].auth_pubkey = Some("11".repeat(32));
        config.genesis_time_ms = 1_000;
        config.validator_bond = 1;
        config.accounts.push(GenesisAccount {
            id_com: "02".repeat(32),
            balance: 1_000,
            auth_pubkey: Some("22".repeat(32)),
            auth_keys: vec![],
        });
        let mut second = config.validators[0].clone();
        second.id_com = "02".repeat(32);
        config.validators[0].signing_pubkey = "aa".repeat(32);
        second.signing_pubkey = "aa".repeat(32);
        config.validators.push(second);
        let err = genesis_state_root(&config).expect_err("shared signing_pubkey");
        assert!(err.to_string().contains("duplicate genesis validator signing_pubkey"), "{err}");

        config.validators[1].signing_pubkey = "AA".repeat(32);
        let err = genesis_state_root(&config).expect_err("same key, other case");
        assert!(err.to_string().contains("duplicate genesis validator signing_pubkey"), "{err}");

        config.validators[1].signing_pubkey = "bb".repeat(32);
        genesis_state_root(&config).expect("distinct validators");

        config.validators[1].id_com = config.validators[0].id_com.clone();
        let err = genesis_state_root(&config).expect_err("shared id_com");
        assert!(err.to_string().contains("duplicate genesis validator id_com"), "{err}");
    }

    #[test]
    fn founder_with_explicit_auth_pubkey_initializes() {
        let mut config = GenesisConfig::default();
        config.accounts[0].auth_pubkey = Some("11".repeat(32));
        config.genesis_time_ms = 1_000;
        config.founder_id_com = config.accounts[0].id_com.clone();

        let (state, _, _, _) = initialize_genesis(&config).expect("founder ok");
        let founder = parse_founder_id_com(&config).unwrap().unwrap();
        assert!(state.get(&founder).is_some());
    }
}
