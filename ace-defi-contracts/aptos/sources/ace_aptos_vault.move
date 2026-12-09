/// AceAptosVault: Aptos L2 portal for ACE, a port of `AceEvmVault.sol` and `ace-sol-vault`.
///
/// Lock a fungible asset, then ACE mints on seeing the pooled deposit; withdrawals burn on ACE and are
/// released here against an attested ACE header. Same lifecycle and the same byte encodings as the Solana
/// vault, so ACE's Phase B accumulator produces one leaf layout for both ("32-byte word" destinations):
///
///   1. `deposit` locks funds as Pending with a hatch timer.
///   2. Anyone may `pool` before the hatch expires. ACE mints only after it sees the `PooledEvent`.
///   3. Once ACE commits a deposits tree that includes the deposit, anyone may `mark_minted` with an
///      inclusion proof, which closes `unbond`.
///   4. Withdrawals burn on ACE; once `commit` has stored an attested withdrawals root, anyone may
///      `release` with a Merkle inclusion proof against that root.
///   5. If the operator never pools, the depositor `reclaim`s after `hatch_delay`.
///   6. If the operator pools but ACE never mints, the depositor `unbond`s after `unbond_delay` against an
///      attested exclusion proof.
///   7. If no `commit` lands for `escape_delay`, the vault freezes: no new deposits or commits, while
///      `release` keeps paying from the last root.
///
/// There is no owner withdrawal of user funds. Governance only enables tokens, rotates the attesting
/// committee behind a timelock, and hands over the governor role.
///
/// Differences from the Solana vault: attestations are verified in Move (`ed25519::signature_verify_strict`)
/// from signatures passed as arguments, so no precompile instruction is involved; transactions are large
/// enough that deposit proofs are passed in full (160 siblings) rather than compressed; the asset is an
/// Aptos fungible asset and its 32-byte word is the metadata object address.
module ace_vault::ace_aptos_vault {
    use std::bcs;
    use std::option::{Self, Option};
    use std::signer;
    use std::vector;
    use std::hash::sha2_256;
    use aptos_std::aptos_hash::keccak256;
    use aptos_std::ed25519;
    use aptos_std::table::{Self, Table};
    use aptos_framework::account;
    use aptos_framework::chain_id;
    use aptos_framework::event::{Self, EventHandle};
    use aptos_framework::fungible_asset::Metadata;
    use aptos_framework::object::{Self, ExtendRef, Object};
    use aptos_framework::primary_fungible_store;
    use aptos_framework::timestamp;

    // ───────────────────────── constants ─────────────────────────

    const STATEMENT_DOMAIN: vector<u8> = b"ACE-APT-L2-COMMIT-V1";
    const ATTESTATION_DOMAIN: vector<u8> = b"ACE-PHASE-B-ATTESTATION-V2";
    const DESTINATION_TAG: vector<u8> = b"ACE-PHASE-B-DESTINATION-V1";
    const VAULT_ID_DOMAIN: vector<u8> = b"ACE-PHASE-B-VAULT-ID-V1";
    const DEPOSIT_ID_DOMAIN: vector<u8> = b"ACE_DEFI_DEPOSIT_APT_V1";
    const DEPOSIT_TREE_DEPTH: u64 = 160;
    const WITHDRAWAL_TREE_DEPTH: u64 = 20;
    const MAX_VALIDATORS: u64 = 16;
    const ACE_HEADER_SIZE: u64 = 292;
    const ACE_TIMESTAMP_OFFSET: u64 = 212;

    const STATUS_PENDING: u8 = 0;
    const STATUS_POOLED: u8 = 1;
    const STATUS_RECLAIMED: u8 = 2;
    const STATUS_UNBONDED: u8 = 3;

    // ───────────────────────── errors ─────────────────────────

    const E_NOT_PUBLISHER: u64 = 1;
    const E_ALREADY_INITIALIZED: u64 = 2;
    const E_BAD_CONFIG: u64 = 3;
    const E_NOT_GOVERNOR: u64 = 4;
    const E_BAD_SCALE: u64 = 5;
    const E_TOKEN_NOT_ENABLED: u64 = 6;
    const E_TOKEN_ALREADY_ENABLED: u64 = 7;
    const E_NOT_SCALE_MULTIPLE: u64 = 8;
    const E_ZERO_AMOUNT: u64 = 9;
    const E_BAD_IDS: u64 = 10;
    const E_BAD_DEPOSIT_ID: u64 = 11;
    const E_DEPOSIT_EXISTS: u64 = 12;
    const E_ESCAPED: u64 = 13;
    const E_UNKNOWN_DEPOSIT: u64 = 14;
    const E_NOT_PENDING: u64 = 15;
    const E_NOT_POOLED: u64 = 16;
    const E_HATCH_OPEN: u64 = 17;
    const E_NOT_DEPOSITOR: u64 = 18;
    const E_ALREADY_MINTED: u64 = 19;
    const E_NO_COMMIT: u64 = 20;
    const E_BAD_PROOF: u64 = 21;
    const E_UNBOND_TOO_EARLY: u64 = 22;
    const E_BAD_EPOCH: u64 = 23;
    const E_ZERO_ROOT: u64 = 24;
    const E_STALE_COMMIT: u64 = 25;
    const E_BAD_QUORUM: u64 = 26;
    const E_UNKNOWN_VALIDATOR: u64 = 27;
    const E_DUPLICATE_SIGNER: u64 = 28;
    const E_ALREADY_RELEASED: u64 = 29;
    const E_NO_PENDING_UPDATE: u64 = 30;
    const E_TIMELOCK_PENDING: u64 = 31;
    const E_BAD_LENGTH: u64 = 32;
    const E_MINT_WINDOW_OPEN: u64 = 33;

    // ───────────────────────── state ─────────────────────────

    struct Validator has copy, drop, store {
        /// 32-byte ACE validator id (`id_com`).
        ace_id: vector<u8>,
        /// 32-byte Ed25519 public key that signs this validator's attestations.
        attestor: vector<u8>,
        stake: u64,
    }

    struct PendingUpdate has copy, drop, store {
        epoch: u64,
        quorum_bps: u64,
        eta: u64,
        validators: vector<Validator>,
    }

    struct Lock has copy, drop, store {
        depositor: address,
        token: address,
        amount: u64,
        intent_id: vector<u8>,
        ace_recipient: vector<u8>,
        refund_after: u64,
        pooled_at: u64,
        nonce: u64,
        status: u8,
        minted: bool,
    }

    struct Vault has key {
        /// Lets the module sign for the custody object that holds every locked asset.
        custody: ExtendRef,
        governor: address,
        ace_chain_id: u64,
        /// Hash of the ACE genesis block, bound into every statement.
        ace_genesis_hash: vector<u8>,
        destination_domain: vector<u8>,
        rotation_delay: u64,
        hatch_delay: u64,
        unbond_delay: u64,
        escape_delay: u64,
        deployed_at: u64,
        epoch: u64,
        quorum_bps: u64,
        total_stake: u64,
        validators: vector<Validator>,
        deposit_nonce: u64,
        last_commit_at: u64,
        last_commit_epoch: u64,
        last_commit_height: u64,
        last_block_hash: vector<u8>,
        last_state_root: vector<u8>,
        last_withdrawals_root: vector<u8>,
        last_deposits_root: vector<u8>,
        pending: Option<PendingUpdate>,
        /// Fungible-asset metadata address -> external base units per ACE base unit.
        token_scale: Table<address, u64>,
        locks: Table<vector<u8>, Lock>,
        released: Table<vector<u8>, bool>,
        deposit_events: EventHandle<DepositEvent>,
        pooled_events: EventHandle<PooledEvent>,
        reclaimed_events: EventHandle<ReclaimedEvent>,
        unbonded_events: EventHandle<UnbondedEvent>,
        minted_events: EventHandle<MintedEvent>,
        committed_events: EventHandle<CommittedEvent>,
        released_events: EventHandle<ReleasedEvent>,
    }

    // ───────────────────────── events ─────────────────────────
    // Legacy event handles, not module events: the relayer reads them through the node's REST events API.

    struct DepositEvent has drop, store {
        deposit_id: vector<u8>,
        intent_id: vector<u8>,
        user: address,
        token: address,
        amount: u64,
        ace_recipient: vector<u8>,
        timestamp: u64,
        nonce: u64,
    }

    struct PooledEvent has drop, store {
        deposit_id: vector<u8>,
        intent_id: vector<u8>,
        user: address,
        token: address,
        amount: u64,
        ace_recipient: vector<u8>,
        timestamp: u64,
        nonce: u64,
    }

    struct ReclaimedEvent has drop, store { deposit_id: vector<u8>, user: address, amount: u64 }
    struct UnbondedEvent has drop, store { deposit_id: vector<u8>, user: address, amount: u64 }
    struct MintedEvent has drop, store { deposit_id: vector<u8> }

    struct CommittedEvent has drop, store {
        epoch: u64,
        ace_height: u64,
        withdrawals_root: vector<u8>,
        deposits_root: vector<u8>,
    }

    struct ReleasedEvent has drop, store {
        withdrawal_id: vector<u8>,
        token: address,
        recipient: address,
        amount: u64,
        epoch: u64,
        ace_height: u64,
        withdrawals_root: vector<u8>,
    }

    // ───────────────────────── initialize and governance ─────────────────────────

    /// Create the vault. Only the account the module is published at can do this, once.
    public entry fun initialize(
        publisher: &signer,
        ace_chain_id: u64,
        ace_genesis_hash: vector<u8>,
        destination: vector<u8>,
        rotation_delay: u64,
        hatch_delay: u64,
        unbond_delay: u64,
        escape_delay: u64,
        epoch: u64,
        quorum_bps: u64,
        ace_ids: vector<vector<u8>>,
        attestors: vector<vector<u8>>,
        stakes: vector<u64>,
    ) {
        assert!(signer::address_of(publisher) == @ace_vault, E_NOT_PUBLISHER);
        assert!(!exists<Vault>(@ace_vault), E_ALREADY_INITIALIZED);
        assert!(vector::length(&destination) > 0, E_BAD_CONFIG);
        assert!(vector::length(&ace_genesis_hash) == 32, E_BAD_CONFIG);
        assert!(rotation_delay > 0 && hatch_delay > 0 && unbond_delay > 0 && escape_delay > 0, E_BAD_CONFIG);
        let validators = build_validators(ace_ids, attestors, stakes);
        validate_committee(&validators, quorum_bps);

        let constructor = object::create_object(@ace_vault);
        let custody = object::generate_extend_ref(&constructor);
        let domain_input = DESTINATION_TAG;
        vector::append(&mut domain_input, destination);

        let vault = Vault {
            custody,
            governor: @ace_vault,
            ace_chain_id,
            ace_genesis_hash,
            destination_domain: keccak256(domain_input),
            rotation_delay,
            hatch_delay,
            unbond_delay,
            escape_delay,
            deployed_at: timestamp::now_seconds(),
            epoch,
            quorum_bps,
            total_stake: total_stake_of(&validators),
            validators,
            deposit_nonce: 0,
            last_commit_at: 0,
            last_commit_epoch: 0,
            last_commit_height: 0,
            last_block_hash: zero32(),
            last_state_root: zero32(),
            last_withdrawals_root: zero32(),
            last_deposits_root: zero32(),
            pending: option::none(),
            token_scale: table::new(),
            locks: table::new(),
            released: table::new(),
            deposit_events: account::new_event_handle<DepositEvent>(publisher),
            pooled_events: account::new_event_handle<PooledEvent>(publisher),
            reclaimed_events: account::new_event_handle<ReclaimedEvent>(publisher),
            unbonded_events: account::new_event_handle<UnbondedEvent>(publisher),
            minted_events: account::new_event_handle<MintedEvent>(publisher),
            committed_events: account::new_event_handle<CommittedEvent>(publisher),
            released_events: account::new_event_handle<ReleasedEvent>(publisher),
        };
        move_to(publisher, vault);
    }

    /// Enable `metadata`. One-time so already-issued deposit semantics never change.
    public entry fun set_token_scale(governor: &signer, metadata: Object<Metadata>, scale: u64) acquires Vault {
        let vault = borrow_global_mut<Vault>(@ace_vault);
        assert!(signer::address_of(governor) == vault.governor, E_NOT_GOVERNOR);
        assert!(is_scale(scale), E_BAD_SCALE);
        let token = object::object_address(&metadata);
        assert!(!table::contains(&vault.token_scale, token), E_TOKEN_ALREADY_ENABLED);
        table::add(&mut vault.token_scale, token, scale);
        // The custody store must exist before the first deposit transfers into it.
        primary_fungible_store::ensure_primary_store_exists(custody_address_of(vault), metadata);
    }

    public entry fun transfer_governance(governor: &signer, next: address) acquires Vault {
        let vault = borrow_global_mut<Vault>(@ace_vault);
        assert!(signer::address_of(governor) == vault.governor, E_NOT_GOVERNOR);
        assert!(next != @0x0, E_BAD_CONFIG);
        vault.governor = next;
    }

    public entry fun schedule_validator_update(
        governor: &signer,
        new_epoch: u64,
        quorum_bps: u64,
        ace_ids: vector<vector<u8>>,
        attestors: vector<vector<u8>>,
        stakes: vector<u64>,
    ) acquires Vault {
        let vault = borrow_global_mut<Vault>(@ace_vault);
        assert!(signer::address_of(governor) == vault.governor, E_NOT_GOVERNOR);
        assert!(new_epoch > vault.epoch, E_BAD_EPOCH);
        let validators = build_validators(ace_ids, attestors, stakes);
        validate_committee(&validators, quorum_bps);
        vault.pending = option::some(PendingUpdate {
            epoch: new_epoch,
            quorum_bps,
            eta: timestamp::now_seconds() + vault.rotation_delay,
            validators,
        });
    }

    public entry fun cancel_validator_update(governor: &signer) acquires Vault {
        let vault = borrow_global_mut<Vault>(@ace_vault);
        assert!(signer::address_of(governor) == vault.governor, E_NOT_GOVERNOR);
        assert!(option::is_some(&vault.pending), E_NO_PENDING_UPDATE);
        vault.pending = option::none();
    }

    public entry fun apply_validator_update(_caller: &signer) acquires Vault {
        let vault = borrow_global_mut<Vault>(@ace_vault);
        assert!(option::is_some(&vault.pending), E_NO_PENDING_UPDATE);
        let pending = option::extract(&mut vault.pending);
        assert!(timestamp::now_seconds() >= pending.eta, E_TIMELOCK_PENDING);
        vault.total_stake = total_stake_of(&pending.validators);
        vault.validators = pending.validators;
        vault.epoch = pending.epoch;
        vault.quorum_bps = pending.quorum_bps;
    }

    // ───────────────────────── deposits ─────────────────────────

    /// Lock `amount` of `metadata`. `deposit_id` is computed by the caller with [`compute_deposit_id`]; the
    /// vault recomputes it and rejects a mismatch. Amounts must be an exact multiple of the token scale.
    public entry fun deposit(
        user: &signer,
        metadata: Object<Metadata>,
        deposit_id: vector<u8>,
        amount: u64,
        intent_id: vector<u8>,
        ace_recipient: vector<u8>,
    ) acquires Vault {
        let vault = borrow_global_mut<Vault>(@ace_vault);
        let now = timestamp::now_seconds();
        assert!(!is_frozen(vault, now), E_ESCAPED);
        assert!(amount > 0, E_ZERO_AMOUNT);
        assert!(vector::length(&intent_id) == 32 && vector::length(&ace_recipient) == 32, E_BAD_LENGTH);
        assert!(!is_zero(&intent_id) && !is_zero(&ace_recipient), E_BAD_IDS);
        let token = object::object_address(&metadata);
        assert!(table::contains(&vault.token_scale, token), E_TOKEN_NOT_ENABLED);
        assert!(amount % *table::borrow(&vault.token_scale, token) == 0, E_NOT_SCALE_MULTIPLE);
        let depositor = signer::address_of(user);
        assert!(
            compute_deposit_id(&intent_id, depositor, token, amount, &ace_recipient) == deposit_id,
            E_BAD_DEPOSIT_ID,
        );
        assert!(!table::contains(&vault.locks, deposit_id), E_DEPOSIT_EXISTS);

        primary_fungible_store::transfer(user, metadata, custody_address_of(vault), amount);

        let nonce = vault.deposit_nonce;
        vault.deposit_nonce = nonce + 1;
        table::add(&mut vault.locks, deposit_id, Lock {
            depositor,
            token,
            amount,
            intent_id,
            ace_recipient,
            refund_after: now + vault.hatch_delay,
            pooled_at: 0,
            nonce,
            status: STATUS_PENDING,
            minted: false,
        });
        event::emit_event(&mut vault.deposit_events, DepositEvent {
            deposit_id, intent_id, user: depositor, token, amount, ace_recipient, timestamp: now, nonce,
        });
    }

    public entry fun pool(_caller: &signer, deposit_id: vector<u8>) acquires Vault {
        let vault = borrow_global_mut<Vault>(@ace_vault);
        let now = timestamp::now_seconds();
        assert!(!is_frozen(vault, now), E_ESCAPED);
        assert!(table::contains(&vault.locks, deposit_id), E_UNKNOWN_DEPOSIT);
        let lock = table::borrow_mut(&mut vault.locks, deposit_id);
        assert!(lock.status == STATUS_PENDING, E_NOT_PENDING);
        assert!(now < lock.refund_after, E_HATCH_OPEN);
        lock.status = STATUS_POOLED;
        lock.pooled_at = now;
        let event_body = PooledEvent {
            deposit_id,
            intent_id: lock.intent_id,
            user: lock.depositor,
            token: lock.token,
            amount: lock.amount,
            ace_recipient: lock.ace_recipient,
            timestamp: now,
            nonce: lock.nonce,
        };
        event::emit_event(&mut vault.pooled_events, event_body);
    }

    public entry fun reclaim(user: &signer, deposit_id: vector<u8>) acquires Vault {
        let vault = borrow_global_mut<Vault>(@ace_vault);
        let now = timestamp::now_seconds();
        let frozen = is_frozen(vault, now);
        assert!(table::contains(&vault.locks, deposit_id), E_UNKNOWN_DEPOSIT);
        let lock = table::borrow_mut(&mut vault.locks, deposit_id);
        assert!(lock.status == STATUS_PENDING, E_NOT_PENDING);
        assert!(signer::address_of(user) == lock.depositor, E_NOT_DEPOSITOR);
        assert!(frozen || now >= lock.refund_after, E_HATCH_OPEN);
        lock.status = STATUS_RECLAIMED;
        let (token, depositor, amount) = (lock.token, lock.depositor, lock.amount);
        pay_from_custody(vault, token, depositor, amount);
        event::emit_event(&mut vault.reclaimed_events, ReclaimedEvent { deposit_id, user: depositor, amount });
    }

    public entry fun mark_minted(_caller: &signer, deposit_id: vector<u8>, proof: vector<vector<u8>>) acquires Vault {
        let vault = borrow_global_mut<Vault>(@ace_vault);
        assert!(vault.last_commit_at != 0, E_NO_COMMIT);
        assert!(vector::length(&proof) == DEPOSIT_TREE_DEPTH, E_BAD_PROOF);
        assert!(table::contains(&vault.locks, deposit_id), E_UNKNOWN_DEPOSIT);
        let lock = table::borrow_mut(&mut vault.locks, deposit_id);
        assert!(lock.status == STATUS_POOLED, E_NOT_POOLED);
        assert!(!lock.minted, E_ALREADY_MINTED);
        let leaf = deposit_leaf(&deposit_id, lock.token, lock.depositor, lock.amount, &lock.ace_recipient);
        assert!(deposit_root(leaf, &deposit_id, &proof) == vault.last_deposits_root, E_BAD_PROOF);
        lock.minted = true;
        event::emit_event(&mut vault.minted_events, MintedEvent { deposit_id });
    }

    /// Refund a pooled lock that ACE never minted, after `unbond_delay`.
    ///
    /// Supply the 292-byte ACE block header in the former block-hash argument. Its hash is the
    /// committee's signed block hash, and its time must be past the deposit's last eligible mint.
    public entry fun unbond(
        user: &signer,
        deposit_id: vector<u8>,
        empty_proof: vector<vector<u8>>,
        epoch: u64,
        height: u64,
        ace_header: vector<u8>,
        state_root: vector<u8>,
        withdrawals_root: vector<u8>,
        deposits_root: vector<u8>,
        ace_timestamp_ms: u64,
        attestors: vector<vector<u8>>,
        signatures: vector<vector<u8>>,
    ) acquires Vault {
        let vault = borrow_global_mut<Vault>(@ace_vault);
        let now = timestamp::now_seconds();
        assert!(table::contains(&vault.locks, deposit_id), E_UNKNOWN_DEPOSIT);
        let mint_deadline = {
            let lock = table::borrow(&vault.locks, deposit_id);
            assert!(lock.status == STATUS_POOLED, E_NOT_POOLED);
            assert!(!lock.minted, E_ALREADY_MINTED);
            assert!(signer::address_of(user) == lock.depositor, E_NOT_DEPOSITOR);
            assert!(now >= lock.pooled_at + vault.unbond_delay, E_UNBOND_TOO_EARLY);
            lock.pooled_at + vault.unbond_delay / 2
        };
        assert!(epoch == vault.epoch, E_BAD_EPOCH);
        assert!(!is_zero(&withdrawals_root) && !is_zero(&deposits_root), E_ZERO_ROOT);
        assert!(
            vector::length(&ace_header) == ACE_HEADER_SIZE && vector::length(&state_root) == 32
                && vector::length(&withdrawals_root) == 32 && vector::length(&deposits_root) == 32,
            E_BAD_LENGTH,
        );
        // An equal height is the committed root itself, so committing the depositor's own
        // certificate first cannot make this unbond abort.
        assert!(vault.last_commit_at == 0 || height >= vault.last_commit_height, E_STALE_COMMIT);
        assert!(vector::length(&empty_proof) == DEPOSIT_TREE_DEPTH, E_BAD_PROOF);
        // The eight timestamp bytes in BlockHeader::hash are little-endian Unix milliseconds.
        let timestamp_ms = 0u64;
        let i = 0;
        while (i < 8) {
            let byte = *vector::borrow(&ace_header, ACE_TIMESTAMP_OFFSET + i);
            timestamp_ms = timestamp_ms | ((byte as u64) << ((8 * i) as u8));
            i = i + 1;
        };
        let block_hash = sha2_256(ace_header);
        require_quorum(
            vault, epoch, height, &block_hash, &state_root, &withdrawals_root, &deposits_root, ace_timestamp_ms,
            &attestors, &signatures,
        );
        assert!(timestamp_ms / 1000 > mint_deadline, E_MINT_WINDOW_OPEN);

        let lock = table::borrow_mut(&mut vault.locks, deposit_id);
        let leaf = deposit_leaf(&deposit_id, lock.token, lock.depositor, lock.amount, &lock.ace_recipient);
        // Present in the attested tree means minted; absent means the empty leaf folds to the root.
        assert!(deposit_root(leaf, &deposit_id, &empty_proof) != deposits_root, E_ALREADY_MINTED);
        assert!(deposit_root(zero32(), &deposit_id, &empty_proof) == deposits_root, E_BAD_PROOF);
        lock.status = STATUS_UNBONDED;
        let (token, depositor, amount) = (lock.token, lock.depositor, lock.amount);
        pay_from_custody(vault, token, depositor, amount);
        event::emit_event(&mut vault.unbonded_events, UnbondedEvent { deposit_id, user: depositor, amount });
    }

    // ───────────────────────── commit and release ─────────────────────────

    public entry fun commit(
        _caller: &signer,
        epoch: u64,
        height: u64,
        block_hash: vector<u8>,
        state_root: vector<u8>,
        withdrawals_root: vector<u8>,
        deposits_root: vector<u8>,
        ace_timestamp_ms: u64,
        attestors: vector<vector<u8>>,
        signatures: vector<vector<u8>>,
    ) acquires Vault {
        let vault = borrow_global_mut<Vault>(@ace_vault);
        let now = timestamp::now_seconds();
        assert!(!is_frozen(vault, now), E_ESCAPED);
        assert!(epoch == vault.epoch, E_BAD_EPOCH);
        assert!(vault.last_commit_at == 0 || height > vault.last_commit_height, E_STALE_COMMIT);
        assert!(!is_zero(&withdrawals_root) && !is_zero(&deposits_root), E_ZERO_ROOT);
        assert!(
            vector::length(&block_hash) == 32 && vector::length(&state_root) == 32
                && vector::length(&withdrawals_root) == 32 && vector::length(&deposits_root) == 32,
            E_BAD_LENGTH,
        );
        require_quorum(
            vault, epoch, height, &block_hash, &state_root, &withdrawals_root, &deposits_root, ace_timestamp_ms,
            &attestors, &signatures,
        );
        vault.last_commit_at = now;
        vault.last_commit_epoch = epoch;
        vault.last_commit_height = height;
        vault.last_block_hash = block_hash;
        vault.last_state_root = state_root;
        vault.last_withdrawals_root = withdrawals_root;
        vault.last_deposits_root = deposits_root;
        event::emit_event(&mut vault.committed_events, CommittedEvent {
            epoch, ace_height: height, withdrawals_root, deposits_root,
        });
    }

    /// Pay a withdrawal against the last committed withdrawals root. The quorum is checked once, in
    /// `commit`; anyone can call this, and it keeps working after the vault freezes, which makes it the
    /// escape path as well. A withdrawal newer than the stored root needs a fresh `commit` first.
    public entry fun release(
        _payer: &signer,
        withdrawal_id: vector<u8>,
        metadata: Object<Metadata>,
        recipient: address,
        amount: u64,
        proof: vector<vector<u8>>,
        proof_index: u64,
    ) acquires Vault {
        let vault = borrow_global_mut<Vault>(@ace_vault);
        assert!(vault.last_commit_at != 0, E_NO_COMMIT);
        assert!(amount > 0, E_ZERO_AMOUNT);
        assert!(vector::length(&withdrawal_id) == 32, E_BAD_LENGTH);
        assert!(vector::length(&proof) == WITHDRAWAL_TREE_DEPTH, E_BAD_PROOF);
        assert!(proof_index < (1u64 << (WITHDRAWAL_TREE_DEPTH as u8)), E_BAD_PROOF);
        assert!(!table::contains(&vault.released, withdrawal_id), E_ALREADY_RELEASED);
        let token = object::object_address(&metadata);
        let leaf = withdrawal_leaf(&withdrawal_id, token, recipient, amount);
        assert!(withdrawal_root(leaf, &proof, proof_index) == vault.last_withdrawals_root, E_BAD_PROOF);

        table::add(&mut vault.released, withdrawal_id, true);
        pay_from_custody(vault, token, recipient, amount);
        let (epoch, height, root) = (vault.last_commit_epoch, vault.last_commit_height, vault.last_withdrawals_root);
        event::emit_event(&mut vault.released_events, ReleasedEvent {
            withdrawal_id, token, recipient, amount, epoch, ace_height: height, withdrawals_root: root,
        });
    }

    // ───────────────────────── views ─────────────────────────

    #[view]
    /// Where locked assets are held, for explorers and the relayer.
    public fun custody_address(): address acquires Vault {
        custody_address_of(borrow_global<Vault>(@ace_vault))
    }

    #[view]
    /// `(status, minted, found)` of a deposit: 0 pending, 1 pooled, 2 reclaimed, 3 unbonded.
    public fun lock_state(deposit_id: vector<u8>): (u8, bool, bool) acquires Vault {
        let vault = borrow_global<Vault>(@ace_vault);
        if (!table::contains(&vault.locks, deposit_id)) return (0, false, false);
        let lock = table::borrow(&vault.locks, deposit_id);
        (lock.status, lock.minted, true)
    }

    #[view]
    /// Last ACE block time (Unix seconds) permitted to mint a pooled lock. Zero for other states.
    public fun mint_deadline(deposit_id: vector<u8>): u64 acquires Vault {
        let vault = borrow_global<Vault>(@ace_vault);
        if (!table::contains(&vault.locks, deposit_id)) return 0;
        let lock = table::borrow(&vault.locks, deposit_id);
        if (lock.status == STATUS_POOLED) lock.pooled_at + vault.unbond_delay / 2 else 0
    }

    #[view]
    /// `keccak256("ACE-PHASE-B-DESTINATION-V1" ‖ destination)`: must equal ACE's destination domain.
    public fun destination_domain(): vector<u8> acquires Vault {
        borrow_global<Vault>(@ace_vault).destination_domain
    }

    #[view]
    /// `keccak256(keccak256("ACE-PHASE-B-VAULT-ID-V1") ‖ u256(chainId) ‖ vaultAddress)`: this vault instance's
    /// identity, bound into every statement and registered for the destination on ACE.
    public fun vault_id(): vector<u8> {
        let data = keccak256(VAULT_ID_DOMAIN);
        vector::append(&mut data, u256_be((chain_id::get() as u64)));
        vector::append(&mut data, bcs::to_bytes(&@ace_vault));
        keccak256(data)
    }

    #[view]
    public fun is_released(withdrawal_id: vector<u8>): bool acquires Vault {
        table::contains(&borrow_global<Vault>(@ace_vault).released, withdrawal_id)
    }

    #[view]
    public fun frozen(): bool acquires Vault {
        is_frozen(borrow_global<Vault>(@ace_vault), timestamp::now_seconds())
    }

    // ───────────────────────── encodings (shared with ACE and the Solana vault) ─────────────────────────

    /// `keccak256("ACE_DEFI_DEPOSIT_APT_V1" ‖ vault ‖ intent ‖ depositor ‖ token ‖ u256(amount) ‖ aceRecipient)`.
    /// The vault address binds the id to this deployment, so the same deposit fields at
    /// another vault produce a different id; ACE takes the address from the deposit's source vault.
    public fun compute_deposit_id(
        intent_id: &vector<u8>,
        depositor: address,
        token: address,
        amount: u64,
        ace_recipient: &vector<u8>,
    ): vector<u8> {
        let data = DEPOSIT_ID_DOMAIN;
        vector::append(&mut data, bcs::to_bytes(&@ace_vault));
        vector::append(&mut data, *intent_id);
        vector::append(&mut data, bcs::to_bytes(&depositor));
        vector::append(&mut data, bcs::to_bytes(&token));
        vector::append(&mut data, u256_be(amount));
        vector::append(&mut data, *ace_recipient);
        keccak256(data)
    }

    /// `keccak256(depositId ‖ token32 ‖ depositor32 ‖ u256(amount) ‖ aceRecipient)`.
    public fun deposit_leaf(
        deposit_id: &vector<u8>,
        token: address,
        depositor: address,
        amount: u64,
        ace_recipient: &vector<u8>,
    ): vector<u8> {
        let data = *deposit_id;
        vector::append(&mut data, bcs::to_bytes(&token));
        vector::append(&mut data, bcs::to_bytes(&depositor));
        vector::append(&mut data, u256_be(amount));
        vector::append(&mut data, *ace_recipient);
        keccak256(data)
    }

    /// `keccak256(withdrawalId ‖ token32 ‖ recipient32 ‖ u256(amount))`.
    public fun withdrawal_leaf(
        withdrawal_id: &vector<u8>,
        token: address,
        recipient: address,
        amount: u64,
    ): vector<u8> {
        let data = *withdrawal_id;
        vector::append(&mut data, bcs::to_bytes(&token));
        vector::append(&mut data, bcs::to_bytes(&recipient));
        vector::append(&mut data, u256_be(amount));
        keccak256(data)
    }

    /// `keccak256(keccak256(STATEMENT_DOMAIN) ‖ aceChainId ‖ aceGenesisHash ‖ destinationDomain ‖ vaultId ‖ epoch ‖
    /// height ‖ blockHash ‖ stateRoot ‖ withdrawalsRoot ‖ depositsRoot ‖ aceTimestampMs)`, each number as a 32-byte
    /// big-endian word.
    public fun header_digest(
        ace_chain_id: u64,
        ace_genesis_hash: &vector<u8>,
        destination_domain: &vector<u8>,
        vault_id: &vector<u8>,
        epoch: u64,
        height: u64,
        block_hash: &vector<u8>,
        state_root: &vector<u8>,
        withdrawals_root: &vector<u8>,
        deposits_root: &vector<u8>,
        ace_timestamp_ms: u64,
    ): vector<u8> {
        let data = keccak256(STATEMENT_DOMAIN);
        vector::append(&mut data, u256_be(ace_chain_id));
        vector::append(&mut data, *ace_genesis_hash);
        vector::append(&mut data, *destination_domain);
        vector::append(&mut data, *vault_id);
        vector::append(&mut data, u256_be(epoch));
        vector::append(&mut data, u256_be(height));
        vector::append(&mut data, *block_hash);
        vector::append(&mut data, *state_root);
        vector::append(&mut data, *withdrawals_root);
        vector::append(&mut data, *deposits_root);
        vector::append(&mut data, u256_be(ace_timestamp_ms));
        keccak256(data)
    }

    /// `keccak256(keccak256(ATTESTATION_DOMAIN) ‖ header ‖ voter)`, the 32 bytes each validator signs.
    public fun attestation_digest(header: &vector<u8>, voter: &vector<u8>): vector<u8> {
        let data = keccak256(ATTESTATION_DOMAIN);
        vector::append(&mut data, *header);
        vector::append(&mut data, *voter);
        keccak256(data)
    }

    /// Walk a full 160-level sparse deposits proof. Bit `i` of the path is bit `i % 8` of byte
    /// `19 - i / 8` of the deposit id, i.e. `uint256(depositId) >> 96`.
    public fun deposit_root(leaf: vector<u8>, deposit_id: &vector<u8>, proof: &vector<vector<u8>>): vector<u8> {
        let node = leaf;
        let i = 0;
        while (i < DEPOSIT_TREE_DEPTH) {
            let sibling = *vector::borrow(proof, i);
            assert!(vector::length(&sibling) == 32, E_BAD_PROOF);
            let byte = *vector::borrow(deposit_id, 19 - i / 8);
            let is_right = ((byte >> ((i % 8) as u8)) & 1) == 1;
            node = if (is_right) hash_pair(&sibling, &node) else hash_pair(&node, &sibling);
            i = i + 1;
        };
        node
    }

    /// Fold a withdrawals proof: bit `i` of `index` picks the side at level `i`.
    public fun withdrawal_root(leaf: vector<u8>, proof: &vector<vector<u8>>, index: u64): vector<u8> {
        let node = leaf;
        let i = 0;
        while (i < vector::length(proof)) {
            let sibling = *vector::borrow(proof, i);
            assert!(vector::length(&sibling) == 32, E_BAD_PROOF);
            node = if (((index >> (i as u8)) & 1) == 0) hash_pair(&node, &sibling) else hash_pair(&sibling, &node);
            i = i + 1;
        };
        node
    }

    // ───────────────────────── internals ─────────────────────────

    fun require_quorum(
        vault: &Vault,
        epoch: u64,
        height: u64,
        block_hash: &vector<u8>,
        state_root: &vector<u8>,
        withdrawals_root: &vector<u8>,
        deposits_root: &vector<u8>,
        ace_timestamp_ms: u64,
        attestors: &vector<vector<u8>>,
        signatures: &vector<vector<u8>>,
    ) {
        let n = vector::length(attestors);
        assert!(n > 0 && n == vector::length(signatures), E_BAD_QUORUM);
        let header = header_digest(
            vault.ace_chain_id, &vault.ace_genesis_hash, &vault.destination_domain, &vault_id(), epoch, height,
            block_hash, state_root, withdrawals_root, deposits_root, ace_timestamp_ms,
        );
        let seen = vector::empty<bool>();
        let v = 0;
        while (v < vector::length(&vault.validators)) {
            vector::push_back(&mut seen, false);
            v = v + 1;
        };
        let signed_stake: u128 = 0;
        let i = 0;
        while (i < n) {
            let attestor = vector::borrow(attestors, i);
            let slot = find_validator(&vault.validators, attestor);
            assert!(option::is_some(&slot), E_UNKNOWN_VALIDATOR);
            let slot = option::extract(&mut slot);
            assert!(!*vector::borrow(&seen, slot), E_DUPLICATE_SIGNER);
            *vector::borrow_mut(&mut seen, slot) = true;
            let validator = vector::borrow(&vault.validators, slot);
            let message = attestation_digest(&header, &validator.ace_id);
            let public_key = ed25519::new_unvalidated_public_key_from_bytes(*attestor);
            let signature = ed25519::new_signature_from_bytes(*vector::borrow(signatures, i));
            assert!(ed25519::signature_verify_strict(&signature, &public_key, message), E_BAD_QUORUM);
            signed_stake = signed_stake + (validator.stake as u128);
            i = i + 1;
        };
        assert!(signed_stake * 10000 > (vault.total_stake as u128) * (vault.quorum_bps as u128), E_BAD_QUORUM);
    }

    fun find_validator(validators: &vector<Validator>, attestor: &vector<u8>): Option<u64> {
        let i = 0;
        while (i < vector::length(validators)) {
            if (&vector::borrow(validators, i).attestor == attestor) return option::some(i);
            i = i + 1;
        };
        option::none()
    }

    fun build_validators(
        ace_ids: vector<vector<u8>>,
        attestors: vector<vector<u8>>,
        stakes: vector<u64>,
    ): vector<Validator> {
        let n = vector::length(&ace_ids);
        assert!(n == vector::length(&attestors) && n == vector::length(&stakes), E_BAD_CONFIG);
        let validators = vector::empty<Validator>();
        let i = 0;
        while (i < n) {
            vector::push_back(&mut validators, Validator {
                ace_id: *vector::borrow(&ace_ids, i),
                attestor: *vector::borrow(&attestors, i),
                stake: *vector::borrow(&stakes, i),
            });
            i = i + 1;
        };
        validators
    }

    fun validate_committee(validators: &vector<Validator>, quorum_bps: u64) {
        let n = vector::length(validators);
        assert!(n > 0 && n <= MAX_VALIDATORS, E_BAD_CONFIG);
        assert!(quorum_bps > 0 && quorum_bps < 10000, E_BAD_CONFIG);
        let i = 0;
        while (i < n) {
            let v = vector::borrow(validators, i);
            assert!(
                vector::length(&v.ace_id) == 32 && vector::length(&v.attestor) == 32
                    && !is_zero(&v.ace_id) && !is_zero(&v.attestor) && v.stake > 0,
                E_BAD_CONFIG,
            );
            let j = 0;
            while (j < i) {
                let other = vector::borrow(validators, j);
                assert!(other.ace_id != v.ace_id && other.attestor != v.attestor, E_BAD_CONFIG);
                j = j + 1;
            };
            i = i + 1;
        };
    }

    fun total_stake_of(validators: &vector<Validator>): u64 {
        let total = 0u64;
        let i = 0;
        while (i < vector::length(validators)) {
            total = total + vector::borrow(validators, i).stake;
            i = i + 1;
        };
        total
    }

    fun is_frozen(vault: &Vault, now: u64): bool {
        let anchor = if (vault.last_commit_at == 0) vault.deployed_at else vault.last_commit_at;
        now >= anchor + vault.escape_delay
    }

    fun custody_address_of(vault: &Vault): address {
        object::address_from_extend_ref(&vault.custody)
    }

    fun pay_from_custody(vault: &Vault, token: address, to: address, amount: u64) {
        let custody = object::generate_signer_for_extending(&vault.custody);
        let metadata = object::address_to_object<Metadata>(token);
        primary_fungible_store::transfer(&custody, metadata, to, amount);
    }

    /// A power of ten no larger than 1e18.
    fun is_scale(scale: u64): bool {
        if (scale == 0) return false;
        while (scale % 10 == 0) scale = scale / 10;
        scale == 1
    }

    fun hash_pair(left: &vector<u8>, right: &vector<u8>): vector<u8> {
        let data = *left;
        vector::append(&mut data, *right);
        keccak256(data)
    }

    fun u256_be(value: u64): vector<u8> {
        let out = vector::empty<u8>();
        let i = 0;
        while (i < 24) {
            vector::push_back(&mut out, 0);
            i = i + 1;
        };
        let shift = 56u8;
        loop {
            vector::push_back(&mut out, (((value >> shift) & 0xff) as u8));
            if (shift == 0) break;
            shift = shift - 8;
        };
        out
    }

    fun zero32(): vector<u8> {
        let out = vector::empty<u8>();
        let i = 0;
        while (i < 32) {
            vector::push_back(&mut out, 0);
            i = i + 1;
        };
        out
    }

    fun is_zero(bytes: &vector<u8>): bool {
        let i = 0;
        while (i < vector::length(bytes)) {
            if (*vector::borrow(bytes, i) != 0) return false;
            i = i + 1;
        };
        true
    }
}
