#[test_only]
module ace_vault::vault_tests {
    use std::option;
    use std::signer;
    use std::string;
    use std::vector;
    use std::hash::sha2_256;
    use aptos_std::aptos_hash::keccak256;
    use aptos_std::ed25519;
    use aptos_framework::account;
    use aptos_framework::fungible_asset::{Self, Metadata};
    use aptos_framework::object::{Self, Object};
    use aptos_framework::primary_fungible_store;
    use aptos_framework::timestamp;
    use ace_vault::ace_aptos_vault as vault;

    const CHAIN_ID: u64 = 122766;
    const GENESIS: vector<u8> = x"6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e";
    /// ACE block time every test certificate attests.
    const ACE_TIME_MS: u64 = 5000;
    /// Aptos chain id in the tests; with `@ace_vault` it forms the vault id.
    const APTOS_CHAIN_ID: u8 = 4;
    const ROTATION: u64 = 3600;
    const HATCH: u64 = 3600;
    const UNBOND: u64 = 7200;
    const ESCAPE: u64 = 86400;
    const VAULT_DEPTH: u64 = 160;

    // Error codes of the vault, restated so the expected failures read plainly.
    const E_NOT_PUBLISHER: u64 = 1;
    const E_ALREADY_INITIALIZED: u64 = 2;
    const E_BAD_CONFIG: u64 = 3;
    const E_NOT_GOVERNOR: u64 = 4;
    const E_ZERO_AMOUNT: u64 = 9;
    const E_BAD_DEPOSIT_ID: u64 = 11;
    const E_ESCAPED: u64 = 13;
    const E_NOT_PENDING: u64 = 15;
    const E_HATCH_OPEN: u64 = 17;
    const E_NOT_DEPOSITOR: u64 = 18;
    const E_ALREADY_MINTED: u64 = 19;
    const E_NO_COMMIT: u64 = 20;
    const E_BAD_PROOF: u64 = 21;
    const E_UNBOND_TOO_EARLY: u64 = 22;
    const E_BAD_EPOCH: u64 = 23;
    const E_STALE_COMMIT: u64 = 25;
    const E_BAD_QUORUM: u64 = 26;
    const E_UNKNOWN_VALIDATOR: u64 = 27;
    const E_DUPLICATE_SIGNER: u64 = 28;
    const E_ALREADY_RELEASED: u64 = 29;
    const E_TIMELOCK_PENDING: u64 = 31;
    const E_BAD_LENGTH: u64 = 32;
    const E_MINT_WINDOW_OPEN: u64 = 33;

    struct Env has drop {
        sk0: ed25519::SecretKey,
        sk1: ed25519::SecretKey,
        sk2: ed25519::SecretKey,
        pk0: vector<u8>,
        pk1: vector<u8>,
        pk2: vector<u8>,
        metadata: Object<Metadata>,
    }

    // ───────────────────────── helpers ─────────────────────────

    fun repeat(byte: u8, n: u64): vector<u8> {
        let out = vector::empty<u8>();
        let i = 0;
        while (i < n) {
            vector::push_back(&mut out, byte);
            i = i + 1;
        };
        out
    }

    fun ace_header(height: u64, timestamp_ms: u64): vector<u8> {
        let header = b"ACE-BLOCK-V1";
        vector::append(&mut header, std::bcs::to_bytes(&height));
        vector::append(&mut header, repeat(0x77, 6 * 32));
        vector::append(&mut header, std::bcs::to_bytes(&timestamp_ms));
        vector::append(&mut header, repeat(0, 4 + 4 + 32 + 32));
        header
    }

    fun ace_id(i: u64): vector<u8> {
        repeat(0xA0 + (i as u8), 32)
    }

    fun publisher(): signer {
        account::create_account_for_test(@ace_vault)
    }

    fun user(): signer {
        account::create_signer_for_test(@0xd1)
    }

    fun setup(): Env {
        let framework = account::create_signer_for_test(@0x1);
        timestamp::set_time_has_started_for_testing(&framework);
        timestamp::update_global_time_for_test_secs(1000);
        aptos_framework::chain_id::initialize_for_test(&framework, APTOS_CHAIN_ID);
        let publisher = publisher();
        let creator = account::create_signer_for_test(@0xc0);
        let creator_ref = object::create_named_object(&creator, b"TEST_USDC");
        primary_fungible_store::create_primary_store_enabled_fungible_asset(
            &creator_ref, option::none(), string::utf8(b"Test USDC"), string::utf8(b"TUSDC"), 6,
            string::utf8(b""), string::utf8(b""),
        );
        let mint_ref = fungible_asset::generate_mint_ref(&creator_ref);
        let metadata = object::object_from_constructor_ref<Metadata>(&creator_ref);
        primary_fungible_store::mint(&mint_ref, @0xd1, 1000);

        let (sk0, vpk0) = ed25519::generate_keys();
        let (sk1, vpk1) = ed25519::generate_keys();
        let (sk2, vpk2) = ed25519::generate_keys();
        let pk0 = ed25519::validated_public_key_to_bytes(&vpk0);
        let pk1 = ed25519::validated_public_key_to_bytes(&vpk1);
        let pk2 = ed25519::validated_public_key_to_bytes(&vpk2);
        vault::initialize(
            &publisher, CHAIN_ID, GENESIS, b"aptos", ROTATION, HATCH, UNBOND, ESCAPE, 1, 6667,
            vector[ace_id(0), ace_id(1), ace_id(2)],
            vector[pk0, pk1, pk2],
            vector[10, 10, 10],
        );
        vault::set_token_scale(&publisher, metadata, 1);
        Env { sk0, sk1, sk2, pk0, pk1, pk2, metadata }
    }

    fun token(env: &Env): address {
        object::object_address(&env.metadata)
    }

    fun do_deposit(env: &Env, who: &signer, amount: u64, intent_byte: u8, recipient_byte: u8): vector<u8> {
        let intent = repeat(intent_byte, 32);
        let recipient = repeat(recipient_byte, 32);
        let id = vault::compute_deposit_id(&intent, signer::address_of(who), token(env), amount, &recipient);
        vault::deposit(who, env.metadata, id, amount, intent, recipient);
        id
    }

    fun sign_with(env: &Env, i: u64, message: vector<u8>): vector<u8> {
        let signature = if (i == 0) {
            ed25519::sign_arbitrary_bytes(&env.sk0, message)
        } else if (i == 1) {
            ed25519::sign_arbitrary_bytes(&env.sk1, message)
        } else {
            ed25519::sign_arbitrary_bytes(&env.sk2, message)
        };
        ed25519::signature_to_bytes(&signature)
    }

    fun pk_of(env: &Env, i: u64): vector<u8> {
        if (i == 0) env.pk0 else if (i == 1) env.pk1 else env.pk2
    }

    /// Attestations of the validators in `who` over a certificate for this vault: (public keys, signatures).
    fun attest(
        env: &Env,
        epoch: u64,
        height: u64,
        block: &vector<u8>,
        state: &vector<u8>,
        wroot: &vector<u8>,
        droot: &vector<u8>,
        who: vector<u64>,
    ): (vector<vector<u8>>, vector<vector<u8>>) {
        attest_bound(env, &GENESIS, &vault::vault_id(), epoch, height, block, state, wroot, droot, who)
    }

    /// [`attest`] for the given ACE genesis and vault id.
    fun attest_bound(
        env: &Env,
        genesis: &vector<u8>,
        vault_id: &vector<u8>,
        epoch: u64,
        height: u64,
        block: &vector<u8>,
        state: &vector<u8>,
        wroot: &vector<u8>,
        droot: &vector<u8>,
        who: vector<u64>,
    ): (vector<vector<u8>>, vector<vector<u8>>) {
        let header = vault::header_digest(
            CHAIN_ID, genesis, &vault::destination_domain(), vault_id, epoch, height, block, state, wroot, droot,
            ACE_TIME_MS,
        );
        let keys = vector::empty<vector<u8>>();
        let sigs = vector::empty<vector<u8>>();
        let n = vector::length(&who);
        let k = 0;
        while (k < n) {
            let i = *vector::borrow(&who, k);
            let message = vault::attestation_digest(&header, &ace_id(i));
            vector::push_back(&mut keys, pk_of(env, i));
            vector::push_back(&mut sigs, sign_with(env, i, message));
            k = k + 1;
        };
        (keys, sigs)
    }

    fun hash2(a: &vector<u8>, b: &vector<u8>): vector<u8> {
        let data = *a;
        vector::append(&mut data, *b);
        keccak256(data)
    }

    /// `zeros[i]` is the root of an all-empty subtree of height `i`.
    fun zero_hash(level: u64): vector<u8> {
        let node = repeat(0, 32);
        let i = 0;
        while (i < level) {
            node = hash2(&node, &node);
            i = i + 1;
        };
        node
    }

    fun zero_proof(depth: u64): vector<vector<u8>> {
        let proof = vector::empty<vector<u8>>();
        let i = 0;
        while (i < depth) {
            vector::push_back(&mut proof, zero_hash(i));
            i = i + 1;
        };
        proof
    }

    fun bit(id: &vector<u8>, i: u64): bool {
        ((*vector::borrow(id, 19 - i / 8) >> ((i % 8) as u8)) & 1) == 1
    }

    /// Root of a deposits tree holding only `leaf` at the path of `id`.
    fun single_leaf_root(leaf: vector<u8>, id: &vector<u8>): vector<u8> {
        vault::deposit_root(leaf, id, &zero_proof(VAULT_DEPTH))
    }

    /// Proof that `other` is absent from a deposits tree holding only (`id`, `leaf`).
    fun proof_of_absence(leaf: vector<u8>, id: &vector<u8>, other: &vector<u8>): vector<vector<u8>> {
        // node_a[i] is the hash of the height-i subtree containing the single leaf.
        let node_a = vector[leaf];
        let i = 0;
        while (i < VAULT_DEPTH) {
            let zero = zero_hash(i);
            let current = *vector::borrow(&node_a, i);
            vector::push_back(&mut node_a, if (bit(id, i)) hash2(&zero, &current) else hash2(&current, &zero));
            i = i + 1;
        };
        let proof = vector::empty<vector<u8>>();
        let i = 0;
        while (i < VAULT_DEPTH) {
            // The sibling holds the leaf iff the paths agree above level i and differ at level i.
            let same_above = true;
            let j = i + 1;
            while (j < VAULT_DEPTH) {
                if (bit(id, j) != bit(other, j)) { same_above = false; break };
                j = j + 1;
            };
            let holds_leaf = same_above && bit(id, i) != bit(other, i);
            vector::push_back(&mut proof, if (holds_leaf) *vector::borrow(&node_a, i) else zero_hash(i));
            i = i + 1;
        };
        proof
    }

    fun withdrawal_id(): vector<u8> {
        repeat(0x77, 32)
    }

    /// Commit a certificate holding one deposit and one withdrawal, signed by `who`.
    /// Returns (deposits root, withdrawals root, proof for withdrawal index 0).
    fun commit_with(
        env: &Env,
        dep_id: &vector<u8>,
        dep_leaf: vector<u8>,
        recipient: address,
        amount: u64,
        height: u64,
        who: vector<u64>,
    ): (vector<u8>, vector<u8>) {
        let droot = single_leaf_root(dep_leaf, dep_id);
        let wleaf = vault::withdrawal_leaf(&withdrawal_id(), token(env), recipient, amount);
        let wroot = vault::withdrawal_root(wleaf, &zero_proof(20), 0);
        let block = repeat(1, 32);
        let state = repeat(2, 32);
        let (keys, sigs) = attest(env, 1, height, &block, &state, &wroot, &droot, who);
        vault::commit(&publisher(), 1, height, block, state, wroot, droot, ACE_TIME_MS, keys, sigs);
        (droot, wroot)
    }

    fun balance(who: address, env: &Env): u64 {
        primary_fungible_store::balance(who, env.metadata)
    }

    // ───────────────────────── the full lifecycle ─────────────────────────

    #[test]
    fun deposit_pool_commit_mark_minted_release_and_unbond() {
        let env = setup();
        let who = user();
        let custody = vault::custody_address();
        let id_a = do_deposit(&env, &who, 100, 1, 0xAC);
        let id_b = do_deposit(&env, &who, 50, 2, 0xBD);
        assert!(balance(@0xd1, &env) == 850, 0);
        assert!(balance(custody, &env) == 150, 1);
        let (status, minted, found) = vault::lock_state(id_a);
        assert!(status == 0 && !minted && found, 2);
        assert!(vault::mint_deadline(id_b) == 0, 10);

        vault::pool(&who, id_a);
        vault::pool(&who, id_b);
        let (status, _, _) = vault::lock_state(id_a);
        assert!(status == 1, 3);
        assert!(vault::mint_deadline(id_b) == 1000 + UNBOND / 2, 11);

        let leaf_a = vault::deposit_leaf(&id_a, token(&env), @0xd1, 100, &repeat(0xAC, 32));
        let (droot, _wroot) = commit_with(&env, &id_a, leaf_a, @0xb0b, 40, 10, vector[0, 1, 2]);

        // mark_minted with a proof for the committed tree
        vault::mark_minted(&who, id_a, zero_proof(VAULT_DEPTH));
        let (_, minted, _) = vault::lock_state(id_a);
        assert!(minted, 4);

        // release 40 to a wallet that holds none yet
        let wleaf = vault::withdrawal_leaf(&withdrawal_id(), token(&env), @0xb0b, 40);
        let _ = wleaf;
        vault::release(&who, withdrawal_id(), env.metadata, @0xb0b, 40, zero_proof(20), 0);
        assert!(balance(@0xb0b, &env) == 40, 5);
        assert!(balance(custody, &env) == 110, 6);
        assert!(vault::is_released(withdrawal_id()), 7);

        // unbond B (pooled, never minted) against a newer attested root that excludes it
        timestamp::fast_forward_seconds(UNBOND + 1);
        let empty_proof = proof_of_absence(leaf_a, &id_a, &id_b);
        let header = ace_header(11, (1000 + UNBOND / 2 + 1) * 1000);
        let block = sha2_256(header);
        let state = repeat(2, 32);
        let wroot = repeat(3, 32);
        let (keys, sigs) = attest(&env, 1, 11, &block, &state, &wroot, &droot, vector[0, 1, 2]);
        vault::unbond(&who, id_b, empty_proof, 1, 11, header, state, wroot, droot, ACE_TIME_MS, keys, sigs);
        assert!(balance(@0xd1, &env) == 900, 8);
        let (status, _, _) = vault::lock_state(id_b);
        assert!(status == 3, 9);
    }

    // ───────────────────────── attestation quorum ─────────────────────────

    fun committed_env(): (Env, vector<u8>, vector<u8>) {
        let env = setup();
        let who = user();
        let id = do_deposit(&env, &who, 100, 1, 0xAC);
        vault::pool(&who, id);
        let leaf = vault::deposit_leaf(&id, token(&env), @0xd1, 100, &repeat(0xAC, 32));
        (env, id, leaf)
    }

    fun try_commit(env: &Env, id: &vector<u8>, leaf: vector<u8>, height: u64, who: vector<u64>) {
        commit_with(env, id, leaf, @0xb0b, 40, height, who);
    }

    #[test]
    #[expected_failure(abort_code = E_BAD_QUORUM, location = ace_vault::ace_aptos_vault)]
    fun two_of_three_equal_stakes_is_not_a_quorum() {
        let (env, id, leaf) = committed_env();
        try_commit(&env, &id, leaf, 10, vector[0, 1]);
    }

    #[test]
    #[expected_failure(abort_code = E_BAD_QUORUM, location = ace_vault::ace_aptos_vault)]
    fun no_attestations_is_not_a_quorum() {
        let (env, id, leaf) = committed_env();
        try_commit(&env, &id, leaf, 10, vector[]);
    }

    #[test]
    #[expected_failure(abort_code = E_DUPLICATE_SIGNER, location = ace_vault::ace_aptos_vault)]
    fun the_same_validator_twice_is_not_two_votes() {
        let (env, id, leaf) = committed_env();
        try_commit(&env, &id, leaf, 10, vector[0, 1, 1]);
    }

    #[test]
    #[expected_failure(abort_code = E_UNKNOWN_VALIDATOR, location = ace_vault::ace_aptos_vault)]
    fun a_signer_outside_the_committee_is_rejected() {
        let (env, id, leaf) = committed_env();
        let droot = single_leaf_root(leaf, &id);
        let wroot = repeat(3, 32);
        let block = repeat(1, 32);
        let state = repeat(2, 32);
        let (keys, sigs) = attest(&env, 1, 10, &block, &state, &wroot, &droot, vector[0, 1]);
        let (_outsider_sk, outsider_pk) = ed25519::generate_keys();
        vector::push_back(&mut keys, ed25519::validated_public_key_to_bytes(&outsider_pk));
        vector::push_back(&mut sigs, repeat(0, 64));
        vault::commit(&publisher(), 1, 10, block, state, wroot, droot, ACE_TIME_MS, keys, sigs);
    }

    #[test]
    #[expected_failure(abort_code = E_BAD_QUORUM, location = ace_vault::ace_aptos_vault)]
    fun signatures_over_another_certificate_do_not_count() {
        let (env, id, leaf) = committed_env();
        let droot = single_leaf_root(leaf, &id);
        let block = repeat(1, 32);
        let state = repeat(2, 32);
        // signed for withdrawals root 3, submitted with withdrawals root 4
        let (keys, sigs) = attest(&env, 1, 10, &block, &state, &repeat(3, 32), &droot, vector[0, 1, 2]);
        vault::commit(&publisher(), 1, 10, block, state, repeat(4, 32), droot, ACE_TIME_MS, keys, sigs);
    }

    // Signatures for another vault instance do not count.
    #[test]
    #[expected_failure(abort_code = E_BAD_QUORUM, location = ace_vault::ace_aptos_vault)]
    fun a_certificate_for_another_vault_is_rejected() {
        let (env, id, leaf) = committed_env();
        commit_bound(&env, &id, leaf, &GENESIS, &repeat(0x2D, 32));
    }

    // Signatures for another ACE genesis do not count.
    #[test]
    #[expected_failure(abort_code = E_BAD_QUORUM, location = ace_vault::ace_aptos_vault)]
    fun a_certificate_for_another_genesis_is_rejected() {
        let (env, id, leaf) = committed_env();
        commit_bound(&env, &id, leaf, &repeat(0x6F, 32), &vault::vault_id());
    }

    fun commit_bound(env: &Env, id: &vector<u8>, leaf: vector<u8>, genesis: &vector<u8>, vault_id: &vector<u8>) {
        let droot = single_leaf_root(leaf, id);
        let (block, state, wroot) = (repeat(1, 32), repeat(2, 32), repeat(3, 32));
        let (keys, sigs) = attest_bound(env, genesis, vault_id, 1, 10, &block, &state, &wroot, &droot, vector[0, 1, 2]);
        vault::commit(&publisher(), 1, 10, block, state, wroot, droot, ACE_TIME_MS, keys, sigs);
    }

    #[test]
    #[expected_failure(abort_code = E_STALE_COMMIT, location = ace_vault::ace_aptos_vault)]
    fun a_commit_at_the_same_height_is_stale() {
        let (env, id, leaf) = committed_env();
        try_commit(&env, &id, leaf, 10, vector[0, 1, 2]);
        try_commit(&env, &id, leaf, 10, vector[0, 1, 2]);
    }

    #[test]
    #[expected_failure(abort_code = E_BAD_LENGTH, location = ace_vault::ace_aptos_vault)]
    fun a_certificate_split_at_other_boundaries_is_rejected() {
        let (env, id, leaf) = committed_env();
        let droot = single_leaf_root(leaf, &id);
        let block = repeat(1, 32);
        let state = repeat(2, 32);
        let wroot = repeat(3, 32);
        let (keys, sigs) = attest(&env, 1, 10, &block, &state, &wroot, &droot, vector[0, 1, 2]);
        // the same signed byte stream, with the first three fields folded into the withdrawals root
        let folded = block;
        vector::append(&mut folded, state);
        vector::append(&mut folded, wroot);
        vault::commit(&publisher(), 1, 10, vector[], vector[], folded, droot, ACE_TIME_MS, keys, sigs);
    }

    #[test]
    #[expected_failure(abort_code = E_BAD_EPOCH, location = ace_vault::ace_aptos_vault)]
    fun a_certificate_for_another_epoch_is_rejected() {
        let (env, id, leaf) = committed_env();
        let droot = single_leaf_root(leaf, &id);
        let block = repeat(1, 32);
        let state = repeat(2, 32);
        let (keys, sigs) = attest(&env, 2, 10, &block, &state, &repeat(3, 32), &droot, vector[0, 1, 2]);
        vault::commit(&publisher(), 2, 10, block, state, repeat(3, 32), droot, ACE_TIME_MS, keys, sigs);
    }

    // ───────────────────────── release and mark_minted ─────────────────────────

    #[test]
    #[expected_failure(abort_code = E_NO_COMMIT, location = ace_vault::ace_aptos_vault)]
    fun nothing_is_released_before_the_first_commit() {
        let (env, _id, _leaf) = committed_env();
        vault::release(&user(), withdrawal_id(), env.metadata, @0xb0b, 40, zero_proof(20), 0);
    }

    #[test]
    #[expected_failure(abort_code = E_BAD_PROOF, location = ace_vault::ace_aptos_vault)]
    fun an_inflated_amount_breaks_the_proof() {
        let (env, id, leaf) = committed_env();
        try_commit(&env, &id, leaf, 10, vector[0, 1, 2]);
        vault::release(&user(), withdrawal_id(), env.metadata, @0xb0b, 41, zero_proof(20), 0);
    }

    #[test]
    #[expected_failure(abort_code = E_ALREADY_RELEASED, location = ace_vault::ace_aptos_vault)]
    fun a_withdrawal_cannot_be_released_twice() {
        let (env, id, leaf) = committed_env();
        try_commit(&env, &id, leaf, 10, vector[0, 1, 2]);
        vault::release(&user(), withdrawal_id(), env.metadata, @0xb0b, 40, zero_proof(20), 0);
        vault::release(&user(), withdrawal_id(), env.metadata, @0xb0b, 40, zero_proof(20), 0);
    }

    #[test]
    #[expected_failure(abort_code = E_BAD_PROOF, location = ace_vault::ace_aptos_vault)]
    fun a_deposit_missing_from_the_committed_tree_cannot_be_marked_minted() {
        let (env, id, leaf) = committed_env();
        let who = user();
        let id_b = do_deposit(&env, &who, 50, 2, 0xBD);
        vault::pool(&who, id_b);
        try_commit(&env, &id, leaf, 10, vector[0, 1, 2]);
        vault::mark_minted(&who, id_b, zero_proof(VAULT_DEPTH));
    }

    // ───────────────────────── deposits, pool, reclaim, unbond ─────────────────────────

    #[test]
    #[expected_failure(abort_code = E_BAD_DEPOSIT_ID, location = ace_vault::ace_aptos_vault)]
    fun a_deposit_id_that_does_not_match_is_rejected() {
        let env = setup();
        vault::deposit(&user(), env.metadata, repeat(9, 32), 100, repeat(1, 32), repeat(0xAC, 32));
    }

    #[test]
    #[expected_failure(abort_code = E_ZERO_AMOUNT, location = ace_vault::ace_aptos_vault)]
    fun a_zero_deposit_is_rejected() {
        let env = setup();
        do_deposit(&env, &user(), 0, 1, 0xAC);
    }

    #[test]
    #[expected_failure(abort_code = E_HATCH_OPEN, location = ace_vault::ace_aptos_vault)]
    fun a_pending_deposit_cannot_be_reclaimed_while_the_hatch_is_open() {
        let env = setup();
        let who = user();
        let id = do_deposit(&env, &who, 100, 1, 0xAC);
        vault::reclaim(&who, id);
    }

    #[test]
    fun a_pending_deposit_is_reclaimed_after_the_hatch() {
        let env = setup();
        let who = user();
        let id = do_deposit(&env, &who, 100, 1, 0xAC);
        timestamp::fast_forward_seconds(HATCH + 1);
        vault::reclaim(&who, id);
        assert!(balance(@0xd1, &env) == 1000, 0);
        let (status, _, _) = vault::lock_state(id);
        assert!(status == 2, 1);
    }

    #[test]
    #[expected_failure(abort_code = E_NOT_PENDING, location = ace_vault::ace_aptos_vault)]
    fun a_pooled_deposit_cannot_be_reclaimed() {
        let env = setup();
        let who = user();
        let id = do_deposit(&env, &who, 100, 1, 0xAC);
        vault::pool(&who, id);
        timestamp::fast_forward_seconds(HATCH + 1);
        vault::reclaim(&who, id);
    }

    #[test]
    #[expected_failure(abort_code = E_HATCH_OPEN, location = ace_vault::ace_aptos_vault)]
    fun a_deposit_cannot_be_pooled_after_the_hatch() {
        let env = setup();
        let who = user();
        let id = do_deposit(&env, &who, 100, 1, 0xAC);
        timestamp::fast_forward_seconds(HATCH + 1);
        vault::pool(&who, id);
    }

    #[test]
    #[expected_failure(abort_code = E_NOT_DEPOSITOR, location = ace_vault::ace_aptos_vault)]
    fun only_the_depositor_reclaims() {
        let env = setup();
        let who = user();
        let id = do_deposit(&env, &who, 100, 1, 0xAC);
        timestamp::fast_forward_seconds(HATCH + 1);
        vault::reclaim(&account::create_signer_for_test(@0xbad), id);
    }

    #[test]
    #[expected_failure(abort_code = E_UNBOND_TOO_EARLY, location = ace_vault::ace_aptos_vault)]
    fun unbond_waits_for_the_delay() {
        let env = setup();
        let who = user();
        let id_a = do_deposit(&env, &who, 100, 1, 0xAC);
        let id_b = do_deposit(&env, &who, 50, 2, 0xBD);
        vault::pool(&who, id_a);
        vault::pool(&who, id_b);
        let leaf_a = vault::deposit_leaf(&id_a, token(&env), @0xd1, 100, &repeat(0xAC, 32));
        let (droot, wroot) = commit_with(&env, &id_a, leaf_a, @0xb0b, 40, 10, vector[0, 1, 2]);
        let (keys, sigs) = attest(&env, 1, 11, &repeat(1, 32), &repeat(2, 32), &wroot, &droot, vector[0, 1, 2]);
        vault::unbond(
            &who, id_b, proof_of_absence(leaf_a, &id_a, &id_b), 1, 11, repeat(1, 32), repeat(2, 32), wroot, droot,
            ACE_TIME_MS, keys, sigs,
        );
    }

    #[test]
    #[expected_failure(abort_code = E_ALREADY_MINTED, location = ace_vault::ace_aptos_vault)]
    fun a_minted_deposit_cannot_be_unbonded() {
        let env = setup();
        let who = user();
        let id_a = do_deposit(&env, &who, 100, 1, 0xAC);
        vault::pool(&who, id_a);
        let leaf_a = vault::deposit_leaf(&id_a, token(&env), @0xd1, 100, &repeat(0xAC, 32));
        let (droot, wroot) = commit_with(&env, &id_a, leaf_a, @0xb0b, 40, 10, vector[0, 1, 2]);
        vault::mark_minted(&who, id_a, zero_proof(VAULT_DEPTH));
        timestamp::fast_forward_seconds(UNBOND + 1);
        let (keys, sigs) = attest(&env, 1, 11, &repeat(1, 32), &repeat(2, 32), &wroot, &droot, vector[0, 1, 2]);
        vault::unbond(
            &who, id_a, zero_proof(VAULT_DEPTH), 1, 11, repeat(1, 32), repeat(2, 32), wroot, droot, ACE_TIME_MS, keys, sigs,
        );
    }

    #[test]
    #[expected_failure(abort_code = E_ALREADY_MINTED, location = ace_vault::ace_aptos_vault)]
    fun a_deposit_present_in_the_attested_tree_cannot_be_unbonded_even_if_not_marked() {
        // ACE minted it (it is in the tree) but nobody called mark_minted: the exclusion proof still fails.
        let env = setup();
        let who = user();
        let id_a = do_deposit(&env, &who, 100, 1, 0xAC);
        vault::pool(&who, id_a);
        let leaf_a = vault::deposit_leaf(&id_a, token(&env), @0xd1, 100, &repeat(0xAC, 32));
        let (droot, wroot) = commit_with(&env, &id_a, leaf_a, @0xb0b, 40, 10, vector[0, 1, 2]);
        timestamp::fast_forward_seconds(UNBOND + 1);
        let header = ace_header(11, (1000 + UNBOND / 2 + 1) * 1000);
        let (keys, sigs) = attest(&env, 1, 11, &sha2_256(header), &repeat(2, 32), &wroot, &droot, vector[0, 1, 2]);
        vault::unbond(
            &who, id_a, zero_proof(VAULT_DEPTH), 1, 11, header, repeat(2, 32), wroot, droot, ACE_TIME_MS, keys, sigs,
        );
    }

    fun refund_with_headers(signed_header: vector<u8>, supplied_header: vector<u8>) {
        let env = setup();
        let who = user();
        let id = do_deposit(&env, &who, 100, 1, 0xAC);
        vault::pool(&who, id);
        timestamp::fast_forward_seconds(UNBOND + 1);
        let state = repeat(2, 32);
        let wroot = repeat(3, 32);
        let droot = zero_hash(VAULT_DEPTH);
        let (keys, sigs) = attest(&env, 1, 11, &sha2_256(signed_header), &state, &wroot, &droot, vector[0, 1, 2]);
        vault::unbond(&who, id, zero_proof(VAULT_DEPTH), 1, 11, supplied_header, state, wroot, droot, ACE_TIME_MS, keys, sigs);
    }

    /// Unbond refused a certificate at the committed height, so anyone could commit the
    /// depositor's own certificate first and make the unbond abort. An equal height is the committed root itself.
    #[test]
    fun unbond_accepts_a_certificate_someone_committed_first() {
        let env = setup();
        let who = user();
        let id = do_deposit(&env, &who, 100, 1, 0xAC);
        vault::pool(&who, id);
        timestamp::fast_forward_seconds(UNBOND + 1);
        let header = ace_header(11, (1000 + UNBOND / 2 + 1) * 1000);
        let state = repeat(2, 32);
        let wroot = repeat(3, 32);
        let droot = zero_hash(VAULT_DEPTH);
        let (keys, sigs) = attest(&env, 1, 11, &sha2_256(header), &state, &wroot, &droot, vector[0, 1, 2]);
        vault::commit(&publisher(), 1, 11, sha2_256(header), state, wroot, droot, ACE_TIME_MS, keys, sigs);
        let (keys, sigs) = attest(&env, 1, 11, &sha2_256(header), &state, &wroot, &droot, vector[0, 1, 2]);
        vault::unbond(&who, id, zero_proof(VAULT_DEPTH), 1, 11, header, state, wroot, droot, ACE_TIME_MS, keys, sigs);
        let (status, _, _) = vault::lock_state(id);
        assert!(status == 3, 0);
    }

    #[test]
    #[expected_failure(abort_code = E_MINT_WINDOW_OPEN, location = ace_vault::ace_aptos_vault)]
    fun refund_rejects_the_last_mint_second() {
        let header = ace_header(11, (1000 + UNBOND / 2) * 1000 + 999);
        refund_with_headers(header, header);
    }

    #[test]
    #[expected_failure(abort_code = E_BAD_QUORUM, location = ace_vault::ace_aptos_vault)]
    fun refund_requires_the_signed_block_time() {
        let deadline = (1000 + UNBOND / 2) * 1000;
        refund_with_headers(ace_header(11, deadline), ace_header(11, deadline + 1000));
    }

    #[test]
    #[expected_failure(abort_code = E_BAD_LENGTH, location = ace_vault::ace_aptos_vault)]
    fun refund_rejects_legacy_hash_only_input() {
        let header = ace_header(11, (1000 + UNBOND / 2 + 1) * 1000);
        refund_with_headers(header, sha2_256(header));
    }

    // ───────────────────────── escape ─────────────────────────

    #[test]
    #[expected_failure(abort_code = E_ESCAPED, location = ace_vault::ace_aptos_vault)]
    fun a_frozen_vault_takes_no_deposits() {
        let env = setup();
        timestamp::fast_forward_seconds(ESCAPE + 1);
        do_deposit(&env, &user(), 100, 1, 0xAC);
    }

    #[test]
    #[expected_failure(abort_code = E_ESCAPED, location = ace_vault::ace_aptos_vault)]
    fun a_frozen_vault_takes_no_commits() {
        let (env, id, leaf) = committed_env();
        timestamp::fast_forward_seconds(ESCAPE + 1);
        try_commit(&env, &id, leaf, 10, vector[0, 1, 2]);
    }

    #[test]
    fun a_frozen_vault_still_releases_from_the_last_commit() {
        let (env, id, leaf) = committed_env();
        try_commit(&env, &id, leaf, 10, vector[0, 1, 2]);
        timestamp::fast_forward_seconds(ESCAPE + 1);
        assert!(vault::frozen(), 0);
        vault::release(&user(), withdrawal_id(), env.metadata, @0xb0b, 40, zero_proof(20), 0);
        assert!(balance(@0xb0b, &env) == 40, 1);
    }

    // ───────────────────────── governance ─────────────────────────

    #[test]
    #[expected_failure(abort_code = E_NOT_GOVERNOR, location = ace_vault::ace_aptos_vault)]
    fun only_the_governor_enables_tokens() {
        let env = setup();
        vault::set_token_scale(&user(), env.metadata, 1);
    }

    #[test]
    #[expected_failure(abort_code = E_ALREADY_INITIALIZED, location = ace_vault::ace_aptos_vault)]
    fun the_vault_initializes_once() {
        let env = setup();
        vault::initialize(
            &publisher(), CHAIN_ID, GENESIS, b"aptos", ROTATION, HATCH, UNBOND, ESCAPE, 1, 6667,
            vector[ace_id(0)], vector[env.pk0], vector[10],
        );
    }

    #[test]
    #[expected_failure(abort_code = E_NOT_PUBLISHER, location = ace_vault::ace_aptos_vault)]
    fun only_the_publisher_initializes() {
        let framework = account::create_signer_for_test(@0x1);
        timestamp::set_time_has_started_for_testing(&framework);
        vault::initialize(
            &account::create_account_for_test(@0xbad), CHAIN_ID, GENESIS, b"aptos", ROTATION, HATCH, UNBOND, ESCAPE, 1, 6667,
            vector[ace_id(0)], vector[repeat(1, 32)], vector[10],
        );
    }

    /// A zero rotation delay let the governor install a new committee with no timelock.
    #[test]
    #[expected_failure(abort_code = E_BAD_CONFIG, location = ace_vault::ace_aptos_vault)]
    fun a_zero_rotation_delay_is_refused() {
        let framework = account::create_signer_for_test(@0x1);
        timestamp::set_time_has_started_for_testing(&framework);
        aptos_framework::chain_id::initialize_for_test(&framework, APTOS_CHAIN_ID);
        vault::initialize(
            &publisher(), CHAIN_ID, GENESIS, b"aptos", 0, HATCH, UNBOND, ESCAPE, 1, 6667,
            vector[ace_id(0)], vector[repeat(1, 32)], vector[10],
        );
    }

    #[test]
    fun committee_rotation_waits_for_the_timelock_and_moves_the_epoch() {
        let env = setup();
        let publisher = publisher();
        vault::schedule_validator_update(
            &publisher, 2, 6667, vector[ace_id(0)], vector[env.pk0], vector[10],
        );
        timestamp::fast_forward_seconds(ROTATION + 1);
        vault::apply_validator_update(&user());
        // A single validator now carries the whole stake, so one signature is a quorum, at epoch 2 only.
        let who = user();
        let id = do_deposit(&env, &who, 100, 1, 0xAC);
        vault::pool(&who, id);
        let leaf = vault::deposit_leaf(&id, token(&env), @0xd1, 100, &repeat(0xAC, 32));
        let droot = single_leaf_root(leaf, &id);
        let wroot = repeat(3, 32);
        let (keys, sigs) = attest(&env, 2, 10, &repeat(1, 32), &repeat(2, 32), &wroot, &droot, vector[0]);
        vault::commit(&publisher, 2, 10, repeat(1, 32), repeat(2, 32), wroot, droot, ACE_TIME_MS, keys, sigs);
    }

    #[test]
    #[expected_failure(abort_code = E_TIMELOCK_PENDING, location = ace_vault::ace_aptos_vault)]
    fun committee_rotation_cannot_be_applied_early() {
        let env = setup();
        vault::schedule_validator_update(&publisher(), 2, 6667, vector[ace_id(0)], vector[env.pk0], vector[10]);
        vault::apply_validator_update(&user());
    }

    #[test]
    fun governance_can_be_handed_over() {
        let env = setup();
        vault::transfer_governance(&publisher(), @0xfeed);
        // The new governor can act (here: schedule a committee update)...
        vault::schedule_validator_update(
            &account::create_signer_for_test(@0xfeed), 2, 6667, vector[ace_id(0)], vector[env.pk0], vector[10],
        );
    }

    #[test]
    #[expected_failure(abort_code = E_NOT_GOVERNOR, location = ace_vault::ace_aptos_vault)]
    fun the_previous_governor_loses_its_powers() {
        let env = setup();
        vault::transfer_governance(&publisher(), @0xfeed);
        vault::schedule_validator_update(&publisher(), 2, 6667, vector[ace_id(0)], vector[env.pk0], vector[10]);
    }

    #[test]
    #[expected_failure(abort_code = E_BAD_CONFIG, location = ace_vault::ace_aptos_vault)]
    fun a_threshold_no_certificate_can_exceed_is_refused() {
        // A commit needs strictly more than the threshold, so 10000 bps is unreachable even when everyone signs.
        let env = setup();
        vault::schedule_validator_update(&publisher(), 2, 10000, vector[ace_id(0)], vector[env.pk0], vector[10]);
    }

    #[test]
    fun the_highest_reachable_threshold_is_accepted() {
        let env = setup();
        vault::schedule_validator_update(&publisher(), 2, 9999, vector[ace_id(0)], vector[env.pk0], vector[10]);
    }

    // ───────────────────────── encodings shared with ACE ─────────────────────────
    // Vectors produced by ACE's consensus code (`ace-defi/tests/aptos_vectors.rs`); that test also checks
    // that every one of them appears below verbatim.

    #[test]
    fun the_vault_reproduces_aces_encodings() {
        let env = setup();
        assert!(
            vault::destination_domain() == x"b73cdf7ae79ec146761bd9e5350c284319d8a6afaef8f2cb1a40694d656be7e2", 0,
        );
        let block = repeat(1, 32);
        let state = repeat(2, 32);
        let wroot = repeat(3, 32);
        let droot = repeat(4, 32);
        assert!(vault::vault_id() == x"be55991add84d58bbb561efa2c7103c2a72f6870dc0e9dd6db7696cd5ffaf281", 6);
        let header = vault::header_digest(
            CHAIN_ID, &GENESIS, &vault::destination_domain(), &vault::vault_id(), 1, 42, &block, &state, &wroot,
            &droot, ACE_TIME_MS,
        );
        assert!(header == x"cc8ec168f0cd66cb2a620bb10eeb5a74de390c281fd2bc2d7c082c71db15cafb", 1);
        assert!(
            vault::attestation_digest(&header, &repeat(0xA0, 32))
                == x"8545d16879138b8e6759db3d764518e945f8efe6b769a6a435857b9a5d3435ef",
            2,
        );
        let intent = repeat(0x22, 32);
        let recipient = repeat(0xAC, 32);
        let depositor = @0x1111111111111111111111111111111111111111111111111111111111111111;
        let token = @0x4747474747474747474747474747474747474747474747474747474747474747;
        let id = vault::compute_deposit_id(&intent, depositor, token, 25000000, &recipient);
        assert!(id == x"04b0afbedf0a178e20b376fbbf99121b468c0f9aa25c7ad84be633dfd3cceff4", 3);
        assert!(
            vault::deposit_leaf(&id, token, depositor, 25000000, &recipient)
                == x"74ca4fe5808dfa443820ad825b357997db3eea75d5817aa7303aad8a4f0c2590",
            4,
        );
        let payee = @0x5555555555555555555555555555555555555555555555555555555555555555;
        assert!(
            vault::withdrawal_leaf(&repeat(0x77, 32), token, payee, 7000000)
                == x"665582892833e43b5e2113b224dcf23331b42e10e550269ab8870e3336768526",
            5,
        );
        let _ = env;
    }
}
