//! Golden vectors for the existing Phase B encodings (Ethereum, BSC, Base, Tron).
//!
//! These freeze what the accumulator and the egress helpers produce today, byte for
//! byte, so a planned consensus change can be made behind them: any
//! refactor that alters a leaf, a header digest, a tree root or a proof for an
//! existing destination fails here.
//!
//! They also freeze the *pre-activation* behaviour for Solana / SPL / Bitcoin
//! assets: no leaf, no root change.
//!
//! The expected values live in `tests/fixtures/*.json`. They were produced by the
//! code as it stood when this file was added; the Solidity parity tests in
//! `ace-defi-relayer/tests/phase_b_*_parity.rs` are the independent check of the
//! same encodings. Regenerate deliberately with `UPDATE_GOLDEN=1` and review the diff.

use std::collections::BTreeMap;

use ace_defi::phase_b_accumulator::*;
use ace_defi::phase_b_egress::*;
use ace_defi::wire::index_withdrawal_record;
use ace_defi::types::{
    ace_defi_deposit_id_v1, DepositRecord, ExternalAsset, ExternalChain, WithdrawalRecord,
};
use ace_model::account::AccountId;
use ace_model::state_tree::StateTree;
use serde_json::{json, Value};

const CHAINS: [&str; 4] = ["ethereum", "bsc", "base", "tron"];

fn h(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(bytes))
}

/// Compare `actual` with the fixture file, or rewrite it when `UPDATE_GOLDEN=1`.
fn check(file: &str, actual: BTreeMap<String, Value>) {
    let path = format!("{}/tests/fixtures/{file}", env!("CARGO_MANIFEST_DIR"));
    let actual = Value::Object(actual.into_iter().collect());
    if std::env::var("UPDATE_GOLDEN").as_deref() == Ok("1") {
        std::fs::write(&path, serde_json::to_string_pretty(&actual).unwrap() + "\n").unwrap();
    }
    let expected: Value =
        serde_json::from_slice(&std::fs::read(&path).expect("golden fixture is missing")).unwrap();
    // Compare entry by entry so a failure names the vector that moved.
    let (actual, expected) = (actual.as_object().unwrap(), expected.as_object().unwrap());
    for (name, want) in expected {
        assert_eq!(actual.get(name), Some(want), "golden vector `{name}` changed");
    }
    for name in actual.keys() {
        assert!(expected.contains_key(name), "golden vector `{name}` is not in the fixture");
    }
}

#[test]
fn pure_encodings_are_frozen() {
    let mut v: BTreeMap<String, Value> = BTreeMap::new();
    let word = |b: u8| [b; 32];

    // Domains and constants.
    for chain in CHAINS {
        v.insert(format!("domain/{chain}"), json!(h(&phase_b_destination_domain(chain))));
    }
    v.insert("const/statement".into(), json!(String::from_utf8_lossy(STATEMENT_DOMAIN_STR)));
    v.insert("const/attestation".into(), json!(String::from_utf8_lossy(ATTESTATION_DOMAIN_STR)));
    v.insert("const/destination".into(), json!(String::from_utf8_lossy(DESTINATION_DOMAIN_STR)));
    v.insert("const/withdrawal_id".into(), json!(String::from_utf8_lossy(WITHDRAWAL_ID_DOMAIN_STR)));
    v.insert("const/tron_l2".into(), json!(String::from_utf8_lossy(TRON_L2_STATEMENT_DOMAIN_STR)));
    v.insert("const/eth_l2".into(), json!(String::from_utf8_lossy(ETH_L2_STATEMENT_DOMAIN_STR)));
    v.insert("const/evm_l2_chains".into(), json!(EVM_L2_VAULT_CHAINS));
    v.insert("const/l2_chains".into(), json!(L2_VAULT_CHAINS));
    v.insert("const/native_token".into(), json!(h(&NATIVE_ETH_TOKEN)));

    // Replay keys.
    for chain in CHAINS {
        let domain = phase_b_destination_domain(chain);
        for id in [0u64, 1, 7, 1 << 32, u64::MAX] {
            v.insert(format!("withdrawal_key/{chain}/{id}"), json!(h(&phase_b_withdrawal_key(&domain, &[0u8; 32], id))));
        }
    }

    // Withdrawal leaves: native (zero token) and token, small and huge amounts.
    let key = word(0x42);
    for (name, token) in [("native", [0u8; 20]), ("token", [0xAA; 20])] {
        for amount in [0u128, 1, 1_000_000, u64::MAX as u128, u128::MAX] {
            v.insert(
                format!("withdrawal_leaf/{name}/{amount}"),
                json!(h(&phase_b_withdrawal_leaf(&key, &token, &[0xBB; 20], amount))),
            );
        }
    }

    // Deposit leaves (Tron and Ethereum share one layout).
    let leaf = tron_deposit_leaf(&word(1), &[0xAA; 20], &[0xBB; 20], 25_000_000, &word(0xCC));
    assert_eq!(leaf, eth_deposit_leaf(&word(1), &[0xAA; 20], &[0xBB; 20], 25_000_000, &word(0xCC)));
    v.insert("deposit_leaf/token".into(), json!(h(&leaf)));
    v.insert(
        "deposit_leaf/native".into(),
        json!(h(&tron_deposit_leaf(&word(1), &NATIVE_TRX_TOKEN, &[0xBB; 20], u128::MAX, &word(0xCC)))),
    );

    // Deposit ids.
    v.insert(
        "deposit_id/token".into(),
        json!(h(&ace_defi_deposit_id_v1(&word(1), 11155111, &[0x55; 20], 3, &[0x22; 20], &[0xAA; 20], 25_000_000, &word(0xCC)))),
    );
    v.insert(
        "deposit_id/native".into(),
        json!(h(&ace_defi_deposit_id_v1(&word(2), 728126428, &[0x56; 20], 0, &[0x23; 20], &NATIVE_TRX_TOKEN, 1, &word(0xCD)))),
    );

    // Header digests, per destination, with and without a deposits root.
    let (block, state, wroot, droot) = (word(1), word(2), word(3), word(4));
    for chain in CHAINS {
        let domain = phase_b_destination_domain(chain);
        v.insert(
            format!("header_v2/{chain}"),
            json!(h(&phase_b_header_digest(122766, &domain, 5, 42, &block, &state, &wroot, &ace_defi::PhaseBVaultBinding::default()))),
        );
        for (label, deposits) in [("with_deposits", droot), ("zero_deposits", [0u8; 32])] {
            v.insert(
                format!("header_for_destination/{chain}/{label}"),
                json!(h(&phase_b_header_digest_for_destination(122766, &domain, 5, 42, &block, &state, &wroot, &deposits, &ace_defi::PhaseBVaultBinding::default()))),
            );
        }
        v.insert(
            format!("destination_kind/{chain}"),
            json!({
                "tron": is_tron_l2_destination(&domain),
                "evm": is_evm_l2_destination(&domain),
                "l2_vault": is_l2_vault_destination(&domain),
            }),
        );
    }
    let tron = phase_b_destination_domain("tron");
    v.insert("header_tron_l2".into(), json!(h(&tron_l2_header_digest(122766, &tron, 5, 42, &block, &state, &wroot, &droot, &ace_defi::PhaseBVaultBinding::default()))));
    let eth = phase_b_destination_domain("ethereum");
    v.insert("header_eth_l2".into(), json!(h(&eth_l2_header_digest(122766, &eth, 5, 42, &block, &state, &wroot, &droot, &ace_defi::PhaseBVaultBinding::default()))));
    // A destination outside the known set keeps the V2 digest.
    let other = phase_b_destination_domain("some-other-chain");
    v.insert(
        "header_for_destination/other".into(),
        json!(h(&phase_b_header_digest_for_destination(122766, &other, 5, 42, &block, &state, &wroot, &droot, &ace_defi::PhaseBVaultBinding::default()))),
    );
    v.insert(
        "destination_kind/other".into(),
        json!({"tron": is_tron_l2_destination(&other), "evm": is_evm_l2_destination(&other), "l2_vault": is_l2_vault_destination(&other)}),
    );

    // Per-voter attestation digests.
    let header = phase_b_header_digest(122766, &eth, 5, 42, &block, &state, &wroot, &ace_defi::PhaseBVaultBinding::default());
    for voter in [word(0x10), word(0x11)] {
        v.insert(format!("attestation/{}", h(&voter)), json!(h(&phase_b_attestation_digest(&header, &voter))));
    }

    // Empty trees.
    v.insert("empty_root/withdrawals".into(), json!(h(&phase_b_empty_root())));
    v.insert("empty_root/deposits".into(), json!(h(&phase_b_deposit_empty_root())));
    let zeros = phase_b_zero_hashes();
    let dzeros = phase_b_deposit_zero_hashes();
    for level in [0usize, 1, 2, 10, 19, 20] {
        v.insert(format!("zero_hash/withdrawals/{level}"), json!(h(&zeros[level])));
    }
    for level in [1usize, 2, 80, 159, 160] {
        v.insert(format!("zero_hash/deposits/{level}"), json!(h(&dzeros[level])));
    }
    v.insert("const/tree_depths".into(), json!([PHASE_B_TREE_DEPTH, PHASE_B_DEPOSIT_TREE_DEPTH]));

    // Merkle folding, both index forms.
    let proof: Vec<[u8; 32]> = (0u8..5).map(|i| [i + 1; 32]).collect();
    for index in [0u64, 1, 5, 31] {
        v.insert(format!("merkle_root/{index}"), json!(h(&phase_b_merkle_root([9; 32], &proof, index))));
    }
    let mut big = [0u8; 32];
    big[31] = 0b10110;
    big[12] = 1;
    v.insert("merkle_root_be".into(), json!(h(&phase_b_merkle_root_be([9; 32], &proof, &big))));
    v.insert("deposit_smt_index".into(), json!(h(&deposit_smt_index(&word(0xAB)))));

    check("phase_b_golden_pure.json", v);
}

// ───────────────────────── tree state ─────────────────────────

fn withdrawal(id: u64, asset: ExternalAsset, amount: u64, dest: Vec<u8>) -> WithdrawalRecord {
    WithdrawalRecord {
        withdrawal_id: id,
        intent_id: [0x11; 32],
        asset,
        amount: u128::from(amount),
        sender: AccountId::from_bytes([0x22; 32]),
        external_dest: dest,
        requested_at: 1,
        completed: false,
    }
}

fn vault_deposit(asset: ExternalAsset, token: [u8; 20], chain_id: u64, vault: [u8; 20], nonce: u64, amount: u128) -> DepositRecord {
    let (intent, sender) = ([0xAB; 32], [0x33; 20]);
    let recipient = AccountId::from_bytes([0x44; 32]);
    DepositRecord {
        deposit_id: ace_defi_deposit_id_v1(&intent, chain_id, &vault, nonce, &sender, &token, amount, recipient.as_bytes()),
        intent_id: intent,
        asset,
        amount,
        recipient,
        processed_at: 7,
        source_sender: sender.to_vec(),
        source_chain_id: chain_id,
        source_contract: vault.to_vec(),
        source_nonce: nonce,
    }
}

fn roots(state: &StateTree) -> Value {
    let mut out = serde_json::Map::new();
    for chain in CHAINS {
        let d = phase_b_destination_domain(chain);
        out.insert(
            chain.into(),
            json!({
                "withdrawals_root": h(&withdrawals_root(state, &d)),
                "leaf_count": leaf_count(state, &d),
                "deposits_root": h(&deposits_root(state, &d)),
                "deposit_leaf_count": deposit_leaf_count(state, &d),
            }),
        );
    }
    Value::Object(out)
}

#[test]
fn state_trees_are_frozen() {
    let mut v: BTreeMap<String, Value> = BTreeMap::new();
    let mut state = StateTree::new();
    v.insert("roots/empty".into(), roots(&state));

    // Table of how assets map to destinations today.
    let assets: Vec<(&str, ExternalAsset)> = vec![
        ("erc20", ExternalAsset::Erc20([0x44; 20])),
        ("bep20", ExternalAsset::Bep20([0x45; 20])),
        ("trc20", ExternalAsset::Trc20([0x46; 20])),
        ("native_ethereum", ExternalAsset::Native(ExternalChain::Ethereum)),
        ("native_bsc", ExternalAsset::Native(ExternalChain::Bsc)),
        ("native_base", ExternalAsset::Native(ExternalChain::Base)),
        ("native_tron", ExternalAsset::Native(ExternalChain::Tron)),
        ("native_solana", ExternalAsset::Native(ExternalChain::Solana)),
        ("spl", ExternalAsset::SplToken([0x47; 32])),
        ("native_bitcoin", ExternalAsset::Native(ExternalChain::Bitcoin)),
    ];
    for (name, asset) in &assets {
        v.insert(
            format!("destination/{name}"),
            match phase_b_destination(asset) {
                Some(d) => json!({"chain": d.name, "domain": h(&d.domain), "token": h(&d.token)}),
                None => Value::Null,
            },
        );
    }

    // Withdrawals go through the same indexing ACE does, which appends the Phase B leaf on first index.
    // One id counter is shared across destinations.
    for (id, (_, asset)) in assets.iter().take(7).enumerate() {
        let rec = withdrawal(id as u64, asset.clone(), 1_000 + id as u64, vec![0x30 + id as u8; 20]);
        index_withdrawal_record(&mut state, &rec).unwrap();
    }
    for (id, amount) in [(7u64, 5u64), (8, 6)] {
        index_withdrawal_record(&mut state, &withdrawal(id, ExternalAsset::Erc20([0x44; 20]), amount, vec![0x3F; 20])).unwrap();
    }
    let after_withdrawals = roots(&state);
    // Indexing the same withdrawal again must not add a second leaf.
    index_withdrawal_record(&mut state, &withdrawal(0, ExternalAsset::Erc20([0x44; 20]), 1_000, vec![0x30; 20])).unwrap();
    assert_eq!(roots(&state), after_withdrawals);
    v.insert("roots/after_withdrawals".into(), after_withdrawals.clone());

    // Before activation, non-EVM assets leave no trace: no leaf, no root change.
    for (name, asset, dest) in [
        ("native_solana", ExternalAsset::Native(ExternalChain::Solana), vec![0x51; 32]),
        ("spl", ExternalAsset::SplToken([0x47; 32]), vec![0x52; 32]),
        ("native_bitcoin", ExternalAsset::Native(ExternalChain::Bitcoin), vec![0x00, 0x14]),
    ] {
        index_withdrawal_record(&mut state, &withdrawal(100, asset, 9, dest)).unwrap();
        assert!(withdrawal_proof(&state, 100).unwrap().is_none(), "{name} withdrawal must not have a Phase B proof");
        assert_eq!(roots(&state), after_withdrawals, "{name} withdrawal must not move any root");
    }

    // Proofs for every appended withdrawal, as ACE serves them.
    for id in 0..9u64 {
        let proof = withdrawal_proof(&state, id).unwrap();
        assert!(proof.is_some(), "withdrawal {id} should have a Phase B proof");
        v.insert(format!("withdrawal_proof/{id}"), serde_json::to_value(proof).unwrap());
    }
    v.insert(
        "withdrawal_proof/unknown".into(),
        serde_json::to_value(withdrawal_proof(&state, 999).unwrap()).unwrap(),
    );

    // Deposits: Tron, Ethereum and BSC vault deposits enter the deposits trees.
    let deposits = [
        vault_deposit(ExternalAsset::Native(ExternalChain::Tron), NATIVE_TRX_TOKEN, 728126428, [0x55; 20], 0, 1_000_000),
        vault_deposit(ExternalAsset::Native(ExternalChain::Tron), NATIVE_TRX_TOKEN, 728126428, [0x55; 20], 1, 2_000_000),
        vault_deposit(ExternalAsset::Native(ExternalChain::Ethereum), NATIVE_ETH_TOKEN, 11155111, [0x66; 20], 0, 1_000_000_000_000_000),
        vault_deposit(ExternalAsset::Native(ExternalChain::Bsc), NATIVE_ETH_TOKEN, 97, [0x77; 20], 0, 3_000),
        vault_deposit(ExternalAsset::Erc20([0x88; 20]), [0x88; 20], 11155111, [0x66; 20], 1, 25_000_000),
    ];
    let mut deposit_indexes = Vec::new();
    for d in &deposits {
        deposit_indexes.push(record_deposit(&mut state, d).unwrap());
    }
    v.insert("deposit_indexes".into(), json!(deposit_indexes));
    assert_eq!(record_deposit(&mut state, &deposits[0]).unwrap(), None, "re-recording is a no-op");
    let after_deposits = roots(&state);
    v.insert("roots/after_deposits".into(), after_deposits.clone());

    // A legacy BridgeDeposit-shaped record (no vault preimage) is skipped.
    let mut legacy = deposits[2].clone();
    legacy.source_chain_id = 0;
    legacy.source_contract.clear();
    legacy.source_sender.clear();
    assert_eq!(record_deposit(&mut state, &legacy).unwrap(), None);
    // Before activation, a Solana vault deposit is refused (it must not mint without a leaf).
    let mut sol = deposits[2].clone();
    sol.asset = ExternalAsset::SplToken([0x47; 32]);
    sol.deposit_id = [0x61; 32];
    sol.source_sender = vec![0x62; 32];
    sol.source_contract = vec![0x63; 32];
    assert!(record_deposit(&mut state, &sol).is_err());
    assert_eq!(roots(&state), after_deposits, "skipped deposits must not move any root");

    // Deposit proofs and an exclusion proof against the live trees.
    for (i, d) in deposits.iter().enumerate() {
        v.insert(
            format!("deposit_proof/{i}"),
            serde_json::to_value(deposit_proof(&state, d.deposit_id).unwrap()).unwrap(),
        );
    }
    v.insert(
        "deposit_exclusion_proof/absent".into(),
        serde_json::to_value(deposit_exclusion_proof(&state, [0x99; 32]).unwrap()).unwrap(),
    );

    check("phase_b_golden_state.json", v);
}
