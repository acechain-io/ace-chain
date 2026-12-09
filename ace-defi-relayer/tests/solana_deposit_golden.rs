//! Golden vector for a client-side Solana vault `deposit` transaction.
//!
//! Browser clients build the same message in TypeScript. This test builds it
//! with the relayer's encoders (the ones the on-chain end-to-end test proves
//! against the real program) and compares it to the fixture in
//! `tests/fixtures/`; client repositories copy that file and compare their own
//! output to it.
//! Regenerate with `UPDATE_FIXTURE=1 cargo test -p ace-defi-relayer --test solana_deposit_golden`.

use ace_defi_relayer::solana_vault::*;
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use tiny_keccak::{Hasher, Keccak};

const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/solana_deposit.fixture.json"
);
const TOKEN_PROGRAM: &str = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
const ATA_PROGRAM: &str = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL";

fn keccak(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Keccak::v256();
    for p in parts {
        h.update(p);
    }
    let mut out = [0u8; 32];
    h.finalize(&mut out);
    out
}

fn ata(owner: &[u8; 32], mint: &[u8; 32]) -> [u8; 32] {
    find_program_address(
        &[owner, &pubkey(TOKEN_PROGRAM).unwrap(), mint],
        &pubkey(ATA_PROGRAM).unwrap(),
    )
    .0
}

fn fixture() -> Value {
    let program_id = pubkey("Acefq3ePWY94uL7mp4ZtaKdJtV4yp7wH23yFPsAyYANg").unwrap();
    let payer = SigningKey::from_bytes(&[7; 32]);
    let payer_pk = payer.verifying_key().to_bytes();
    let mint = [0x42u8; 32];
    let (amount, intent, ace_recipient, blockhash) = (25_000_000u64, [0x11u8; 32], [0xACu8; 32], [0x99u8; 32]);

    let mut amount_word = [0u8; 32];
    amount_word[24..].copy_from_slice(&amount.to_be_bytes());
    let deposit_id = keccak(&[
        b"ACE_DEFI_DEPOSIT_SOL_V1",
        &program_id,
        &intent,
        &payer_pk,
        &mint,
        &amount_word,
        &ace_recipient,
    ]);

    let vault = vault_pda(&program_id);
    let token_config = find_program_address(&[b"token", &mint], &program_id).0;
    let lock = lock_pda(&program_id, &deposit_id);
    let vault_token = ata(&vault, &mint);
    let depositor_token = ata(&payer_pk, &mint);
    let token_program = pubkey(TOKEN_PROGRAM).unwrap();
    let event_authority = event_authority_pda(&program_id);

    let mut data = ix_discriminator("deposit").to_vec();
    data.extend_from_slice(&deposit_id);
    data.extend_from_slice(&amount.to_le_bytes());
    data.extend_from_slice(&intent);
    data.extend_from_slice(&ace_recipient);
    let ix = Instruction {
        program_id,
        accounts: vec![
            AccountMeta::new(vault, false),
            AccountMeta::readonly(token_config, false),
            AccountMeta::readonly(mint, false),
            AccountMeta::new(vault_token, false),
            AccountMeta::new(depositor_token, false),
            AccountMeta::new(lock, false),
            AccountMeta::new(payer_pk, true),
            AccountMeta::readonly(token_program, false),
            AccountMeta::readonly([0u8; 32], false),
            AccountMeta::readonly(event_authority, false),
            AccountMeta::readonly(program_id, false),
        ],
        data,
    };
    let tx = build_legacy_tx(&[&payer], &[ix], blockhash);
    let message = &tx[1 + 64..];
    let b58 = |k: &[u8; 32]| pubkey_str(k);
    let h = |b: &[u8]| format!("0x{}", hex::encode(b));
    // The ACE-side oAsset withdrawal the web client submits to take USDC back to Solana.
    let (withdraw_nonce, withdraw_amount, canonical, recipient) = (9u64, 7_000_000u64, [0xC1u8; 32], [0x5Eu8; 32]);
    let withdraw_payload = ace_defi::wire::build_oasset_withdraw_payload(
        withdraw_nonce,
        intent,
        ace_defi::CanonicalAssetId(canonical),
        withdraw_amount,
        &ace_defi::ExternalAsset::SplToken(mint),
        &recipient,
    )
    .unwrap();
    json!({
        "withdraw_nonce": withdraw_nonce.to_string(),
        "withdraw_amount": withdraw_amount.to_string(),
        "withdraw_canonical": h(&canonical),
        "withdraw_recipient": b58(&recipient),
        "withdraw_payload": h(&withdraw_payload),
        "program_id": b58(&program_id),
        "payer": b58(&payer_pk),
        "mint": b58(&mint),
        "amount": amount.to_string(),
        "intent": h(&intent),
        "ace_recipient": h(&ace_recipient),
        "blockhash": h(&blockhash),
        "deposit_id": h(&deposit_id),
        "vault": b58(&vault),
        "token_config": b58(&token_config),
        "lock": b58(&lock),
        "vault_token": b58(&vault_token),
        "depositor_token": b58(&depositor_token),
        "event_authority": b58(&event_authority),
        "message": h(message),
    })
}

#[test]
fn web_client_fixture_matches_the_relayer_encoders() {
    let expected = fixture();
    if std::env::var("UPDATE_FIXTURE").as_deref() == Ok("1") {
        std::fs::write(FIXTURE, serde_json::to_string_pretty(&expected).unwrap() + "\n").unwrap();
    }
    let on_disk: Value = serde_json::from_slice(&std::fs::read(FIXTURE).expect("fixture file")).unwrap();
    assert_eq!(on_disk, expected, "fixture is stale; rerun with UPDATE_FIXTURE=1");
}
