//! The relayer's Solana driver against a real `solana-test-validator` running the
//! real `ace-sol-vault` program: rooted event scan, `pool`, `commit` with an
//! Ed25519 quorum, and `mark_minted`, all built by `solana_vault.rs`.
//!
//! Needs a validator with the program preloaded. Run it through
//! `ace-defi-contracts/solana/run-relayer-e2e.sh`.

use std::time::{Duration, Instant};

use ace_defi::phase_b_accumulator as acc;
use ace_defi::phase_b_egress::{
    phase_b_destination_domain, phase_b_header_digest_for_destination, phase_b_withdrawal_key,
};
use ace_defi::types::{DepositRecord, ExternalAsset, WithdrawalRecord};
use ace_defi::{
    DestinationProfile, DestinationRegistry, PhaseBEgressStatement, PhaseBReleaseProof,
};
use ace_defi_relayer::solana_egress::execute_solana_withdrawal;
use ace_defi_relayer::solana_vault::*;
use ace_model::account::AccountId;
use ace_model::state_tree::StateTree;
use ed25519_dalek::{Signer, SigningKey};
use serde_json::json;
use tiny_keccak::{Hasher, Keccak};

const PROGRAM: &str = "Acefq3ePWY94uL7mp4ZtaKdJtV4yp7wH23yFPsAyYANg";
const TOKEN_PROGRAM: &str = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
const ATA_PROGRAM: &str = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL";
const SYSTEM: [u8; 32] = [0u8; 32];

fn keccak(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Keccak::v256();
    for p in parts {
        hasher.update(p);
    }
    let mut out = [0u8; 32];
    hasher.finalize(&mut out);
    out
}

fn u256(v: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[24..].copy_from_slice(&v.to_be_bytes());
    out
}

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn pk(k: &SigningKey) -> [u8; 32] {
    k.verifying_key().to_bytes()
}

fn ata(owner: &[u8; 32], mint: &[u8; 32]) -> [u8; 32] {
    let token = pubkey(TOKEN_PROGRAM).unwrap();
    find_program_address(&[owner, &token, mint], &pubkey(ATA_PROGRAM).unwrap()).0
}

fn ix(program: &str, accounts: Vec<AccountMeta>, data: Vec<u8>) -> Instruction {
    Instruction {
        program_id: pubkey(program).unwrap(),
        accounts,
        data,
    }
}

fn borsh_validators(out: &mut Vec<u8>, validators: &[([u8; 32], [u8; 32], u64)]) {
    out.extend_from_slice(&(validators.len() as u32).to_le_bytes());
    for (ace_id, attestor, stake) in validators {
        out.extend_from_slice(ace_id);
        out.extend_from_slice(attestor);
        out.extend_from_slice(&stake.to_le_bytes());
    }
}

#[tokio::test]
#[ignore = "needs a solana-test-validator with ace-sol-vault preloaded; see run-relayer-e2e.sh"]
async fn relayer_drives_deposit_pool_commit_mark_minted() {
    let rpc = std::env::var("SOLANA_E2E_RPC").unwrap_or_else(|_| "http://127.0.0.1:8899".into());
    let program_id = pubkey(PROGRAM).unwrap();
    // Writes and state reads use `confirmed`; event scanning uses `finalized`
    // (rooted), exactly as in production.
    let client = SolanaVaultClient::new(rpc.clone(), program_id, "confirmed");
    let rooted = SolanaVaultClient::new(rpc, program_id, "finalized");

    let payer = key(1);
    let payer_pk = pk(&payer);
    let sig = client
        .rpc(
            "requestAirdrop",
            json!([pubkey_str(&payer_pk), 20_000_000_000u64]),
        )
        .await
        .unwrap();
    // Airdrop is confirmed through the normal send path below; wait for the balance.
    let started = Instant::now();
    loop {
        let bal = client
            .rpc(
                "getBalance",
                json!([pubkey_str(&payer_pk), {"commitment": "confirmed"}]),
            )
            .await
            .unwrap();
        if bal["value"].as_u64().unwrap_or(0) > 0 {
            break;
        }
        assert!(
            started.elapsed() < Duration::from_secs(30),
            "airdrop {sig} never landed"
        );
        tokio::time::sleep(Duration::from_millis(300)).await;
    }

    // ── token ──
    let mint_key = key(2);
    let mint = pk(&mint_key);
    let token_program = pubkey(TOKEN_PROGRAM).unwrap();
    let ata_program = pubkey(ATA_PROGRAM).unwrap();
    let payer_ata = ata(&payer_pk, &mint);
    let mut create_account = vec![0, 0, 0, 0];
    create_account.extend_from_slice(&1_461_600u64.to_le_bytes()); // rent for a mint
    create_account.extend_from_slice(&82u64.to_le_bytes());
    create_account.extend_from_slice(&token_program);
    let mut init_mint = vec![0u8, 6];
    init_mint.extend_from_slice(&payer_pk);
    init_mint.push(0);
    let mut mint_to = vec![7u8];
    mint_to.extend_from_slice(&1_000_000_000u64.to_le_bytes());
    client
        .send(
            &[&payer, &mint_key],
            &[
                Instruction {
                    program_id: SYSTEM,
                    accounts: vec![
                        AccountMeta::new(payer_pk, true),
                        AccountMeta::new(mint, true),
                    ],
                    data: create_account,
                },
                Instruction {
                    program_id: token_program,
                    accounts: vec![
                        AccountMeta::new(mint, false),
                        AccountMeta::readonly(
                            pubkey("SysvarRent111111111111111111111111111111111").unwrap(),
                            false,
                        ),
                    ],
                    data: init_mint,
                },
                Instruction {
                    program_id: ata_program,
                    accounts: vec![
                        AccountMeta::new(payer_pk, true),
                        AccountMeta::new(payer_ata, false),
                        AccountMeta::readonly(payer_pk, false),
                        AccountMeta::readonly(mint, false),
                        AccountMeta::readonly(SYSTEM, false),
                        AccountMeta::readonly(token_program, false),
                    ],
                    data: vec![],
                },
                Instruction {
                    program_id: token_program,
                    accounts: vec![
                        AccountMeta::new(mint, false),
                        AccountMeta::new(payer_ata, false),
                        AccountMeta::readonly(payer_pk, true),
                    ],
                    data: mint_to,
                },
            ],
        )
        .await
        .expect("token setup");

    // ── vault ──
    let committee: Vec<SigningKey> = (10..13).map(key).collect();
    let validators: Vec<([u8; 32], [u8; 32], u64)> = committee
        .iter()
        .enumerate()
        .map(|(i, k)| ([0xA0 + i as u8; 32], pk(k), 10u64))
        .collect();
    let (ace_chain_id, destination) = (122_766u64, "solana");
    let ace_genesis_hash = [0x6Eu8; 32];
    let vault = vault_pda(&program_id);
    let vault_ata = ata(&vault, &mint);
    let token_config = find_program_address(&[b"token", &mint], &program_id).0;

    let mut init = ix_discriminator("initialize").to_vec();
    init.extend_from_slice(&ace_chain_id.to_le_bytes());
    init.extend_from_slice(&ace_genesis_hash);
    init.extend_from_slice(&(destination.len() as u32).to_le_bytes());
    init.extend_from_slice(destination.as_bytes());
    for delay in [1i64, 3_600, 3_600, 86_400] {
        init.extend_from_slice(&delay.to_le_bytes());
    }
    init.extend_from_slice(&1u64.to_le_bytes()); // epoch
    init.extend_from_slice(&6_667u64.to_le_bytes());
    borsh_validators(&mut init, &validators);
    client
        .send(
            &[&payer],
            &[Instruction {
                program_id,
                accounts: vec![
                    AccountMeta::new(vault, false),
                    AccountMeta::new(payer_pk, true),
                    AccountMeta::readonly(SYSTEM, false),
                ],
                data: init,
            }],
        )
        .await
        .expect("initialize");
    let mut scale = ix_discriminator("set_token_scale").to_vec();
    scale.extend_from_slice(&1u64.to_le_bytes());
    client
        .send(
            &[&payer],
            &[Instruction {
                program_id,
                accounts: vec![
                    AccountMeta::readonly(vault, false),
                    AccountMeta::new(token_config, false),
                    AccountMeta::readonly(mint, false),
                    AccountMeta::new(vault_ata, false),
                    AccountMeta::new(payer_pk, true),
                    AccountMeta::readonly(token_program, false),
                    AccountMeta::readonly(ata_program, false),
                    AccountMeta::readonly(SYSTEM, false),
                ],
                data: scale,
            }],
        )
        .await
        .expect("set_token_scale");

    let state = client.vault_state().await.expect("vault state");
    assert_eq!(state.validators.len(), 3);
    assert_eq!(state.epoch, 1);
    assert_eq!(state.ace_chain_id, ace_chain_id);
    assert_eq!(state.ace_genesis_hash, ace_genesis_hash);

    // ── deposit (what a user would send from Phantom) ──
    let (intent, ace_recipient, amount) = ([0x11u8; 32], [0xACu8; 32], 25_000_000u64);
    let deposit_id = keccak(&[
        b"ACE_DEFI_DEPOSIT_SOL_V1",
        &program_id,
        &intent,
        &payer_pk,
        &mint,
        &u256(amount),
        &ace_recipient,
    ]);
    let lock = find_program_address(&[b"deposit", &deposit_id], &program_id).0;
    let mut dep = ix_discriminator("deposit").to_vec();
    dep.extend_from_slice(&deposit_id);
    dep.extend_from_slice(&amount.to_le_bytes());
    dep.extend_from_slice(&intent);
    dep.extend_from_slice(&ace_recipient);
    client
        .send(
            &[&payer],
            &[Instruction {
                program_id,
                accounts: vec![
                    AccountMeta::new(vault, false),
                    AccountMeta::readonly(token_config, false),
                    AccountMeta::readonly(mint, false),
                    AccountMeta::new(vault_ata, false),
                    AccountMeta::new(payer_ata, false),
                    AccountMeta::new(lock, false),
                    AccountMeta::new(payer_pk, true),
                    AccountMeta::readonly(token_program, false),
                    AccountMeta::readonly(SYSTEM, false),
                    AccountMeta::readonly(event_authority_pda(&program_id), false),
                    AccountMeta::readonly(program_id, false),
                ],
                data: dep,
            }],
        )
        .await
        .expect("deposit");

    // ── 1. rooted scan sees the DepositEvent (wait for finalization, ~32 slots) ──
    let started = Instant::now();
    let deposit_event = loop {
        let slot = rooted.slot().await.unwrap();
        let events = rooted.scan_events(0, slot).await.unwrap();
        if let Some((_, VaultEvent::Deposit(e))) = events
            .iter()
            .find(|(_, e)| matches!(e, VaultEvent::Deposit(_)))
        {
            break e.clone();
        }
        assert!(
            started.elapsed() < Duration::from_secs(120),
            "deposit never finalized"
        );
        tokio::time::sleep(Duration::from_secs(2)).await;
    };
    assert_eq!(deposit_event.deposit_id, deposit_id);
    assert_eq!(deposit_event.amount, amount);
    assert_eq!(deposit_event.ace_recipient, ace_recipient);
    assert_eq!(deposit_event.user, payer_pk);
    assert_eq!(deposit_event.mint, mint);

    // ── 2. pool ──
    client
        .send(&[&payer], &[pool_instruction(&program_id, &deposit_id)])
        .await
        .expect("pool");
    let started = Instant::now();
    loop {
        let slot = rooted.slot().await.unwrap();
        let events = rooted.scan_events(0, slot).await.unwrap();
        if events
            .iter()
            .any(|(_, e)| matches!(e, VaultEvent::Pooled(p) if p.deposit_id == deposit_id))
        {
            break;
        }
        assert!(
            started.elapsed() < Duration::from_secs(120),
            "pooled event never finalized"
        );
        tokio::time::sleep(Duration::from_secs(2)).await;
    }

    // ── 3. ACE side, built by ACE's own consensus code ──
    // The deposit ACE minted for, a withdrawal of 10 USDC to a fresh wallet, and the header the
    // validators sign: all produced by `ace-defi`, then checked by the real vault program below.
    let domain = phase_b_destination_domain("solana");
    assert_eq!(
        state.destination_domain, domain,
        "the vault and ACE name the same destination"
    );
    let mut ace = StateTree::new();
    DestinationRegistry::register(
        &mut ace,
        &DestinationProfile {
            chain_name: "solana".into(),
            address_len: 32,
            leaf_scheme: ace_defi::destination::LEAF_SCHEME_WORD32,
            statement_domain: keccak(&[b"ACE-SOL-L2-COMMIT-V1"]),
            sig_scheme: ace_defi::destination::SIG_SCHEME_ED25519,
            tx_hash_scheme: ace_defi::destination::TX_HASH_SCHEME_SHA256_SIGNATURE,
            deposit_tree: true,
        },
    )
    .unwrap();
    // The founder registers this vault's id for `solana`, so ACE keys its withdrawals to it.
    ace_defi::chain_registry::ChainRegistry::set_vault(&mut ace, ace_defi::types::ExternalChain::Solana.id(), vault_id(&program_id))
        .unwrap();
    // ACE re-derives the deposit id from the vault preimage, so this also proves ACE and the
    // program agree on how a Solana deposit id is formed.
    let deposit = DepositRecord {
        deposit_id,
        intent_id: intent,
        asset: ExternalAsset::SplToken(mint),
        amount: amount as u128,
        recipient: AccountId::from_bytes(ace_recipient),
        processed_at: 1,
        source_sender: payer_pk.to_vec(),
        source_chain_id: 0,
        source_contract: program_id.to_vec(),
        source_nonce: 0,
    };
    assert_eq!(
        acc::record_deposit(&mut ace, &deposit).unwrap(),
        Some(0),
        "ACE accepts the vault's deposit"
    );

    let recipient_key = key(3);
    let recipient = pk(&recipient_key);
    let withdrawal_amount = 10_000_000u64;
    let record = WithdrawalRecord {
        withdrawal_id: 0,
        intent_id: [0; 32],
        asset: ExternalAsset::SplToken(mint),
        amount: withdrawal_amount as u128,
        sender: AccountId::from_bytes([9; 32]),
        external_dest: recipient.to_vec(),
        requested_at: 1,
        completed: false,
    };
    ace_defi::wire::index_withdrawal_record(&mut ace, &record).unwrap();
    let withdrawals_root = acc::withdrawals_root(&ace, &domain);
    let deposits_root = acc::deposits_root(&ace, &domain);
    let withdrawal_key = phase_b_withdrawal_key(&domain, &vault_id(&program_id), 0);
    assert_eq!(acc::leaf_count(&ace, &domain), 1);

    let cert = SolCertificate {
        epoch: 1,
        height: 42,
        block_hash: [1; 32],
        state_root: [2; 32],
        withdrawals_root,
        deposits_root,
        ace_timestamp_ms: 1_000,
    };
    let binding = ace_defi::PhaseBVaultBinding {
        ace_genesis_hash,
        vault_id: vault_id(&program_id),
        ace_timestamp_ms: cert.ace_timestamp_ms,
    };
    // ACE's statement, the relayer's recomputation and the program's must be one digest.
    let header = phase_b_header_digest_for_destination(
        ace_chain_id,
        &domain,
        cert.epoch,
        cert.height,
        &cert.block_hash,
        &cert.state_root,
        &cert.withdrawals_root,
        &cert.deposits_root,
        &binding,
    );
    assert_eq!(
        header,
        header_digest(ace_chain_id, &state.ace_genesis_hash, &state.destination_domain, &vault_id(&program_id), &cert)
    );
    let votes: Vec<([u8; 32], [u8; 64])> = committee
        .iter()
        .enumerate()
        .map(|(i, k)| {
            let id = [0xA0 + i as u8; 32];
            (
                id,
                ace_defi::phase_b_ed25519::sign_ed25519_attestation(k, &header, &id),
            )
        })
        .collect();
    let attestations = select_attestations(&state, &vault_id(&program_id), &cert, &votes).expect("quorum");
    assert_eq!(attestations.len(), 3); // 2 of 3 equal stakes is below 66.67%
    client
        .send(
            &[&payer],
            &[
                compute_budget_instruction(400_000),
                ed25519_instruction(&attestations),
                commit_instruction(&program_id, &cert),
            ],
        )
        .await
        .expect("commit");
    let committed = client.vault_state().await.unwrap();
    assert_eq!(committed.last_commit_height, 42);
    assert_eq!(committed.last_deposits_root, deposits_root);

    // A quorum short by one signature is refused by the program, not just locally.
    let mut stale = cert.clone();
    stale.height = 43;
    let header2 = header_digest(ace_chain_id, &state.ace_genesis_hash, &state.destination_domain, &vault_id(&program_id), &stale);
    let two: Vec<SolAttestation> = committee[..2]
        .iter()
        .enumerate()
        .map(|(i, k)| {
            let id = [0xA0 + i as u8; 32];
            let message = attestation_digest(&header2, &id);
            SolAttestation {
                attestor: pk(k),
                message,
                signature: k.sign(&message).to_bytes(),
            }
        })
        .collect();
    let err = client
        .send(
            &[&payer],
            &[
                compute_budget_instruction(400_000),
                ed25519_instruction(&two),
                commit_instruction(&program_id, &stale),
            ],
        )
        .await
        .expect_err("two of three must not commit");
    assert!(
        err.to_string().contains("BadQuorum"),
        "unexpected error: {err}"
    );

    // ── 4. mark_minted with the proof ACE serves for the deposit ──
    let deposit_proof = acc::deposit_proof(&ace, deposit_id)
        .unwrap()
        .expect("ACE proves the deposit");
    assert!(deposit_proof.occupied);
    let siblings: Vec<[u8; 32]> = deposit_proof
        .proof
        .iter()
        .map(|n| {
            hex::decode(n.trim_start_matches("0x"))
                .unwrap()
                .try_into()
                .unwrap()
        })
        .collect();
    let proof = compress_proof(&siblings).unwrap();
    client
        .send(
            &[&payer],
            &[
                compute_budget_instruction(400_000),
                mark_minted_instruction(&program_id, &deposit_id, &proof),
            ],
        )
        .await
        .expect("mark_minted");
    let lock_data = client
        .account_data(&lock)
        .await
        .unwrap()
        .expect("lock account");
    assert_eq!(
        lock_data[8 + 32 + 32 + 8 + 32 + 32 + 8 + 8 + 8],
        1,
        "status Pooled"
    );
    assert_eq!(
        lock_data[8 + 32 + 32 + 8 + 32 + 32 + 8 + 8 + 8 + 1],
        1,
        "minted"
    );

    // ── 5. egress: the real `execute_solana_withdrawal` against a fake ACE node ──
    let hx = |b: &[u8; 32]| format!("0x{}", hex::encode(b));
    let proof = PhaseBReleaseProof {
        statement: PhaseBEgressStatement {
            ace_chain_id,
            destination: "solana".into(),
            destination_domain: hx(&domain),
            height: cert.height,
            block_hash: hx(&cert.block_hash),
            state_root: hx(&cert.state_root),
            withdrawals_root: hx(&withdrawals_root),
            deposits_root: hx(&deposits_root),
            deposit_leaf_count: acc::deposit_leaf_count(&ace, &domain),
            leaf_count: acc::leaf_count(&ace, &domain),
            finality: "Hard".into(),
        },
        // The proof exactly as ACE's `ace_getPhaseBWithdrawalProof` serves it.
        withdrawal: acc::withdrawal_proof(&ace, 0)
            .unwrap()
            .expect("ACE proves the withdrawal"),
    };
    let ace_url = fake_ace(serde_json::to_value(&proof).unwrap()).await;
    std::env::set_var("ACE_DEFI_EGRESS_PRIVATE_KEY_SOLANA", hex::encode([1u8; 32]));
    let record = WithdrawalRecord {
        withdrawal_id: 0,
        intent_id: [0; 32],
        asset: ExternalAsset::SplToken(mint),
        amount: withdrawal_amount as u128,
        sender: AccountId::from_bytes([9; 32]),
        external_dest: recipient.to_vec(),
        requested_at: 1,
        completed: false,
    };
    let recipient_ata = ata(&recipient, &mint);
    assert!(
        !client.account_exists(&recipient_ata).await.unwrap(),
        "recipient starts without a token account"
    );

    let rpc_url =
        std::env::var("SOLANA_E2E_RPC").unwrap_or_else(|_| "http://127.0.0.1:8899".into());
    let mut prepared = Vec::new();
    let paid = execute_solana_withdrawal(&rpc_url, Some(PROGRAM), &ace_url, &record, &mut |h| {
        prepared.push(h.tx_hash);
        Ok(())
    })
    .await
    .expect("release");
    assert!(paid.success);
    assert_eq!(
        prepared,
        vec![paid.tx_hash.clone()],
        "the tx hash is reported only once, after finality"
    );
    assert_eq!(
        token_balance(&client, &recipient_ata).await,
        withdrawal_amount,
        "recipient was paid"
    );
    assert_eq!(
        token_balance(&client, &vault_ata).await,
        amount - withdrawal_amount,
        "vault paid out of the lock"
    );
    assert!(client
        .account_exists(&released_pda(&program_id, &withdrawal_key))
        .await
        .unwrap());

    // Running it again (as after a crash before ACE heard back) must not pay twice.
    let mut again = Vec::new();
    let repeat = execute_solana_withdrawal(&rpc_url, Some(PROGRAM), &ace_url, &record, &mut |h| {
        again.push(h.tx_hash);
        Ok(())
    })
    .await
    .expect("idempotent re-run");
    assert_eq!(repeat.tx_hash, paid.tx_hash, "same transaction digest");
    assert_eq!(
        token_balance(&client, &recipient_ata).await,
        withdrawal_amount,
        "no second payout"
    );
    assert_eq!(
        token_balance(&client, &vault_ata).await,
        amount - withdrawal_amount
    );

    // A proof for a different payout is refused before anything is sent.
    let mut forged = record.clone();
    forged.amount += 1;
    assert!(
        execute_solana_withdrawal(&rpc_url, Some(PROGRAM), &ace_url, &forged, &mut |_| Ok(()))
            .await
            .is_err()
    );
}

async fn token_balance(client: &SolanaVaultClient, account: &[u8; 32]) -> u64 {
    let data = client
        .account_data(account)
        .await
        .unwrap()
        .expect("token account");
    u64::from_le_bytes(data[64..72].try_into().unwrap())
}

/// A one-purpose JSON-RPC server that answers `ace_getPhaseBWithdrawalProof` with `proof`.
async fn fake_ace(proof: serde_json::Value) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let proof = proof.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                // Read headers, then the Content-Length body.
                let (header_end, length) = loop {
                    let n = socket.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
                        let len = head
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length:"))
                            .and_then(|v| v.trim().parse::<usize>().ok())
                            .unwrap_or(0);
                        break (end + 4, len);
                    }
                };
                while buf.len() < header_end + length {
                    let n = socket.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                let request: serde_json::Value =
                    serde_json::from_slice(&buf[header_end..]).unwrap_or_default();
                let result = match request["method"].as_str() {
                    Some("ace_getPhaseBWithdrawalProof") => proof,
                    _ => serde_json::Value::Null,
                };
                let body =
                    json!({"jsonrpc": "2.0", "id": request["id"], "result": result}).to_string();
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    url
}
