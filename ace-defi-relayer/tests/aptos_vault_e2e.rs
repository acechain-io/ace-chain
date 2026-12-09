//! The relayer's Aptos driver against a local Aptos node running the real `ace_aptos_vault` module:
//! deposit, pool, commit with an Ed25519 quorum, mark_minted and release, with the trees, proofs and header
//! produced by ACE's own consensus code.
//!
//! Needs a localnet with the vault and a test token published. Run it through
//! `ace-defi-contracts/aptos/run-aptos-e2e.sh`.

use std::time::Duration;

use ace_defi::phase_b_accumulator as acc;
use ace_defi::phase_b_egress::{
    phase_b_destination_domain, phase_b_header_digest_for_destination, phase_b_withdrawal_key,
    word32_deposit_id,
};
use ace_defi::types::{DepositRecord, ExternalAsset, WithdrawalRecord};
use ace_defi::{
    DestinationProfile, DestinationRegistry, PhaseBEgressStatement, PhaseBReleaseProof,
};
use ace_defi_relayer::aptos_egress::execute_aptos_withdrawal;
use ace_defi_relayer::aptos_vault::*;
use ace_model::account::AccountId;
use ace_model::state_tree::StateTree;
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use tiny_keccak::{Hasher, Keccak};

fn keccak(data: &[u8]) -> [u8; 32] {
    let mut hasher = Keccak::v256();
    hasher.update(data);
    let mut out = [0u8; 32];
    hasher.finalize(&mut out);
    out
}

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn addr(k: &SigningKey) -> [u8; 32] {
    account_address(&k.verifying_key().to_bytes())
}

fn call(
    module_address: [u8; 32],
    module: &str,
    function: &str,
    args: Vec<Vec<u8>>,
) -> EntryFunction {
    EntryFunction {
        module_address,
        module_name: module.into(),
        function: function.into(),
        args,
    }
}

fn u64_vec(values: &[u64]) -> Vec<u8> {
    let mut out = vec![values.len() as u8];
    for v in values {
        out.extend_from_slice(&v.to_le_bytes());
    }
    out
}

async fn view(node: &str, function: &str, type_args: Value, args: Value) -> Value {
    let response = reqwest::Client::new()
        .post(format!("{node}/view"))
        .json(&json!({"function": function, "type_arguments": type_args, "arguments": args}))
        .send()
        .await
        .unwrap();
    assert!(response.status().is_success(), "view {function} failed");
    response.json().await.unwrap()
}

async fn balance(node: &str, owner: &[u8; 32], metadata: &[u8; 32]) -> u64 {
    let body = view(
        node,
        "0x1::primary_fungible_store::balance",
        json!(["0x1::fungible_asset::Metadata"]),
        json!([address_hex(owner), address_hex(metadata)]),
    )
    .await;
    body[0].as_str().unwrap().parse().unwrap()
}

async fn fund(faucet: &str, account: &[u8; 32]) {
    let response = reqwest::Client::new()
        .post(format!(
            "{faucet}/mint?amount=1000000000&address={}",
            address_hex(account)
        ))
        .send()
        .await
        .unwrap();
    assert!(
        response.status().is_success(),
        "faucet refused: {}",
        response.status()
    );
    tokio::time::sleep(Duration::from_secs(2)).await;
}

#[tokio::test]
#[ignore = "needs a local Aptos node with the vault published; see run-aptos-e2e.sh"]
async fn relayer_drives_deposit_pool_commit_mark_minted_and_release_on_aptos() {
    let node =
        std::env::var("APTOS_E2E_NODE").unwrap_or_else(|_| "http://127.0.0.1:8080/v1".into());
    let faucet =
        std::env::var("APTOS_E2E_FAUCET").unwrap_or_else(|_| "http://127.0.0.1:8081".into());
    let vault =
        parse_address(&std::env::var("APTOS_E2E_PUBLISHER").expect("APTOS_E2E_PUBLISHER")).unwrap();
    let client = AptosVaultClient::new(&node, vault);

    // The publisher is also the vault's governor, the test token's admin and the relayer's fee payer.
    let publisher = key(1);
    assert_eq!(
        addr(&publisher),
        vault,
        "the publisher key must own the published modules"
    );
    let depositor = key(2);
    let recipient = addr(&key(3));
    fund(&faucet, &addr(&depositor)).await;
    fund(&faucet, &vault).await; // the publisher also pays the relayer's fees, and publishing used most of its balance

    let metadata_json = view(
        &node,
        &format!("{}::test_usdc::metadata", address_hex(&vault)),
        json!([]),
        json!([]),
    )
    .await;
    let metadata = parse_address(metadata_json[0]["inner"].as_str().unwrap()).unwrap();

    // ── test token and vault ──
    let mint = call(
        vault,
        "test_usdc",
        "mint",
        vec![arg::address(&addr(&depositor)), arg::u64(1_000_000_000)],
    );
    client.send(&publisher, &mint).await.expect("mint");

    let committee: Vec<SigningKey> = (10..13).map(key).collect();
    let ace_ids: Vec<Vec<u8>> = (0..3).map(|i| vec![0xA0 + i as u8; 32]).collect();
    let attestors: Vec<Vec<u8>> = committee
        .iter()
        .map(|k| k.verifying_key().to_bytes().to_vec())
        .collect();
    let ace_chain_id = 122_766u64;
    let ace_genesis_hash = [0x6Eu8; 32];
    let init = call(
        vault,
        "ace_aptos_vault",
        "initialize",
        vec![
            arg::u64(ace_chain_id),
            arg::bytes(&ace_genesis_hash),
            arg::bytes(b"aptos"),
            arg::u64(3_600),  // rotation
            arg::u64(3_600),  // hatch
            arg::u64(7_200),  // unbond
            arg::u64(86_400), // escape
            arg::u64(1),
            arg::u64(6_667),
            arg::bytes_vec(&ace_ids),
            arg::bytes_vec(&attestors),
            u64_vec(&[10, 10, 10]),
        ],
    );
    client.send(&publisher, &init).await.expect("initialize");
    let scale = call(
        vault,
        "ace_aptos_vault",
        "set_token_scale",
        vec![arg::address(&metadata), arg::u64(1)],
    );
    client
        .send(&publisher, &scale)
        .await
        .expect("set_token_scale");

    let state = client.vault_state().await.expect("vault state");
    assert_eq!(state.validators.len(), 3);
    assert_eq!(state.ace_chain_id, ace_chain_id);
    assert_eq!(state.ace_genesis_hash, ace_genesis_hash);
    let vault_id = client.vault_id().await.expect("vault id");
    // The vault and ACE name the same destination.
    let domain = phase_b_destination_domain("aptos");
    assert_eq!(state.destination_domain, domain);

    // ── deposit (what a user would send from an Aptos wallet) ──
    let (intent, ace_recipient, amount) = ([0x11u8; 32], [0xACu8; 32], 25_000_000u64);
    let depositor_addr = addr(&depositor);
    // The vault re-derives this id on chain, so accepting it also proves ACE and the module agree on it.
    let deposit_id = word32_deposit_id(
        "aptos",
        &vault,
        &intent,
        &depositor_addr,
        &metadata,
        amount as u128,
        &ace_recipient,
    )
    .unwrap();
    let deposit = call(
        vault,
        "ace_aptos_vault",
        "deposit",
        vec![
            arg::address(&metadata),
            arg::bytes(&deposit_id),
            arg::u64(amount),
            arg::bytes(&intent),
            arg::bytes(&ace_recipient),
        ],
    );
    client.send(&depositor, &deposit).await.expect("deposit");
    let custody_json = view(
        &node,
        &format!("{}::ace_aptos_vault::custody_address", address_hex(&vault)),
        json!([]),
        json!([]),
    )
    .await;
    let custody = parse_address(custody_json[0].as_str().unwrap()).unwrap();
    assert_eq!(balance(&node, &custody, &metadata).await, amount);

    // ── 1. the relayer reads the DepositEvent and pools ──
    let events = client.events("deposit_events", 0, 100).await.unwrap();
    assert_eq!(events.len(), 1);
    let lock = LockEvent::parse(&events[0].data).expect("deposit event");
    assert_eq!(lock.deposit_id, deposit_id);
    assert_eq!(lock.user, depositor_addr);
    assert_eq!(lock.token, metadata);
    assert_eq!(lock.amount, amount);
    assert_eq!(lock.ace_recipient, ace_recipient);
    // ACE's local deposit check accepts the 32-byte Aptos addresses.
    let relayer_event =
        ace_defi_relayer::aptos_ingress::deposit_event(&lock, &vault, events[0].version);
    ace_defi_relayer::signing::validate_deposit_event(&relayer_event)
        .expect("ACE accepts the mapped deposit");

    client
        .send(&publisher, &pool_call(&vault, &deposit_id))
        .await
        .expect("pool");
    let pooled = client.events("pooled_events", 0, 100).await.unwrap();
    assert_eq!(pooled.len(), 1);
    assert_eq!(
        client.lock_state(&deposit_id).await.unwrap(),
        (1, false, true)
    );

    // ── 2. ACE side, built by ACE's own consensus code ──
    let mut ace = StateTree::new();
    DestinationRegistry::register(
        &mut ace,
        &DestinationProfile {
            chain_name: "aptos".into(),
            address_len: 32,
            leaf_scheme: ace_defi::destination::LEAF_SCHEME_WORD32,
            statement_domain: keccak(b"ACE-APT-L2-COMMIT-V1"),
            sig_scheme: ace_defi::destination::SIG_SCHEME_ED25519,
            tx_hash_scheme: ace_defi::destination::TX_HASH_SCHEME_RAW,
            deposit_tree: true,
        },
    )
    .unwrap();
    // The founder registers this vault's id for `aptos`, so ACE keys its withdrawals to it.
    ace_defi::chain_registry::ChainRegistry::set_vault(&mut ace, ace_defi::types::ExternalChain::Aptos.id(), vault_id)
        .unwrap();
    let deposit_record = DepositRecord {
        deposit_id,
        intent_id: intent,
        asset: ExternalAsset::AptosFa(metadata),
        amount: amount as u128,
        recipient: AccountId::from_bytes(ace_recipient),
        processed_at: 1,
        source_sender: depositor_addr.to_vec(),
        source_chain_id: 0,
        source_contract: vault.to_vec(),
        source_nonce: lock.nonce,
    };
    assert_eq!(
        acc::record_deposit(&mut ace, &deposit_record).unwrap(),
        Some(0)
    );

    let withdrawal_amount = 10_000_000u64;
    let record = WithdrawalRecord {
        withdrawal_id: 0,
        intent_id: [0; 32],
        asset: ExternalAsset::AptosFa(metadata),
        amount: withdrawal_amount as u128,
        sender: AccountId::from_bytes([9; 32]),
        external_dest: recipient.to_vec(),
        requested_at: 1,
        completed: false,
    };
    ace_defi::wire::index_withdrawal_record(&mut ace, &record).unwrap();
    let withdrawals_root = acc::withdrawals_root(&ace, &domain);
    let deposits_root = acc::deposits_root(&ace, &domain);
    let cert = AptosCertificate {
        epoch: 1,
        height: 42,
        block_hash: [1; 32],
        state_root: [2; 32],
        withdrawals_root,
        deposits_root,
        ace_timestamp_ms: 1_000,
    };
    let binding = ace_defi::PhaseBVaultBinding { ace_genesis_hash, vault_id, ace_timestamp_ms: cert.ace_timestamp_ms };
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

    // ── 3. commit: the module verifies ACE's Ed25519 attestations itself ──
    let attestations = select_attestations(&state, &vault_id, &cert, &votes).expect("quorum");
    assert_eq!(attestations.len(), 3); // 2 of 3 equal stakes is below 66.67%
    let err = client
        .send(&publisher, &commit_call(&vault, &cert, &attestations[..2]))
        .await
        .expect_err("two of three must not commit");
    assert_eq!(
        abort_code(&err.to_string()),
        Some(26),
        "E_BAD_QUORUM, got: {err}"
    );
    client
        .send(&publisher, &commit_call(&vault, &cert, &attestations))
        .await
        .expect("commit");
    let committed = client.vault_state().await.unwrap();
    assert_eq!(committed.last_commit_height, 42);
    assert_eq!(committed.last_deposits_root, deposits_root);
    assert_eq!(committed.last_withdrawals_root, withdrawals_root);

    // ── 4. mark_minted with the proof ACE serves for the deposit ──
    let deposit_proof = acc::deposit_proof(&ace, deposit_id)
        .unwrap()
        .expect("ACE proves the deposit");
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
    client
        .send(
            &publisher,
            &mark_minted_call(&vault, &deposit_id, &siblings),
        )
        .await
        .expect("mark_minted");
    assert_eq!(
        client.lock_state(&deposit_id).await.unwrap(),
        (1, true, true)
    );

    // ── 5. egress: the real `execute_aptos_withdrawal` against a fake ACE node ──
    let hx = |b: &[u8; 32]| format!("0x{}", hex::encode(b));
    let proof = PhaseBReleaseProof {
        statement: PhaseBEgressStatement {
            ace_chain_id,
            destination: "aptos".into(),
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
        withdrawal: acc::withdrawal_proof(&ace, 0)
            .unwrap()
            .expect("ACE proves the withdrawal"),
    };
    let ace_url = fake_ace(serde_json::to_value(&proof).unwrap()).await;
    std::env::set_var("ACE_DEFI_EGRESS_PRIVATE_KEY_APTOS", hex::encode([1u8; 32]));

    let mut prepared = Vec::new();
    let paid = execute_aptos_withdrawal(
        &node,
        Some(&address_hex(&vault)),
        &ace_url,
        &record,
        &mut |h| {
            prepared.push(h.tx_hash);
            Ok(())
        },
    )
    .await
    .expect("release");
    assert!(paid.success);
    assert_eq!(prepared, vec![paid.tx_hash.clone()]);
    assert_eq!(
        balance(&node, &recipient, &metadata).await,
        withdrawal_amount,
        "recipient was paid"
    );
    assert_eq!(
        balance(&node, &custody, &metadata).await,
        amount - withdrawal_amount
    );
    assert!(client
        .is_released(&phase_b_withdrawal_key(&domain, &vault_id, 0))
        .await
        .unwrap());

    // Running it again, as after a crash before ACE heard back, must not pay twice.
    let mut again = Vec::new();
    let repeat = execute_aptos_withdrawal(
        &node,
        Some(&address_hex(&vault)),
        &ace_url,
        &record,
        &mut |h| {
            again.push(h.tx_hash);
            Ok(())
        },
    )
    .await
    .expect("idempotent re-run");
    assert_eq!(repeat.tx_hash, paid.tx_hash, "the same transaction");
    assert_eq!(
        balance(&node, &recipient, &metadata).await,
        withdrawal_amount,
        "no second payout"
    );

    // A record for a different payout is refused.
    let mut forged = record.clone();
    forged.amount += 1;
    assert!(execute_aptos_withdrawal(
        &node,
        Some(&address_hex(&vault)),
        &ace_url,
        &forged,
        &mut |_| Ok(())
    )
    .await
    .is_err());
}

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
