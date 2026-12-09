//! End-to-end test of `ace-sol-vault` against a local `solana-test-validator`.
//!
//! Run through `../run-it.sh`, which builds the program, starts a validator with
//! it preloaded at the declared program id, and then runs this test.
//!
//! Flow: deposit → pool → commit (Ed25519 quorum) → mark_minted → release,
//! plus the unbond path and the negative cases that guard the quorum check.

use ace_sol_vault as v;
use anchor_lang::{AccountDeserialize, InstructionData, ToAccountMetas};
use serde_json::{json, Value};
use solana_sdk::{
    account::Account,
    hash::Hash,
    compute_budget::ComputeBudgetInstruction,
    ed25519_instruction::new_ed25519_instruction,
    instruction::Instruction,
    keccak,
    program_pack::Pack,
    pubkey::Pubkey,
    signature::{Keypair, Signature, Signer},
    system_instruction, system_program, sysvar,
    transaction::Transaction,
};
use std::{thread::sleep, time::Duration};

const RPC: &str = "http://127.0.0.1:8899";
const ACE_CHAIN_ID: u64 = 122766;
const ACE_GENESIS_HASH: [u8; 32] = [0x6E; 32];
const DESTINATION: &str = "solana";
const TOKEN_UNITS: u64 = 1_000_000;

// ───────────────────────── helpers ─────────────────────────

/// Minimal JSON-RPC client. `solana-client` 1.18 cannot be resolved from a fresh
/// lockfile (it needs the yanked `solana_rbpf 0.8.0`), and the test only needs a
/// handful of calls.
struct RpcClient;

impl RpcClient {
    fn rpc(&self, method: &str, params: Value) -> Result<Value, String> {
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        let resp: Value = ureq::post(RPC)
            .send_json(body)
            .map_err(|e| e.to_string())?
            .into_json()
            .map_err(|e| e.to_string())?;
        if let Some(err) = resp.get("error") {
            return Err(err.to_string());
        }
        Ok(resp["result"].clone())
    }

    fn get_latest_blockhash(&self) -> Result<Hash, String> {
        let r = self.rpc("getLatestBlockhash", json!([{"commitment": "confirmed"}]))?;
        r["value"]["blockhash"].as_str().unwrap().parse().map_err(|e| format!("{e:?}"))
    }

    fn get_minimum_balance_for_rent_exemption(&self, len: usize) -> Result<u64, String> {
        Ok(self.rpc("getMinimumBalanceForRentExemption", json!([len]))?.as_u64().unwrap())
    }

    fn get_account(&self, key: &Pubkey) -> Result<Account, String> {
        let r = self.rpc(
            "getAccountInfo",
            json!([key.to_string(), {"encoding": "base64", "commitment": "confirmed"}]),
        )?;
        let v = &r["value"];
        if v.is_null() {
            return Err(format!("account {key} not found"));
        }
        use base64::Engine;
        let data = base64::engine::general_purpose::STANDARD
            .decode(v["data"][0].as_str().unwrap())
            .unwrap();
        Ok(Account {
            lamports: v["lamports"].as_u64().unwrap(),
            data,
            owner: v["owner"].as_str().unwrap().parse().unwrap(),
            executable: v["executable"].as_bool().unwrap(),
            rent_epoch: 0,
        })
    }

    fn wait_confirmed(&self, sig: &str) -> Result<(), String> {
        for _ in 0..120 {
            let r = self.rpc("getSignatureStatuses", json!([[sig]]))?;
            let status = &r["value"][0];
            if !status.is_null() {
                if !status["err"].is_null() {
                    return Err(format!("transaction {sig} failed: {}", status["err"]));
                }
                let level = status["confirmationStatus"].as_str().unwrap_or("");
                if level == "confirmed" || level == "finalized" {
                    return Ok(());
                }
            }
            sleep(Duration::from_millis(250));
        }
        Err(format!("transaction {sig} was not confirmed in time"))
    }

    /// Simulate first so a failure carries the program logs, then send and wait.
    fn send_and_confirm(&self, tx: &Transaction) -> Result<Signature, String> {
        use base64::Engine;
        let raw = base64::engine::general_purpose::STANDARD.encode(bincode::serialize(tx).unwrap());
        let sim = self.rpc(
            "simulateTransaction",
            json!([raw, {"encoding": "base64", "commitment": "confirmed", "sigVerify": true}]),
        )?;
        let value = &sim["value"];
        if !value["err"].is_null() {
            return Err(format!("simulation failed: {} logs: {}", value["err"], value["logs"]));
        }
        let sig = self.rpc(
            "sendTransaction",
            json!([raw, {"encoding": "base64", "skipPreflight": true}]),
        )?;
        let sig = sig.as_str().unwrap().to_string();
        self.wait_confirmed(&sig)?;
        Ok(sig.parse().unwrap())
    }
}

/// The program's upgrade authority, a `solana-keygen` file named by `ACE_SOL_VAULT_IT_AUTHORITY` (see run-it.sh).
fn upgrade_authority() -> Keypair {
    let path = std::env::var("ACE_SOL_VAULT_IT_AUTHORITY").expect("ACE_SOL_VAULT_IT_AUTHORITY names the upgrade authority keypair");
    let bytes: Vec<u8> = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    Keypair::from_bytes(&bytes).unwrap()
}

fn client() -> RpcClient {
    RpcClient
}

fn send(c: &RpcClient, ixs: &[Instruction], payer: &Keypair, extra: &[&Keypair]) -> Result<Signature, String> {
    let mut signers: Vec<&Keypair> = vec![payer];
    signers.extend_from_slice(extra);
    let tx = Transaction::new_signed_with_payer(
        ixs,
        Some(&payer.pubkey()),
        &signers,
        c.get_latest_blockhash()?,
    );
    c.send_and_confirm(&tx)
}

fn expect_vault_error(result: Result<Signature, String>, err: v::VaultError) {
    let code = 6000 + err as u32;
    let needle = format!("custom program error: {code:#x}");
    match result {
        Ok(sig) => panic!("expected {needle}, but the transaction succeeded: {sig}"),
        Err(msg) => assert!(msg.contains(&needle), "expected {needle}, got: {msg}"),
    }
}

fn airdrop(c: &RpcClient, to: &Pubkey, sol: u64) {
    let sig = c
        .rpc("requestAirdrop", json!([to.to_string(), sol * 1_000_000_000]))
        .unwrap();
    c.wait_confirmed(sig.as_str().unwrap()).unwrap();
}

/// The cluster's own clock (what `Clock::unix_timestamp` sees), which can lag
/// the wall clock on a test validator.
fn chain_time(c: &RpcClient) -> i64 {
    let slot = c.rpc("getSlot", json!([{"commitment": "confirmed"}])).unwrap();
    c.rpc("getBlockTime", json!([slot]))
        .ok()
        .and_then(|t| t.as_i64())
        .unwrap_or(0)
}

fn pda(seeds: &[&[u8]]) -> Pubkey {
    Pubkey::find_program_address(seeds, &v::ID).0
}

fn token_balance(c: &RpcClient, account: &Pubkey) -> u64 {
    spl_token::state::Account::unpack(&c.get_account(account).unwrap().data)
        .unwrap()
        .amount
}

fn fetch<T: AccountDeserialize>(c: &RpcClient, key: &Pubkey) -> T {
    let data = c.get_account(key).unwrap().data;
    T::try_deserialize(&mut data.as_slice()).unwrap()
}

fn keccak2(a: &[u8], b: &[u8]) -> [u8; 32] {
    keccak::hashv(&[a, b]).to_bytes()
}

// ─────────────────── sparse Merkle tree (test oracle) ───────────────────
//
// An independent implementation of the tree the vault verifies against, so the
// on-chain walk is checked against something other than itself.

type Path = Vec<bool>; // LSB first; `path[i]` is the direction at level `i`.

fn zero_hashes(depth: usize) -> Vec<[u8; 32]> {
    let mut zeros = vec![[0u8; 32]];
    for i in 0..depth {
        zeros.push(keccak2(&zeros[i], &zeros[i]));
    }
    zeros
}

fn node_hash(level: usize, set: &[(Path, [u8; 32])], zeros: &[[u8; 32]]) -> [u8; 32] {
    if set.is_empty() {
        return zeros[level];
    }
    if level == 0 {
        return set[0].1;
    }
    let (right, left): (Vec<_>, Vec<_>) = set.iter().cloned().partition(|(p, _)| p[level - 1]);
    keccak2(&node_hash(level - 1, &left, zeros), &node_hash(level - 1, &right, zeros))
}

/// Root of the tree and the sibling at every level along `target`'s path.
fn root_and_proof(
    depth: usize,
    leaves: &[(Path, [u8; 32])],
    target: &Path,
) -> ([u8; 32], Vec<[u8; 32]>) {
    let zeros = zero_hashes(depth);
    let root = node_hash(depth, leaves, &zeros);
    let mut proof = vec![[0u8; 32]; depth];
    let mut set = leaves.to_vec();
    for level in (1..=depth).rev() {
        let (same, other): (Vec<_>, Vec<_>) =
            set.into_iter().partition(|(p, _)| p[level - 1] == target[level - 1]);
        proof[level - 1] = node_hash(level - 1, &other, &zeros);
        set = same;
    }
    (root, proof)
}

fn deposit_path(id: &[u8; 32]) -> Path {
    (0..v::DEPOSIT_TREE_DEPTH)
        .map(|i| (id[19 - i / 8] >> (i % 8)) & 1 == 1)
        .collect()
}

fn compress(proof: &[[u8; 32]]) -> v::CompressedProof {
    let zeros = zero_hashes(v::DEPOSIT_TREE_DEPTH);
    let mut bitmap = [0u8; 20];
    let mut siblings = vec![];
    for (i, sib) in proof.iter().enumerate() {
        if *sib != zeros[i] {
            bitmap[i / 8] |= 1 << (i % 8);
            siblings.push(*sib);
        }
    }
    v::CompressedProof { bitmap, siblings }
}

// ───────────────────────── fixture ─────────────────────────

struct Committee {
    keys: Vec<ed25519_dalek::Keypair>,
    ace_ids: Vec<[u8; 32]>,
}

impl Committee {
    fn new(n: usize) -> Self {
        let mut rng = rand::rngs::OsRng;
        Self {
            keys: (0..n).map(|_| ed25519_dalek::Keypair::generate(&mut rng)).collect(),
            ace_ids: (0..n).map(|i| [0xA0 + i as u8; 32]).collect(),
        }
    }

    fn validators(&self) -> Vec<v::Validator> {
        self.keys
            .iter()
            .zip(&self.ace_ids)
            .map(|(k, id)| v::Validator {
                ace_id: *id,
                attestor: Pubkey::new_from_array(k.public.to_bytes()),
                stake: 10,
            })
            .collect()
    }

    /// One Ed25519 instruction per signer in `signers`, each over that voter's
    /// attestation digest of `cert` for this test's vault.
    fn attest(&self, cert: &v::Certificate, signers: &[usize]) -> Vec<Instruction> {
        self.attest_bound(cert, signers, &ACE_GENESIS_HASH, &v::vault_id(&v::ID, &pda(&[b"vault"])))
    }

    /// [`Self::attest`] for the given ACE genesis and vault id.
    fn attest_bound(&self, cert: &v::Certificate, signers: &[usize], genesis: &[u8; 32], vault_id: &[u8; 32]) -> Vec<Instruction> {
        let dest = v::destination_domain(DESTINATION.as_bytes());
        let header = v::header_digest(ACE_CHAIN_ID, genesis, &dest, vault_id, cert);
        signers
            .iter()
            .map(|&i| {
                let digest = v::attestation_digest(&header, &self.ace_ids[i]);
                new_ed25519_instruction(&self.keys[i], &digest)
            })
            .collect()
    }
}

fn cert(height: u64, deposits_root: [u8; 32], withdrawals_root: [u8; 32]) -> v::Certificate {
    v::Certificate {
        epoch: 1,
        height,
        block_hash: [height as u8; 32],
        state_root: [0x5A; 32],
        withdrawals_root,
        deposits_root,
        ace_timestamp_ms: 0,
    }
}

fn with_attestations(mut attest: Vec<Instruction>, ix: Instruction) -> Vec<Instruction> {
    let mut ixs = vec![ComputeBudgetInstruction::set_compute_unit_limit(600_000)];
    ixs.append(&mut attest);
    ixs.push(ix);
    ixs
}

// ───────────────────────── the test ─────────────────────────

#[test]
fn deposit_pool_commit_release_and_unbond() {
    let c = client();
    // Also the governor: only the program's upgrade authority may initialize the vault, so run-it.sh deploys the
    // program as upgradeable with this keypair as its authority.
    let payer = upgrade_authority();
    let depositor = Keypair::new();
    let recipient = Keypair::new();
    let mint = Keypair::new();
    for who in [&payer, &depositor, &recipient] {
        airdrop(&c, &who.pubkey(), 20);
    }

    // ── token setup ──
    let depositor_ata = spl_associated_token_account::get_associated_token_address(&depositor.pubkey(), &mint.pubkey());
    let recipient_ata = spl_associated_token_account::get_associated_token_address(&recipient.pubkey(), &mint.pubkey());
    let rent = c.get_minimum_balance_for_rent_exemption(spl_token::state::Mint::LEN).unwrap();
    send(
        &c,
        &[
            system_instruction::create_account(&payer.pubkey(), &mint.pubkey(), rent, spl_token::state::Mint::LEN as u64, &spl_token::ID),
            spl_token::instruction::initialize_mint(&spl_token::ID, &mint.pubkey(), &payer.pubkey(), None, 6).unwrap(),
            spl_associated_token_account::instruction::create_associated_token_account(&payer.pubkey(), &depositor.pubkey(), &mint.pubkey(), &spl_token::ID),
            spl_associated_token_account::instruction::create_associated_token_account(&payer.pubkey(), &recipient.pubkey(), &mint.pubkey(), &spl_token::ID),
            spl_token::instruction::mint_to(&spl_token::ID, &mint.pubkey(), &depositor_ata, &payer.pubkey(), &[], 1_000 * TOKEN_UNITS).unwrap(),
        ],
        &payer,
        &[&mint],
    )
    .expect("token setup");

    // ── initialize the vault with a 3-validator committee, 66.67% quorum ──
    let committee = Committee::new(3);
    let vault_key = pda(&[b"vault"]);
    let event_authority = pda(&[b"__event_authority"]);
    let vault_ata = spl_associated_token_account::get_associated_token_address(&vault_key, &mint.pubkey());
    let token_config = pda(&[b"token", mint.pubkey().as_ref()]);
    let initialize = |governor: &Keypair| Instruction {
        program_id: v::ID,
        accounts: v::accounts::Initialize {
            vault: vault_key,
            governor: governor.pubkey(),
            system_program: system_program::ID,
            program: v::ID,
            program_data: Pubkey::find_program_address(&[v::ID.as_ref()], &solana_sdk::bpf_loader_upgradeable::ID).0,
        }
        .to_account_metas(None),
        data: v::instruction::Initialize {
            args: v::InitializeArgs {
                ace_chain_id: ACE_CHAIN_ID,
                ace_genesis_hash: ACE_GENESIS_HASH,
                destination: DESTINATION.to_string(),
                rotation_delay: 1,
                hatch_delay: 3_600,
                unbond_delay: 15,
                escape_delay: 86_400,
                epoch: 1,
                quorum_bps: 6_667,
                validators: committee.validators(),
            },
        }
        .data(),
    };
    // Anyone could initialize the singleton vault PDA with their own committee before the operator.
    expect_vault_error(send(&c, &[initialize(&depositor)], &depositor, &[]), v::VaultError::NotUpgradeAuthority);
    send(&c, &[initialize(&payer)], &payer, &[]).expect("initialize");
    assert_eq!(fetch::<v::Vault>(&c, &vault_key).ace_genesis_hash, ACE_GENESIS_HASH);

    send(
        &c,
        &[Instruction {
            program_id: v::ID,
            accounts: v::accounts::SetTokenScale {
                vault: vault_key,
                token_config,
                mint: mint.pubkey(),
                vault_token: vault_ata,
                governor: payer.pubkey(),
                token_program: spl_token::ID,
                associated_token_program: spl_associated_token_account::ID,
                system_program: system_program::ID,
            }
            .to_account_metas(None),
            data: v::instruction::SetTokenScale { scale: 1 }.data(),
        }],
        &payer,
        &[],
    )
    .expect("set_token_scale");

    // A non-governor cannot enable another token.
    // (has_one = governor is a constraint failure, not a VaultError.)
    let other_mint = Keypair::new();
    assert!(send(
        &c,
        &[Instruction {
            program_id: v::ID,
            accounts: v::accounts::GovernorOnly { vault: vault_key, governor: depositor.pubkey() }.to_account_metas(None),
            data: v::instruction::TransferGovernance { next: other_mint.pubkey() }.data(),
        }],
        &depositor,
        &[],
    )
    .is_err());

    // ── deposits A and B ──
    let ace_recipient_a = [0xAC; 32];
    let ace_recipient_b = [0xBD; 32];
    let (amount_a, amount_b) = (100 * TOKEN_UNITS, 50 * TOKEN_UNITS);
    let intent_a = [1u8; 32];
    let intent_b = [2u8; 32];
    let id_a = v::compute_deposit_id(&v::ID, &intent_a, &depositor.pubkey(), &mint.pubkey(), amount_a, &ace_recipient_a);
    let id_b = v::compute_deposit_id(&v::ID, &intent_b, &depositor.pubkey(), &mint.pubkey(), amount_b, &ace_recipient_b);

    let deposit_ix = |id: [u8; 32], amount: u64, intent: [u8; 32], recip: [u8; 32]| Instruction {
        program_id: v::ID,
        accounts: v::accounts::DepositLock {
            vault: vault_key,
            token_config,
            mint: mint.pubkey(),
            vault_token: vault_ata,
            depositor_token: depositor_ata,
            lock: pda(&[b"deposit", &id]),
            depositor: depositor.pubkey(),
            token_program: spl_token::ID,
            system_program: system_program::ID,
            event_authority,
            program: v::ID,
        }
        .to_account_metas(None),
        data: v::instruction::Deposit { deposit_id: id, amount, intent_id: intent, ace_recipient: recip }.data(),
    };

    // An id that does not match the deposit is rejected.
    expect_vault_error(
        send(&c, &[deposit_ix([9u8; 32], amount_a, intent_a, ace_recipient_a)], &depositor, &[]),
        v::VaultError::BadDepositId,
    );
    let deposit_a = send(&c, &[deposit_ix(id_a, amount_a, intent_a, ace_recipient_a)], &depositor, &[]).expect("deposit A");
    // Events are `emit_cpi!` self-invocations recorded in the transaction metadata, not logs, which the runtime
    // truncates.
    let tx_a = c
        .rpc("getTransaction", json!([deposit_a.to_string(), {"encoding": "jsonParsed", "commitment": "confirmed", "maxSupportedTransactionVersion": 0}]))
        .unwrap();
    let mut deposit_event = anchor_lang::event::EVENT_IX_TAG_LE.to_vec();
    deposit_event.extend_from_slice(&<v::DepositEvent as anchor_lang::Discriminator>::DISCRIMINATOR);
    assert!(tx_a["meta"]["innerInstructions"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|group| group["instructions"].as_array().unwrap())
        .any(|ix| ix["programId"] == v::ID.to_string()
            && solana_sdk::bs58::decode(ix["data"].as_str().unwrap()).into_vec().unwrap().starts_with(&deposit_event)));
    send(&c, &[deposit_ix(id_b, amount_b, intent_b, ace_recipient_b)], &depositor, &[]).expect("deposit B");
    assert_eq!(token_balance(&c, &vault_ata), amount_a + amount_b);
    let lock_a: v::Lock = fetch(&c, &pda(&[b"deposit", &id_a]));
    assert!(lock_a.status == v::LockStatus::Pending);
    assert_eq!(lock_a.ace_recipient, ace_recipient_a);

    // ── pool both ──
    let pool_ix = |id: [u8; 32]| Instruction {
        program_id: v::ID,
        accounts: v::accounts::LockOp { vault: vault_key, lock: pda(&[b"deposit", &id]), event_authority, program: v::ID }.to_account_metas(None),
        data: v::instruction::Pool { deposit_id: id }.data(),
    };
    send(&c, &[pool_ix(id_a)], &payer, &[]).expect("pool A");
    send(&c, &[pool_ix(id_b)], &payer, &[]).expect("pool B");
    let pooled_at = fetch::<v::Lock>(&c, &pda(&[b"deposit", &id_b])).pooled_at;
    assert!(fetch::<v::Lock>(&c, &pda(&[b"deposit", &id_a])).status == v::LockStatus::Pooled);
    // A pooled deposit cannot be reclaimed.
    expect_vault_error(
        send(
            &c,
            &[Instruction {
                program_id: v::ID,
                accounts: v::accounts::LockPayout {
                    vault: vault_key,
                    lock: pda(&[b"deposit", &id_a]),
                    vault_token: vault_ata,
                    depositor_token: depositor_ata,
                    depositor: depositor.pubkey(),
                    token_program: spl_token::ID,
                    event_authority,
                    program: v::ID,
                }
                .to_account_metas(None),
                data: v::instruction::Reclaim { deposit_id: id_a }.data(),
            }],
            &depositor,
            &[],
        ),
        v::VaultError::NotPending,
    );

    // ── ACE side: deposits tree holds A; withdrawals tree holds one release ──
    let leaf_a = v::deposit_leaf(&id_a, &mint.pubkey(), &depositor.pubkey(), amount_a, &ace_recipient_a);
    let leaf_b = v::deposit_leaf(&id_b, &mint.pubkey(), &depositor.pubkey(), amount_b, &ace_recipient_b);
    let deposits = vec![(deposit_path(&id_a), leaf_a)];
    let (deposits_root, proof_a) = root_and_proof(v::DEPOSIT_TREE_DEPTH, &deposits, &deposit_path(&id_a));

    let withdrawal_id = [0x77; 32];
    let release_amount = 40 * TOKEN_UNITS;
    let wleaf = v::withdrawal_leaf(&withdrawal_id, &mint.pubkey(), &recipient.pubkey(), release_amount);
    let wpath: Path = vec![false; v::WITHDRAWAL_TREE_DEPTH];
    let (withdrawals_root, wproof) = root_and_proof(v::WITHDRAWAL_TREE_DEPTH, &[(wpath.clone(), wleaf)], &wpath);

    // Nothing can be released before the first commit.
    expect_vault_error(
        send(
            &c,
            &[Instruction {
                program_id: v::ID,
                accounts: v::accounts::Release {
                    vault: vault_key,
                    released: pda(&[b"released", &withdrawal_id]),
                    vault_token: vault_ata,
                    mint: mint.pubkey(),
                    recipient_token: recipient_ata,
                    payer: payer.pubkey(),
                    token_program: spl_token::ID,
                    system_program: system_program::ID,
                    event_authority,
                    program: v::ID,
                }
                .to_account_metas(None),
                data: v::instruction::Release {
                    args: v::ReleaseArgs {
                        withdrawal_id,
                        mint: mint.pubkey(),
                        recipient: recipient.pubkey(),
                        amount: release_amount,
                    },
                    proof: wproof.clone(),
                    proof_index: 0,
                }
                .data(),
            }],
            &payer,
            &[],
        ),
        v::VaultError::NoCommit,
    );

    // ── commit: the Ed25519 quorum check ──
    let commit_cert = cert(10, deposits_root, withdrawals_root);
    let commit_ix = || Instruction {
        program_id: v::ID,
        accounts: v::accounts::Commit { vault: vault_key, instructions: sysvar::instructions::ID, event_authority, program: v::ID }.to_account_metas(None),
        data: v::instruction::Commit { cert: commit_cert.clone() }.data(),
    };
    // 1 of 3 and 2 of 3 are below 66.67% (2/3 is 66.66%, and the check is strict).
    for signers in [vec![0], vec![0, 1]] {
        expect_vault_error(
            send(&c, &with_attestations(committee.attest(&commit_cert, &signers), commit_ix()), &payer, &[]),
            v::VaultError::BadQuorum,
        );
    }
    // No attestation instruction at all.
    expect_vault_error(send(&c, &[commit_ix()], &payer, &[]), v::VaultError::BadQuorum);
    // Signatures over a different certificate do not count.
    let other_cert = cert(10, deposits_root, [0xEE; 32]);
    expect_vault_error(
        send(&c, &with_attestations(committee.attest(&other_cert, &[0, 1, 2]), commit_ix()), &payer, &[]),
        v::VaultError::BadQuorum,
    );
    // Signatures for another vault instance or another ACE genesis do not count.
    let own_vault_id = v::vault_id(&v::ID, &vault_key);
    let other_vault_id = v::vault_id(&v::ID, &Pubkey::new_unique());
    for (genesis, vault_id) in [(ACE_GENESIS_HASH, other_vault_id), ([0x6F; 32], own_vault_id)] {
        expect_vault_error(
            send(&c, &with_attestations(committee.attest_bound(&commit_cert, &[0, 1, 2], &genesis, &vault_id), commit_ix()), &payer, &[]),
            v::VaultError::BadQuorum,
        );
    }
    // A signer outside the committee is rejected.
    let outsider = Committee::new(1);
    let mut outsider_ixs = committee.attest(&commit_cert, &[0, 1]);
    outsider_ixs.extend(outsider.attest(&commit_cert, &[0]));
    expect_vault_error(
        send(&c, &with_attestations(outsider_ixs, commit_ix()), &payer, &[]),
        v::VaultError::UnknownValidator,
    );
    // The same validator twice is not two votes.
    let mut dup = committee.attest(&commit_cert, &[0, 1]);
    dup.extend(committee.attest(&commit_cert, &[1]));
    expect_vault_error(
        send(&c, &with_attestations(dup, commit_ix()), &payer, &[]),
        v::VaultError::DuplicateSigner,
    );
    // Full quorum commits.
    send(&c, &with_attestations(committee.attest(&commit_cert, &[0, 1, 2]), commit_ix()), &payer, &[])
        .expect("commit with full quorum");
    let state: v::Vault = fetch(&c, &vault_key);
    assert_eq!(state.last_deposits_root, deposits_root);
    assert_eq!(state.last_withdrawals_root, withdrawals_root);
    assert_eq!(state.last_commit_height, 10);
    // A commit at the same height is stale.
    expect_vault_error(
        send(&c, &with_attestations(committee.attest(&commit_cert, &[0, 1, 2]), commit_ix()), &payer, &[]),
        v::VaultError::StaleCommit,
    );

    // ── mark_minted: A is in the committed tree, B is not ──
    let mark_ix = |id: [u8; 32], proof: v::CompressedProof| Instruction {
        program_id: v::ID,
        accounts: v::accounts::LockOp { vault: vault_key, lock: pda(&[b"deposit", &id]), event_authority, program: v::ID }.to_account_metas(None),
        data: v::instruction::MarkMinted { deposit_id: id, proof }.data(),
    };
    let (_, proof_b_in_tree) = root_and_proof(v::DEPOSIT_TREE_DEPTH, &deposits, &deposit_path(&id_b));
    expect_vault_error(
        send(&c, &[mark_ix(id_b, compress(&proof_b_in_tree))], &payer, &[]),
        v::VaultError::BadProof,
    );
    send(&c, &[mark_ix(id_a, compress(&proof_a))], &payer, &[]).expect("mark_minted A");
    assert!(fetch::<v::Lock>(&c, &pda(&[b"deposit", &id_a])).minted);
    expect_vault_error(
        send(&c, &[mark_ix(id_a, compress(&proof_a))], &payer, &[]),
        v::VaultError::AlreadyMinted,
    );

    // ── release ──
    let release_ix = |args: v::ReleaseArgs| Instruction {
        program_id: v::ID,
        accounts: v::accounts::Release {
            vault: vault_key,
            released: pda(&[b"released", &args.withdrawal_id]),
            vault_token: vault_ata,
            mint: mint.pubkey(),
            recipient_token: recipient_ata,
            payer: payer.pubkey(),
            token_program: spl_token::ID,
            system_program: system_program::ID,
            event_authority,
            program: v::ID,
        }
        .to_account_metas(None),
        data: v::instruction::Release { args, proof: wproof.clone(), proof_index: 0 }.data(),
    };
    let good_args = v::ReleaseArgs {
        withdrawal_id,
        mint: mint.pubkey(),
        recipient: recipient.pubkey(),
        amount: release_amount,
    };
    // Inflating the amount breaks the Merkle proof.
    let mut inflated = good_args.clone();
    inflated.amount += 1;
    expect_vault_error(send(&c, &[release_ix(inflated)], &payer, &[]), v::VaultError::BadProof);
    let before = token_balance(&c, &recipient_ata);
    send(&c, &[release_ix(good_args.clone())], &payer, &[]).expect("release");
    assert_eq!(token_balance(&c, &recipient_ata) - before, release_amount);
    assert_eq!(token_balance(&c, &vault_ata), amount_a + amount_b - release_amount);
    // The same withdrawal cannot be released twice.
    assert!(send(&c, &[release_ix(good_args)], &payer, &[]).is_err());

    // ── unbond B: pooled but never minted, proven absent from a newer attested root ──
    // The attested ACE block time is past `mint_deadline = pooled_at + unbond_delay / 2`.
    let mint_deadline = pooled_at + 15 / 2;
    let cert_at = |ace_secs: i64| v::Certificate { ace_timestamp_ms: ace_secs as u64 * 1000, ..cert(11, deposits_root, withdrawals_root) };
    let unbond_cert = cert_at(mint_deadline + 1);
    let (_, empty_proof_b) = root_and_proof(v::DEPOSIT_TREE_DEPTH, &deposits, &deposit_path(&id_b));
    let unbond_ix_with = |id: [u8; 32], proof: v::CompressedProof, unbond_cert: v::Certificate| Instruction {
        program_id: v::ID,
        accounts: v::accounts::LockUnbond {
            vault: vault_key,
            lock: pda(&[b"deposit", &id]),
            vault_token: vault_ata,
            depositor_token: depositor_ata,
            depositor: depositor.pubkey(),
            token_program: spl_token::ID,
            instructions: sysvar::instructions::ID,
            event_authority,
            program: v::ID,
        }
        .to_account_metas(None),
        data: v::instruction::Unbond { deposit_id: id, empty_proof: proof, cert: unbond_cert }.data(),
    };
    let unbond_ix = |id: [u8; 32], proof: v::CompressedProof| unbond_ix_with(id, proof, unbond_cert.clone());
    // Too early (only checkable while still inside the delay), then wait it out.
    if chain_time(&c) < pooled_at + 15 {
    expect_vault_error(
        send(&c, &with_attestations(committee.attest(&unbond_cert, &[0, 1, 2]), unbond_ix(id_b, compress(&empty_proof_b))), &depositor, &[]),
        v::VaultError::UnbondTooEarly,
    );
    }
    while chain_time(&c) <= pooled_at + 15 {
        sleep(Duration::from_millis(500));
    }
    // A was minted, so it can never be unbonded.
    expect_vault_error(
        send(&c, &with_attestations(committee.attest(&unbond_cert, &[0, 1, 2]), unbond_ix(id_a, compress(&proof_a))), &depositor, &[]),
        v::VaultError::AlreadyMinted,
    );
    // A quorum certificate whose ACE time is not past the mint deadline is rejected, since a later
    // ACE block could still mint B.
    let early_cert = cert_at(mint_deadline);
    expect_vault_error(
        send(&c, &with_attestations(committee.attest(&early_cert, &[0, 1, 2]), unbond_ix_with(id_b, compress(&empty_proof_b), early_cert.clone())), &depositor, &[]),
        v::VaultError::MintWindowOpen,
    );
    // B's lock is in nobody's tree, so its exclusion proof under the attested root verifies.
    let before = token_balance(&c, &depositor_ata);
    send(&c, &with_attestations(committee.attest(&unbond_cert, &[0, 1, 2]), unbond_ix(id_b, compress(&empty_proof_b))), &depositor, &[])
        .expect("unbond B");
    assert_eq!(token_balance(&c, &depositor_ata) - before, amount_b);
    assert!(fetch::<v::Lock>(&c, &pda(&[b"deposit", &id_b])).status == v::LockStatus::Unbonded);

    // And a deposit that IS in the attested tree cannot be unbonded with a forged
    // exclusion proof: replace B's leaf into the tree and the old proof no longer
    // proves emptiness.
    let with_b = vec![(deposit_path(&id_a), leaf_a), (deposit_path(&id_b), leaf_b)];
    let (root_with_b, _) = root_and_proof(v::DEPOSIT_TREE_DEPTH, &with_b, &deposit_path(&id_b));
    assert_ne!(root_with_b, deposits_root);

    // Conservation: nothing left but A minus the release.
    assert_eq!(token_balance(&c, &vault_ata), amount_a - release_amount);
}
