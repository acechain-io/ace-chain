//! The service cycle against an in-memory Bitcoin chain and ACE, signed by
//! three in-process FROST signers: a registered deposit is swept, claimed and
//! credited; a withdrawal is batched, signed, broadcast and finalized.

use std::collections::{BTreeMap, HashSet};
use std::sync::Mutex;

use ace_btc_signer::dkg::{Identifier, KeyPackage, PublicKeyPackage};
use ace_btc_signer::{InputSigningPolicy, MemorySessionJournal, VaultSigner};
use ace_defi::bitcoin::{
    deposit_intent_commitment, select_vault_inputs, verify_taproot_key_path_schnorr, BitcoinWithdrawalStatus,
};
use ace_defi::{
    decode_bitcoin_batch_status_payload, decode_bitcoin_build_batch_payload, decode_bitcoin_headers_payload,
    decode_bitcoin_replace_batch_payload, decode_bitcoin_withdrawal_proof_payload, OP_BITCOIN_BATCH_STATUS,
    OP_BITCOIN_BUILD_BATCH, OP_BITCOIN_HEADERS, OP_BITCOIN_REPLACE_BATCH, OP_BITCOIN_WITHDRAWAL_PROOF,
};
use ace_model::account::AccountId;
use bitcoin::absolute::LockTime;
use bitcoin::block::{Header, Version as BlockVersion};
use bitcoin::consensus::{deserialize, serialize};
use bitcoin::hashes::{sha256d, Hash as _};
use bitcoin::script::PushBytesBuf;
use bitcoin::transaction::Version;
use bitcoin::{
    Amount, Block, BlockHash, CompactTarget, MerkleBlock, OutPoint, ScriptBuf, Sequence, Transaction, TxIn,
    TxMerkleNode, TxOut, Txid, Witness,
};
use frost_secp256k1_tr as frost;
use rand::rngs::OsRng;
use serde_json::{json, Value};

use crate::http::route;
use crate::ops::{self, SignerLink};
use crate::service::*;

const CSV: u16 = 144;

// In-process FROST signers (same request handling as tests/vault_tool.rs).

struct InProcess(VaultSigner);

impl SignerLink for InProcess {
    fn call(&mut self, request: &Value) -> ops::Result<String> {
        let session: [u8; 32] = hex::decode(request["session_id_hex"].as_str().unwrap()).unwrap().try_into().unwrap();
        match request["method"].as_str().unwrap() {
            "round1" => {
                let prevouts: Vec<TxOut> = request["prevouts_hex"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|p| deserialize(&hex::decode(p.as_str().unwrap()).unwrap()).unwrap())
                    .collect();
                let refunds = request["input_hatch_refunds_hex"].as_array().unwrap();
                let refunds = if refunds.is_empty() {
                    vec![None; prevouts.len()]
                } else {
                    refunds.iter().map(|r| Some(hex::decode(r.as_str().unwrap()).unwrap().try_into().unwrap())).collect()
                };
                let policy = InputSigningPolicy {
                    canonical_unsigned_transaction: hex::decode(request["unsigned_tx_hex"].as_str().unwrap()).unwrap(),
                    prevouts,
                    input_index: request["input_index"].as_u64().unwrap() as usize,
                    vault_script_pubkey: self.0.vault_script_pubkey().clone(),
                    max_fee_sats: request["requested_max_fee_sats"].as_u64().unwrap(),
                    taproot_internal_key: self.0.taproot_internal_key(),
                    reclaim_csv_delta: self.0.reclaim_csv_delta(),
                    input_hatch_refunds: refunds,
                };
                let commitments = self.0.round1(session, &policy).map_err(|e| e.to_string())?;
                Ok(hex::encode(commitments.serialize().unwrap()))
            }
            "round2" => {
                let package =
                    frost::SigningPackage::deserialize(&hex::decode(request["signing_package_hex"].as_str().unwrap()).unwrap())
                        .unwrap();
                Ok(hex::encode(self.0.round2(session, &package).map_err(|e| e.to_string())?.serialize()))
            }
            other => panic!("unknown method {other}"),
        }
    }
}

struct TestSigners {
    public: PublicKeyPackage,
    keys: Vec<KeyPackage>,
}

impl TestSigners {
    fn new() -> Self {
        let (shares, public) =
            frost::keys::generate_with_dealer(5, 3, frost::keys::IdentifierList::Default, &mut OsRng).unwrap();
        let keys = shares.into_values().map(|s| KeyPackage::try_from(s).unwrap()).collect();
        Self { public, keys }
    }
    fn internal(&self) -> [u8; 32] {
        ops::internal_key(&self.public).unwrap()
    }
    fn vault_script(&self) -> ScriptBuf {
        ops::vault_script_pubkey(&self.public).unwrap()
    }
}

impl Signers for TestSigners {
    fn sign(&self, unsigned_tx: &[u8], prevouts: &[TxOut], hatch: Option<&ops::HatchSweep>, max_fee_sats: u64) -> Result<Transaction> {
        // Signers 1, 3 and 5.
        let mut links: Vec<(Identifier, Box<dyn SignerLink>)> = [0usize, 2, 4]
            .into_iter()
            .map(|i| {
                let key = self.keys[i].clone();
                let id = *key.identifier();
                let signer = VaultSigner::with_hatch(
                    key,
                    None,
                    self.vault_script(),
                    self.internal(),
                    CSV,
                    20_000,
                    Box::<MemorySessionJournal>::default(),
                );
                (id, Box::new(InProcess(signer)) as Box<dyn SignerLink>)
            })
            .collect();
        ops::sign_transaction(&self.public, &mut links, unsigned_tx, prevouts, hatch, max_fee_sats)
    }
    fn reachable(&self) -> usize {
        3
    }
}

// In-memory Bitcoin chain.

#[derive(Default)]
struct Chain {
    blocks: Vec<Block>,
    mempool: Vec<Transaction>,
    /// Blocks a reorg took off the main chain, with their heights.
    stale: Vec<(u64, Block)>,
    fee_rate: f64,
    /// Bitcoin Core JSON-RPC error objects the next broadcasts get, in order;
    /// a string stands for a request that got no answer.
    refusals: Vec<Value>,
}

struct FakeBtc(Mutex<Chain>);

impl FakeBtc {
    fn new(blocks: usize) -> Self {
        let btc = FakeBtc(Mutex::new(Chain { fee_rate: 3.0, ..Chain::default() }));
        for _ in 0..blocks {
            btc.mine(vec![]);
        }
        btc
    }

    fn mine(&self, mut txs: Vec<Transaction>) -> Block {
        let mut chain = self.0.lock().unwrap();
        let height = chain.blocks.len() as i64;
        txs.extend(std::mem::take(&mut chain.mempool));
        let coinbase = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::builder().push_int(height).into_script(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut { value: Amount::ZERO, script_pubkey: ScriptBuf::new() }],
        };
        let mut block = Block {
            header: Header {
                version: BlockVersion::TWO,
                prev_blockhash: chain.blocks.last().map_or(BlockHash::all_zeros(), |b| b.block_hash()),
                merkle_root: TxMerkleNode::all_zeros(),
                time: 1_700_000_000 + height as u32,
                bits: CompactTarget::from_consensus(0x207f_ffff),
                nonce: 0,
            },
            txdata: std::iter::once(coinbase).chain(txs).collect(),
        };
        block.header.merkle_root = block.compute_merkle_root().unwrap();
        chain.blocks.push(block.clone());
        block
    }

    /// Drop the top `depth` blocks from the main chain, as a reorg would.
    fn reorg(&self, depth: usize) {
        let mut chain = self.0.lock().unwrap();
        for _ in 0..depth {
            let height = chain.blocks.len() as u64 - 1;
            let block = chain.blocks.pop().unwrap();
            chain.stale.push((height, block));
        }
    }

    fn block(&self, hash: &str) -> Result<(u64, Block)> {
        let chain = self.0.lock().unwrap();
        chain
            .blocks
            .iter()
            .enumerate()
            .map(|(h, b)| (h as u64, b))
            .chain(chain.stale.iter().map(|(h, b)| (*h, b)))
            .find(|(_, b)| b.block_hash().to_string() == hash)
            .map(|(h, b)| (h, b.clone()))
            .ok_or_else(|| format!("unknown block {hash}"))
    }

    fn header(&self, height: u64) -> Header {
        self.0.lock().unwrap().blocks[height as usize].header
    }
}

impl BitcoinChain for FakeBtc {
    fn tip_height(&self) -> Result<u64> {
        Ok(self.0.lock().unwrap().blocks.len() as u64 - 1)
    }
    fn block_hash(&self, height: u64) -> Result<String> {
        Ok(self.header(height).block_hash().to_string())
    }
    fn header_info(&self, hash: &str) -> Result<(u64, i64, String)> {
        let (height, block) = self.block(hash)?;
        let tip = self.tip_height()?;
        let on_main = self.0.lock().unwrap().blocks.get(height as usize).map(|b| b.block_hash().to_string()) == Some(hash.to_string());
        let confirmations = if on_main { (tip - height + 1) as i64 } else { -1 };
        Ok((height, confirmations, block.header.prev_blockhash.to_string()))
    }
    fn header_hex(&self, hash: &str) -> Result<String> {
        Ok(hex::encode(serialize(&self.block(hash)?.1.header)))
    }
    fn block_txids(&self, hash: &str) -> Result<Vec<String>> {
        Ok(self.block(hash)?.1.txdata.iter().map(|t| t.compute_txid().to_string()).collect())
    }
    fn raw_block(&self, hash: &str) -> Result<String> {
        Ok(hex::encode(serialize(&self.block(hash)?.1)))
    }
    fn raw_transaction(&self, txid: &str, block: &str) -> Result<String> {
        let (_, block) = self.block(block)?;
        block
            .txdata
            .iter()
            .find(|t| t.compute_txid().to_string() == txid)
            .map(|t| hex::encode(serialize(t)))
            .ok_or_else(|| "transaction not in block".into())
    }
    fn txout_proof(&self, txid: &str, block: &str) -> Result<String> {
        let (_, block) = self.block(block)?;
        Ok(hex::encode(serialize(&MerkleBlock::from_block_with_predicate(&block, |t| t.to_string() == txid))))
    }
    fn fee_rate(&self) -> Result<f64> {
        Ok(self.0.lock().unwrap().fee_rate)
    }
    fn send(&self, raw_hex: &str) -> std::result::Result<(), SendError> {
        let tx: Transaction = deserialize(&hex::decode(raw_hex).unwrap()).map_err(|e| SendError::Other(e.to_string()))?;
        let mut chain = self.0.lock().unwrap();
        if !chain.refusals.is_empty() {
            let refusal = chain.refusals.remove(0);
            return match refusal.as_str() {
                Some(transport) => Err(SendError::Other(transport.to_string())),
                None => crate::clients::classify_send_error(&refusal),
            };
        }
        let txid = tx.compute_txid();
        let known = chain.mempool.iter().chain(chain.blocks.iter().flat_map(|b| &b.txdata)).any(|t| t.compute_txid() == txid);
        let spent = chain
            .blocks
            .iter()
            .flat_map(|b| &b.txdata)
            .any(|t| t.input.iter().any(|i| tx.input.iter().any(|j| j.previous_output == i.previous_output)));
        if !known && spent {
            return Err(SendError::Other("bad-txns-inputs-missingorspent".into()));
        }
        if !known {
            chain.mempool.push(tx);
        }
        Ok(())
    }
}

// In-memory ACE.

struct AceState {
    vault: Vault,
    vault_script: ScriptBuf,
    /// Relayed headers from the checkpoint at `base` upwards.
    base: u64,
    headers: Vec<Header>,
    nonces: BTreeMap<&'static str, u64>,
    claimed: HashSet<(String, u32)>,
    claimability: ace_defi::bitcoin::BitcoinHatchClaimability,
    claim_plans: Vec<Value>,
    withdrawals: Vec<Withdrawal>,
    destinations: Vec<(ScriptBuf, u64)>,
    batches: BTreeMap<String, Batch>,
    utxos: Vec<VaultUtxo>,
    /// Batch construction fails, as for an ACE transaction that does not execute.
    fail_builds: bool,
}

struct FakeAce(Mutex<AceState>);

fn key(who: Signer) -> &'static str {
    match who {
        Signer::Founder => "founder",
        Signer::Claimer => "claimer",
    }
}

impl FakeAce {
    fn new(signers: &TestSigners, btc: &FakeBtc, checkpoint: u64) -> Self {
        FakeAce(Mutex::new(AceState {
            vault: Vault {
                version: 1,
                network: "Regtest".into(),
                script_pubkey: signers.vault_script().to_bytes(),
                taproot_output_key: signers.internal(),
                max_deposit_sats: 100_000_000,
                reclaim_csv_delta: CSV,
                max_hatch_sweep_fee_sats: 10_000,
                signer_threshold: 3,
            },
            vault_script: signers.vault_script(),
            base: checkpoint,
            headers: vec![btc.header(checkpoint)],
            nonces: BTreeMap::new(),
            claimed: HashSet::new(),
            claimability: ace_defi::bitcoin::BitcoinHatchClaimability {
                retired_at_height: None,
                retirement_grace_blocks: 144,
                recipient_archived: false,
                max_single_deposit_sats: u64::MAX,
            },
            claim_plans: Vec::new(),
            withdrawals: Vec::new(),
            destinations: Vec::new(),
            batches: BTreeMap::new(),
            utxos: Vec::new(),
            fail_builds: false,
        }))
    }

    fn finalized_header(&self, hash: BlockHash) -> Option<Header> {
        let s = self.0.lock().unwrap();
        let tip = s.base + s.headers.len() as u64 - 1;
        s.headers
            .iter()
            .enumerate()
            .find(|(i, h)| h.block_hash() == hash && s.base + *i as u64 + 5 <= tip)
            .map(|(_, h)| *h)
    }

    /// The transaction a gettxoutproof proves, checked against a finalized relayed header.
    fn proven(&self, proof: &Value) -> Transaction {
        let tx: Transaction = deserialize(&hex::decode(proof["raw_tx_hex"].as_str().unwrap()).unwrap()).unwrap();
        let merkle: MerkleBlock = deserialize(&hex::decode(proof["txoutproof_hex"].as_str().unwrap()).unwrap()).unwrap();
        let (mut matches, mut indexes) = (vec![], vec![]);
        let root = merkle.txn.extract_matches(&mut matches, &mut indexes).unwrap();
        assert_eq!(matches, vec![tx.compute_txid()]);
        let header = self.finalized_header(merkle.header.block_hash()).expect("block finalized on ACE");
        assert_eq!(header.merkle_root, root);
        tx
    }

    fn withdrawal_of(s: &AceState, id: u64) -> &Withdrawal {
        s.withdrawals.iter().find(|w| w.withdrawal_id == id).unwrap()
    }

    /// The ledger's batch transaction: fees charged in id order up to each budget, then the change.
    fn batch_tx(s: &AceState, ids: &[u64], inputs: &[([u8; 32], u32)], change: u64, fee: u64) -> Transaction {
        let mut remaining = fee;
        let mut output: Vec<TxOut> = ids
            .iter()
            .map(|id| {
                let w = Self::withdrawal_of(s, *id);
                let charged = remaining.min(w.fee_budget_sats);
                remaining -= charged;
                let script = s.destinations[s.withdrawals.iter().position(|x| x.withdrawal_id == *id).unwrap()].0.clone();
                TxOut { value: Amount::from_sat(w.amount_sats - charged), script_pubkey: script }
            })
            .collect();
        assert_eq!(remaining, 0);
        if change != 0 {
            output.push(TxOut { value: Amount::from_sat(change), script_pubkey: s.vault_script.clone() });
        }
        Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: inputs
                .iter()
                .map(|(txid, vout)| TxIn {
                    previous_output: OutPoint { txid: Txid::from_byte_array(*txid), vout: *vout },
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                    witness: Witness::new(),
                })
                .collect(),
            output,
        }
    }

    fn set_batch(s: &mut AceState, txid: [u8; 32], status: BitcoinWithdrawalStatus) {
        s.batches.get_mut(&display_hex(&txid)).unwrap().status = status;
        for w in s.withdrawals.iter_mut().filter(|w| w.batch_txid == Some(txid)) {
            w.status = status;
        }
    }
}

impl Ace for FakeAce {
    fn vault(&self) -> Result<Vault> {
        Ok(self.0.lock().unwrap().vault.clone())
    }
    fn tip(&self) -> Result<AceTip> {
        let s = self.0.lock().unwrap();
        let height = s.base + s.headers.len() as u64 - 1;
        Ok(AceTip { height, hash: s.headers.last().unwrap().block_hash().to_string(), finalized_height: height - 5 })
    }
    fn nonce(&self, who: Signer) -> Result<u64> {
        Ok(*self.0.lock().unwrap().nonces.get(key(who)).unwrap_or(&0))
    }
    fn submit(&self, who: Signer, payload: &[u8]) -> Result<String> {
        // A withdrawal proof is checked against the relayed headers before the state lock is taken.
        let proof_root = (payload[0] == OP_BITCOIN_WITHDRAWAL_PROOF).then(|| {
            let request = decode_bitcoin_withdrawal_proof_payload(payload).unwrap();
            let proof = &request.proof;
            let tx: Transaction = deserialize(&proof.raw_transaction).unwrap();
            assert_eq!(tx.compute_txid().to_byte_array(), request.txid);
            let mut node = request.txid;
            let mut index = proof.tx_index;
            for sibling in &proof.merkle_branch {
                let (l, r) = if index % 2 == 0 { (node, *sibling) } else { (*sibling, node) };
                let mut bytes = [0u8; 64];
                bytes[..32].copy_from_slice(&l);
                bytes[32..].copy_from_slice(&r);
                node = sha256d::Hash::hash(&bytes).to_byte_array();
                index /= 2;
            }
            let header = self.finalized_header(BlockHash::from_byte_array(proof.block_hash)).expect("finalized");
            assert_eq!(header.merkle_root.to_byte_array(), node, "withdrawal proof reaches the merkle root");
            request
        });
        let mut s = self.0.lock().unwrap();
        let nonce = *s.nonces.get(key(who)).unwrap_or(&0);
        let payload_nonce = match payload[0] {
            OP_BITCOIN_HEADERS => {
                assert_eq!(who, Signer::Founder);
                let submission = decode_bitcoin_headers_payload(payload).unwrap();
                for raw in submission.headers {
                    let header: Header = deserialize(&raw).unwrap();
                    assert_eq!(header.prev_blockhash, s.headers.last().unwrap().block_hash(), "headers connect");
                    s.headers.push(header);
                }
                submission.nonce
            }
            0x16 => {
                assert_eq!(who, Signer::Claimer);
                let txid = Txid::from_byte_array(payload[9..41].try_into().unwrap()).to_string();
                let vout = u32::from_le_bytes(payload[41..45].try_into().unwrap());
                s.claimed.insert((txid, vout));
                u64::from_le_bytes(payload[1..9].try_into().unwrap())
            }
            OP_BITCOIN_BUILD_BATCH => {
                assert_eq!(who, Signer::Founder);
                let request = decode_bitcoin_build_batch_payload(payload).unwrap();
                if s.fail_builds {
                    return Err("ACE transaction failed: build batch".into());
                }
                // The ledger's selection: unreserved outputs of the requested vault version.
                let available: Vec<VaultUtxo> = s
                    .utxos
                    .iter()
                    .filter(|u| {
                        u.spent_by.is_none()
                            && u.vault_version == request.vault_version
                            && u.script_pubkey == s.vault_script.as_bytes()
                    })
                    .cloned()
                    .collect();
                let needed: u64 = request.withdrawal_ids.iter().map(|id| Self::withdrawal_of(&s, *id).amount_sats).sum();
                let (inputs, total) = select_vault_inputs(available, needed).map_err(|e| e.to_string())?;
                let input_outpoints: Vec<([u8; 32], u32)> = inputs.iter().map(|u| (u.txid, u.vout)).collect();
                let tx = Self::batch_tx(&s, &request.withdrawal_ids, &input_outpoints, total - needed, request.fee_sats);
                let txid = tx.compute_txid().to_byte_array();
                for u in s.utxos.iter_mut().filter(|u| input_outpoints.contains(&(u.txid, u.vout))) {
                    u.spent_by = Some(txid);
                }
                for id in &request.withdrawal_ids {
                    s.withdrawals.iter_mut().find(|w| w.withdrawal_id == *id).unwrap().batch_txid = Some(txid);
                }
                s.batches.insert(
                    display_hex(&txid),
                    Batch {
                        input_outpoints,
                        unsigned_transaction: serialize(&tx),
                        fee_sats: request.fee_sats,
                        status: BitcoinWithdrawalStatus::Batched,
                        replaces: None,
                    },
                );
                Self::set_batch(&mut s, txid, BitcoinWithdrawalStatus::Batched);
                request.nonce
            }
            OP_BITCOIN_REPLACE_BATCH => {
                assert_eq!(who, Signer::Founder);
                let request = decode_bitcoin_replace_batch_payload(payload).unwrap();
                let previous = s.batches[&display_hex(&request.previous_txid)].clone();
                assert_eq!(previous.status, BitcoinWithdrawalStatus::Signing);
                assert!(request.new_fee_sats > previous.fee_sats);
                let ids: Vec<u64> =
                    s.withdrawals.iter().filter(|w| w.batch_txid == Some(request.previous_txid)).map(|w| w.withdrawal_id).collect();
                assert!(request.new_fee_sats <= ids.iter().map(|id| Self::withdrawal_of(&s, *id).fee_budget_sats).sum());
                let old: Transaction = deserialize(&previous.unsigned_transaction).unwrap();
                let change = old.output.get(ids.len()).map_or(0, |o| o.value.to_sat());
                let tx = Self::batch_tx(&s, &ids, &previous.input_outpoints, change, request.new_fee_sats);
                let txid = tx.compute_txid().to_byte_array();
                Self::set_batch(&mut s, request.previous_txid, BitcoinWithdrawalStatus::Superseded);
                for u in s.utxos.iter_mut().filter(|u| u.spent_by == Some(request.previous_txid)) {
                    u.spent_by = Some(txid);
                }
                for w in s.withdrawals.iter_mut().filter(|w| w.batch_txid == Some(request.previous_txid)) {
                    w.batch_txid = Some(txid);
                }
                s.batches.insert(
                    display_hex(&txid),
                    Batch {
                        input_outpoints: previous.input_outpoints,
                        unsigned_transaction: serialize(&tx),
                        fee_sats: request.new_fee_sats,
                        status: BitcoinWithdrawalStatus::Signing,
                        replaces: Some(request.previous_txid),
                    },
                );
                Self::set_batch(&mut s, txid, BitcoinWithdrawalStatus::Signing);
                request.nonce
            }
            OP_BITCOIN_BATCH_STATUS => {
                assert_eq!(who, Signer::Founder);
                let request = decode_bitcoin_batch_status_payload(payload).unwrap();
                Self::set_batch(&mut s, request.txid, request.status);
                request.nonce
            }
            OP_BITCOIN_WITHDRAWAL_PROOF => {
                assert_eq!(who, Signer::Founder);
                let request = proof_root.unwrap();
                // The spent inputs leave the live set and the change joins it.
                let batch = s.batches[&display_hex(&request.txid)].clone();
                s.utxos.retain(|u| !batch.input_outpoints.contains(&(u.txid, u.vout)));
                // As the ledger: the withdrawals of the RBF family now point at the confirmed member.
                let in_family = |s: &AceState, mut member: [u8; 32]| loop {
                    if member == request.txid {
                        return true;
                    }
                    match s.batches[&display_hex(&member)].replaces {
                        Some(parent) => member = parent,
                        None => return false,
                    }
                };
                let current: Vec<[u8; 32]> = s
                    .withdrawals
                    .iter()
                    .filter_map(|w| w.batch_txid)
                    .filter(|t| in_family(&s, *t))
                    .collect();
                for t in current.iter().filter(|t| **t != request.txid) {
                    s.batches.get_mut(&display_hex(t)).unwrap().status = BitcoinWithdrawalStatus::Superseded;
                }
                for w in s.withdrawals.iter_mut().filter(|w| w.batch_txid.is_some_and(|t| current.contains(&t))) {
                    w.batch_txid = Some(request.txid);
                }
                let paid = current.len();
                let tx: Transaction = deserialize(&batch.unsigned_transaction).unwrap();
                if let Some(change) = tx.output.get(paid) {
                    s.utxos.push(VaultUtxo {
                        txid: request.txid,
                        vout: paid as u32,
                        value_sats: change.value.to_sat(),
                        script_pubkey: change.script_pubkey.to_bytes(),
                        vault_version: 1,
                        spent_by: None,
                        confirmed_spent: false,
                    });
                }
                Self::set_batch(&mut s, request.txid, BitcoinWithdrawalStatus::Finalized);
                request.nonce
            }
            other => panic!("unexpected opcode {other:#x}"),
        };
        assert_eq!(payload_nonce, nonce, "payload carries the signer's nonce");
        s.nonces.insert(key(who), nonce + 1);
        Ok(format!("tx{nonce}"))
    }
    fn plan_hatch_claim(&self, params: Value) -> Result<Value> {
        let deposit = self.proven(&params[0]);
        let sweep = self.proven(&params[1]);
        let vout = params[3].as_u64().unwrap() as u32;
        let vault_script = self.0.lock().unwrap().vault_script.clone();
        // The sweep spends the deposit's hatch output into the pooled vault with a valid key-path signature.
        assert_eq!(sweep.input[0].previous_output, OutPoint { txid: deposit.compute_txid(), vout });
        assert_eq!(sweep.output[0].script_pubkey, vault_script);
        verify_taproot_key_path_schnorr(&sweep, 0, std::slice::from_ref(&deposit.output[vout as usize])).unwrap();
        let intent: [u8; 32] = hex::decode(params[5].as_str().unwrap()).unwrap().try_into().unwrap();
        let recipient: [u8; 32] = hex::decode(params[6].as_str().unwrap()).unwrap().try_into().unwrap();
        let mut commitment = vec![0x6a, 0x20];
        commitment.extend_from_slice(&deposit_intent_commitment(&intent, &AccountId(recipient)));
        assert!(deposit.output.iter().any(|o| o.script_pubkey.as_bytes() == commitment.as_slice()));
        let nonce = params[7].as_u64().unwrap();
        let mut payload = vec![0x16];
        payload.extend_from_slice(&nonce.to_le_bytes());
        payload.extend_from_slice(&deposit.compute_txid().to_byte_array());
        payload.extend_from_slice(&vout.to_le_bytes());
        self.0.lock().unwrap().claim_plans.push(params);
        Ok(json!({"payload_hex": hex::encode(payload), "amount_sats": sweep.output[0].value.to_sat()}))
    }
    fn hatch_claimability(&self, _vault_version: u32, _recipient: &str) -> Result<ace_defi::bitcoin::BitcoinHatchClaimability> {
        Ok(self.0.lock().unwrap().claimability.clone())
    }
    fn is_claimed(&self, txid: &str, vout: u32) -> Result<bool> {
        Ok(self.0.lock().unwrap().claimed.contains(&(txid.to_string(), vout)))
    }
    fn open_bitcoin_withdrawal_ids(&self) -> Result<Vec<u64>> {
        let s = self.0.lock().unwrap();
        Ok(s.withdrawals.iter().filter(|w| w.status != BitcoinWithdrawalStatus::Finalized).map(|w| w.withdrawal_id).collect())
    }
    fn withdrawal(&self, id: u64) -> Result<Option<Withdrawal>> {
        Ok(self.0.lock().unwrap().withdrawals.iter().find(|w| w.withdrawal_id == id).cloned())
    }
    fn batch(&self, txid_display: &str) -> Result<Option<Batch>> {
        Ok(self.0.lock().unwrap().batches.get(txid_display).cloned())
    }
    fn vault_utxos(&self) -> Result<Vec<VaultUtxo>> {
        Ok(self.0.lock().unwrap().utxos.clone())
    }
}

// Helpers.

fn vault_utxo(byte: u8, value_sats: u64, script_pubkey: Vec<u8>) -> VaultUtxo {
    VaultUtxo {
        txid: [byte; 32],
        vout: 0,
        value_sats,
        script_pubkey,
        vault_version: 1,
        spent_by: None,
        confirmed_spent: false,
    }
}

type TestService = Service<FakeBtc, FakeAce, TestSigners>;

fn refund_xonly() -> [u8; 32] {
    let secp = bitcoin::secp256k1::Secp256k1::new();
    let secret = bitcoin::secp256k1::SecretKey::from_slice(&[22u8; 32]).unwrap();
    bitcoin::secp256k1::Keypair::from_secret_key(&secp, &secret).x_only_public_key().0.serialize()
}

fn setup() -> (TestService, [u8; 32]) {
    let signers = TestSigners::new();
    let btc = FakeBtc::new(20);
    let ace = FakeAce::new(&signers, &btc, 10);
    let internal = signers.internal();
    (Service::new(btc, ace, signers, None, owner(&internal)).unwrap(), internal)
}

fn owner(internal: &[u8; 32]) -> StateOwner {
    StateOwner { ace_chain_id: 122766, vault_version: 1, taproot_output_key: hex::encode(internal) }
}

fn deposit_tx(internal: &[u8; 32], amount: u64, intent: [u8; 32], recipient: [u8; 32]) -> Transaction {
    let hatch = ace_defi::bitcoin::hatch_script_pubkey_parts(internal, &refund_xonly(), CSV).unwrap();
    let commitment = deposit_intent_commitment(&intent, &AccountId(recipient));
    Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint { txid: Txid::from_byte_array([3; 32]), vout: 0 },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![
            TxOut { value: Amount::from_sat(amount), script_pubkey: hatch },
            TxOut {
                value: Amount::ZERO,
                script_pubkey: ScriptBuf::new_op_return(PushBytesBuf::try_from(commitment.to_vec()).unwrap()),
            },
            TxOut {
                value: Amount::from_sat(7_000),
                script_pubkey: ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array([8; 20])),
            },
        ],
    }
}

fn registration(tx: &Transaction, amount: u64) -> Value {
    json!({
        "txid": tx.compute_txid().to_string(),
        "vout": 0,
        "amount_sats": amount,
        "intent": hex::encode([9u8; 32]),
        "recipient": hex::encode([0x11u8; 32]),
        "refund_xonly": hex::encode(refund_xonly()),
    })
}

fn post(service: &TestService, body: &Value, client: &str) -> (u16, Value) {
    route(service, "POST", "/api/btc-bridge/deposits", body.to_string().as_bytes(), client)
}

fn state_of(service: &TestService, tx: &Transaction) -> Value {
    route(service, "GET", &format!("/api/btc-bridge/deposits/{}/0", tx.compute_txid()), b"", "x").1
}

// Tests.

#[test]
fn a_registered_deposit_is_swept_by_three_signers_claimed_and_credited() {
    let (service, internal) = setup();
    let tx = deposit_tx(&internal, 50_000, [9; 32], [0x11; 32]);
    let (code, status) = post(&service, &registration(&tx, 50_000), "1.2.3.4");
    assert_eq!((code, status["state"].as_str()), (200, Some("registered")));
    service.cycle();
    assert_eq!(service.health().last_error, None);
    // The header relay brought ACE from its checkpoint (10) to the node's tip (19) in the first cycle.
    assert_eq!(service.ace.tip().unwrap().height, 19);

    service.btc.mine(vec![tx.clone()]);
    service.cycle();
    let status = state_of(&service, &tx);
    assert_eq!((status["state"].as_str(), status["confirmations"].as_u64()), (Some("confirming"), Some(1)));

    for _ in 0..4 {
        service.btc.mine(vec![]);
    }
    service.cycle();
    assert_eq!(state_of(&service, &tx)["state"], "confirming", "five confirmations are not enough");

    service.btc.mine(vec![]);
    service.cycle();
    let status = state_of(&service, &tx);
    assert_eq!(status["state"], "sweeping");
    let sweep_txid = status["sweep_txid"].as_str().unwrap().to_string();
    // 3 sat/vB x 111 vB.
    let fee = service.state_snapshot().deposits.values().next().unwrap().sweep_fee_sats.unwrap();
    assert_eq!(fee, 333);

    let sweep_block = service.btc.mine(vec![]);
    assert!(sweep_block.txdata.iter().any(|t| t.compute_txid().to_string() == sweep_txid), "sweep was broadcast");
    for _ in 0..4 {
        service.btc.mine(vec![]);
    }
    service.cycle();
    assert_eq!(state_of(&service, &tx)["state"], "sweeping", "the sweep block is not final on ACE yet");

    service.btc.mine(vec![]);
    service.cycle();
    let status = state_of(&service, &tx);
    assert_eq!(status["state"], "claimed", "{status}");
    assert_eq!(status["credited_sats"], 50_000 - fee);
    assert_eq!(status["sweep_confirmations"], 6);
    let plans = service.ace.0.lock().unwrap().claim_plans.clone();
    assert_eq!(plans.len(), 1);
    let expected = [
        json!(1),
        json!(0),
        json!(hex::encode(refund_xonly())),
        json!(hex::encode([9u8; 32])),
        json!(hex::encode([0x11u8; 32])),
        json!(0),
    ];
    assert_eq!(&plans[0].as_array().unwrap()[2..], &expected);
    service.cycle();
    assert_eq!(service.health().last_error, None);
}

#[test]
fn a_deposit_that_differs_from_its_registration_is_rejected_and_never_swept() {
    let (service, internal) = setup();
    let tx = deposit_tx(&internal, 50_000, [9; 32], [0x11; 32]);
    assert_eq!(post(&service, &registration(&tx, 60_000), "1.2.3.4").0, 200);
    let other_recipient = deposit_tx(&internal, 50_000, [9; 32], [0x22; 32]);
    assert_eq!(post(&service, &registration(&other_recipient, 50_000), "1.2.3.4").0, 200);
    service.cycle();
    service.btc.mine(vec![tx.clone(), other_recipient.clone()]);
    for _ in 0..6 {
        service.btc.mine(vec![]);
    }
    service.cycle();
    service.cycle();
    for (t, reason) in [(&tx, "registered amount"), (&other_recipient, "intent and recipient")] {
        let status = state_of(&service, t);
        assert_eq!(status["state"], "rejected");
        assert!(status["error"].as_str().unwrap().contains(reason), "{status}");
    }
    assert!(service.btc.0.lock().unwrap().mempool.is_empty(), "nothing swept");
}

#[test]
fn registrations_are_validated_limited_and_idempotent() {
    let (service, internal) = setup();
    let tx = deposit_tx(&internal, 50_000, [9; 32], [0x11; 32]);
    let body = registration(&tx, 50_000);
    let with = |field: &str, value: Value| {
        let mut b = body.clone();
        b[field] = value;
        b
    };
    assert_eq!(post(&service, &with("refund_xonly", json!("00".repeat(32))), "a").0, 400);
    assert_eq!(post(&service, &with("amount_sats", json!(10_546)), "a").0, 400);
    assert_eq!(post(&service, &with("amount_sats", json!(100_000_001)), "a").0, 400);
    assert_eq!(post(&service, &with("txid", json!("zz")), "a").0, 400);
    assert_eq!(route(&service, "POST", "/api/btc-bridge/deposits", b"{", "a").0, 400);
    assert_eq!(post(&service, &body, "a").0, 200);
    assert_eq!(post(&service, &body, "a").0, 200, "same parameters again");
    assert_eq!(post(&service, &with("amount_sats", json!(50_001)), "a").0, 409);
    assert_eq!(route(&service, "GET", "/api/btc-bridge/deposits/ab/0", b"", "a").0, 404);
    assert_eq!(route(&service, "GET", "/api/btc-bridge/health", b"", "a").1["ok"], false, "no cycle has run yet");
    service.cycle();
    assert_eq!(route(&service, "GET", "/api/btc-bridge/health", b"", "a").1["ok"], true);

    // One client address: 20 new registrations an hour, each for a different recipient.
    let fresh = |n: u8| {
        let mut b = with("txid", json!(hex::encode([n; 32])));
        b["recipient"] = json!(hex::encode([n + 0x40; 32]));
        b
    };
    let codes: Vec<u16> = (1..=21).map(|n| post(&service, &fresh(n), "b").0).collect();
    assert!(codes[..20].iter().all(|c| *c == 200), "{codes:?}");
    assert_eq!(codes[20], 429);
    // One recipient: 20 an hour across client addresses.
    let same_recipient = |n: u8| with("txid", json!(hex::encode([n.wrapping_add(100); 32])));
    let codes: Vec<u16> = (1..=20).map(|n| post(&service, &same_recipient(n), &format!("c{n}")).0).collect();
    assert_eq!(codes.iter().filter(|c| **c == 200).count(), 19, "the first registration counts too");
}

#[test]
fn a_deposit_in_a_block_that_replaced_a_scanned_block_is_recorded() {
    let (service, internal) = setup();
    let tx = deposit_tx(&internal, 50_000, [9; 32], [0x11; 32]);
    assert_eq!(post(&service, &registration(&tx, 50_000), "a").0, 200);
    service.btc.mine(vec![]);
    service.cycle();
    // The scanned block 20 is replaced; the deposit confirms in the new block 20.
    // Only the scan runs here: the in-memory ACE does not model a header reorg.
    service.btc.reorg(1);
    let replacement = service.btc.mine(vec![tx.clone()]);
    service.btc.mine(vec![]);
    service.scan_blocks().unwrap();
    let block = service.state_snapshot().deposits.values().next().unwrap().block.clone();
    assert_eq!(block.map(|b| (b.height, b.hash)), Some((20, replacement.block_hash().to_string())));
}

#[test]
fn an_unseen_registration_expires() {
    let (service, internal) = setup();
    let tx = deposit_tx(&internal, 50_000, [9; 32], [0x11; 32]);
    assert_eq!(post(&service, &registration(&tx, 50_000), "a").0, 200);
    for _ in 0..=REGISTRATION_EXPIRY_BLOCKS {
        service.btc.mine(vec![]);
    }
    service.cycle();
    assert_eq!(state_of(&service, &tx)["state"], "expired");
}

#[test]
fn a_withdrawal_is_batched_signed_broadcast_and_finalized() {
    let (service, _) = setup();
    let vault_script = service.ace.0.lock().unwrap().vault_script.clone();
    let destination = ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array([5; 20]));
    {
        let mut s = service.ace.0.lock().unwrap();
        s.utxos.push(vault_utxo(4, 100_000, vault_script.to_bytes()));
        s.withdrawals.push(Withdrawal {
            withdrawal_id: 0,
            amount_sats: 40_000,
            fee_budget_sats: 5_000,
            status: BitcoinWithdrawalStatus::Requested,
            batch_txid: None,
        });
        s.destinations.push((destination.clone(), 40_000));
    }
    let status = || service.ace.0.lock().unwrap().withdrawals[0].status;
    service.cycle();
    assert_eq!(status(), BitcoinWithdrawalStatus::Batched);
    service.cycle();
    assert_eq!(status(), BitcoinWithdrawalStatus::Signing);
    service.cycle();
    assert_eq!(status(), BitcoinWithdrawalStatus::Broadcast);
    let block = service.btc.mine(vec![]);
    let payout = block
        .txdata
        .iter()
        .find(|t| t.output.iter().any(|o| o.script_pubkey == destination))
        .expect("payout broadcast");
    // 3 sat/vB x (11 + 58 + 2 x 43) vB for its one input and two outputs, within the 5,000 sat budget.
    assert_eq!(payout.output[0].value.to_sat(), 40_000 - 465);
    let prevout = TxOut { value: Amount::from_sat(100_000), script_pubkey: vault_script };
    verify_taproot_key_path_schnorr(payout, 0, std::slice::from_ref(&prevout)).unwrap();
    for _ in 0..5 {
        service.btc.mine(vec![]);
    }
    service.cycle();
    assert_eq!(status(), BitcoinWithdrawalStatus::Finalized);
    assert_eq!(service.health().last_error, None);
}

#[test]
fn a_bitcoin_withdrawal_after_other_chains_withdrawals_is_batched() {
    // ACE withdrawal ids are shared by every destination chain: ids 0 to 5 here went to other chains.
    let (service, _) = setup();
    let vault_script = service.ace.0.lock().unwrap().vault_script.clone();
    {
        let mut s = service.ace.0.lock().unwrap();
        s.utxos.push(vault_utxo(4, 100_000, vault_script.to_bytes()));
        s.withdrawals.push(Withdrawal {
            withdrawal_id: 6,
            amount_sats: 40_000,
            fee_budget_sats: 5_000,
            status: BitcoinWithdrawalStatus::Requested,
            batch_txid: None,
        });
        s.destinations.push((ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array([5; 20])), 40_000));
    }
    service.cycle();
    assert_eq!(service.ace.0.lock().unwrap().withdrawals[0].status, BitcoinWithdrawalStatus::Batched);
}

#[test]
fn state_written_for_another_ace_chain_or_vault_is_not_reused() {
    let path = std::env::temp_dir().join(format!("ace-btc-bridge-state-{}.json", std::process::id()));
    let fresh = || {
        let signers = TestSigners::new();
        let btc = FakeBtc::new(20);
        let ace = FakeAce::new(&signers, &btc, 10);
        (btc, ace, signers)
    };
    // A state file kept across a testnet reset: no owner, and a scan height from the old chain.
    std::fs::write(&path, r#"{"scan_height":163249,"deposits":{},"payouts":{}}"#).unwrap();
    let (btc, ace, signers) = fresh();
    let current = owner(&[9; 32]);
    let service = Service::new(btc, ace, signers, Some(path.clone()), current.clone()).unwrap();
    assert_eq!(service.state_snapshot().scan_height, None);

    std::fs::write(
        &path,
        serde_json::to_vec(&State { owner: Some(current.clone()), scan_height: Some(7), ..State::default() }).unwrap(),
    )
    .unwrap();
    let (btc, ace, signers) = fresh();
    assert_eq!(Service::new(btc, ace, signers, Some(path.clone()), current.clone()).unwrap().state_snapshot().scan_height, Some(7));
    let (btc, ace, signers) = fresh();
    let other_chain = StateOwner { ace_chain_id: 122575, ..current.clone() };
    assert_eq!(Service::new(btc, ace, signers, Some(path.clone()), other_chain).unwrap().state_snapshot().scan_height, None);
    let (btc, ace, signers) = fresh();
    let other_vault = StateOwner { taproot_output_key: hex::encode([8u8; 32]), ..current };
    assert_eq!(Service::new(btc, ace, signers, Some(path.clone()), other_vault).unwrap().state_snapshot().scan_height, None);
    let _ = std::fs::remove_file(path);
}

#[test]
fn each_batch_advances_once_per_cycle_when_its_withdrawals_interleave_with_another_batch() {
    let (service, _) = setup();
    let (a, b) = ([0xaa; 32], [0xbb; 32]);
    {
        let mut s = service.ace.0.lock().unwrap();
        for txid in [a, b] {
            s.batches.insert(
                display_hex(&txid),
                Batch {
                    input_outpoints: Vec::new(),
                    unsigned_transaction: Vec::new(),
                    fee_sats: 0,
                    status: BitcoinWithdrawalStatus::Batched,
                    replaces: None,
                },
            );
        }
        for (id, txid) in [(0, a), (1, b), (2, a)] {
            s.withdrawals.push(Withdrawal {
                withdrawal_id: id,
                amount_sats: 40_000,
                fee_budget_sats: 5_000,
                status: BitcoinWithdrawalStatus::Batched,
                batch_txid: Some(txid),
            });
        }
    }
    service.cycle();
    // Advanced twice, batch A would already be past Signing (and fail on its missing inputs).
    assert_eq!(service.ace.0.lock().unwrap().batches[&display_hex(&a)].status, BitcoinWithdrawalStatus::Signing);
    assert_eq!(service.ace.0.lock().unwrap().batches[&display_hex(&b)].status, BitcoinWithdrawalStatus::Signing);
    assert_eq!(service.health().last_error, None);
}

fn request(service: &TestService, id: u64, amount_sats: u64) {
    let mut s = service.ace.0.lock().unwrap();
    s.withdrawals.push(Withdrawal {
        withdrawal_id: id,
        amount_sats,
        fee_budget_sats: 5_000,
        status: BitcoinWithdrawalStatus::Requested,
        batch_txid: None,
    });
    s.destinations.push((ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array([5; 20])), amount_sats));
}

fn withdrawal_status(service: &TestService, id: u64) -> BitcoinWithdrawalStatus {
    FakeAce::withdrawal_of(&service.ace.0.lock().unwrap(), id).status
}

fn add_utxo(service: &TestService, byte: u8, value_sats: u64) {
    let mut s = service.ace.0.lock().unwrap();
    let script = s.vault_script.to_bytes();
    s.utxos.push(vault_utxo(byte, value_sats, script));
}

/// B4: the only vault output is held by a batch in flight when a new withdrawal arrives.
/// The new batch cannot be built until the change returns at finalize, and that failure
/// used to stop the batch in flight from being finalized.
#[test]
fn a_new_withdrawal_while_a_batch_is_in_flight_does_not_stop_it() {
    let (service, _) = setup();
    add_utxo(&service, 4, 100_000);
    request(&service, 0, 40_000);
    for _ in 0..3 {
        service.cycle();
    }
    assert_eq!(withdrawal_status(&service, 0), BitcoinWithdrawalStatus::Broadcast);
    request(&service, 1, 30_000);
    for _ in 0..6 {
        service.btc.mine(vec![]);
    }
    service.cycle();
    assert_eq!(service.health().last_error, None);
    assert_eq!(withdrawal_status(&service, 0), BitcoinWithdrawalStatus::Finalized);
    assert_eq!(withdrawal_status(&service, 1), BitcoinWithdrawalStatus::Requested);
    service.cycle();
    assert_eq!(withdrawal_status(&service, 1), BitcoinWithdrawalStatus::Batched, "paid from the change");
}

/// B4: a withdrawal the vault cannot cover is skipped instead of failing the whole batch.
#[test]
fn a_withdrawal_the_reserve_cannot_cover_does_not_block_later_ones() {
    let (service, _) = setup();
    add_utxo(&service, 4, 100_000);
    request(&service, 0, 200_000);
    request(&service, 1, 40_000);
    service.cycle();
    assert_eq!(service.health().last_error, None);
    assert_eq!(withdrawal_status(&service, 0), BitcoinWithdrawalStatus::Requested);
    assert_eq!(withdrawal_status(&service, 1), BitcoinWithdrawalStatus::Batched);
}

/// B2: the fee was estimated for two inputs whatever the selection spent.
#[test]
fn batch_fee_covers_every_selected_input() {
    let (service, _) = setup();
    for byte in 1..=6 {
        add_utxo(&service, byte, 10_000);
    }
    request(&service, 0, 55_000);
    service.cycle();
    let s = service.ace.0.lock().unwrap();
    let batch = s.batches.values().next().unwrap();
    assert_eq!(batch.input_outpoints.len(), 6);
    // 3 sat/vB x (11 + 6 x 58 + 2 x 43) vB.
    assert_eq!(batch.fee_sats, 3 * 445);
}

/// B2: a batch whose broadcast is refused used to be re-signed and re-sent every cycle.
#[test]
fn a_batch_whose_broadcast_fails_is_replaced_with_a_higher_fee() {
    let (service, _) = setup();
    add_utxo(&service, 4, 100_000);
    request(&service, 0, 40_000);
    service.btc.0.lock().unwrap().fee_rate = 2.0;
    service.cycle();
    service.cycle();
    assert_eq!(withdrawal_status(&service, 0), BitcoinWithdrawalStatus::Signing);
    {
        let mut chain = service.btc.0.lock().unwrap();
        chain.fee_rate = 5.0;
        chain.refusals.push(json!({"code": -26, "message": "min relay fee not met, 310 < 465"}));
    }
    service.cycle();
    let batches: Vec<(u64, BitcoinWithdrawalStatus)> =
        service.ace.0.lock().unwrap().batches.values().map(|b| (b.fee_sats, b.status)).collect();
    assert_eq!(batches.len(), 2);
    assert!(batches.contains(&(2 * 155, BitcoinWithdrawalStatus::Superseded)), "{batches:?}");
    assert!(batches.contains(&(5 * 155, BitcoinWithdrawalStatus::Signing)), "{batches:?}");
    service.cycle();
    assert_eq!(withdrawal_status(&service, 0), BitcoinWithdrawalStatus::Broadcast);
    let block = service.btc.mine(vec![]);
    assert!(block.txdata.iter().any(|t| t.output.first().map(|o| o.value.to_sat()) == Some(40_000 - 5 * 155)));
}

/// B5: only withdrawals of the active vault version were batched, from that version only.
#[test]
fn withdrawals_of_every_vault_version_are_paid_from_the_version_that_holds_the_reserve() {
    let (service, _) = setup();
    // A rotation to version 2 that kept the FROST key; the reserve is still in version 1.
    service.ace.0.lock().unwrap().vault.version = 2;
    add_utxo(&service, 4, 100_000);
    request(&service, 0, 40_000);
    request(&service, 1, 30_000);
    service.cycle();
    assert_eq!(service.health().last_error, None);
    assert_eq!(withdrawal_status(&service, 0), BitcoinWithdrawalStatus::Batched);
    assert_eq!(withdrawal_status(&service, 1), BitcoinWithdrawalStatus::Batched);
}

/// Item 6: a wrong registration of someone else's deposit held it with 409 forever. The replacement
/// rescans from below the old block instead of keeping it, since a reorg may have moved the deposit.
#[test]
fn a_rejected_registration_is_replaced_by_a_matching_one() {
    let (service, internal) = setup();
    let tx = deposit_tx(&internal, 50_000, [9; 32], [0x11; 32]);
    assert_eq!(post(&service, &registration(&tx, 60_000), "squatter").0, 200);
    service.cycle();
    service.btc.mine(vec![tx.clone()]);
    for _ in 0..6 {
        service.btc.mine(vec![]);
    }
    service.cycle();
    assert_eq!(state_of(&service, &tx)["state"], "rejected");
    // A reorg moves the deposit to another block. Only the scan and the deposit step run from here:
    // the in-memory ACE does not model a header reorg.
    service.btc.reorg(7);
    service.btc.mine(vec![]);
    let moved = service.btc.mine(vec![tx.clone()]);
    for _ in 0..6 {
        service.btc.mine(vec![]);
    }
    service.scan_blocks().unwrap();
    assert_eq!(post(&service, &registration(&tx, 50_000), "owner").0, 200);
    service.scan_blocks().unwrap();
    let tip = service.btc.tip_height().unwrap();
    service.progress_deposits(tip, &service.ace.tip().unwrap()).unwrap();
    assert_eq!(state_of(&service, &tx)["state"], "confirming");
    let block = service.state_snapshot().deposits.values().next().unwrap().block.clone().unwrap();
    assert_eq!(block.hash, moved.block_hash().to_string(), "the block the rescan found, not the old one");
    assert_eq!(post(&service, &registration(&tx, 60_000), "squatter").0, 409, "only an ended registration is replaced");
}

/// Replacing a registration rescanned unconditionally, so anyone could make the
/// service rescan again and again. A block still on the main chain is kept and nothing is rescanned.
#[test]
fn a_replacement_whose_block_is_still_on_the_main_chain_does_not_rescan() {
    let (service, internal) = setup();
    let tx = deposit_tx(&internal, 50_000, [9; 32], [0x11; 32]);
    assert_eq!(post(&service, &registration(&tx, 60_000), "squatter").0, 200);
    service.cycle();
    let mined = service.btc.mine(vec![tx.clone()]);
    for _ in 0..6 {
        service.btc.mine(vec![]);
    }
    service.cycle();
    assert_eq!(state_of(&service, &tx)["state"], "rejected");
    let scanned = service.state_snapshot().scan_height;
    assert_eq!(post(&service, &registration(&tx, 50_000), "owner").0, 200);
    let state = service.state_snapshot();
    assert_eq!(state.scan_height, scanned, "no rescan");
    assert_eq!(state.deposits.values().next().unwrap().block.as_ref().map(|b| b.hash.clone()), Some(mined.block_hash().to_string()));
    service.cycle();
    assert_eq!(state_of(&service, &tx)["state"], "confirming");
}

/// Item 6: a wrong registration that expired unseen held the deposit too.
#[test]
fn an_expired_registration_is_replaced_by_a_matching_one() {
    let (service, internal) = setup();
    let tx = deposit_tx(&internal, 50_000, [9; 32], [0x11; 32]);
    assert_eq!(post(&service, &registration(&tx, 60_000), "squatter").0, 200);
    for _ in 0..=REGISTRATION_EXPIRY_BLOCKS {
        service.btc.mine(vec![]);
    }
    service.cycle();
    assert_eq!(state_of(&service, &tx)["state"], "expired");
    assert_eq!(post(&service, &registration(&tx, 50_000), "owner").0, 200);
    service.btc.mine(vec![tx.clone()]);
    service.cycle();
    assert_eq!(state_of(&service, &tx)["state"], "confirming");
}

/// Item 7: the first `threshold` reachable signers were used, so one refusal failed the signing.
#[test]
fn signing_falls_back_to_another_subset_when_one_signer_refuses() {
    let mut tried = Vec::new();
    let signed = crate::clients::with_any_subset(&[1, 2, 3, 4, 5], 3, |subset| {
        tried.push(subset.to_vec());
        if subset.contains(&1) { Err("signer 1 refused".to_string()) } else { Ok(subset.to_vec()) }
    });
    assert_eq!(signed, Ok(vec![2, 3, 4]));
    assert_eq!(tried.len(), 7, "the six subsets with signer 1, then [2, 3, 4]");
    let refused = crate::clients::with_any_subset(&[1, 2, 3], 3, |_| Err::<(), _>("refused".to_string()));
    assert_eq!(refused, Err("refused".to_string()));
    assert!(crate::clients::with_any_subset(&[1, 2], 3, |_| Ok(())).is_err());
}

/// Item 10: X-Real-IP was taken from any peer, so a direct client chose its own rate-limit key.
#[test]
fn x_real_ip_is_trusted_only_from_the_configured_proxy() {
    use crate::http::client_address;
    let proxy: std::net::IpAddr = "10.0.0.2".parse().unwrap();
    let other: std::net::IpAddr = "10.0.0.9".parse().unwrap();
    assert_eq!(client_address(proxy, Some("1.2.3.4"), Some(proxy)), "1.2.3.4");
    assert_eq!(client_address(other, Some("1.2.3.4"), Some(proxy)), "10.0.0.9");
    assert_eq!(client_address(other, Some("1.2.3.4"), None), "10.0.0.9");
    assert_eq!(client_address(proxy, None, Some(proxy)), "10.0.0.2");
}

/// Item 10: the request line and headers were read without a bound.
#[test]
fn an_oversized_request_head_is_refused() {
    use crate::http::read_head;
    let normal = b"POST /deposits HTTP/1.1\r\nContent-Length: 2\r\nX-Real-IP: 1.2.3.4\r\n\r\n{}";
    let head = read_head(&mut std::io::Cursor::new(&normal[..])).unwrap().unwrap();
    assert_eq!((head.method.as_str(), head.path.as_str(), head.length), ("POST", "/deposits", 2));
    assert_eq!(head.real_ip.as_deref(), Some("1.2.3.4"));
    let long = format!("GET /health HTTP/1.1\r\nX-Pad: {}\r\n\r\n", "a".repeat(9_000));
    assert!(read_head(&mut std::io::Cursor::new(long.into_bytes())).unwrap().is_none());
    let endless = "GET /health HTTP/1.1\r\n".to_string() + &"X-Pad: a\r\n".repeat(1_000);
    assert!(read_head(&mut std::io::Cursor::new(endless.into_bytes())).unwrap().is_none());
}

/// B3: a sweep the claim would refuse for good used to be signed and broadcast,
/// spending the peg-in the sender could otherwise reclaim through the CSV path.
#[test]
fn a_deposit_that_can_never_be_claimed_is_not_swept() {
    let (service, internal) = setup();
    service.ace.0.lock().unwrap().claimability.recipient_archived = true;
    let tx = deposit_tx(&internal, 50_000, [9; 32], [0x11; 32]);
    assert_eq!(post(&service, &registration(&tx, 50_000), "a").0, 200);
    service.cycle();
    service.btc.mine(vec![tx.clone()]);
    for _ in 0..6 {
        service.btc.mine(vec![]);
    }
    service.cycle();
    service.cycle();
    let status = state_of(&service, &tx);
    assert_eq!(status["state"], "rejected", "{status}");
    assert!(status["error"].as_str().unwrap().contains("archived"), "{status}");
    assert!(service.btc.0.lock().unwrap().mempool.is_empty(), "nothing swept");
}

/// B4: a new batch whose ACE transaction fails used to stop the batches in flight.
#[test]
fn a_failed_new_batch_does_not_stop_a_batch_in_flight() {
    let (service, _) = setup();
    add_utxo(&service, 4, 100_000);
    add_utxo(&service, 5, 100_000);
    request(&service, 0, 40_000);
    service.cycle();
    service.cycle();
    assert_eq!(withdrawal_status(&service, 0), BitcoinWithdrawalStatus::Signing);
    request(&service, 1, 30_000);
    service.ace.0.lock().unwrap().fail_builds = true;
    service.cycle();
    assert!(service.health().last_error.unwrap().contains("new batch"));
    assert_eq!(withdrawal_status(&service, 0), BitcoinWithdrawalStatus::Broadcast);
    assert_eq!(withdrawal_status(&service, 1), BitcoinWithdrawalStatus::Requested);
}

/// Bitcoin Core's refusals are classified by their reject reasons.
#[test]
fn bitcoin_core_rejections_are_classified() {
    use crate::clients::classify_send_error;
    let rpc = |code: i32, message: &str| json!({"code": code, "message": message});
    for known in [
        rpc(-27, "Transaction outputs already in utxo set"),
        rpc(-26, "txn-already-in-mempool"),
        rpc(-26, "txn-already-known"),
        rpc(-26, "txn-same-nonwitness-data-in-mempool"),
    ] {
        assert_eq!(classify_send_error(&known), Ok(()));
    }
    for fee in ["min relay fee not met, 100 < 141", "mempool min fee not met, 141 < 300", "insufficient fee, rejecting replacement", "mempool full"] {
        assert!(matches!(classify_send_error(&rpc(-26, fee)), Err(SendError::FeeTooLow(_))), "{fee}");
    }
    // A -27 in the message is not the -27 error code.
    for other in [
        rpc(-25, "bad-txns-inputs-missingorspent"),
        rpc(-26, "non-mandatory-script-verify-flag"),
        rpc(-26, "bad-txns-in-belowout, value in (-27) < value out"),
        rpc(-270, "unknown"),
    ] {
        assert!(matches!(classify_send_error(&other), Err(SendError::Other(_))), "{other}");
    }
}

fn batch_statuses(service: &TestService) -> Vec<(u64, BitcoinWithdrawalStatus)> {
    service.ace.0.lock().unwrap().batches.values().map(|b| (b.fee_sats, b.status)).collect()
}

/// A refusal for a transaction the node already has (a lost response, or the same
/// transaction with another witness) was taken for a low fee and replaced.
#[test]
fn a_rejection_for_a_transaction_the_node_has_moves_to_broadcast() {
    let (service, _) = setup();
    add_utxo(&service, 4, 100_000);
    request(&service, 0, 40_000);
    service.cycle();
    service.cycle();
    service.btc.0.lock().unwrap().refusals.push(json!({"code": -26, "message": "txn-same-nonwitness-data-in-mempool"}));
    service.cycle();
    assert_eq!(withdrawal_status(&service, 0), BitcoinWithdrawalStatus::Broadcast);
    assert_eq!(batch_statuses(&service).len(), 1, "no replacement");
    service.cycle();
    for _ in 0..6 {
        service.btc.mine(vec![]);
    }
    service.cycle();
    assert_eq!(withdrawal_status(&service, 0), BitcoinWithdrawalStatus::Finalized);
}

/// Only a refusal for the fee is answered with a replacement.
#[test]
fn a_send_error_that_is_not_about_the_fee_does_not_replace() {
    let (service, _) = setup();
    add_utxo(&service, 4, 100_000);
    request(&service, 0, 40_000);
    service.cycle();
    service.cycle();
    service.btc.0.lock().unwrap().fee_rate = 5.0;
    service.btc.0.lock().unwrap().refusals.push(json!("bitcoind sendrawtransaction: error sending request"));
    service.cycle();
    assert_eq!(withdrawal_status(&service, 0), BitcoinWithdrawalStatus::Signing);
    assert_eq!(batch_statuses(&service).len(), 1, "no replacement");
    service.cycle();
    assert_eq!(withdrawal_status(&service, 0), BitcoinWithdrawalStatus::Broadcast);
}

/// After a replacement, the parent confirming first left the withdrawals unsettled.
#[test]
fn a_confirmed_parent_of_a_replacement_is_proven() {
    let (service, _) = setup();
    add_utxo(&service, 4, 100_000);
    request(&service, 0, 40_000);
    service.btc.0.lock().unwrap().fee_rate = 2.0;
    service.cycle();
    service.cycle();
    {
        let mut chain = service.btc.0.lock().unwrap();
        chain.fee_rate = 5.0;
        chain.refusals.push(json!({"code": -26, "message": "mempool min fee not met"}));
    }
    service.cycle();
    assert_eq!(batch_statuses(&service).len(), 2, "replaced");
    // The parent the node refused still confirms, as if another node relayed it.
    let parent = service
        .state_snapshot()
        .payouts
        .values()
        .find_map(|p| p.signed_hex.clone())
        .expect("the parent was recorded before its broadcast");
    let parent: Transaction = deserialize(&hex::decode(parent).unwrap()).unwrap();
    service.btc.mine(vec![parent.clone()]);
    for _ in 0..5 {
        service.btc.mine(vec![]);
    }
    service.cycle();
    assert_eq!(service.health().last_error, None);
    assert_eq!(withdrawal_status(&service, 0), BitcoinWithdrawalStatus::Finalized);
    let s = service.ace.0.lock().unwrap();
    assert_eq!(s.withdrawals[0].batch_txid, Some(parent.compute_txid().to_byte_array()));
    assert_eq!(s.batches[&parent.compute_txid().to_string()].status, BitcoinWithdrawalStatus::Finalized);
    assert!(batch_statuses_of(&s).contains(&(5 * 155, BitcoinWithdrawalStatus::Superseded)));
}

fn batch_statuses_of(s: &AceState) -> Vec<(u64, BitcoinWithdrawalStatus)> {
    s.batches.values().map(|b| (b.fee_sats, b.status)).collect()
}
