//! Generate a deterministic, non-production witness for SP1 smoke tests.

use ace_bitvm_proof::*;
use ace_model::account::{Account, AccountId};
use ace_model::sharded_state::{ShardId, ShardedState};
use ace_runtime::crypto::attestation::make_credential;
use ace_runtime::crypto::sig_algo::{TaggedPubkey, TaggedSignature};
use ace_runtime::types::attestation::{Attestation, Domain};
use ace_runtime::types::block::BlockBuilder;
use ace_runtime::types::transaction::Transaction;
use bincode::Options;
use ed25519_dalek::{Signer, SigningKey};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{env, fs, process::ExitCode};

#[derive(Serialize)]
struct Request {
    nonce: u64,
    intent_id: [u8; 32],
    canonical_asset: [u8; 32],
    amount_sats: u64,
    fee_budget_sats: u64,
    destination_script: Vec<u8>,
}

fn hash(value: &[u8]) -> [u8; 32] {
    Sha256::digest(value).into()
}
fn tagged(tag: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(tag);
    for part in parts {
        h.update(part);
    }
    h.finalize().into()
}
fn value_u64(value: u64) -> [u8; 32] {
    let mut out = [0; 32];
    out[..8].copy_from_slice(&value.to_le_bytes());
    out
}

/// Regtest difficulty limit: a header takes a handful of nonces to mine, so
/// the fixture stays deterministic and instant.
const REGTEST_BITS: u32 = 0x207f_ffff;

fn block_hash(header: &[u8]) -> [u8; 32] {
    tagged(&[], &[&hash(header)])
}

fn mine(header: &mut [u8; 80]) -> Result<(), String> {
    let target = target_from_compact(REGTEST_BITS).map_err(|e| e.to_string())?;
    for nonce in 0u32..u32::MAX {
        header[76..80].copy_from_slice(&nonce.to_le_bytes());
        if meets_target(&block_hash(header), &target) {
            return Ok(());
        }
    }
    Err("regtest nonce space exhausted".into())
}

fn fixture(sender_shard: ShardId) -> Result<(PegOutPublicInputs, PegOutProofWitness), String> {
    let sender = AccountId::from_bytes([1; 32]);
    let bridge = AccountId::from_bytes(hash(b"ace-bridge-authority"));
    let user_key = SigningKey::from_bytes(&[3; 32]);
    let mut user = Account::new(sender);
    user.auth_pubkey = TaggedPubkey::ed25519(user_key.verifying_key().to_bytes());
    let mut state = ShardedState::new();
    state.insert_into_shard(sender_shard, user);
    state.insert_into_shard(ShardId(0), Account::new(bridge));
    let slots = [
        hash(b"btc:exit-accumulator:sequence:v1"),
        hash(b"btc:exit-accumulator:pending:v1"),
        hash(b"btc:exit-accumulator:finalized:v1"),
        hash(b"btc:exit-accumulator:root:v1"),
    ];
    let pre_root = state.compute_root();
    let sender_proof = state.account_proof(&sender);
    let pre_account = state.account_proof(&bridge);
    let pre_slots = std::array::from_fn(|i| state.storage_proof(&bridge, &slots[i]));
    let destination = [vec![0x00, 0x14], vec![4; 20]].concat();
    let request = Request {
        nonce: 0,
        intent_id: [5; 32],
        canonical_asset: [6; 32],
        amount_sats: 50_000,
        fee_budget_sats: 1_000,
        destination_script: destination.clone(),
    };
    let encoded = bincode::options()
        .with_fixint_encoding()
        .serialize(&request)
        .map_err(|e| e.to_string())?;
    let mut payload = vec![0x17];
    payload.extend_from_slice(&(encoded.len() as u32).to_le_bytes());
    payload.extend_from_slice(&encoded);
    let obj_hash = hash(&payload);
    let domain = Domain::new(7, 42);
    let context_tag = [0; 16];
    let transaction = Transaction::new(
        payload.clone(),
        Attestation {
            obj_hash,
            idcom: *sender.as_bytes(),
            domain,
            context_tag,
            credential: make_credential(
                &[3; 32],
                &obj_hash,
                sender.as_bytes(),
                &domain,
                &context_tag,
            ),
        },
    );
    let withdrawal = WithdrawalRecord {
        withdrawal_id: 9,
        sender: *sender.as_bytes(),
        destination_script: destination.clone(),
        amount_sats: 50_000,
        fee_budget_sats: 1_000,
        vault_version: 1,
        requested_at: 42,
    };
    let next_root = tagged(
        b"ace/bitcoin/exit-accumulator/v1",
        &[
            &[0; 32],
            &[0],
            &9u64.to_le_bytes(),
            &withdrawal.commitment(),
            &50_000u64.to_le_bytes(),
        ],
    );
    state.set_storage(&bridge, slots[0], value_u64(1));
    state.set_storage(&bridge, slots[1], value_u64(50_000));
    state.set_storage(&bridge, slots[3], next_root);
    let post_root = state.compute_root();
    let post_account = state.account_proof(&bridge);
    let post_slots = std::array::from_fn(|i| state.storage_proof(&bridge, &slots[i]));

    let validator_keys = [
        SigningKey::from_bytes(&[11; 32]),
        SigningKey::from_bytes(&[12; 32]),
        SigningKey::from_bytes(&[13; 32]),
    ];
    let validators: Vec<_> = validator_keys
        .iter()
        .enumerate()
        .map(|(i, key)| FinalityValidator {
            id: [i as u8 + 11; 32],
            stake: 1,
            signing_pubkey: TaggedPubkey::ed25519(key.verifying_key().to_bytes()),
        })
        .collect();
    let parent_header = BlockBuilder::new(40, [20; 32], [21; 32], [22; 32])
        .build(pre_root, 1_000)
        .header;
    let mut builder = BlockBuilder::new(42, parent_header.hash(), [23; 32], [24; 32]);
    builder
        .add_transaction(transaction.clone())
        .map_err(|e| e.to_string())?;
    let finalized_header = builder.build(post_root, 2_000).header;
    let ace_block_hash = finalized_header.hash();
    let runtime_finality_certificate_hash = [22; 32];
    let precommits = validator_keys
        .iter()
        .enumerate()
        .map(|(i, key)| {
            let voter = [i as u8 + 11; 32];
            let message = ace_runtime::types::finality::btc_hard_finality_signing_message(
                7,
                42,
                &ace_block_hash,
                &runtime_finality_certificate_hash,
                &voter,
            );
            FinalityPrecommit {
                voter,
                signature: TaggedSignature::ed25519(key.sign(&message).to_bytes()),
            }
        })
        .collect();
    let finality = FinalityWitness {
        runtime_finality_certificate_hash,
        validators,
        precommits,
    };
    let mut payout_tx = 2i32.to_le_bytes().to_vec();
    payout_tx.push(1);
    payout_tx.extend_from_slice(&[0; 32]);
    payout_tx.extend_from_slice(&u32::MAX.to_le_bytes());
    payout_tx.push(0);
    payout_tx.extend_from_slice(&u32::MAX.to_le_bytes());
    payout_tx.push(1);
    payout_tx.extend_from_slice(&49_000u64.to_le_bytes());
    payout_tx.push(destination.len() as u8);
    payout_tx.extend_from_slice(&destination);
    payout_tx.extend_from_slice(&0u32.to_le_bytes());
    let payout_txid = tagged(&[], &[&hash(&payout_tx)]);
    let mut payout_header = [0; 80];
    payout_header[..4].copy_from_slice(&4i32.to_le_bytes());
    payout_header[36..68].copy_from_slice(&payout_txid);
    payout_header[68..72].copy_from_slice(&1u32.to_le_bytes());
    payout_header[72..76].copy_from_slice(&REGTEST_BITS.to_le_bytes());
    mine(&mut payout_header)?;
    let payout_block_hash = block_hash(&payout_header);
    // The guest requires proof-of-work backing for the attested burial depth,
    // so the fixture mines the confirmation span the payout block sits under.
    let mut header_chain = vec![payout_header.to_vec()];
    for index in 1..MIN_PAYOUT_CONFIRMATIONS as usize {
        let mut header = [0u8; 80];
        header[..4].copy_from_slice(&4i32.to_le_bytes());
        header[4..36].copy_from_slice(&block_hash(&header_chain[index - 1]));
        header[36..68].copy_from_slice(&[index as u8; 32]);
        header[68..72].copy_from_slice(&(1 + index as u32 * 600).to_le_bytes());
        header[72..76].copy_from_slice(&REGTEST_BITS.to_le_bytes());
        mine(&mut header)?;
        header_chain.push(header.to_vec());
    }
    let public = PegOutPublicInputs {
        protocol_version: PROTOCOL_VERSION,
        ace_chain_id: 7,
        bitcoin_network: 3,
        ace_height: 42,
        ace_block_hash,
        ace_finality_certificate_hash: finality.certificate_hash().map_err(|e| e.to_string())?,
        ace_validator_set_commitment: finality
            .validator_set_commitment()
            .map_err(|e| e.to_string())?,
        bridge_account_id: *bridge.as_bytes(),
        pre_state_root: pre_root,
        post_state_root: post_root,
        withdrawal_id: 9,
        withdrawal_record_hash: withdrawal.commitment(),
        recipient_script_hash: hash(&withdrawal.destination_script),
        gross_amount_sats: 50_000,
        operator_payout_txid: payout_txid,
        operator_payout_vout: 0,
        operator_payout_sats: 49_000,
        operator_payout_block_hash: payout_block_hash,
        operator_payout_block_height: 100,
        operator_payout_tx_index: 0,
        data_availability_commitment: transaction.wire_hash(),
        ace_tx_count: 1,
    };
    // The attested anchor is the tip of the mined span, so attestation and
    // proof-of-work evidence describe the same chain.
    let observed_tip_hash = block_hash(header_chain.last().expect("mined span"));
    let observed_tip_height = public.operator_payout_block_height + MIN_PAYOUT_CONFIRMATIONS - 1;
    let payout_attestations = validator_keys
        .iter()
        .enumerate()
        .map(|(i, key)| {
            let voter = [i as u8 + 11; 32];
            let message = ace_runtime::types::finality::btc_payout_finality_signing_message(
                public.ace_chain_id,
                public.bitcoin_network,
                &public.operator_payout_block_hash,
                public.operator_payout_block_height,
                &observed_tip_hash,
                observed_tip_height,
                &voter,
            );
            FinalityPrecommit {
                voter,
                signature: TaggedSignature::ed25519(key.sign(&message).to_bytes()),
            }
        })
        .collect();
    let witness = PegOutProofWitness {
        parent_header,
        finalized_header,
        authorization: WithdrawalAuthorizationWitness {
            sender_account: sender_proof,
            transaction,
            tx_index: 0,
            merkle_branch: vec![],
            withdrawal,
        },
        payout: BitcoinPayoutWitness {
            raw_transaction: payout_tx,
            block_header: payout_header.to_vec(),
            merkle_branch: vec![],
        },
        header_chain: BitcoinHeaderChainWitness {
            headers: header_chain,
        },
        payout_finality: BitcoinPayoutFinalityWitness {
            observed_tip_hash,
            observed_tip_height,
            validators: finality.validators.clone(),
            attestations: payout_attestations,
        },
        finality,
        transition: ExitAccumulatorTransitionWitness {
            pre_account,
            post_account,
            pre_slots,
            post_slots,
            actions: vec![ExitAccumulatorItem {
                action: ExitAccumulatorAction::Request,
                withdrawal_id: 9,
                withdrawal_record_hash: public.withdrawal_record_hash,
                amount_sats: 50_000,
            }],
        },
    };
    Ok((public, witness))
}

fn run() -> Result<(), String> {
    let args: Vec<_> = env::args().collect();
    if args.len() != 3 {
        return Err("usage: fixture <public.json> <witness.json>".into());
    }
    let (public, witness) = fixture(ShardId(0))?;
    witness.verify(&public).map_err(|e| e.to_string())?;
    fs::write(
        &args[1],
        serde_json::to_vec_pretty(&public).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    fs::write(
        &args[2],
        serde_json::to_vec_pretty(&witness).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guest_binds_certified_headers_and_state_to_the_public_statement() {
        for shard in [ShardId(0), ShardId(2)] {
            let (public, witness) = fixture(shard).unwrap();
            witness.verify(&public).unwrap();
            let mut changed = witness.clone();
            changed.parent_header.timestamp += 1;
            assert_eq!(changed.verify(&public), Err(ProofError::AceHeaders));
            let mut changed = witness.clone();
            changed.finalized_header.timestamp += 1;
            assert_eq!(changed.verify(&public), Err(ProofError::AceHeaders));
            let mut changed = witness.clone();
            changed.transition.post_account.shard_roots[0].1[0] ^= 1;
            assert_eq!(changed.verify(&public), Err(ProofError::State));
            for alter in [
                |p: &mut PegOutPublicInputs| p.pre_state_root[0] ^= 1,
                |p: &mut PegOutPublicInputs| p.post_state_root[0] ^= 1,
                |p: &mut PegOutPublicInputs| p.data_availability_commitment[0] ^= 1,
                |p: &mut PegOutPublicInputs| p.ace_tx_count += 1,
                |p: &mut PegOutPublicInputs| p.ace_height += 1,
                |p: &mut PegOutPublicInputs| p.ace_block_hash[0] ^= 1,
            ] {
                let mut changed = public.clone();
                alter(&mut changed);
                assert_eq!(witness.verify(&changed), Err(ProofError::AceHeaders));
            }
            let mut wrong_bridge = public.clone();
            wrong_bridge.bridge_account_id = [2; 32];
            assert_eq!(witness.verify(&wrong_bridge), Err(ProofError::Commitment));
            let mut old = public.clone();
            old.protocol_version = 2;
            assert_eq!(witness.verify(&old), Err(ProofError::Version));
        }
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
