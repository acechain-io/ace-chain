//! Prepare the arguments for a depositor's Tron or Aptos unbond. This example only calls read-only ACE RPCs.
use ace_defi::phase_b_egress::{phase_b_destination_domain, phase_b_merkle_root_be};
use ace_runtime::types::finality::{PhaseBFinalityCertificate, PhaseBSigScheme};
use anyhow::{anyhow, bail, ensure, Context, Result};
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

fn word(value: &str) -> Result<[u8; 32]> {
    hex::decode(value.trim_start_matches("0x"))?.try_into().map_err(|_| anyhow!("expected 32 bytes"))
}

fn hex_arg(bytes: impl AsRef<[u8]>) -> String {
    format!("0x{}", hex::encode(bytes))
}

async fn rpc<T: DeserializeOwned>(client: &reqwest::Client, url: &str, method: &str, params: Value) -> Result<T> {
    let response: Value = client.post(url).json(&json!({"jsonrpc":"2.0","id":1,"method":method,"params":params}))
        .send().await?.error_for_status()?.json().await?;
    if let Some(error) = response.get("error") {
        bail!("{method}: {error}");
    }
    Ok(serde_json::from_value(response.get("result").filter(|v| !v.is_null()).context("missing RPC result")?.clone())?)
}

fn header_preimage(block: &Value) -> Result<Vec<u8>> {
    let mut header = b"ACE-BLOCK-V1".to_vec();
    header.extend(block["slot"].as_u64().context("block slot")?.to_le_bytes());
    for field in ["parent_hash", "state_root", "tx_merkle_root", "attest_merkle_root", "poh_hash"] {
        header.extend(word(block[field].as_str().with_context(|| field)?)?);
    }
    let (leader, _) = ace_runtime::crypto::decode_native_address_any(block["leader_idcom"].as_str().context("leader")?)?;
    header.extend(leader);
    header.extend(block["timestamp"].as_u64().context("block time")?.to_le_bytes());
    header.extend(u32::try_from(block["tx_count"].as_u64().context("transaction count")?)?.to_le_bytes());
    header.extend(u32::try_from(block["round"].as_u64().context("round")?)?.to_le_bytes());
    header.extend(word(block["next_committee_root"].as_str().context("next committee root")?)?);
    header.extend(word(block["mev_ace_material_hash"].as_str().context("MEV commitment")?)?);
    Ok(header)
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [url, chain, id, height, deadline] = args.as_slice() else {
        bail!("arguments: ACE_RPC_URL tron|aptos DEPOSIT_ID CERTIFICATE_HEIGHT MINT_DEADLINE_UNIX_SECONDS");
    };
    ensure!(matches!(chain.as_str(), "tron" | "aptos"), "unsupported vault destination {chain}");
    let id = word(id)?;
    let height: u64 = height.parse()?;
    let deadline: u64 = deadline.parse()?;
    let client = reqwest::Client::new();
    let cert: PhaseBFinalityCertificate = rpc(&client, url, "ace_getPhaseBFinalityCertificate", json!([chain,height])).await?;
    let proof: ace_defi::PhaseBDepositMintProof = rpc(&client, url, "ace_getPhaseBDepositExclusionProof",
        json!([hex_arg(id),hex_arg(cert.deposits_root),chain,height])).await?;
    let block: Value = rpc(&client, url, "ace_getBlock", json!([height])).await?;
    let arguments = refund_arguments(chain, &id, height, deadline, &cert, &proof, &block)?;
    println!("{}", serde_json::to_string_pretty(&arguments)?);
    Ok(())
}

fn refund_arguments(
    chain: &str,
    id: &[u8; 32],
    height: u64,
    deadline: u64,
    cert: &PhaseBFinalityCertificate,
    proof: &ace_defi::PhaseBDepositMintProof,
    block: &Value,
) -> Result<Value> {
    let scheme = match chain {
        "tron" => PhaseBSigScheme::Secp256k1,
        "aptos" => PhaseBSigScheme::Ed25519,
        _ => bail!("unsupported vault destination {chain}"),
    };
    let domain = phase_b_destination_domain(chain);
    let root = hex_arg(cert.deposits_root);
    ensure!(cert.height == height && cert.destination_domain == domain && cert.scheme == scheme, "certificate mismatch");
    let st = &proof.statement;
    ensure!(st.finality == "Hard" && st.destination == chain && word(&st.destination_domain)? == domain
        && st.height == height && st.ace_chain_id == cert.ace_chain_id
        && word(&st.block_hash)? == cert.block_hash && word(&st.state_root)? == cert.state_root
        && word(&st.deposits_root)? == cert.deposits_root && word(&st.withdrawals_root)? == cert.withdrawals_root,
        "the proof and certificate name different checkpoints");
    let deposit = &proof.deposit;
    let siblings = deposit.proof.iter().map(|s| word(s)).collect::<Result<Vec<_>>>()?;
    ensure!(!deposit.occupied && word(&deposit.deposit_id)? == *id && deposit.destination == chain
        && word(&deposit.destination_domain)? == domain && word(&deposit.deposits_root)? == cert.deposits_root
        && siblings.len() == ace_defi::phase_b_accumulator::PHASE_B_DEPOSIT_TREE_DEPTH
        && phase_b_merkle_root_be([0; 32], &siblings, &ace_defi::phase_b_accumulator::deposit_smt_index(id)) == cert.deposits_root,
        "invalid exclusion proof or already minted");
    ensure!(block["slot"].as_u64() == Some(height), "block height mismatch");
    ensure!(word(block["state_root"].as_str().context("block state root")?)? == cert.state_root, "block state root mismatch");
    let header = header_preimage(block)?;
    ensure!(<[u8;32]>::from(Sha256::digest(&header)) == cert.block_hash, "block header hash mismatch");
    ensure!(deadline != 0 && block["timestamp"].as_u64().context("block time")? / 1000 > deadline, "missing or open mint deadline");
    let mut votes = cert.attestations.clone();
    votes.sort_by_key(|vote| vote.voter);
    ensure!(ace_defi::phase_b_finality::verify_phase_b_finality_certificate(cert, st.ace_chain_id, &domain, cert.epoch),
        "invalid committee certificate");
    let arguments = if scheme == PhaseBSigScheme::Secp256k1 {
        let mut packed = Vec::new();
        for vote in &votes {
            packed.extend(vote.voter);
            packed.extend(&vote.signature);
        }
        json!([hex_arg(id), deposit.proof, {
            "epoch": cert.epoch.to_string(), "height": height.to_string(), "blockHash": hex_arg(cert.block_hash),
            "stateRoot": hex_arg(cert.state_root), "withdrawalsRoot": hex_arg(cert.withdrawals_root), "depositsRoot": root
        }, hex_arg(packed), hex_arg(header)])
    } else {
        let mut keys = Vec::new();
        let mut signatures = Vec::new();
        for vote in &votes {
            let member = cert.validators.iter().find(|v| v.ace_id == vote.voter).context("unknown attestor")?;
            keys.push(hex_arg(member.ed25519_pubkey));
            signatures.push(hex_arg(&vote.signature));
        }
        json!([hex_arg(id), deposit.proof, cert.epoch.to_string(), height.to_string(), hex_arg(header),
            hex_arg(cert.state_root), hex_arg(cert.withdrawals_root), root, keys, signatures])
    };
    Ok(arguments)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ace_defi::phase_b_accumulator::{phase_b_deposit_zero_hashes, PHASE_B_DEPOSIT_TREE_DEPTH};
    use ace_defi::phase_b_finality::{
        eth_signed_message_hash, phase_b_certificate_header_digest, phase_b_finality_attestation_digest,
        recover_attestor,
    };
    use ace_runtime::crypto::{encode_native_address, network_for_chain_id};
    use ace_runtime::types::finality::{PhaseBFinalityAttestation, PhaseBFinalityValidator};

    #[test]
    fn formats_both_vault_abis_from_the_signed_checkpoint() {
        let id = [12; 32];
        let zeroes = phase_b_deposit_zero_hashes();
        let root = zeroes[PHASE_B_DEPOSIT_TREE_DEPTH];
        let empty_proof: Vec<_> = zeroes[..PHASE_B_DEPOSIT_TREE_DEPTH].iter().map(hex_arg).collect();
        let block = json!({
            "slot": 11, "parent_hash": hex_arg([1;32]), "state_root": hex_arg([2;32]),
            "tx_merkle_root": hex_arg([3;32]), "attest_merkle_root": hex_arg([4;32]),
            "poh_hash": hex_arg([5;32]), "leader_idcom": encode_native_address(&[6;32],network_for_chain_id(7)),
            "timestamp": 4_001, "tx_count": 1, "round": 3, "next_committee_root": hex_arg([7;32]),
            "mev_ace_material_hash": hex_arg([8;32])
        });
        let header = header_preimage(&block).unwrap();
        let canonical_hash = ace_runtime::types::block::BlockHeader {
            slot: 11, parent_hash: [1;32], state_root: [2;32], tx_merkle_root: [3;32],
            attest_merkle_root: [4;32], poh_hash: [5;32], leader_idcom: [6;32], timestamp: 4_001,
            tx_count: 1, round: 3, next_committee_root: [7;32], mev_ace_material_hash: [8;32],
        }.hash();
        assert_eq!(<[u8;32]>::from(Sha256::digest(&header)), canonical_hash);
        for (chain, scheme) in [("tron", PhaseBSigScheme::Secp256k1), ("aptos", PhaseBSigScheme::Ed25519)] {
            let domain = phase_b_destination_domain(chain);
            let voter = [9;32];
            let mut cert = PhaseBFinalityCertificate {
                ace_chain_id: 7, destination_domain: domain, epoch: 2, height: 11,
                block_hash: canonical_hash, state_root: [2;32], withdrawals_root: [3;32],
                deposits_root: root, scheme, validators: vec![], attestations: vec![],
                ace_genesis_hash: [0;32], vault_id: [0;32], ace_timestamp_ms: 4_001,
            };
            let mut member = PhaseBFinalityValidator {
                ace_id: voter, stake: 1, scheme, attestor: [0;20], ed25519_pubkey: [0;32],
            };
            let signature = match scheme {
                PhaseBSigScheme::Secp256k1 => {
                    let key = k256::ecdsa::SigningKey::from_bytes((&[10u8;32]).into()).unwrap();
                    let digest = phase_b_finality_attestation_digest(&cert,&voter);
                    let (signature,recovery) = key.sign_prehash_recoverable(&eth_signed_message_hash(&digest)).unwrap();
                    let mut bytes = signature.to_bytes().to_vec();
                    bytes.push(recovery.to_byte()+27);
                    member.attestor = recover_attestor(&digest,&bytes).unwrap();
                    bytes
                }
                PhaseBSigScheme::Ed25519 => {
                    let key = ed25519_dalek::SigningKey::from_bytes(&[10;32]);
                    member.ed25519_pubkey = key.verifying_key().to_bytes();
                    ace_defi::phase_b_ed25519::sign_ed25519_attestation(
                        &key, &phase_b_certificate_header_digest(&cert), &voter,
                    ).to_vec()
                }
            };
            cert.validators.push(member);
            cert.attestations.push(PhaseBFinalityAttestation {voter, signature:signature.clone()});
            let proof = serde_json::from_value(json!({
                "statement": {"aceChainId":7,"destination":chain,"destinationDomain":hex_arg(domain),"height":11,
                    "blockHash":hex_arg(cert.block_hash),"stateRoot":hex_arg(cert.state_root),"withdrawalsRoot":hex_arg(cert.withdrawals_root),
                    "depositsRoot":hex_arg(root),"leafCount":0,"finality":"Hard"},
                "deposit": {"depositId":hex_arg(id),"destination":chain,"destinationDomain":hex_arg(domain),
                    "token":"","depositor":"","aceRecipient":"","amount":"0","leaf":hex_arg([0;32]),
                    "proof":empty_proof,"depositsRoot":hex_arg(root),"treeDepth":160,"occupied":false}
            })).unwrap();
            let args = refund_arguments(chain, &id, 11, 3, &cert, &proof, &block).unwrap();
            assert_eq!(args[0], hex_arg(id));
            assert_eq!(args[1], json!(empty_proof));
            if chain == "tron" {
                let packed = [voter.as_slice(), &signature].concat();
                assert_eq!(args[2]["blockHash"], hex_arg(cert.block_hash));
                assert_eq!(args[3], hex_arg(packed));
                assert_eq!(args[4], hex_arg(&header));
            } else {
                assert_eq!(args[4], hex_arg(&header));
                assert_eq!(args[8], json!([hex_arg(cert.validators[0].ed25519_pubkey)]));
                assert_eq!(args[9], json!([hex_arg(&signature)]));
            }
            assert!(refund_arguments(chain,&id,11,4,&cert,&proof,&block).is_err());
            let mut wrong_block = block.clone();
            wrong_block["timestamp"] = json!(5_000);
            assert!(refund_arguments(chain,&id,11,3,&cert,&proof,&wrong_block).is_err());
        }
    }
}
