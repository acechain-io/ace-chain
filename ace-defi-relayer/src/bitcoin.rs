//! Untrusted Bitcoin Core proof carrier and wallet deposit templates.

use ace_defi::bitcoin::{
    anchor_payload, deposit_intent_commitment, hatch_script_pubkey, vault_uses_hatch,
    AnchorCommitment, BitcoinAnchorProof, BitcoinNetwork, BitcoinVaultDescriptor, BtcDepositProof,
    BITCOIN_DUST_SATS,
};
use ace_model::account::AccountId;
use bitcoin::block::Block;
use bitcoin::consensus::{deserialize, serialize};
use bitcoin::hashes::{sha256d, Hash as _};
use bitcoin::script::PushBytesBuf;
use bitcoin::{Amount, ScriptBuf, TxOut, Txid};
use serde_json::{json, Value};

use crate::error::{RelayerError, Result};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DepositTemplate {
    pub vault_output: TxOut,
    pub commitment_output: TxOut,
}

pub fn anchor_output(commitment: &AnchorCommitment) -> Result<TxOut> {
    Ok(TxOut {
        value: Amount::ZERO,
        script_pubkey: ScriptBuf::new_op_return(
            PushBytesBuf::try_from(anchor_payload(commitment))
                .map_err(|e| RelayerError::ValidationError(e.to_string()))?,
        ),
    })
}

pub fn build_anchor_proof(
    raw_block: &[u8],
    txid: Txid,
    network: BitcoinNetwork,
    commitment: AnchorCommitment,
) -> Result<BitcoinAnchorProof> {
    let block: Block = deserialize(raw_block)
        .map_err(|e| RelayerError::ValidationError(format!("invalid Bitcoin block: {e}")))?;
    let tx_index = block
        .txdata
        .iter()
        .position(|tx| tx.compute_txid() == txid)
        .ok_or_else(|| {
            RelayerError::ValidationError("anchor transaction is not in block".into())
        })?;
    let txids: Vec<[u8; 32]> = block
        .txdata
        .iter()
        .map(|transaction| transaction.compute_txid().to_byte_array())
        .collect();
    Ok(BitcoinAnchorProof {
        network,
        block_hash: block.block_hash().to_byte_array(),
        tx_index: tx_index as u32,
        merkle_branch: merkle_branch(&txids, tx_index)?,
        raw_transaction: serialize(&block.txdata[tx_index]),
        commitment,
    })
}

pub fn build_deposit_template(
    vault: &BitcoinVaultDescriptor,
    amount_sats: u64,
    intent: [u8; 32],
    recipient: AccountId,
    refund_xonly: Option<[u8; 32]>,
) -> Result<DepositTemplate> {
    if amount_sats == 0 || amount_sats > vault.max_deposit_sats {
        return Err(RelayerError::ValidationError(
            "deposit amount outside vault limits".into(),
        ));
    }
    if vault_uses_hatch(vault)
        && amount_sats
            <= vault
                .max_hatch_sweep_fee_sats
                .saturating_add(BITCOIN_DUST_SATS)
    {
        return Err(RelayerError::ValidationError(
            "hatch peg-in must exceed sweep fee bound plus dust".into(),
        ));
    }
    if vault_uses_hatch(vault) != refund_xonly.is_some() {
        return Err(RelayerError::ValidationError(
            "hatch vaults require the peg-in sender x-only pubkey; pooled vaults must omit it"
                .into(),
        ));
    }
    let script_pubkey = if let Some(refund) = refund_xonly {
        hatch_script_pubkey(vault, &refund)
            .map_err(|e| RelayerError::ValidationError(e.to_string()))?
    } else {
        ScriptBuf::from_bytes(vault.script_pubkey.clone())
    };
    let commitment = deposit_intent_commitment(&intent, &recipient);
    Ok(DepositTemplate {
        vault_output: TxOut {
            value: Amount::from_sat(amount_sats),
            script_pubkey,
        },
        commitment_output: TxOut {
            value: Amount::ZERO,
            script_pubkey: ScriptBuf::new_op_return(
                PushBytesBuf::try_from(commitment.to_vec())
                    .map_err(|e| RelayerError::ValidationError(e.to_string()))?,
            ),
        },
    })
}

/// Build the exact proof object from a raw Bitcoin block. The ACE node still
/// verifies every byte; a malicious RPC endpoint cannot forge acceptance.
pub fn build_deposit_proof(
    raw_block: &[u8],
    txid: Txid,
    network: BitcoinNetwork,
    vault_version: u32,
    vout: u32,
    intent: [u8; 32],
    recipient: AccountId,
) -> Result<BtcDepositProof> {
    build_deposit_proof_parts(
        raw_block,
        txid,
        network,
        vault_version,
        vout,
        intent,
        recipient,
        [0; 32],
    )
}

/// Hatch claims must include the peg-in sender's x-only key and the key-path sweep.
pub fn build_hatch_deposit_proof(
    peg_in_block: &[u8],
    peg_in_txid: Txid,
    sweep_block: &[u8],
    sweep_txid: Txid,
    network: BitcoinNetwork,
    vault_version: u32,
    vout: u32,
    intent: [u8; 32],
    recipient: AccountId,
    refund_xonly: [u8; 32],
    sweep_vin: u32,
) -> Result<BtcDepositProof> {
    let mut proof = build_deposit_proof_parts(
        peg_in_block,
        peg_in_txid,
        network,
        vault_version,
        vout,
        intent,
        recipient,
        refund_xonly,
    )?;
    let block: Block = deserialize(sweep_block)
        .map_err(|e| RelayerError::ValidationError(format!("invalid Bitcoin sweep block: {e}")))?;
    let tx_index = block
        .txdata
        .iter()
        .position(|tx| tx.compute_txid() == sweep_txid)
        .ok_or_else(|| RelayerError::ValidationError("sweep transaction is not in block".into()))?;
    let tx = &block.txdata[tx_index];
    if tx.input.get(sweep_vin as usize).is_none() {
        return Err(RelayerError::ValidationError("sweep vin is missing".into()));
    }
    let txids: Vec<[u8; 32]> = block
        .txdata
        .iter()
        .map(|transaction| transaction.compute_txid().to_byte_array())
        .collect();
    proof.sweep_block_hash = block.block_hash().to_byte_array();
    proof.sweep_tx_index = tx_index as u32;
    proof.sweep_merkle_branch = merkle_branch(&txids, tx_index)?;
    proof.sweep_raw_transaction = serialize(tx);
    proof.sweep_vin = sweep_vin;
    Ok(proof)
}

fn build_deposit_proof_parts(
    raw_block: &[u8],
    txid: Txid,
    network: BitcoinNetwork,
    vault_version: u32,
    vout: u32,
    intent: [u8; 32],
    recipient: AccountId,
    refund_xonly: [u8; 32],
) -> Result<BtcDepositProof> {
    let block: Block = deserialize(raw_block)
        .map_err(|e| RelayerError::ValidationError(format!("invalid Bitcoin block: {e}")))?;
    let tx_index = block
        .txdata
        .iter()
        .position(|tx| tx.compute_txid() == txid)
        .ok_or_else(|| RelayerError::ValidationError("transaction is not in block".into()))?;
    let tx = &block.txdata[tx_index];
    if tx.output.get(vout as usize).is_none() {
        return Err(RelayerError::ValidationError(
            "deposit vout is missing".into(),
        ));
    }
    let txids: Vec<[u8; 32]> = block
        .txdata
        .iter()
        .map(|transaction| transaction.compute_txid().to_byte_array())
        .collect();
    Ok(BtcDepositProof {
        network,
        vault_version,
        block_hash: block.block_hash().to_byte_array(),
        tx_index: tx_index as u32,
        merkle_branch: merkle_branch(&txids, tx_index)?,
        raw_transaction: serialize(tx),
        vout,
        deposit_intent: intent,
        recipient,
        refund_xonly,
        sweep_block_hash: [0; 32],
        sweep_tx_index: 0,
        sweep_merkle_branch: vec![],
        sweep_raw_transaction: vec![],
        sweep_vin: 0,
        coinbase_raw_transaction: serialize(&block.txdata[0]),
        coinbase_merkle_branch: merkle_branch(&txids, 0)?,
    })
}

fn merkle_branch(txids: &[[u8; 32]], index: usize) -> Result<Vec<[u8; 32]>> {
    if txids.is_empty() || index >= txids.len() {
        return Err(RelayerError::ValidationError(
            "invalid Merkle tree input".into(),
        ));
    }
    let mut level = txids.to_vec();
    let mut cursor = index;
    let mut branch = Vec::new();
    while level.len() > 1 {
        if level.len() % 2 == 1 {
            level.push(*level.last().expect("non-empty level"));
        }
        branch.push(level[cursor ^ 1]);
        level = level
            .chunks_exact(2)
            .map(|pair| {
                let mut bytes = [0u8; 64];
                bytes[..32].copy_from_slice(&pair[0]);
                bytes[32..].copy_from_slice(&pair[1]);
                sha256d::Hash::hash(&bytes).to_byte_array()
            })
            .collect();
        cursor /= 2;
    }
    Ok(branch)
}

#[derive(Clone)]
pub struct BitcoinCoreClient {
    url: String,
    username: String,
    password: String,
    client: reqwest::Client,
}

impl BitcoinCoreClient {
    pub fn new(url: String, username: String, password: String) -> Self {
        Self {
            url,
            username,
            password,
            client: crate::http_client(),
        }
    }

    pub async fn call(&self, method: &str, params: Value) -> Result<Value> {
        let response = self
            .client
            .post(&self.url)
            .basic_auth(&self.username, Some(&self.password))
            .json(&json!({"jsonrpc":"2.0","id":"ace-btc","method":method,"params":params}))
            .send()
            .await
            .map_err(|e| RelayerError::RpcError(e.to_string()))?;
        let status = response.status();
        let body: Value = response
            .json()
            .await
            .map_err(|e| RelayerError::RpcError(e.to_string()))?;
        if !status.is_success() || !body["error"].is_null() {
            return Err(RelayerError::RpcError(format!(
                "Bitcoin Core {method}: {}",
                body["error"]
            )));
        }
        body.get("result")
            .cloned()
            .ok_or_else(|| RelayerError::RpcError("missing RPC result".into()))
    }

    pub async fn raw_block(&self, block_hash: &str) -> Result<Vec<u8>> {
        let value = self.call("getblock", json!([block_hash, 0])).await?;
        let encoded = value
            .as_str()
            .ok_or_else(|| RelayerError::RpcError("getblock result is not hex".into()))?;
        hex::decode(encoded).map_err(|e| RelayerError::RpcError(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deposit_template_commits_recipient_without_confusing_networks() {
        let key = [5; 32];
        let vault = BitcoinVaultDescriptor {
            version: 2,
            network: BitcoinNetwork::Regtest,
            script_pubkey: [vec![0x51, 0x20], key.to_vec()].concat(),
            max_deposit_sats: 100_000,
            coordinator: AccountId::from_bytes([3; 32]),
            taproot_output_key: key,
            signer_threshold: 2,
            signer_count: 3,
            reclaim_csv_delta: 0,
            max_hatch_sweep_fee_sats: 0,
        };
        let template = build_deposit_template(
            &vault,
            50_000,
            [8; 32],
            AccountId::from_bytes([9; 32]),
            None,
        )
        .unwrap();
        assert_eq!(
            template.vault_output.script_pubkey.as_bytes(),
            vault.script_pubkey
        );
        assert!(template.commitment_output.script_pubkey.is_op_return());
    }
}
