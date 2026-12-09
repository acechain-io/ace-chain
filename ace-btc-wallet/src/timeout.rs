//! Pre-signed CSV timeout refunds for hatch deposits.
//!
//! The Tapscript leaf does not covenant the output. This module pins the
//! destination by signing a transaction that pays `P2TR(refund_xonly)` and
//! packages the fully signed tx for a watchtower to broadcast after CSV.

use ace_defi::bitcoin::{
    hatch_script_path_control_block, hatch_script_pubkey, vault_uses_hatch, BitcoinVaultDescriptor,
};
use bitcoin::absolute::LockTime;
use bitcoin::hashes::Hash as _;
use bitcoin::key::Keypair;
use bitcoin::secp256k1::{Message, Secp256k1};
use bitcoin::sighash::{Prevouts, ScriptPath, SighashCache, TapSighashType};
use bitcoin::taproot::{ControlBlock, LeafVersion};
use bitcoin::transaction::Version;
use bitcoin::{
    Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness, XOnlyPublicKey,
};
use serde::{Deserialize, Serialize};

use super::{AssetSafetyDomain, WalletError};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimeoutRefundPlan {
    pub unsigned_tx: Transaction,
    pub leaf_script: ScriptBuf,
    pub control_block: Vec<u8>,
    pub sighash: [u8; 32],
    pub csv_delta: u16,
    pub refund_script: ScriptBuf,
    pub refund_xonly: [u8; 32],
}

/// Fully signed timeout transaction plus metadata a third party can broadcast
/// after the relative locktime. Anyone may submit it; they cannot change the
/// output because the signature commits to this exact transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeoutWatchtowerPackage {
    pub csv_delta: u16,
    pub hatch_txid: [u8; 32],
    pub hatch_vout: u32,
    pub refund_xonly: [u8; 32],
    pub raw_transaction: Vec<u8>,
}

impl AssetSafetyDomain {
    pub fn allows_hatch_timeout(self) -> bool {
        matches!(self, Self::Bitcoin | Self::PendingDeposit)
    }

    /// Circulating oBTC (and its ACE representations) can only leave Bitcoin
    /// via the federated `request_bitcoin_withdrawal` path.
    pub fn requires_federated_peg_out(self) -> bool {
        matches!(
            self,
            Self::AceObtc | Self::BvmSyntheticUtxo | Self::ClobEscrow | Self::PendingWithdrawal
        )
    }
}

pub fn timeout_refund_plan(
    vault: &BitcoinVaultDescriptor,
    refund_xonly: [u8; 32],
    hatch_outpoint: OutPoint,
    hatch_value_sats: u64,
    fee_sats: u64,
    domain: AssetSafetyDomain,
) -> Result<TimeoutRefundPlan, WalletError> {
    if domain.requires_federated_peg_out() || !domain.allows_hatch_timeout() {
        return Err(WalletError::FederatedExitOnly);
    }
    if !vault_uses_hatch(vault) {
        return Err(WalletError::PooledVaultHasNoTimeout);
    }
    // The refund must be relayable: a signature is pinned to this exact
    // transaction, so a below-dust output would leave the depositor holding a
    // package no node will accept, with no way to re-sign at a smaller fee.
    if fee_sats == 0 || hatch_value_sats.saturating_sub(fee_sats) < crate::DUST_SATS {
        return Err(WalletError::InvalidAmount);
    }
    let hatch_spk = hatch_script_pubkey(vault, &refund_xonly)
        .map_err(|e| WalletError::InvalidCommitment(e.to_string()))?;
    let (leaf_script, control_block) = hatch_script_path_control_block(
        &vault.taproot_output_key,
        &refund_xonly,
        vault.reclaim_csv_delta,
    )
    .map_err(|e| WalletError::InvalidCommitment(e.to_string()))?;
    let secp = Secp256k1::verification_only();
    let refund_key = XOnlyPublicKey::from_slice(&refund_xonly)
        .map_err(|e| WalletError::InvalidCommitment(e.to_string()))?;
    let refund_script = ScriptBuf::new_p2tr(&secp, refund_key, None);
    let unsigned_tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: hatch_outpoint,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::from_consensus(u32::from(vault.reclaim_csv_delta)),
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(hatch_value_sats - fee_sats),
            script_pubkey: refund_script.clone(),
        }],
    };
    let prevout = TxOut {
        value: Amount::from_sat(hatch_value_sats),
        script_pubkey: hatch_spk,
    };
    let sighash = SighashCache::new(&unsigned_tx)
        .taproot_script_spend_signature_hash(
            0,
            &Prevouts::All(std::slice::from_ref(&prevout)),
            ScriptPath::with_defaults(leaf_script.as_script()),
            TapSighashType::Default,
        )
        .map_err(|e| WalletError::InvalidCommitment(e.to_string()))?;
    Ok(TimeoutRefundPlan {
        unsigned_tx,
        leaf_script,
        control_block,
        sighash: sighash.to_byte_array(),
        csv_delta: vault.reclaim_csv_delta,
        refund_script,
        refund_xonly,
    })
}

pub fn sign_timeout_refund(
    plan: &TimeoutRefundPlan,
    keypair: &Keypair,
) -> Result<Transaction, WalletError> {
    let secp = Secp256k1::new();
    if keypair.x_only_public_key().0.serialize() != plan.refund_xonly {
        return Err(WalletError::InvalidCommitment(
            "keypair does not match the hatch refund x-only pubkey".into(),
        ));
    }
    let sig = secp.sign_schnorr_no_aux_rand(&Message::from_digest(plan.sighash), keypair);
    let control = ControlBlock::decode(&plan.control_block)
        .map_err(|e| WalletError::InvalidCommitment(e.to_string()))?;
    if control.leaf_version != LeafVersion::TapScript {
        return Err(WalletError::InvalidCommitment(
            "timeout control block is not tapscript".into(),
        ));
    }
    let mut tx = plan.unsigned_tx.clone();
    let mut witness = Witness::new();
    witness.push(sig.as_ref());
    witness.push(plan.leaf_script.as_bytes());
    witness.push(&plan.control_block);
    tx.input[0].witness = witness;
    Ok(tx)
}

pub fn watchtower_package(
    vault: &BitcoinVaultDescriptor,
    refund_xonly: [u8; 32],
    signed_tx: &Transaction,
) -> Result<TimeoutWatchtowerPackage, WalletError> {
    if signed_tx.input.len() != 1 {
        return Err(WalletError::InvalidCommitment(
            "timeout package must spend a single hatch outpoint".into(),
        ));
    }
    Ok(TimeoutWatchtowerPackage {
        csv_delta: vault.reclaim_csv_delta,
        hatch_txid: signed_tx.input[0].previous_output.txid.to_byte_array(),
        hatch_vout: signed_tx.input[0].previous_output.vout,
        refund_xonly,
        raw_transaction: bitcoin::consensus::serialize(signed_tx),
    })
}
