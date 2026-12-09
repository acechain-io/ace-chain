//! Wallet-side Bitcoin deposit policy, safety-domain types, and Base-like UX plans.
//!
//! Deposit PSBT validation never selects coins or signs — Bitcoin Core, Sparrow,
//! or a hardware wallet funds/signs the PSBT. Hatch timeout refunds are signed
//! here so a watchtower can broadcast them. The `ux` module plans ACE-side
//! balances, transfers, activate-BVM, and withdraw payloads for Base-like UX.

pub mod ux;

pub use ux::{
    compute_balances, plan_ace_transfer, plan_activate_bvm, plan_claim, plan_deposit,
    plan_bvm_script_registration, plan_redeem_bvm, plan_withdraw, resolve_obtc_asset, script_from_address, AceTransferPlan,
    ActivateBvmPlan, BitcoinUxBalances, ClaimPlan, DepositPlan, RedeemBvmPlan, UxError, WithdrawPlan,
    BvmScriptRegistrationPlan, DUST_SATS,
};

use ace_defi::bitcoin::{
    deposit_intent_commitment, hatch_script_pubkey, vault_uses_hatch, BitcoinNetwork,
    BitcoinVaultDescriptor,
};
use ace_model::account::AccountId;
use bitcoin::psbt::Psbt;
use bitcoin::script::PushBytesBuf;
use bitcoin::{Amount, ScriptBuf, TxOut};
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum WalletError {
    #[error("deposit amount is outside the active vault limits")]
    InvalidAmount,
    #[error("PSBT does not contain exactly one required {0} output")]
    MissingOrDuplicateOutput(&'static str),
    #[error("PSBT network does not match the active vault")]
    WrongNetwork,
    #[error("invalid commitment: {0}")]
    InvalidCommitment(String),
    #[error("PSBT contains an output not authorized by the deposit policy")]
    UnexpectedOutput,
    #[error("pooled FROST vault has no CSV timeout path")]
    PooledVaultHasNoTimeout,
    #[error("circulating oBTC must exit through request_bitcoin_withdrawal")]
    FederatedExitOnly,
}

mod timeout;

pub use timeout::{
    sign_timeout_refund, timeout_refund_plan, watchtower_package, TimeoutRefundPlan,
    TimeoutWatchtowerPackage,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AssetSafetyDomain {
    Bitcoin,
    PendingDeposit,
    AceObtc,
    BvmSyntheticUtxo,
    ClobEscrow,
    PendingWithdrawal,
}

impl AssetSafetyDomain {
    pub fn is_bitcoin_broadcastable(self) -> bool {
        self == Self::Bitcoin
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DepositPolicy {
    pub network: BitcoinNetwork,
    pub vault_version: u32,
    pub vault_output: TxOut,
    pub commitment_output: TxOut,
    pub max_fee_sats: u64,
    /// True when the deposit pays a per-sender CSV hatch (timeout refund to
    /// `refund_xonly`). After a key-path sweep into the pool this path is spent.
    pub unilateral_reclaim: bool,
    pub refund_xonly: Option<[u8; 32]>,
    pub reclaim_csv_delta: u16,
}

pub fn deposit_policy(
    vault: &BitcoinVaultDescriptor,
    amount_sats: u64,
    max_fee_sats: u64,
    intent: [u8; 32],
    recipient: AccountId,
    refund_xonly: Option<[u8; 32]>,
) -> Result<DepositPolicy, WalletError> {
    if amount_sats == 0 || amount_sats > vault.max_deposit_sats || max_fee_sats == 0 {
        return Err(WalletError::InvalidAmount);
    }
    let hatch = vault_uses_hatch(vault);
    if hatch != refund_xonly.is_some() {
        return Err(WalletError::InvalidCommitment(
            "hatch vaults require the peg-in sender x-only pubkey; pooled vaults must omit it"
                .into(),
        ));
    }
    if hatch {
        let min_claimable = vault.max_hatch_sweep_fee_sats.saturating_add(DUST_SATS);
        if amount_sats <= min_claimable {
            return Err(WalletError::InvalidAmount);
        }
    }
    let vault_script = if let Some(refund) = refund_xonly {
        hatch_script_pubkey(vault, &refund)
            .map_err(|e| WalletError::InvalidCommitment(e.to_string()))?
    } else {
        ScriptBuf::from_bytes(vault.script_pubkey.clone())
    };
    let commitment = deposit_intent_commitment(&intent, &recipient);
    let push = PushBytesBuf::try_from(commitment.to_vec())
        .map_err(|e| WalletError::InvalidCommitment(e.to_string()))?;
    Ok(DepositPolicy {
        network: vault.network,
        vault_version: vault.version,
        vault_output: TxOut {
            value: Amount::from_sat(amount_sats),
            script_pubkey: vault_script,
        },
        commitment_output: TxOut {
            value: Amount::ZERO,
            script_pubkey: ScriptBuf::new_op_return(push),
        },
        max_fee_sats,
        unilateral_reclaim: hatch,
        refund_xonly,
        reclaim_csv_delta: vault.reclaim_csv_delta,
    })
}

/// Validate a funded PSBT before showing it to any signing device. The policy
/// intentionally authorizes only the vault payment and commitment output.
/// Change requires a separately verified wallet-owned script and must not be
/// inferred from an otherwise unknown output.
pub fn validate_deposit_psbt(
    psbt: &Psbt,
    wallet_network: BitcoinNetwork,
    policy: &DepositPolicy,
) -> Result<(), WalletError> {
    if wallet_network != policy.network {
        return Err(WalletError::WrongNetwork);
    }
    let outputs = &psbt.unsigned_tx.output;
    let vault_count = outputs
        .iter()
        .filter(|o| **o == policy.vault_output)
        .count();
    if vault_count != 1 {
        return Err(WalletError::MissingOrDuplicateOutput("vault"));
    }
    let commitment_count = outputs
        .iter()
        .filter(|o| **o == policy.commitment_output)
        .count();
    if commitment_count != 1 {
        return Err(WalletError::MissingOrDuplicateOutput("commitment"));
    }
    if outputs.len() != 2 {
        return Err(WalletError::UnexpectedOutput);
    }
    for (input, txin) in psbt.inputs.iter().zip(&psbt.unsigned_tx.input) {
        // Only a taproot signature commits to every input amount; anything else
        // must carry the funding transaction so the fee cannot be understated.
        // The fee reads witness_utxo first, so it must match that transaction.
        let bound = match (&input.non_witness_utxo, &input.witness_utxo) {
            (Some(prev), witness_utxo) => {
                prev.compute_txid() == txin.previous_output.txid
                    && witness_utxo.as_ref().is_none_or(|utxo| {
                        prev.output.get(txin.previous_output.vout as usize) == Some(utxo)
                    })
            }
            (None, Some(utxo)) => utxo.script_pubkey.is_p2tr(),
            (None, None) => false,
        };
        if !bound {
            return Err(WalletError::MissingOrDuplicateOutput("funding metadata"));
        }
    }
    let fee = psbt
        .fee()
        .map_err(|_| WalletError::MissingOrDuplicateOutput("funding metadata"))?
        .to_sat();
    if fee > policy.max_fee_sats {
        return Err(WalletError::InvalidAmount);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::absolute::LockTime;
    use bitcoin::hashes::Hash as _;
    use bitcoin::transaction::Version;
    use bitcoin::{Amount, OutPoint, Sequence, Transaction, TxIn, TxOut, Witness};

    fn vault() -> BitcoinVaultDescriptor {
        BitcoinVaultDescriptor {
            version: 1,
            network: BitcoinNetwork::Regtest,
            script_pubkey: [vec![0x51, 0x20], vec![5; 32]].concat(),
            max_deposit_sats: 100_000,
            coordinator: AccountId::from_bytes([3; 32]),
            taproot_output_key: [5; 32],
            signer_threshold: 2,
            signer_count: 3,
            reclaim_csv_delta: 0,
            max_hatch_sweep_fee_sats: 0,
        }
    }

    #[test]
    fn funded_psbt_preserves_exact_claim_outputs_and_domain_boundary() {
        let policy = deposit_policy(
            &vault(),
            50_000,
            10_000,
            [8; 32],
            AccountId::from_bytes([9; 32]),
            None,
        )
        .unwrap();
        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            }],
            output: vec![
                policy.vault_output.clone(),
                policy.commitment_output.clone(),
            ],
        };
        let mut psbt = Psbt::from_unsigned_tx(tx).unwrap();
        // A segwit v0 amount is not committed by the other
        // inputs' signatures, so witness_utxo alone cannot be trusted.
        psbt.inputs[0].witness_utxo = Some(TxOut {
            value: Amount::from_sat(60_000),
            script_pubkey: ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array([7; 20])),
        });
        assert_eq!(
            validate_deposit_psbt(&psbt, BitcoinNetwork::Regtest, &policy),
            Err(WalletError::MissingOrDuplicateOutput("funding metadata"))
        );
        // Nor can a forged witness_utxo ride next to the real funding tx.
        let funding = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![],
            output: vec![psbt.inputs[0].witness_utxo.clone().unwrap()],
        };
        let mut both = psbt.clone();
        both.unsigned_tx.input[0].previous_output = OutPoint::new(funding.compute_txid(), 0);
        both.inputs[0].non_witness_utxo = Some(funding);
        validate_deposit_psbt(&both, BitcoinNetwork::Regtest, &policy).unwrap();
        both.inputs[0].witness_utxo.as_mut().unwrap().value = Amount::from_sat(60_001);
        assert_eq!(
            validate_deposit_psbt(&both, BitcoinNetwork::Regtest, &policy),
            Err(WalletError::MissingOrDuplicateOutput("funding metadata"))
        );
        psbt.inputs[0].witness_utxo = Some(TxOut {
            value: Amount::from_sat(60_000),
            script_pubkey: ScriptBuf::from_bytes([vec![0x51, 0x20], vec![7; 32]].concat()),
        });
        validate_deposit_psbt(&psbt, BitcoinNetwork::Regtest, &policy).unwrap();
        psbt.inputs[0].witness_utxo.as_mut().unwrap().value = Amount::from_sat(60_001);
        assert_eq!(
            validate_deposit_psbt(&psbt, BitcoinNetwork::Regtest, &policy),
            Err(WalletError::InvalidAmount)
        );
        assert!(!policy.unilateral_reclaim);
        assert!(!AssetSafetyDomain::BvmSyntheticUtxo.is_bitcoin_broadcastable());
        assert!(AssetSafetyDomain::Bitcoin.is_bitcoin_broadcastable());
        assert!(AssetSafetyDomain::AceObtc.requires_federated_peg_out());
        assert!(!AssetSafetyDomain::AceObtc.allows_hatch_timeout());
    }

    #[test]
    fn wrong_network_or_duplicate_payment_is_rejected() {
        let policy = deposit_policy(
            &vault(),
            50_000,
            10_000,
            [8; 32],
            AccountId::from_bytes([9; 32]),
            None,
        )
        .unwrap();
        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            }],
            output: vec![
                policy.vault_output.clone(),
                policy.vault_output.clone(),
                policy.commitment_output.clone(),
            ],
        };
        let psbt = Psbt::from_unsigned_tx(tx).unwrap();
        assert_eq!(
            validate_deposit_psbt(&psbt, BitcoinNetwork::Mainnet, &policy),
            Err(WalletError::WrongNetwork)
        );
        assert_eq!(
            validate_deposit_psbt(&psbt, BitcoinNetwork::Regtest, &policy),
            Err(WalletError::MissingOrDuplicateOutput("vault"))
        );
    }

    #[test]
    fn unknown_output_is_not_treated_as_change() {
        let policy = deposit_policy(
            &vault(),
            50_000,
            10_000,
            [8; 32],
            AccountId::from_bytes([9; 32]),
            None,
        )
        .unwrap();
        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            }],
            output: vec![
                policy.vault_output.clone(),
                policy.commitment_output.clone(),
                TxOut {
                    value: Amount::from_sat(5_000),
                    script_pubkey: ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array(
                        [7; 20],
                    )),
                },
            ],
        };
        let mut psbt = Psbt::from_unsigned_tx(tx).unwrap();
        psbt.inputs[0].witness_utxo = Some(TxOut {
            value: Amount::from_sat(60_000),
            script_pubkey: ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array([7; 20])),
        });
        assert_eq!(
            validate_deposit_psbt(&psbt, BitcoinNetwork::Regtest, &policy),
            Err(WalletError::UnexpectedOutput)
        );
    }

    /// A pre-signed refund is pinned to one exact transaction, so it has to be
    /// relayable when it is built — a below-dust output would strand it.
    #[test]
    fn timeout_refund_below_dust_is_rejected() {
        use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey};
        use bitcoin::OutPoint;

        let secp = Secp256k1::new();
        let internal =
            Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[21u8; 32]).unwrap())
                .x_only_public_key()
                .0
                .serialize();
        let refund = Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[22u8; 32]).unwrap())
            .x_only_public_key()
            .0
            .serialize();
        let hatch_vault = BitcoinVaultDescriptor {
            version: 1,
            network: BitcoinNetwork::Regtest,
            script_pubkey: ace_defi::bitcoin::pooled_key_path_script_pubkey(&internal)
                .unwrap()
                .to_bytes(),
            max_deposit_sats: 100_000,
            coordinator: AccountId::from_bytes([3; 32]),
            taproot_output_key: internal,
            signer_threshold: 2,
            signer_count: 3,
            reclaim_csv_delta: 144,
            max_hatch_sweep_fee_sats: 1_000,
        };
        let plan = |fee| {
            timeout_refund_plan(
                &hatch_vault,
                refund,
                OutPoint::null(),
                10_000,
                fee,
                AssetSafetyDomain::PendingDeposit,
            )
        };
        // 10_000 - 9_455 = 545, one sat under dust.
        assert_eq!(plan(9_455), Err(WalletError::InvalidAmount));
        // Exactly dust is still fine.
        assert_eq!(
            plan(9_454).unwrap().unsigned_tx.output[0].value.to_sat(),
            DUST_SATS
        );
    }

    #[test]
    fn timeout_presigns_hatch_and_rejects_pooled_or_circulating_obtc() {
        use bitcoin::hashes::Hash as _;
        use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey};
        use bitcoin::OutPoint;

        let secp = Secp256k1::new();
        let vault_sk = SecretKey::from_slice(&[21u8; 32]).unwrap();
        let internal = Keypair::from_secret_key(&secp, &vault_sk)
            .x_only_public_key()
            .0
            .serialize();
        let refund_kp =
            Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[22u8; 32]).unwrap());
        let refund = refund_kp.x_only_public_key().0.serialize();
        let hatch_vault = BitcoinVaultDescriptor {
            version: 1,
            network: BitcoinNetwork::Regtest,
            script_pubkey: ace_defi::bitcoin::pooled_key_path_script_pubkey(&internal)
                .unwrap()
                .to_bytes(),
            max_deposit_sats: 100_000,
            coordinator: AccountId::from_bytes([3; 32]),
            taproot_output_key: internal,
            signer_threshold: 2,
            signer_count: 3,
            reclaim_csv_delta: 144,
            max_hatch_sweep_fee_sats: 1_000,
        };
        assert!(timeout_refund_plan(
            &vault(),
            refund,
            OutPoint::null(),
            50_000,
            500,
            AssetSafetyDomain::PendingDeposit,
        )
        .is_err());
        assert_eq!(
            timeout_refund_plan(
                &hatch_vault,
                refund,
                OutPoint::null(),
                50_000,
                500,
                AssetSafetyDomain::AceObtc,
            ),
            Err(WalletError::FederatedExitOnly)
        );
        let plan = timeout_refund_plan(
            &hatch_vault,
            refund,
            OutPoint {
                txid: bitcoin::Txid::from_byte_array([9; 32]),
                vout: 0,
            },
            50_000,
            500,
            AssetSafetyDomain::PendingDeposit,
        )
        .unwrap();
        let signed = sign_timeout_refund(&plan, &refund_kp).unwrap();
        assert!(!ace_defi::bitcoin::is_taproot_key_path_witness(
            &signed.input[0].witness
        ));
        let package = watchtower_package(&hatch_vault, refund, &signed).unwrap();
        assert_eq!(package.csv_delta, 144);
        assert_eq!(package.hatch_txid, [9; 32]);
    }
}
