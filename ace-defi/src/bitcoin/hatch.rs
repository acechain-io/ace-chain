//! Per-deposit Taproot hatch: FROST key-path cooperative spend, or CSV refund
//! to the Bitcoin sender locked at peg-in.
//!
//! Anyone who holds a valid witness may broadcast the timeout spend. The leaf
//! is `CSV ∧ CHECKSIG(refund_xonly)`: it does not covenant the Bitcoin output
//! address. Destination pinning is a pre-signed refund transaction. ACE mints
//! oBTC only after a key-path sweep into the pooled vault, so a timeout spend
//! cannot mint.

use bitcoin::hashes::Hash as _;
use bitcoin::opcodes::all::{OP_CHECKSIG, OP_CSV, OP_DROP};
use bitcoin::script::Builder;
use bitcoin::secp256k1::schnorr::Signature;
use bitcoin::secp256k1::{Message, Secp256k1};
use bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
use bitcoin::taproot::{LeafVersion, TaprootBuilder, TaprootSpendInfo};
use bitcoin::{ScriptBuf, Transaction, TxOut, Witness, XOnlyPublicKey};

use super::deposit::BitcoinVaultDescriptor;
use crate::error::BridgeError;

/// Tapscript leaf: relative locktime then CHECKSIG of the peg-in sender.
pub fn reclaim_leaf_script(refund_xonly: &XOnlyPublicKey, csv_delta: u16) -> ScriptBuf {
    Builder::new()
        .push_int(i64::from(csv_delta))
        .push_opcode(OP_CSV)
        .push_opcode(OP_DROP)
        .push_slice(refund_xonly.serialize())
        .push_opcode(OP_CHECKSIG)
        .into_script()
}

/// P2TR scriptPubKey for a hatch UTXO bound to `vault.taproot_output_key` and
/// `refund_xonly`. The key-path remains the FROST internal key (tweaked with
/// this tree); the script-path is the CSV refund leaf.
pub fn hatch_spend_info(
    internal_key: &[u8; 32],
    refund_xonly: &[u8; 32],
    csv_delta: u16,
) -> Result<TaprootSpendInfo, BridgeError> {
    if csv_delta == 0 {
        return Err(invalid("pooled vault has no per-deposit hatch address"));
    }
    let secp = Secp256k1::verification_only();
    let internal = parse_xonly(internal_key)?;
    let refund = parse_xonly(refund_xonly)?;
    TaprootBuilder::new()
        .add_leaf(0, reclaim_leaf_script(&refund, csv_delta))
        .map_err(|error| invalid(format!("hatch taptree is invalid: {error}")))?
        .finalize(&secp, internal)
        .map_err(|_| invalid("hatch internal key cannot commit this taptree"))
}

pub fn hatch_script_pubkey_parts(
    internal_key: &[u8; 32],
    refund_xonly: &[u8; 32],
    csv_delta: u16,
) -> Result<ScriptBuf, BridgeError> {
    let secp = Secp256k1::verification_only();
    let spend_info = hatch_spend_info(internal_key, refund_xonly, csv_delta)?;
    Ok(ScriptBuf::new_p2tr(
        &secp,
        spend_info.internal_key(),
        spend_info.merkle_root(),
    ))
}

/// BIP-341 taptree merkle root used as the FROST `sign_with_tweak` argument
/// for a key-path sweep of this hatch UTXO.
pub fn hatch_merkle_root(
    internal_key: &[u8; 32],
    refund_xonly: &[u8; 32],
    csv_delta: u16,
) -> Result<[u8; 32], BridgeError> {
    let spend_info = hatch_spend_info(internal_key, refund_xonly, csv_delta)?;
    let root = spend_info
        .merkle_root()
        .ok_or_else(|| invalid("hatch taptree is missing a merkle root"))?;
    Ok(root.to_byte_array())
}

pub fn hatch_script_path_control_block(
    internal_key: &[u8; 32],
    refund_xonly: &[u8; 32],
    csv_delta: u16,
) -> Result<(ScriptBuf, Vec<u8>), BridgeError> {
    let refund = parse_xonly(refund_xonly)?;
    let leaf = reclaim_leaf_script(&refund, csv_delta);
    let spend_info = hatch_spend_info(internal_key, refund_xonly, csv_delta)?;
    let control = spend_info
        .control_block(&(leaf.clone(), LeafVersion::TapScript))
        .ok_or_else(|| invalid("hatch control block is missing"))?;
    Ok((leaf, control.serialize()))
}

/// Pooled vault P2TR: BIP-341 key-path of the FROST internal key (`merkle_root = None`).
/// `script_pubkey` is `OP_1 || Q` where `Q = tweak(P, None)`, not the internal key `P`.
pub fn pooled_key_path_script_pubkey(internal_key: &[u8; 32]) -> Result<ScriptBuf, BridgeError> {
    let secp = Secp256k1::verification_only();
    Ok(ScriptBuf::new_p2tr(&secp, parse_xonly(internal_key)?, None))
}

pub fn hatch_script_pubkey(
    vault: &BitcoinVaultDescriptor,
    refund_xonly: &[u8; 32],
) -> Result<ScriptBuf, BridgeError> {
    hatch_script_pubkey_parts(
        &vault.taproot_output_key,
        refund_xonly,
        vault.reclaim_csv_delta,
    )
}

pub fn parse_xonly(bytes: &[u8; 32]) -> Result<XOnlyPublicKey, BridgeError> {
    XOnlyPublicKey::from_slice(bytes).map_err(|_| invalid("value is not a valid x-only pubkey"))
}

/// The signature element of a BIP-341 key-path witness, or `None` if this is
/// not one.
///
/// BIP-341: "If there are at least two witness elements, and the first byte of
/// the last element is 0x50, this last element is called annex." The
/// `len() >= 2` precondition is load-bearing: roughly one Schnorr signature in
/// 256 has `R.x[0] == 0x50`, and stripping *that* as an annex would leave an
/// empty stack and reject a perfectly valid sweep — after the peg-in has
/// already been spent into the pool, so the deposit could never be minted.
fn key_path_signature(witness: &Witness) -> Option<&[u8]> {
    let mut items: Vec<&[u8]> = witness.iter().collect();
    if items.len() >= 2 && items.last().is_some_and(|item| item.first() == Some(&0x50)) {
        items.pop();
    }
    match items.as_slice() {
        [sig] if sig.len() == 64 || sig.len() == 65 => Some(sig),
        _ => None,
    }
}

/// BIP-341 key-path witness is a single Schnorr signature (optional annex).
/// Script-path spends (timeout leaf) are rejected by claim.
pub fn is_taproot_key_path_witness(witness: &Witness) -> bool {
    key_path_signature(witness).is_some()
}

/// Verify the key-path Schnorr against the prevout's tweaked output key `Q`.
/// SPV inclusion does not execute Bitcoin script; this binds the witness to `Q`.
pub fn verify_taproot_key_path_schnorr(
    tx: &Transaction,
    input_index: usize,
    prevouts: &[TxOut],
) -> Result<(), BridgeError> {
    let input = tx
        .input
        .get(input_index)
        .ok_or_else(|| invalid("Taproot input index is out of range"))?;
    let sig_bytes = key_path_signature(&input.witness)
        .ok_or_else(|| invalid("witness is not a Taproot key-path signature"))?;
    let prevout = prevouts
        .get(input_index)
        .ok_or_else(|| invalid("prevout vector does not cover this input"))?;
    let spk = prevout.script_pubkey.as_bytes();
    if spk.len() != 34 || spk[0] != 0x51 || spk[1] != 0x20 {
        return Err(invalid("prevout is not P2TR"));
    }
    let output_key = parse_xonly(spk[2..34].try_into().expect("32-byte x-only"))?;
    let (sig_raw, hash_ty) = if sig_bytes.len() == 64 {
        (sig_bytes, TapSighashType::Default)
    } else if sig_bytes.len() == 65 {
        let ty = TapSighashType::from_consensus_u8(sig_bytes[64])
            .map_err(|_| invalid("unsupported Taproot sighash type"))?;
        if ty != TapSighashType::Default && ty != TapSighashType::All {
            return Err(invalid(
                "hatch key-path spend must use Default or ALL sighash",
            ));
        }
        (&sig_bytes[..64], ty)
    } else {
        return Err(invalid(
            "hatch key-path Schnorr signature must be 64 or 65 bytes",
        ));
    };
    let signature = Signature::from_slice(sig_raw)
        .map_err(|_| invalid("invalid Schnorr signature encoding"))?;
    let sighash = SighashCache::new(tx)
        .taproot_key_spend_signature_hash(input_index, &Prevouts::All(prevouts), hash_ty)
        .map_err(|error| invalid(format!("Taproot sighash failed: {error}")))?;
    let secp = Secp256k1::verification_only();
    secp.verify_schnorr(
        &signature,
        &Message::from_digest(sighash.to_byte_array()),
        &output_key,
    )
    .map_err(|_| invalid("hatch key-path Schnorr does not match the tweaked output key"))
}

pub fn vault_uses_hatch(vault: &BitcoinVaultDescriptor) -> bool {
    vault.reclaim_csv_delta > 0
}

fn invalid(message: impl Into<String>) -> BridgeError {
    BridgeError::InvalidDepositProof(message.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ace_model::account::AccountId;
    use bitcoin::secp256k1::{Keypair, SecretKey};

    use crate::bitcoin::BitcoinNetwork;

    fn hatch_vault() -> BitcoinVaultDescriptor {
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let sk = SecretKey::from_slice(&[21u8; 32]).unwrap();
        let kp = Keypair::from_secret_key(&secp, &sk);
        let key = kp.x_only_public_key().0.serialize();
        BitcoinVaultDescriptor {
            version: 1,
            network: BitcoinNetwork::Regtest,
            script_pubkey: pooled_key_path_script_pubkey(&key).unwrap().to_bytes(),
            max_deposit_sats: 1_000_000,
            coordinator: AccountId::from_bytes([3; 32]),
            taproot_output_key: key,
            signer_threshold: 2,
            signer_count: 3,
            reclaim_csv_delta: 144,
            max_hatch_sweep_fee_sats: 1_000,
        }
    }

    fn xonly(secret: u8) -> [u8; 32] {
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let sk = SecretKey::from_slice(&[secret; 32]).unwrap();
        Keypair::from_secret_key(&secp, &sk)
            .x_only_public_key()
            .0
            .serialize()
    }

    /// BIP-341 only recognises an annex when there are >= 2 witness elements.
    /// A lone 64-byte signature that happens to start with 0x50 (~1 in 256) is
    /// a signature, not an annex — treating it as one would strand the deposit.
    #[test]
    fn lone_signature_starting_with_0x50_is_not_an_annex() {
        let mut sig = [7u8; 64];
        sig[0] = 0x50;
        assert!(is_taproot_key_path_witness(&Witness::from_slice(&[
            &sig[..]
        ])));

        let mut sig65 = [7u8; 65];
        sig65[0] = 0x50;
        sig65[64] = 0x01;
        assert!(is_taproot_key_path_witness(&Witness::from_slice(&[
            &sig65[..]
        ])));

        // A real annex (>= 2 elements, last starts with 0x50) is still stripped.
        let plain = [7u8; 64];
        let annex = [0x50u8, 0x01, 0x02];
        assert!(is_taproot_key_path_witness(&Witness::from_slice(&[
            &plain[..],
            &annex[..]
        ])));

        // Script-path spends stay rejected, annex or not.
        let leaf = [0u8; 10];
        let control = [0xc0u8; 33];
        assert!(!is_taproot_key_path_witness(&Witness::from_slice(&[
            &plain[..],
            &leaf[..],
            &control[..]
        ])));
        assert!(!is_taproot_key_path_witness(&Witness::from_slice(&[
            &plain[..],
            &leaf[..],
            &control[..],
            &annex[..]
        ])));
    }

    #[test]
    fn hatch_address_differs_from_pool_and_from_other_senders() {
        let vault = hatch_vault();
        let a = hatch_script_pubkey(&vault, &xonly(22)).unwrap();
        let b = hatch_script_pubkey(&vault, &xonly(23)).unwrap();
        assert_ne!(a.as_bytes(), vault.script_pubkey);
        assert_ne!(a, b);
        assert!(!is_taproot_key_path_witness(&Witness::from_slice(&[
            &[0u8; 32][..]
        ])));
        let sig = vec![1u8; 64];
        assert!(is_taproot_key_path_witness(&Witness::from_slice(&[&sig])));
        let script = vec![0u8; 10];
        let control = vec![0xc0; 33];
        assert!(!is_taproot_key_path_witness(&Witness::from_slice(&[
            &sig, &script, &control
        ])));
    }
}
