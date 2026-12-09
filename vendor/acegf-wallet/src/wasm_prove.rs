//! Prove-only WASM JS surface.
//!
//! Everyday wallet exports live in `wasm.rs` / `wasm_zk.rs`. Those modules are
//! compiled out when `private-note-prove` is on, so `ace-gf-prove`'s JS glue
//! cannot call `view_wallet_wasm` / `generate_wasm` / signing helpers.
//! REV never leaves these prove functions.

use wasm_bindgen::prelude::*;

/// Same Argon2 descriptor as the lite wallet package. Pay is lite plan → prove
/// worker, so a mismatch presents as "wrong passphrase".
#[wasm_bindgen]
pub fn acegf_kdf_profile_wasm() -> String {
    crate::utils::kdf_profile::ACTIVE.descriptor()
}

mod private_note_prove_exports {
    use wasm_bindgen::prelude::*;

    fn parse_hex32_field(s: &str, label: &str) -> Result<[u8; 32], String> {
        let normalized = s.trim().strip_prefix("0x").unwrap_or(s.trim());
        let bytes = hex::decode(normalized).map_err(|e| format!("invalid {label} hex: {e}"))?;
        bytes
            .try_into()
            .map_err(|_| format!("{label} must be 32 bytes"))
    }

    fn parse_proving_context(json: &str) -> Result<(Vec<[u8; 32]>, [u8; 32]), String> {
        use ace_runtime::types::private_note::{supported_private_note_circuit, PRIVATE_NOTE_ZKACE_STARK_CIRCUIT_ID};
        #[derive(serde::Deserialize)]
        #[serde(untagged)]
        enum Context {
            // Original WASM callers supplied only siblings and expect a v8 transaction.
            Legacy(Vec<String>),
            Versioned { siblings: Vec<String>, circuit_id: String },
        }
        let (siblings, circuit) = match serde_json::from_str(json)
            .map_err(|e| format!("private note proving context: {e}"))? {
            Context::Legacy(siblings) => (siblings, PRIVATE_NOTE_ZKACE_STARK_CIRCUIT_ID),
            Context::Versioned { siblings, circuit_id } => (siblings, parse_hex32_field(&circuit_id, "circuit_id")?),
        };
        if !supported_private_note_circuit(&circuit) {
            return Err("unsupported private-note proving circuit".into());
        }
        let siblings = siblings.into_iter().map(|s| parse_hex32_field(&s, "sibling")).collect::<Result<_, _>>()?;
        Ok((siblings, circuit))
    }

    fn created_from_plan(
        created: &[crate::private_note_wallet::CreatedOpeningWire],
    ) -> Result<Vec<crate::private_note_prover::CreatedNoteOpening>, String> {
        created
            .iter()
            .map(|o| {
                Ok(crate::private_note_prover::CreatedNoteOpening {
                    asset_id: parse_hex32_field(&o.asset_id, "asset_id")?,
                    amount: o
                        .amount
                        .parse::<u64>()
                        .map_err(|e| format!("amount: {e}"))?,
                    owner_commitment: parse_hex32_field(&o.owner_commitment, "owner_commitment")?,
                    rho: parse_hex32_field(&o.rho, "rho")?,
                    rseed: parse_hex32_field(&o.rseed, "rseed")?,
                })
            })
            .collect()
    }

    fn encrypted_from_plan(
        outputs: &[crate::private_note_wallet::EncryptedOutputWire],
    ) -> Result<Vec<ace_runtime::types::private_note::PrivateOutput>, String> {
        use ace_runtime::types::private_note::{EncryptedNote, NoteCommitment, PrivateOutput};
        outputs.iter().map(|output| {
            Ok(PrivateOutput {
                commitment: NoteCommitment(parse_hex32_field(&output.commitment, "commitment")?),
                encrypted_notes: vec![EncryptedNote {
                    recipient_hint: parse_hex32_field(&output.recipient_hint, "recipient_hint")?,
                    envelope_version: output.envelope_version,
                    envelope: hex::decode(output.envelope.trim().trim_start_matches("0x"))
                        .map_err(|e| format!("envelope: {e}"))?,
                }],
            })
        }).collect()
    }

    fn spent_from_plan(
        spent: &crate::private_note_wallet::SpentOpeningWire,
        siblings: Vec<[u8; 32]>,
    ) -> Result<crate::private_note_prover::SpentNoteOpening, String> {
        Ok(crate::private_note_prover::SpentNoteOpening {
            period: spent.period,
            diversifier: parse_hex32_field(&spent.diversifier, "diversifier")?,
            asset_id: parse_hex32_field(&spent.asset_id, "asset_id")?,
            amount: spent
                .amount
                .parse::<u64>()
                .map_err(|e| format!("spent amount: {e}"))?,
            rho: parse_hex32_field(&spent.rho, "rho")?,
            rseed: parse_hex32_field(&spent.rseed, "rseed")?,
            position: spent.position,
            siblings,
        })
    }

    /// Prove a Transfer inside WASM. Returns `0x60 || bincode` hex. REV never leaves.
    #[wasm_bindgen]
    pub fn private_note_prove_transfer_wasm(
        mnemonic: &str,
        passphrase: &str,
        spent_notes_json: &str,
        recipient_grant: &str,
        send_amount: &str,
        merkle_siblings_json: &str,
    ) -> String {
        let amount: u64 = match send_amount.trim().parse() {
            Ok(v) => v,
            Err(_) => return "error:invalid transfer amount".into(),
        };
        let plan = match crate::private_note_wallet::plan_transfer(
            mnemonic,
            passphrase,
            spent_notes_json,
            recipient_grant,
            amount,
        ) {
            Ok(p) => p,
            Err(e) => return format!("error:{e}"),
        };
        match prove_planned_spend(
            mnemonic,
            passphrase,
            &plan.spent,
            &plan.created,
            &plan.encrypted_outputs,
            None,
            merkle_siblings_json,
        ) {
            Ok(hex) => hex,
            Err(e) => format!("error:{e}"),
        }
    }

    /// Prove an Unshield inside WASM. Returns `0x60 || bincode` hex. REV never leaves.
    #[wasm_bindgen]
    pub fn private_note_prove_unshield_wasm(
        mnemonic: &str,
        passphrase: &str,
        spent_notes_json: &str,
        to_idcom_hex: &str,
        public_amount: &str,
        merkle_siblings_json: &str,
    ) -> String {
        let amount: u64 = match public_amount.trim().parse() {
            Ok(v) => v,
            Err(_) => return "error:invalid unshield amount".into(),
        };
        let plan = match crate::private_note_wallet::plan_unshield(
            mnemonic,
            passphrase,
            spent_notes_json,
            to_idcom_hex,
            amount,
        ) {
            Ok(p) => p,
            Err(e) => return format!("error:{e}"),
        };
        let dest = match parse_hex32_field(&plan.to_idcom, "to_idcom") {
            Ok(d) => d,
            Err(e) => return format!("error:{e}"),
        };
        match prove_planned_spend(
            mnemonic,
            passphrase,
            &plan.spent,
            &plan.created,
            &plan.encrypted_outputs,
            Some((plan.public_amount, dest)),
            merkle_siblings_json,
        ) {
            Ok(hex) => hex,
            Err(e) => format!("error:{e}"),
        }
    }

    fn prove_planned_spend(
        mnemonic: &str,
        passphrase: &str,
        spent: &[crate::private_note_wallet::SpentOpeningWire],
        created: &[crate::private_note_wallet::CreatedOpeningWire],
        encrypted: &[crate::private_note_wallet::EncryptedOutputWire],
        unshield: Option<(u64, [u8; 32])>,
        merkle_siblings_json: &str,
    ) -> Result<String, String> {
        use zk_ace::stwo::private_note::SpendKind;
        let (siblings, circuit) = parse_proving_context(merkle_siblings_json)?;
        let spent_openings = spent
            .iter()
            .map(|s| spent_from_plan(s, siblings.clone()))
            .collect::<Result<Vec<_>, _>>()?;
        let created_openings = created_from_plan(created)?;
        let encrypted_outputs = encrypted_from_plan(encrypted)?;
        let (kind, public_amount, dest) = match unshield {
            Some((amt, dest)) => (SpendKind::Unshield, amt, dest),
            None => (SpendKind::Transfer, 0, [0u8; 32]),
        };
        let asset = spent_openings
            .first()
            .map(|s| s.asset_id)
            .ok_or_else(|| "spend needs a spent note".to_string())?;
        let bound = crate::private_note_prover::prove_from_openings(
            mnemonic,
            passphrase,
            kind,
            asset,
            &spent_openings,
            &created_openings,
            crate::private_note_wallet::PRIVATE_NOTE_FEE,
            public_amount,
            dest,
            ace_private_note::circuit_binds_output_delivery(&circuit)
                .then(|| ace_runtime::types::private_note::output_delivery_digest(&encrypted_outputs)),
            circuit,
        )
        .map_err(|e| e.to_string())?;
        let op = crate::private_note_prover::pack_private_note_op(
            &bound,
            asset,
            encrypted_outputs,
            unshield.map(|(_, d)| d),
        )
        .map_err(|e| e.to_string())?;
        let payload =
            crate::private_note_prover::encode_private_note_payload(&op).map_err(|e| e.to_string())?;
        Ok(hex::encode(payload))
    }
}
