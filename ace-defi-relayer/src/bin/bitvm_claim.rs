//! `ace-bitvm-claim`: operator/watcher CLI for BitVM2 reimbursement claims.
//!
//! Developer preview. Building a claim here does not move Bitcoin and does not
//! imply the release gates in `docs/btc-L2-bitvm2.md` have been met.
//!
//! ```console
//! # Operator: build a claim and record it in the local replay registry
//! ace-bitvm-claim build request.json graph-manifest.json proof.bin registry.json claim.json \
//! #   --developer-preview
//!
//! # Watcher: recompute a claim from the same ACE data and compare ids
//! ace-bitvm-claim verify request.json graph-manifest.json proof.bin claim.json
//! ```

use std::fs;
use std::process::ExitCode;

use ace_bitvm_exit::{ClaimMode, ClaimRegistry, GraphManifest, ReimbursementClaim};
use ace_defi_relayer::claim::{build_claim, register_claim, resolve_certificates, ClaimRequest};
use serde::de::DeserializeOwned;

fn read_json<T: DeserializeOwned>(path: &str) -> Result<T, String> {
    let bytes = fs::read(path).map_err(|e| format!("failed to read {path}: {e}"))?;
    serde_json::from_slice(&bytes).map_err(|e| format!("invalid JSON in {path}: {e}"))
}

/// Load an existing registry, or start an empty one on first use.
fn read_registry(path: &str) -> Result<ClaimRegistry, String> {
    match fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map_err(|e| format!("invalid claim registry in {path}: {e}")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(ClaimRegistry::default()),
        Err(error) => Err(format!("failed to read {path}: {error}")),
    }
}

/// The mode is explicit on the command line: an operator has to say which
/// deployment it believes it is claiming against, and production is refused
/// while the pinned BitVM toolchain is not cleared for it.
fn parse_mode(value: &str) -> Result<ClaimMode, String> {
    match value {
        "--developer-preview" => Ok(ClaimMode::DeveloperPreview),
        "--production" => Ok(ClaimMode::Production),
        other => Err(format!(
            "expected --developer-preview or --production, got {other}"
        )),
    }
}

fn write_json<T: serde::Serialize>(path: &str, value: &T) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(value).map_err(|e| e.to_string())?;
    fs::write(path, bytes).map_err(|e| format!("failed to write {path}: {e}"))
}

async fn assemble(
    request_path: &str,
    manifest_path: &str,
    proof_path: &str,
) -> Result<ReimbursementClaim, String> {
    let request: ClaimRequest = read_json(request_path)?;
    let manifest: GraphManifest = read_json(manifest_path)?;
    let proof = fs::read(proof_path).map_err(|e| format!("failed to read {proof_path}: {e}"))?;
    let (hard, payout) = resolve_certificates(&request)
        .await
        .map_err(|e| e.to_string())?;
    let (_, claim) =
        build_claim(&request, &hard, &payout, &manifest, &proof).map_err(|e| e.to_string())?;
    Ok(claim)
}

async fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().collect();
    match args.as_slice() {
        [_, command, request_path, manifest_path, proof_path, registry_path, claim_path, mode]
            if command == "build" =>
        {
            let mode = parse_mode(mode)?;
            let claim = assemble(request_path, manifest_path, proof_path).await?;
            let id = claim.id().map_err(|e| e.to_string())?;
            let mut registry = read_registry(registry_path)?;
            register_claim(&mut registry, claim.clone(), mode).map_err(|e| e.to_string())?;
            write_json(registry_path, &registry)?;
            write_json(claim_path, &claim)?;
            println!(
                "claim={} withdrawal={} payout_txid={} status={:?}",
                hex::encode(id),
                claim.public_inputs.withdrawal_id,
                hex::encode(claim.public_inputs.operator_payout_txid),
                claim.status
            );
            Ok(())
        }
        [_, command, request_path, manifest_path, proof_path, claim_path]
            if command == "verify" =>
        {
            let recomputed = assemble(request_path, manifest_path, proof_path).await?;
            let claimed: ReimbursementClaim = read_json(claim_path)?;
            let expected = recomputed.id().map_err(|e| e.to_string())?;
            let actual = claimed.id().map_err(|e| e.to_string())?;
            if expected != actual
                || recomputed.public_inputs_hash != claimed.public_inputs_hash
                || recomputed.proof_hash != claimed.proof_hash
                || recomputed.graph_id != claimed.graph_id
            {
                return Err(format!(
                    "claim does not reproduce from the supplied ACE data: expected {} got {}",
                    hex::encode(expected),
                    hex::encode(actual)
                ));
            }
            println!("claim={} reproduced", hex::encode(actual));
            Ok(())
        }
        _ => Err("usage: ace-bitvm-claim <build REQUEST.json MANIFEST.json PROOF.bin REGISTRY.json CLAIM.json (--developer-preview|--production)|verify REQUEST.json MANIFEST.json PROOF.bin CLAIM.json>".into()),
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}
