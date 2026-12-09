use std::env;
use std::fs;
use std::process::ExitCode;

use ace_bitvm_exit::{
    open_reimbursement_claim, upstream_graph_commitment, BitcoinDepthEvidence, ClaimMode,
    ClaimRegistry, ClaimSecurityPolicy, GraphArtifact, GraphManifest, PegOutPublicInputs,
    SuccessorVaultAnnouncement, ToolchainLock, ValidatorSetEpoch,
};
use serde::de::DeserializeOwned;
use serde::Serialize;

fn read_json<T: DeserializeOwned>(path: &str) -> Result<T, String> {
    let bytes = fs::read(path).map_err(|e| format!("failed to read {path}: {e}"))?;
    serde_json::from_slice(&bytes).map_err(|e| format!("invalid JSON in {path}: {e}"))
}

/// Read a registry, treating a missing file as an empty one so the first claim
/// does not need a manual bootstrap step.
fn read_registry(path: &str) -> Result<ClaimRegistry, String> {
    match fs::read(path) {
        Ok(bytes) => {
            serde_json::from_slice(&bytes).map_err(|e| format!("invalid JSON in {path}: {e}"))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(ClaimRegistry::default()),
        Err(error) => Err(format!("failed to read {path}: {error}")),
    }
}

/// Write via a temporary file and rename so an interrupted operator run cannot
/// leave a truncated registry, which would silently drop replay protection.
fn write_json_atomically<T: Serialize>(path: &str, value: &T) -> Result<(), String> {
    let temporary = format!("{path}.tmp");
    fs::write(
        &temporary,
        serde_json::to_vec_pretty(value).map_err(|e| e.to_string())?,
    )
    .map_err(|e| format!("failed to write {temporary}: {e}"))?;
    fs::rename(&temporary, path).map_err(|e| format!("failed to replace {path}: {e}"))
}

fn parse_hash(value: &str) -> Result<[u8; 32], String> {
    hex::decode(value.strip_prefix("0x").unwrap_or(value))
        .map_err(|e| format!("invalid 32-byte hex value: {e}"))?
        .try_into()
        .map_err(|_| "expected a 32-byte hex value".to_string())
}

fn parse_mode(value: &str) -> Result<ClaimMode, String> {
    match value {
        "--developer-preview" => Ok(ClaimMode::DeveloperPreview),
        "--production" => Ok(ClaimMode::Production),
        other => Err(format!(
            "expected --developer-preview or --production, got {other}"
        )),
    }
}

/// Open a claim under an explicit validator-set epoch.
///
/// The epoch file is mandatory: an operator has to state which frozen
/// validator snapshot and vault version the claim belongs to, and the graph
/// has to agree, so a rotated set fails here instead of failing later as an
/// unexplained proof mismatch.
#[allow(clippy::too_many_arguments)]
fn claim_open(
    manifest_path: &str,
    inputs_path: &str,
    proof_hash: &str,
    bond: &str,
    height: &str,
    registry_path: &str,
    mode: &str,
    epoch_path: &str,
    depth_path: Option<&str>,
) -> Result<(), String> {
    let manifest: GraphManifest = read_json(manifest_path)?;
    let inputs: PegOutPublicInputs = read_json(inputs_path)?;
    let epoch: ValidatorSetEpoch = read_json(epoch_path)?;
    let proof_hash = parse_hash(proof_hash)?;
    let bond: u64 = bond
        .parse()
        .map_err(|e| format!("invalid operator bond: {e}"))?;
    let height: u32 = height
        .parse()
        .map_err(|e| format!("invalid Bitcoin height: {e}"))?;
    let mode = parse_mode(mode)?;
    let evidence = match depth_path {
        Some(path) => Some(read_json::<BitcoinDepthEvidence>(path)?),
        None => None,
    };
    let mut policy = match mode {
        ClaimMode::DeveloperPreview => ClaimSecurityPolicy::developer_preview(epoch),
        ClaimMode::Production => ClaimSecurityPolicy::production(epoch),
    };
    ace_bitvm_exit::apply_optional_depth_requirement(&mut policy);
    // Supplying evidence in developer preview is always allowed and always
    // verified; only the requirement differs between the two modes.
    policy.require_depth_evidence |= evidence.is_some();
    let mut registry = read_registry(registry_path)?;
    let id = open_reimbursement_claim(
        &mut registry,
        &ToolchainLock::pinned(),
        &policy,
        inputs,
        proof_hash,
        &manifest,
        bond,
        height,
        evidence.as_ref(),
    )
    .map_err(|e| e.to_string())?;
    write_json_atomically(registry_path, &registry)?;
    println!(
        "claim={} claims={} depth_evidence={}",
        hex::encode(id),
        registry.len(),
        evidence.is_some()
    );
    Ok(())
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().collect();
    match args.as_slice() {
        [_, command, path] if command == "public-inputs-id" => {
            let inputs: PegOutPublicInputs = read_json(path)?;
            println!("{}", hex::encode(inputs.commitment().map_err(|e| e.to_string())?));
            Ok(())
        }
        [_, command, manifest_path] if command == "graph-id" => {
            let manifest: GraphManifest = read_json(manifest_path)?;
            println!("{}", hex::encode(manifest.id().map_err(|e| e.to_string())?));
            Ok(())
        }
        [_, command, upstream_path] if command == "upstream-graph-commitment" => {
            let upstream = fs::read(upstream_path)
                .map_err(|e| format!("failed to read {upstream_path}: {e}"))?;
            println!("{}", hex::encode(upstream_graph_commitment(&upstream)));
            Ok(())
        }
        [_, command, manifest_path, artifact_path] if command == "validate-artifact" => {
            let manifest: GraphManifest = read_json(manifest_path)?;
            let artifact: GraphArtifact = read_json(artifact_path)?;
            let transactions = artifact.validate(&manifest).map_err(|e| e.to_string())?;
            println!(
                "graph={} transactions={} compiler_commit={}",
                hex::encode(artifact.graph_id),
                transactions.len(),
                hex::encode(artifact.compiler_commit)
            );
            Ok(())
        }
        [_, command, manifest_path, upstream_path, artifact_path]
            if command == "import-upstream-graph" =>
        {
            let manifest: GraphManifest = read_json(manifest_path)?;
            let upstream = fs::read(upstream_path)
                .map_err(|e| format!("failed to read {upstream_path}: {e}"))?;
            let artifact = GraphArtifact::from_upstream_peg_out_json(&manifest, &upstream)
                .map_err(|e| e.to_string())?;
            fs::write(
                artifact_path,
                serde_json::to_vec_pretty(&artifact).map_err(|e| e.to_string())?,
            )
            .map_err(|e| format!("failed to write {artifact_path}: {e}"))?;
            println!("graph={} artifact={artifact_path}", hex::encode(artifact.graph_id));
            Ok(())
        }
        [_, command] if command == "toolchain-lock" => {
            let lock = ToolchainLock::pinned();
            println!(
                "repository={} commit={} production_allowed={}",
                lock.repository,
                hex::encode(lock.commit),
                lock.production_allowed
            );
            Ok(())
        }
        [_, command, manifest_path, inputs_path, proof_hash, bond, height, registry_path, mode, epoch_path] |
        [_, command, manifest_path, inputs_path, proof_hash, bond, height, registry_path, mode, epoch_path, _]
            if command == "claim-open" =>
        {
            let depth_path = args.get(10).map(String::as_str);
            claim_open(
                manifest_path,
                inputs_path,
                proof_hash,
                bond,
                height,
                registry_path,
                mode,
                epoch_path,
                depth_path,
            )
        }
        [_, command, epoch_path, manifest_path] if command == "validator-epoch" => {
            let epoch: ValidatorSetEpoch = read_json(epoch_path)?;
            let manifest: GraphManifest = read_json(manifest_path)?;
            epoch.bind(&manifest).map_err(|e| e.to_string())?;
            println!(
                "epoch={} commitment={} vault_version={}",
                epoch.epoch,
                hex::encode(epoch.commitment),
                epoch.vault_version
            );
            Ok(())
        }
        [_, command, announcement_path] if command == "announce-successor" => {
            let announcement: SuccessorVaultAnnouncement = read_json(announcement_path)?;
            announcement.validate().map_err(|e| e.to_string())?;
            println!(
                "predecessor_epoch={} predecessor_vault={} successor_epoch={} successor_vault={} freeze_at_bitcoin_height={}",
                announcement.predecessor.epoch,
                announcement.predecessor.vault_version,
                announcement.successor.epoch,
                announcement.successor.vault_version,
                announcement.freeze_at_bitcoin_height
            );
            Ok(())
        }
        [_, command, announcement_path, manifest_path] if command == "announce-successor" => {
            let announcement: SuccessorVaultAnnouncement = read_json(announcement_path)?;
            let manifest: GraphManifest = read_json(manifest_path)?;
            announcement
                .bind_successor(&manifest)
                .map_err(|e| e.to_string())?;
            println!(
                "successor_graph={} successor_vault={} freeze_at_bitcoin_height={}",
                hex::encode(announcement.successor_graph_id),
                announcement.successor.vault_version,
                announcement.freeze_at_bitcoin_height
            );
            Ok(())
        }
        [_, command, inputs_path, evidence_path, min_confirmations]
            if command == "depth-evidence" =>
        {
            let inputs: PegOutPublicInputs = read_json(inputs_path)?;
            let evidence: BitcoinDepthEvidence = read_json(evidence_path)?;
            let min_confirmations: u32 = min_confirmations
                .parse()
                .map_err(|e| format!("invalid confirmation depth: {e}"))?;
            let summary = evidence
                .verify(&inputs, min_confirmations)
                .map_err(|e| e.to_string())?;
            println!(
                "payout_block={} tip={} tip_height={} confirmations={} span_chainwork={}",
                hex::encode(summary.payout_block_hash),
                hex::encode(summary.tip_hash),
                summary.tip_height,
                summary.confirmations,
                hex::encode(summary.span_chainwork)
            );
            Ok(())
        }
        [_, command, registry_path, claim_id] if command == "claim-show" => {
            let registry = read_registry(registry_path)?;
            let claim = registry
                .get(&parse_hash(claim_id)?)
                .ok_or_else(|| "no such claim in this registry".to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(claim).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        _ => Err(
            "usage: ace-bitvm-exit <public-inputs-id INPUT.json|graph-id MANIFEST.json|upstream-graph-commitment UPSTREAM_PEG_OUT.json|validate-artifact MANIFEST.json ARTIFACT.json|import-upstream-graph MANIFEST.json UPSTREAM_PEG_OUT.json ARTIFACT.json|toolchain-lock|validator-epoch EPOCH.json MANIFEST.json|announce-successor ANNOUNCEMENT.json [SUCCESSOR_MANIFEST.json]|depth-evidence INPUTS.json EVIDENCE.json MIN_CONFIRMATIONS|claim-open MANIFEST.json INPUTS.json PROOF_HASH BOND_SATS BITCOIN_HEIGHT REGISTRY.json (--developer-preview|--production) EPOCH.json [DEPTH_EVIDENCE.json]|claim-show REGISTRY.json CLAIM_ID>"
                .into(),
        ),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}
