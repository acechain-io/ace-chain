//! Phase B proof-verified egress builder (IBC-lite+).
//!
//! Phase A (`egress::omni_gateway_release_calldata`) releases funds on a
//! signature-only gateway: the committee signs `(chain, gateway, withdrawal,
//! token, recipient, amount)` and the contract trusts that signature set. There
//! is no statement about ACE state, so a malicious quorum can mint a release
//! that no ACE withdrawal ever authorized.
//!
//! Phase B, implemented here, binds the release to an attested ACE finality
//! statement and requires Merkle inclusion of the withdrawal leaf under the
//! attested `withdrawalsRoot`, exactly as
//! `ace-defi-contracts/ethereum/contracts/ProofVerifiedRelease.sol` checks it.
//! That root is ACE consensus state (`ace_defi::phase_b_accumulator`), so the
//! statement is about the chain, not about the operator's own bookkeeping.
//!
//! The certificate mirrors the shape ACE already uses for BitVM exit finality:
//! validators are named by their ACE id and weighted by their ACE stake, and
//! every attestation signs a message that names its voter.
//!
//! Honest scope:
//!
//! - the contract verifies **attesting keys**, not ACE consensus keys. ACE
//!   signs with Ed25519/ML-DSA; EVM verification uses secp256k1 `ecrecover`,
//!   so each validator registers a separate attesting key. This is a committee
//!   bridge carrying ACE's quorum shape, not an ACE light client;
//! - validators gossip independent secp256k1 attestations after Hard finality;
//!   ACE nodes aggregate to >2/3 stake and expose
//!   `ace_getPhaseBFinalityCertificate`. This relayer prefers that certificate
//!   and falls back to locally held attesting keys when it is not yet available.
//!
//! Every builder is fail-closed: it re-derives the digest, recovers each
//! signer, and recomputes the Merkle root locally, and refuses to produce
//! calldata the contract would reject.

use crate::error::{RelayerError, Result};
use ace_defi::phase_b_egress::{
    is_evm_l2_destination, is_l2_vault_destination, is_tron_l2_destination,
    phase_b_attestation_digest, phase_b_merkle_root, phase_b_withdrawal_leaf,
};
use ace_runtime::types::finality::{PhaseBFinalityCertificate, PhaseBSigScheme};
use k256::ecdsa::{RecoveryId, Signature, SigningKey as EvmSigningKey, VerifyingKey};
use tiny_keccak::{Hasher, Keccak};

/// Solidity `release(...)` signature; the selector must match the deployed ABI.
///
/// The leading tuples are the contract's `Release` and `Certificate` structs.
/// Every member is static, so both encode inline and the calldata layout is the
/// same as passing those fields flat.
const RELEASE_SIGNATURE: &[u8] =
    b"release((bytes32,address,address,uint256),(uint64,uint64,bytes32,bytes32,bytes32,uint64),bytes,bytes32[],uint256)";

/// Bytes per attestation: 32-byte ACE voter id + 65-byte signature.
pub const ATTESTATION_SIZE: usize = 97;

/// One member of the attesting committee, in ACE's own terms.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhaseBValidator {
    /// ACE validator id (`id_com`), the identity ACE consensus uses.
    pub ace_id: [u8; 32],
    /// secp256k1 attesting address registered for this validator on the
    /// destination contract.
    pub attestor: [u8; 20],
    /// ACE stake, which weights the quorum.
    pub stake: u128,
}

/// The attesting committee configured for one destination chain and epoch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhaseBCommittee {
    /// Committee epoch, bound into the signed statement.
    pub epoch: u64,
    pub validators: Vec<PhaseBValidator>,
    /// Quorum in basis points, e.g. 6667 for ACE's strict "more than 2/3".
    pub quorum_threshold_bps: u32,
}

impl PhaseBCommittee {
    pub fn new(
        epoch: u64,
        validators: Vec<PhaseBValidator>,
        quorum_threshold_bps: u32,
    ) -> Result<Self> {
        if validators.is_empty() {
            return Err(RelayerError::ConfigError(
                "Phase B committee must have at least one validator".into(),
            ));
        }
        if quorum_threshold_bps == 0 || quorum_threshold_bps >= 10_000 {
            return Err(RelayerError::ConfigError(
                "Phase B quorum threshold must be within (0, 10000) bps".into(),
            ));
        }
        for validator in &validators {
            if validator.ace_id == [0; 32] || validator.attestor == [0; 20] || validator.stake == 0
            {
                return Err(RelayerError::ConfigError(
                    "Phase B validator needs a non-zero ACE id, attestor and stake".into(),
                ));
            }
        }
        let mut ids: Vec<[u8; 32]> = validators.iter().map(|v| v.ace_id).collect();
        ids.sort_unstable();
        ids.dedup();
        if ids.len() != validators.len() {
            return Err(RelayerError::ConfigError(
                "Phase B committee has a duplicate ACE validator id".into(),
            ));
        }
        Ok(Self {
            epoch,
            validators,
            quorum_threshold_bps,
        })
    }

    /// Load the committee for one chain from the environment.
    ///
    /// Absent configuration is an error, never an empty committee: Phase B must
    /// not silently degrade into "no attestation required".
    ///
    /// Format is one `aceId:attestorAddress:stake` triple per validator, comma
    /// separated, matching the `Validator` struct the contract is deployed with.
    pub fn from_env(chain_name: &str) -> Result<Self> {
        let suffix = crate::registry::env_key(&chain_name);
        let raw = std::env::var(format!("ACE_DEFI_PHASE_B_VALIDATORS_{suffix}"))
            .or_else(|_| std::env::var("ACE_DEFI_PHASE_B_VALIDATORS"))
            .map_err(|_| {
                RelayerError::ConfigError(format!(
                    "missing ACE_DEFI_PHASE_B_VALIDATORS_{suffix} or ACE_DEFI_PHASE_B_VALIDATORS"
                ))
            })?;
        let validators = raw
            .split(',')
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(parse_validator)
            .collect::<Result<Vec<_>>>()?;
        let quorum_threshold_bps = env_u64(
            &format!("ACE_DEFI_PHASE_B_QUORUM_BPS_{suffix}"),
            "ACE_DEFI_PHASE_B_QUORUM_BPS",
        )?
        .unwrap_or(6_667) as u32;
        let epoch = env_u64(
            &format!("ACE_DEFI_PHASE_B_EPOCH_{suffix}"),
            "ACE_DEFI_PHASE_B_EPOCH",
        )?
        .unwrap_or(0);
        Self::new(epoch, validators, quorum_threshold_bps)
    }

    pub fn total_stake(&self) -> u128 {
        self.validators.iter().map(|v| v.stake).sum()
    }

    /// The contract's own threshold test, so the relayer fails before gas.
    pub fn meets_quorum(&self, signed_stake: u128) -> bool {
        signed_stake * 10_000 > self.total_stake() * u128::from(self.quorum_threshold_bps)
    }

    fn get(&self, ace_id: &[u8; 32]) -> Option<&PhaseBValidator> {
        self.validators.iter().find(|v| &v.ace_id == ace_id)
    }
}

fn env_u64(specific: &str, fallback: &str) -> Result<Option<u64>> {
    std::env::var(specific)
        .or_else(|_| std::env::var(fallback))
        .ok()
        .map(|value| {
            value
                .trim()
                .parse::<u64>()
                .map_err(|e| RelayerError::ConfigError(format!("invalid {specific}: {e}")))
        })
        .transpose()
}

fn parse_validator(entry: &str) -> Result<PhaseBValidator> {
    let parts: Vec<&str> = entry.split(':').map(str::trim).collect();
    if parts.len() != 3 {
        return Err(RelayerError::ConfigError(format!(
            "Phase B validator must be aceId:attestor:stake, got {entry:?}"
        )));
    }
    Ok(PhaseBValidator {
        ace_id: parse_bytes32(parts[0])?,
        attestor: crate::egress::parse_evm_address(parts[1])?,
        stake: parts[2]
            .parse::<u128>()
            .map_err(|e| RelayerError::ConfigError(format!("invalid Phase B stake: {e}")))?,
    })
}

/// The binding this relayer's own vault checks: the genesis its vault contract reports and its vault id, with the block time
/// taken from the certificate.
pub fn own_certificate_binding(
    cert: &PhaseBFinalityCertificate,
    ace_genesis_hash: &[u8; 32],
    vault_id: &[u8; 32],
) -> ace_defi::PhaseBVaultBinding {
    ace_defi::PhaseBVaultBinding {
        ace_genesis_hash: *ace_genesis_hash,
        vault_id: *vault_id,
        ace_timestamp_ms: cert.ace_timestamp_ms,
    }
}

pub(crate) fn parse_bytes32(value: &str) -> Result<[u8; 32]> {
    let bytes = hex::decode(value.strip_prefix("0x").unwrap_or(value))
        .map_err(|e| RelayerError::ConfigError(format!("invalid 32-byte hex value: {e}")))?;
    bytes.try_into().map_err(|bytes: Vec<u8>| {
        RelayerError::ConfigError(format!("value must be 32 bytes, got {}", bytes.len()))
    })
}

/// One attestation: an ACE voter and its signature over that voter's digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhaseBAttestation {
    pub voter: [u8; 32],
    pub signature: [u8; 65],
}

/// One proof-verified release, in the exact shape the contract consumes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhaseBRelease {
    pub ace_chain_id: u64,
    /// `keccak256(DESTINATION_TAG || chainName)`, as the contract stores it.
    pub destination_domain: [u8; 32],
    /// Committee epoch this statement is attested under.
    pub epoch: u64,
    pub withdrawal_id: [u8; 32],
    pub token: [u8; 20],
    pub recipient: [u8; 20],
    pub amount: u128,
    pub ace_height: u64,
    pub ace_block_hash: [u8; 32],
    pub ace_state_root: [u8; 32],
    pub withdrawals_root: [u8; 32],
    /// L2 vault deposits root (Tron/Ethereum). Zero on legacy V2 / BSC statements.
    pub deposits_root: [u8; 32],
    /// ACE genesis, destination vault and block time the statement binds.
    pub binding: ace_defi::PhaseBVaultBinding,
    /// Merkle siblings from the leaf to the root.
    pub proof: Vec<[u8; 32]>,
    /// Bit path: bit `i` is 0 when the sibling at level `i` is on the right.
    pub proof_index: u64,
}

impl PhaseBRelease {
    /// The attested header statement, identical to Solidity `headerDigest`.
    pub fn header_digest(&self) -> [u8; 32] {
        ace_defi::phase_b_header_digest_for_destination_with(
            &crate::registry::dynamic_destinations(),
            self.ace_chain_id,
            &self.destination_domain,
            self.epoch,
            self.ace_height,
            &self.ace_block_hash,
            &self.ace_state_root,
            &self.withdrawals_root,
            &self.deposits_root,
            &self.binding,
        )
    }

    /// The bytes one voter signs, identical to Solidity `attestationDigest`.
    pub fn attestation_digest(&self, voter: &[u8; 32]) -> [u8; 32] {
        phase_b_attestation_digest(&self.header_digest(), voter)
    }

    /// The withdrawal leaf, identical to Solidity `withdrawalLeaf`.
    pub fn leaf(&self) -> [u8; 32] {
        phase_b_withdrawal_leaf(
            &self.withdrawal_id,
            &self.token,
            &self.recipient,
            self.amount,
        )
    }

    /// Reject anything the contract would reject, before spending gas on it.
    pub fn validate(&self) -> Result<()> {
        if self.amount == 0 {
            return Err(RelayerError::WithdrawalError(
                "Phase B release amount must be non-zero".into(),
            ));
        }
        if self.ace_block_hash == [0; 32]
            || self.ace_state_root == [0; 32]
            || self.withdrawals_root == [0; 32]
            || self.withdrawal_id == [0; 32]
            || self.destination_domain == [0; 32]
        {
            return Err(RelayerError::WithdrawalError(
                "Phase B release is missing a committed ACE statement field".into(),
            ));
        }
        if self.recipient == [0; 20] {
            return Err(RelayerError::WithdrawalError(
                "Phase B release has a zero recipient address".into(),
            ));
        }
        if self.token == [0; 20]
            && !is_l2_vault_destination(&self.destination_domain)
            && !crate::registry::is_registered_evm_domain(&self.destination_domain)
        {
            return Err(RelayerError::WithdrawalError(
                "Phase B release has a zero token address".into(),
            ));
        }
        // AceTronVault always binds depositsRoot. AceEvmVault does too for native
        // ETH. ERC-20 ProofVerifiedRelease keeps deposits_root=0; AceEvmVault ERC-20
        // is enforced later in eth_vault_release_calldata (avoids env races in tests).
        if is_tron_l2_destination(&self.destination_domain) && self.deposits_root == [0; 32] {
            return Err(RelayerError::WithdrawalError(
                "Tron L2 release is missing the committed deposits root".into(),
            ));
        }
        if (is_evm_l2_destination(&self.destination_domain)
            || crate::registry::is_registered_evm_domain(&self.destination_domain))
            && self.token == [0; 20]
            && self.deposits_root == [0; 32]
        {
            return Err(RelayerError::WithdrawalError(
                "EVM L2 native release is missing the committed deposits root".into(),
            ));
        }
        if self.proof.len() > 64 || self.proof_index >> self.proof.len() != 0 {
            return Err(RelayerError::WithdrawalError(
                "Phase B Merkle proof index does not fit the supplied proof depth".into(),
            ));
        }
        if phase_b_merkle_root(self.leaf(), &self.proof, self.proof_index) != self.withdrawals_root
        {
            return Err(RelayerError::WithdrawalError(
                "Phase B withdrawal leaf is not included under the attested withdrawals root"
                    .into(),
            ));
        }
        Ok(())
    }
}

fn keccak(chunks: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Keccak::v256();
    for chunk in chunks {
        hasher.update(chunk);
    }
    let mut out = [0u8; 32];
    hasher.finalize(&mut out);
    out
}

/// `ECDSA.toEthSignedMessageHash(digest)` as the contract applies it.
pub fn eth_signed_message_hash(digest: &[u8; 32]) -> [u8; 32] {
    keccak(&[b"\x19Ethereum Signed Message:\n32", digest])
}

fn evm_address_from_verifying_key(verifying_key: &VerifyingKey) -> [u8; 20] {
    let encoded = verifying_key.to_encoded_point(false);
    let hash = keccak(&[&encoded.as_bytes()[1..]]);
    let mut address = [0u8; 20];
    address.copy_from_slice(&hash[12..]);
    address
}

/// Recover the attesting address from a 65-byte `r || s || v` signature.
pub fn recover_attestor(digest: &[u8; 32], signature: &[u8; 65]) -> Result<[u8; 20]> {
    let parsed = Signature::from_slice(&signature[..64])
        .map_err(|e| RelayerError::WithdrawalError(format!("invalid Phase B signature: {e}")))?;
    let recovery = signature[64]
        .checked_sub(27)
        .and_then(RecoveryId::from_byte)
        .ok_or_else(|| {
            RelayerError::WithdrawalError("Phase B signature has an invalid v byte".into())
        })?;
    let verifying_key =
        VerifyingKey::recover_from_prehash(&eth_signed_message_hash(digest), &parsed, recovery)
            .map_err(|e| {
                RelayerError::WithdrawalError(format!("Phase B signature does not recover: {e}"))
            })?;
    Ok(evm_address_from_verifying_key(&verifying_key))
}

/// Convert a gossip-aggregated ACE certificate into relayer attestations, verified against this relayer's
/// own genesis and vault id, so a certificate signed for another vault or genesis never reaches quorum.
pub fn attestations_from_certificate(
    cert: &PhaseBFinalityCertificate,
    committee: &PhaseBCommittee,
    ace_genesis_hash: &[u8; 32],
    vault_id: &[u8; 32],
) -> Result<Vec<PhaseBAttestation>> {
    if cert.scheme != PhaseBSigScheme::Secp256k1 {
        return Err(RelayerError::WithdrawalError(
            "Phase B certificate is not secp256k1-scheme".into(),
        ));
    }
    if cert.epoch != committee.epoch {
        return Err(RelayerError::WithdrawalError(format!(
            "Phase B certificate epoch {} does not match committee epoch {}",
            cert.epoch, committee.epoch
        )));
    }
    let mut attestations = Vec::with_capacity(cert.attestations.len());
    for attestation in &cert.attestations {
        let bytes: [u8; 65] = attestation.signature.as_slice().try_into().map_err(|_| {
            RelayerError::WithdrawalError(
                "Phase B certificate attestation signature must be 65 bytes".into(),
            )
        })?;
        attestations.push(PhaseBAttestation {
            voter: attestation.voter,
            signature: bytes,
        });
    }
    attestations.sort_by_key(|attestation| attestation.voter);
    let release = PhaseBRelease {
        ace_chain_id: cert.ace_chain_id,
        destination_domain: cert.destination_domain,
        epoch: cert.epoch,
        withdrawal_id: [0; 32],
        token: [0; 20],
        recipient: [0; 20],
        amount: 1,
        ace_height: cert.height,
        ace_block_hash: cert.block_hash,
        ace_state_root: cert.state_root,
        withdrawals_root: cert.withdrawals_root,
        deposits_root: cert.deposits_root,
        binding: own_certificate_binding(cert, ace_genesis_hash, vault_id),
        proof: Vec::new(),
        proof_index: 0,
    };
    let header = release.header_digest();
    let mut signed_stake = 0u128;
    for attestation in &attestations {
        let validator = committee.get(&attestation.voter).ok_or_else(|| {
            RelayerError::WithdrawalError(format!(
                "Phase B certificate attestation from non-committee voter 0x{}",
                hex::encode(attestation.voter)
            ))
        })?;
        let digest = phase_b_attestation_digest(&header, &attestation.voter);
        let signer = recover_attestor(&digest, &attestation.signature)?;
        if signer != validator.attestor {
            return Err(RelayerError::WithdrawalError(
                "Phase B certificate attestation does not recover to its registered attestor"
                    .into(),
            ));
        }
        signed_stake += validator.stake;
    }
    if !committee.meets_quorum(signed_stake) {
        return Err(RelayerError::WithdrawalError(
            "Phase B certificate does not meet the configured quorum".into(),
        ));
    }
    Ok(attestations)
}

/// Sign one validator's attestation over the statement.
pub fn sign_attestation(
    signing_key: &EvmSigningKey,
    voter: &[u8; 32],
    release: &PhaseBRelease,
) -> Result<PhaseBAttestation> {
    let digest = eth_signed_message_hash(&release.attestation_digest(voter));
    let (signature, recovery_id) = signing_key
        .sign_prehash_recoverable(&digest)
        .map_err(|e| RelayerError::WithdrawalError(format!("Phase B signing failed: {e}")))?;
    let mut out = [0u8; 65];
    out[..64].copy_from_slice(&signature.to_bytes());
    out[64] = recovery_id.to_byte() + 27;
    Ok(PhaseBAttestation {
        voter: *voter,
        signature: out,
    })
}

/// One locally held attesting key, bound to the ACE validator it speaks for.
#[derive(Debug, Clone)]
pub struct PhaseBAttestingKey {
    pub ace_id: [u8; 32],
    pub signing_key: EvmSigningKey,
}

/// Attest with every locally held key, in the voter-ascending order the
/// contract requires.
pub fn sign_release_with_keys(
    keys: &[PhaseBAttestingKey],
    release: &PhaseBRelease,
) -> Result<Vec<PhaseBAttestation>> {
    let mut attestations = Vec::with_capacity(keys.len());
    for key in keys {
        attestations.push(sign_attestation(&key.signing_key, &key.ace_id, release)?);
    }
    attestations.sort_by_key(|attestation| attestation.voter);
    Ok(attestations)
}

/// Build `release(...)` calldata for `ProofVerifiedRelease`.
///
/// Fail-closed: the leaf must reproduce the attested root, the epoch must match
/// the committee, every attestation must recover to the attesting address the
/// contract has registered for that voter, voters must be strictly ascending
/// (the contract's duplicate guard), and the stake-weighted quorum must already
/// be met locally.
pub fn release_calldata(
    release: &PhaseBRelease,
    committee: &PhaseBCommittee,
    attestations: &[PhaseBAttestation],
) -> Result<Vec<u8>> {
    release.validate()?;
    if release.epoch != committee.epoch {
        return Err(RelayerError::WithdrawalError(format!(
            "Phase B release is for epoch {}, committee is epoch {}",
            release.epoch, committee.epoch
        )));
    }

    let header = release.header_digest();
    let mut previous = [0u8; 32];
    let mut signed_stake = 0u128;
    for attestation in attestations {
        if attestation.voter <= previous {
            return Err(RelayerError::WithdrawalError(
                "Phase B attestations must be sorted by ACE voter id, without duplicates".into(),
            ));
        }
        previous = attestation.voter;

        let validator = committee.get(&attestation.voter).ok_or_else(|| {
            RelayerError::WithdrawalError(format!(
                "Phase B attestation from non-committee voter 0x{}",
                hex::encode(attestation.voter)
            ))
        })?;
        let digest = phase_b_attestation_digest(&header, &attestation.voter);
        let signer = recover_attestor(&digest, &attestation.signature)?;
        if signer != validator.attestor {
            return Err(RelayerError::WithdrawalError(format!(
                "Phase B attestation for voter 0x{} recovers to 0x{}, not its registered attestor",
                hex::encode(attestation.voter),
                hex::encode(signer)
            )));
        }
        signed_stake += validator.stake;
    }
    if !committee.meets_quorum(signed_stake) {
        return Err(RelayerError::WithdrawalError(format!(
            "Phase B quorum not met: {signed_stake} of {} stake attested, {} bps required",
            committee.total_stake(),
            committee.quorum_threshold_bps
        )));
    }

    let selector = keccak(&[RELEASE_SIGNATURE]);
    let head_words = 13usize;
    let attestation_bytes = attestations.len() * ATTESTATION_SIZE;
    let attestation_padded = attestation_bytes.div_ceil(32) * 32;
    let attestations_offset = (head_words * 32) as u64;
    let proof_offset = attestations_offset + 32 + attestation_padded as u64;

    let mut data = Vec::with_capacity(4 + head_words * 32 + 64 + attestation_padded);
    data.extend_from_slice(&selector[..4]);
    data.extend_from_slice(&release.withdrawal_id);
    data.extend_from_slice(&address_word(&release.token));
    data.extend_from_slice(&address_word(&release.recipient));
    data.extend_from_slice(&u256_word(release.amount));
    data.extend_from_slice(&u256_word(u128::from(release.epoch)));
    data.extend_from_slice(&u256_word(u128::from(release.ace_height)));
    data.extend_from_slice(&release.ace_block_hash);
    data.extend_from_slice(&release.ace_state_root);
    data.extend_from_slice(&release.withdrawals_root);
    data.extend_from_slice(&u256_word(u128::from(release.binding.ace_timestamp_ms)));
    data.extend_from_slice(&u256_word(u128::from(attestations_offset)));
    data.extend_from_slice(&u256_word(u128::from(proof_offset)));
    data.extend_from_slice(&u256_word(u128::from(release.proof_index)));

    data.extend_from_slice(&u256_word(attestation_bytes as u128));
    for attestation in attestations {
        data.extend_from_slice(&attestation.voter);
        data.extend_from_slice(&attestation.signature);
    }
    data.resize(4 + head_words * 32 + 32 + attestation_padded, 0);

    data.extend_from_slice(&u256_word(release.proof.len() as u128));
    for sibling in &release.proof {
        data.extend_from_slice(sibling);
    }
    Ok(data)
}

/// The `vaultId` an EVM or Tron vault computes for itself: `block.chainid` and its own address.
pub fn evm_vault_id(chain_id: u64, vault: &[u8; 20]) -> [u8; 32] {
    ace_defi::phase_b_vault_id(&u256_word(u128::from(chain_id)), &address_word(vault))
}

fn u256_word(value: u128) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[16..].copy_from_slice(&value.to_be_bytes());
    word
}

fn address_word(address: &[u8; 20]) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[12..].copy_from_slice(address);
    word
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::egress::evm_address_from_signing_key;
    use ace_defi::phase_b_egress::phase_b_destination_domain;

    fn key(byte: u8) -> EvmSigningKey {
        EvmSigningKey::from_bytes((&[byte; 32]).into()).unwrap()
    }

    fn attesting_key(byte: u8) -> PhaseBAttestingKey {
        PhaseBAttestingKey {
            ace_id: [byte; 32],
            signing_key: key(byte),
        }
    }

    fn validator(key: &PhaseBAttestingKey, stake: u128) -> PhaseBValidator {
        PhaseBValidator {
            ace_id: key.ace_id,
            attestor: evm_address_from_signing_key(&key.signing_key),
            stake,
        }
    }

    fn release(sibling: [u8; 32]) -> PhaseBRelease {
        let mut release = PhaseBRelease {
            ace_chain_id: 7,
            destination_domain: phase_b_destination_domain("ethereum"),
            epoch: 3,
            withdrawal_id: [0x11; 32],
            token: [0x22; 20],
            recipient: [0x33; 20],
            amount: 1_000,
            ace_height: 42,
            ace_block_hash: [0x44; 32],
            ace_state_root: [0x55; 32],
            withdrawals_root: [0; 32],
            deposits_root: [0; 32],
            binding: Default::default(),
            proof: vec![sibling],
            proof_index: 0,
        };
        release.withdrawals_root = phase_b_merkle_root(release.leaf(), &release.proof, 0);
        release
    }

    #[test]
    fn tron_native_release_allows_zero_token_and_requires_deposits_root() {
        use ace_defi::phase_b_egress::phase_b_destination_domain;
        let mut item = PhaseBRelease {
            ace_chain_id: 7,
            destination_domain: phase_b_destination_domain("tron"),
            epoch: 3,
            withdrawal_id: [0x11; 32],
            token: [0; 20],
            recipient: [0x33; 20],
            amount: 1_000,
            ace_height: 42,
            ace_block_hash: [0x44; 32],
            ace_state_root: [0x55; 32],
            withdrawals_root: [0; 32],
            deposits_root: [0; 32],
            binding: Default::default(),
            proof: vec![[0x66; 32]],
            proof_index: 0,
        };
        item.withdrawals_root = phase_b_merkle_root(item.leaf(), &item.proof, 0);
        assert!(item.validate().is_err());
        item.deposits_root = ace_defi::phase_b_empty_root();
        item.validate()
            .expect("native TRX is address(0) on Tron L2");
    }

    #[test]
    fn eth_native_release_allows_zero_token_and_requires_deposits_root() {
        use ace_defi::phase_b_egress::phase_b_destination_domain;
        let mut item = PhaseBRelease {
            ace_chain_id: 7,
            destination_domain: phase_b_destination_domain("ethereum"),
            epoch: 3,
            withdrawal_id: [0x11; 32],
            token: [0; 20],
            recipient: [0x33; 20],
            amount: 1_000,
            ace_height: 42,
            ace_block_hash: [0x44; 32],
            ace_state_root: [0x55; 32],
            withdrawals_root: [0; 32],
            deposits_root: [0; 32],
            binding: Default::default(),
            proof: vec![[0x66; 32]],
            proof_index: 0,
        };
        item.withdrawals_root = phase_b_merkle_root(item.leaf(), &item.proof, 0);
        assert!(item.validate().is_err());
        item.deposits_root = ace_defi::phase_b_empty_root();
        item.validate()
            .expect("native ETH is address(0) on Ethereum L2 vault");
    }

    #[test]
    fn quorum_is_stake_weighted_like_ace_consensus() {
        let keys: Vec<PhaseBAttestingKey> = (1u8..=4).map(attesting_key).collect();
        let committee = PhaseBCommittee::new(
            3,
            keys.iter().map(|key| validator(key, 10)).collect(),
            6_667,
        )
        .unwrap();

        assert_eq!(committee.total_stake(), 40);
        assert!(!committee.meets_quorum(20));
        assert!(committee.meets_quorum(30));

        // One validator holding most of the stake carries quorum alone, which
        // signature counting would have missed.
        let mut skewed = committee.clone();
        skewed.validators[0].stake = 100;
        assert!(skewed.meets_quorum(100));
        assert!(!skewed.meets_quorum(30));
    }

    #[test]
    fn committee_rejects_malformed_membership() {
        let key = attesting_key(1);
        assert!(PhaseBCommittee::new(0, Vec::new(), 6_667).is_err());
        assert!(PhaseBCommittee::new(0, vec![validator(&key, 0)], 6_667).is_err());
        assert!(PhaseBCommittee::new(0, vec![validator(&key, 1)], 0).is_err());
        assert!(
            PhaseBCommittee::new(0, vec![validator(&key, 1), validator(&key, 1)], 6_667).is_err()
        );
    }

    #[test]
    fn committee_rejects_a_threshold_no_vote_can_exceed() {
        let key = attesting_key(1);
        // The certificate must carry strictly more than the threshold, so 10000 bps is unreachable.
        assert!(PhaseBCommittee::new(0, vec![validator(&key, 1)], 10_000).is_err());
        let committee = PhaseBCommittee::new(0, vec![validator(&key, 1)], 9_999).unwrap();
        assert!(committee.meets_quorum(committee.total_stake()));
    }

    #[test]
    fn inclusion_is_required_before_any_calldata_is_produced() {
        let mut item = release([0x66; 32]);
        let keys = vec![attesting_key(9)];
        let committee = PhaseBCommittee::new(3, vec![validator(&keys[0], 10)], 6_667).unwrap();
        let attestations = sign_release_with_keys(&keys, &item).unwrap();
        assert!(release_calldata(&item, &committee, &attestations).is_ok());

        // Re-pointing the leaf without re-attesting the root must fail closed.
        item.amount += 1;
        assert!(item.validate().is_err());
        let attestations = sign_release_with_keys(&keys, &item).unwrap();
        assert!(release_calldata(&item, &committee, &attestations).is_err());
    }

    #[test]
    fn an_attestation_cannot_be_replayed_under_another_voter() {
        let item = release([0x66; 32]);
        let honest = attesting_key(1);
        let other = attesting_key(2);
        // 4000 bps so a single validator's stake clears quorum here; the point
        // of this test is signature attribution, not the threshold.
        let committee = PhaseBCommittee::new(
            3,
            vec![validator(&honest, 10), validator(&other, 10)],
            4_000,
        )
        .unwrap();

        let attestation = sign_attestation(&honest.signing_key, &honest.ace_id, &item).unwrap();
        assert!(release_calldata(&item, &committee, &[attestation.clone()]).is_ok());

        // The same bytes relabelled as the other validator's vote: the digest
        // names the voter, so it no longer recovers to that validator.
        let stolen = PhaseBAttestation {
            voter: other.ace_id,
            signature: attestation.signature,
        };
        assert!(release_calldata(&item, &committee, &[stolen]).is_err());
    }

    #[test]
    fn attestations_must_come_from_the_committee_and_meet_quorum() {
        let item = release([0x66; 32]);
        let members: Vec<PhaseBAttestingKey> = (1u8..=4).map(attesting_key).collect();
        let outsider = attesting_key(5);
        let committee = PhaseBCommittee::new(
            3,
            members.iter().map(|key| validator(key, 10)).collect(),
            6_667,
        )
        .unwrap();

        let quorum = sign_release_with_keys(&members[..3], &item).unwrap();
        assert!(release_calldata(&item, &committee, &quorum).is_ok());

        let short = sign_release_with_keys(&members[..2], &item).unwrap();
        assert!(release_calldata(&item, &committee, &short).is_err());

        let with_outsider =
            sign_release_with_keys(&[members[0].clone(), outsider.clone()], &item).unwrap();
        assert!(release_calldata(&item, &committee, &with_outsider).is_err());

        // Duplicate voters cannot pad a quorum.
        let duplicated = vec![quorum[0].clone(), quorum[0].clone()];
        assert!(release_calldata(&item, &committee, &duplicated).is_err());

        // Descending order is what the contract's `DuplicateSigner` guard rejects.
        let mut reversed = quorum.clone();
        reversed.reverse();
        assert!(release_calldata(&item, &committee, &reversed).is_err());
    }

    #[test]
    fn an_attestation_from_a_rotated_out_epoch_is_refused() {
        let item = release([0x66; 32]);
        let keys = vec![attesting_key(9)];
        let attestations = sign_release_with_keys(&keys, &item).unwrap();

        let rotated =
            PhaseBCommittee::new(item.epoch + 1, vec![validator(&keys[0], 10)], 6_667).unwrap();
        assert!(release_calldata(&item, &rotated, &attestations).is_err());

        // Re-attesting under the new epoch is what a rotation requires.
        let mut reattested = item.clone();
        reattested.epoch += 1;
        reattested.withdrawals_root =
            phase_b_merkle_root(reattested.leaf(), &reattested.proof, reattested.proof_index);
        let attestations = sign_release_with_keys(&keys, &reattested).unwrap();
        assert!(release_calldata(&reattested, &rotated, &attestations).is_ok());
    }

    #[test]
    fn signature_recovery_round_trips_the_attestor_address() {
        let item = release([0x66; 32]);
        let key = attesting_key(7);
        let attestation = sign_attestation(&key.signing_key, &key.ace_id, &item).unwrap();
        assert_eq!(
            recover_attestor(
                &item.attestation_digest(&key.ace_id),
                &attestation.signature
            )
            .unwrap(),
            evm_address_from_signing_key(&key.signing_key)
        );
        // A signature over another height must not recover to the same signer.
        let mut other = item.clone();
        other.ace_height += 1;
        assert_ne!(
            recover_attestor(
                &other.attestation_digest(&key.ace_id),
                &attestation.signature
            )
            .unwrap(),
            evm_address_from_signing_key(&key.signing_key)
        );
    }

    #[test]
    fn calldata_is_abi_encoded_for_two_dynamic_arguments() {
        let item = release([0x66; 32]);
        let keys = vec![attesting_key(9)];
        let committee = PhaseBCommittee::new(3, vec![validator(&keys[0], 10)], 6_667).unwrap();
        let attestations = sign_release_with_keys(&keys, &item).unwrap();
        let calldata = release_calldata(&item, &committee, &attestations).unwrap();

        let selector = keccak(&[RELEASE_SIGNATURE]);
        assert_eq!(&calldata[..4], &selector[..4]);
        let word = |index: usize| &calldata[4 + index * 32..4 + (index + 1) * 32];
        assert_eq!(word(0), &item.withdrawal_id);
        assert_eq!(&word(1)[12..], &item.token);
        assert_eq!(&word(2)[12..], &item.recipient);
        assert_eq!(word(3), &u256_word(item.amount));
        assert_eq!(word(4), &u256_word(u128::from(item.epoch)));
        assert_eq!(word(5), &u256_word(u128::from(item.ace_height)));
        assert_eq!(word(6), &item.ace_block_hash);
        assert_eq!(word(7), &item.ace_state_root);
        assert_eq!(word(8), &item.withdrawals_root);
        assert_eq!(word(9), &u256_word(u128::from(item.binding.ace_timestamp_ms)));
        // attestations at 13 words, proof after one 97-byte entry padded to 128.
        assert_eq!(word(10), &u256_word(416));
        assert_eq!(word(11), &u256_word(416 + 32 + 128));
        assert_eq!(word(12), &u256_word(0));
        assert_eq!(word(13), &u256_word(97));
        let entry = 4 + 14 * 32;
        assert_eq!(&calldata[entry..entry + 32], &attestations[0].voter);
        assert_eq!(
            &calldata[entry + 32..entry + 97],
            &attestations[0].signature
        );
        let proof_at = 4 + 13 * 32 + 32 + 128;
        assert_eq!(&calldata[proof_at..proof_at + 32], &u256_word(1));
        assert_eq!(&calldata[proof_at + 32..proof_at + 64], &item.proof[0]);
        assert_eq!(calldata.len(), proof_at + 64);
    }

    /// Cross-language parity vectors.
    ///
    /// `ace-defi-contracts/ethereum/test/ProofVerifiedRelease.test.js` asserts
    /// the same constants against the deployed contract. If either side
    /// changes its encoding, exactly one of the two suites fails, which is the
    /// point: the contract and this builder must never drift apart silently.
    #[test]
    fn parity_vectors_match_the_solidity_suite() {
        assert_eq!(
            hex::encode(phase_b_destination_domain("ethereum")),
            "60074d23442a05884b08ddd847d8f96f20f5239a61be971730fdfb72ae28acb6"
        );
        let mut item = PhaseBRelease {
            ace_chain_id: 42,
            destination_domain: phase_b_destination_domain("ethereum"),
            epoch: 5,
            withdrawal_id: [0xAB; 32],
            token: [0x11; 20],
            recipient: [0x22; 20],
            amount: 1_500_000,
            ace_height: 987_654,
            ace_block_hash: [0xCD; 32],
            ace_state_root: [0xEF; 32],
            withdrawals_root: [0; 32],
            deposits_root: [0; 32],
            binding: Default::default(),
            proof: vec![[0x77; 32]],
            proof_index: 1,
        };
        assert_eq!(
            hex::encode(item.leaf()),
            "16520ad78eb97cf594036d03b215098fe9680bca68090329ce4062c623ffc79c"
        );
        item.withdrawals_root = phase_b_merkle_root(item.leaf(), &item.proof, item.proof_index);
        assert_eq!(
            hex::encode(item.withdrawals_root),
            "e036005ed3dc2f1f5c1fba6db8022dbab80f1775b780775df176f0bde1ea2509"
        );
        assert_eq!(
            hex::encode(item.header_digest()),
            "3e1b6644f3486468a3f4ad3d80a5c8cdbd470e7e388fdff3ff05c493e3e464e8"
        );
        assert_eq!(hex::encode(&keccak(&[RELEASE_SIGNATURE])[..4]), "eab8f0b6");
    }
}
