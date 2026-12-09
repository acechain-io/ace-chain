//! HFIPay Claim ZK circuit using Stwo Circle STARK.
//!
//! Proves knowledge of `rev` (recipient entropy) such that:
//!   C1: identity_commitment = Poseidon2(rev)
//!   C2: auth_commitment     = Poseidon2(rev || binding_epoch)
//!   C3: claim_message_digest = Poseidon2(claim_limbs)   (in-circuit)
//!
//! Claim limbs are the domain-separated public claim transcript (destination,
//! amount, intent id, ...). Hashing them inside the AIR closes the gap where
//! an opaque SHA-256 digest was only copied into the trace.
//!
//! Circuit: 11 Poseidon2 permutations → 264 active rows → LOG_TRACE_SIZE=9 (512).

use num_traits::Zero;
use stwo::core::channel::{Blake2sChannel, Channel};
use stwo::core::fields::m31::M31;
use stwo::core::fields::qm31::SecureField;
use stwo::core::poly::circle::CanonicCoset;
use stwo::core::vcs_lifted::blake2_merkle::{Blake2sMerkleChannel, Blake2sMerkleHasher};
use stwo::prover::backend::simd::SimdBackend;
use stwo::prover::poly::circle::{CircleEvaluation, PolyOps};
use stwo::prover::poly::NaturalOrder;
use stwo::prover::CommitmentSchemeProver;
use stwo_constraint_framework::preprocessed_columns::PreProcessedColumnId;
use stwo_constraint_framework::{
    EvalAtRow, FrameworkComponent, FrameworkEval, TraceLocationAllocator, ORIGINAL_TRACE_IDX,
};

use crate::errors::ZkAceError;
use crate::stwo::air::limb_bits::{limb_bit_columns, LimbBits};
use crate::stwo::air::poseidon2_air::constrain_permutation_row;
use crate::stwo::air::schedule::{
    coset_order_to_circle_domain_order, perm_row_kind, round_constants, RowKind, CAPACITY, RATE,
    BYTES32_OVERFLOW_BITS, ROWS_PER_PERM, STATE_WIDTH,
};
use crate::stwo::native::hash::{
    poseidon2_hash, TAG_HFI_CLAIM_AUTH, TAG_HFI_CLAIM_IDENTITY, TAG_HFI_CLAIM_TRANSCRIPT,
};
use crate::stwo::prover::{decode_proof, default_pcs_config, HFIPAY_CLAIM_PROOF_PROFILE};
use crate::stwo::types::{
    bytes_to_elements, u64_to_domain_elements, ELEMENTS_PER_BYTES32, ELEMENTS_PER_HASH,
};

pub const HFIPAY_NUM_PERMS: usize = 11;
pub const HFIPAY_ACTIVE_ROWS: usize = HFIPAY_NUM_PERMS * ROWS_PER_PERM; // 264
pub const HFIPAY_LOG_TRACE_SIZE: u32 = 9;
pub const HFIPAY_TRACE_LEN: usize = 1 << HFIPAY_LOG_TRACE_SIZE; // 512

/// Claim transcript hashed in-circuit under `TAG_HFI_CLAIM_TRANSCRIPT`, which
/// sits in the sponge capacity (the transcript no longer starts with an
/// in-rate domain limb).
///
/// Layout:
///  0: chain_tag, 1: mint_flag,
///  2..10: mint, 11..13: epoch, 14..22: intent_id, 23..31: blinded_binding,
///  32..34: amount, 35..43: destination (32-byte padded), 44..46: expiry, 47..49: nonce.
pub const HFIPAY_CLAIM_LIMBS: usize = 50;
/// Claim sponge starts at permutation 4 (after identity + auth).
pub const HFIPAY_CLAIM_PERM_START: usize = 4;

/// Witness columns: REV, the claim limbs, then the bit decomposition of
/// REV's overflow limb (bit columns followed by their squares, see `limb_bits`).
pub const HFIPAY_NUM_WITNESS_COLS: usize =
    ELEMENTS_PER_BYTES32 + HFIPAY_CLAIM_LIMBS + limb_bit_columns(BYTES32_OVERFLOW_BITS);
pub const HFIPAY_NUM_MAIN_COLUMNS: usize = 4 * STATE_WIDTH + HFIPAY_NUM_WITNESS_COLS; // 140

/// rc(16)+flags(3)+init_perm(11)+id/auth/claim outputs(3)+padding_start(1)+linear(1) = 35
pub const HFIPAY_NUM_PREPROCESSED_COLUMNS: usize = STATE_WIDTH + 3 + HFIPAY_NUM_PERMS + 3 + 1 + 1;
/// Wire size unchanged: (8+8+3+9) M31 × 4 = 112. Poseidon digest occupies 8 limbs; limb 8 is zero.
pub const HFIPAY_ZK_PI_WIRE_BYTES: usize = (ELEMENTS_PER_HASH * 2 + 3 + ELEMENTS_PER_BYTES32) * 4; // 112

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HfiPayClaimPublicInputs {
    pub identity_commitment: [M31; ELEMENTS_PER_HASH],
    pub auth_commitment: [M31; ELEMENTS_PER_HASH],
    pub binding_epoch: [M31; 3],
    /// Poseidon2 digest of claim limbs (8 hash limbs + trailing zero for wire compat).
    pub claim_message_digest: [M31; ELEMENTS_PER_BYTES32],
}

impl HfiPayClaimPublicInputs {
    /// Serialize to 112-byte wire format (HFIPAY_ZK_PI_WIRE_BYTES).
    /// Each M31 is 4 bytes LE.
    pub fn to_wire_bytes(&self) -> [u8; HFIPAY_ZK_PI_WIRE_BYTES] {
        let mut out = [0u8; HFIPAY_ZK_PI_WIRE_BYTES];
        let mut p = 0;
        for &e in self.identity_commitment.iter() {
            out[p..p + 4].copy_from_slice(&e.0.to_le_bytes());
            p += 4;
        }
        for &e in self.auth_commitment.iter() {
            out[p..p + 4].copy_from_slice(&e.0.to_le_bytes());
            p += 4;
        }
        for &e in self.binding_epoch.iter() {
            out[p..p + 4].copy_from_slice(&e.0.to_le_bytes());
            p += 4;
        }
        for &e in self.claim_message_digest.iter() {
            out[p..p + 4].copy_from_slice(&e.0.to_le_bytes());
            p += 4;
        }
        out
    }

    /// Deserialize from 112-byte wire format (HFIPAY_ZK_PI_WIRE_BYTES).
    pub fn from_wire_bytes(bytes: &[u8; HFIPAY_ZK_PI_WIRE_BYTES]) -> Self {
        let read_m31 = |i: usize| {
            M31(u32::from_le_bytes(
                bytes[i * 4..i * 4 + 4].try_into().unwrap(),
            ))
        };
        let mut identity_commitment = [M31(0); ELEMENTS_PER_HASH];
        let mut auth_commitment = [M31(0); ELEMENTS_PER_HASH];
        let mut binding_epoch = [M31(0); 3];
        for k in 0..ELEMENTS_PER_HASH {
            identity_commitment[k] = read_m31(k);
        }
        for k in 0..ELEMENTS_PER_HASH {
            auth_commitment[k] = read_m31(ELEMENTS_PER_HASH + k);
        }
        for k in 0..3 {
            binding_epoch[k] = read_m31(ELEMENTS_PER_HASH * 2 + k);
        }
        let mut claim_message_digest = [M31(0); ELEMENTS_PER_BYTES32];
        for k in 0..ELEMENTS_PER_BYTES32 {
            claim_message_digest[k] = read_m31(ELEMENTS_PER_HASH * 2 + 3 + k);
        }
        Self {
            identity_commitment,
            auth_commitment,
            binding_epoch,
            claim_message_digest,
        }
    }
}

pub fn mix_hfipay_statement(channel: &mut Blake2sChannel, public: &HfiPayClaimPublicInputs) {
    let mut limbs = Vec::with_capacity(ELEMENTS_PER_HASH * 2 + 3 + ELEMENTS_PER_BYTES32);
    limbs.extend(public.identity_commitment.iter().map(|value| value.0));
    limbs.extend(public.auth_commitment.iter().map(|value| value.0));
    limbs.extend(public.binding_epoch.iter().map(|value| value.0));
    limbs.extend(public.claim_message_digest.iter().map(|value| value.0));
    channel.mix_u32s(&limbs);
}

/// Encode the public claim transcript into Poseidon limbs for in-circuit hashing.
pub fn encode_claim_limbs(
    chain_tag: u8,
    mint: Option<&[u8; 32]>,
    binding_epoch: u64,
    intent_id: &[u8; 32],
    blinded_binding: &[u8; 32],
    amount: u64,
    destination: &[u8],
    expiry: u64,
    nonce: u64,
) -> Result<[M31; HFIPAY_CLAIM_LIMBS], ZkAceError> {
    if destination.len() > 32 {
        return Err(ZkAceError::InvalidInput(format!(
            "HFI claim destination is {} bytes; Poseidon transcript pads to at most 32",
            destination.len()
        )));
    }
    let mut limbs = [M31(0); HFIPAY_CLAIM_LIMBS];
    limbs[0] = M31(chain_tag as u32);
    match mint {
        Some(m) => {
            limbs[1] = M31(1);
            limbs[2..11].copy_from_slice(&bytes_to_elements(m));
        }
        None => {
            limbs[1] = M31(0);
        }
    }
    limbs[11..14].copy_from_slice(&u64_to_domain_elements(binding_epoch));
    limbs[14..23].copy_from_slice(&bytes_to_elements(intent_id));
    limbs[23..32].copy_from_slice(&bytes_to_elements(blinded_binding));
    limbs[32..35].copy_from_slice(&u64_to_domain_elements(amount));
    let mut dest = [0u8; 32];
    dest[..destination.len()].copy_from_slice(destination);
    limbs[35..44].copy_from_slice(&bytes_to_elements(&dest));
    limbs[44..47].copy_from_slice(&u64_to_domain_elements(expiry));
    limbs[47..50].copy_from_slice(&u64_to_domain_elements(nonce));
    Ok(limbs)
}

pub fn claim_poseidon_digest(limbs: &[M31; HFIPAY_CLAIM_LIMBS]) -> [M31; ELEMENTS_PER_HASH] {
    poseidon2_hash(TAG_HFI_CLAIM_TRANSCRIPT, limbs)
}

/// Pack an 8-limb Poseidon digest into the 9-limb PI wire slot (trailing zero).
pub fn claim_digest_as_pi_limbs(digest: &[M31; ELEMENTS_PER_HASH]) -> [M31; ELEMENTS_PER_BYTES32] {
    let mut out = [M31(0); ELEMENTS_PER_BYTES32];
    out[..ELEMENTS_PER_HASH].copy_from_slice(digest);
    out
}

fn hfipay_row_kind(row: usize) -> RowKind {
    if row >= HFIPAY_ACTIVE_ROWS {
        return RowKind::Padding;
    }
    perm_row_kind(row)
}

pub fn generate_hfipay_preprocessed_trace() -> Vec<Vec<M31>> {
    let rc_all = round_constants();
    let mut columns: Vec<Vec<M31>> = (0..HFIPAY_NUM_PREPROCESSED_COLUMNS)
        .map(|_| vec![M31(0); HFIPAY_TRACE_LEN])
        .collect();
    let rc_col = |i: usize| i;
    let is_full_col = 16;
    let is_partial_col = 17;
    let is_padding_col = 18;
    let is_init_perm_col = |p: usize| 19 + p;
    let is_output_idcom_col = 19 + HFIPAY_NUM_PERMS;
    let is_output_authcom_col = is_output_idcom_col + 1;
    let is_output_claim_col = is_output_authcom_col + 1;
    let is_padding_start_col = is_output_claim_col + 1;
    let is_linear_col = is_padding_start_col + 1;
    columns[is_init_perm_col(0)][0] = M31(1);
    for row in 0..HFIPAY_TRACE_LEN {
        match hfipay_row_kind(row) {
            RowKind::InitialLinear => {
                columns[is_linear_col][row] = M31(1);
            }
            RowKind::FullRound { round } => {
                columns[is_full_col][row] = M31(1);
                for k in 0..STATE_WIDTH {
                    columns[rc_col(k)][row] = rc_all[round][k];
                }
            }
            RowKind::PartialRound { round } => {
                columns[is_partial_col][row] = M31(1);
                for k in 0..STATE_WIDTH {
                    columns[rc_col(k)][row] = rc_all[round][k];
                }
            }
            RowKind::PermOutput { perm } => {
                let next_perm = perm + 1;
                if next_perm < HFIPAY_NUM_PERMS {
                    columns[is_init_perm_col(next_perm)][row] = M31(1);
                }
                match perm {
                    1 => {
                        columns[is_output_idcom_col][row] = M31(1);
                    }
                    3 => {
                        columns[is_output_authcom_col][row] = M31(1);
                    }
                    10 => {
                        columns[is_output_claim_col][row] = M31(1);
                        columns[is_padding_start_col][row] = M31(1);
                    }
                    _ => {}
                }
            }
            RowKind::Padding => {
                columns[is_padding_col][row] = M31(1);
            }
        }
    }
    columns
}

pub struct HfiPayClaimEval {
    pub log_size: u32,
    pub public_inputs: HfiPayClaimPublicInputs,
}

impl HfiPayClaimEval {
    pub fn new(public_inputs: HfiPayClaimPublicInputs) -> Self {
        Self {
            log_size: HFIPAY_LOG_TRACE_SIZE,
            public_inputs,
        }
    }
}

impl FrameworkEval for HfiPayClaimEval {
    fn log_size(&self) -> u32 {
        self.log_size
    }
    fn max_constraint_log_degree_bound(&self) -> u32 {
        self.log_size + 1
    }
    fn evaluate<E: EvalAtRow>(&self, mut eval: E) -> E {
        let rc: Vec<E::F> = (0..STATE_WIDTH)
            .map(|k| {
                eval.get_preprocessed_column(PreProcessedColumnId {
                    id: format!("hp_rc_{k}"),
                })
            })
            .collect();
        let is_full = eval.get_preprocessed_column(PreProcessedColumnId {
            id: "hp_is_full".into(),
        });
        let is_partial = eval.get_preprocessed_column(PreProcessedColumnId {
            id: "hp_is_partial".into(),
        });
        let is_padding = eval.get_preprocessed_column(PreProcessedColumnId {
            id: "hp_is_padding".into(),
        });
        let is_init_perm: Vec<E::F> = (0..HFIPAY_NUM_PERMS)
            .map(|p| {
                eval.get_preprocessed_column(PreProcessedColumnId {
                    id: format!("hp_is_init_perm_{p}"),
                })
            })
            .collect();
        let is_output_idcom = eval.get_preprocessed_column(PreProcessedColumnId {
            id: "hp_is_output_idcom".into(),
        });
        let is_output_authcom = eval.get_preprocessed_column(PreProcessedColumnId {
            id: "hp_is_output_authcom".into(),
        });
        let is_output_claim = eval.get_preprocessed_column(PreProcessedColumnId {
            id: "hp_is_output_claim".into(),
        });
        let is_padding_start = eval.get_preprocessed_column(PreProcessedColumnId {
            id: "hp_is_padding_start".into(),
        });
        let is_linear = eval.get_preprocessed_column(PreProcessedColumnId {
            id: "hp_is_linear".into(),
        });
        let mut state_curr: Vec<E::F> = Vec::with_capacity(STATE_WIDTH);
        let mut state_next: Vec<E::F> = Vec::with_capacity(STATE_WIDTH);
        for _ in 0..STATE_WIDTH {
            let [curr, next] = eval.next_interaction_mask(ORIGINAL_TRACE_IDX, [0, 1]);
            state_curr.push(curr);
            state_next.push(next);
        }
        let x2: Vec<E::F> = (0..STATE_WIDTH).map(|_| eval.next_trace_mask()).collect();
        let x4: Vec<E::F> = (0..STATE_WIDTH).map(|_| eval.next_trace_mask()).collect();
        let x5: Vec<E::F> = (0..STATE_WIDTH).map(|_| eval.next_trace_mask()).collect();
        let mut w_rev_curr: Vec<E::F> = Vec::with_capacity(ELEMENTS_PER_BYTES32);
        let mut w_rev_next: Vec<E::F> = Vec::with_capacity(ELEMENTS_PER_BYTES32);
        for _ in 0..ELEMENTS_PER_BYTES32 {
            let [curr, next] = eval.next_interaction_mask(ORIGINAL_TRACE_IDX, [0, 1]);
            w_rev_curr.push(curr);
            w_rev_next.push(next);
        }
        let mut w_claim_curr: Vec<E::F> = Vec::with_capacity(HFIPAY_CLAIM_LIMBS);
        let mut w_claim_next: Vec<E::F> = Vec::with_capacity(HFIPAY_CLAIM_LIMBS);
        for _ in 0..HFIPAY_CLAIM_LIMBS {
            let [curr, next] = eval.next_interaction_mask(ORIGINAL_TRACE_IDX, [0, 1]);
            w_claim_curr.push(curr);
            w_claim_next.push(next);
        }
        let rev_overflow_bits = LimbBits::<E>::read(&mut eval, BYTES32_OVERFLOW_BITS);
        let pi = &self.public_inputs;
        // C1-C3: S-box, initial linear layer, full and partial rounds
        constrain_permutation_row(
            &mut eval,
            &rc,
            &is_linear,
            &is_full,
            &is_partial,
            &state_curr,
            &state_next,
            &x2,
            &x4,
            &x5,
        );
        // Padding is deliberately unconstrained and carries fresh entropy.
        // Witness constancy applies only within the active computation.
        let constancy_sel =
            E::F::from(M31(1)) - is_padding.clone() - is_padding_start.clone();
        for k in 0..ELEMENTS_PER_BYTES32 {
            eval.add_constraint(
                constancy_sel.clone() * (w_rev_next[k].clone() - w_rev_curr[k].clone()),
            );
        }
        for k in 0..HFIPAY_CLAIM_LIMBS {
            eval.add_constraint(
                constancy_sel.clone() * (w_claim_next[k].clone() - w_claim_curr[k].clone()),
            );
        }
        rev_overflow_bits.constrain_constant(&mut eval, &constancy_sel);
        // REV's overflow limb is its bit decomposition, so the circuit admits
        // only REV values that some 32-byte string encodes.
        rev_overflow_bits.constrain_limb(
            &mut eval,
            &is_init_perm[0],
            &w_rev_curr[ELEMENTS_PER_BYTES32 - 1],
        );
        // C7: Init constraints
        {
            let sel = &is_init_perm[0];
            eval.add_constraint(
                sel.clone()
                    * (state_curr[0].clone() - E::F::from(M31(ELEMENTS_PER_BYTES32 as u32))),
            );
            eval.add_constraint(
                sel.clone() * (state_curr[1].clone() - E::F::from(TAG_HFI_CLAIM_IDENTITY)),
            );
            for k in 2..CAPACITY {
                eval.add_constraint(sel.clone() * state_curr[k].clone());
            }
            for k in 0..RATE {
                eval.add_constraint(
                    sel.clone() * (state_curr[CAPACITY + k].clone() - w_rev_curr[k].clone()),
                );
            }
        }
        {
            let sel = &is_init_perm[1];
            for k in 0..CAPACITY {
                eval.add_constraint(sel.clone() * (state_next[k].clone() - state_curr[k].clone()));
            }
            eval.add_constraint(
                sel.clone()
                    * (state_next[CAPACITY].clone()
                        - state_curr[CAPACITY].clone()
                        - w_rev_curr[RATE].clone()),
            );
            for k in 1..RATE {
                eval.add_constraint(
                    sel.clone()
                        * (state_next[CAPACITY + k].clone() - state_curr[CAPACITY + k].clone()),
                );
            }
        }
        {
            let sel = &is_init_perm[2];
            eval.add_constraint(
                sel.clone()
                    * (state_next[0].clone() - E::F::from(M31((ELEMENTS_PER_BYTES32 + 3) as u32))),
            );
            eval.add_constraint(
                sel.clone() * (state_next[1].clone() - E::F::from(TAG_HFI_CLAIM_AUTH)),
            );
            for k in 2..CAPACITY {
                eval.add_constraint(sel.clone() * state_next[k].clone());
            }
            for k in 0..RATE {
                eval.add_constraint(
                    sel.clone() * (state_next[CAPACITY + k].clone() - w_rev_curr[k].clone()),
                );
            }
        }
        {
            let sel = &is_init_perm[3];
            for k in 0..CAPACITY {
                eval.add_constraint(sel.clone() * (state_next[k].clone() - state_curr[k].clone()));
            }
            eval.add_constraint(
                sel.clone()
                    * (state_next[CAPACITY].clone()
                        - state_curr[CAPACITY].clone()
                        - w_rev_curr[RATE].clone()),
            );
            eval.add_constraint(
                sel.clone()
                    * (state_next[CAPACITY + 1].clone()
                        - state_curr[CAPACITY + 1].clone()
                        - E::F::from(pi.binding_epoch[0])),
            );
            eval.add_constraint(
                sel.clone()
                    * (state_next[CAPACITY + 2].clone()
                        - state_curr[CAPACITY + 2].clone()
                        - E::F::from(pi.binding_epoch[1])),
            );
            eval.add_constraint(
                sel.clone()
                    * (state_next[CAPACITY + 3].clone()
                        - state_curr[CAPACITY + 3].clone()
                        - E::F::from(pi.binding_epoch[2])),
            );
            for k in 4..RATE {
                eval.add_constraint(
                    sel.clone()
                        * (state_next[CAPACITY + k].clone() - state_curr[CAPACITY + k].clone()),
                );
            }
        }
        // C7b: Claim sponge init (perms 4..10)
        {
            let sel = &is_init_perm[4];
            eval.add_constraint(
                sel.clone() * (state_next[0].clone() - E::F::from(M31(HFIPAY_CLAIM_LIMBS as u32))),
            );
            eval.add_constraint(
                sel.clone() * (state_next[1].clone() - E::F::from(TAG_HFI_CLAIM_TRANSCRIPT)),
            );
            for k in 2..CAPACITY {
                eval.add_constraint(sel.clone() * state_next[k].clone());
            }
            for k in 0..RATE {
                eval.add_constraint(
                    sel.clone() * (state_next[CAPACITY + k].clone() - w_claim_curr[k].clone()),
                );
            }
        }
        for block in 1..6 {
            let sel = &is_init_perm[4 + block];
            let base = block * RATE;
            for k in 0..CAPACITY {
                eval.add_constraint(sel.clone() * (state_next[k].clone() - state_curr[k].clone()));
            }
            for k in 0..RATE {
                eval.add_constraint(
                    sel.clone()
                        * (state_next[CAPACITY + k].clone()
                            - state_curr[CAPACITY + k].clone()
                            - w_claim_curr[base + k].clone()),
                );
            }
        }
        {
            let sel = &is_init_perm[10];
            for k in 0..CAPACITY {
                eval.add_constraint(sel.clone() * (state_next[k].clone() - state_curr[k].clone()));
            }
            let rem = HFIPAY_CLAIM_LIMBS % RATE; // 2
            for k in 0..rem {
                eval.add_constraint(
                    sel.clone()
                        * (state_next[CAPACITY + k].clone()
                            - state_curr[CAPACITY + k].clone()
                            - w_claim_curr[48 + k].clone()),
                );
            }
            for k in rem..RATE {
                eval.add_constraint(
                    sel.clone()
                        * (state_next[CAPACITY + k].clone() - state_curr[CAPACITY + k].clone()),
                );
            }
        }
        // C8: Outputs
        for k in 0..ELEMENTS_PER_HASH {
            eval.add_constraint(
                is_output_idcom.clone()
                    * (state_curr[CAPACITY + k].clone() - E::F::from(pi.identity_commitment[k])),
            );
        }
        for k in 0..ELEMENTS_PER_HASH {
            eval.add_constraint(
                is_output_authcom.clone()
                    * (state_curr[CAPACITY + k].clone() - E::F::from(pi.auth_commitment[k])),
            );
        }
        for k in 0..ELEMENTS_PER_HASH {
            eval.add_constraint(
                is_output_claim.clone()
                    * (state_curr[CAPACITY + k].clone() - E::F::from(pi.claim_message_digest[k])),
            );
        }
        // Wire slot limb 8 must stay zero (Poseidon digest is 8 limbs).
        eval.add_constraint(E::F::from(pi.claim_message_digest[ELEMENTS_PER_HASH]));
        eval
    }
}

pub type HfiPayClaimProof = Vec<u8>;

type HfiPayPreprocessedRoot =
    <Blake2sMerkleHasher as stwo::core::vcs_lifted::merkle_hasher::MerkleHasherLifted>::Hash;

fn expected_hfipay_preprocessed_root(config: stwo::core::pcs::PcsConfig) -> HfiPayPreprocessedRoot {
    use std::sync::OnceLock;
    static CACHE: OnceLock<HfiPayPreprocessedRoot> = OnceLock::new();
    *CACHE.get_or_init(|| {
        let log_domain_size = HFIPAY_LOG_TRACE_SIZE + config.fri_config.log_blowup_factor;
        let twiddles =
            SimdBackend::precompute_twiddles(CanonicCoset::new(log_domain_size).half_coset());
        let mut cs =
            CommitmentSchemeProver::<SimdBackend, Blake2sMerkleChannel>::new(config, &twiddles);
        let mut ch = Blake2sChannel::default();
        config.mix_into(&mut ch);
        let domain = CanonicCoset::new(HFIPAY_LOG_TRACE_SIZE).circle_domain();
        let evals: Vec<CircleEvaluation<SimdBackend, M31, _>> =
            generate_hfipay_preprocessed_trace()
                .into_iter()
                .map(|col| {
                    let cd = coset_order_to_circle_domain_order(&col);
                    CircleEvaluation::<SimdBackend, M31, NaturalOrder>::new(
                        domain,
                        cd.into_iter().collect(),
                    )
                    .bit_reverse()
                })
                .collect();
        let mut pb = cs.tree_builder();
        pb.extend_evals(evals);
        pb.commit(&mut ch);
        cs.roots()[0]
    })
}

pub fn verify_hfipay_claim(
    proof_bytes: &HfiPayClaimProof,
    public_inputs: &HfiPayClaimPublicInputs,
) -> Result<bool, ZkAceError> {
    let proof = decode_proof(HFIPAY_CLAIM_PROOF_PROFILE, proof_bytes)?;
    let config = default_pcs_config();
    let eval = HfiPayClaimEval::new(public_inputs.clone());
    let mut location_allocator = TraceLocationAllocator::default();
    let component = FrameworkComponent::new(&mut location_allocator, eval, SecureField::zero());
    let mut channel = Blake2sChannel::default();
    config.mix_into(&mut channel);
    mix_hfipay_statement(&mut channel, public_inputs);
    let mut commitment_scheme =
        stwo::core::pcs::CommitmentSchemeVerifier::<Blake2sMerkleChannel>::new(config);

    // Pin the preprocessed trace root before accepting the proof commitment.
    let expected_preprocessed = expected_hfipay_preprocessed_root(config);
    let supplied_preprocessed = *proof
        .commitments
        .first()
        .ok_or_else(|| ZkAceError::VerificationFailed("missing preprocessed commitment".into()))?;
    if supplied_preprocessed != expected_preprocessed {
        return Err(ZkAceError::VerificationFailed(
            "hfipay preprocessed trace commitment mismatch".into(),
        ));
    }

    let prep_sizes: Vec<u32> = vec![HFIPAY_LOG_TRACE_SIZE; HFIPAY_NUM_PREPROCESSED_COLUMNS];
    commitment_scheme.commit(supplied_preprocessed, &prep_sizes, &mut channel);
    let trace_sizes: Vec<u32> = vec![HFIPAY_LOG_TRACE_SIZE; HFIPAY_NUM_MAIN_COLUMNS];
    commitment_scheme.commit(
        *proof
            .commitments
            .get(1)
            .ok_or_else(|| ZkAceError::VerificationFailed("missing trace commitment".into()))?,
        &trace_sizes,
        &mut channel,
    );
    let components: Vec<&dyn stwo::core::air::Component> = vec![&component];
    super::verify_untrusted_stark(&components, &mut channel, &mut commitment_scheme, proof)?;
    Ok(true)
}
