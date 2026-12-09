//! ZK-ACE AIR definition using Stwo's constraint framework.
//!
//! Implements a full Poseidon2 constraint circuit that proves knowledge of
//! the witness (REV, salt, nonce, derivation context) used to compute the
//! identity commitment, target, and replay-prevention commitment.
//!
//! The trace encodes 11 Poseidon2 permutations step-by-step over 512 rows.
//! Constraints verify:
//! 1. S-box decomposition (x^5) at every row
//! 2. The initial linear layer and the full and partial round transitions
//!    (`poseidon2_air::constrain_permutation_row`)
//! 3. Boundary/init constraints at each permutation start
//! 4. Output constraints binding hash outputs to public inputs
//! 5. Witness column constancy across the active rows
//! 6. Bit decomposition of the REV, salt and nonce overflow limbs

use stwo_constraint_framework::preprocessed_columns::PreProcessedColumnId;
use stwo_constraint_framework::{EvalAtRow, FrameworkEval};

use super::limb_bits::LimbBits;
use super::poseidon2_air::constrain_permutation_row;
use super::schedule::*;
use crate::stwo::native::hash::{TAG_AUTH, TAG_DERIVE, TAG_ID_COM};
use crate::stwo::types::{
    ReplayMode, ZkAcePublicInputs, ELEMENTS_PER_BYTES32, ELEMENTS_PER_DOMAIN, ELEMENTS_PER_HASH,
};

pub use super::schedule::LOG_TRACE_SIZE;
pub use super::schedule::NUM_MAIN_COLUMNS as NUM_TRACE_COLUMNS;

/// ZK-ACE constraint evaluator for Stwo.
pub struct ZkAceEval {
    pub log_size: u32,
    pub public_inputs: ZkAcePublicInputs,
    pub replay_mode: ReplayMode,
}

impl ZkAceEval {
    pub fn new(public_inputs: ZkAcePublicInputs, replay_mode: ReplayMode) -> Self {
        Self {
            log_size: LOG_TRACE_SIZE,
            public_inputs,
            replay_mode,
        }
    }
}

impl FrameworkEval for ZkAceEval {
    fn log_size(&self) -> u32 {
        self.log_size
    }

    fn max_constraint_log_degree_bound(&self) -> u32 {
        self.log_size + 1
    }

    fn evaluate<E: EvalAtRow>(&self, mut eval: E) -> E {
        use stwo::core::fields::m31::M31;

        // =====================================================================
        // Read preprocessed columns (must match order in preprocessed_column_names)
        // =====================================================================
        let rc: Vec<E::F> = (0..STATE_WIDTH)
            .map(|k| {
                eval.get_preprocessed_column(PreProcessedColumnId {
                    id: format!("rc_{k}"),
                })
            })
            .collect();
        let is_full = eval.get_preprocessed_column(PreProcessedColumnId {
            id: "is_full".into(),
        });
        let is_partial = eval.get_preprocessed_column(PreProcessedColumnId {
            id: "is_partial".into(),
        });
        let is_padding = eval.get_preprocessed_column(PreProcessedColumnId {
            id: "is_padding".into(),
        });
        let is_init_perm: Vec<E::F> = (0..NUM_PERMS)
            .map(|p| {
                eval.get_preprocessed_column(PreProcessedColumnId {
                    id: format!("is_init_perm_{p}"),
                })
            })
            .collect();
        let is_output_idcom = eval.get_preprocessed_column(PreProcessedColumnId {
            id: "is_output_idcom".into(),
        });
        let is_output_target = eval.get_preprocessed_column(PreProcessedColumnId {
            id: "is_output_target".into(),
        });
        let is_output_rpcom = eval.get_preprocessed_column(PreProcessedColumnId {
            id: "is_output_rpcom".into(),
        });
        let is_padding_start = eval.get_preprocessed_column(PreProcessedColumnId {
            id: "is_padding_start".into(),
        });
        let is_linear = eval.get_preprocessed_column(PreProcessedColumnId {
            id: "is_linear".into(),
        });

        // =====================================================================
        // Read main trace columns
        // =====================================================================

        // State columns: read at offsets [0, 1] for current and next row
        let mut state_curr: Vec<E::F> = Vec::with_capacity(STATE_WIDTH);
        let mut state_next: Vec<E::F> = Vec::with_capacity(STATE_WIDTH);
        for _k in 0..STATE_WIDTH {
            let [curr, next] =
                eval.next_interaction_mask(stwo_constraint_framework::ORIGINAL_TRACE_IDX, [0, 1]);
            state_curr.push(curr);
            state_next.push(next);
        }

        // S-box intermediate columns: read at offset [0]
        let x2: Vec<E::F> = (0..STATE_WIDTH).map(|_| eval.next_trace_mask()).collect();
        let x4: Vec<E::F> = (0..STATE_WIDTH).map(|_| eval.next_trace_mask()).collect();
        let x5: Vec<E::F> = (0..STATE_WIDTH).map(|_| eval.next_trace_mask()).collect();

        // Witness columns: read at offsets [0, 1] for constancy check
        let (w_rev_curr, w_rev_next) = read_witness_pair::<E>(&mut eval, ELEMENTS_PER_BYTES32);
        let (w_salt_curr, w_salt_next) = read_witness_pair::<E>(&mut eval, ELEMENTS_PER_BYTES32);
        let (w_nonce_curr, w_nonce_next) = read_witness_pair::<E>(&mut eval, ELEMENTS_PER_DOMAIN);
        let (w_ctx_curr, w_ctx_next) = read_witness_pair::<E>(&mut eval, 3);
        let overflow_bits = OverflowBits::<E>::read(&mut eval);
        let (w_tx_hash_curr, w_tx_hash_next) =
            read_witness_pair::<E>(&mut eval, ELEMENTS_PER_BYTES32);
        let (w_domain_curr, w_domain_next) = read_witness_pair::<E>(&mut eval, ELEMENTS_PER_DOMAIN);

        // =====================================================================
        // Constraints 1-3: S-box decomposition, initial linear layer, full and
        // partial rounds
        // =====================================================================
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

        // =====================================================================
        // Constraint 4: padding is deliberately unconstrained. Fresh random
        // padding masks the committed polynomials; constraining it to repeat the
        // final active row recreates the witness-disclosure structure.
        // =====================================================================
        // Constraint 5: Witness constancy only inside the active region.
        // =====================================================================
        let constancy_sel =
            E::F::from(M31(1)) - is_padding.clone() - is_padding_start.clone();
        for k in 0..ELEMENTS_PER_BYTES32 {
            eval.add_constraint(
                constancy_sel.clone() * (w_rev_next[k].clone() - w_rev_curr[k].clone()),
            );
        }
        for k in 0..ELEMENTS_PER_BYTES32 {
            eval.add_constraint(
                constancy_sel.clone() * (w_salt_next[k].clone() - w_salt_curr[k].clone()),
            );
        }
        for k in 0..ELEMENTS_PER_DOMAIN {
            eval.add_constraint(
                constancy_sel.clone() * (w_nonce_next[k].clone() - w_nonce_curr[k].clone()),
            );
        }
        for k in 0..3 {
            eval.add_constraint(
                constancy_sel.clone() * (w_ctx_next[k].clone() - w_ctx_curr[k].clone()),
            );
        }
        for k in 0..ELEMENTS_PER_BYTES32 {
            eval.add_constraint(
                constancy_sel.clone()
                    * (w_tx_hash_next[k].clone() - w_tx_hash_curr[k].clone()),
            );
        }
        for k in 0..ELEMENTS_PER_DOMAIN {
            eval.add_constraint(
                constancy_sel.clone() * (w_domain_next[k].clone() - w_domain_curr[k].clone()),
            );
        }
        overflow_bits.constrain_constant(&mut eval, &constancy_sel);

        // =====================================================================
        // Constraint 7: PI binding for tx_hash and domain witness columns
        // =====================================================================
        let pi = &self.public_inputs;
        for k in 0..ELEMENTS_PER_BYTES32 {
            eval.add_constraint(
                is_init_perm[0].clone() * (w_tx_hash_curr[k].clone() - E::F::from(pi.tx_hash[k])),
            );
        }
        for k in 0..ELEMENTS_PER_DOMAIN {
            eval.add_constraint(
                is_init_perm[0].clone() * (w_domain_curr[k].clone() - E::F::from(pi.domain[k])),
            );
        }

        // C5: derivation context domain must match the public domain limb used in C1.
        // Note: binds only domain[0] (one M31 limb). The Groth16 backend binds the full Fr
        // element. Both are equivalent when domain is a canonical u64 ≤ 2^31-2 (single limb),
        // which is enforced by the API layer. If domain encoding ever requires >31 bits, this
        // constraint must be extended to cover all limbs.
        eval.add_constraint(
            is_init_perm[0].clone() * (w_ctx_curr[1].clone() - w_domain_curr[0].clone()),
        );

        // Constraint 6: the overflow limbs are their bit decompositions.
        overflow_bits.constrain_limbs(
            &mut eval,
            &is_init_perm[0],
            &w_rev_curr,
            &w_salt_curr,
            &w_nonce_curr,
        );

        // =====================================================================
        // Constraint 8: Fresh init and continue boundary constraints
        // =====================================================================

        // --- Perm 0 is pinned directly at row zero. ---
        {
            let sel = &is_init_perm[0];
            eval.add_constraint(sel.clone() * (state_curr[0].clone() - E::F::from(M31(21))));
            eval.add_constraint(sel.clone() * (state_curr[1].clone() - E::F::from(TAG_ID_COM)));
            for k in 2..CAPACITY {
                eval.add_constraint(sel.clone() * state_curr[k].clone());
            }
            for k in 0..RATE {
                eval.add_constraint(
                    sel.clone() * (state_curr[CAPACITY + k].clone() - w_rev_curr[k].clone()),
                );
            }
        }

        // --- Perm 1 (is_init_perm[1]): continue id_com, absorb [rev[8], salt[0..7]] ---
        {
            let sel = &is_init_perm[1];
            for k in 0..CAPACITY {
                eval.add_constraint(sel.clone() * (state_next[k].clone() - state_curr[k].clone()));
            }
            eval.add_constraint(
                sel.clone()
                    * (state_next[8].clone() - state_curr[8].clone() - w_rev_curr[8].clone()),
            );
            for i in 0..7 {
                eval.add_constraint(
                    sel.clone()
                        * (state_next[9 + i].clone()
                            - state_curr[9 + i].clone()
                            - w_salt_curr[i].clone()),
                );
            }
        }

        // --- Perm 2 (is_init_perm[2]): continue id_com, absorb [salt[7], salt[8], domain[0..3]] ---
        {
            let sel = &is_init_perm[2];
            for k in 0..CAPACITY {
                eval.add_constraint(sel.clone() * (state_next[k].clone() - state_curr[k].clone()));
            }
            eval.add_constraint(
                sel.clone()
                    * (state_next[8].clone() - state_curr[8].clone() - w_salt_curr[7].clone()),
            );
            eval.add_constraint(
                sel.clone()
                    * (state_next[9].clone() - state_curr[9].clone() - w_salt_curr[8].clone()),
            );
            eval.add_constraint(
                sel.clone()
                    * (state_next[10].clone() - state_curr[10].clone() - w_domain_curr[0].clone()),
            );
            eval.add_constraint(
                sel.clone()
                    * (state_next[11].clone() - state_curr[11].clone() - w_domain_curr[1].clone()),
            );
            eval.add_constraint(
                sel.clone()
                    * (state_next[12].clone() - state_curr[12].clone() - w_domain_curr[2].clone()),
            );
            for k in 13..STATE_WIDTH {
                eval.add_constraint(sel.clone() * (state_next[k].clone() - state_curr[k].clone()));
            }
        }

        // --- Perm 3 (is_init_perm[3]): fresh derive hash, length 12, tag TAG_DERIVE ---
        {
            let sel = &is_init_perm[3];
            eval.add_constraint(sel.clone() * (state_next[0].clone() - E::F::from(M31(12))));
            eval.add_constraint(sel.clone() * (state_next[1].clone() - E::F::from(TAG_DERIVE)));
            for k in 2..CAPACITY {
                eval.add_constraint(sel.clone() * state_next[k].clone());
            }
            for k in 0..RATE {
                eval.add_constraint(
                    sel.clone() * (state_next[CAPACITY + k].clone() - w_rev_curr[k].clone()),
                );
            }
        }

        // --- Perm 4 (is_init_perm[4]): continue derive, absorb [rev[8], ctx...] ---
        {
            let sel = &is_init_perm[4];
            for k in 0..CAPACITY {
                eval.add_constraint(sel.clone() * (state_next[k].clone() - state_curr[k].clone()));
            }
            eval.add_constraint(
                sel.clone()
                    * (state_next[8].clone() - state_curr[8].clone() - w_rev_curr[8].clone()),
            );
            eval.add_constraint(
                sel.clone()
                    * (state_next[9].clone() - state_curr[9].clone() - w_ctx_curr[0].clone()),
            );
            eval.add_constraint(
                sel.clone()
                    * (state_next[10].clone() - state_curr[10].clone() - w_ctx_curr[1].clone()),
            );
            eval.add_constraint(
                sel.clone()
                    * (state_next[11].clone() - state_curr[11].clone() - w_ctx_curr[2].clone()),
            );
            for k in 12..STATE_WIDTH {
                eval.add_constraint(sel.clone() * (state_next[k].clone() - state_curr[k].clone()));
            }
        }

        // --- Perm 5 (is_init_perm[5]): C2 second squeeze — no-absorb continue ---
        {
            let sel = &is_init_perm[5];
            for k in 0..STATE_WIDTH {
                eval.add_constraint(sel.clone() * (state_next[k].clone() - state_curr[k].clone()));
            }
        }

        // --- Perm 6 (is_init_perm[6]): C3+C4 absorb start, length 27, tag TAG_AUTH, absorb rev[0..8] ---
        {
            let sel = &is_init_perm[6];
            eval.add_constraint(sel.clone() * (state_next[0].clone() - E::F::from(M31(27))));
            eval.add_constraint(sel.clone() * (state_next[1].clone() - E::F::from(TAG_AUTH)));
            for k in 2..CAPACITY {
                eval.add_constraint(sel.clone() * state_next[k].clone());
            }
            for k in 0..RATE {
                eval.add_constraint(
                    sel.clone() * (state_next[CAPACITY + k].clone() - w_rev_curr[k].clone()),
                );
            }
        }

        // --- Perm 7 (is_init_perm[7]): continue, absorb [rev[8], ctx, tx_hash[0..4]] ---
        {
            let sel = &is_init_perm[7];
            for k in 0..CAPACITY {
                eval.add_constraint(sel.clone() * (state_next[k].clone() - state_curr[k].clone()));
            }
            eval.add_constraint(
                sel.clone()
                    * (state_next[8].clone() - state_curr[8].clone() - w_rev_curr[8].clone()),
            );
            eval.add_constraint(
                sel.clone()
                    * (state_next[9].clone() - state_curr[9].clone() - w_ctx_curr[0].clone()),
            );
            eval.add_constraint(
                sel.clone()
                    * (state_next[10].clone() - state_curr[10].clone() - w_ctx_curr[1].clone()),
            );
            eval.add_constraint(
                sel.clone()
                    * (state_next[11].clone() - state_curr[11].clone() - w_ctx_curr[2].clone()),
            );
            eval.add_constraint(
                sel.clone()
                    * (state_next[12].clone() - state_curr[12].clone() - w_tx_hash_curr[0].clone()),
            );
            eval.add_constraint(
                sel.clone()
                    * (state_next[13].clone() - state_curr[13].clone() - w_tx_hash_curr[1].clone()),
            );
            eval.add_constraint(
                sel.clone()
                    * (state_next[14].clone() - state_curr[14].clone() - w_tx_hash_curr[2].clone()),
            );
            eval.add_constraint(
                sel.clone()
                    * (state_next[15].clone() - state_curr[15].clone() - w_tx_hash_curr[3].clone()),
            );
        }

        // --- Perm 8 (is_init_perm[8]): continue, absorb [tx_hash[4..9], domain[0..3]] ---
        {
            let sel = &is_init_perm[8];
            for k in 0..CAPACITY {
                eval.add_constraint(sel.clone() * (state_next[k].clone() - state_curr[k].clone()));
            }
            eval.add_constraint(
                sel.clone()
                    * (state_next[8].clone() - state_curr[8].clone() - w_tx_hash_curr[4].clone()),
            );
            eval.add_constraint(
                sel.clone()
                    * (state_next[9].clone() - state_curr[9].clone() - w_tx_hash_curr[5].clone()),
            );
            eval.add_constraint(
                sel.clone()
                    * (state_next[10].clone() - state_curr[10].clone() - w_tx_hash_curr[6].clone()),
            );
            eval.add_constraint(
                sel.clone()
                    * (state_next[11].clone() - state_curr[11].clone() - w_tx_hash_curr[7].clone()),
            );
            eval.add_constraint(
                sel.clone()
                    * (state_next[12].clone() - state_curr[12].clone() - w_tx_hash_curr[8].clone()),
            );
            eval.add_constraint(
                sel.clone()
                    * (state_next[13].clone() - state_curr[13].clone() - w_domain_curr[0].clone()),
            );
            eval.add_constraint(
                sel.clone()
                    * (state_next[14].clone() - state_curr[14].clone() - w_domain_curr[1].clone()),
            );
            eval.add_constraint(
                sel.clone()
                    * (state_next[15].clone() - state_curr[15].clone() - w_domain_curr[2].clone()),
            );
        }

        // --- Perm 9 (is_init_perm[9]): continue, absorb nonce ---
        {
            let sel = &is_init_perm[9];
            for k in 0..CAPACITY {
                eval.add_constraint(sel.clone() * (state_next[k].clone() - state_curr[k].clone()));
            }
            eval.add_constraint(
                sel.clone()
                    * (state_next[8].clone() - state_curr[8].clone() - w_nonce_curr[0].clone()),
            );
            eval.add_constraint(
                sel.clone()
                    * (state_next[9].clone() - state_curr[9].clone() - w_nonce_curr[1].clone()),
            );
            eval.add_constraint(
                sel.clone()
                    * (state_next[10].clone() - state_curr[10].clone() - w_nonce_curr[2].clone()),
            );
            for k in 11..STATE_WIDTH {
                eval.add_constraint(sel.clone() * (state_next[k].clone() - state_curr[k].clone()));
            }
        }

        // --- Perm 10 (is_init_perm[10]): C3+C4 second squeeze — no-absorb continue ---
        {
            let sel = &is_init_perm[10];
            for k in 0..STATE_WIDTH {
                eval.add_constraint(sel.clone() * (state_next[k].clone() - state_curr[k].clone()));
            }
        }

        // =====================================================================
        // Constraint 9: Output constraints (24 constraints)
        // =====================================================================
        for k in 0..ELEMENTS_PER_HASH {
            eval.add_constraint(
                is_output_idcom.clone()
                    * (state_curr[CAPACITY + k].clone() - E::F::from(pi.id_com[k])),
            );
        }
        for k in 0..ELEMENTS_PER_HASH {
            eval.add_constraint(
                is_output_target.clone()
                    * (state_curr[CAPACITY + k].clone() - E::F::from(pi.target[k])),
            );
        }
        for k in 0..ELEMENTS_PER_HASH {
            eval.add_constraint(
                is_output_rpcom.clone()
                    * (state_curr[CAPACITY + k].clone() - E::F::from(pi.rp_com[k])),
            );
        }

        eval
    }
}

/// Bit decompositions of the REV, salt and nonce overflow limbs (see
/// `limb_bits`).
struct OverflowBits<E: EvalAtRow> {
    rev: LimbBits<E>,
    salt: LimbBits<E>,
    nonce: LimbBits<E>,
}

impl<E: EvalAtRow> OverflowBits<E> {
    fn read(eval: &mut E) -> Self {
        Self {
            rev: LimbBits::read(eval, BYTES32_OVERFLOW_BITS),
            salt: LimbBits::read(eval, BYTES32_OVERFLOW_BITS),
            nonce: LimbBits::read(eval, DOMAIN_OVERFLOW_BITS),
        }
    }

    /// Every bit column is constant wherever `sel` is one.
    fn constrain_constant(&self, eval: &mut E, sel: &E::F) {
        for limb in [&self.rev, &self.salt, &self.nonce] {
            limb.constrain_constant(eval, sel);
        }
    }

    /// At `sel` each overflow limb equals its decomposition into bits.
    fn constrain_limbs(
        &self,
        eval: &mut E,
        sel: &E::F,
        w_rev: &[E::F],
        w_salt: &[E::F],
        w_nonce: &[E::F],
    ) {
        self.rev.constrain_limb(eval, sel, &w_rev[ELEMENTS_PER_BYTES32 - 1]);
        self.salt.constrain_limb(eval, sel, &w_salt[ELEMENTS_PER_BYTES32 - 1]);
        self.nonce.constrain_limb(eval, sel, &w_nonce[ELEMENTS_PER_DOMAIN - 1]);
    }
}

/// Helper: read `n` witness columns at offsets [0, 1], returning (curr, next) vectors.
fn read_witness_pair<E: EvalAtRow>(eval: &mut E, n: usize) -> (Vec<E::F>, Vec<E::F>) {
    let mut curr = Vec::with_capacity(n);
    let mut next = Vec::with_capacity(n);
    for _ in 0..n {
        let [c, nx] =
            eval.next_interaction_mask(stwo_constraint_framework::ORIGINAL_TRACE_IDX, [0, 1]);
        curr.push(c);
        next.push(nx);
    }
    (curr, next)
}

// =====================================================================
// Batch evaluator: single proof covering N transactions
// =====================================================================

/// Batch constraint evaluator for N-transaction tiled traces.
///
/// Key differences from `ZkAceEval`:
/// - Reads `is_tile_boundary` preprocessed column (col 36)
/// - Witness constancy relaxed at tile boundaries
/// - Output constraints bind to witness columns (not fixed PI constants)
/// - PI binding uses witness columns per tile (not a single PI object)
pub struct ZkAceBatchEval {
    pub log_size: u32,
    /// Per-tx public inputs (used for output binding at each tile's output rows).
    pub all_pis: Vec<ZkAcePublicInputs>,
    pub all_modes: Vec<ReplayMode>,
    pub num_txs: usize,
}

impl ZkAceBatchEval {
    pub fn new(
        all_pis: Vec<ZkAcePublicInputs>,
        all_modes: Vec<ReplayMode>,
        num_txs: usize,
        log_size: u32,
    ) -> Self {
        Self {
            log_size,
            all_pis,
            all_modes,
            num_txs,
        }
    }
}

impl FrameworkEval for ZkAceBatchEval {
    fn log_size(&self) -> u32 {
        self.log_size
    }

    fn max_constraint_log_degree_bound(&self) -> u32 {
        self.log_size + 1
    }

    fn evaluate<E: EvalAtRow>(&self, mut eval: E) -> E {
        use stwo::core::fields::m31::M31;

        // ── Read preprocessed columns (same as single-tx + is_tile_boundary) ──
        let rc: Vec<E::F> = (0..STATE_WIDTH)
            .map(|k| {
                eval.get_preprocessed_column(PreProcessedColumnId {
                    id: format!("rc_{k}"),
                })
            })
            .collect();
        let is_full = eval.get_preprocessed_column(PreProcessedColumnId {
            id: "is_full".into(),
        });
        let is_partial = eval.get_preprocessed_column(PreProcessedColumnId {
            id: "is_partial".into(),
        });
        let is_padding = eval.get_preprocessed_column(PreProcessedColumnId {
            id: "is_padding".into(),
        });
        let is_init_perm: Vec<E::F> = (0..NUM_PERMS)
            .map(|p| {
                eval.get_preprocessed_column(PreProcessedColumnId {
                    id: format!("is_init_perm_{p}"),
                })
            })
            .collect();
        let _is_output_idcom = eval.get_preprocessed_column(PreProcessedColumnId {
            id: "is_output_idcom".into(),
        });
        let _is_output_target = eval.get_preprocessed_column(PreProcessedColumnId {
            id: "is_output_target".into(),
        });
        let _is_output_rpcom = eval.get_preprocessed_column(PreProcessedColumnId {
            id: "is_output_rpcom".into(),
        });
        let is_padding_start = eval.get_preprocessed_column(PreProcessedColumnId {
            id: "is_padding_start".into(),
        });
        // Batch-only selectors
        let is_tile_boundary = eval.get_preprocessed_column(PreProcessedColumnId {
            id: "is_tile_boundary".into(),
        });
        let is_inter_tile_init = eval.get_preprocessed_column(PreProcessedColumnId {
            id: "is_inter_tile_init".into(),
        });
        let pi_id_com: Vec<E::F> = (0..ELEMENTS_PER_HASH)
            .map(|k| {
                eval.get_preprocessed_column(PreProcessedColumnId {
                    id: format!("pi_id_com_{k}"),
                })
            })
            .collect();
        let pi_tx_hash: Vec<E::F> = (0..ELEMENTS_PER_BYTES32)
            .map(|k| {
                eval.get_preprocessed_column(PreProcessedColumnId {
                    id: format!("pi_tx_hash_{k}"),
                })
            })
            .collect();
        let pi_domain: Vec<E::F> = (0..ELEMENTS_PER_DOMAIN)
            .map(|k| {
                eval.get_preprocessed_column(PreProcessedColumnId {
                    id: format!("pi_domain_{k}"),
                })
            })
            .collect();
        let pi_target: Vec<E::F> = (0..ELEMENTS_PER_HASH)
            .map(|k| {
                eval.get_preprocessed_column(PreProcessedColumnId {
                    id: format!("pi_target_{k}"),
                })
            })
            .collect();
        let pi_rp_com: Vec<E::F> = (0..ELEMENTS_PER_HASH)
            .map(|k| {
                eval.get_preprocessed_column(PreProcessedColumnId {
                    id: format!("pi_rp_com_{k}"),
                })
            })
            .collect();
        let is_linear = eval.get_preprocessed_column(PreProcessedColumnId {
            id: "is_linear".into(),
        });

        // ── Read main trace columns ──
        let mut state_curr: Vec<E::F> = Vec::with_capacity(STATE_WIDTH);
        let mut state_next: Vec<E::F> = Vec::with_capacity(STATE_WIDTH);
        for _k in 0..STATE_WIDTH {
            let [curr, next] =
                eval.next_interaction_mask(stwo_constraint_framework::ORIGINAL_TRACE_IDX, [0, 1]);
            state_curr.push(curr);
            state_next.push(next);
        }

        let x2: Vec<E::F> = (0..STATE_WIDTH).map(|_| eval.next_trace_mask()).collect();
        let x4: Vec<E::F> = (0..STATE_WIDTH).map(|_| eval.next_trace_mask()).collect();
        let x5: Vec<E::F> = (0..STATE_WIDTH).map(|_| eval.next_trace_mask()).collect();

        let (w_rev_curr, w_rev_next) = read_witness_pair::<E>(&mut eval, ELEMENTS_PER_BYTES32);
        let (w_salt_curr, w_salt_next) = read_witness_pair::<E>(&mut eval, ELEMENTS_PER_BYTES32);
        let (w_nonce_curr, w_nonce_next) = read_witness_pair::<E>(&mut eval, ELEMENTS_PER_DOMAIN);
        let (w_ctx_curr, w_ctx_next) = read_witness_pair::<E>(&mut eval, 3);
        let overflow_bits = OverflowBits::<E>::read(&mut eval);
        let (w_tx_hash_curr, w_tx_hash_next) =
            read_witness_pair::<E>(&mut eval, ELEMENTS_PER_BYTES32);
        let (w_domain_curr, w_domain_next) = read_witness_pair::<E>(&mut eval, ELEMENTS_PER_DOMAIN);

        // ── Constraints 1-3: permutation rows (same as single-tx) ──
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

        // ── TILE-LOCAL witness constancy inside active rows only ──
        let one_minus_boundary = E::F::from(M31(1))
            - is_tile_boundary.clone()
            - is_padding.clone()
            - is_padding_start.clone();
        for k in 0..ELEMENTS_PER_BYTES32 {
            eval.add_constraint(
                one_minus_boundary.clone() * (w_rev_next[k].clone() - w_rev_curr[k].clone()),
            );
        }
        for k in 0..ELEMENTS_PER_BYTES32 {
            eval.add_constraint(
                one_minus_boundary.clone() * (w_salt_next[k].clone() - w_salt_curr[k].clone()),
            );
        }
        for k in 0..ELEMENTS_PER_DOMAIN {
            eval.add_constraint(
                one_minus_boundary.clone() * (w_nonce_next[k].clone() - w_nonce_curr[k].clone()),
            );
        }
        for k in 0..3 {
            eval.add_constraint(
                one_minus_boundary.clone() * (w_ctx_next[k].clone() - w_ctx_curr[k].clone()),
            );
        }
        for k in 0..ELEMENTS_PER_BYTES32 {
            eval.add_constraint(
                one_minus_boundary.clone()
                    * (w_tx_hash_next[k].clone() - w_tx_hash_curr[k].clone()),
            );
        }
        for k in 0..ELEMENTS_PER_DOMAIN {
            eval.add_constraint(
                one_minus_boundary.clone() * (w_domain_next[k].clone() - w_domain_curr[k].clone()),
            );
        }
        overflow_bits.constrain_constant(&mut eval, &one_minus_boundary);

        // ── Constraint 7: PI binding via witness columns ──
        for k in 0..ELEMENTS_PER_BYTES32 {
            eval.add_constraint(
                is_inter_tile_init.clone() * (w_tx_hash_curr[k].clone() - pi_tx_hash[k].clone()),
            );
        }
        for k in 0..ELEMENTS_PER_DOMAIN {
            eval.add_constraint(
                is_inter_tile_init.clone() * (w_domain_curr[k].clone() - pi_domain[k].clone()),
            );
        }

        // C5: derivation context domain must match the public domain limb used in C1.
        // Note: binds only domain[0] (one M31 limb). The Groth16 backend binds the full Fr
        // element. Both are equivalent when domain is a canonical u64 ≤ 2^31-2 (single limb),
        // which is enforced by the API layer. If domain encoding ever requires >31 bits, this
        // constraint must be extended to cover all limbs.
        eval.add_constraint(
            is_inter_tile_init.clone() * (w_ctx_curr[1].clone() - w_domain_curr[0].clone()),
        );

        // Each tile's overflow limbs are their bit decompositions.
        overflow_bits.constrain_limbs(
            &mut eval,
            &is_inter_tile_init,
            &w_rev_curr,
            &w_salt_curr,
            &w_nonce_curr,
        );

        // ── Constraint 8: Boundary constraints (same as single-tx) ──
        // These reference witness columns, which are tile-local — correct.

        // Perm 0: fresh init, length 21, tag TAG_ID_COM
        {
            let sel = &is_init_perm[0];
            eval.add_constraint(sel.clone() * (state_next[0].clone() - E::F::from(M31(21))));
            eval.add_constraint(sel.clone() * (state_next[1].clone() - E::F::from(TAG_ID_COM)));
            for k in 2..CAPACITY {
                eval.add_constraint(sel.clone() * state_next[k].clone());
            }
            for k in 0..RATE {
                eval.add_constraint(
                    sel.clone() * (state_next[CAPACITY + k].clone() - w_rev_curr[k].clone()),
                );
            }
        }

        // ── Inter-tile perm 0 init (batch only) ──
        // At tile boundaries, the tile's first row IS the initial state.
        // Unlike is_init_perm[0] (which checks state_next), this checks
        // state_curr against the CURRENT tile's witness values.
        {
            let sel = &is_inter_tile_init;
            eval.add_constraint(sel.clone() * (state_curr[0].clone() - E::F::from(M31(21))));
            eval.add_constraint(sel.clone() * (state_curr[1].clone() - E::F::from(TAG_ID_COM)));
            for k in 2..CAPACITY {
                eval.add_constraint(sel.clone() * state_curr[k].clone());
            }
            for k in 0..RATE {
                eval.add_constraint(
                    sel.clone() * (state_curr[CAPACITY + k].clone() - w_rev_curr[k].clone()),
                );
            }
        }

        // Perm 1: continue, absorb [rev[8], salt[0..7]]
        {
            let sel = &is_init_perm[1];
            for k in 0..CAPACITY {
                eval.add_constraint(sel.clone() * (state_next[k].clone() - state_curr[k].clone()));
            }
            eval.add_constraint(
                sel.clone()
                    * (state_next[8].clone() - state_curr[8].clone() - w_rev_curr[8].clone()),
            );
            for i in 0..7 {
                eval.add_constraint(
                    sel.clone()
                        * (state_next[9 + i].clone()
                            - state_curr[9 + i].clone()
                            - w_salt_curr[i].clone()),
                );
            }
        }

        // Perm 2: continue, absorb [salt[7], salt[8], domain[0..3]]
        {
            let sel = &is_init_perm[2];
            for k in 0..CAPACITY {
                eval.add_constraint(sel.clone() * (state_next[k].clone() - state_curr[k].clone()));
            }
            eval.add_constraint(
                sel.clone()
                    * (state_next[8].clone() - state_curr[8].clone() - w_salt_curr[7].clone()),
            );
            eval.add_constraint(
                sel.clone()
                    * (state_next[9].clone() - state_curr[9].clone() - w_salt_curr[8].clone()),
            );
            eval.add_constraint(
                sel.clone()
                    * (state_next[10].clone() - state_curr[10].clone() - w_domain_curr[0].clone()),
            );
            eval.add_constraint(
                sel.clone()
                    * (state_next[11].clone() - state_curr[11].clone() - w_domain_curr[1].clone()),
            );
            eval.add_constraint(
                sel.clone()
                    * (state_next[12].clone() - state_curr[12].clone() - w_domain_curr[2].clone()),
            );
            for k in 13..STATE_WIDTH {
                eval.add_constraint(sel.clone() * (state_next[k].clone() - state_curr[k].clone()));
            }
        }

        // Perm 3: fresh derive, length 12, tag TAG_DERIVE
        {
            let sel = &is_init_perm[3];
            eval.add_constraint(sel.clone() * (state_next[0].clone() - E::F::from(M31(12))));
            eval.add_constraint(sel.clone() * (state_next[1].clone() - E::F::from(TAG_DERIVE)));
            for k in 2..CAPACITY {
                eval.add_constraint(sel.clone() * state_next[k].clone());
            }
            for k in 0..RATE {
                eval.add_constraint(
                    sel.clone() * (state_next[CAPACITY + k].clone() - w_rev_curr[k].clone()),
                );
            }
        }

        // Perm 4: continue derive, absorb [rev[8], ctx...]
        {
            let sel = &is_init_perm[4];
            for k in 0..CAPACITY {
                eval.add_constraint(sel.clone() * (state_next[k].clone() - state_curr[k].clone()));
            }
            eval.add_constraint(
                sel.clone()
                    * (state_next[8].clone() - state_curr[8].clone() - w_rev_curr[8].clone()),
            );
            eval.add_constraint(
                sel.clone()
                    * (state_next[9].clone() - state_curr[9].clone() - w_ctx_curr[0].clone()),
            );
            eval.add_constraint(
                sel.clone()
                    * (state_next[10].clone() - state_curr[10].clone() - w_ctx_curr[1].clone()),
            );
            eval.add_constraint(
                sel.clone()
                    * (state_next[11].clone() - state_curr[11].clone() - w_ctx_curr[2].clone()),
            );
            for k in 12..STATE_WIDTH {
                eval.add_constraint(sel.clone() * (state_next[k].clone() - state_curr[k].clone()));
            }
        }

        // Perm 5: C2 second squeeze — no-absorb continue
        {
            let sel = &is_init_perm[5];
            for k in 0..STATE_WIDTH {
                eval.add_constraint(sel.clone() * (state_next[k].clone() - state_curr[k].clone()));
            }
        }

        // Perm 6: C3+C4 absorb start, length 27, tag TAG_AUTH, absorb rev[0..8]
        {
            let sel = &is_init_perm[6];
            eval.add_constraint(sel.clone() * (state_next[0].clone() - E::F::from(M31(27))));
            eval.add_constraint(sel.clone() * (state_next[1].clone() - E::F::from(TAG_AUTH)));
            for k in 2..CAPACITY {
                eval.add_constraint(sel.clone() * state_next[k].clone());
            }
            for k in 0..RATE {
                eval.add_constraint(
                    sel.clone() * (state_next[CAPACITY + k].clone() - w_rev_curr[k].clone()),
                );
            }
        }

        // Perm 7: continue, absorb [rev[8], ctx, tx_hash[0..4]]
        {
            let sel = &is_init_perm[7];
            for k in 0..CAPACITY {
                eval.add_constraint(sel.clone() * (state_next[k].clone() - state_curr[k].clone()));
            }
            eval.add_constraint(
                sel.clone()
                    * (state_next[8].clone() - state_curr[8].clone() - w_rev_curr[8].clone()),
            );
            eval.add_constraint(
                sel.clone()
                    * (state_next[9].clone() - state_curr[9].clone() - w_ctx_curr[0].clone()),
            );
            eval.add_constraint(
                sel.clone()
                    * (state_next[10].clone() - state_curr[10].clone() - w_ctx_curr[1].clone()),
            );
            eval.add_constraint(
                sel.clone()
                    * (state_next[11].clone() - state_curr[11].clone() - w_ctx_curr[2].clone()),
            );
            eval.add_constraint(
                sel.clone()
                    * (state_next[12].clone() - state_curr[12].clone() - w_tx_hash_curr[0].clone()),
            );
            eval.add_constraint(
                sel.clone()
                    * (state_next[13].clone() - state_curr[13].clone() - w_tx_hash_curr[1].clone()),
            );
            eval.add_constraint(
                sel.clone()
                    * (state_next[14].clone() - state_curr[14].clone() - w_tx_hash_curr[2].clone()),
            );
            eval.add_constraint(
                sel.clone()
                    * (state_next[15].clone() - state_curr[15].clone() - w_tx_hash_curr[3].clone()),
            );
        }

        // Perm 8: continue, absorb [tx_hash[4..9], domain[0..3]]
        {
            let sel = &is_init_perm[8];
            for k in 0..CAPACITY {
                eval.add_constraint(sel.clone() * (state_next[k].clone() - state_curr[k].clone()));
            }
            eval.add_constraint(
                sel.clone()
                    * (state_next[8].clone() - state_curr[8].clone() - w_tx_hash_curr[4].clone()),
            );
            eval.add_constraint(
                sel.clone()
                    * (state_next[9].clone() - state_curr[9].clone() - w_tx_hash_curr[5].clone()),
            );
            eval.add_constraint(
                sel.clone()
                    * (state_next[10].clone() - state_curr[10].clone() - w_tx_hash_curr[6].clone()),
            );
            eval.add_constraint(
                sel.clone()
                    * (state_next[11].clone() - state_curr[11].clone() - w_tx_hash_curr[7].clone()),
            );
            eval.add_constraint(
                sel.clone()
                    * (state_next[12].clone() - state_curr[12].clone() - w_tx_hash_curr[8].clone()),
            );
            eval.add_constraint(
                sel.clone()
                    * (state_next[13].clone() - state_curr[13].clone() - w_domain_curr[0].clone()),
            );
            eval.add_constraint(
                sel.clone()
                    * (state_next[14].clone() - state_curr[14].clone() - w_domain_curr[1].clone()),
            );
            eval.add_constraint(
                sel.clone()
                    * (state_next[15].clone() - state_curr[15].clone() - w_domain_curr[2].clone()),
            );
        }

        // Perm 9: continue, absorb nonce
        {
            let sel = &is_init_perm[9];
            for k in 0..CAPACITY {
                eval.add_constraint(sel.clone() * (state_next[k].clone() - state_curr[k].clone()));
            }
            eval.add_constraint(
                sel.clone()
                    * (state_next[8].clone() - state_curr[8].clone() - w_nonce_curr[0].clone()),
            );
            eval.add_constraint(
                sel.clone()
                    * (state_next[9].clone() - state_curr[9].clone() - w_nonce_curr[1].clone()),
            );
            eval.add_constraint(
                sel.clone()
                    * (state_next[10].clone() - state_curr[10].clone() - w_nonce_curr[2].clone()),
            );
            for k in 11..STATE_WIDTH {
                eval.add_constraint(sel.clone() * (state_next[k].clone() - state_curr[k].clone()));
            }
        }

        // Perm 10: C3+C4 second squeeze — no-absorb continue
        {
            let sel = &is_init_perm[10];
            for k in 0..STATE_WIDTH {
                eval.add_constraint(sel.clone() * (state_next[k].clone() - state_curr[k].clone()));
            }
        }

        // ── Constraint 9: Output constraints ──
        for k in 0..ELEMENTS_PER_HASH {
            eval.add_constraint(
                _is_output_idcom.clone()
                    * (state_curr[CAPACITY + k].clone() - pi_id_com[k].clone()),
            );
        }
        for k in 0..ELEMENTS_PER_HASH {
            eval.add_constraint(
                _is_output_target.clone()
                    * (state_curr[CAPACITY + k].clone() - pi_target[k].clone()),
            );
        }
        for k in 0..ELEMENTS_PER_HASH {
            eval.add_constraint(
                _is_output_rpcom.clone()
                    * (state_curr[CAPACITY + k].clone() - pi_rp_com[k].clone()),
            );
        }

        eval
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use stwo::core::fields::m31::M31;

    fn sample_public_inputs() -> ZkAcePublicInputs {
        ZkAcePublicInputs {
            id_com: [
                M31(1),
                M31(2),
                M31(3),
                M31(4),
                M31(5),
                M31(6),
                M31(7),
                M31(8),
            ],
            tx_hash: [
                M31(10),
                M31(20),
                M31(30),
                M31(40),
                M31(50),
                M31(60),
                M31(70),
                M31(80),
                M31(0),
            ],
            domain: [M31(99), M31(0), M31(0)],
            target: [
                M31(5),
                M31(6),
                M31(7),
                M31(8),
                M31(9),
                M31(10),
                M31(11),
                M31(12),
            ],
            rp_com: [
                M31(50),
                M31(60),
                M31(70),
                M31(80),
                M31(90),
                M31(100),
                M31(110),
                M31(120),
            ],
        }
    }

    #[test]
    fn eval_has_correct_log_size() {
        let pi = sample_public_inputs();
        let eval = ZkAceEval::new(pi, ReplayMode::NonceRegistry);
        assert_eq!(eval.log_size(), LOG_TRACE_SIZE);
    }

    #[test]
    fn constraint_degree_bound() {
        let pi = sample_public_inputs();
        let eval = ZkAceEval::new(pi, ReplayMode::NonceRegistry);
        assert_eq!(eval.max_constraint_log_degree_bound(), LOG_TRACE_SIZE + 1);
    }
}
