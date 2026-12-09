//! Protocol constants for ACE Runtime.
//!
//! All values correspond to the runtime's consensus and proving parameters.

/// Slot duration in milliseconds (wall-clock mapping in `SlotClock`: `elapsed / SLOT_DURATION_MS`).
/// A block's slot is its height, and the node paces one height per
/// `BLOCK_INTERVAL_MS`, so a slot lasts one block interval; slot-to-time
/// conversions (daily risk windows, governance epochs, RPC `slot_duration_ms`)
/// rely on the two being equal.
/// Keep `ace-portal` `VITE_ACE_SLOT_DURATION_MS` in sync when this changes.
/// Orphan block pool handles gossipsub delays without needing longer slots.
#[cfg(feature = "devnet")]
pub const SLOT_DURATION_MS: u64 = 500;
#[cfg(not(feature = "devnet"))]
pub const SLOT_DURATION_MS: u64 = 500;

/// Builder window: number of slots the designated builder has to submit a
/// valid finality certificate before being slashed. (K in the paper)
pub const K_BUILDER_SLOTS: u64 = 3;

/// Backup window: number of additional slots after builder timeout for a
/// backup prover to submit a proof. (K' in the paper)
pub const K_BACKUP_SLOTS: u64 = 3;

/// Maximum proof-bundle entries accepted by the STARK verifier.
///
/// This limits individual proof bundles, NOT the number of transactions per
/// block.
pub const MAX_PROOF_BUNDLE_ENTRIES: usize = 1_536;

/// Maximum transactions per block.
///
/// Derived from first-principles throughput modelling on 32-core server
/// hardware (Aptos-class c5a.16xlarge):
///
///   Pure native transfers (in-memory, rayon parallel):
///     ~136,000 tx/slot → 340,000 TPS
///   Mixed workload (60% native + 20% SVM + 20% EVM):
///     ~50,000–120,000 tx/slot
///   Persistent storage (RocksDB + NVMe):
///     ~30,000–75,000 tx/slot
///
/// 80,000 is the cap — not the target.  Actual throughput is determined by
/// execution speed and I/O.  This value avoids being an artificial bottleneck
/// while staying within the network propagation budget of a 10–25 Gbps NIC
/// (80,000 × ~300 B/tx ≈ 24 MB/block at 2.5 blocks/s ≈ 60 MB/s).
pub const MAX_TXS_PER_BLOCK: usize = 80_000;

/// Initial transaction budget for the first proposal. The adaptive proposal
/// builder adjusts this budget each round based on measured execution time,
/// targeting `PROPOSAL_BUILD_TARGET_MS`.
///
/// Keep this below MAX so an idle reset does not immediately ship a full
/// MAX-tx first block before AR-ACE prefetch has converged. Raised 256 → 600
/// → 800 → 1000 → 1200 → 1600 on the 2026-09-15 hunts: under-target growth
/// is `tx_count * 3/2`, so INITIAL 1600 reaches MAX 2000 on the first healthy
/// packed block.
pub const PROPOSAL_TX_INITIAL_BUDGET: usize = 1600;

/// Maximum wall-clock time (ms) allowed for compact-proposal transaction
/// reconstruction (all TxFetch attempts combined).  Devnet: 2/3 of
/// PROPOSE_TIMEOUT_MS, leaving the remaining third for block validation and
/// vote exchange; non-devnet: see below.  The node enforces this as an absolute deadline; any retry
/// that would start after the deadline is abandoned immediately.
///
/// Both the node (reconstruction deadline) and the P2P service (channel
/// TTL cleanup) use this constant; keep them in sync.
#[cfg(feature = "devnet")]
pub const TX_FETCH_RECONSTRUCT_BUDGET_MS: u64 = PROPOSE_TIMEOUT_MS * 2 / 3; // ~3 333 ms
/// Non-devnet: 8 000 ms, the value the testnet ran
/// until 2026-11-24; a reconstruction finishing after the propose window only
/// loses that round.
#[cfg(not(feature = "devnet"))]
pub const TX_FETCH_RECONSTRUCT_BUDGET_MS: u64 = 8_000;

/// Maximum number of TxFetch retry attempts for compact-proposal reconstruction.
///
/// This is an upper bound on retries; the node-side absolute deadline
/// (TX_FETCH_RECONSTRUCT_BUDGET_MS) will stop further attempts before this
/// count is reached if the budget is exhausted.  Changing this value requires
/// reviewing TX_FETCH_PER_ATTEMPT_TIMEOUT_MS to confirm the budget is still
/// respected in practice.
pub const COMPACT_TX_FETCH_MAX_RETRIES: u8 = 3;

/// Per-attempt libp2p network timeout for a single TxFetch request.
///
/// Strategy: devnet keeps the original 5 000 ms (proven stable); non-devnet
/// uses 5 000 ms as well (2026-11-25), within the 8 000 ms total budget.
///
/// Note: on devnet, 3 × 5 000 ms = 15 000 ms > TX_FETCH_RECONSTRUCT_BUDGET_MS
/// (~3 333 ms).  This is intentional — the per-attempt value is not required
/// to satisfy max_retries × per_attempt ≤ budget.  The node-side absolute
/// deadline (TX_FETCH_RECONSTRUCT_BUDGET_MS) enforces the hard bound across
/// all attempts and will abandon reconstruction before the retry count is
/// exhausted if the budget runs out first.
#[cfg(feature = "devnet")]
pub const TX_FETCH_PER_ATTEMPT_TIMEOUT_MS: u64 = 5_000;
#[cfg(not(feature = "devnet"))]
pub const TX_FETCH_PER_ATTEMPT_TIMEOUT_MS: u64 = 5_000;

/// Number of consecutive zero-tx proposals before the budget is reset to
/// `PROPOSAL_TX_INITIAL_BUDGET` on the next non-empty block.
///
/// After a long idle period the proposer's budget may sit at MAX.  For PQC
/// workloads, large first blocks can force validators to fetch full credentials
/// during compact-proposal reconstruction.  Resetting the budget after an idle
/// streak keeps the first loaded block conservatively sized; AR-ACE prefetch
/// then has time to converge before the budget grows.
pub const IDLE_RESET_EMPTY_THRESHOLD: u32 = 10;

/// Normal operating floor for the adaptive proposal budget after a compact
/// proposal miss.  Moderate misses (hit_rate 70–85%) reduce budget but not
/// below this value; only a streak of severe misses (≥ SEVERE_MISS_STREAK_THRESHOLD)
/// is allowed to drop further to PROPOSAL_TX_EMERGENCY_FLOOR.
pub const PROPOSAL_TX_NORMAL_FLOOR: usize = 320;

/// Emergency floor for the adaptive proposal budget.  Only reached after
/// SEVERE_MISS_STREAK_THRESHOLD consecutive severe compact-proposal misses.
/// Semantically equivalent to the former INITIAL_BUDGET role in miss paths;
/// PROPOSAL_TX_INITIAL_BUDGET is retained for cold-start / build_ms / round>0
/// paths unchanged.
pub const PROPOSAL_TX_EMERGENCY_FLOOR: usize = 256;

/// Number of consecutive severe compact-proposal misses (hit_rate < 70% while
/// EWMA also < 85%) required before the budget is dropped to EMERGENCY_FLOOR.
pub const SEVERE_MISS_STREAK_THRESHOLD: u32 = 3;

/// Number of consecutive healthy compact-proposal blocks required before the
/// budget is allowed to increment by BUDGET_RECOVERY_STEP toward MAX_BUDGET.
/// "Healthy" requires: hit_rate_ewma >= 95%, round == 0, mempool not empty.
pub const HEALTHY_STREAK_THRESHOLD: u32 = 4;

/// Blocks to freeze the budget after any downward adjustment.  During this
/// window the EWMA and streak counters continue updating; only the budget
/// write is suppressed to prevent multiple rapid adjustments on the same miss
/// cluster.
pub const BUDGET_COOLDOWN_BLOCKS: u32 = 8;

/// EWMA smoothing factor for compact-proposal hit rate.  α = 0.2 weights the
/// last ~4–5 blocks while keeping the estimate stable against single-block
/// spikes.
pub const HIT_RATE_EWMA_ALPHA: f64 = 0.2;

/// Budget increment per healthy recovery step.
///
/// Raised 64 → 128 so a loaded 3-node run reaches `PROPOSAL_TX_MAX_BUDGET`
/// within a few healthy streaks instead of spending most of a 40 s hunt
/// climbing from INITIAL.
pub const BUDGET_RECOVERY_STEP: usize = 128;

/// Hard upper bound for the adaptive proposal budget. Even if execution is
/// fast, the budget never exceeds this. Validators must ALSO execute the
/// entire block at commit time, so this must leave room for:
///   propose_execute + network + vote_exchange + commit_execute < round_timeout
///
/// Measured on devnet (3 nodes, 500ms BLOCK_INTERVAL):
///   Local 3-node hunt (2026-09-15): MAX 2000 + offer 4800 is the sweet spot —
///   pack p50 at cap (2000), chain ~3660–3900, build_ms ~146, round0 100%,
///   compact ewma 99. Raising MAX to 2400 filled larger packs but stretched
///   elapsed to ~531–591 ms so chain TPS did not improve (and offer 5600
///   overloaded admission + degraded compact hit_rate). Keep 2000 until
///   compact reconstruction / TxFetch hit-rate, not pack size, is the limiter.
/// Adaptive growth (1.5× per local propose when build_ms is under target)
/// climbs from INITIAL toward this cap. Raise further only if hit_rate_ewma
/// stays ≥ 95% and round0 stays 100%.
pub const PROPOSAL_TX_MAX_BUDGET: usize = 2000;

/// Consensus-wide hard limit on transactions that a validator will execute
/// while validating a proposal.
///
/// `MAX_TXS_PER_BLOCK` remains the serialization/container safety limit.  It
/// must not be used as an execution budget: accepting an 80,000-transaction
/// proposal while honest proposers are capped at 2,000 lets a Byzantine leader
/// force every validator far beyond the measured round-time budget.
pub const MAX_CONSENSUS_EXECUTION_TXS: usize = PROPOSAL_TX_MAX_BUDGET;

/// Target wall-clock time (ms) for `execute_block_preview`.
/// Must fit comfortably inside a sub-slot budget so compact propagation,
/// validation, vote exchange, and commit-time execution do not spill into a
/// Tendermint timeout cascade. Kept under the 500 ms devnet interval;
/// measured build_ms at 2000-tx packs is ~125–150 ms, so 300 ms leaves
/// headroom without inviting oversize packs.
pub const PROPOSAL_BUILD_TARGET_MS: u64 = 300;

/// Maximum native transaction payload (bytes).
///
/// Sized so a testnet encrypted-NFT envelope (up to 512 KiB) plus the SVM
/// invoke header still deserializes. User-facing file cap is smaller because
/// hybrid-KEM JSON wrap expands the plaintext.
pub const MAX_NATIVE_TX_PAYLOAD_BYTES: usize = 768 * 1024;

/// Maximum native transaction wire size (payload + attestation) for mempool/RPC.
pub const MAX_NATIVE_TX_WIRE_BYTES: usize = 1024 * 1024;

/// Maximum binary block size admitted by the runtime.
///
/// Sized for up to 80,000 transactions at ~300 bytes each (≈ 24 MB) plus
/// header overhead, with headroom for outlier payloads.
///
/// P2P size ladder (see also ace-p2p TxFetch / consensus DirectVote caps):
/// - this block body cap: 32 MiB
/// - TxFetch response: 8 MiB
/// - consensus DirectVote / CompactProposal: 512 KiB
pub const MAX_BLOCK_BYTES: usize = 32 * 1024 * 1024; // 32 MiB

/// Maximum serialized P2P message size.
///
/// Derived from `MAX_BLOCK_BYTES` rather than chosen independently: the largest
/// legitimate message is one block plus the finality certificate and framing
/// that travel with it in a block-sync response. The previous 64 MiB was double
/// what any valid message needs, and every byte of that headroom is memory a
/// peer can make this node allocate before the message can be rejected.
pub const MAX_P2P_MESSAGE_BYTES: usize = MAX_BLOCK_BYTES + P2P_MESSAGE_OVERHEAD_BYTES;

/// Room above `MAX_BLOCK_BYTES` for the finality certificate, envelope and
/// serialization overhead carried alongside a block.
pub const P2P_MESSAGE_OVERHEAD_BYTES: usize = 8 * 1024 * 1024; // 8 MiB

/// BFT quorum numerator (2/3 supermajority).
pub const QUORUM_NUMERATOR: u64 = 2;

/// BFT quorum denominator.
pub const QUORUM_DENOMINATOR: u64 = 3;

/// Maximum builder timeout in milliseconds: K * SLOT_DURATION_MS.
pub const BUILDER_TIMEOUT_MS: u64 = K_BUILDER_SLOTS * SLOT_DURATION_MS;

/// Maximum total timeout (builder + backup) in milliseconds.
pub const TOTAL_TIMEOUT_MS: u64 = (K_BUILDER_SLOTS + K_BACKUP_SLOTS) * SLOT_DURATION_MS;

/// Tendermint propose timeout in milliseconds.
/// Devnet keeps a multi-slot safety margin but fails compact-proposal
/// reconstruction fast enough that a miss does not create a 10s+ TPS hole.
/// Mainnet and testnet: 8s (3s voided rounds at 1,400 TPS).
/// Set to 8000ms on devnet: under 500 TPS load the proposer occasionally
/// needs >5s to build and broadcast, causing spurious round=0 timeouts that
/// flood the mempool and disrupt nonce state. 8s provides headroom without
/// meaningfully slowing round-miss recovery.
#[cfg(feature = "devnet")]
pub const PROPOSE_TIMEOUT_MS: u64 = 8000;
#[cfg(not(feature = "devnet"))]
pub const PROPOSE_TIMEOUT_MS: u64 = 8000;

/// Tendermint prevote timeout in milliseconds.
/// Devnet keeps several 500 ms slots of slack without turning each round miss
/// into a long empty window.
#[cfg(feature = "devnet")]
pub const PREVOTE_TIMEOUT_MS: u64 = 2500;
#[cfg(not(feature = "devnet"))]
pub const PREVOTE_TIMEOUT_MS: u64 = 2500;

/// Tendermint precommit timeout in milliseconds.
/// Devnet mirrors prevote timeout.
#[cfg(feature = "devnet")]
pub const PRECOMMIT_TIMEOUT_MS: u64 = 2500;
#[cfg(not(feature = "devnet"))]
pub const PRECOMMIT_TIMEOUT_MS: u64 = 2500;

/// Per-round timeout increase in milliseconds (Tendermint).
pub const TIMEOUT_DELTA_MS: u64 = 200;

/// Minimum block interval in milliseconds (Tendermint).
/// After committing a block, the node waits at least this long before
/// starting the next height. This paces block production independently
/// of the round timeout parameters.
///
/// Devnet hunt (2026-09-15): 500 ms + MAX 2000 + offer 4800 remains the
/// sweet spot (chain p50 ~3809, pack p50 at cap). Cutting to 400 ms sped
/// elapsed to ~409 ms but average packs fell to ~1729 so chain TPS stayed
/// flat/slightly worse; offer 5200 at 400 ms also hurt compact hit_rate.
#[cfg(feature = "devnet")]
pub const BLOCK_INTERVAL_MS: u64 = 500;
#[cfg(not(feature = "devnet"))]
pub const BLOCK_INTERVAL_MS: u64 = 500;

/// Commit-wait timeout in milliseconds (Tendermint).
/// After reaching ⅔ precommits, the node waits this long to collect
/// additional precommits before advancing to the next height.
/// This improves commit certificate completeness for the next proposer.
/// Devnet: 50ms — with faster heartbeat (100ms) and plaintext gossip,
/// late precommits arrive quickly; 200ms was excessive and added a
/// fixed per-block tax that hurt multi-node throughput.
#[cfg(feature = "devnet")]
pub const COMMIT_WAIT_MS: u64 = 20;
#[cfg(not(feature = "devnet"))]
pub const COMMIT_WAIT_MS: u64 = 200;

/// GPU parallelism factor for proof generation.
///
/// 1,024 reflects data-centre GPUs (A100 / H100 class).  The previous value
/// of 128 corresponded to consumer RTX 4090 hardware.
pub const GPU_THREAD_PARALLELISM: usize = 1_024;

/// Mock proof size in bytes (used by MockProver for deterministic test proofs).
pub const MOCK_PROOF_BYTES: usize = 256;

/// Checks whether a quorum is reached given votes and total stake.
///
/// Tendermint safety requires a **strict** supermajority: any two quorums must
/// intersect in more than `1/3` of total stake. That is `votes / total > 2/3`,
/// not `>=`. With `>=`, three equal-stake validators can form two quorums of
/// exactly `2/3` that intersect in only `1/3`, so one Byzantine voter can help
/// commit conflicting blocks.
///
/// Returns `false` for zero total stake (empty validator set).
#[inline]
pub fn has_quorum(votes: u64, total_stake: u64) -> bool {
    if total_stake == 0 {
        return false;
    }
    // votes / total_stake > QUORUM_NUMERATOR / QUORUM_DENOMINATOR
    // Rewritten to avoid floating-point: votes * DENOM > NUM * total_stake
    // Use u128 to prevent overflow with large stake values.
    (votes as u128) * (QUORUM_DENOMINATOR as u128)
        > (QUORUM_NUMERATOR as u128) * (total_stake as u128)
}

/// Testnet chain id. The testnet keeps its history, so a rule that changes what an existing transaction does
/// takes effect there only from an activation slot.
const TESTNET_CHAIN_ID: u32 = 122_766;

/// Testnet slot from which the 2026-11-20 execution rules apply. Slot 0: the testnet restarts from a new genesis
/// with the standard Poseidon2 migration and is configured like mainnet, so it applies these rules from genesis.
const TESTNET_RULES_2026_11_20_SLOT: Option<u64> = Some(0);

/// Whether the execution rules decided on 2026-11-20 apply to a transaction signed under `domain`.
/// Every other chain starts with them.
pub fn rules_2026_11_20_active(domain: &crate::types::attestation::Domain) -> bool {
    domain.chain_id != TESTNET_CHAIN_ID
        || TESTNET_RULES_2026_11_20_SLOT.is_some_and(|activation| u64::from(domain.slot) >= activation)
}

/// Testnet slot from which the 2026-11-21 execution rules apply.
/// Slot 0: the testnet restarts from a new genesis and applies these rules from genesis, like mainnet.
const TESTNET_RULES_2026_11_21_SLOT: Option<u64> = Some(0);

/// Whether the execution rules decided on 2026-11-21 apply under `domain`: a transaction's signed domain, or
/// `Domain::new(chain_id, block slot)` for a rule about the block. Every other chain starts with them.
pub fn rules_2026_11_21_active(domain: &crate::types::attestation::Domain) -> bool {
    domain.chain_id != TESTNET_CHAIN_ID
        || TESTNET_RULES_2026_11_21_SLOT.is_some_and(|activation| u64::from(domain.slot) >= activation)
}

/// Mainnet chain id.
const MAINNET_CHAIN_ID: u32 = 122_776;

/// Mainnet and testnet slots from which atomic cross-VM batches (`OP_ATOMIC_BATCH`)
/// apply. None on both: a batch lets a ZK-ACE proof authorize EVM, TVM,
/// SVM and Move calls, and that wider authorization opens only after a dedicated security review (decided
/// 2026-11-23). Set the mainnet slot once the review has passed.
const MAINNET_ATOMIC_BATCH_SLOT: Option<u64> = None;
const TESTNET_ATOMIC_BATCH_SLOT: Option<u64> = None;

/// Whether atomic cross-VM batches apply to a transaction signed under `domain`: from their activation slot on
/// mainnet and testnet, from genesis on any other (development) chain.
pub fn atomic_batch_active(domain: &crate::types::attestation::Domain) -> bool {
    let activation = match domain.chain_id {
        MAINNET_CHAIN_ID => MAINNET_ATOMIC_BATCH_SLOT,
        TESTNET_CHAIN_ID => TESTNET_ATOMIC_BATCH_SLOT,
        _ => Some(0),
    };
    activation.is_some_and(|activation| u64::from(domain.slot) >= activation)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_quorum_exact_two_thirds_is_not_enough() {
        // Strict `>` : 2/3 of 3 is not a quorum (Tendermint intersection).
        assert!(!has_quorum(2, 3));
        assert!(!has_quorum(4, 6));
        assert!(has_quorum(67, 100));
    }

    #[test]
    fn test_quorum_below_threshold() {
        assert!(!has_quorum(1, 3));
        assert!(!has_quorum(66, 100));
    }

    #[test]
    fn test_quorum_above_threshold() {
        assert!(has_quorum(3, 3));
        assert!(has_quorum(100, 100));
    }

    /// 2026-11-21: non-devnet builds had 400 ms slots but 1,000 ms blocks, so every
    /// slot-to-time conversion on mainnet was off by a factor of 2.5.
    #[test]
    fn slot_duration_equals_block_interval() {
        assert_eq!(SLOT_DURATION_MS, BLOCK_INTERVAL_MS);
    }

    /// Mainnet and testnet blocks every 500 ms with 2.5 s
    /// prevote and precommit timeouts, 8 s propose timeout and an 8 s TxFetch budget
    /// (5 s per attempt); with 1 s vote timeouts one short node stall voided the round,
    /// and at 1,400 TPS a proposal 5.3 s late and a 2 s TxFetch budget voided rounds.
    #[cfg(not(feature = "devnet"))]
    #[test]
    fn mainnet_timing_is_500_ms_blocks_with_2500_ms_vote_timeouts() {
        assert_eq!(BLOCK_INTERVAL_MS, 500);
        assert_eq!(PREVOTE_TIMEOUT_MS, 2500);
        assert_eq!(PRECOMMIT_TIMEOUT_MS, 2500);
        assert_eq!(PROPOSE_TIMEOUT_MS, 8000);
        assert_eq!(TX_FETCH_RECONSTRUCT_BUDGET_MS, 8000);
        assert_eq!(TX_FETCH_PER_ATTEMPT_TIMEOUT_MS, 5000);
    }

    #[test]
    fn test_timeout_constants() {
        assert_eq!(BUILDER_TIMEOUT_MS, K_BUILDER_SLOTS * SLOT_DURATION_MS);
        assert_eq!(
            TOTAL_TIMEOUT_MS,
            (K_BUILDER_SLOTS + K_BACKUP_SLOTS) * SLOT_DURATION_MS
        );
        assert_eq!(MAX_PROOF_BUNDLE_ENTRIES, 1_536);
        assert_eq!(MAX_TXS_PER_BLOCK, 80_000);
        assert_eq!(MAX_CONSENSUS_EXECUTION_TXS, PROPOSAL_TX_MAX_BUDGET);
        assert_eq!(MAX_BLOCK_BYTES, 32 * 1024 * 1024);
        // Kept tied to the block limit rather than pinned to its own constant:
        // if MAX_BLOCK_BYTES moves, this must move with it or block sync breaks.
        assert_eq!(
            MAX_P2P_MESSAGE_BYTES,
            MAX_BLOCK_BYTES + P2P_MESSAGE_OVERHEAD_BYTES
        );
        assert!(
            MAX_P2P_MESSAGE_BYTES > MAX_BLOCK_BYTES,
            "a full block plus its certificate must fit in one P2P message"
        );
    }

    #[test]
    fn test_quorum_zero_stake() {
        // Empty validator set must never reach quorum
        assert!(!has_quorum(0, 0));
        assert!(!has_quorum(1, 0));
    }

    #[test]
    fn test_quorum_no_overflow() {
        // Values near u64::MAX that would overflow with plain u64 multiplication
        assert!(has_quorum(u64::MAX, u64::MAX)); // 100% > ⅔
        assert!(!has_quorum(0, u64::MAX)); // 0% < ⅔
                                           // Boundary with large values
        let total = u64::MAX / 3;
        assert!(has_quorum(total, total)); // 100% > ⅔
        assert!(!has_quorum(1, u64::MAX)); // ε% < ⅔
    }

    /// The reset testnet applies the 2026-11-20 and 2026-11-21 rules from genesis, like mainnet.
    #[test]
    fn testnet_applies_the_2026_11_20_and_2026_11_21_rules_from_genesis() {
        use crate::types::attestation::Domain;
        for chain_id in [122_776, TESTNET_CHAIN_ID, 1] {
            assert!(rules_2026_11_20_active(&Domain::new(chain_id, 0)));
            assert!(rules_2026_11_21_active(&Domain::new(chain_id, 0)));
        }
    }
}
