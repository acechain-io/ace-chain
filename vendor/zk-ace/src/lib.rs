#![cfg_attr(feature = "stwo", feature(portable_simd, slice_ptr_get))]

// Core modules (backend-agnostic)
pub mod aggregation;
pub mod errors;
pub mod traits;
pub mod types;

// Stwo Circle STARK backend (post-quantum secure)
#[cfg(feature = "stwo")]
pub mod stwo;

// Consensus hashing is also used by verifiers that cannot compile the SIMD prover.
// Both feature sets load the same field encodings and Poseidon implementation.
#[cfg(all(feature = "poseidon", not(feature = "stwo")))]
pub mod stwo {
    pub mod types;
    pub mod native {
        pub mod hash;
    }
}

// Higher-level modules (feature-gated to active backend)
#[cfg(feature = "stwo")]
pub mod api;
#[cfg(feature = "stwo")]
pub mod replay;

// Re-exports
pub use errors::ZkAceError;
pub use traits::ZkAceEngine;
pub use types::{PublicInputs, ReplayMode};

#[cfg(feature = "stwo")]
pub use stwo::StwoEngine;

// Top-level re-exports for Stwo sub-modules (consumed by ace-runtime).
// These allow `zk_ace::native`, `zk_ace::prover`, etc. without the `stwo::` prefix.
#[cfg(feature = "stwo")]
pub use stwo::batch;
#[cfg(feature = "stwo")]
pub use stwo::native;
#[cfg(feature = "stwo")]
pub use stwo::prover;
#[cfg(feature = "stwo")]
pub use stwo::serde_utils;
#[cfg(feature = "stwo")]
pub use stwo::verifier;
