//! Solana → ACE **solana-light** port toolkit.
//!
//! - [`ids`] — ACE program ids + Solana mainnet constants for mapping  
//! - [`pda`] — ACE PDA domain helpers (`ace-svm:pda:v1:`)  
//! - [`ix`] — System/Token payload encoders + deploy/invoke wire helpers  
//! - [`lint`] / [`codemod`] — scan and safely rewrite common Solana constants  
//! - [`rpc`] — wallet-signed `ace_submitSignedPayload` helpers  
//!
//! CLI: `ace-svm-light` (`lint`, `fix`, `pda`, `encode`, `deploy`, `invoke`).
//!
//! See `docs/SVM_SOLANA_LIGHT_PORT_TOOLING.md`.

pub mod codemod;
pub mod ids;
pub mod ix;
pub mod lint;
pub mod pda;
pub mod rpc;

pub use ids::{NFT_PROGRAM_ID, SYSTEM_PROGRAM_ID, TOKEN_PROGRAM_ID};
pub use pda::{find_program_address, find_with_strings, PDA_DOMAIN};
