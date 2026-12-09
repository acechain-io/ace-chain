//! Cryptographic operations for ACE Runtime.
//!
//! - [`sig_algo`]: PQC-ready multi-algorithm signature abstraction
//! - [`hkdf_derive`]: Generic HKDF-SHA256 helpers
//! - [`attestation`]: Attestation signing and verification
//! - [`proof`]: ZK proof system trait with mock implementation

pub mod attestation;
pub mod hkdf_derive;
pub mod legacy;
pub mod native_identity;
pub mod proof;
pub mod sig_algo;
pub mod zk_auth;

pub use attestation::{
    auth_public_key_from_seed, make_credential, verify_attestation, verify_credential,
    verify_payload_binding,
};
pub use hkdf_derive::{build_vault_context, derive_key_raw, hkdf_expand_with_context};
pub use legacy::{
    idcom_xid, legacy_idcom_btc, legacy_idcom_btc_script, legacy_idcom_evm, legacy_idcom_solana,
    legacy_idcom_tron, register_address_message, xaddress_hash,
};
pub use native_identity::{
    decode_native_address, decode_native_address_any, encode_native_address,
    looks_like_native_address, network_for_chain_id, parse_account_id_loose, parse_account_id_str,
    NativeAddressError, NativeNetwork, ACE_NATIVE_ID_DOMAIN,
};
#[cfg(feature = "test-utils")]
pub use proof::MockProver;
#[cfg(feature = "prover")]
pub use proof::StarkProver;
#[cfg(feature = "stark")]
pub use proof::StarkVerifierOnly;
#[cfg(any(feature = "stark", feature = "test-utils"))]
pub use proof::{derive_public_inputs, PrivateWitness, ProofProducer, ProofReplayMode};
pub use proof::{AlwaysInvalidProver, ProofVerifier};
pub use sig_algo::{SignatureAlgorithm, TaggedPubkey, TaggedSignature};

/// Prefix the wallet's generic message signing functions put before every message
/// (`GENERIC_MESSAGE_PREFIX` in `vendor/acegf-wallet/src/lib.rs`, used by its WASM and FFI bindings). A
/// transaction credential preimage starts with its algorithm tag and has a fixed length,
/// so no generic signature verifies as a credential. Verifiers of wallet-signed messages
/// check the signature over [`generic_message`].
pub const GENERIC_MESSAGE_PREFIX: &[u8] = b"ace/msg/v1\0";

/// The bytes a generic wallet signature over `message` covers.
pub fn generic_message(message: &[u8]) -> Vec<u8> {
    [GENERIC_MESSAGE_PREFIX, message].concat()
}
pub use zk_auth::{verify_zk_auth, verify_zk_auth_for_idcom, zk_bound_id_com, zk_domain_u64};
