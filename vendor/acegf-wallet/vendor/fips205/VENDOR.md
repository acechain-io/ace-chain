# Vendored fips205 0.4.1

IntegrityChain FIPS 205 (SLH-DSA) crate, vendored for ACE Chain.

- Source: https://crates.io/crates/fips205/0.4.1
- Pin: `zeroize = "=1.8.2"` (avoid edition2024-only zeroize 1.9+ on Rust 1.83)
- Features used by ACE: `slh_dsa_sha2_128s`, `default-rng`
- NIST vector test suite omitted from this vendor tree to keep the checkout small; upstream tests remain on crates.io / GitHub.
