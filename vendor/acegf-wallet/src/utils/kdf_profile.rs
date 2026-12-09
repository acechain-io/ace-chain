// src/utils/kdf_profile.rs
//
// Build-time Argon2id cost profile.
//
// Why this exists
// ---------------
// Argon2 parameters are part of the key derivation, not a tunable knob. The
// derived base key unseals the REV32 blob encoded in the mnemonic, so generate
// / seal always use [`ACTIVE`]. Unseal tries ACTIVE first, then [`FALLBACK`],
// so a testnet `kdf-dev` build can still open a mnemonic sealed under prod
// (and vice versa). A wrong passphrase still fails as `InvalidPassphrase`.
//
// Every consumer of this crate — the Chrome extension (WASM), the Flutter app
// (FFI on iOS/Android), and the backend — must therefore be built with the same
// profile for a given environment. Two things guard against getting that wrong:
//
//   1. PROD is the default. `kdf-dev` is an explicit opt-*down*, so forgetting
//      a build flag yields the strong profile, never the weak one. This matters
//      because the build scripts pass `--no-default-features`, which would
//      silently drop a cargo *default* feature — hence the cfg-inversion below
//      rather than a `default = ["kdf-prod"]` entry in Cargo.toml.
//
//   2. The active profile is exported at runtime (`acegf_kdf_profile_wasm` /
//      `acegf_kdf_profile`). A mismatch presents to the user as "my passphrase
//      stopped working", which points at entirely the wrong cause; comparing
//      the two descriptors turns that into a one-second diagnosis.
//
// Choosing the numbers
// --------------------
// PROD follows RFC 9106's second recommended option (t=3, m=64 MiB) with p=1.
// p stays at 1 deliberately: no consumer can use threads (WASM in an extension
// has no SharedArrayBuffer, and the Flutter FFI calls are single-threaded), so
// p>1 buys no parallelism while splitting the same m into shallower lanes.
//
// Raising m is worth more than raising t: memory is the attacker's bottleneck
// (it caps how many guesses a GPU can run in parallel), whereas time is the
// resource they can most easily buy more of.
//
// DEV exists only so test and CI runs are not dominated by KDF time. It is
// roughly 16x cheaper to attack and must never ship to users.

/// A complete, self-describing Argon2id cost profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfProfile {
    /// Short profile name, e.g. "prod" or "dev".
    pub name: &'static str,
    /// Memory cost in KiB.
    pub m_cost: u32,
    /// Time cost (number of passes).
    pub t_cost: u32,
    /// Parallelism (lanes).
    pub p_cost: u32,
    /// Derived key length in bytes.
    pub out_len: usize,
}

impl KdfProfile {
    /// Stable, comparable one-line descriptor.
    ///
    /// Clients log this at startup; two builds that disagree on this string
    /// will derive different addresses from the same mnemonic.
    pub fn descriptor(&self) -> String {
        format!(
            "argon2id:v19:{}:m={},t={},p={},len={}",
            self.name, self.m_cost, self.t_cost, self.p_cost, self.out_len
        )
    }
}

/// Production profile — RFC 9106 second recommended option, p=1.
pub const PROD: KdfProfile = KdfProfile {
    name: "prod",
    m_cost: 65536, // 64 MiB
    t_cost: 3,
    p_cost: 1,
    out_len: 32,
};

/// Development / CI profile — fast, deliberately weak. Never ship this.
pub const DEV: KdfProfile = KdfProfile {
    name: "dev",
    m_cost: 4096, // 4 MiB
    t_cost: 3,
    p_cost: 1,
    out_len: 32,
};

/// The profile compiled into this build.
///
/// Selected by the `kdf-dev` cargo feature. Absent that feature — including
/// under `--no-default-features` — this is [`PROD`].
#[cfg(feature = "kdf-dev")]
pub const ACTIVE: KdfProfile = DEV;

/// The profile compiled into this build. See the `kdf-dev` variant above.
#[cfg(not(feature = "kdf-dev"))]
pub const ACTIVE: KdfProfile = PROD;

/// The other compiled-in cost profile. Unseal tries ACTIVE first, then this,
/// so a testnet `kdf-dev` Portal can still open mnemonics sealed under prod
/// (extension / older Portal) and vice versa. Seal/generate stay on ACTIVE.
#[cfg(feature = "kdf-dev")]
pub const FALLBACK: KdfProfile = PROD;

#[cfg(not(feature = "kdf-dev"))]
pub const FALLBACK: KdfProfile = DEV;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn descriptor_is_stable_and_distinguishes_profiles() {
        assert_eq!(
            PROD.descriptor(),
            "argon2id:v19:prod:m=65536,t=3,p=1,len=32"
        );
        assert_ne!(PROD.descriptor(), DEV.descriptor());
    }

    #[test]
    fn prod_meets_the_owasp_2024_floor() {
        // OWASP's weakest accepted Argon2id config is m=12 MiB, t=3, p=1.
        // Guard against someone "temporarily" lowering PROD below that.
        assert!(PROD.m_cost >= 12 * 1024);
        assert!(PROD.t_cost >= 3);
    }

    #[test]
    fn every_profile_derives_a_256_bit_key() {
        for profile in [PROD, DEV] {
            assert_eq!(profile.out_len, 32, "{} changed key length", profile.name);
        }
    }
}
