//! Salted claim commitments for selective disclosure.
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{VcError, VcResult};
use crate::jcs;

pub const CLAIM_DOMAIN: &[u8] = b"ace-vc-claim-v1";
pub const ROOT_DOMAIN: &[u8] = b"ace-vc-claim-root-v1";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ClaimEntry {
    pub id: String,
    pub value: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClaimCommitment {
    pub id: String,
    pub commitment: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Zeroize, ZeroizeOnDrop)]
pub struct ClaimSalt {
    pub id: String,
    pub salt: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DisclosedClaim {
    pub id: String,
    pub value: Value,
    pub salt: String,
}

pub fn commit_claim(id: &str, value: &Value, salt: &[u8; 32]) -> VcResult<[u8; 32]> {
    let canonical = jcs::canonicalize(value)?;
    let mut hasher = Sha256::new();
    hasher.update(CLAIM_DOMAIN);
    hasher.update(id.as_bytes());
    hasher.update([0u8]);
    hasher.update(salt);
    hasher.update([0u8]);
    hasher.update(canonical.as_bytes());
    Ok(hasher.finalize().into())
}

pub fn claim_root(commitments: &[ClaimCommitment]) -> VcResult<[u8; 32]> {
    let mut sorted = commitments.to_vec();
    // Same order as the browser (`claims.ts`), which compares UTF-16 code units.
    sorted.sort_by(|a, b| jcs::cmp_utf16(&a.id, &b.id));
    for w in sorted.windows(2) {
        if w[0].id == w[1].id {
            return Err(VcError::Serialization(format!(
                "duplicate claim id {}",
                w[0].id
            )));
        }
    }
    let mut hasher = Sha256::new();
    hasher.update(ROOT_DOMAIN);
    for c in &sorted {
        hasher.update(c.id.as_bytes());
        hasher.update([0u8]);
        let bytes = hex::decode(&c.commitment)
            .map_err(|_| VcError::Serialization("bad commitment hex".into()))?;
        if bytes.len() != 32 {
            return Err(VcError::Serialization("commitment must be 32 bytes".into()));
        }
        hasher.update(&bytes);
    }
    Ok(hasher.finalize().into())
}

pub fn seal_claims(
    claims: &[ClaimEntry],
    rng: &mut impl rand::RngCore,
) -> VcResult<(Vec<ClaimCommitment>, Vec<ClaimSalt>)> {
    let mut commitments = Vec::with_capacity(claims.len());
    let mut salts = Vec::with_capacity(claims.len());
    let mut seen = std::collections::BTreeSet::new();
    for claim in claims {
        if !seen.insert(claim.id.clone()) {
            return Err(VcError::Serialization(format!(
                "duplicate claim id {}",
                claim.id
            )));
        }
        let mut salt = [0u8; 32];
        rng.fill_bytes(&mut salt);
        let commitment = commit_claim(&claim.id, &claim.value, &salt)?;
        commitments.push(ClaimCommitment {
            id: claim.id.clone(),
            commitment: hex::encode(commitment),
        });
        salts.push(ClaimSalt {
            id: claim.id.clone(),
            salt: hex::encode(salt),
        });
        salt.zeroize();
    }
    // The browser and ace-sdk/vc list claims by UTF-16 code units, as `claim_root` orders them.
    commitments.sort_by(|a, b| jcs::cmp_utf16(&a.id, &b.id));
    salts.sort_by(|a, b| jcs::cmp_utf16(&a.id, &b.id));
    Ok((commitments, salts))
}

pub fn verify_disclosures(
    commitments: &[ClaimCommitment],
    disclosed: &[DisclosedClaim],
) -> VcResult<()> {
    let map: std::collections::BTreeMap<&str, &ClaimCommitment> =
        commitments.iter().map(|c| (c.id.as_str(), c)).collect();
    let mut seen = std::collections::BTreeSet::new();
    for d in disclosed {
        if !seen.insert(d.id.as_str()) {
            return Err(VcError::DisclosureInvalid);
        }
        let expected = map
            .get(d.id.as_str())
            .ok_or_else(|| VcError::MissingClaim(d.id.clone()))?;
        let salt_bytes = hex::decode(&d.salt).map_err(|_| VcError::DisclosureInvalid)?;
        if salt_bytes.len() != 32 {
            return Err(VcError::DisclosureInvalid);
        }
        let mut salt = [0u8; 32];
        salt.copy_from_slice(&salt_bytes);
        let got = commit_claim(&d.id, &d.value, &salt)?;
        if hex::encode(got) != expected.commitment {
            return Err(VcError::ClaimMismatch(d.id.clone()));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;
    use serde_json::json;

    /// Fixed vector shared with `ace-portal/src/lib/vc/jcs.test.ts`.
    #[test]
    fn claim_root_matches_shared_vector() {
        let raw = include_str!("../tests/claim_root_vectors.json");
        let vectors: Vec<Value> = serde_json::from_str(raw).unwrap();
        for v in &vectors {
            let commitments: Vec<ClaimCommitment> =
                serde_json::from_value(v["commitments"].clone()).unwrap();
            let root = claim_root(&commitments).unwrap();
            assert_eq!(hex::encode(root), v["root"].as_str().unwrap(), "{}", v["name"]);
        }
    }

    #[test]
    fn sealed_claims_are_listed_in_utf16_order() {
        // U+FF61 sorts before U+1F600 by UTF-8 bytes, after it by UTF-16 code units (the surrogate D83D).
        let mut rng = rand::rngs::StdRng::seed_from_u64(1);
        let claims = vec![
            ClaimEntry {
                id: "\u{FF61}".into(),
                value: json!(1),
            },
            ClaimEntry {
                id: "\u{1F600}".into(),
                value: json!(2),
            },
        ];
        let (comms, salts) = seal_claims(&claims, &mut rng).unwrap();
        let order = ["\u{1F600}", "\u{FF61}"];
        let comm_ids: Vec<&str> = comms.iter().map(|c| c.id.as_str()).collect();
        let salt_ids: Vec<&str> = salts.iter().map(|s| s.id.as_str()).collect();
        assert_eq!(comm_ids, order);
        assert_eq!(salt_ids, order);
    }

    #[test]
    fn seal_and_disclose() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(1);
        let claims = vec![
            ClaimEntry {
                id: "family_name".into(),
                value: json!("Doe"),
            },
            ClaimEntry {
                id: "age_over_18".into(),
                value: json!(true),
            },
        ];
        let (comms, salts) = seal_claims(&claims, &mut rng).unwrap();
        let _ = claim_root(&comms).unwrap();
        let disclosed = vec![DisclosedClaim {
            id: "age_over_18".into(),
            value: json!(true),
            salt: salts
                .iter()
                .find(|s| s.id == "age_over_18")
                .unwrap()
                .salt
                .clone(),
        }];
        verify_disclosures(&comms, &disclosed).unwrap();
        let bad = vec![DisclosedClaim {
            id: "age_over_18".into(),
            value: json!(false),
            salt: disclosed[0].salt.clone(),
        }];
        assert!(verify_disclosures(&comms, &bad).is_err());
    }
}
