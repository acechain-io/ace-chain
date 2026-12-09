#![allow(dead_code)]

use ace_te::{
    decrypt_share, derive_member_keypair, encrypt, Committee, DecapsKey, Envelope, Member,
    ShareItem,
};
use sha2::{Digest, Sha256};

pub const CHAIN_ID: u32 = 122_756;
pub const PERIOD: u64 = 7;
pub const GENESIS: [u8; 32] = [0x6E; 32];

/// A validator as the node knows it: `index` is `Validator.index`, deliberately unrelated to
/// the `id_com` order.
pub struct TestValidator {
    pub index: u32,
    pub id_com: [u8; 32],
    pub dk: DecapsKey,
}

pub struct Fixture {
    pub committee: Committee,
    pub validators: Vec<TestValidator>,
}

impl Fixture {
    pub fn new(n: usize) -> Self {
        Self::with(n, GENESIS, CHAIN_ID, PERIOD, 0)
    }

    /// `salt` changes every member's root, giving an unrelated committee. All members carry
    /// keys registered for `period`.
    pub fn with(n: usize, genesis: [u8; 32], chain_id: u32, period: u64, salt: u8) -> Self {
        let mut validators = Vec::new();
        let mut members = Vec::new();
        for i in 0..n {
            let root: [u8; 32] = Sha256::digest([b"root".as_slice(), &[i as u8, salt]].concat()).into();
            let id_com: [u8; 32] = Sha256::digest([b"id_com".as_slice(), &[i as u8, salt]].concat()).into();
            let (ek, dk) = derive_member_keypair(&root, &genesis, chain_id, period);
            // Stand-in for an ML-DSA-44 public key (1312 bytes); ace-te only commits to it.
            let signing_pubkey = vec![i as u8 ^ salt; 1312];
            members.push(Member { id_com, signing_pubkey, ek, key_period: period });
            validators.push(TestValidator { index: i as u32, id_com, dk });
        }
        let committee = Committee::new(genesis, chain_id, members).unwrap();
        Fixture { committee, validators }
    }

    pub fn dk_at(&self, position: u8) -> &DecapsKey {
        let id = &self.committee.members()[usize::from(position) - 1].id_com;
        &self.validators.iter().find(|v| &v.id_com == id).unwrap().dk
    }

    pub fn encrypt(&self, k: &[u8; 32], payload: &[u8]) -> Envelope {
        encrypt(&self.committee, [0xAB; 32], 5, 0, k, payload).unwrap()
    }

    /// Every member's honest answer.
    pub fn responses(&self, env: &Envelope) -> Vec<(u8, ShareItem)> {
        (1..=self.committee.n() as u8)
            .map(|x| (x, decrypt_share(&self.committee, x, self.dk_at(x), env).unwrap()))
            .collect()
    }
}

pub fn any_payload(_: &[u8]) -> bool {
    true
}

/// All `r`-element subsets of `0..n`.
pub fn subsets(n: usize, r: usize) -> Vec<Vec<usize>> {
    fn go(start: usize, n: usize, r: usize, cur: &mut Vec<usize>, out: &mut Vec<Vec<usize>>) {
        if cur.len() == r {
            out.push(cur.clone());
            return;
        }
        for i in start..n {
            cur.push(i);
            go(i + 1, n, r, cur, out);
            cur.pop();
        }
    }
    let mut out = Vec::new();
    go(0, n, r, &mut Vec::new(), &mut out);
    out
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn sha(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}
