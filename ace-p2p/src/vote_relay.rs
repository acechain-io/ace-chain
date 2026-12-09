//! Directed relay of consensus messages across missing validator links.
//!
//! Consensus messages travel only over direct connections, so a validator
//! that is not connected to the voter (or proposer) never sees its message.
//! Origin DirectVote uses a √V overlay so each voter sends O(√V) messages
//! instead of O(V). First-hop neighbours then forward along an arithmetic
//! progression, covering the set in two hops. Missing TCP links are still
//! filled by the designated common-neighbour rule below.
//!
//! Flooding every first-seen message to every validator would restore O(V³)
//! traffic. Instead each validator announces the validators it is connected
//! to, and for every missing link `origin → target` exactly one common
//! neighbour — the one with the smallest idcom — forwards the message. Extra
//! missing-link traffic is proportional to the number of missing links.
//!
//! Relay is two-hop: only messages received straight from their origin are
//! forwarded, so relays never chain.

use std::collections::{HashMap, HashSet};

/// Origin DirectVote degree on a sorted-idcom ring.
///
/// `V ≤ 8`: send to every other validator (full mesh). Larger sets use
/// `clamp(2√V, 8, 32)` so origin work stays O(√V) while two overlay hops
/// still cover the ring.
pub fn overlay_degree(validator_count: usize) -> usize {
    match validator_count {
        0 | 1 => 0,
        2..=8 => validator_count - 1,
        n => {
            let sqrt = (n as f64).sqrt().ceil() as usize;
            (2 * sqrt).clamp(8, 32).min(n - 1)
        }
    }
}

/// First-hop overlay neighbours of `self_idx` among `n` validators.
pub fn overlay_origin_indices(self_idx: usize, n: usize, degree: usize) -> Vec<usize> {
    if n <= 1 || degree == 0 {
        return Vec::new();
    }
    let d = degree.min(n - 1);
    (1..=d).map(|off| (self_idx + off) % n).collect()
}

/// Second-hop overlay targets: first-hop neighbour `self_idx` of `origin_idx`
/// forwards along `+ degree, + 2·degree, …` until the origin.
pub fn overlay_relay_indices(
    self_idx: usize,
    origin_idx: usize,
    n: usize,
    degree: usize,
) -> Vec<usize> {
    if n <= 1 || degree == 0 || self_idx == origin_idx {
        return Vec::new();
    }
    let d = degree.min(n - 1);
    let offset = (self_idx + n - origin_idx) % n;
    if offset == 0 || offset > d {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut hop = d;
    while hop < n {
        let idx = (self_idx + hop) % n;
        if idx == origin_idx {
            break;
        }
        out.push(idx);
        hop = hop.saturating_add(d);
    }
    out
}

/// Sorted copy of validator idcoms (ring order for the overlay).
pub fn sorted_idcoms(idcoms: impl IntoIterator<Item = [u8; 32]>) -> Vec<[u8; 32]> {
    let mut vals: Vec<[u8; 32]> = idcoms.into_iter().collect();
    vals.sort_unstable();
    vals
}

/// Region-aware ring order: group by region label, then idcom within
/// each region. Empty / missing region sorts first as `""` so unlabeled sets
/// match [`sorted_idcoms`]. Same-region validators become adjacent on the ring,
/// so √V two-hop overlays (V>8) cross oceans O(regions) times instead of
/// randomly.
pub fn sorted_idcoms_with_regions(
    entries: impl IntoIterator<Item = ([u8; 32], Option<String>)>,
) -> Vec<[u8; 32]> {
    let mut items: Vec<([u8; 32], String)> = entries
        .into_iter()
        .map(|(id, region)| (id, region.unwrap_or_default()))
        .collect();
    items.sort_unstable_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
    items.into_iter().map(|(id, _)| id).collect()
}

/// Origin overlay destinations as idcoms. Empty when `local` is not in `sorted`.
pub fn overlay_origin_idcoms(local: [u8; 32], sorted: &[[u8; 32]]) -> Vec<[u8; 32]> {
    let n = sorted.len();
    let Some(self_idx) = sorted.iter().position(|id| *id == local) else {
        return Vec::new();
    };
    overlay_origin_indices(self_idx, n, overlay_degree(n))
        .into_iter()
        .map(|idx| sorted[idx])
        .collect()
}

/// Second-hop overlay destinations as idcoms.
pub fn overlay_relay_idcoms(
    local: [u8; 32],
    origin: [u8; 32],
    sorted: &[[u8; 32]],
) -> Vec<[u8; 32]> {
    let n = sorted.len();
    let Some(self_idx) = sorted.iter().position(|id| *id == local) else {
        return Vec::new();
    };
    let Some(origin_idx) = sorted.iter().position(|id| *id == origin) else {
        return Vec::new();
    };
    overlay_relay_indices(self_idx, origin_idx, n, overlay_degree(n))
        .into_iter()
        .map(|idx| sorted[idx])
        .collect()
}

/// Kind tag used to dedupe relayed messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RelayKind {
    Prevote,
    Precommit,
    Proposal,
}

/// Identity of a relayable message: `(kind, height, round, origin, block_hash)`.
pub type RelayKey = (RelayKind, u64, u32, [u8; 32], [u8; 32]);

#[derive(Default)]
pub struct VoteRelay {
    /// Validator idcom → validator idcoms it reports as directly connected.
    neighbors: HashMap<[u8; 32], HashSet<[u8; 32]>>,
    seen: HashSet<RelayKey>,
    highest_height: u64,
}

impl VoteRelay {
    /// Record the validator neighbours announced by (or observed for) `validator`.
    pub fn set_neighbors(
        &mut self,
        validator: [u8; 32],
        neighbors: impl IntoIterator<Item = [u8; 32]>,
    ) {
        self.neighbors
            .insert(validator, neighbors.into_iter().collect());
    }

    /// Forget validators that left the known set.
    pub fn retain_validators(&mut self, known: &HashSet<[u8; 32]>) {
        self.neighbors.retain(|id, _| known.contains(id));
    }

    /// Whether `key` would be accepted by [`Self::mark_seen`]; does not mutate.
    pub fn is_fresh(&self, key: &RelayKey) -> bool {
        key.1.saturating_add(2) >= self.highest_height && !self.seen.contains(key)
    }

    /// Record `key` as first-seen (after height windowing). Returns false when
    /// the message is stale or a duplicate.
    pub fn mark_seen(&mut self, key: RelayKey) -> bool {
        let (_, height, _, _, _) = key;
        if height.saturating_add(2) < self.highest_height {
            return false;
        }
        if height > self.highest_height {
            self.highest_height = height;
            let floor = height.saturating_sub(2);
            self.seen.retain(|(_, h, ..)| *h >= floor);
        }
        self.seen.insert(key)
    }

    /// Choose which directly connected validators to forward `key` to.
    ///
    /// `local` is this validator; `from` is the idcom of the peer that
    /// delivered the message; `connected` lists this node's validator peers.
    /// Returns indices into `connected`.
    pub fn targets(
        &mut self,
        key: RelayKey,
        local: [u8; 32],
        from: Option<[u8; 32]>,
        connected: &[[u8; 32]],
    ) -> Vec<usize> {
        if !self.mark_seen(key) {
            return Vec::new();
        }
        self.missing_link_targets(key.3, local, from, connected)
    }

    /// Missing-link fill-in. Caller must already have [`Self::mark_seen`].
    pub fn missing_link_targets(
        &mut self,
        origin: [u8; 32],
        local: [u8; 32],
        from: Option<[u8; 32]>,
        connected: &[[u8; 32]],
    ) -> Vec<usize> {
        if from != Some(origin) || origin == local {
            return Vec::new();
        }
        self.set_neighbors(local, connected.iter().copied());

        let mut out = Vec::new();
        for (index, target) in connected.iter().enumerate() {
            if *target == origin {
                continue;
            }
            // A target that has not announced its neighbours yet is left to
            // direct delivery; relaying blind would flood during startup.
            let Some(target_neighbors) = self.neighbors.get(target) else {
                continue;
            };
            if target_neighbors.contains(&origin)
                || self
                    .neighbors
                    .get(&origin)
                    .is_some_and(|n| n.contains(target))
            {
                continue;
            }
            // Designated relayer: smallest idcom among validators linked to
            // both origin and target. `local` qualifies by construction.
            let relayer = target_neighbors
                .iter()
                .copied()
                .chain(std::iter::once(local))
                .filter(|candidate| {
                    *candidate == local
                        || self
                            .neighbors
                            .get(candidate)
                            .is_some_and(|n| n.contains(&origin))
                })
                .min();
            if relayer == Some(local) {
                out.push(index);
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u8) -> [u8; 32] {
        [n; 32]
    }

    fn key(origin: u8) -> RelayKey {
        (RelayKind::Prevote, 10, 0, id(origin), [7; 32])
    }

    #[test]
    fn exactly_one_common_neighbour_relays_a_missing_link() {
        // Origin 5 is linked to 1 and 2; target 9 is linked to 1 and 2 but not 5.
        let setup = |local: u8| {
            let mut relay = VoteRelay::default();
            relay.set_neighbors(id(5), [id(1), id(2)]);
            relay.set_neighbors(id(9), [id(1), id(2)]);
            relay.set_neighbors(id(1), [id(5), id(9)]);
            relay.set_neighbors(id(2), [id(5), id(9)]);
            relay.targets(key(5), id(local), Some(id(5)), &[id(5), id(9)])
        };
        assert_eq!(setup(1), vec![1]);
        assert!(setup(2).is_empty());
    }

    #[test]
    fn full_mesh_and_relayed_copies_are_not_forwarded() {
        let mut relay = VoteRelay::default();
        relay.set_neighbors(id(9), [id(1), id(5)]);
        assert!(relay
            .targets(key(5), id(1), Some(id(5)), &[id(5), id(9)])
            .is_empty());

        let mut relay = VoteRelay::default();
        relay.set_neighbors(id(9), [id(1)]);
        // Received from a relayer, not the origin: two-hop only.
        assert!(relay
            .targets(key(5), id(1), Some(id(2)), &[id(2), id(9)])
            .is_empty());
    }

    #[test]
    fn duplicates_and_stale_heights_are_dropped() {
        let mut relay = VoteRelay::default();
        relay.set_neighbors(id(9), [id(1)]);
        assert_eq!(
            relay.targets(key(5), id(1), Some(id(5)), &[id(5), id(9)]),
            vec![1]
        );
        assert!(relay
            .targets(key(5), id(1), Some(id(5)), &[id(5), id(9)])
            .is_empty());
        let newer = (RelayKind::Prevote, 20, 0, id(5), [7; 32]);
        relay.targets(newer, id(1), Some(id(5)), &[id(5), id(9)]);
        assert!(relay
            .targets(key(6), id(1), Some(id(6)), &[id(6), id(9)])
            .is_empty());
    }

    fn overlay_covers_all(n: usize) {
        let degree = overlay_degree(n);
        let origin = 0usize;
        let mut seen = vec![false; n];
        seen[origin] = true;
        for hop in overlay_origin_indices(origin, n, degree) {
            seen[hop] = true;
            for second in overlay_relay_indices(hop, origin, n, degree) {
                seen[second] = true;
            }
        }
        let missing: Vec<usize> = seen
            .iter()
            .enumerate()
            .filter_map(|(i, ok)| (!ok).then_some(i))
            .collect();
        assert!(
            missing.is_empty(),
            "overlay n={n} degree={degree} missed {missing:?}"
        );
    }

    #[test]
    fn overlay_degree_is_full_mesh_for_small_sets() {
        assert_eq!(overlay_degree(0), 0);
        assert_eq!(overlay_degree(1), 0);
        assert_eq!(overlay_degree(2), 1);
        assert_eq!(overlay_degree(8), 7);
        assert_eq!(overlay_degree(9), 8);
        let d100 = overlay_degree(100);
        assert!(d100 >= 8 && d100 <= 32, "d100={d100}");
        assert_eq!(d100, 20);
    }

    #[test]
    fn overlay_two_hops_cover_the_ring() {
        for n in [2, 3, 8, 9, 10, 16, 17, 32, 64, 100, 128] {
            overlay_covers_all(n);
        }
    }

    #[test]
    fn overlay_idcoms_follow_sorted_ring_order() {
        let local = id(3);
        let origin = id(1);
        let sorted = sorted_idcoms([id(5), id(1), id(3), id(9)]);
        assert_eq!(sorted, vec![id(1), id(3), id(5), id(9)]);
        // n=4 ≤ 8: origin send is full mesh minus self.
        let from_local = overlay_origin_idcoms(local, &sorted);
        assert_eq!(from_local, vec![id(5), id(9), id(1)]);
        // First hop of origin=id(1) (index 0) at local=id(3) (index 1):
        // offset 1, degree 3, next hops are empty because +3 wraps to origin.
        assert!(overlay_relay_idcoms(local, origin, &sorted).is_empty());
    }

    #[test]
    fn region_aware_sort_groups_then_idcom() {
        let a = id(1);
        let b = id(2);
        let c = id(3);
        let d = id(4);
        let sorted = sorted_idcoms_with_regions([
            (b, Some("na".into())),
            (a, Some("eu".into())),
            (d, Some("na".into())),
            (c, Some("eu".into())),
        ]);
        // eu before na; within eu id1 then id3; within na id2 then id4.
        assert_eq!(sorted, vec![a, c, b, d]);
        // No regions → same as byte-order sort.
        let plain = sorted_idcoms_with_regions([
            (d, None),
            (b, None),
            (a, None),
            (c, None),
        ]);
        assert_eq!(plain, sorted_idcoms([a, b, c, d]));
    }

    #[test]
    fn overlay_second_hop_is_arithmetic_progression() {
        // n=16, degree=8: origin 0 sends 1..=8; validator 1 relays 9.
        assert_eq!(overlay_degree(16), 8);
        assert_eq!(
            overlay_origin_indices(0, 16, 8),
            (1..=8).collect::<Vec<_>>()
        );
        assert_eq!(overlay_relay_indices(1, 0, 16, 8), vec![9]);
        assert_eq!(overlay_relay_indices(8, 0, 16, 8), Vec::<usize>::new());
        assert!(overlay_relay_indices(9, 0, 16, 8).is_empty());
    }
}
