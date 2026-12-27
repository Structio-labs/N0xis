// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Which instructions name an address, for every address code names: three flat lists.
//!
//! It was a `BTreeMap<u64, Vec<u64>>`. On a PE of 86 MB that is 1.4 million lists of three
//! addresses each, and putting them together from the disk was half of what one
//! `decomp pseudo` cost.

use std::ops::Range;

/// For each address code names, the instructions that name it, in the order the sweep met
/// them.
///
/// The addresses go up, none twice, and every one has a run of its own: a lookup is a
/// search in halves, and a list out of order would answer "nothing names it" of an address
/// code names. So nothing outside makes one but [`XrefEdges::of_pairs`], which sorts, and
/// [`XrefEdges::from_lists`], which refuses.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct XrefEdges {
    targets: Vec<u64>,
    /// Where the run of each target ends in `from`; it begins where the one before ends.
    ends: Vec<u64>,
    from: Vec<u64>,
}

impl XrefEdges {
    /// From `(address named, instruction naming it)`, in the order the runs are to have.
    pub fn of_pairs(mut pairs: Vec<(u64, u64)>) -> Self {
        // Stable: a run keeps the order of the sweep.
        pairs.sort_by_key(|&(target, _)| target);
        let distinct = pairs.chunk_by(|a, b| a.0 == b.0).count();
        let mut edges = XrefEdges { targets: Vec::with_capacity(distinct), ends: Vec::with_capacity(distinct), from: Vec::with_capacity(pairs.len()) };
        for run in pairs.chunk_by(|a, b| a.0 == b.0) {
            edges.targets.push(run[0].0);
            edges.from.extend(run.iter().map(|&(_, from)| from));
            edges.ends.push(edges.from.len() as u64);
        }
        edges
    }

    /// The lists [`XrefEdges::lists`] gave. `None` where they are not lists it can give: the
    /// addresses do not go up, a run is empty or ends before it begins, or the runs are not
    /// all of `from`.
    pub fn from_lists(targets: Vec<u64>, ends: Vec<u64>, from: Vec<u64>) -> Option<Self> {
        let go_up = |list: &[u64]| list.is_sorted_by(|a, b| a < b);
        let runs_add_up = ends.len() == targets.len() && ends.first() != Some(&0) && go_up(&ends) && ends.last().copied().unwrap_or(0) == from.len() as u64;
        (go_up(&targets) && runs_add_up).then_some(XrefEdges { targets, ends, from })
    }

    /// The addresses named, where the run of each ends, and the runs one after another: what
    /// a file keeps.
    pub fn lists(&self) -> (&[u64], &[u64], &[u64]) {
        (&self.targets, &self.ends, &self.from)
    }

    /// How many addresses code names.
    pub fn len(&self) -> usize {
        self.targets.len()
    }

    pub fn is_empty(&self) -> bool {
        self.targets.is_empty()
    }

    /// Every address code names, going up, none twice.
    pub fn targets(&self) -> &[u64] {
        &self.targets
    }

    /// The instructions that name `target`.
    pub fn of(&self, target: u64) -> &[u64] {
        self.targets.binary_search(&target).map_or(&[], |nth| self.run(nth))
    }

    /// The addresses of `within` that code names, going up.
    pub fn targets_in(&self, within: Range<u64>) -> &[u64] {
        let from = self.targets.partition_point(|&t| t < within.start);
        let rest = &self.targets[from..];
        &rest[..rest.partition_point(|&t| t < within.end)]
    }

    /// Every address code names with the instructions that name it, addresses going up.
    pub fn iter(&self) -> impl Iterator<Item = (u64, &[u64])> {
        self.targets.iter().enumerate().map(|(nth, &target)| (target, self.run(nth)))
    }

    fn run(&self, nth: usize) -> &[u64] {
        let from = nth.checked_sub(1).map_or(0, |before| self.ends[before]);
        &self.from[from as usize..self.ends[nth] as usize]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The runs are those a map of lists has, in the order of the pairs; what is looked up
    /// and what a range holds are the map's too.
    #[test]
    fn the_runs_are_those_of_a_map_of_lists() {
        use std::collections::BTreeMap;
        // Named out of order, one address by three instructions, one of them twice; the
        // instructions of 0x30 do not go up, as those of ranges given out of order do not.
        let pairs = [(0x30, 9), (0x10, 1), (0x30, 2), (u64::MAX, 3), (0x30, 9), (0x20, 4), (0, 5)];
        let mut map: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
        pairs.iter().for_each(|&(target, from)| map.entry(target).or_default().push(from));
        let edges = XrefEdges::of_pairs(pairs.to_vec());
        assert_eq!(edges.of(0x30), [9, 2, 9]);
        assert_eq!(edges.iter().map(|(t, run)| (t, run.to_vec())).collect::<Vec<_>>(), map.clone().into_iter().collect::<Vec<_>>());
        assert_eq!((edges.len(), edges.is_empty()), (map.len(), false));
        assert_eq!(edges.targets(), map.keys().copied().collect::<Vec<_>>());
        for at in [0, 1, 0xf, 0x10, 0x11, 0x20, 0x30, 0x31, u64::MAX - 1, u64::MAX] {
            assert_eq!(edges.of(at), map.get(&at).map_or(&[][..], |run| run), "{at:#x}");
            for to in [at, at.saturating_add(1), 0x20, 0x30, u64::MAX] {
                let within: Vec<u64> = map.keys().copied().filter(|t| (at..to).contains(t)).collect();
                assert_eq!(edges.targets_in(at..to), within, "{at:#x}..{to:#x}");
            }
        }
    }

    /// The lists of an index make the same one; lists no index gives make none.
    #[test]
    fn lists_that_are_no_index_are_refused() {
        let of = |targets: &[u64], ends: &[u64], from: &[u64]| XrefEdges::from_lists(targets.to_vec(), ends.to_vec(), from.to_vec());
        let whole = XrefEdges::of_pairs(vec![(0x10, 1), (0x20, 2), (0x20, 3), (0x30, 4)]);
        assert_eq!(whole.lists(), (&[0x10, 0x20, 0x30][..], &[1, 3, 4][..], &[1, 2, 3, 4][..]));
        assert_eq!(of(&[0x10, 0x20, 0x30], &[1, 3, 4], &[1, 2, 3, 4]), Some(whole));
        assert_eq!(of(&[], &[], &[]), Some(XrefEdges::default()));
        for (what, targets, ends, from) in [
            ("addresses out of order", &[0x20, 0x10, 0x30][..], &[1, 3, 4][..], &[1, 2, 3, 4][..]),
            ("an address twice", &[0x10, 0x10, 0x30], &[1, 3, 4], &[1, 2, 3, 4]),
            ("an address with no run", &[0x10, 0x20, 0x30], &[1, 4], &[1, 2, 3, 4]),
            ("a run with no address", &[0x10, 0x20], &[1, 3, 4], &[1, 2, 3, 4]),
            ("a first run of nothing", &[0x10, 0x20, 0x30], &[0, 3, 4], &[1, 2, 3, 4]),
            ("a run of nothing", &[0x10, 0x20, 0x30], &[1, 1, 4], &[1, 2, 3, 4]),
            ("a run that ends before it begins", &[0x10, 0x20, 0x30], &[3, 1, 4], &[1, 2, 3, 4]),
            ("runs past the instructions", &[0x10, 0x20, 0x30], &[1, 3, 5], &[1, 2, 3, 4]),
            ("instructions past the runs", &[0x10, 0x20, 0x30], &[1, 2, 3], &[1, 2, 3, 4]),
            ("instructions of no address", &[], &[], &[1]),
        ] {
            assert_eq!(of(targets, ends, from), None, "{what}");
        }
    }
}
