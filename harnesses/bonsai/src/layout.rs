//! The signature layout of Bonsai (ZPQ-B2SB-160, `docs/spec.md` section 7), as named fields.
//! Independent of the crate under test (tool-10).

pub const N: usize = 20;
pub const SIG: usize = 7812;
pub const PK: usize = 40;
pub const FORS_TREES: usize = 18;
pub const FORS_HEIGHT: usize = 10;
pub const FORS_PROOF: usize = N * (1 + FORS_HEIGHT);
pub const FORS_START: usize = N;
pub const FORS_END: usize = FORS_START + FORS_TREES * FORS_PROOF;
pub const CHAINS: usize = 53;
pub const WOTS: usize = 4 + CHAINS * N;
pub const HEIGHTS: [usize; 3] = [8, 8, 16];
pub const LIVE: [usize; 3] = [7, 7, 9];

/// One field of a signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Field {
    Randomizer,
    ForsSecret { tree: usize },
    ForsSibling { tree: usize, height: usize },
    Counter { layer: usize },
    Chain { layer: usize, chain: usize },
    /// `derived` marks the heights at which a regular key's sibling is a keyed BLAKE2b output.
    Path { layer: usize, height: usize, derived: bool },
}

/// Offset of layer `layer`'s one-time signature (its counter).
pub fn layer_start(layer: usize) -> usize {
    FORS_END + (0..layer).map(|l| WOTS + HEIGHTS[l] * N).sum::<usize>()
}

/// Every field with its byte range, in signature order.
pub fn fields() -> Vec<(Field, core::ops::Range<usize>)> {
    let mut out = vec![(Field::Randomizer, 0..N)];
    let mut at = N;
    for tree in 0..FORS_TREES {
        out.push((Field::ForsSecret { tree }, at..at + N));
        at += N;
        for height in 0..FORS_HEIGHT {
            out.push((Field::ForsSibling { tree, height }, at..at + N));
            at += N;
        }
    }
    for layer in 0..3 {
        out.push((Field::Counter { layer }, at..at + 4));
        at += 4;
        for chain in 0..CHAINS {
            out.push((Field::Chain { layer, chain }, at..at + N));
            at += N;
        }
        for height in 0..HEIGHTS[layer] {
            let derived = height >= LIVE[layer];
            out.push((Field::Path { layer, height, derived }, at..at + N));
            at += N;
        }
    }
    assert_eq!(at, SIG);
    out
}

/// The field that holds byte `offset`.
pub fn field_at(offset: usize) -> Field {
    fields()
        .into_iter()
        .find(|(_, range)| range.contains(&offset))
        .expect("offset inside a signature")
        .0
}
