//! Each party adapter on one known input.

use super::{common::COMMON, zakura::ZAKURA, zcashd::ZCASHD, Answer, Context, Env, Party};
use crate::seeds::vectors;

/// The first ZIP 248 PQ vector: a v7 transaction with its txid and auth digest.
fn v7_vector() -> crate::seeds::Vector {
    vectors()
        .into_iter()
        .find(|v| v.name == "zip_0248_pq#0")
        .expect("the vector exists")
}

/// The first ZIP 244 vector that every decoder reads: a v5 transaction.
fn v5_vector() -> crate::seeds::Vector {
    vectors()
        .into_iter()
        .find(|v| v.name.starts_with("zip_0244") && ZAKURA.parse(&v.tx).is_pass())
        .expect("a ZIP 244 vector Zakura decodes")
}

/// The vectors print digests in wire order.
fn assert_identity(party: &dyn Party, vector: &crate::seeds::Vector) {
    match party.parse(&vector.tx) {
        Answer::Accept(parsed) => {
            assert_eq!(
                parsed.txid,
                vector.txid,
                "{}: txid of {}",
                party.name(),
                vector.name
            );
            assert_eq!(
                parsed.auth_digest,
                vector.auth_digest,
                "{}: auth digest",
                party.name()
            );
            assert_eq!(parsed.bytes, vector.tx, "{}: re-encoding", party.name());
        }
        other => panic!(
            "{} does not decode {}: {other:?}",
            party.name(),
            vector.name
        ),
    }
}

#[test]
fn zakura_reads_the_vectors_and_verifies_a_pq_spend() {
    assert_identity(&ZAKURA, &v7_vector());
    assert_identity(&ZAKURA, &v5_vector());
    let (env, tx, coin) = b1();
    assert!(matches!(
        ZAKURA.verify(&env, &tx, &[coin], Context::Block),
        Answer::Accept(_)
    ));
}

#[test]
fn common_reads_the_vectors_and_verifies_a_pq_spend() {
    assert_identity(&COMMON, &v7_vector());
    assert_identity(&COMMON, &v5_vector());
    let (env, tx, coin) = b1();
    assert!(matches!(
        COMMON.verify(&env, &tx, &[coin], Context::Block),
        Answer::Passed(_)
    ));
}

/// zcashd-compat at `f4f76368c` decodes v5, and skips v7 for `codec-1`.
#[cfg(feature = "zcashd")]
#[test]
fn zcashd_reads_v5_and_waits_for_codec_1_on_v7() {
    assert_identity(&ZCASHD, &v5_vector());
    let (env, tx, coin) = b1();
    match ZCASHD.verify(&env, &tx, &[coin], Context::Block) {
        Answer::Skip(reason) => assert!(reason.contains("codec-1"), "{reason}"),
        other => panic!("expected a codec-1 skip, got {other:?}"),
    }
}

#[cfg(not(feature = "zcashd"))]
#[test]
fn zcashd_skips_without_the_library() {
    let (env, tx, coin) = b1();
    assert!(matches!(
        ZCASHD.verify(&env, &tx, &[coin], Context::Block),
        Answer::Skip(_)
    ));
}

/// B1: one single-key PQ spend at the first NU8 block.
fn b1() -> (Env, Vec<u8>, crate::zakura::Coin) {
    crate::targets::b1()
}
