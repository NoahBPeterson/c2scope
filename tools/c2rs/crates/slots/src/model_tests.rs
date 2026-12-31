use super::*;
use serde_json::{json, Value};

fn snap(f: Value, elems: Vec<(i64, Vec<i64>)>) -> Snapshot {
    // (size, uses) per element, the i-th's conflicts
    let mut m = serde_json::Map::new();
    for (i, (size, uses_conf)) in elems.iter().enumerate() {
        m.insert(i.to_string(), json!({"idx": i, "size": size, "uses": uses_conf[0], "align": 3, "lod": &uses_conf[1..]}));
    }
    serde_json::from_value(json!({"fn": f, "elems": m})).unwrap()
}

/// 19.29's LiveOnDef / size_over_80: the 2x limit is skipped only when both element and colour are over 0x80.
#[test]
fn size_over_80_rule_merges_only_when_enabled() {
    let mk = |so80: bool| {
        let f = json!({"npc": 0, "ebp": 0, "nparams": 0, "cap": 16, "tround": 16, "undo": false, "up": true,
                       "palign": true, "size_over_80": so80});
        snap(f, vec![(64, vec![10, 2, 3]), (200, vec![5, 2, 3]), (200, vec![10, 0, 1]), (500, vec![5, 0, 1])])
    };
    let run = |so80| {
        let s = mk(so80);
        base_run(&s).unwrap().ncols()
    };
    assert_eq!(run(true), 3); // (200+500) share; (64+200) does not
    assert_eq!(run(false), 4); // the old rule also splits 500 from 200
}

#[test]
fn stdsort_differs_from_qsort_and_preserves_ties_below_32() {
    // <= 32 colours: insertion sort is stable on equal keys, whereas qsort swaps around the mid pivot
    let small = |sort: &str| {
        let e = (0..8).map(|i| (4, std::iter::once(if i == 4 { 9 } else { 1 }).chain((0..8).filter(|j| *j != i)).collect())).collect();
        snap(json!({"sort": sort, "up": true, "tround": 8, "cap": 16, "undo": false, "gs": true}), e)
    };
    let (q, s) = (small("qsort"), small("stdsort"));
    let (rq, rs) = (base_run(&q).unwrap(), base_run(&s).unwrap());
    assert_eq!(rs.perm, vec![4, 0, 1, 2, 3, 5, 6, 7]);
    assert_ne!(rq.perm, rs.perm);
}

/// > 32 colours: the ninther three-way partition sorts descending by key and differs from qsort on ties.
#[test]
fn stdsort_above_32_colours() {
    let cases: [(i64, i64, fn(i64) -> i64); 2] = [(45, 4, |i| (i * 7) % 11 + 1), (40, 16, |i| (i % 7) + 1)];
    for (n, size, uses) in cases {
        let mk = |sort: &str| {
            let e = (0..n).map(|i| (size, std::iter::once(uses(i)).chain((0..n).filter(|j| *j != i)).collect())).collect();
            snap(json!({"sort": sort, "up": true, "tround": 16, "cap": 16, "undo": false, "gs": true}), e)
        };
        let (q, s) = (mk("qsort"), mk("stdsort"));
        let (rq, rs) = (base_run(&q).unwrap(), base_run(&s).unwrap());
        assert_eq!(rs.perm.len() as i64, n);
        let keys: Vec<i64> = rs.cols().map(|c| 1000 * c.uses / c.size).collect();
        assert!(keys.windows(2).all(|w| w[0] >= w[1]));
        assert_ne!(rq.perm, rs.perm);
    }
}

/// 19.38's SparseBitVectorBase nodes are {next, base, lo, hi}; 17.00's are {base, lo, hi, next}.
#[test]
fn lod_bits_node_layouts() {
    use crate::parse::{lod_bits, Sbv};
    let node = |v: &[i64]| Some(v.iter().map(|x| Some(*x)).collect::<Vec<_>>());
    let next0 = Sbv { bits: 64, next: 0, words: 4 };
    let got = lod_bits(&[node(&[0x1000, 0, 0x5, 0x1]), node(&[0, 64, 0x2, 0])], &next0);
    assert_eq!(got.0.into_iter().collect::<Vec<_>>(), vec![0, 2, 32, 65]);
    assert_eq!(got.1, None);
    let one = [64, 66, 97];
    let got = lod_bits(&[node(&[0, 64, 0b101, 0b10])], &next0);
    assert_eq!(got.0.into_iter().collect::<Vec<_>>(), one);
    let got = lod_bits(&[node(&[64, 0b101, 0b10, 0])], &Sbv { bits: 64, next: 12, words: 4 });
    assert_eq!((got.0.into_iter().collect::<Vec<_>>(), got.1), (one.to_vec(), None));
}
