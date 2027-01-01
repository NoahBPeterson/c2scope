//! The run's judgements that no compile decides.

use crate::derive::{dropped_lines, regs::saved, search::in_batches};
use crate::job::{inherits, R};
use crate::record::{Eligibility, Verdict};
use crate::score::residual;
use neartriage::listing::Listing;
use std::collections::BTreeMap;

fn listing(rows: &[(&str, &str)]) -> Listing {
    Listing { rows: rows.iter().map(|x| (x.0.into(), x.1.into())).collect(), ..Default::default() }
}

const OURS: [(&str, &str); 8] = [("push", "esi"), ("mov", "esi, ecx"), ("call", "0x10"), ("test", "eax, eax"), ("je", "0x20"), ("mov", "eax, dword ptr [esi + 4]"), ("pop", "esi"), ("ret", "")];

#[test]
fn eligible_by_shape() {
    let of = |a: &[(&str, &str)]| Eligibility::of(&listing(a), &listing(&OURS));
    let e = of(&OURS);
    assert_eq!((e.shape_same, e.count_same, e.n_orig, e.calls, e.jcc), (true, true, 8, [1, 1], [1, 1]));
    // one more instruction: a count warning, the same shape
    let more: Vec<_> = [&OURS[..5], &[("mov", "ecx, esi")], &OURS[5..]].concat();
    let e = of(&more);
    assert_eq!((e.shape_same, e.count_same, e.n_ours), (true, false, 9));
    let fewer: Vec<_> = OURS.iter().filter(|x| x.0 != "call").copied().collect();
    let e = of(&fewer);
    assert_eq!((e.shape_same, e.eligible, e.calls), (false, false, [0, 1]));
}

#[test]
fn what_is_left() {
    let of = |a: &[(&str, &str)]| residual(&listing(a), &listing(&OURS), false).0;
    assert_eq!(of(&OURS).class, None);
    let framed: Vec<_> = [&[("sub", "esp, 8")], &OURS[..7], &[("add", "esp, 8"), ("ret", "")]].concat();
    let r = of(&framed);
    assert_eq!((r.class.as_deref(), r.classes.contains(&"icount".to_string())), (Some("frame"), true));
    let mut renamed = OURS;
    renamed[5] = ("mov", "ecx, dword ptr [esi + 4]");
    assert_eq!(of(&renamed).class.as_deref(), Some("register"));
}

#[test]
fn exits() {
    let all = [Verdict::Match, Verdict::Done, Verdict::Error, Verdict::CompileFailed, Verdict::Pad, Verdict::NotEligible, Verdict::Stuck, Verdict::NothingDerived, Verdict::Target, Verdict::Review];
    assert_eq!(all.map(Verdict::exit), [0, 0, 1, 2, 3, 4, 5, 5, 6, 7]);
}

#[test]
fn lines_left_out() {
    let text = "# c2force directives\nscratch f t1 eax\n# REFUSED: slot f b 8\n#   noslot\n# dropped: order f 0 2 < 1\n#   made it worse\n#   (bdiff 4 -> 6)\n\
# trimmed (applied in part; the forced code holds without it): order f 1 3 < 4 < 5\n# dropped (refused or not reached in the forced compile): reg  f  a  esi\n# dropped: scratch f t1 eax\n";
    let got = dropped_lines(text, "a.c2force");
    let got: Vec<(&str, Vec<&str>)> = got.iter().map(|x| (x.0.as_str(), x.1.iter().map(String::as_str).collect())).collect();
    assert_eq!(got, [
        ("slot f b 8", vec!["REFUSED in a.c2force", "noslot"]),
        ("order f 0 2 < 1", vec!["dropped in a.c2force", "made it worse", "(bdiff 4 -> 6)"]),
        ("order f 1 3 < 4 < 5", vec!["trimmed (applied in part; the forced code holds without it) in a.c2force"]),
        ("reg f a esi", vec!["dropped (refused or not reached in the forced compile) in a.c2force"]),
        ("scratch f t1 eax", vec!["dropped in a.c2force"]),
    ]);
}

#[test]
fn restored_registers() {
    let l = listing(&[("push", "ebx"), ("mov", "ebx, ecx"), ("pop", "esi"), ("pop", "ebx"), ("pop", "eax"), ("ret", "")]);
    assert_eq!(saved(&l).iter().map(ToString::to_string).collect::<std::collections::BTreeSet<_>>(), ["ebx".to_string(), "esi".into()].into());
}

/// The register of an XMM product comes from its source web.
#[test]
fn inherited() {
    let il = ["I dba10 mulss 3 4 | xmm1=t322:d010 <- xmm1=_vdz:d010 xmm1=_vdz:d010", "I dba30 addss 3 4 | xmm2=t330:d010 <- xmm2=t326:d010 xmm1=t322:d010",
        "I dba40 mov 3 2 | eax=t64:1004 <- ecx=t65:1004", "I dba50 movss 3 4 | t615:5004 <- xmm0s=t333:d004"].map(String::from);
    assert_eq!(inherits(&il, "t322", &["vdz".to_string()].into()).ok().unwrap(), ["_vdz"]);
}

#[test]
fn batches_keep_what_one_by_one_keeps() {
    let run = |jobs: usize, items: &[char], eval: &(dyn Fn(&Vec<char>, char) -> i32 + Sync)| -> String {
        let mut kept = vec![];
        let late: R<bool> = in_batches(jobs, &|| false, items, &mut kept, |k, x| Ok(eval(k, *x)), |k, x, n| {
            if n > 0 {
                k.push(*x);
            }
            Ok(n > 0)
        });
        assert!(!late.ok().unwrap());
        kept.into_iter().collect()
    };
    let gain: BTreeMap<char, i32> = [('b', 3), ('d', 2), ('g', 5)].into();
    for jobs in [1, 4] {
        assert_eq!(run(jobs, &('a'..='h').collect::<Vec<_>>(), &|k, x| if k.is_empty() { gain.get(&x).copied().unwrap_or(0) } else { 0 }), "b");
    }
    // a kept item makes its batch's later answers stale: they are evaluated again
    for jobs in [1, 3] {
        assert_eq!(run(jobs, &['a', 'b', 'c', 'd'], &|k, x| (x != 'c') as i32 - (!k.is_empty() && x == 'b') as i32), "ad");
    }
    let mut none: Vec<char> = vec![];
    assert!(in_batches(2, &|| true, &['a'], &mut none, |_, _| Ok(1), |k, x, _| { k.push(*x); Ok(true) }).ok().unwrap() && none.is_empty());
}

#[test]
fn callees() {
    use crate::review::callee;
    assert_eq!(["_h", "@hf@4", "?m@C@@QAEXH@Z", "DWORD PTR __imp__f@4", "DWORD PTR [eax+8]", "eax", "DWORD PTR ?fp@@3P6IXHH@ZA", "<target>"].map(callee),
        ["_h", "@hf@4", "?m@C@@QAEXH@Z", "mem:__imp__f@4", "indirect", "indirect", "mem:?fp@@3P6IXHH@ZA", "indirect"]);
}
