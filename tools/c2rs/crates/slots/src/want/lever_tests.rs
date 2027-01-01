//! The source model and the levers' text on the fixtures of tests/data/slotwant.
use super::super::source::{find_decl, Source};
use super::*;

fn fixture(name: &str) -> Source {
    Source::open(&format!("{}/../../../../tests/data/slotwant/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

fn lines(t: &str) -> Vec<&str> {
    t.split('\n').map(str::trim).collect()
}

#[test]
fn source_and_levers_on_scope() {
    let src = fixture("scope.cpp");
    let body = src.body(5).unwrap();
    // the body's statements (an if with its block is one)
    let sts: Vec<&str> = src.statements(body).iter().map(|&(a, b)| src.text[a..b].trim().split('\n').next().unwrap().trim()).collect();
    assert_eq!(sts, ["char a[64];", "ext(a);", "g = a[0];", "if (n) {", "g += n;"]);
    // declarations found by name and line (type, dims, initializer)
    let (da, db) = (find_decl(&src, body, "a", 8).unwrap(), find_decl(&src, body, "b", 12).unwrap());
    assert_eq!((da.ty.as_str(), da.dims.as_str(), da.init, db.ty.as_str(), src.line_of(db.st)), ("char", "[64]", false, "char", 11));
    // narrow: `{` on the declaration's line, `}` after the last use; no line moves
    let out = lever_narrow(&src, &da, false).unwrap().apply(&src.text).unwrap();
    let l = lines(&out);
    assert_eq!((l[6], l[8], l.len()), ("{ char a[64];", "g = a[0]; }", src.text.split('\n').count()));
    // widen: the block's declaration moved to the function body's first line
    let out = lever_widen(&src, body, &db).unwrap().apply(&src.text).unwrap();
    assert_eq!((lines(&out)[5], lines(&out)[10]), ("{ char b[64];", ""));
    // share: b's declaration gone, its uses renamed to a (a already in the enclosing block)
    let out = lever_share(&src, body, &da, &db).unwrap().apply(&src.text).unwrap();
    assert_eq!(out.matches("char b[64]").count(), 0);
    assert!(out.contains("ext(a);\n        g += a[1];"));
    assert_eq!(lines(&out)[6], "char a[64];");
}

/// The enclosing block already declares that name and type: it is reused, no second declaration (C2086).
#[test]
fn share_reuses_the_enclosing_declaration() {
    let src = fixture("samename.cpp");
    let body = src.body(5).unwrap();
    let (d1, d2) = (find_decl(&src, body, "q", 9).unwrap(), find_decl(&src, body, "q", 12).unwrap());
    let out = lever_share(&src, body, &d1, &d2).unwrap().apply(&src.text).unwrap();
    assert_eq!((src.line_of(d1.st), src.line_of(d2.st), out.matches("char q[16];").count(), lines(&out)[5]),
               (8, 11, 1, "char q[16];"));
}

#[test]
fn size_from_the_elements_bytes() {
    let src = fixture("size.cpp");
    let body = src.body(9).unwrap();
    let d = find_decl(&src, body, "h", 13).unwrap();
    let z = lever_size(&src, &d, 64, 256).unwrap();
    assert_eq!((z.name.as_str(), z.what.as_str()), ("size:h@L12=64", "`h[256]` -> `h[64]`"));
}
