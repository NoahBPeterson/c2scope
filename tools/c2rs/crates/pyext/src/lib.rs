//! c2scope_py: the Python side's in-process fast paths (per-call overhead matters: x64metrics runs per candidate).
//! tools/x64metrics.py loads target/release/{lib}c2scope_py.{dylib,so,dll} when it exists and falls back to its own
//! Python otherwise (or with C2SCOPE_PY=1); the numbers are the same (tests/x64metrics_rs_diff.py). tools/c2trace.py
//! loads it too for `split` / `split_sval`, the event-line tokenizer every trace parser runs (tests/trace_rs_diff.py).

use pyo3::prelude::*;
use pyo3::types::{PyList, PyString};
use std::collections::HashMap;

/// lev(a, b) -> int: x64metrics.lev over two sequences of str.
#[pyfunction]
fn lev(a: Vec<String>, b: Vec<String>) -> usize {
    let (x, y) = metrics::intern(&a, &b);
    metrics::lev(&x, &y)
}

/// opcodes(a, b) -> [(tag, i1, i2, j1, j2)]: difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes().
#[pyfunction]
fn opcodes(a: Vec<String>, b: Vec<String>) -> Vec<(&'static str, usize, usize, usize, usize)> {
    let (x, y) = metrics::intern(&a, &b);
    metrics::opcodes(&x, &y).into_iter().map(|(t, i1, i2, j1, j2)| (t.name(), i1, i2, j1, j2)).collect()
}

/// icount_align(a, b) -> [(i, j)]: tools/icount.py's align. a and b hold five id lists, the instructions' keys from the
/// strictest to the loosest; two instructions score by the first level whose ids are equal.
#[pyfunction]
fn icount_align(a: Vec<Vec<u32>>, b: Vec<Vec<u32>>) -> PyResult<Vec<(usize, usize)>> {
    metrics::level_align(&a, &b)
        .ok_or_else(|| pyo3::exceptions::PyValueError::new_err("icount_align: five id lists of one length per side"))
}

/// icount_events(log, snap_ids, nm) -> ([(E line, [T text])], merge lines): tools/icount.py's log_events. Texts that
/// recur are one Python string.
#[pyfunction]
fn icount_events<'py>(
    py: Python<'py>, log: &str, snap_ids: Vec<i64>, nm: i64,
) -> PyResult<(Vec<(Bound<'py, PyString>, Bound<'py, PyList>)>, String)> {
    let mut out: Vec<(Bound<'py, PyString>, Bound<'py, PyList>)> = vec![];
    let mut one: HashMap<&str, Bound<'py, PyString>> = HashMap::new();
    let (mut sub, mut keep, mut on) = (String::new(), false, false);
    let mut add = |ln: &str| {
        if !sub.is_empty() {
            sub.push('\n');
        }
        sub.push_str(ln);
    };
    for ln in log.split(['\r', '\n']).filter(|l| !l.is_empty()) {
        if let Some(x) = ln.strip_prefix("T ") {
            if on {
                out[out.len() - 1].1.append(&*one.entry(x).or_insert_with(|| PyString::new(py, x)))?;
            }
            if keep {
                add(ln);
            }
        } else if ln.starts_with("E ") || ln.starts_with("X ") {
            let head = ln.split('|').next().unwrap_or("");
            let hid = head.split_whitespace().nth(3).and_then(|x| x.parse::<i64>().ok());
            let hid = hid.ok_or_else(|| pyo3::exceptions::PyValueError::new_err(format!("no hook number: {ln}")))?;
            if ln.starts_with('E') {
                on = snap_ids.contains(&hid);
                if on {
                    out.push((PyString::new(py, ln), PyList::empty(py)));
                }
            }
            if head.len() < ln.len() {
                keep = hid < nm;
                if keep {
                    add(ln);
                }
            }
        } else if nm > 0 && ln.starts_with("# thread ") {
            add(ln);
        }
    }
    Ok((out, sub))
}

/// split(s) -> [str]: c2trace._split (an event line's values after `|`).
#[pyfunction]
fn split(s: &str) -> Vec<String> {
    trace::split(s)
}

/// split_sval(s) -> [int | str]: [c2regs.sval(x) for x in c2trace._split(s)] (a word Python's int(x, 16) would
/// refuse raises the same ValueError, through int() itself).
#[pyfunction]
fn split_sval(py: Python<'_>, s: &str) -> PyResult<Vec<PyObject>> {
    let mut out = Vec::new();
    for x in trace::split(s) {
        match trace::sval(&x) {
            Some(trace::Val::Int(i)) => out.push(i.into_pyobject(py)?.into_any().unbind()),
            Some(trace::Val::Str(t)) => out.push(t.into_pyobject(py)?.into_any().unbind()),
            None => {
                let int = py.import("builtins")?.getattr("int")?;
                out.push(int.call1((x, 16))?.unbind());
            }
        }
    }
    Ok(out)
}

#[pymodule]
fn c2scope_py(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(lev, m)?)?;
    m.add_function(wrap_pyfunction!(opcodes, m)?)?;
    m.add_function(wrap_pyfunction!(icount_align, m)?)?;
    m.add_function(wrap_pyfunction!(icount_events, m)?)?;
    m.add_function(wrap_pyfunction!(split, m)?)?;
    m.add_function(wrap_pyfunction!(split_sval, m)?)?;
    Ok(())
}
