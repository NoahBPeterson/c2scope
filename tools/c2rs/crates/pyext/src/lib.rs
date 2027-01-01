//! c2scope_py: the Python side's in-process fast paths (per-call overhead matters: x64metrics runs per candidate).
//! tools/x64metrics.py loads target/release/{lib}c2scope_py.{dylib,so,dll} through tools/c2trace.py
//! (`engine()`), which uses `split` / `split_sval`, the event-line tokenizer every trace parser runs
//! (tests/test_seqmatch.py, tests/trace_saved.py).

mod toolchain;

use pyo3::prelude::*;
use pyo3::types::{PyList, PyString};
use std::collections::HashMap;

/// c2force(cmd, text) -> str: one question of tools/c2force.py's Rust parts (crates/c2force `call`: review, frame,
/// log), answered as JSON text. The GIL is released while it runs (the derive asks from several threads).
#[pyfunction]
#[pyo3(name = "c2force")]
fn c2force_call(py: Python<'_>, cmd: &str, text: &str) -> PyResult<String> {
    py.allow_threads(|| ::c2force::call(cmd, text)).map_err(pyo3::exceptions::PyValueError::new_err)
}

/// c2force_minimize(lines, passes, ok, log, kept) -> [line]: tools/c2force.py's --minimize loop (crates/c2force
/// search.rs). ok(trial) -> bool is one forced compile, log(text) a report line, kept(lines) a state that holds;
/// an exception of one of them ends the search and is raised here.
#[pyfunction]
fn c2force_minimize(lines: Vec<String>, passes: usize, ok: Bound<'_, PyAny>, log: Bound<'_, PyAny>, kept: Bound<'_, PyAny>) -> PyResult<Vec<String>> {
    ::c2force::search::minimize(
        lines, passes,
        &mut |t: &[String]| ok.call1((t.to_vec(),))?.is_truthy(),
        &mut |x: &str| log.call1((x,)).map(|_| ()),
        &mut |t: &[String]| kept.call1((t.to_vec(),)).map(|_| ()),
    )
}

/// c2force_drop_worse(text, call) -> text: tools/c2force.py's drop_worse (crates/c2force search.rs). call(what,
/// JSON text) -> JSON text asks Python (a forced compile and its score, the log's readings, a report line); an
/// exception of it ends the search and is raised here.
#[pyfunction]
fn c2force_drop_worse(text: &str, call: Bound<'_, PyAny>) -> PyResult<String> {
    let bad = |e: serde_json::Error| pyo3::exceptions::PyValueError::new_err(e.to_string());
    let inp: serde_json::Value = serde_json::from_str(text).map_err(bad)?;
    let out = ::c2force::search::drop_worse(&inp, &mut |what: &str, arg: serde_json::Value| {
        let r: String = call.call1((what, arg.to_string()))?.extract()?;
        serde_json::from_str(&r).map_err(bad)
    })?;
    Ok(out.to_string())
}

/// c2force_pair_stage(text, call) -> text: tools/c2force.py's pair_stage (crates/c2force search.rs); call as for
/// c2force_drop_worse.
#[pyfunction]
fn c2force_pair_stage(text: &str, call: Bound<'_, PyAny>) -> PyResult<String> {
    let bad = |e: serde_json::Error| pyo3::exceptions::PyValueError::new_err(e.to_string());
    let inp: serde_json::Value = serde_json::from_str(text).map_err(bad)?;
    let out = ::c2force::search::pair_stage(&inp, &mut |what: &str, arg: serde_json::Value| {
        let r: String = call.call1((what, arg.to_string()))?.extract()?;
        serde_json::from_str(&r).map_err(bad)
    })?;
    Ok(out.to_string())
}

/// c2force_greedy_lines(text, call) -> text: tools/c2force.py's greedy_lines (crates/c2force search.rs); call as for
/// c2force_drop_worse.
#[pyfunction]
fn c2force_greedy_lines(text: &str, call: Bound<'_, PyAny>) -> PyResult<String> {
    let bad = |e: serde_json::Error| pyo3::exceptions::PyValueError::new_err(e.to_string());
    let inp: serde_json::Value = serde_json::from_str(text).map_err(bad)?;
    let out = ::c2force::search::greedy_lines(&inp, &mut |what: &str, arg: serde_json::Value| {
        let r: String = call.call1((what, arg.to_string()))?.extract()?;
        serde_json::from_str(&r).map_err(bad)
    })?;
    Ok(out.to_string())
}

/// c2force_grow64(text, call) -> text: the greedy loop of tools/c2force.py's x64 slot and colour searches (crates/c2force search.rs); call as for
/// c2force_drop_worse.
#[pyfunction]
fn c2force_grow64(text: &str, call: Bound<'_, PyAny>) -> PyResult<String> {
    let bad = |e: serde_json::Error| pyo3::exceptions::PyValueError::new_err(e.to_string());
    let inp: serde_json::Value = serde_json::from_str(text).map_err(bad)?;
    let out = ::c2force::search::grow64(&inp, &mut |what: &str, arg: serde_json::Value| {
        let r: String = call.call1((what, arg.to_string()))?.extract()?;
        serde_json::from_str(&r).map_err(bad)
    })?;
    Ok(out.to_string())
}

/// c2force_spec_scan(text, call) -> text: tools/c2force.py's spec_scan (crates/c2force search.rs); call as for
/// c2force_drop_worse.
#[pyfunction]
fn c2force_spec_scan(text: &str, call: Bound<'_, PyAny>) -> PyResult<String> {
    let bad = |e: serde_json::Error| pyo3::exceptions::PyValueError::new_err(e.to_string());
    let inp: serde_json::Value = serde_json::from_str(text).map_err(bad)?;
    let out = ::c2force::search::spec_scan(&inp, &mut |what: &str, arg: serde_json::Value| {
        let r: String = call.call1((what, arg.to_string()))?.extract()?;
        serde_json::from_str(&r).map_err(bad)
    })?;
    Ok(out.to_string())
}

/// c2force_reg_cascade(text, call) -> text: the trials of tools/c2force.py's reg_cascade (crates/c2force search.rs); call as for
/// c2force_drop_worse.
#[pyfunction]
fn c2force_reg_cascade(text: &str, call: Bound<'_, PyAny>) -> PyResult<String> {
    let bad = |e: serde_json::Error| pyo3::exceptions::PyValueError::new_err(e.to_string());
    let inp: serde_json::Value = serde_json::from_str(text).map_err(bad)?;
    let out = ::c2force::search::reg_cascade(&inp, &mut |what: &str, arg: serde_json::Value| {
        let r: String = call.call1((what, arg.to_string()))?.extract()?;
        serde_json::from_str(&r).map_err(bad)
    })?;
    Ok(out.to_string())
}

/// c2force_trim_partly(text, call) -> text: the search of tools/c2force.py's trim_partly (crates/c2force search.rs); call as for
/// c2force_drop_worse.
#[pyfunction]
fn c2force_trim_partly(text: &str, call: Bound<'_, PyAny>) -> PyResult<String> {
    let bad = |e: serde_json::Error| pyo3::exceptions::PyValueError::new_err(e.to_string());
    let inp: serde_json::Value = serde_json::from_str(text).map_err(bad)?;
    let out = ::c2force::search::trim_partly(&inp, &mut |what: &str, arg: serde_json::Value| {
        let r: String = call.call1((what, arg.to_string()))?.extract()?;
        serde_json::from_str(&r).map_err(bad)
    })?;
    Ok(out.to_string())
}

/// c2force_inline_search(text, call) -> text: the rounds of tools/c2force.py's derive_inline (crates/c2force search.rs inline_search); call as for
/// c2force_drop_worse.
#[pyfunction]
fn c2force_inline_search(text: &str, call: Bound<'_, PyAny>) -> PyResult<String> {
    let bad = |e: serde_json::Error| pyo3::exceptions::PyValueError::new_err(e.to_string());
    let inp: serde_json::Value = serde_json::from_str(text).map_err(bad)?;
    let out = ::c2force::search::inline_search(&inp, &mut |what: &str, arg: serde_json::Value| {
        let r: String = call.call1((what, arg.to_string()))?.extract()?;
        serde_json::from_str(&r).map_err(bad)
    })?;
    Ok(out.to_string())
}

/// c2force_scratch_cascade(text, call) -> text: the loop of tools/c2force.py's scratch_cascade (crates/c2force search.rs); call as for
/// c2force_drop_worse.
#[pyfunction]
fn c2force_scratch_cascade(text: &str, call: Bound<'_, PyAny>) -> PyResult<String> {
    let bad = |e: serde_json::Error| pyo3::exceptions::PyValueError::new_err(e.to_string());
    let inp: serde_json::Value = serde_json::from_str(text).map_err(bad)?;
    let out = ::c2force::search::scratch_cascade(&inp, &mut |what: &str, arg: serde_json::Value| {
        let r: String = call.call1((what, arg.to_string()))?.extract()?;
        serde_json::from_str(&r).map_err(bad)
    })?;
    Ok(out.to_string())
}

/// c2force_flow_search(text, call) -> text: the loop of tools/c2force.py's derive_flow (crates/c2force search.rs flow_search); call as for
/// c2force_drop_worse.
#[pyfunction]
fn c2force_flow_search(text: &str, call: Bound<'_, PyAny>) -> PyResult<String> {
    let bad = |e: serde_json::Error| pyo3::exceptions::PyValueError::new_err(e.to_string());
    let inp: serde_json::Value = serde_json::from_str(text).map_err(bad)?;
    let out = ::c2force::search::flow_search(&inp, &mut |what: &str, arg: serde_json::Value| {
        let r: String = call.call1((what, arg.to_string()))?.extract()?;
        serde_json::from_str(&r).map_err(bad)
    })?;
    Ok(out.to_string())
}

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

// The trace's IL side (crates/trace) for the Python tools that read dumps and merge events themselves (icount, lift,
// loadcse, il2c ..): thin forms of c2il.parse, c2merges.parse and their hook lists. root: the c2scope checkout.

fn trace_build(root: &str, build: &str) -> PyResult<c2core::Build> {
    c2core::Build::load(build, std::path::Path::new(root)).map_err(pyo3::exceptions::PyValueError::new_err)
}

fn json_text<T: serde::Serialize>(x: &T) -> PyResult<String> {
    serde_json::to_string(x).map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))
}

/// il_hooks(root, build) -> JSON of trace::ilcmd::IlHooks: the passes and dump specs of `c2trace.py il`.
#[pyfunction]
fn il_hooks(root: &str, build: &str) -> PyResult<String> {
    json_text(&trace::ilcmd::IlHooks::of(&trace_build(root, build)?).map_err(pyo3::exceptions::PyValueError::new_err)?)
}

/// il_dumps(log, func) -> [(hook number, [IL line], function)] of the functions a --func value selects.
#[pyfunction]
fn il_dumps(log: &str, func: &str) -> PyResult<Vec<(usize, Vec<String>, String)>> {
    let d = trace::events::dumps(log, func).map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
    Ok(d.into_iter().map(|d| (d.hook, d.lines.into_iter().map(String::from).collect(), d.func.to_string())).collect())
}

/// merges_sites() -> JSON {build: {hook: its text}}, without what `merges_hooks` adds to `once` and `final`.
#[pyfunction]
fn merges_sites() -> PyResult<String> {
    use trace::merges::{Hook, HOOKS, SITES};
    json_text(&SITES.iter().map(|s| (s.build, HOOKS.iter().zip(s.hooks).collect::<HashMap<&Hook, &str>>())).collect::<HashMap<_, _>>())
}

/// merges_hooks(root, build) -> the hook texts of a merges trace.
#[pyfunction]
fn merges_hooks(root: &str, build: &str) -> PyResult<Vec<String>> {
    trace::merges::hook_texts(&trace_build(root, build)?).map_err(pyo3::exceptions::PyValueError::new_err)
}

/// merges_events(log, root, build) -> JSON [{name, mode, ev: [{kind, args, ret, sub}]}]: every FgDoLateFlowOpts run.
#[pyfunction]
fn merges_events(log: &str, root: &str, build: &str) -> PyResult<String> {
    let runs = trace::merges::parse(log, trace::il::Arch::of(&trace_build(root, build)?));
    json_text(&trace::merges::runs_out(&runs.map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?))
}

/// One call of the trace reports (crates/trace, api.rs): a JSON request and the log's text in, JSON out.
#[pyfunction]
fn trace_call(py: Python<'_>, request: &str, log: &str) -> PyResult<String> {
    py.allow_threads(|| trace::api::call(request, log)).map_err(pyo3::exceptions::PyValueError::new_err)
}

/// One call of the NColor reports (crates/ncol, api.rs): a JSON request and the log's text in, JSON out.
#[pyfunction]
fn ncol_call(py: Python<'_>, request: &str, log: &str) -> PyResult<String> {
    py.allow_threads(|| ncol::api::call(request, log)).map_err(pyo3::exceptions::PyValueError::new_err)
}

/// tools/c2force17.py's calls (crates/force17 api.rs): JSON in, JSON out.
#[pyfunction]
fn force17_call(py: Python<'_>, request: &str) -> PyResult<String> {
    py.allow_threads(|| force17::api::call(request)).map_err(pyo3::exceptions::PyValueError::new_err)
}

/// An exception of a callback, or this engine's own message as a ValueError.
struct Raised(PyErr);

impl From<String> for Raised {
    fn from(s: String) -> Raised {
        Raised(pyo3::exceptions::PyValueError::new_err(s))
    }
}

/// force17_search(request, ask) -> text: the register search of tools/c2force.py's x64 driver (crates/force17
/// derive/search.rs `call`). ask(what, JSON) -> JSON compiles and prints; its exception ends the search and is raised here.
#[pyfunction]
fn force17_search(request: &str, ask: Bound<'_, PyAny>) -> PyResult<String> {
    force17::derive::search::call(request, &mut |what: &str, arg: String| {
        ask.call1((what, arg)).and_then(|r| r.extract::<String>()).map_err(Raised)
    }).map_err(|e| e.0)
}

/// x64_metrics(orig, mine) -> JSON: tools/x64metrics.py's metrics of two listings (crates/metrics x64.rs).
#[pyfunction]
fn x64_metrics(orig: Vec<String>, mine: Vec<String>) -> PyResult<String> {
    serde_json::to_string(&metrics::x64::metrics(&orig, &mine)).map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))
}

/// x64_view(rows) -> (keys, shapes, [(registers, slots)]): how a listing's rows are compared (crates/metrics x64.rs).
#[pyfunction]
#[allow(clippy::type_complexity)]
fn x64_view(rows: Vec<String>) -> (Vec<String>, Vec<String>, Vec<(Vec<String>, Vec<(String, i128)>)>) {
    let keys = metrics::x64::keys(&rows);
    let shapes = metrics::x64::shape(&keys);
    let operands = keys.iter().map(|k| metrics::x64::operands(k)).collect();
    (keys, shapes, operands)
}

#[pymodule]
fn c2scope_py(m: &Bound<'_, PyModule>) -> PyResult<()> {
    toolchain::add(m)?;
    m.add_function(wrap_pyfunction!(c2force_call, m)?)?;
    m.add_function(wrap_pyfunction!(c2force_minimize, m)?)?;
    m.add_function(wrap_pyfunction!(c2force_drop_worse, m)?)?;
    m.add_function(wrap_pyfunction!(c2force_pair_stage, m)?)?;
    m.add_function(wrap_pyfunction!(c2force_greedy_lines, m)?)?;
    m.add_function(wrap_pyfunction!(c2force_grow64, m)?)?;
    m.add_function(wrap_pyfunction!(c2force_spec_scan, m)?)?;
    m.add_function(wrap_pyfunction!(c2force_reg_cascade, m)?)?;
    m.add_function(wrap_pyfunction!(c2force_trim_partly, m)?)?;
    m.add_function(wrap_pyfunction!(c2force_inline_search, m)?)?;
    m.add_function(wrap_pyfunction!(c2force_scratch_cascade, m)?)?;
    m.add_function(wrap_pyfunction!(c2force_flow_search, m)?)?;
    m.add_function(wrap_pyfunction!(lev, m)?)?;
    m.add_function(wrap_pyfunction!(opcodes, m)?)?;
    m.add_function(wrap_pyfunction!(icount_align, m)?)?;
    m.add_function(wrap_pyfunction!(icount_events, m)?)?;
    m.add_function(wrap_pyfunction!(split, m)?)?;
    m.add_function(wrap_pyfunction!(trace_call, m)?)?;
    m.add_function(wrap_pyfunction!(ncol_call, m)?)?;
    m.add_function(wrap_pyfunction!(force17_call, m)?)?;
    m.add_function(wrap_pyfunction!(force17_search, m)?)?;
    m.add_function(wrap_pyfunction!(x64_metrics, m)?)?;
    m.add_function(wrap_pyfunction!(x64_view, m)?)?;
    m.add_function(wrap_pyfunction!(split_sval, m)?)?;
    m.add_function(wrap_pyfunction!(il_hooks, m)?)?;
    m.add_function(wrap_pyfunction!(il_dumps, m)?)?;
    m.add_function(wrap_pyfunction!(merges_sites, m)?)?;
    m.add_function(wrap_pyfunction!(merges_hooks, m)?)?;
    m.add_function(wrap_pyfunction!(merges_events, m)?)?;
    Ok(())
}
