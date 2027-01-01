//! tools/tsweep.py's parts in the Python process: the listing questions of the tools that import it (crates/listing),
//! the names it shares with them, and the sweep itself for a caller that compiles another way (c2ltcg.py).

use crate::toolchain::compile_through;
use ::toolchain as tc;
use pyo3::exceptions::{PyKeyError, PyOSError, PyValueError};
use pyo3::prelude::*;
use tc::error::Notes;
use tc::run::{TraceOutput, TraceRequest};
use tc::workspace::{Env, Workspace};

/// listing(x64, request) -> answer: one question of crates/listing's api.rs, JSON in and out.
#[pyfunction]
#[pyo3(name = "listing")]
fn listing_call(x64: bool, request: &str) -> PyResult<String> {
    ::listing::api::call(x64, request).map_err(|e| match e {
        ::listing::api::Failure::NoProc(t) => PyKeyError::new_err(t),
        ::listing::api::Failure::Io(t) => PyOSError::new_err(t),
        ::listing::api::Failure::Bad(t) => PyValueError::new_err(t),
    })
}

/// (mnemonic, registers) of one instruction (tsweep._key); asked per instruction, so not as JSON.
#[pyfunction]
fn listing_key(x64: bool, mn: &str, ops: &str) -> (String, Vec<String>) {
    ::listing::score::key_of(x64, mn, ops)
}

/// The registers each operand of a bdiff key names (tsweep._bshape).
#[pyfunction]
fn listing_shape(x64: bool, key: Vec<String>) -> (String, Vec<Vec<String>>) {
    ::listing::score::shape_of(x64, &key)
}

/// bdiff's key of one instruction (tsweep._bkey), under an address range.
#[pyfunction]
fn listing_bkey(x64: bool, d: (String, String, bool, bool), lo: i64, hi: i64, known: std::collections::HashSet<i64>) -> Vec<String> {
    let dec = [d];
    let one = ::listing::score::Listing { dec: &dec, addrs: None, relocs: false, symat: None };
    ::listing::score::keys_of(x64, &one, lo, hi, &known).0.pop().unwrap_or_default()
}

#[pyfunction]
#[pyo3(signature = (path, build=None, func=None))]
fn out_name(path: &str, build: Option<&str>, func: Option<&str>) -> String {
    ::tsweep::names::out_name(path, build, func)
}

#[pyfunction]
fn cl_errors(text: &str, n: usize) -> String {
    ::tsweep::names::cl_errors(text, n)
}

/// A compile made through the Python tool's own callbacks.
struct Through {
    local: Option<PyObject>,
    remote: Option<PyObject>,
    ltcg: Option<PyObject>,
}

impl ::tsweep::Compiler for Through {
    fn compile(&self, ws: &Workspace, req: TraceRequest, notes: &Notes) -> tc::error::Result<TraceOutput> {
        let get = |py: Python<'_>, x: &Option<PyObject>| x.as_ref().map(|o| o.clone_ref(py));
        let (local, remote, ltcg) = Python::with_gil(|py| (get(py, &self.local), get(py, &self.remote), get(py, &self.ltcg)));
        compile_through(ws, req, notes, local, remote, ltcg)
    }
}

/// tsweep(root, python, argv, local, remote, ltcg) -> exit status: `c2scope tsweep argv` in this process.
#[pyfunction]
#[pyo3(name = "tsweep", signature = (root, python, argv, local=None, remote=None, ltcg=None))]
fn tsweep_run(py: Python<'_>, root: String, python: String, argv: Vec<String>, local: Option<PyObject>, remote: Option<PyObject>,
    ltcg: Option<PyObject>) -> i32 {
    let mut ws = Workspace::new(&root, Env::process());
    ws.python = python;
    let through = Through { local, remote, ltcg };
    py.allow_threads(|| ::tsweep::run(&argv, ws, &through))
}

pub fn add(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(listing_call, m)?)?;
    m.add_function(wrap_pyfunction!(listing_key, m)?)?;
    m.add_function(wrap_pyfunction!(listing_shape, m)?)?;
    m.add_function(wrap_pyfunction!(listing_bkey, m)?)?;
    m.add_function(wrap_pyfunction!(out_name, m)?)?;
    m.add_function(wrap_pyfunction!(cl_errors, m)?)?;
    m.add_function(wrap_pyfunction!(tsweep_run, m)?)?;
    Ok(())
}
