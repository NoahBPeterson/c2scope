//! crates/toolchain for the Python tools: compiles, caches, images and hooks (tools/c2trace.py, msvc.py, ccache.py,
//! fecache.py, unitcompose.py and image.py are thin over this). Each call reads the environment as it is then, and
//! releases the GIL while it works.
use ::toolchain as tc;
use pyo3::exceptions::{PyException, PyKeyError, PySystemExit, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PySet};
use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap};
use std::ffi::OsString;
use std::sync::Arc;
use std::time::Duration;
use tc::builds::BuildId;
use tc::config::{ByFunc, FuncFilter, Options};
use tc::error::{Error, Note, Notes};
use tc::force::ForceSource;
use tc::hook::{Hook, Payload};
use tc::image::{self, Image, Row, RowKind};
use tc::process::Ran;
use tc::run::{self, LtcgLink, Runners, TraceRequest, Tracer};
use tc::workspace::{Env, Workspace};

/// Write what was said to the user, and turn an error into what the Python tools expect: SystemExit, ccache.DiskFull,
/// subprocess.TimeoutExpired, or the exception a callback raised.
fn finish<T>(py: Python<'_>, notes: &Notes, r: tc::Result<T>, raised: Option<PyErr>) -> PyResult<T> {
    let write = |to: &str, s: &str| py.import("sys")?.getattr(to)?.call_method1("write", (s,)).map(|_| ());
    for n in notes.take() {
        match n {
            Note::Out(s) => write("stdout", &(s + "\n"))?,
            Note::Err(s) => write("stderr", &(s + "\n"))?,
        }
    }
    let e = match r {
        Ok(v) => return Ok(v),
        Err(e) => e,
    };
    Err(match e {
        Error::Refused(s) => PySystemExit::new_err(s),
        Error::NoLog { output, why } => {
            write("stdout", &output)?;
            PySystemExit::new_err(why)
        }
        Error::Truncated(_) => PySystemExit::new_err(2),
        Error::DiskFull(_) => PyErr::from_value(py.import("ccache")?.getattr("DiskFull")?.call1((28,))?),
        Error::Timeout { what, seconds } => PyErr::from_value(py.import("subprocess")?.getattr("TimeoutExpired")?.call1((what, seconds))?),
        Error::Stopped => raised.unwrap_or_else(|| PyException::new_err("stopped")),
    })
}

fn quiet<T>(py: Python<'_>, r: tc::Result<T>) -> PyResult<T> {
    finish(py, &Notes::default(), r, None)
}

fn os<T>(r: std::io::Result<T>) -> PyResult<T> {
    r.map_err(PyErr::from)
}

fn limit(s: Option<f64>) -> Option<Duration> {
    s.map(|s| Duration::from_secs_f64(s.max(0.0)))
}

fn row<'py>(py: Python<'py>, r: &Row) -> PyResult<Bound<'py, PyDict>> {
    let d = PyDict::new(py);
    d.set_item("va", r.va)?;
    d.set_item("size", r.size)?;
    d.set_item("symbol", &r.symbol)?;
    d.set_item("flags", r.kind.name())?;
    if let Some(p) = &r.pdb {
        d.set_item("pdb", p)?;
    }
    if let Some(o) = &r.origin {
        d.set_item("size_src", &o.size_src)?;
        d.set_item("module", &o.module)?;
        d.set_item("obj", &o.obj)?;
    }
    Ok(d)
}

/// An original binary: its bytes as they lie in memory, and its functions.
#[pyclass(name = "Image", frozen)]
pub struct PyImage(Arc<Image>);

#[pymethods]
impl PyImage {
    #[getter]
    fn path(&self) -> &str {
        &self.0.path
    }
    #[getter]
    fn name(&self) -> &str {
        &self.0.name
    }
    #[getter]
    fn base(&self) -> u32 {
        self.0.pe.base
    }
    #[getter]
    fn size(&self) -> u32 {
        self.0.pe.size
    }
    /// [row]: dicts of va, size, symbol, flags (and pdb; and size_src, module, obj of an index file)
    fn rows<'py>(&self, py: Python<'py>) -> PyResult<Vec<Bound<'py, PyDict>>> {
        self.0.index.rows.iter().map(|r| row(py, r)).collect()
    }
    fn relocs<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PySet>> {
        PySet::new(py, self.0.relocs())
    }
    fn imports(&self) -> HashMap<u32, String> {
        self.0.pe.imports()
    }
    fn read<'py>(&self, py: Python<'py>, va: u32, n: usize) -> Bound<'py, PyBytes> {
        PyBytes::new(py, self.0.pe.read(va, n))
    }
    /// the place in rows() of the function of that name
    fn named(&self, key: &str) -> Option<usize> {
        let (r, all) = (self.0.index.named(key)?, &self.0.index.rows);
        all.iter().position(|x| std::ptr::eq(x, r))
    }
    fn containing<'py>(&self, py: Python<'py>, va: u32) -> PyResult<Option<Bound<'py, PyDict>>> {
        self.0.containing(va).map(|r| row(py, &r)).transpose()
    }
    fn reloc_mask(&self, va: u32, n: usize) -> BTreeSet<usize> {
        image::reloc_mask(self.0.relocs(), va, n)
    }
    /// (bytes moved, [(length, kind, condition, target RVA)]): the instructions a hook at va displaces
    fn displaced(&self, py: Python<'_>, va: u32) -> PyResult<(usize, Vec<(usize, u32, u32, u32)>)> {
        let v = quiet(py, tc::hook::displaced(&self.0, va))?;
        let code = |m: &tc::hook::Moved| {
            use tc::hook::MovedKind::*;
            let (k, c) = match m.kind {
                Plain => (0, 0),
                Jcc(c) => (1, c as u32),
                Jmp => (2, 0),
                Call => (3, 0),
            };
            (m.len, k, c, m.target)
        };
        Ok((v.iter().map(|m| m.len).sum(), v.iter().map(code).collect()))
    }
}

/// The addresses a .reloc section's bytes cover.
#[pyfunction]
fn relocations(raw: &[u8], base: u32) -> BTreeSet<u32> {
    image::relocations(raw, base)
}

/// reloc_mask of an image given by its relocations.
#[pyfunction]
fn reloc_mask(relocs: BTreeSet<u32>, va: u32, n: usize) -> BTreeSet<usize> {
    image::reloc_mask(&relocs, va, n)
}

#[pyfunction]
fn address_operands(code: &[u8], lo: u32, hi: u64) -> BTreeSet<usize> {
    image::address_operands(code, lo, hi)
}

#[pyfunction]
fn paired_mask(theirs: &[u8], va: u32, mask: BTreeSet<usize>, mine: &[u8], relocated: BTreeSet<usize>, lo: u32, hi: u64) -> BTreeSet<usize> {
    image::paired_mask(theirs, va, &mask, mine, &relocated, lo, hi)
}

/// What c2force makes the DLL do at a hook (tc::hook::Payload), as a hook's dict carries it.
#[pyclass(name = "Payloads", frozen)]
pub struct PyPayloads(Vec<Payload>);

fn hook_dict<'py>(py: Python<'py>, h: &Hook) -> PyResult<Bound<'py, PyDict>> {
    let d = PyDict::new(py);
    d.set_item("va", h.va)?;
    d.set_item("name", &h.name)?;
    d.set_item("entry", h.entry)?;
    d.set_item("fn", row(py, &h.function)?)?;
    d.set_item("e", &h.on_entry)?;
    d.set_item("x", &h.on_exit)?;
    if !h.payloads.is_empty() {
        d.set_item("payloads", Py::new(py, PyPayloads(h.payloads.clone()))?)?;
    }
    Ok(d)
}

fn hook_of(d: &Bound<'_, PyDict>) -> PyResult<Hook> {
    let need = |k: &str| d.get_item(k)?.ok_or_else(|| PyKeyError::new_err(k.to_string()));
    let on = |k: &str| d.get_item(k)?.map_or(Ok(false), |v| v.is_truthy());
    let mut payloads = vec![];
    if on("batch")? {
        payloads.push(Payload::Batch);
    }
    if let Some(p) = d.get_item("payloads")? {
        payloads.extend(p.downcast::<PyPayloads>()?.get().0.iter().cloned());
    }
    let (va, name): (u32, String) = (need("va")?.extract()?, need("name")?.extract()?);
    let function = Row { va, size: 0, symbol: name.clone(), kind: RowKind::Address, pdb: None, origin: None };
    Ok(Hook { va, name, entry: on("entry")?, function, on_entry: need("e")?.extract()?, on_exit: need("x")?.extract()?, payloads })
}

/// A function filter as the Python tools pass it: None: C2TRACE_FUNC or the tool's --func; False or "": all.
fn filter(v: Option<&Bound<'_, PyAny>>) -> PyResult<FuncFilter> {
    let Some(v) = v.filter(|v| !v.is_none()) else { return Ok(FuncFilter::Default) };
    if !v.is_truthy()? {
        return Ok(FuncFilter::All);
    }
    Ok(FuncFilter::Named(v.extract()?))
}

/// None: C2FORCE; False: none; else the directive file.
fn force_source(v: Option<&Bound<'_, PyAny>>) -> PyResult<ForceSource> {
    let Some(v) = v.filter(|v| !v.is_none()) else { return Ok(ForceSource::Env) };
    if !v.is_truthy()? {
        return Ok(ForceSource::None);
    }
    Ok(ForceSource::File(v.str()?.extract()?))
}

fn by_func(v: Option<(String, usize, usize)>) -> Option<ByFunc> {
    v.map(|(func, start, reader)| ByFunc { func, start, reader })
}

/// Callbacks into Python: how a tool compiles instead (run_tool, run_remote), and the /LTCG link.
struct Callbacks {
    local: Option<PyObject>,
    remote: Option<PyObject>,
    ltcg: Option<PyObject>,
    raised: RefCell<Option<PyErr>>,
}

impl Callbacks {
    fn ask<T>(&self, f: impl FnOnce(Python<'_>) -> PyResult<T>) -> tc::Result<T> {
        Python::with_gil(f).map_err(|e| {
            *self.raised.borrow_mut() = Some(e);
            Error::Stopped
        })
    }
    fn local(&self, args: &[String], more: &[(&str, String)]) -> tc::Result<Ran> {
        self.ask(|py| {
            let env = PyDict::new(py);
            more.iter().try_for_each(|(k, v)| env.set_item(k, v))?;
            let kw = PyDict::new(py);
            kw.set_item("extra_env", env)?;
            let f = self.local.as_ref().expect("asked only when there is one").bind(py);
            let (status, text) = f.call((args.to_vec(),), Some(&kw))?.extract()?;
            Ok(Ran { status, text })
        })
    }
    fn remote(&self, args: &[String], cfg: &str, log: &str) -> tc::Result<Option<Ran>> {
        self.ask(|py| {
            let f = self.remote.as_ref().expect("asked only when there is one").bind(py);
            let r: Option<(i32, String)> = f.call1((args.to_vec(), cfg, log))?.extract()?;
            Ok(r.map(|(status, text)| Ran { status, text }))
        })
    }
}

impl LtcgLink for Callbacks {
    fn plan(&self, src: &str, cl: &[String]) -> tc::Result<(String, Vec<String>)> {
        self.ask(|py| self.link_object(py).call_method1("plan", (src, cl.to_vec()))?.extract())
    }
    fn link(&self, src: &str, cl: &[String], dir: &str, cfg: &str, log: &str, force: Option<&str>) -> tc::Result<Ran> {
        self.ask(|py| {
            let (status, text) = self.link_object(py).call_method1("link", (src, cl.to_vec(), dir, cfg, log, force))?.extract()?;
            Ok(Ran { status, text })
        })
    }
}

impl Callbacks {
    fn link_object<'py>(&self, py: Python<'py>) -> &Bound<'py, PyAny> {
        self.ltcg.as_ref().expect("asked only when there is one").bind(py)
    }
}

fn runners<'a>(cb: &'a Callbacks, local: &'a run::LocalRun<'a>, remote: &'a run::RemoteRun<'a>) -> Runners<'a> {
    Runners { local: cb.local.as_ref().map(|_| local), remote: cb.remote.as_ref().map(|_| remote) }
}

/// One traced compile whose local or compile-server run, or /LTCG link, is a Python callable's (tsweep, sweep.rs).
pub(crate) fn compile_through(ws: &Workspace, req: TraceRequest, notes: &Notes, local: Option<PyObject>, remote: Option<PyObject>,
    ltcg: Option<PyObject>) -> tc::Result<run::TraceOutput> {
    let cb = Callbacks { local, remote, ltcg, raised: RefCell::default() };
    let (l, r) = (|a: &[String], e: &[(&str, String)]| cb.local(a, e), |a: &[String], c: &str, g: &str| cb.remote(a, c, g));
    let mut req = req;
    req.ltcg = cb.ltcg.as_ref().map(|_| &cb as &dyn LtcgLink);
    let out = Tracer::new(ws, runners(&cb, &l, &r), notes)?.run(&req);
    let raised = cb.raised.borrow_mut().take();
    match raised {
        Some(e) => Err(Error::Refused(e.to_string())),
        None => out,
    }
}

/// GIL-free work on values that hold Python objects: they are only used under with_gil.
struct Sendable<T>(T);
// SAFETY: `allow_threads` runs its closure on the calling thread, so nothing in it changes threads
unsafe impl<T> Send for Sendable<T> {}

fn free<T>(py: Python<'_>, f: impl FnOnce() -> T) -> T {
    let f = Sendable(f);
    py.allow_threads(move || {
        let f = f;
        Sendable((f.0)())
    })
    .0
}

/// A checkout as the Python tools use it, from any of their threads.
#[pyclass(name = "Toolchain", frozen)]
pub struct PyToolchain {
    root: String,
    python: String,
    set: std::sync::Mutex<Settings>,
}

/// What a tool chooses for its process.
#[derive(Clone, Default)]
struct Settings {
    /// the tool's own --func
    func: Option<String>,
    /// work/cache, or a test's
    cache_dir: Option<String>,
}

impl PyToolchain {
    fn ws(&self) -> Workspace {
        // (called with Python's lock held, so no thread of its changes the environment meanwhile)
        let mut w = Workspace::new(&self.root, Env::process());
        let set = self.settings().clone();
        w.python = self.python.clone();
        w.func = set.func;
        if let Some(d) = set.cache_dir {
            w.cache_dir = d;
        }
        w
    }

    fn settings(&self) -> std::sync::MutexGuard<'_, Settings> {
        self.set.lock().unwrap_or_else(|e| e.into_inner())
    }
}

type RunPair = (i32, String);

#[pymethods]
impl PyToolchain {
    #[new]
    fn new(root: String, python: String) -> PyToolchain {
        PyToolchain { root, python, set: Default::default() }
    }

    #[setter]
    fn set_func(&self, v: Option<String>) {
        self.settings().func = v;
    }

    #[setter]
    fn set_cache_dir(&self, v: String) {
        self.settings().cache_dir = Some(v);
    }

    // ---- images and hooks

    fn image(&self, py: Python<'_>, name: &str) -> PyResult<PyImage> {
        let ws = self.ws();
        quiet(py, py.allow_threads(|| Image::open(&ws, name))).map(|i| PyImage(Arc::new(i)))
    }

    fn find_binary(&self, py: Python<'_>, name: &str) -> PyResult<String> {
        quiet(py, image::find_binary(&self.ws(), name))
    }

    /// The selected build's c2.dll, read once per process.
    fn c2_image(&self, py: Python<'_>) -> PyResult<PyImage> {
        let ws = self.ws();
        quiet(py, py.allow_threads(|| run::image(&ws))).map(PyImage)
    }

    fn parse_hook<'py>(&self, py: Python<'py>, img: &PyImage, text: &str) -> PyResult<Bound<'py, PyDict>> {
        hook_dict(py, &quiet(py, Hook::parse(&img.0, text))?)
    }

    /// c2force's hooks for the directive file ff; a hook of `traced` that shares a point gets its payloads.
    fn force_hooks<'py>(&self, py: Python<'py>, img: &PyImage, traced: Vec<Bound<'py, PyDict>>, ff: &str) -> PyResult<Vec<Bound<'py, PyDict>>> {
        let (ws, notes) = (self.ws(), Notes::default());
        let mut hooks: Vec<Hook> = traced.iter().map(hook_of).collect::<PyResult<_>>()?;
        let before: Vec<usize> = hooks.iter().map(|h| h.payloads.len()).collect();
        let text = tc::error::io(ff, tc::paths::read_text(ff));
        let r = text.and_then(|t| tc::force::hooks(&img.0, &*ws.build()?, &mut hooks, t, &notes));
        let r = finish(py, &notes, r, None)?;
        for ((d, h), n) in traced.iter().zip(&hooks).zip(before) {
            if h.payloads.len() > n {
                let own: Vec<Payload> = h.payloads.iter().filter(|p| !matches!(p, Payload::Batch)).cloned().collect();
                d.set_item("payloads", Py::new(py, PyPayloads(own))?)?;
            }
        }
        r.iter().map(|h| hook_dict(py, h)).collect()
    }

    /// The hooks that give callees their conventions back in an /LTCG link without directives.
    fn conv_hooks<'py>(&self, py: Python<'py>, img: &PyImage) -> PyResult<Vec<Bound<'py, PyDict>>> {
        let build = quiet(py, self.ws().build())?;
        let Some(tc::points::ConvPoints::Records { entry, end }) = &build.force().conv else {
            return Err(PySystemExit::new_err("c2trace ltcgcfg: no conv point for this build"));
        };
        let one = |va: u32, n| hook_dict(py, &quiet(py, Hook::at(&img.0, va, vec![], vec![]))?.with(Payload::Conv(n, vec![])));
        Ok(vec![one(entry.0, 1)?, one(end.0, 2)?])
    }

    /// The text of c2trace.dll's configuration.
    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature = (img, hooks, max, exit_all, func, forced, byfunc))]
    fn config(
        &self, py: Python<'_>, img: &PyImage, hooks: Vec<Bound<'_, PyDict>>, max: Option<i64>, exit_all: bool, func: Option<Bound<'_, PyAny>>,
        forced: Option<bool>, byfunc: Option<(String, usize, usize)>,
    ) -> PyResult<String> {
        let ws = self.ws();
        let hooks: Vec<Hook> = hooks.iter().map(hook_of).collect::<PyResult<_>>()?;
        let func = filter(func.as_ref())?;
        let r = (|| {
            let forced = match forced {
                Some(b) => b,
                None => tc::force::file(&ws.env, &ForceSource::Env)?.is_some(),
            };
            tc::config::text(&ws, &*ws.build()?, &img.0, &hooks, &Options { max, exit_all, func, forced, by_func: by_func(byfunc) })
        })();
        quiet(py, r)
    }

    #[pyo3(signature = (force))]
    fn force_file(&self, py: Python<'_>, force: Option<Bound<'_, PyAny>>) -> PyResult<Option<String>> {
        quiet(py, tc::force::file(&self.ws().env, &force_source(force.as_ref())?))
    }

    // ---- traced compiles

    /// (hooks, cl's status, its output, the log, the kept directory, from the cache, seconds, "" | "kept" | "reused")
    #[pyo3(signature = (src, hooks, cl, max=None, keep=None, exit_all=false, func=None, force=None, byfunc=None, local=None, remote=None, ltcg=None))]
    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    fn run_trace<'py>(
        &self, py: Python<'py>, src: String, hooks: Vec<String>, cl: Vec<String>, max: Option<i64>, keep: Option<String>, exit_all: bool,
        func: Option<Bound<'py, PyAny>>, force: Option<Bound<'py, PyAny>>, byfunc: Option<(String, usize, usize)>, local: Option<PyObject>,
        remote: Option<PyObject>, ltcg: Option<PyObject>,
    ) -> PyResult<(Vec<Bound<'py, PyDict>>, i32, String, String, Option<String>, bool, f64, &'static str)> {
        let (ws, notes) = (self.ws(), Notes::default());
        let cb = Callbacks { local, remote, ltcg, raised: RefCell::default() };
        let (func, force) = (filter(func.as_ref())?, force_source(force.as_ref())?);
        let (l, r) = (|a: &[String], e: &[(&str, String)]| cb.local(a, e), |a: &[String], c: &str, g: &str| cb.remote(a, c, g));
        let ltcg = cb.ltcg.as_ref().map(|_| &cb as &dyn LtcgLink);
        let req = TraceRequest { src, hooks, cl, max, keep, exit_all, func, force, by_func: by_func(byfunc), ltcg };
        let out = free(py, || Tracer::new(&ws, runners(&cb, &l, &r), &notes)?.run(&req));
        let raised = cb.raised.borrow_mut().take();
        let o = finish(py, &notes, out, raised)?;
        let fe = match o.front_end {
            tc::fecache::FrontEnd::Ran => "",
            tc::fecache::FrontEnd::Kept => "kept",
            tc::fecache::FrontEnd::Reused => "reused",
        };
        let hooks = o.hooks.iter().map(|h| hook_dict(py, h)).collect::<PyResult<_>>()?;
        Ok((hooks, o.status, o.output, o.log, o.kept, o.cached, o.seconds, fe))
    }

    /// The raw trace command (c2trace.py without a subcommand): its exit status.
    #[pyo3(signature = (args, local, remote))]
    fn trace_main(&self, py: Python<'_>, args: Vec<String>, local: Option<PyObject>, remote: Option<PyObject>) -> PyResult<i32> {
        let (ws, notes) = (self.ws(), Notes::default());
        let cb = Callbacks { local, remote, ltcg: None, raised: RefCell::default() };
        let (l, r) = (|a: &[String], e: &[(&str, String)]| cb.local(a, e), |a: &[String], c: &str, g: &str| cb.remote(a, c, g));
        let mut out = vec![];
        let st = free(py, || tc::cli::trace(&ws, &args, runners(&cb, &l, &r), &notes, &mut out));
        let raised = cb.raised.borrow_mut().take();
        let st = finish(py, &notes, st, raised)?;
        py.import("sys")?.getattr("stdout")?.call_method1("write", (String::from_utf8_lossy(&out),))?;
        Ok(st)
    }

    #[pyo3(signature = (args, traced, extra_env, timeout))]
    fn run_tool(&self, py: Python<'_>, args: Vec<String>, traced: bool, extra_env: Option<HashMap<String, String>>, timeout: Option<f64>) -> PyResult<RunPair> {
        let (ws, notes) = (self.ws(), Notes::default());
        let more: Vec<(&str, String)> = extra_env.iter().flatten().map(|(k, v)| (&k[..], v.clone())).collect();
        let r = py.allow_threads(|| run::run_tool(&ws, &args, traced, &more, limit(timeout), &notes));
        finish(py, &notes, r, None).map(|r| (r.status, r.text))
    }

    /// A traced compile on a compile server, or None.
    fn run_remote(&self, py: Python<'_>, args: Vec<String>, cfg: &str, log: &str) -> PyResult<Option<RunPair>> {
        let (ws, notes) = (self.ws(), Notes::default());
        let r = py.allow_threads(|| tc::remote::run(&ws, &ws.build_id(), &args, cfg, log, &notes));
        Ok(finish(py, &notes, r, None)?.map(|r| (r.status, r.text)))
    }

    /// [(client, the builds it serves)]: the clients in use, or those of the configuration file.
    fn remote_clients(&self, configured: bool) -> Vec<(String, Vec<String>)> {
        let e = self.ws().env;
        let v = if configured { tc::remote::configured_clients(&e) } else { tc::remote::clients(&e) };
        v.into_iter().map(|c| (c.path, c.builds)).collect()
    }

    fn keep_path(&self, py: Python<'_>, keep: &str) -> PyResult<String> {
        let notes = Notes::default();
        let p = run::keep_path(&self.ws(), keep, &notes);
        finish(py, &notes, Ok(p), None)
    }

    fn default_build_hint(&self) -> String {
        run::default_build_hint(&self.ws())
    }

    fn local_refused(&self) -> bool {
        tc::remote::local_refused(&self.ws().env)
    }

    /// (build, toolchain) whose cl makes c2trace.dll, or None
    fn dll_builder(&self, py: Python<'_>) -> PyResult<Option<(String, String)>> {
        let ws = self.ws();
        let b = quiet(py, ws.build())?;
        Ok(run::dll_builder(&ws, &b).map(|(id, root)| (id.to_string(), root)))
    }

    // ---- Microsoft's tools, in the toolchain directory `dir`

    /// {bin, include, lib, sdk_include, sdk_lib, path}
    fn msvc_dirs<'py>(&self, py: Python<'py>, dir: &str) -> PyResult<Bound<'py, PyDict>> {
        let ws = self.ws();
        let m = quiet(py, tc::msvc::Msvc::new(&ws, dir))?;
        let d = PyDict::new(py);
        d.set_item("bin", m.bin())?;
        d.set_item("include", m.include())?;
        d.set_item("lib", m.lib())?;
        d.set_item("sdk_include", m.sdk_include())?;
        d.set_item("sdk_lib", m.sdk_lib())?;
        d.set_item("path", m.tool_dirs())?;
        Ok(d)
    }

    fn msvc_env(&self, py: Python<'_>, dir: &str) -> PyResult<HashMap<OsString, OsString>> {
        let ws = self.ws();
        let e = quiet(py, tc::msvc::Msvc::new(&ws, dir))?.env();
        Ok(e.vars().map(|(k, v)| (k.clone(), v.clone())).collect())
    }

    /// (status, output, ended at the time limit); capture is always on
    #[pyo3(signature = (dir, tool, args, timeout))]
    fn msvc_run(&self, py: Python<'_>, dir: &str, tool: &str, args: Vec<String>, timeout: Option<f64>) -> PyResult<(i32, String, bool)> {
        let (ws, notes) = (self.ws(), Notes::default());
        let r = py.allow_threads(|| tc::msvc::Msvc::new(&ws, dir)?.run(tool, &args, limit(timeout), &notes));
        finish(py, &notes, r, None).map(|r| (r.ran.status, r.ran.text, r.timed_out))
    }

    /// A plain cl compile on the compile server, or None.
    fn msvc_run_remote(&self, py: Python<'_>, dir: &str, args: Vec<String>) -> PyResult<Option<RunPair>> {
        let (ws, notes) = (self.ws(), Notes::default());
        let r = py.allow_threads(|| tc::msvc::Msvc::new(&ws, dir)?.run_remote(&args, &notes));
        Ok(finish(py, &notes, r, None)?.map(|r| (r.status, r.text)))
    }

    fn msvc_remote_on(&self, py: Python<'_>, dir: &str) -> PyResult<bool> {
        let ws = self.ws();
        Ok(quiet(py, tc::msvc::Msvc::new(&ws, dir))?.remote_on())
    }

    fn ensure_wine(&self, py: Python<'_>, dir: &str, env: HashMap<OsString, OsString>, reset: bool) -> PyResult<()> {
        let ws = self.ws();
        let env: Env = env.into_iter().collect();
        let r = py.allow_threads(|| tc::msvc::Msvc::new(&ws, dir)?.ensure_wine(&env, reset));
        quiet(py, r)
    }

    // ---- the caches

    fn cache_key(&self, src: &str, args: Vec<String>, extra: Vec<Vec<u8>>) -> PyResult<String> {
        os(tc::ccache::Cache::new(&self.ws()).key(src, &args, &extra.iter().map(|x| &x[..]).collect::<Vec<_>>()))
    }

    fn cache_get(&self, k: &str) -> Option<String> {
        tc::ccache::Cache::new(&self.ws()).get(k)
    }

    /// info: its JSON text; out: what the compile printed, when info has it
    #[pyo3(signature = (k, files, info, out))]
    fn cache_put(&self, py: Python<'_>, k: &str, files: Vec<(String, String)>, info: &str, out: Option<&str>) -> PyResult<Option<String>> {
        let (ws, notes) = (self.ws(), Notes::default());
        let info = tc::ccache::Info { json: info, out };
        let r = py.allow_threads(|| tc::ccache::Cache::new(&ws).put_text(k, &files, info, &notes));
        finish(py, &notes, r, None)
    }

    fn disk_guard(&self, py: Python<'_>, paths: Vec<String>, when: &str) -> PyResult<()> {
        let (ws, notes) = (self.ws(), Notes::default());
        let paths: Vec<&str> = paths.iter().map(String::as_str).collect();
        let r = py.allow_threads(|| tc::ccache::Cache::new(&ws).disk_guard(&paths, when, &notes));
        finish(py, &notes, r, None)
    }

    #[pyo3(signature = (limit))]
    fn cache_prune(&self, py: Python<'_>, limit: Option<f64>) -> (u64, u64) {
        let ws = self.ws();
        py.allow_threads(|| tc::ccache::Cache::new(&ws).prune(limit))
    }

    fn cache_main(&self, py: Python<'_>, args: Vec<String>) -> PyResult<String> {
        let (ws, mut out) = (self.ws(), vec![]);
        quiet(py, py.allow_threads(|| tc::cli::ccache(&ws, &args, &mut out)))?;
        Ok(String::from_utf8_lossy(&out).into_owned())
    }

    /// Is the front end's output kept for a compile with these arguments?
    fn front_end_usable(&self, args: Vec<String>) -> bool {
        tc::fecache::usable(&self.ws(), &args)
    }

    // ---- composed units

    /// A tool's command line with its unit composed: None, or (argv, map, the function a trace is limited to, a line for
    /// the user). adapters: [(option, prefix)]; adapted(prefix:DIR) -> a local adapter's spec as JSON, or None
    #[allow(clippy::type_complexity)]
    fn take_argv(
        &self, py: Python<'_>, argv: Vec<String>, adapters: Vec<(String, String)>, adapted: Bound<'_, PyAny>,
    ) -> PyResult<Option<(Vec<String>, UnitMap, Option<String>, String)>> {
        let adapters: Vec<tc::unit::Adapter> = adapters.into_iter().map(|(option, prefix)| tc::unit::Adapter { option, prefix }).collect();
        let raised = RefCell::new(None);
        let load = |s: &str| load_spec(s, &adapted, &raised);
        let r = tc::unit::take_argv(&self.ws(), &argv, &adapters, &load);
        let r = finish(py, &Notes::default(), r, raised.borrow_mut().take())?;
        Ok(r.map(|t| (t.argv, UnitMap(t.map), t.func, t.said)))
    }

    fn unit_default_out(&self, py: Python<'_>, spec: &str, cand: &str, argv: Vec<String>) -> PyResult<String> {
        Ok(tc::unit::default_out(&self.ws(), &quiet(py, spec_of(spec))?, cand, &argv))
    }
}

fn load_spec(s: &str, adapted: &Bound<'_, PyAny>, raised: &RefCell<Option<PyErr>>) -> tc::Result<tc::unit::Spec> {
    match adapted.call1((s,)).and_then(|v| v.extract::<Option<String>>()) {
        Ok(Some(json)) => spec_of(&json),
        Ok(None) => tc::unit::Spec::load(s),
        Err(e) => {
            *raised.borrow_mut() = Some(e);
            Err(Error::Stopped)
        }
    }
}

fn spec_of(json: &str) -> tc::Result<tc::unit::Spec> {
    serde_json::from_str(json).map_err(|e| Error::Refused(format!("unit spec: {}", e)))
}

/// The line map of a composed unit.
#[pyclass(frozen)]
pub struct UnitMap(tc::unit::Map);

#[pymethods]
impl UnitMap {
    #[new]
    fn new(json: &str) -> PyResult<UnitMap> {
        serde_json::from_str(json).map(UnitMap).map_err(|e| PyValueError::new_err(e.to_string()))
    }
    fn json(&self) -> PyResult<String> {
        serde_json::to_string(&self.0).map_err(|e| PyValueError::new_err(e.to_string()))
    }
    /// (kind, file, line)
    fn place(&self, n: i64) -> (&'static str, Option<&str>, Option<usize>) {
        let p = self.0.place(n);
        (p.kind.map_or("tu", |k| k.name()), p.file, p.line)
    }
    fn candidate_line(&self, n: i64) -> Option<usize> {
        self.0.candidate_line(n)
    }
    fn unit_line(&self, c: i64) -> Option<usize> {
        self.0.unit_line(c)
    }
    fn label(&self, n: i64) -> String {
        self.0.label(n)
    }
    fn offsets(&self) -> Option<(usize, i64)> {
        self.0.offsets()
    }
}

/// (text, map) of a unit; spec: its JSON
#[pyfunction]
#[pyo3(signature = (spec, cand))]
fn unit_compose<'py>(py: Python<'py>, spec: &str, cand: Option<&str>) -> PyResult<(Bound<'py, PyBytes>, UnitMap)> {
    let (text, map) = quiet(py, spec_of(spec).and_then(|s| tc::unit::compose(&s, cand)))?;
    Ok((PyBytes::new(py, &tc::unit::bytes_of(&text)), UnitMap(map)))
}

#[pyfunction]
#[pyo3(signature = (spec, cand, out))]
fn unit_write(py: Python<'_>, spec: &str, cand: Option<&str>, out: &str) -> PyResult<UnitMap> {
    quiet(py, spec_of(spec).and_then(|s| tc::unit::write(&s, cand, out))).map(UnitMap)
}

#[pyfunction]
#[pyo3(signature = (out, variant))]
fn unit_extract<'py>(py: Python<'py>, out: &str, variant: Option<&str>) -> PyResult<Bound<'py, PyBytes>> {
    Ok(PyBytes::new(py, &tc::unit::bytes_of(&quiet(py, tc::unit::extract(out, variant))?)))
}

#[pyfunction]
fn unit_main<'py>(py: Python<'py>, args: Vec<String>, adapted: Bound<'py, PyAny>) -> PyResult<Bound<'py, PyBytes>> {
    let raised = RefCell::new(None);
    let r = tc::unit::command(&args, &|s| load_spec(s, &adapted, &raised));
    let r = finish(py, &Notes::default(), r, raised.borrow_mut().take())?;
    Ok(PyBytes::new(py, &r))
}

#[pyfunction]
fn unit_spec(py: Python<'_>, s: &str) -> PyResult<PyObject> {
    // the tools change a spec (its name, its flags) before they compose it: a plain dict
    let spec = quiet(py, tc::unit::Spec::load(s))?;
    let d = PyDict::new(py);
    d.set_item("parts", spec.parts.iter().map(|p| part(py, p)).collect::<PyResult<Vec<_>>>()?)?;
    d.set_item("flags", spec.flags)?;
    d.set_item("func", spec.func)?;
    d.set_item("name", spec.name)?;
    d.set_item("origin", spec.origin)?;
    Ok(d.into_any().unbind())
}

fn part<'py>(py: Python<'py>, p: &tc::unit::Part) -> PyResult<Bound<'py, PyDict>> {
    use tc::unit::{Candidate, Part};
    let d = PyDict::new(py);
    match p {
        Part::Text { text } => d.set_item("text", text)?,
        Part::Include { include } => d.set_item("include", include)?,
        Part::Inline { inline, drop } => {
            d.set_item("inline", inline)?;
            d.set_item("drop", drop)?;
        }
        Part::Hoisted { hoisted } => d.set_item("hoisted", hoisted)?,
        Part::Candidate(c) => {
            match &c.candidate {
                Candidate::Path(p) => d.set_item("candidate", p)?,
                Candidate::Given(b) => d.set_item("candidate", b)?,
            }
            d.set_item("drop", &c.drop)?;
            d.set_item("hoist", &c.hoist)?;
            d.set_item("incdirs", &c.incdirs)?;
        }
    }
    Ok(d)
}

// ---- small things

#[pyfunction]
fn file_sha(path: &str) -> PyResult<String> {
    os(tc::ccache::file_sha(path))
}
#[pyfunction]
fn include_closure(src: &str, dirs: Vec<String>) -> Vec<String> {
    tc::ccache::include_closure(src, &dirs)
}
#[pyfunction]
fn host_path(p: &str) -> String {
    tc::paths::host_path(p)
}
#[pyfunction]
fn winpath(p: &str) -> String {
    tc::paths::winpath(p)
}
#[pyfunction]
fn msvc_convert(args: Vec<String>) -> Vec<String> {
    tc::msvc::convert(&args)
}
#[pyfunction]
fn pch_refused(text: &str) -> bool {
    tc::msvc::pch_refused(text)
}
#[pyfunction]
fn front_end_runs_here(build: &str) -> bool {
    tc::fecache::runs_here(&BuildId::named(build))
}
#[pyfunction]
fn func_pat(p: &str) -> String {
    c2core::func_pat(p)
}
#[pyfunction]
fn func_decl(p: &str) -> String {
    tc::names::func_decl(p)
}
#[pyfunction]
fn func_filter(p: &str) -> Vec<String> {
    tc::names::func_filter(p)
}
#[pyfunction]
fn func_match(p: &str, name: &str) -> bool {
    c2core::func_match(p, name)
}
#[pyfunction]
fn anon_ns(s: &str) -> String {
    c2core::anon_ns(s)
}
/// (start, end) in characters; KeyError when the listing has no such function
#[pyfunction]
fn listing_proc(text: &str, func: &str) -> PyResult<(usize, usize)> {
    let r = tc::names::listing_proc(text, func).map_err(|e| PyKeyError::new_err(e.to_string()))?;
    let a = text[..r.start].chars().count();
    Ok((a, a + text[r].chars().count()))
}
/// 14.00's c2force points, as JSON (the other builds' are in tools/c2builds)
#[pyfunction]
fn force_1400() -> &'static str {
    tc::builds::FORCE_1400
}
/// A trace log with its events in words; hooks: dicts with name, e, x
#[pyfunction]
fn decode_log(log: &str, hooks: Vec<Bound<'_, PyAny>>) -> PyResult<String> {
    let one = |h: &Bound<'_, PyAny>| -> PyResult<tc::decode::Named> {
        Ok(tc::decode::Named { name: h.get_item("name")?.extract()?, on_entry: h.get_item("e")?.extract()?, on_exit: h.get_item("x")?.extract()? })
    };
    let hooks = hooks.iter().map(one).collect::<PyResult<Vec<_>>>()?;
    tc::decode::decode(log, &hooks).map_err(|e| PyTypeError::new_err(e.to_string()))
}

pub fn add(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<PyToolchain>()?;
    m.add_class::<PyImage>()?;
    m.add_class::<UnitMap>()?;
    m.add_function(wrap_pyfunction!(relocations, m)?)?;
    m.add_function(wrap_pyfunction!(reloc_mask, m)?)?;
    m.add_function(wrap_pyfunction!(address_operands, m)?)?;
    m.add_function(wrap_pyfunction!(paired_mask, m)?)?;
    m.add_function(wrap_pyfunction!(unit_compose, m)?)?;
    m.add_function(wrap_pyfunction!(unit_write, m)?)?;
    m.add_function(wrap_pyfunction!(unit_extract, m)?)?;
    m.add_function(wrap_pyfunction!(unit_main, m)?)?;
    m.add_function(wrap_pyfunction!(unit_spec, m)?)?;
    m.add_function(wrap_pyfunction!(file_sha, m)?)?;
    m.add_function(wrap_pyfunction!(include_closure, m)?)?;
    m.add_function(wrap_pyfunction!(host_path, m)?)?;
    m.add_function(wrap_pyfunction!(winpath, m)?)?;
    m.add_function(wrap_pyfunction!(msvc_convert, m)?)?;
    m.add_function(wrap_pyfunction!(pch_refused, m)?)?;
    m.add_function(wrap_pyfunction!(front_end_runs_here, m)?)?;
    m.add_function(wrap_pyfunction!(func_pat, m)?)?;
    m.add_function(wrap_pyfunction!(func_decl, m)?)?;
    m.add_function(wrap_pyfunction!(func_filter, m)?)?;
    m.add_function(wrap_pyfunction!(func_match, m)?)?;
    m.add_function(wrap_pyfunction!(anon_ns, m)?)?;
    m.add_function(wrap_pyfunction!(listing_proc, m)?)?;
    m.add_function(wrap_pyfunction!(force_1400, m)?)?;
    m.add_function(wrap_pyfunction!(decode_log, m)?)?;
    Ok(())
}
