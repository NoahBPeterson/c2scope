//! The project's side of a proof: its own Python modules (how a file is built, which compiled function stands for an address,
//! what counts as byte-exact, how a marker is read and written) run in a process of their own (`tools/prove_layout.py --host
//! REPO`), one per worker, asked one JSON line at a time.
use crate::stop::{stop, Result};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use toolchain::error::io;
use toolchain::workspace::Workspace;

/// Which build of the function a code is; the host keeps one of each.
#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Build {
    Base,
    Pinned,
    Forced,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum Ask<'a> {
    Marks,
    Function { va: u32 },
    Source { path: &'a str },
    Link { path: &'a str, lines: Vec<&'a str>, keep: &'a str },
    Pick { va: u32, build: Build, obj: Option<&'a str> },
    Judge { va: u32, build: Build },
    Exact { va: u32, build: Build },
    Show { va: u32, build: Build },
    Pairing { va: u32, build: Build, over: &'a [i64], extra: &'a [i64] },
    Original { va: u32, at: i64 },
    ForcedParts { note: &'a str },
    SetState { path: &'a str, va: u32, note: &'a str },
    OriginalLines { va: u32 },
    Listing { build: Build, obj: &'a str, name: &'a str },
    Why { path: &'a str, name: &'a str, keep: &'a str, wants: &'a [(String, &'a str)] },
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Reply<T> {
    Ok(T),
    /// `TYPE message`
    Error(String),
}

/// A marker's state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    Exact,
    Layout,
    Forced,
    Open,
}

/// What a function's marker in src/ says.
#[derive(Clone, Debug, Deserialize)]
pub struct Mark {
    pub state: State,
    pub note: String,
    pub path: String,
}

impl Mark {
    /// The order and lines the marker claims.
    pub fn given(&self) -> Option<&str> {
        Some(self.note.as_str()).filter(|n| self.state == State::Forced && !n.is_empty())
    }
}

/// A piece of the original: an address and its bytes.
#[derive(Clone, Debug, Deserialize)]
pub struct Piece {
    pub va: i64,
    #[serde(deserialize_with = "hex")]
    pub bytes: Vec<u8>,
}

impl Piece {
    pub fn holds(&self, va: i64) -> bool {
        (self.va..self.va + self.bytes.len() as i64).contains(&va)
    }
}

/// The original function.
#[derive(Clone, Debug, Deserialize)]
pub struct Function {
    pub name: String,
    pub main: Piece,
    pub cold: Vec<Piece>,
}

impl Function {
    pub fn pieces(&self) -> impl Iterator<Item = &Piece> {
        std::iter::once(&self.main).chain(&self.cold)
    }
    pub fn at(&self, va: i64) -> &[u8] {
        self.pieces().find(|p| p.holds(va)).map_or(&[], |p| &p.bytes[(va - p.va) as usize..])
    }
}

/// A relocation in our code.
#[derive(Clone, Debug, Deserialize)]
pub struct Reloc {
    pub at: i64,
    pub symbol: String,
    /// a 32-bit address: where in the function it points, None outside it
    pub address: bool,
    pub to: Option<i64>,
}

/// Our function as the project reads it: its cold pieces after it.
#[derive(Clone, Debug, Deserialize)]
pub struct Code {
    pub name: String,
    #[serde(deserialize_with = "hex")]
    pub bytes: Vec<u8>,
    /// (offset, length)
    pub pieces: Vec<(usize, usize)>,
    pub relocs: Vec<Reloc>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    Exact,
    /// only where the blocks stand differs
    Layout,
    Differs,
}

impl Verdict {
    /// The project's word for it.
    pub fn word(self) -> &'static str {
        match self {
            Verdict::Exact => "exact",
            Verdict::Layout => "layout",
            Verdict::Differs => "differs",
        }
    }
}

impl std::fmt::Display for Verdict {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(match self {
            Verdict::Exact => "EXACT",
            Verdict::Layout => "LAYOUT",
            Verdict::Differs => "DIFFERS",
        })
    }
}

/// How a source file is compiled.
#[derive(Clone, Debug, Deserialize)]
pub struct Source {
    pub ltcg: bool,
    pub cl: Vec<String>,
}

/// The walk of the project's comparison: its problems (none: the two are the same up to where the blocks stand), and the
/// (our offset, the original's address) of each step.
#[derive(Clone, Debug, Default, Deserialize)]
pub struct Pairing {
    pub problems: Vec<String>,
    pub pairs: Vec<(i64, i64)>,
}

/// An instruction of the original.
#[derive(Clone, Debug, Deserialize)]
pub struct Original {
    pub mnemonic: String,
    /// it holds an address
    pub address: bool,
}

fn hex<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Vec<u8>, D::Error> {
    let s = String::deserialize(d)?;
    crate::api::bytes(&s).map_err(serde::de::Error::custom)
}

pub struct Host {
    child: Child,
    to: Option<ChildStdin>,
    from: BufReader<ChildStdout>,
}

impl Host {
    pub fn start(ws: &Workspace, repo: &str) -> Result<Host> {
        let mut child = io("python", Command::new(&ws.python).arg(ws.path("tools/prove_layout.py")).args(["--host", repo])
            .stdin(Stdio::piped()).stdout(Stdio::piped()).spawn())?;
        let (to, Some(from)) = (child.stdin.take(), child.stdout.take()) else { return stop("prove_layout: no pipe to the project's process") };
        Ok(Host { child, to, from: BufReader::new(from) })
    }

    fn ask<T: DeserializeOwned>(&mut self, q: Ask) -> Result<T> {
        let text = serde_json::to_string(&q).map_err(|e| e.to_string())?;
        let gone = || "prove_layout: the project's process ended".to_string();
        let to = self.to.as_mut().ok_or_else(gone)?;
        writeln!(to, "{text}").and_then(|_| to.flush()).map_err(|_| gone())?;
        let mut line = String::new();
        if self.from.read_line(&mut line).map_err(|e| e.to_string())? == 0 {
            return Err(gone().into());
        }
        match serde_json::from_str(&line).map_err(|e| format!("prove_layout: the project's process: {e}"))? {
            Reply::Ok(v) => Ok(v),
            Reply::Error(e) => stop(e),
        }
    }

    pub fn marks(&mut self) -> Result<BTreeMap<u32, Mark>> {
        let l: Vec<(u32, Mark)> = self.ask(Ask::Marks)?;
        Ok(l.into_iter().collect())
    }
    pub fn function(&mut self, va: u32) -> Result<Function> {
        self.ask(Ask::Function { va })
    }
    pub fn source(&mut self, path: &str) -> Result<Source> {
        self.ask(Ask::Source { path })
    }
    /// Build a `// build: ltcg` file under the tracing DLL -> the log; `pick` without an object then reads its result.
    pub fn link(&mut self, path: &str, lines: Vec<&str>, keep: &str) -> Result<String> {
        self.ask(Ask::Link { path, lines, keep })
    }
    /// The function of a build that stands for va.
    pub fn pick(&mut self, va: u32, build: Build, obj: Option<&str>) -> Result<Option<Code>> {
        self.ask(Ask::Pick { va, build, obj })
    }
    pub fn judge(&mut self, va: u32, build: Build) -> Result<(Verdict, Vec<String>)> {
        self.ask(Ask::Judge { va, build })
    }
    /// The problems of a byte comparison; none: byte-exact.
    pub fn exact(&mut self, va: u32, build: Build) -> Result<Vec<String>> {
        self.ask(Ask::Exact { va, build })
    }
    /// Both listings side by side.
    pub fn show(&mut self, va: u32, build: Build) -> Result<String> {
        self.ask(Ask::Show { va, build })
    }
    /// The comparison with our instructions at `over` and the original's at `extra` passed over.
    pub fn pairing(&mut self, va: u32, build: Build, over: &[i64], extra: &[i64]) -> Result<Pairing> {
        self.ask(Ask::Pairing { va, build, over, extra })
    }
    pub fn original(&mut self, va: u32, at: i64) -> Result<Option<Original>> {
        self.ask(Ask::Original { va, at })
    }
    /// A forced marker's (block order or "", other lines); None: the project does not take it.
    pub fn forced_parts(&mut self, note: &str) -> Result<Option<(String, Vec<String>)>> {
        self.ask(Ask::ForcedParts { note })
    }
    /// Write `forced NOTE` into the marker.
    pub fn set_state(&mut self, path: &str, va: u32, note: &str) -> Result<()> {
        self.ask(Ask::SetState { path, va, note })
    }
    /// The original's instructions as the project lists them.
    pub fn original_lines(&mut self, va: u32) -> Result<Vec<String>> {
        self.ask(Ask::OriginalLines { va })
    }
    /// The instructions of an object's function, relocated operands named as `original_lines` names them. The host then has it
    /// as this build, for `judge`.
    pub fn listing(&mut self, build: Build, obj: &str, name: &str) -> Result<Option<Vec<String>>> {
        self.ask(Ask::Listing { build, obj, name })
    }
    /// What the NColor model says decided each variable's register in the unforced compile, against the register wanted.
    pub fn why(&mut self, path: &str, name: &str, keep: &str, wants: &[(String, &str)]) -> Result<Vec<String>> {
        self.ask(Ask::Why { path, name, keep, wants })
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        self.to = None; // it ends when its input does
        let _ = self.child.wait();
    }
}
