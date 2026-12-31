//! What tools/tsweep.py (and the Python tools that import it) ask of this crate in their own process (crates/pyext:
//! `c2scope_py.listing`): one request as JSON, one answer as JSON.

use crate::asm::{self, Listing, Range};
use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Call {
    /// the original's `VA mnemonic operands` file -> [listing, the warning to say once or null]
    OrigText { path: String },
    /// our /FAsc listing's instructions of a function
    ListingInstrs { path: String, func: String },
    /// {offset: text} of our listing, the listing's own text
    ListingOffsets { path: String, func: String },
    /// the index of the `ret` behind which a listing runs into the next function
    Overrun { rows: Vec<(String, String)> },
    CsText { listing: Box<Listing> },
    Canon { mn: String, ops: String },
    /// the function-relative offsets the object next to a listing relocates
    ObjRelocs { path: String, name: String },
    AddressRange { listing: Box<Listing>, va0: Option<i64> },
    /// bdiff's keys of one side; `range` None: every number of the image's range is an address
    Bside { listing: Box<Listing>, va0: Option<i64>, range: Option<Range> },
}

/// Why a request has no answer: the Python wrapper raises the exception its callers expect.
pub enum Failure {
    /// KeyError: the listing has no such function
    NoProc(String),
    /// OSError
    Io(String),
    /// ValueError
    Bad(String),
}

fn json<T: Serialize>(v: &T) -> Result<String, Failure> {
    serde_json::to_string(v).map_err(|e| Failure::Bad(e.to_string()))
}

/// A file as Python's text mode reads it: `\n` line ends.
fn text(path: &str) -> Result<String, Failure> {
    let b = std::fs::read(path).map_err(|e| Failure::Io(format!("{path}: {e}")))?;
    let t = String::from_utf8_lossy(&b);
    Ok(if t.contains('\r') { t.replace("\r\n", "\n").replace('\r', "\n") } else { t.into_owned() })
}

fn proc_of(path: &str, func: &str) -> Result<(String, usize, usize), Failure> {
    let t = text(path)?;
    let (i, j) = asm::listing_proc(&t, func).map_err(Failure::NoProc)?;
    Ok((t, i, j))
}

pub fn call(x64: bool, request: &str) -> Result<String, Failure> {
    let q: Call = serde_json::from_str(request).map_err(|e| Failure::Bad(format!("listing request: {e}")))?;
    match q {
        Call::OrigText { path } => {
            let l = asm::orig_text(&text(&path)?, x64).map_err(|e| Failure::Bad(format!("{path}: {e}")))?;
            let warning = asm::orig_warning(&path, &l);
            json(&(l, warning))
        }
        Call::ListingInstrs { path, func } => {
            proc_of(&path, &func)?;
            json(&asm::listing_instrs(&path, &func, x64).map_err(Failure::Bad)?)
        }
        Call::ListingOffsets { path, func } => {
            let (t, i, j) = proc_of(&path, &func)?;
            json(&asm::listing_offsets(&t[i..j]))
        }
        Call::Overrun { rows } => json(&asm::listing_overrun(&rows)),
        Call::CsText { listing } => json(&listing.cs_text()),
        Call::Canon { mn, ops } => json(&asm::canon_listing(&mn, &ops)),
        Call::ObjRelocs { path, name } => json(&asm::obj_relocs(&path, &name).map_err(Failure::Bad)?),
        Call::AddressRange { listing, va0 } => json(&listing.address_range(x64, va0)),
        Call::Bside { listing, va0, range } => {
            let va = va0.or(listing.va0);
            let rng = range.unwrap_or_else(|| {
                // no constants of our side known: every number of the range is an address
                let bare = Listing { relocs: false, ..(*listing).clone() };
                bare.address_range(x64, va)
            });
            json(&listing.bside(x64, va0, Some(&rng)))
        }
    }
}
