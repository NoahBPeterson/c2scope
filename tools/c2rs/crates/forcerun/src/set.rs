//! The directives of a run, by the place they take in a file and in the DLL's numbering.

use c2force::directive::{Directive, List, PadAt, PadLine};

/// A `pad` line and the element whose colour makes the hole (its name for the DLL, what it is), or why none does.
#[derive(Clone, Debug)]
pub struct Pad {
    pub line: PadLine,
    pub at: Result<(i32, String), String>,
}

#[derive(Clone, Debug, Default)]
pub struct Set {
    /// inline, inlinelog and dest lines decide the IL every other line is named on
    pub inline: Vec<Directive>,
    pub dest: Vec<Directive>,
    pub reg: Vec<Directive>,
    pub slot: Vec<Directive>,
    /// two elements trade slots: two slot lines, once the layout is known
    pub sswap: Vec<Directive>,
    pub scratch: Vec<Directive>,
    /// order and hold chains
    pub order: Vec<Directive>,
    /// corder, cwidth, csplit, cjoin
    pub colour: Vec<Directive>,
    pub pad: Vec<Pad>,
    /// swap, fpreg, spill, unspill, prio, riscify
    pub value: Vec<Directive>,
    /// the cross-block kinds, frame, flowlog
    pub flow: Vec<Directive>,
}

pub fn is_log(d: &Directive) -> bool {
    matches!(d, Directive::List(_))
}

impl Set {
    /// Err: a kind this driver does not force (cl 17.00's).
    pub fn put(&mut self, d: Directive) -> Result<(), Directive> {
        match &d {
            Directive::Inline(_) => self.inline.push(d),
            Directive::List(l) if l.what == List::Inline => self.inline.push(d),
            Directive::Dest(_) => self.dest.push(d),
            Directive::Reg(_) => self.reg.push(d),
            Directive::Slot(_) => self.slot.push(d),
            Directive::Sswap(_) => self.sswap.push(d),
            Directive::Scratch(_) => self.scratch.push(d),
            Directive::Order(_) => self.order.push(d),
            Directive::Corder(_) | Directive::Cwidth(_) | Directive::Csplit(_) | Directive::Cjoin(_) => self.colour.push(d),
            Directive::Pad(p) => self.pad.push(Pad { line: p.clone(), at: Err("not resolved".into()) }),
            Directive::Swap(_) | Directive::Fpreg(_) | Directive::Spill(_) | Directive::Unspill(_) | Directive::Prio(_) | Directive::Riscify(_) => self.value.push(d),
            Directive::Flow(_) | Directive::Frame(_) => self.flow.push(d),
            Directive::List(l) if l.what == List::Flow => self.flow.push(d),
            Directive::Shrinkwrap(_) | Directive::Speed(_) | Directive::Recalc(_) | Directive::RecalcLoad(_) | Directive::Layout(_) | Directive::Counts(_)
            | Directive::Conv(_) | Directive::List(_) => return Err(d),
        }
        Ok(())
    }
    /// The inline and dest lines that force something: upstream of every other kind.
    pub fn upstream(&self) -> Vec<Directive> {
        self.inline.iter().chain(&self.dest).filter(|d| !is_log(d)).cloned().collect()
    }
    /// The flow lines that force something.
    pub fn flow_real(&self) -> Vec<Directive> {
        self.flow.iter().filter(|d| !is_log(d)).cloned().collect()
    }
    fn chosen(&self, pad: impl Fn(&Pad) -> Directive) -> Vec<Directive> {
        let pads: Vec<Directive> = self.pad.iter().map(pad).collect();
        [&self.reg, &self.slot, &self.scratch, &self.order, &self.colour, &pads, &self.value].into_iter().flatten().cloned().collect()
    }
    /// The lines between the upstream and the flow ones, as they are compiled: the DLL numbers them from 0.
    pub fn compiled(&self) -> Vec<Directive> {
        self.chosen(|p| PadLine { at: PadAt::Elem(p.at.as_ref().map_or(-1, |x| x.0)), ..p.line.clone() }.into())
    }
    /// The same lines as a file has them.
    pub fn written(&self) -> Vec<Directive> {
        self.chosen(|p| p.line.clone().into())
    }
    /// .. with the lines every compile of the run has.
    pub fn with_all(&self, lines: &[Directive]) -> Vec<Directive> {
        lines.iter().cloned().chain(self.upstream()).chain(self.flow.iter().cloned()).collect()
    }
}
