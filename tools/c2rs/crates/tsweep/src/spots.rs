//! The `{{a<|>b}}` spots of a template (tools/altspots.py, which sweep.py still uses).
//!
//! A spot ends at its first `}}`. When more `}` follow directly, some may belong to the last alternative
//! (`{{x<|>{ y; }}}`) and some to the code around the spot (`{ {{x;<|>y;}}}`): the last alternative takes as many as give
//! it the brace balance of the first one, and all of them when no number does.

pub struct Spot {
    /// where `{{` is, and behind the closing braces
    pub start: usize,
    pub end: usize,
    /// what stands between
    pub text: String,
}

impl Spot {
    pub fn is_spot(&self) -> bool {
        self.text.contains("<|>")
    }
    pub fn alternatives(&self) -> Vec<String> {
        self.text.split("<|>").map(str::to_string).collect()
    }
}

pub fn find(template: &str) -> Vec<Spot> {
    let mut out = vec![];
    let mut p = 0;
    while let Some(at) = template.get(p..).and_then(|t| t.find("{{")) {
        let start = p + at;
        let Some(len) = template[start + 2..].find("}}") else { break };
        let close = start + 2 + len;
        let run = template[close + 2..].bytes().take_while(|c| *c == b'}').count();
        let mut text = template[start + 2..close].to_string();
        let mut take = run;
        if text.contains("<|>") && run > 0 {
            let balance = |s: &str| s.matches('{').count() as i64 - s.matches('}').count() as i64;
            let alts: Vec<&str> = text.split("<|>").collect();
            let k = balance(alts[alts.len() - 1]) - balance(alts[0]);
            if (0..=run as i64).contains(&k) {
                take = k as usize;
            }
        }
        text.push_str(&"}".repeat(take));
        let end = close + 2 + take;
        out.push(Spot { start, end, text });
        p = end;
    }
    out
}
