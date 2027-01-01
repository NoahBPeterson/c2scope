//! A command line in argparse's manner: `--opt V` and `--opt=V`, flags, one option that takes every following word,
//! and unique prefixes of long options.

use crate::types::*;

#[derive(Clone, Copy, PartialEq)]
pub enum Take {
    Flag,
    One,
    Many,
}

pub struct Args {
    pub free: Vec<String>,
    given: Vec<(&'static str, String)>,
}

impl Args {
    pub fn parse(argv: &[String], known: &[(&'static str, Take)]) -> R<Args> {
        let mut out = Args { free: vec![], given: vec![] };
        let mut k = 0;
        while k < argv.len() {
            let a = &argv[k];
            k += 1;
            if !a.starts_with("--") || a.len() < 3 {
                out.free.push(a.clone());
                continue;
            }
            let (name, attached) = match a.split_once('=') {
                Some((n, v)) => (n, Some(v.to_string())),
                None => (a.as_str(), None),
            };
            let hit = known.iter().find(|x| x.0 == name).or_else(|| {
                let mut near = known.iter().filter(|x| x.0.starts_with(name));
                near.next().filter(|_| near.next().is_none())
            });
            let Some(&(opt, take)) = hit else { return err(format!("unrecognized arguments: {a}")) };
            match take {
                Take::Flag => out.given.push((opt, String::new())),
                Take::One => {
                    let v = match attached {
                        Some(v) => v,
                        None => {
                            let v = argv.get(k).ok_or_else(|| Error(format!("argument {opt}: expected one argument")))?;
                            k += 1;
                            v.clone()
                        }
                    };
                    out.given.push((opt, v));
                }
                Take::Many => {
                    let n = out.given.len();
                    out.given.extend(attached.into_iter().map(|v| (opt, v)));
                    while argv.get(k).is_some_and(|x| !x.starts_with("--")) {
                        out.given.push((opt, argv[k].clone()));
                        k += 1;
                    }
                    if out.given.len() == n {
                        return err(format!("argument {opt}: expected at least one argument"));
                    }
                }
            }
        }
        Ok(out)
    }

    pub fn flag(&self, name: &str) -> bool {
        self.given.iter().any(|x| x.0 == name)
    }
    pub fn get(&self, name: &str) -> Option<&str> {
        self.given.iter().rev().find(|x| x.0 == name).map(|x| x.1.as_str())
    }
    pub fn all(&self, name: &str) -> Vec<String> {
        self.given.iter().filter(|x| x.0 == name).map(|x| x.1.clone()).collect()
    }
    pub fn number<T: std::str::FromStr>(&self, name: &str, default: T) -> R<T> {
        match self.get(name) {
            None => Ok(default),
            Some(v) => v.trim().parse().map_err(|_| Error(format!("argument {name}: invalid value: '{v}'"))),
        }
    }
}

/// `--va` (hex, with or without 0x).
pub fn va(t: &str) -> R<u64> {
    u64::from_str_radix(t.trim().trim_start_matches("0x").trim_start_matches("0X"), 16).map_err(|_| Error(format!("--va {t}: not hexadecimal")))
}
