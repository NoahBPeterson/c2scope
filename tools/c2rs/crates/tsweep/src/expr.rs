//! `--metric` and `--show`: expressions in the Python syntax tsweep's users write (`hinge(prio('this',2), 79) +
//! 10*(sat(0xa8)!='eax')`). Numbers, strings, True / False / None, tuples and lists, the arithmetic, bit, comparison
//! (chains, `in`, `is`) and boolean operators, `a if c else b`, calls of the names tsweep gives, indexing and slicing,
//! and the string methods startswith, endswith, find, count, split, strip, lower, upper, replace. No lambdas,
//! comprehensions, f-strings or other builtins.

use std::cmp::Ordering;
use std::fmt;

#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    None,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Tuple(Vec<Value>),
    List(Vec<Value>),
}

/// An exception as Python words it: the class, and str() of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Raised {
    pub class: &'static str,
    pub text: String,
}

impl fmt::Display for Raised {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}: {}", self.class, self.text)
    }
}

pub fn raise<T>(class: &'static str, text: impl Into<String>) -> Result<T, Raised> {
    Err(Raised { class, text: text.into() })
}

/// repr() of a string.
pub fn repr_str(s: &str) -> String {
    let quote = if s.contains('\'') && !s.contains('"') { '"' } else { '\'' };
    let mut out = String::from(quote);
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c == quote => {
                out.push('\\');
                out.push(c);
            }
            c if (c as u32) < 0x20 || c as u32 == 0x7f => out.push_str(&format!("\\x{:02x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push(quote);
    out
}

fn float_str(x: f64) -> String {
    if x.is_nan() {
        return "nan".into();
    }
    if x.is_infinite() {
        return if x > 0.0 { "inf".into() } else { "-inf".into() };
    }
    if x != 0.0 && !(1e-4..1e16).contains(&x.abs()) {
        let s = format!("{x:e}");
        let (m, e) = s.split_once('e').unwrap_or((&s, "0"));
        let e: i32 = e.parse().unwrap_or(0);
        return format!("{m}e{}{:02}", if e < 0 { '-' } else { '+' }, e.abs());
    }
    let s = format!("{x}");
    if s.contains('.') { s } else { s + ".0" }
}

impl Value {
    pub fn type_name(&self) -> &'static str {
        match self {
            Value::None => "NoneType",
            Value::Bool(_) => "bool",
            Value::Int(_) => "int",
            Value::Float(_) => "float",
            Value::Str(_) => "str",
            Value::Tuple(_) => "tuple",
            Value::List(_) => "list",
        }
    }
    pub fn truth(&self) -> bool {
        match self {
            Value::None => false,
            Value::Bool(b) => *b,
            Value::Int(i) => *i != 0,
            Value::Float(f) => *f != 0.0,
            Value::Str(s) => !s.is_empty(),
            Value::Tuple(v) | Value::List(v) => !v.is_empty(),
        }
    }
    pub fn repr(&self) -> String {
        match self {
            Value::Str(s) => repr_str(s),
            _ => self.to_string(),
        }
    }
    fn number(&self) -> Option<Num> {
        match self {
            Value::Bool(b) => Some(Num::I(i64::from(*b))),
            Value::Int(i) => Some(Num::I(*i)),
            Value::Float(f) => Some(Num::F(*f)),
            _ => None,
        }
    }
    /// `==`
    pub fn equals(&self, o: &Value) -> bool {
        match (self.number(), o.number()) {
            (Some(Num::I(a)), Some(Num::I(b))) => a == b,
            (Some(a), Some(b)) => a.float() == b.float(),
            _ => match (self, o) {
                (Value::Tuple(a), Value::Tuple(b)) | (Value::List(a), Value::List(b)) => a.len() == b.len() && a.iter().zip(b).all(|(x, y)| x.equals(y)),
                (Value::Str(a), Value::Str(b)) => a == b,
                (Value::None, Value::None) => true,
                _ => false,
            },
        }
    }
    /// The order of `<`; None: unordered (a NaN).
    pub fn order(&self, o: &Value, op: &str) -> Result<Option<Ordering>, Raised> {
        match (self.number(), o.number()) {
            (Some(Num::I(a)), Some(Num::I(b))) => return Ok(Some(a.cmp(&b))),
            (Some(a), Some(b)) => return Ok(a.float().partial_cmp(&b.float())),
            _ => {}
        }
        match (self, o) {
            (Value::Str(a), Value::Str(b)) => Ok(Some(a.cmp(b))),
            (Value::Tuple(a), Value::Tuple(b)) | (Value::List(a), Value::List(b)) => {
                match a.iter().zip(b).find(|(x, y)| !x.equals(y)) {
                    Some((x, y)) => x.order(y, op),
                    None => Ok(Some(a.len().cmp(&b.len()))),
                }
            }
            _ => raise("TypeError", format!("'{op}' not supported between instances of '{}' and '{}'", self.type_name(), o.type_name())),
        }
    }
}

/// str()
impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let s = match self {
            Value::None => "None".into(),
            Value::Bool(b) => if *b { "True" } else { "False" }.into(),
            Value::Int(i) => i.to_string(),
            Value::Float(x) => float_str(*x),
            Value::Str(s) => s.clone(),
            Value::Tuple(v) => {
                let items: Vec<String> = v.iter().map(Value::repr).collect();
                if v.len() == 1 { format!("({},)", items[0]) } else { format!("({})", items.join(", ")) }
            }
            Value::List(v) => format!("[{}]", v.iter().map(Value::repr).collect::<Vec<_>>().join(", ")),
        };
        f.pad(&s)
    }
}

#[derive(Clone, Copy)]
enum Num {
    I(i64),
    F(f64),
}

impl Num {
    fn float(self) -> f64 {
        match self {
            Num::I(i) => i as f64,
            Num::F(f) => f,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Binary {
    Add,
    Sub,
    Mul,
    Div,
    Floor,
    Mod,
    Pow,
    And,
    Or,
    Xor,
    Shl,
    Shr,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Compare {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    In,
    NotIn,
    Is,
    IsNot,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unary {
    Neg,
    Pos,
    Invert,
    Not,
}

#[derive(Clone, Debug)]
pub enum Expr {
    Literal(Value),
    Name(String),
    Tuple(Vec<Expr>),
    List(Vec<Expr>),
    Unary(Unary, Box<Expr>),
    Binary(Binary, Box<Expr>, Box<Expr>),
    Compare(Box<Expr>, Vec<(Compare, Expr)>),
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    If { then: Box<Expr>, when: Box<Expr>, or: Box<Expr> },
    Call(Box<Expr>, Vec<Expr>),
    Method(Box<Expr>, String, Vec<Expr>),
    Index(Box<Expr>, Box<Expr>),
    Slice(Box<Expr>, Option<Box<Expr>>, Option<Box<Expr>>, Option<Box<Expr>>),
}

// ------------------------------------------------------------------------------------------------ tokens

#[derive(Clone, Debug, PartialEq)]
enum Token {
    Number(Value),
    Str(String),
    Name(String),
    Op(&'static str),
    End,
}

const OPERATORS: [&str; 30] = ["**", "//", "<<", ">>", "==", "!=", "<=", ">=", "+", "-", "*", "/", "%", "&", "|", "^", "~", "<", ">", "(", ")",
    "[", "]", ",", ".", ":", "=", "{", "}", "@"];

fn syntax<T>() -> Result<T, Raised> {
    raise("SyntaxError", "invalid syntax (<string>, line 1)")
}

fn tokens(text: &str) -> Result<Vec<Token>, Raised> {
    let c: Vec<char> = text.chars().collect();
    let (mut out, mut i) = (vec![], 0);
    while i < c.len() {
        let x = c[i];
        if x.is_whitespace() || x == '\\' && c.get(i + 1) == Some(&'\n') {
            i += 1;
        } else if x == '#' {
            break;
        } else if x.is_ascii_digit() || x == '.' && c.get(i + 1).is_some_and(char::is_ascii_digit) {
            let start = i;
            let radix = x == '0' && c.get(i + 1).is_some_and(|p| "xXoObB".contains(*p));
            while i < c.len() && (c[i].is_ascii_alphanumeric() || c[i] == '_' || !radix && c[i] == '.'
                || !radix && "+-".contains(c[i]) && "eE".contains(c[i - 1]))
            {
                i += 1;
            }
            let t: String = c[start..i].iter().filter(|c| **c != '_').collect();
            let v = if radix {
                let base = match t.as_bytes().get(1) {
                    Some(b'x' | b'X') => 16,
                    Some(b'o' | b'O') => 8,
                    _ => 2,
                };
                i64::from_str_radix(&t[2..], base).ok().map(Value::Int)
            } else if t.contains(['.', 'e', 'E']) {
                t.parse().ok().map(Value::Float)
            } else if t.len() > 1 && t.starts_with('0') && t.bytes().any(|b| b != b'0') {
                None
            } else {
                t.parse().ok().map(Value::Int)
            };
            match v {
                Some(v) => out.push(Token::Number(v)),
                None => return syntax(),
            }
        } else if x.is_alphabetic() || x == '_' {
            let start = i;
            while i < c.len() && (c[i].is_alphanumeric() || c[i] == '_') {
                i += 1;
            }
            let word: String = c[start..i].iter().collect();
            if i < c.len() && "'\"".contains(c[i]) && matches!(word.as_str(), "r" | "u" | "R" | "U") {
                let (s, next) = string(&c, i, word.eq_ignore_ascii_case("r"))?;
                out.push(Token::Str(s));
                i = next;
            } else {
                out.push(Token::Name(word));
            }
        } else if x == '\'' || x == '"' {
            let (s, next) = string(&c, i, false)?;
            out.push(Token::Str(s));
            i = next;
        } else {
            let rest: String = c[i..c.len().min(i + 2)].iter().collect();
            let Some(op) = OPERATORS.iter().find(|op| rest.starts_with(**op)) else { return syntax() };
            out.push(Token::Op(op));
            i += op.len();
        }
    }
    out.push(Token::End);
    Ok(out)
}

/// The string literal whose quote is at `c[i]`, and where it ends.
fn string(c: &[char], mut i: usize, raw: bool) -> Result<(String, usize), Raised> {
    let quote = c[i];
    i += 1;
    let mut s = String::new();
    loop {
        let Some(&x) = c.get(i) else { return raise("SyntaxError", "unterminated string literal (<string>, line 1)") };
        i += 1;
        if x == quote {
            return Ok((s, i));
        }
        if x != '\\' {
            s.push(x);
            continue;
        }
        let Some(&e) = c.get(i) else { return syntax() };
        i += 1;
        if raw {
            s.push('\\');
            s.push(e);
            continue;
        }
        match e {
            'n' => s.push('\n'),
            't' => s.push('\t'),
            'r' => s.push('\r'),
            '0' => s.push('\0'),
            '\\' | '\'' | '"' => s.push(e),
            'x' => {
                let h: String = c.get(i..i + 2).map(|h| h.iter().collect()).unwrap_or_default();
                let Some(v) = u8::from_str_radix(&h, 16).ok() else { return syntax() };
                s.push(v as char);
                i += 2;
            }
            other => {
                s.push('\\');
                s.push(other);
            }
        }
    }
}

// ------------------------------------------------------------------------------------------------ parser

struct Parser {
    t: Vec<Token>,
    at: usize,
    depth: usize,
}

impl Parser {
    fn peek(&self) -> &Token {
        &self.t[self.at.min(self.t.len() - 1)]
    }
    fn next(&mut self) -> Token {
        let t = self.peek().clone();
        self.at += 1;
        t
    }
    fn op(&mut self, o: &str) -> bool {
        let hit = matches!(self.peek(), Token::Op(x) if *x == o);
        self.at += usize::from(hit);
        hit
    }
    fn word(&mut self, w: &str) -> bool {
        let hit = matches!(self.peek(), Token::Name(x) if x == w);
        self.at += usize::from(hit);
        hit
    }
    fn need(&mut self, o: &str) -> Result<(), Raised> {
        if self.op(o) { Ok(()) } else { syntax() }
    }
    fn closes(&self) -> bool {
        matches!(self.peek(), Token::End | Token::Op(")" | "]" | ":"))
    }

    /// `a, b` is a tuple
    fn list(&mut self) -> Result<Expr, Raised> {
        let first = self.ternary()?;
        if !self.op(",") {
            return Ok(first);
        }
        let mut v = vec![first];
        while !self.closes() {
            v.push(self.ternary()?);
            if !self.op(",") {
                break;
            }
        }
        Ok(Expr::Tuple(v))
    }

    fn ternary(&mut self) -> Result<Expr, Raised> {
        self.depth += 1;
        if self.depth > 100 {
            return raise("SyntaxError", "too many nested parentheses (<string>, line 1)");
        }
        let then = self.or()?;
        let out = if self.word("if") {
            let when = self.or()?;
            if !self.word("else") {
                return syntax();
            }
            Expr::If { then: Box::new(then), when: Box::new(when), or: Box::new(self.ternary()?) }
        } else {
            then
        };
        self.depth -= 1;
        Ok(out)
    }

    fn or(&mut self) -> Result<Expr, Raised> {
        let mut a = self.and()?;
        while self.word("or") {
            a = Expr::Or(Box::new(a), Box::new(self.and()?));
        }
        Ok(a)
    }

    fn and(&mut self) -> Result<Expr, Raised> {
        let mut a = self.not()?;
        while self.word("and") {
            a = Expr::And(Box::new(a), Box::new(self.not()?));
        }
        Ok(a)
    }

    fn not(&mut self) -> Result<Expr, Raised> {
        if self.word("not") {
            Ok(Expr::Unary(Unary::Not, Box::new(self.not()?)))
        } else {
            self.comparison()
        }
    }

    fn comparison(&mut self) -> Result<Expr, Raised> {
        let first = self.binary(0)?;
        let mut rest = vec![];
        loop {
            let c = if self.op("==") {
                Compare::Eq
            } else if self.op("!=") {
                Compare::Ne
            } else if self.op("<=") {
                Compare::Le
            } else if self.op(">=") {
                Compare::Ge
            } else if self.op("<") {
                Compare::Lt
            } else if self.op(">") {
                Compare::Gt
            } else if self.word("in") {
                Compare::In
            } else if self.word("not") {
                if !self.word("in") {
                    return syntax();
                }
                Compare::NotIn
            } else if self.word("is") {
                if self.word("not") { Compare::IsNot } else { Compare::Is }
            } else {
                break;
            };
            rest.push((c, self.binary(0)?));
        }
        Ok(if rest.is_empty() { first } else { Expr::Compare(Box::new(first), rest) })
    }

    /// The left-associative levels, loosest first.
    fn binary(&mut self, level: usize) -> Result<Expr, Raised> {
        const LEVELS: [&[(&str, Binary)]; 6] = [
            &[("|", Binary::Or)],
            &[("^", Binary::Xor)],
            &[("&", Binary::And)],
            &[("<<", Binary::Shl), (">>", Binary::Shr)],
            &[("+", Binary::Add), ("-", Binary::Sub)],
            &[("*", Binary::Mul), ("/", Binary::Div), ("//", Binary::Floor), ("%", Binary::Mod)],
        ];
        let Some(ops) = LEVELS.get(level) else { return self.unary() };
        let mut a = self.binary(level + 1)?;
        while let Some((_, b)) = ops.iter().find(|(o, _)| self.op(o)) {
            a = Expr::Binary(*b, Box::new(a), Box::new(self.binary(level + 1)?));
        }
        Ok(a)
    }

    fn unary(&mut self) -> Result<Expr, Raised> {
        for (o, u) in [("-", Unary::Neg), ("+", Unary::Pos), ("~", Unary::Invert)] {
            if self.op(o) {
                return Ok(Expr::Unary(u, Box::new(self.unary()?)));
            }
        }
        let a = self.postfix()?;
        Ok(if self.op("**") { Expr::Binary(Binary::Pow, Box::new(a), Box::new(self.unary()?)) } else { a })
    }

    fn arguments(&mut self) -> Result<Vec<Expr>, Raised> {
        let mut v = vec![];
        while !self.op(")") {
            v.push(self.ternary()?);
            if !self.op(",") {
                self.need(")")?;
                break;
            }
        }
        Ok(v)
    }

    fn postfix(&mut self) -> Result<Expr, Raised> {
        let mut a = self.atom()?;
        loop {
            if self.op("(") {
                a = Expr::Call(Box::new(a), self.arguments()?);
            } else if self.op(".") {
                let Token::Name(m) = self.next() else { return syntax() };
                self.need("(")?;
                a = Expr::Method(Box::new(a), m, self.arguments()?);
            } else if self.op("[") {
                let part = |p: &mut Parser| -> Result<Option<Box<Expr>>, Raised> {
                    Ok(if p.closes() { None } else { Some(Box::new(p.list()?)) })
                };
                let lo = part(self)?;
                if self.op(":") {
                    let hi = part(self)?;
                    let step = if self.op(":") { part(self)? } else { None };
                    a = Expr::Slice(Box::new(a), lo, hi, step);
                } else {
                    let Some(i) = lo else { return syntax() };
                    a = Expr::Index(Box::new(a), i);
                }
                self.need("]")?;
            } else {
                return Ok(a);
            }
        }
    }

    fn atom(&mut self) -> Result<Expr, Raised> {
        Ok(match self.next() {
            Token::Number(v) => Expr::Literal(v),
            Token::Str(mut s) => {
                while let Token::Str(more) = self.peek() {
                    s.push_str(more);
                    self.at += 1;
                }
                Expr::Literal(Value::Str(s))
            }
            Token::Name(n) => match n.as_str() {
                "True" => Expr::Literal(Value::Bool(true)),
                "False" => Expr::Literal(Value::Bool(false)),
                "None" => Expr::Literal(Value::None),
                "and" | "or" | "not" | "if" | "else" | "in" | "is" | "lambda" | "for" => return syntax(),
                _ => Expr::Name(n),
            },
            Token::Op("(") => {
                if self.op(")") {
                    Expr::Tuple(vec![])
                } else {
                    let e = self.list()?;
                    self.need(")")?;
                    e
                }
            }
            Token::Op("[") => {
                let mut v = vec![];
                while !self.op("]") {
                    v.push(self.ternary()?);
                    if !self.op(",") {
                        self.need("]")?;
                        break;
                    }
                }
                Expr::List(v)
            }
            _ => return syntax(),
        })
    }
}

pub fn parse(text: &str) -> Result<Expr, Raised> {
    // eval() strips leading blanks
    let mut p = Parser { t: tokens(text.trim_start_matches([' ', '\t']))?, at: 0, depth: 0 };
    let e = p.list()?;
    if *p.peek() != Token::End {
        return syntax();
    }
    Ok(e)
}

// ------------------------------------------------------------------------------------------------ evaluation

/// What the names of an expression stand for.
pub trait Names {
    /// A value that is not called (`bdiff`); None: no such name.
    fn value(&self, name: &str) -> Option<Value>;
    /// None: no function of that name.
    fn call(&self, name: &str, args: &[Value]) -> Option<Result<Value, Raised>>;
}

const FUNCTIONS: [&str; 15] = ["prio", "reg", "pops", "cur", "sreg", "rot", "off", "gone", "sat", "ins", "dst", "hinge", "max", "min", "abs"];

fn operands(a: &Value, b: &Value, op: &str) -> Result<(Num, Num), Raised> {
    match (a.number(), b.number()) {
        (Some(x), Some(y)) => Ok((x, y)),
        _ => raise("TypeError", format!("unsupported operand type(s) for {op}: '{}' and '{}'", a.type_name(), b.type_name())),
    }
}

pub fn binary(op: Binary, a: &Value, b: &Value) -> Result<Value, Raised> {
    use Binary::*;
    let name = match op {
        Add => "+", Sub => "-", Mul => "*", Div => "/", Floor => "//", Mod => "%", Pow => "** or pow()", And => "&", Or => "|", Xor => "^",
        Shl => "<<", Shr => ">>",
    };
    match (op, a, b) {
        (Add, Value::Str(x), Value::Str(y)) => return Ok(Value::Str(format!("{x}{y}"))),
        (Add, Value::Tuple(x), Value::Tuple(y)) => return Ok(Value::Tuple(x.iter().chain(y).cloned().collect())),
        (Add, Value::List(x), Value::List(y)) => return Ok(Value::List(x.iter().chain(y).cloned().collect())),
        _ => {}
    }
    let (x, y) = operands(a, b, name)?;
    let overflow = || Raised { class: "OverflowError", text: "the number is too large".into() };
    let zero = |t: &str| Raised { class: "ZeroDivisionError", text: t.into() };
    if let (Num::I(x), Num::I(y)) = (x, y) {
        let v = match op {
            Add => x.checked_add(y).ok_or_else(overflow)?,
            Sub => x.checked_sub(y).ok_or_else(overflow)?,
            Mul => x.checked_mul(y).ok_or_else(overflow)?,
            Div => return if y == 0 { Err(zero("division by zero")) } else { Ok(Value::Float(x as f64 / y as f64)) },
            Floor | Mod => {
                if y == 0 {
                    return Err(zero("integer division or modulo by zero"));
                }
                let (q, r) = (x.checked_div(y).ok_or_else(overflow)?, x.wrapping_rem(y));
                let down = r != 0 && (r < 0) != (y < 0);
                if op == Floor { q - i64::from(down) } else if down { r + y } else { r }
            }
            Pow => {
                if y < 0 {
                    return Ok(Value::Float((x as f64).powf(y as f64)));
                }
                x.checked_pow(u32::try_from(y).map_err(|_| overflow())?).ok_or_else(overflow)?
            }
            And => x & y,
            Or => x | y,
            Xor => x ^ y,
            Shl | Shr => {
                if y < 0 {
                    return raise("ValueError", "negative shift count");
                }
                if op == Shr {
                    x >> y.min(63)
                } else if x == 0 {
                    0
                } else {
                    let v = if y < 63 { x << y } else { 0 };
                    if v >> y.min(63) != x {
                        return Err(overflow());
                    }
                    v
                }
            }
        };
        if matches!(op, And | Or | Xor) && matches!((a, b), (Value::Bool(_), Value::Bool(_))) {
            return Ok(Value::Bool(v != 0));
        }
        return Ok(Value::Int(v));
    }
    let (x, y) = (x.float(), y.float());
    Ok(Value::Float(match op {
        Add => x + y,
        Sub => x - y,
        Mul => x * y,
        Div | Floor | Mod => {
            if y == 0.0 {
                return Err(zero("float division by zero"));
            }
            match op {
                Div => x / y,
                Floor => (x / y).floor(),
                _ => x - (x / y).floor() * y,
            }
        }
        Pow => x.powf(y),
        And | Or | Xor | Shl | Shr => return raise("TypeError", format!("unsupported operand type(s) for {name}")),
    }))
}

fn compare(op: Compare, a: &Value, b: &Value) -> Result<bool, Raised> {
    use Compare::*;
    let contains = || -> Result<bool, Raised> {
        match (a, b) {
            (Value::Str(x), Value::Str(y)) => Ok(y.contains(x.as_str())),
            (_, Value::Tuple(v) | Value::List(v)) => Ok(v.iter().any(|x| x.equals(a))),
            (_, Value::Str(_)) => raise("TypeError", format!("'in <string>' requires string as left operand, not {}", a.type_name())),
            _ => raise("TypeError", format!("argument of type '{}' is not iterable", b.type_name())),
        }
    };
    let same = || a.type_name() == b.type_name() && a.equals(b);
    let order = |s: &str, f: fn(Ordering) -> bool| -> Result<bool, Raised> { Ok(a.order(b, s)?.is_some_and(f)) };
    Ok(match op {
        Eq => a.equals(b),
        Ne => !a.equals(b),
        Lt => order("<", |o| o == Ordering::Less)?,
        Le => order("<=", |o| o != Ordering::Greater)?,
        Gt => order(">", |o| o == Ordering::Greater)?,
        Ge => order(">=", |o| o != Ordering::Less)?,
        In => contains()?,
        NotIn => !contains()?,
        Is => same(),
        IsNot => !same(),
    })
}

/// `max(a, b, ..)` / `max(seq)`
fn extreme(name: &str, args: &[Value], want: Ordering) -> Result<Value, Raised> {
    let items: &[Value] = match args {
        [] => return raise("TypeError", format!("{name} expected at least 1 argument, got 0")),
        [Value::Tuple(v) | Value::List(v)] => v,
        [x] => return raise("TypeError", format!("'{}' object is not iterable", x.type_name())),
        many => many,
    };
    let Some(mut best) = items.first() else { return raise("ValueError", format!("{name}() arg is an empty sequence")) };
    for x in &items[1..] {
        if x.order(best, if want == Ordering::Less { "<" } else { ">" })? == Some(want) {
            best = x;
        }
    }
    Ok(best.clone())
}

fn builtin(name: &str, args: &[Value], names: &dyn Names) -> Result<Value, Raised> {
    match name {
        "max" => extreme("max", args, Ordering::Greater),
        "min" => extreme("min", args, Ordering::Less),
        "abs" => match args {
            [x] => match x.number() {
                Some(Num::I(i)) => Ok(Value::Int(i.saturating_abs())),
                Some(Num::F(f)) => Ok(Value::Float(f.abs())),
                None => raise("TypeError", format!("bad operand type for abs(): '{}'", x.type_name())),
            },
            _ => raise("TypeError", format!("abs() takes exactly one argument ({} given)", args.len())),
        },
        "hinge" => match args {
            [x, t] => extreme("max", &[Value::Int(0), binary(Binary::Sub, x, t)?], Ordering::Greater),
            _ => raise("TypeError", "hinge(x, t) takes two arguments"),
        },
        _ => names.call(name, args).unwrap_or_else(|| raise("NameError", format!("name '{name}' is not defined"))),
    }
}

/// A slice's bounds as Python clips them: the indices taken.
fn slice(len: i64, lo: Option<i64>, hi: Option<i64>, step: i64) -> Vec<usize> {
    let clip = |v: i64| {
        let v = if v < 0 { v.saturating_add(len) } else { v };
        if step > 0 { v.clamp(0, len) } else { v.clamp(-1, len - 1) }
    };
    let mut i = lo.map_or(if step > 0 { 0 } else { len - 1 }, clip);
    let end = hi.map_or(if step > 0 { len } else { -1 }, clip);
    let mut out = vec![];
    while if step > 0 { i < end } else { i > end } {
        out.push(i as usize);
        i = i.saturating_add(step);
    }
    out
}

fn index_of(v: &Value) -> Result<i64, Raised> {
    match v {
        Value::Int(i) => Ok(*i),
        Value::Bool(b) => Ok(i64::from(*b)),
        _ => raise("TypeError", format!("indices must be integers, not {}", v.type_name())),
    }
}

fn method(of: &Value, name: &str, args: &[Value]) -> Result<Value, Raised> {
    let Value::Str(s) = of else { return raise("AttributeError", format!("'{}' object has no attribute '{name}'", of.type_name())) };
    let arg = |k: usize| -> Result<&str, Raised> {
        match args.get(k) {
            Some(Value::Str(a)) => Ok(a),
            _ => raise("TypeError", format!("{name}(): argument {} must be str", k + 1)),
        }
    };
    let count = || -> Result<(), Raised> {
        let want = match name {
            "lower" | "upper" | "strip" | "split" => 0..=1,
            "replace" => 2..=2,
            _ => 1..=1,
        };
        if want.contains(&args.len()) { Ok(()) } else { raise("TypeError", format!("{name}() takes another number of arguments")) }
    };
    let text = |s: &str| Value::Str(s.to_string());
    Ok(match name {
        "startswith" | "endswith" => {
            count()?;
            let test = |a: &str| if name == "startswith" { s.starts_with(a) } else { s.ends_with(a) };
            match &args[0] {
                Value::Tuple(v) => Value::Bool(v.iter().any(|a| matches!(a, Value::Str(a) if test(a)))),
                _ => Value::Bool(test(arg(0)?)),
            }
        }
        "find" => {
            count()?;
            Value::Int(s.find(arg(0)?).map_or(-1, |b| s[..b].chars().count() as i64))
        }
        "count" => {
            count()?;
            let a = arg(0)?;
            Value::Int(if a.is_empty() { s.chars().count() + 1 } else { s.matches(a).count() } as i64)
        }
        "split" => {
            count()?;
            Value::List(if args.is_empty() {
                s.split_whitespace().map(text).collect()
            } else {
                s.split(arg(0)?).map(text).collect()
            })
        }
        "strip" => {
            count()?;
            text(if args.is_empty() { s.trim() } else { s.trim_matches(|c| arg(0).is_ok_and(|a| a.contains(c))) })
        }
        "lower" => text(&s.to_lowercase()),
        "upper" => text(&s.to_uppercase()),
        "replace" => {
            count()?;
            text(&s.replace(arg(0)?, arg(1)?))
        }
        _ => return raise("AttributeError", format!("'str' object has no attribute '{name}'")),
    })
}

pub fn eval(e: &Expr, names: &dyn Names) -> Result<Value, Raised> {
    let ev = |e: &Expr| eval(e, names);
    let all = |v: &[Expr]| v.iter().map(ev).collect::<Result<Vec<_>, _>>();
    Ok(match e {
        Expr::Literal(v) => v.clone(),
        Expr::Name(n) => match names.value(n) {
            Some(v) => v,
            None if n == "inf" => Value::Float(f64::INFINITY),
            None if FUNCTIONS.contains(&n.as_str()) => return raise("TypeError", format!("{n} is a function: call it")),
            None => return raise("NameError", format!("name '{n}' is not defined")),
        },
        Expr::Tuple(v) => Value::Tuple(all(v)?),
        Expr::List(v) => Value::List(all(v)?),
        Expr::Unary(u, x) => {
            let v = ev(x)?;
            match (u, v.number()) {
                (Unary::Not, _) => Value::Bool(!v.truth()),
                (Unary::Neg, Some(Num::I(i))) => Value::Int(i.saturating_neg()),
                (Unary::Neg, Some(Num::F(f))) => Value::Float(-f),
                (Unary::Pos, Some(Num::I(i))) => Value::Int(i),
                (Unary::Pos, Some(Num::F(f))) => Value::Float(f),
                (Unary::Invert, Some(Num::I(i))) => Value::Int(!i),
                _ => return raise("TypeError", format!("bad operand type for unary operator: '{}'", v.type_name())),
            }
        }
        Expr::Binary(op, a, b) => binary(*op, &ev(a)?, &ev(b)?)?,
        Expr::Compare(first, rest) => {
            let mut left = ev(first)?;
            for (op, x) in rest {
                let right = ev(x)?;
                if !compare(*op, &left, &right)? {
                    return Ok(Value::Bool(false));
                }
                left = right;
            }
            Value::Bool(true)
        }
        Expr::And(a, b) => {
            let v = ev(a)?;
            if v.truth() { ev(b)? } else { v }
        }
        Expr::Or(a, b) => {
            let v = ev(a)?;
            if v.truth() { v } else { ev(b)? }
        }
        Expr::If { then, when, or } => {
            if ev(when)?.truth() { ev(then)? } else { ev(or)? }
        }
        Expr::Call(f, args) => match &**f {
            Expr::Name(n) if FUNCTIONS.contains(&n.as_str()) => builtin(n, &all(args)?, names)?,
            other => {
                let v = ev(other)?;
                return raise("TypeError", format!("'{}' object is not callable", v.type_name()));
            }
        },
        Expr::Method(of, name, args) => method(&ev(of)?, name, &all(args)?)?,
        Expr::Index(of, i) => {
            let (v, i) = (ev(of)?, ev(i)?);
            let at = |len: usize| -> Result<usize, Raised> {
                let i = index_of(&i)?;
                let k = if i < 0 { i.saturating_add(len as i64) } else { i };
                if (0..len as i64).contains(&k) { Ok(k as usize) } else { raise("IndexError", "index out of range") }
            };
            match &v {
                Value::Str(s) => {
                    let c: Vec<char> = s.chars().collect();
                    Value::Str(c[at(c.len())?].to_string())
                }
                Value::Tuple(x) | Value::List(x) => x[at(x.len())?].clone(),
                _ => return raise("TypeError", format!("'{}' object is not subscriptable", v.type_name())),
            }
        }
        Expr::Slice(of, lo, hi, step) => {
            let v = ev(of)?;
            let part = |p: &Option<Box<Expr>>| -> Result<Option<i64>, Raised> {
                Ok(match p {
                    Some(e) => match ev(e)? {
                        Value::None => None,
                        v => Some(index_of(&v)?),
                    },
                    None => None,
                })
            };
            let (lo, hi, step) = (part(lo)?, part(hi)?, part(step)?.unwrap_or(1));
            if step == 0 {
                return raise("ValueError", "slice step cannot be zero");
            }
            let take = |len: usize| slice(len as i64, lo, hi, step);
            match &v {
                Value::Str(s) => {
                    let c: Vec<char> = s.chars().collect();
                    Value::Str(take(c.len()).iter().map(|&i| c[i]).collect())
                }
                Value::Tuple(x) => Value::Tuple(take(x.len()).iter().map(|&i| x[i].clone()).collect()),
                Value::List(x) => Value::List(take(x.len()).iter().map(|&i| x[i].clone()).collect()),
                _ => return raise("TypeError", format!("'{}' object is not subscriptable", v.type_name())),
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    struct N;
    impl Names for N {
        fn value(&self, n: &str) -> Option<Value> {
            (n == "bdiff").then_some(Value::Int(7))
        }
        fn call(&self, n: &str, a: &[Value]) -> Option<Result<Value, Raised>> {
            (n == "prio").then(|| Ok(a.first().cloned().unwrap_or(Value::None)))
        }
    }

    #[test]
    fn as_python() {
        // (expression, Python's str() of its value)
        for (e, want) in [
            ("max(bdiff, 3) * 2 - min(1.5, 3) / 4 + abs(-48) % 7 // 1", "19.625"),
            ("(bdiff != 0, -7 // 2, -7 % 2, 7 / 7, 2 ** -1, 1e20, 10 ** 2)", "(True, -4, 1, 1.0, 0.5, 1e+20, 100)"),
            ("'es' in 'esi' and 0 or None", "None"),
            ("0 < bdiff <= 7 and 'yes' or 'no'", "yes"),
            ("bdiff, 'a\\'b', (1,), [], inf", "(7, \"a'b\", (1,), [], inf)"),
            ("1 if not bdiff else prio('this')[1:3] + 'x'[-1]", "hix"),
            ("hinge(9, bdiff) + (True + True) - ~0 ^ 5 & 3 | 8 << 1", "20"),
            ("'mov eax'.split()[0].startswith('m') and 'mov eax'.find('e')", "4"),
        ] {
            assert_eq!(eval(&parse(e).unwrap(), &N).map(|v| v.to_string()), Ok(want.to_string()), "{e}");
        }
        for (e, class) in [("1 +", "SyntaxError"), ("nope", "NameError"), ("None < 1", "TypeError"), ("1 / 0", "ZeroDivisionError")] {
            assert_eq!(parse(e).and_then(|e| eval(&e, &N)).map_err(|r| r.class), Err(class), "{e}");
        }
    }
}
