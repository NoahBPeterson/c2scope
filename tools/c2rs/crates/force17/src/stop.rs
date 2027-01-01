//! Why a run ended without a result.
use toolchain::Error;

#[derive(Clone, Debug, PartialEq)]
pub enum Stop {
    Help,
    /// a command line that cannot be read (exit status 2)
    Usage(String),
    /// bad input, or something not set up (1)
    Message(String),
    /// cl failed: what it printed, and the line that names its error (2)
    Compile { output: String, why: String },
    Tool(Error),
}

pub type Result<T> = std::result::Result<T, Stop>;

impl From<Error> for Stop {
    fn from(e: Error) -> Stop {
        Stop::Tool(e)
    }
}
impl From<String> for Stop {
    fn from(e: String) -> Stop {
        Stop::Message(e)
    }
}

impl Stop {
    pub fn status(&self) -> i32 {
        match self {
            Stop::Help => 0,
            Stop::Usage(_) | Stop::Compile { .. } => 2,
            Stop::Message(_) => 1,
            Stop::Tool(e) => e.exit_code(),
        }
    }
}

impl std::fmt::Display for Stop {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Stop::Help => Ok(()),
            Stop::Usage(s) | Stop::Message(s) | Stop::Compile { why: s, .. } => f.write_str(s),
            Stop::Tool(e) => write!(f, "{e}"),
        }
    }
}

pub fn stop<T>(why: impl Into<String>) -> Result<T> {
    Err(Stop::Message(why.into()))
}

/// A regular expression of this crate, compiled once.
macro_rules! rx {
    ($t:expr) => {{
        static R: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
        R.get_or_init(|| regex::Regex::new($t).expect("a pattern of this file"))
    }};
}
pub(crate) use rx;
