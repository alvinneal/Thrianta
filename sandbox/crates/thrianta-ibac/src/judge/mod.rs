//! A model as an adviser (IBAC-60 to IBAC-66). Nothing in here decides: an answer
//! goes through [`crate::combine`].

#[cfg(feature = "socket")]
pub mod client;
pub mod diff;
mod input;
mod output;
pub(crate) mod redact;
pub mod tighten;

pub use input::{Asked, Declared, JudgeInput, MAX_INPUT, MAX_TOLD, Seen};
pub use output::{JudgeOutput, Kind, MAX_OUTPUT, MAX_REASON, MAX_TIGHTEN, Suggestion, parse};

use crate::digest::Digest;
use serde::{Deserialize, Serialize};
use std::time::Duration;

/// Whether what was asked about waits for the judge (IBAC-70).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum When {
    /// The user is asked, or a commit is applied, after the answer or the deadline.
    First,
    /// The decision is made without it. The answer goes to [`crate::run::Run::opine`].
    Later,
}

/// What to ask a judge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    pub input: JudgeInput,
    pub when: When,
    /// How many events were known.
    pub events: u64,
}

/// IBAC-60. It waits, so whoever asks has a thread for that. The daemon has no other
/// use for an asynchronous runtime.
pub trait Judge: Send {
    /// Comes back after `deadline` at the latest.
    fn judge(&mut self, input: &JudgeInput, deadline: Duration) -> Answer;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    /// Who has answered. A server can change its model at any time.
    pub id: JudgeId,
    /// As it came. Whoever decides parses it with [`parse`], and does not rely on a
    /// judge to have done so. The same bytes go into the evidence (INV-4).
    pub raw: Result<Vec<u8>, JudgeError>,
}

/// Who answered (IBAC-80).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JudgeId {
    pub backend: String,
    pub model: String,
    pub model_version: String,
    /// Of the prompt template (IBAC-73). `None` if the backend has none.
    pub prompt: Option<Digest>,
}

/// Of each name, in characters. A server says what it is called.
const MAX_NAME: usize = 100;

impl JudgeId {
    /// Of a judge that could not say it.
    #[must_use]
    pub fn unknown() -> Self {
        Self {
            backend: "unknown".into(),
            model: String::new(),
            model_version: String::new(),
            prompt: None,
        }
    }

    /// SEC-19
    #[must_use]
    pub fn bounded(self) -> Self {
        let cut = |name: String| name.chars().take(MAX_NAME).collect();
        Self {
            backend: cut(self.backend),
            model: cut(self.model),
            model_version: cut(self.model_version),
            prompt: self.prompt,
        }
    }
}

/// Why there is no answer that can be used. Each counts as `unsure` (INV-5,
/// IBAC-66).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, thiserror::Error)]
#[serde(rename_all = "snake_case")]
pub enum JudgeError {
    #[error("no answer in time")]
    Timeout,
    #[error("cannot be reached")]
    Unavailable,
    #[error("the answer is longer than {MAX_OUTPUT} bytes")]
    TooLong,
    #[error("the answer does not have the form that was asked for")]
    Malformed,
}

/// The default: there is no model, and nothing is ever certain.
#[derive(Debug, Clone, Copy, Default)]
pub struct NullJudge;

impl NullJudge {
    /// Always the same.
    pub const ANSWER: &[u8] = br#"{"verdict":"unsure","category":"other","confidence":0}"#;

    #[must_use]
    pub fn id() -> JudgeId {
        JudgeId {
            backend: "null".into(),
            model: String::new(),
            model_version: String::new(),
            prompt: None,
        }
    }

    #[must_use]
    pub fn answer() -> Answer {
        Answer {
            id: Self::id(),
            raw: Ok(Self::ANSWER.to_vec()),
        }
    }
}

impl Judge for NullJudge {
    fn judge(&mut self, _: &JudgeInput, _: Duration) -> Answer {
        Self::answer()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        combine::{Budget, Config, combine},
        decision::Outcome,
        verdict::Verdict,
    };

    #[test]
    fn ibac60_the_null_judge_is_never_sure() {
        let output = parse(&NullJudge::answer().raw.unwrap()).unwrap();
        assert_eq!(output.judgement().verdict, Verdict::Unsure);
        assert_eq!(output.tighten(), []);
        for d0 in Outcome::ALL {
            let answer = Some(&output.judgement());
            let result = combine(d0, answer, Budget::Left, &Config::default());
            assert_eq!(result.outcome, d0);
        }
    }
}
