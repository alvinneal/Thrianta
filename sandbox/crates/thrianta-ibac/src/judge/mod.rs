//! A model as an adviser (IBAC-60 to IBAC-66). Nothing in here decides: an answer
//! goes through [`crate::combine`].

mod output;

pub use output::{JudgeOutput, Kind, MAX_OUTPUT, MAX_REASON, MAX_TIGHTEN, Suggestion, parse};

use crate::{
    digest::Digest,
    intent::{Intent, TaskClass},
    request::Request,
};
use serde::{Deserialize, Serialize};
use std::time::Instant;

/// IBAC-60
pub trait Judge: Send + Sync {
    fn id(&self) -> JudgeId;

    /// The answer as it came. Whoever decides parses it with [`parse`], and does not
    /// rely on a judge to have done so. The same bytes go into the evidence (INV-4).
    fn judge(
        &self,
        input: &JudgeInput,
        deadline: Instant,
    ) -> impl Future<Output = Result<Vec<u8>, JudgeError>> + Send;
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

/// IBAC-62. Phase I3 adds the grant, the session and the claimed tool calls.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JudgeInput {
    pub intent: Intent,
    pub class: TaskClass,
    pub request: Request,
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
    pub const ANSWER: &[u8] = br#"{"verdict":"unsure","confidence":0,"category":"other","reason":"no model","tighten":[]}"#;
}

impl Judge for NullJudge {
    fn id(&self) -> JudgeId {
        JudgeId {
            backend: "null".into(),
            model: String::new(),
            model_version: String::new(),
            prompt: None,
        }
    }

    async fn judge(&self, _: &JudgeInput, _: Instant) -> Result<Vec<u8>, JudgeError> {
        Ok(Self::ANSWER.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        combine::{Budget, Config, combine},
        decision::Outcome,
        intent::Hints,
        verdict::Verdict,
    };
    use std::{
        pin::pin,
        task::{Context, Poll, Waker},
    };

    #[test]
    #[allow(clippy::disallowed_methods)]
    fn ibac60_the_null_judge_is_never_sure() {
        let input = JudgeInput {
            intent: Intent::declare("x".into(), 0, 0, Hints::default()).unwrap(),
            class: TaskClass::Fix,
            request: Request::Exec {
                path: b"/usr/bin/git"[..].into(),
            },
        };
        let answer = pin!(NullJudge.judge(&input, Instant::now()));
        let Poll::Ready(answer) = answer.poll(&mut Context::from_waker(Waker::noop())) else {
            panic!("it has nothing to wait for");
        };
        let output = parse(&answer.unwrap()).unwrap();
        assert_eq!(output.judgement().verdict, Verdict::Unsure);
        assert_eq!(output.tighten(), []);
        for d0 in Outcome::ALL {
            let answer = Some(&output.judgement());
            let result = combine(d0, answer, Budget::Left, &Config::default());
            assert_eq!(result.outcome, d0);
        }
    }
}
