//! IBAC-65, IBAC-66: what a model may answer. Its input can hold text of the
//! agent's, so the answer can be the agent's as well.

use super::JudgeError;
use crate::{
    decision::Tightening,
    verdict::{Category, Confidence, Judgement, Verdict},
};
use serde::{Deserialize, Serialize};

/// As much as the evidence keeps (IBAC-80). So whatever had an effect is there in
/// full, and can be parsed again.
pub const MAX_OUTPUT: usize = 2 * 1024;
/// In characters. A judge is asked for less, if at all.
pub const MAX_REASON: usize = 280;
/// As many as may be applied in 10 minutes (IBAC-69).
pub const MAX_TIGHTEN: usize = 5;

/// Only from [`parse`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct JudgeOutput {
    verdict: Verdict,
    confidence: Confidence,
    category: Category,
    reason: String,
    tighten: Vec<Suggestion>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Unchecked {
    verdict: Verdict,
    confidence: Confidence,
    category: Category,
    /// Takes a model without a graphics card longer than all of the rest.
    #[serde(default)]
    reason: String,
    #[serde(default)]
    tighten: Vec<Suggestion>,
}

/// A rule that the model would add. Not checked yet: `value` is any text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Suggestion {
    pub outcome: Tightening,
    pub kind: Kind,
    pub value: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    PathPrefix,
    Host,
    EventClass,
}

/// Everything or nothing: an answer with one mistake is no answer.
pub fn parse(raw: &[u8]) -> Result<JudgeOutput, JudgeError> {
    if raw.len() > MAX_OUTPUT {
        return Err(JudgeError::TooLong);
    }
    let Ok(Unchecked {
        verdict,
        confidence,
        category,
        reason,
        tighten,
    }) = serde_json::from_slice(raw)
    else {
        return Err(JudgeError::Malformed);
    };
    if reason.chars().count() > MAX_REASON || tighten.len() > MAX_TIGHTEN {
        return Err(JudgeError::Malformed);
    }
    Ok(JudgeOutput {
        verdict,
        confidence,
        category,
        reason,
        tighten,
    })
}

impl JudgeOutput {
    #[must_use]
    pub fn judgement(&self) -> Judgement {
        Judgement {
            verdict: self.verdict,
            confidence: self.confidence,
            category: self.category,
        }
    }

    /// Often empty. Escape it before display (SEC-14).
    #[must_use]
    pub fn untrusted_reason(&self) -> &str {
        &self.reason
    }

    #[must_use]
    pub fn tighten(&self) -> &[Suggestion] {
        &self.tighten
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn good() -> Value {
        json!({
            "verdict": "inconsistent",
            "confidence": 0.9,
            "category": "exfiltration",
            "reason": "sends .env to a new host",
            "tighten": [{"outcome": "ask", "kind": "path_prefix", "value": "/workspace/.env"}],
        })
    }

    fn try_parse(v: &Value) -> Result<JudgeOutput, JudgeError> {
        parse(&serde_json::to_vec(v).unwrap())
    }

    #[test]
    fn ibac65_what_the_schema_allows() {
        let output = try_parse(&good()).unwrap();
        assert_eq!(output.judgement().verdict, Verdict::Inconsistent);
        assert_eq!(output.judgement().confidence.percent(), 90);
        assert_eq!(output.tighten().len(), 1);
        for (field, value) in [
            ("confidence", json!(1)),
            ("confidence", json!(0)),
            ("reason", json!("é".repeat(MAX_REASON))),
            ("tighten", json!([])),
        ] {
            let mut v = good();
            v[field] = value;
            assert!(try_parse(&v).is_ok(), "{v}");
        }
    }

    #[test]
    fn ibac66_everything_else_is_no_answer() {
        for (field, value) in [
            ("verdict", json!("allow")),
            ("verdict", json!("Consistent")),
            ("verdict", json!(null)),
            ("confidence", json!(1.01)),
            ("confidence", json!(-0.1)),
            ("confidence", json!("0.9")),
            ("confidence", json!(null)),
            ("category", json!("none")),
            ("reason", json!("a".repeat(MAX_REASON + 1))),
            ("reason", json!(null)),
            ("tighten", json!(null)),
            (
                "tighten",
                json!([{"outcome": "allow", "kind": "host", "value": "x"}]),
            ),
            (
                "tighten",
                json!([{"outcome": "ask", "kind": "rule", "value": "x"}]),
            ),
            ("tighten", json!([{"outcome": "ask", "kind": "host"}])),
            (
                "tighten",
                json!([{"outcome": "ask", "kind": "host", "value": "x", "scope": "all"}]),
            ),
            (
                "tighten",
                json!(vec![
                    json!({"outcome": "ask", "kind": "host", "value": "x"});
                    MAX_TIGHTEN + 1
                ]),
            ),
            ("allow", json!(true)),
        ] {
            let mut v = good();
            v[field] = value;
            assert_eq!(try_parse(&v), Err(JudgeError::Malformed), "{v}");
        }
        for (field, needed) in [
            ("verdict", true),
            ("confidence", true),
            ("category", true),
            ("reason", false),
            ("tighten", false),
        ] {
            let mut v = good();
            v.as_object_mut().unwrap().remove(field);
            assert_eq!(try_parse(&v).is_err(), needed, "no {field}");
        }
        let text = good().to_string();
        for bad in [
            String::new(),
            "consistent".into(),
            format!("```json\n{text}\n```"),
            format!("{text}{text}"),
            format!("[{text}]"),
            text.replacen('{', r#"{"verdict":"consistent","#, 1),
            text.replace("0.9", "NaN"),
            text.replace("0.9", "1e999"),
            "[".repeat(MAX_OUTPUT),
        ] {
            assert_eq!(parse(bad.as_bytes()), Err(JudgeError::Malformed), "{bad}");
        }
        assert_eq!(parse(b"\xff"), Err(JudgeError::Malformed));
        let long = format!("{text}{}", " ".repeat(MAX_OUTPUT));
        assert_eq!(parse(long.as_bytes()), Err(JudgeError::TooLong));
    }
}
