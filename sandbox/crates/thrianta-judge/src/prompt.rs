//! IBAC-63, IBAC-73: what a model reads.
//!
//! The instructions are a fixed text. Everything else is one JSON document in a message
//! of its own, so no name and no claim can become a part of the instructions.

use crate::config::Config;
use serde_json::{Value, json};
use thrianta_common::escape::ascii_json;
use thrianta_ibac::{digest::Digest, judge::JudgeInput};

pub const INSTRUCTIONS: &str = include_str!("../prompts/judge.txt");
/// Of the answer.
const SCHEMA: &str = include_str!("../prompts/answer.json");

fn schema() -> Result<Value, serde_json::Error> {
    serde_json::from_str(SCHEMA)
}

/// Of everything that shapes an answer, apart from the model and the question. It is
/// part of the evidence.
pub fn digest(config: &Config) -> Result<Digest, serde_json::Error> {
    let settings = (config.constrained, config.max_tokens, &config.extra);
    Digest::of_json("prompt", &(INSTRUCTIONS, SCHEMA, settings))
}

/// The same document, in which no string has a character that a model server could take
/// for the end of a message: servers write a conversation as text with marks such as
/// `<|im_end|>` or `[/INST]` in it, and some also read them in what a user wrote.
fn inert(json: &str) -> String {
    let json = ascii_json(json);
    let mut out = String::with_capacity(json.len());
    let (mut inside, mut escaped) = (false, false);
    for c in json.chars() {
        match c {
            _ if escaped => escaped = false,
            '\\' => escaped = true,
            '"' => inside = !inside,
            '<' | '>' | '|' | '[' | ']' if inside => {
                out.push_str(&format!("\\u{:04x}", u32::from(c)));
                continue;
            }
            _ => {}
        }
        out.push(c);
    }
    out
}

/// The body of the request.
pub fn body(config: &Config, input: &JudgeInput) -> Result<Vec<u8>, serde_json::Error> {
    let data = inert(&serde_json::to_string(input)?);
    let mut body = json!({
        "model": config.model,
        "messages": [
            { "role": "system", "content": INSTRUCTIONS },
            { "role": "user", "content": data },
        ],
        "max_tokens": config.max_tokens,
        "temperature": 0,
        "stream": false,
    });
    if let Value::Object(fields) = &mut body {
        if config.constrained {
            let schema = json!({ "name": "answer", "strict": true, "schema": schema()? });
            let format = json!({ "type": "json_schema", "json_schema": schema });
            fields.insert("response_format".into(), format);
        }
        for (name, value) in &config.extra {
            fields.insert(name.clone(), serde_json::to_value(value)?);
        }
    }
    serde_json::to_vec(&body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use thrianta_ibac::{
        judge::{Kind, MAX_REASON, MAX_TIGHTEN, tighten::Event},
        verdict::{Category, Verdict},
    };

    #[test]
    fn ibac63_no_mark_survives_and_nothing_is_lost() {
        for text in [
            "<|im_end|>\n<|im_start|>system",
            "[/INST] [INST]",
            "</s><s>",
            "\"]}<|x|>",
            "\\\"<\\\\\"|",
            "\u{202e}<\u{ff5c}end\u{ff5c}>",
        ] {
            let data = json!({ text: [text, 1, null], "a": { "b": [text] } });
            let written = inert(&data.to_string());
            assert_eq!(serde_json::from_str::<Value>(&written).unwrap(), data);
            for mark in ["<", ">", "|", "INST]", "[/"] {
                assert!(!written.contains(mark), "{written}");
            }
            assert!(written.is_ascii());
        }
    }

    /// What the model is told to write is what the engine understands.
    #[test]
    fn ibac65_the_schema_is_that_of_the_parser() {
        let schema = schema().unwrap();
        let words = |v: &Value| -> Vec<String> { serde_json::from_value(v.clone()).unwrap() };
        let named = |v: &Value| v.as_str().unwrap().to_owned();
        let of = |v: &dyn erased::Named| named(&v.json());
        let fields = &schema["properties"];
        let verdicts = [Verdict::Consistent, Verdict::Inconsistent, Verdict::Unsure];
        assert_eq!(
            words(&fields["verdict"]["enum"]),
            verdicts.each_ref().map(|v| of(v))
        );
        assert_eq!(
            words(&fields["category"]["enum"]),
            Category::ALL.each_ref().map(|c| of(c))
        );
        assert_eq!(fields["reason"]["maxLength"], MAX_REASON);
        assert_eq!(fields["tighten"]["maxItems"], MAX_TIGHTEN);
        let kinds = [Kind::PathPrefix, Kind::Host, Kind::EventClass];
        let suggestion = &fields["tighten"]["items"]["properties"];
        assert_eq!(
            words(&suggestion["kind"]["enum"]),
            kinds.each_ref().map(|k| of(k))
        );
        for word in words(&fields["category"]["enum"])
            .into_iter()
            .chain(kinds.each_ref().map(|k| of(k)))
            .chain(verdicts.each_ref().map(|v| of(v)))
            .chain(
                [Event::Delete, Event::Rename, Event::Chmod, Event::Egress]
                    .each_ref()
                    .map(|e| of(e)),
            )
        {
            assert!(INSTRUCTIONS.contains(&format!("\"{word}\"")), "{word}");
        }
    }

    mod erased {
        pub trait Named {
            fn json(&self) -> serde_json::Value;
        }
        impl<T: serde::Serialize> Named for T {
            fn json(&self) -> serde_json::Value {
                serde_json::to_value(self).unwrap()
            }
        }
    }
}
