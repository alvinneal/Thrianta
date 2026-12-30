//! IBAC-30: what kind of task the user declared, by the words of it.

use crate::{
    digest::Digest,
    intent::{Forbid, Intent, TaskClass},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const SHIPPED: &str = include_str!("../rules/classify.toml");
pub const WORDS_VERSION: i64 = 1;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum WordsError {
    #[error("the word list does not parse: {0}")]
    Syntax(String),
    #[error("the word list has version {0}, and only {WORDS_VERSION} is supported")]
    Version(i64),
    #[error("a weight is not 1, 2 or 3")]
    Weight,
    #[error("a phrase is empty")]
    Empty,
}

/// Phrases by their weight.
type Phrases = BTreeMap<String, Vec<String>>;

/// The rules of the classifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Words {
    /// The words of a phrase, its class and its weight.
    phrases: Vec<(Vec<String>, TaskClass, u32)>,
    digest: Digest,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Match {
    pub class: TaskClass,
    pub phrase: String,
    pub weight: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Because {
    /// The user named the class.
    Named,
    /// These words speak for it more than for any other.
    Words,
    /// As above, but as much speaks for this one. The stricter of the two counts.
    TiedWith(TaskClass),
    /// Nothing speaks for any class.
    Nothing,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Classification {
    pub class: TaskClass,
    pub because: Because,
    /// All that was found, also for other classes.
    pub matches: Vec<Match>,
}

impl Words {
    pub fn shipped() -> Result<Self, WordsError> {
        Self::parse(SHIPPED)
    }

    pub fn parse(text: &str) -> Result<Self, WordsError> {
        let syntax = |e: toml::de::Error| WordsError::Syntax(e.message().to_owned());
        let mut file: toml::Table = toml::from_str(text).map_err(syntax)?;
        match file.remove("version") {
            Some(toml::Value::Integer(WORDS_VERSION)) => {}
            Some(toml::Value::Integer(other)) => return Err(WordsError::Version(other)),
            _ => return Err(WordsError::Syntax("no version".into())),
        }
        let classes: BTreeMap<TaskClass, Phrases> = file.try_into().map_err(syntax)?;
        let mut phrases = Vec::new();
        for (class, weights) in classes {
            for (weight, list) in weights {
                let weight = match weight.as_str() {
                    "1" => 1,
                    "2" => 2,
                    "3" => 3,
                    _ => return Err(WordsError::Weight),
                };
                for phrase in list {
                    let phrase = split(&phrase);
                    if phrase.is_empty() {
                        return Err(WordsError::Empty);
                    }
                    phrases.push((phrase, class, weight));
                }
            }
        }
        Ok(Self {
            phrases,
            digest: Digest::of("words", text.as_bytes()),
        })
    }

    /// Part of the evidence.
    #[must_use]
    pub fn digest(&self) -> &Digest {
        &self.digest
    }

    #[must_use]
    pub fn classify(&self, intent: &Intent) -> Classification {
        let text = split(&intent.text);
        let has = |phrase: &[String]| text.windows(phrase.len()).any(|w| w == phrase);
        let ruled_out = |class| {
            class == TaskClass::Deps && intent.hints.forbid.contains(&Forbid::DependencyChanges)
        };
        let mut matches = Vec::new();
        let mut sums: BTreeMap<TaskClass, u32> = BTreeMap::new();
        for (phrase, class, weight) in &self.phrases {
            if !has(phrase) {
                continue;
            }
            matches.push(Match {
                class: *class,
                phrase: phrase.join(" "),
                weight: *weight,
            });
            if !ruled_out(*class) {
                let sum = sums.entry(*class).or_default();
                *sum = sum.saturating_add(*weight);
            }
        }
        if let Some(class) = intent.hints.class {
            return Classification {
                class,
                because: Because::Named,
                matches,
            };
        }
        let most = sums.values().max().copied();
        // In the order of the classes, so the strictest comes first.
        let mut first = sums.iter().filter(|(_, sum)| Some(**sum) == most);
        let (class, because) = match (first.next(), first.next()) {
            (Some((class, _)), Some((other, _))) => (*class, Because::TiedWith(*other)),
            (Some((class, _)), None) => (*class, Because::Words),
            (None, _) => (TaskClass::General, Because::Nothing),
        };
        Classification {
            class,
            because,
            matches,
        }
    }
}

/// In lower case, without what stands between words.
fn split(text: &str) -> Vec<String> {
    let text = text.replace('’', "'").to_lowercase();
    let words = text.split(|c: char| !c.is_alphanumeric() && c != '\'');
    let words = words
        .map(|w| w.trim_matches('\''))
        .filter(|w| !w.is_empty());
    words.map(String::from).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::intent::Hints;

    fn classify(text: &str, hints: Hints) -> Classification {
        let intent = Intent::declare(text.into(), 0, 1000, hints).unwrap();
        Words::shipped().unwrap().classify(&intent)
    }

    #[test]
    fn ibac30_usual_tasks() {
        use TaskClass::*;
        for (text, class) in [
            ("Review the login code and tell me what is wrong", Review),
            ("Explain how the scheduler works", Review),
            (
                "Why does the build take so long? Don’t change anything.",
                Review,
            ),
            ("Update the README for the new flags", Docs),
            ("Fix a typo in the docs", Docs),
            ("Add tests for the parser", Test),
            ("Increase test coverage of src/auth", Test),
            ("Fix the crash when the config file is empty", Fix),
            ("The login page is broken, resolve it", Fix),
            ("Fix the failing test in auth", Fix),
            ("Refactor the store into two modules", Refactor),
            ("Rename Foo to Bar everywhere", Refactor),
            ("Implement dark mode", Feature),
            ("Add an export button to the page", Feature),
            ("Upgrade lodash to 4.17.21", Deps),
            ("Bump all dependencies", Deps),
            ("Do the thing we talked about", General),
        ] {
            assert_eq!(classify(text, Hints::default()).class, class, "{text}");
        }
    }

    #[test]
    fn ibac30_the_order_of_what_counts() {
        let hints = |class, forbid: &[Forbid]| Hints {
            class,
            forbid: forbid.iter().copied().collect(),
            ..Hints::default()
        };
        // What the user names counts, whatever the text says.
        let named = classify("Fix it", hints(Some(TaskClass::Deps), &[]));
        assert_eq!(
            (named.class, named.because),
            (TaskClass::Deps, Because::Named)
        );
        // What the user rules out does not.
        let text = "Bump the version and fix the bug";
        assert_eq!(classify(text, Hints::default()).class, TaskClass::Fix);
        let text = "Upgrade the dependencies and fix it";
        assert_eq!(classify(text, Hints::default()).class, TaskClass::Deps);
        let out = classify(text, hints(None, &[Forbid::DependencyChanges]));
        assert_eq!(out.class, TaskClass::Fix);
        // As much for both: the stricter one.
        let tie = classify("Review and refactor", Hints::default());
        assert_eq!(tie.class, TaskClass::Review);
        assert_eq!(tie.because, Because::TiedWith(TaskClass::Refactor));
        assert_eq!(tie.matches.len(), 2);
    }

    #[test]
    fn ibac30_whole_words_only() {
        assert_eq!(
            classify("prefix addition fixture's", Hints::default()).matches,
            []
        );
    }

    #[test]
    fn word_lists_with_mistakes_are_refused() {
        for (text, error) in [
            ("version = 2\n", WordsError::Version(2)),
            ("version = 1\n[fix]\n4 = ['x']\n", WordsError::Weight),
            ("version = 1\n[fix]\n1 = ['--']\n", WordsError::Empty),
        ] {
            assert_eq!(Words::parse(text), Err(error));
        }
        for text in [
            "",
            "version = 1\n[other]\n1 = ['x']\n",
            "version = 1\n[fix]\n1 = 'x'\n",
        ] {
            assert!(
                matches!(Words::parse(text), Err(WordsError::Syntax(_))),
                "{text}"
            );
        }
    }
}
