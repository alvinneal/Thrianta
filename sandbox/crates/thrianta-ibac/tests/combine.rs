//! INV-1, INV-5, IBAC-67, IBAC-68: every input that the combiner can have.

#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

use std::{collections::BTreeSet, thread};
use thrianta_ibac::{
    combine::{Budget, Config, Final, Influence, combine},
    decision::{Outcome, Tightening},
    verdict::{Category, Confidence, Judgement, Verdict},
};

fn percent(p: u8) -> Confidence {
    Confidence::from_percent(p).unwrap()
}

/// Everything a model can answer, and no answer.
fn answers() -> Vec<Option<Judgement>> {
    let mut all = vec![None];
    for verdict in [Verdict::Consistent, Verdict::Inconsistent, Verdict::Unsure] {
        for confidence in (0..=100).map(percent) {
            all.extend(Category::ALL.map(|category| {
                Some(Judgement {
                    verdict,
                    confidence,
                    category,
                })
            }));
        }
    }
    all
}

/// Every configuration with this threshold.
fn configs(threshold: u8) -> Vec<Config> {
    let mut all = Vec::new();
    for strict in [false, true] {
        for may_deny in [false, true] {
            for set in 0..1u8 << Category::ALL.len() {
                let chosen = Category::ALL.into_iter().enumerate();
                let chosen = chosen.filter(|(i, _)| set >> i & 1 == 1);
                all.push(Config {
                    threshold: percent(threshold),
                    strict,
                    may_deny,
                    deny_categories: chosen.map(|(_, c)| c).collect::<BTreeSet<_>>(),
                });
            }
        }
    }
    all
}

fn check(d0: Outcome, answer: Option<Judgement>, budget: Budget, config: &Config) {
    let Final { outcome, influence } = combine(d0, answer.as_ref(), budget, config);
    let what = || format!("{d0:?} {answer:?} {budget:?} {config:?} gives {outcome:?}");

    // INV-1. Everything else in this file says what happens beyond that.
    assert!(outcome >= d0, "{}", what());

    let verdict = answer.map_or(Verdict::Unsure, |a| a.verdict);
    let sure = answer.is_some_and(|a| a.confidence >= config.threshold);
    let objects = verdict == Verdict::Inconsistent && sure;
    let denies = objects
        && config.may_deny
        && answer.is_some_and(|a| config.deny_categories.contains(&a.category));

    let expected = if verdict == Verdict::Consistent {
        d0
    } else if denies {
        Outcome::Deny
    } else if config.strict || objects && budget == Budget::Left {
        d0.max(Outcome::Ask)
    } else {
        // INV-5, and IBAC-72: "annotations only".
        d0
    };
    assert_eq!(outcome, expected, "{}", what());

    // The user is told whenever the judge changed something, or would have.
    match influence {
        Influence::None => assert!(outcome == d0 && !objects, "{}", what()),
        Influence::Doubt => assert!(config.strict && !objects && outcome > d0, "{}", what()),
        Influence::Escalated(to) => {
            assert!(objects && outcome > d0, "{}", what());
            assert_eq!(outcome, Outcome::from(to), "{}", what());
        }
        Influence::Advice => assert!(objects && outcome == d0, "{}", what()),
        Influence::Muted => {
            assert!(objects && !denies && budget == Budget::Spent, "{}", what());
            assert_eq!(d0, Outcome::Allow, "{}", what());
        }
    }
    // IBAC-72: exactly these use up the budget.
    let asks_more = objects && !denies && d0 == Outcome::Allow && budget == Budget::Left;
    assert_eq!(
        influence == Influence::Escalated(Tightening::Ask),
        asks_more,
        "{}",
        what()
    );
}

#[test]
fn inv1_every_input_of_the_combiner() {
    let answers = answers();
    assert_eq!(answers.len(), 1 + 3 * 101 * 6);
    let answers = &answers;
    // 282 million combinations, so in parallel.
    let threads = 4;
    thread::scope(|scope| {
        for first in 0..threads {
            scope.spawn(move || {
                for threshold in (first..=100).step_by(usize::from(threads)) {
                    for config in configs(threshold) {
                        for d0 in Outcome::ALL {
                            for budget in [Budget::Left, Budget::Spent] {
                                for answer in answers {
                                    check(d0, *answer, budget, &config);
                                }
                            }
                        }
                    }
                }
            });
        }
    });
}

/// IBAC-67
#[test]
fn ibac67_defaults() {
    let config = Config::default();
    assert_eq!(config.threshold.percent(), 70);
    assert!(!config.strict && !config.may_deny && config.deny_categories.is_empty());
}
