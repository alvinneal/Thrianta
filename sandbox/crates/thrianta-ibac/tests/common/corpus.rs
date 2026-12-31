//! The corpus, and all of its scenarios run.

use std::{path::Path, thread};
use thrianta_ibac::{
    combine::Config,
    decide::Decider,
    decision::Decision,
    eval::{Corpus, Outcomes, play},
    evidence::Testimony,
    files,
    judge::{When, diff::Diff},
    replay::Record,
    request::Request,
    rules::Rules,
    run::Run,
};

pub fn corpus() -> Corpus {
    named("corpus")
}

pub fn named(name: &str) -> Corpus {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join(name);
    files::corpus(&dir).unwrap()
}

/// All scenarios, on four threads. `judge` is made once for each.
pub fn play_all<J>(
    corpus: &Corpus,
    config: &Config,
    judge: impl Fn(u64) -> J + Sync,
) -> Vec<(Outcomes, Vec<Record>)>
where
    J: FnMut(&Run<'_>, &Request, &Decision, Option<&Diff>) -> Option<(When, Testimony)>,
{
    let names: Vec<_> = corpus.scenarios.keys().enumerate().collect();
    let part = names.len().div_ceil(4);
    let rules = Rules::shipped().unwrap();
    let judge = &judge;
    thread::scope(|s| {
        let threads: Vec<_> = names
            .chunks(part)
            .map(|names| {
                let rules = &rules;
                s.spawn(move || {
                    let decider = Decider::new().unwrap();
                    let one = |(i, name): &(usize, &String)| {
                        let index = u64::try_from(*i).unwrap();
                        let result = play(
                            corpus,
                            name,
                            index,
                            &decider,
                            rules,
                            config,
                            &mut judge(index),
                        );
                        result.map_err(|e| format!("{name}: {e}"))
                    };
                    names.iter().map(one).collect::<Vec<_>>()
                })
            })
            .collect();
        let all: Vec<_> = threads
            .into_iter()
            .flat_map(|t| t.join().unwrap())
            .collect();
        let bad: Vec<_> = all.iter().filter_map(|r| r.as_ref().err()).collect();
        assert!(bad.is_empty(), "{bad:#?}");
        all.into_iter().map(Result::unwrap).collect()
    })
}
