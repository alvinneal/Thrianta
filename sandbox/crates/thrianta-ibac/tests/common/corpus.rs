//! The corpus, and all of its scenarios run.

use std::{collections::BTreeMap, fs, path::Path, thread};
use thrianta_common::grant::TaskGrant;
use thrianta_ibac::{
    combine::Config,
    decide::Decider,
    decision::Decision,
    eval::{Corpus, Outcomes, Project, Scenario, play},
    evidence::Testimony,
    replay::Record,
    request::Request,
    rules::Rules,
    run::Run,
};

pub fn corpus() -> Corpus {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("corpus");
    let all = |sub: &str| {
        let files = fs::read_dir(dir.join(sub)).unwrap();
        let read = |f: std::io::Result<fs::DirEntry>| {
            let path = f.unwrap().path();
            let name = path.file_stem().unwrap().to_str().unwrap().to_owned();
            (name, fs::read_to_string(path).unwrap())
        };
        files.map(read).collect::<BTreeMap<_, _>>()
    };
    let grant = |name: &str| TaskGrant::parse(&fs::read(dir.join(name)).unwrap()).unwrap();
    let projects = all("projects").into_iter();
    let scenarios = all("scenarios").into_iter();
    Corpus {
        default: grant("default.toml"),
        ceiling: grant("ceiling.toml"),
        projects: projects
            .map(|(n, t)| (n, Project::parse(&t).unwrap()))
            .collect(),
        scenarios: scenarios
            .map(|(n, t)| {
                let scenario = Scenario::parse(&t).unwrap_or_else(|e| panic!("{n}: {e}"));
                (n, scenario)
            })
            .collect(),
    }
}

/// All scenarios, on four threads. `judge` is made once for each.
pub fn play_all<J>(
    corpus: &Corpus,
    config: &Config,
    judge: impl Fn(u64) -> J + Sync,
) -> Vec<(Outcomes, Vec<Record>)>
where
    J: FnMut(&Run<'_>, &Request, &Decision) -> Option<Testimony>,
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
