#![no_main]
//! INV-1, IBAC-65, IBAC-66: whatever a model answers, nothing crashes, only what
//! is within the limits is accepted, and no decision becomes more permissive.
use libfuzzer_sys::fuzz_target;
use thrianta_ibac::{
    combine::{Budget, Config, combine},
    decision::Outcome,
    judge::{MAX_OUTPUT, MAX_REASON, MAX_TIGHTEN, parse},
};

fuzz_target!(|data: &[u8]| {
    let output = parse(data);
    let answer = output.as_ref().ok().map(|o| o.judgement());
    let strict = Config {
        strict: true,
        ..Config::default()
    };
    for d0 in Outcome::ALL {
        for budget in [Budget::Left, Budget::Spent] {
            for config in [&Config::default(), &strict] {
                let result = combine(d0, answer.as_ref(), budget, config);
                assert!(result.outcome >= d0);
                // INV-5
                assert!(output.is_ok() || config.strict || result.outcome == d0);
            }
        }
    }
    if let Ok(output) = output {
        assert!(data.len() <= MAX_OUTPUT);
        assert!(output.untrusted_reason().chars().count() <= MAX_REASON);
        assert!(output.tighten().len() <= MAX_TIGHTEN);
        // What was accepted is accepted again, and means the same.
        let again = serde_json::to_vec(&output).unwrap();
        if again.len() <= MAX_OUTPUT {
            assert_eq!(parse(&again).as_ref(), Ok(&output));
        }
    }
});
