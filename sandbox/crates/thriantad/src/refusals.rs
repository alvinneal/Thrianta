//! PRX-07: what the user is told about refused connections. The proxy talks to the agent, so
//! the reasons are known here, and not what it says they are.

use crate::log::lock;
use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};
use thrianta_common::{
    grant::HostRule,
    id::SandboxId,
    refused::{ENGINE, REQUEST, Refused, UNLISTED, reason},
};

/// SEC-19, for one sandbox: reasons, and lines that its launcher has not fetched.
const MOST: usize = 64;
/// The same is not said again before that. Programs try again and again.
const AGAIN: Duration = Duration::from_secs(60);
/// A launcher fetches the last ones after its sandbox has ended.
const KEPT: Duration = Duration::from_secs(60);

#[derive(Default)]
struct One {
    uid: u32,
    /// Why there was no yes, and when that was. The newest for each host.
    why: Vec<(HostRule, String, String)>,
    told: Vec<(String, String, Instant)>,
    /// Not fetched yet.
    new: Vec<Refused>,
    ended: Option<Instant>,
}

#[derive(Default)]
pub struct Refusals(Mutex<HashMap<SandboxId, One>>);

impl Refusals {
    /// To be called before the proxy gets this no.
    pub fn because(&self, id: SandboxId, host: &HostRule, rule: &str, why: &str) {
        let mut all = lock(&self.0);
        let one = all.entry(id).or_default();
        one.why.retain(|(h, ..)| h != host);
        if one.why.len() >= MOST {
            one.why.remove(0);
        }
        one.why.push((host.clone(), rule.into(), why.into()));
    }

    /// The rule and the reason, for the one that the proxy names.
    pub fn of(&self, id: SandboxId, host: Option<&HostRule>, rule: &str) -> (String, String) {
        let Some(host) = host else {
            return (REQUEST.into(), reason(REQUEST).into());
        };
        if [UNLISTED, ENGINE].contains(&rule)
            && let Some(one) = lock(&self.0).get(&id)
            && let Some((_, rule, why)) = one.why.iter().find(|(h, ..)| h == host)
        {
            return (rule.clone(), why.clone());
        }
        (rule.into(), reason(rule).into())
    }

    /// For the launcher. Its record is in the log.
    pub fn add(&self, id: SandboxId, uid: u32, new: &Refused, now: Instant) {
        let mut all = lock(&self.0);
        let one = all.entry(id).or_default();
        one.uid = uid;
        let fresh = |t: &Instant| now.saturating_duration_since(*t) < AGAIN;
        one.told.retain(|(.., t)| fresh(t));
        let same = |(t, r, _): &(String, String, _)| *t == new.target && *r == new.rule;
        // With so many different ones, nobody reads them. All are in the log.
        if one.told.len() >= MOST || one.told.iter().any(same) {
            return;
        }
        let (target, rule) = (new.target.clone(), new.rule.clone());
        one.told.push((target, rule, now));
        one.new.push(new.clone());
    }

    /// DMN-08: for another user, the same as if there were none.
    pub fn take(&self, id: SandboxId, uid: u32) -> Vec<Refused> {
        let mut all = lock(&self.0);
        let one = all.get_mut(&id).filter(|o| uid == 0 || o.uid == uid);
        one.map(|o| std::mem::take(&mut o.new)).unwrap_or_default()
    }

    pub fn ended(&self, id: SandboxId, now: Instant) {
        let mut all = lock(&self.0);
        let old = |t: Instant| now.saturating_duration_since(t) > KEPT;
        all.retain(|_, o| !o.ended.is_some_and(old));
        // Also if there is nothing yet: what comes late would stay for ever otherwise.
        all.entry(id).or_default().ended = Some(now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prx07_who_hears_of_what_and_how_often() {
        let all = Refusals::default();
        let id = SandboxId::from_random_bytes([1; 16]);
        let host = HostRule::try_from("a.example:443".to_owned()).unwrap();
        let (rule, why) = all.of(id, Some(&host), UNLISTED);
        assert_eq!((rule.as_str(), why.as_str()), (UNLISTED, reason(UNLISTED)));
        all.because(id, &host, "flow/x", "you said no");
        let (rule, why) = all.of(id, Some(&host), ENGINE);
        assert_eq!((rule.as_str(), why.as_str()), ("flow/x", "you said no"));
        // What the grant alone decides has nothing to do with that.
        assert_eq!(
            all.of(id, Some(&host), "net.allow_private").0,
            "net.allow_private"
        );
        assert_eq!(all.of(id, None, "").0, REQUEST);

        let now = Instant::now();
        let new = |n: u64| Refused {
            number: n,
            target: format!("{}.example:443", n % 100),
            rule,
            reason: String::new(),
        };
        let new = |n| new.clone()(n);
        all.add(id, 7, &new(1), now);
        all.add(id, 7, &new(101), now);
        assert!(all.take(id, 8).is_empty(), "of another user");
        assert_eq!(all.take(id, 7), [new(1)]);
        assert!(all.take(id, 7).is_empty());
        let later = now + AGAIN;
        all.add(id, 7, &new(201), later);
        assert_eq!(all.take(id, 7), [new(201)]);
        for n in 0..1000 {
            all.add(id, 7, &new(n), later);
        }
        assert!(all.take(id, 7).len() < MOST);
        all.ended(id, later);
        let other = SandboxId::from_random_bytes([2; 16]);
        let much_later = later + KEPT + AGAIN;
        all.ended(other, much_later);
        // Late, after the end.
        all.because(other, &host, "flow/x", "the sandbox has ended");
        assert!(lock(&all.0).keys().eq([&other]));
        all.ended(id, much_later + KEPT + AGAIN);
        assert!(lock(&all.0).keys().eq([&id]));
    }
}
