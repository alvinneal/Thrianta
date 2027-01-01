//! PRX-07: what the user is told about refused connections. The proxy talks to the agent, so
//! the reasons are known here, and not what it says they are.

use crate::log::lock;
use std::{
    collections::{HashMap, VecDeque},
    sync::Mutex,
    time::{Duration, Instant},
};
use thrianta_common::{
    grant::HostRule,
    id::SandboxId,
    refused::{ENGINE, Explained, REQUEST, Refused, UNLISTED, reason},
};

/// SEC-19, for one sandbox: reasons, and lines that its launcher has not fetched.
const MOST: usize = 64;
/// The same is not said again before that. Programs try again and again.
const AGAIN: Duration = Duration::from_secs(60);
/// A launcher fetches the last ones after its sandbox has ended.
const KEPT: Duration = Duration::from_secs(60);
/// SEC-19: for `policy explain`, of each user. An agent can push out older ones; the log has
/// them.
const EXPLAINED: usize = 256;
/// Of a reason, in characters.
const MAX_WHY: usize = 4000;
/// Of a reason in a message to the proxy.
const MAX_SHORT: usize = 300;

/// Why there is no yes.
#[derive(Clone)]
pub struct Why {
    pub rule: String,
    pub reason: String,
    /// Why it was a question, if it was one.
    pub asked: String,
}

impl Why {
    fn of(rule: &str) -> Self {
        Self {
            rule: rule.into(),
            reason: reason(rule).into(),
            asked: String::new(),
        }
    }
}

#[derive(Default)]
struct One {
    uid: u32,
    /// Why there was no yes, and when that was. The newest for each host.
    why: Vec<(HostRule, Why)>,
    told: Vec<(String, String, Instant)>,
    /// Not fetched yet.
    new: Vec<Refused>,
    ended: Option<Instant>,
}

#[derive(Default)]
pub struct Refusals(
    Mutex<HashMap<SandboxId, One>>,
    /// Of each user.
    Mutex<HashMap<u32, VecDeque<Explained>>>,
);

impl Refusals {
    /// To be called before the proxy gets this no.
    pub fn because(&self, id: SandboxId, host: &HostRule, mut why: Why) {
        for text in [&mut why.reason, &mut why.asked] {
            *text = text.chars().take(MAX_WHY).collect();
        }
        let mut all = lock(&self.0);
        let one = all.entry(id).or_default();
        one.why.retain(|(h, ..)| h != host);
        if one.why.len() >= MOST {
            one.why.remove(0);
        }
        one.why.push((host.clone(), why));
    }

    /// The rule and the reason, for the one that the proxy names.
    pub fn of(&self, id: SandboxId, host: Option<&HostRule>, rule: &str) -> Why {
        let Some(host) = host else {
            return Why::of(REQUEST);
        };
        if [UNLISTED, ENGINE].contains(&rule)
            && let Some(one) = lock(&self.0).get(&id)
            && let Some((_, why)) = one.why.iter().find(|(h, ..)| h == host)
        {
            return why.clone();
        }
        Why::of(rule)
    }

    /// Its record is in the log. Returns what the proxy gets.
    pub fn refused(&self, id: SandboxId, uid: u32, new: Explained, now: Instant) -> Refused {
        let mut short = new.refused.clone();
        short.reason = short.reason.chars().take(MAX_SHORT).collect();
        let mut all = lock(&self.1);
        let of_user = all.entry(uid).or_default();
        if of_user.len() >= EXPLAINED {
            of_user.pop_front();
        }
        of_user.push_back(new);
        drop(all);
        self.add(id, uid, &short, now);
        short
    }

    /// DMN-08: for another user, the same as if there were none.
    pub fn explain(&self, number: u64, uid: u32) -> Option<Explained> {
        let all = lock(&self.1);
        let mut own = all.iter().filter(|(of, _)| uid == 0 || **of == uid);
        own.find_map(|(_, e)| e.iter().find(|e| e.refused.number == number).cloned())
    }

    /// For the launcher.
    fn add(&self, id: SandboxId, uid: u32, new: &Refused, now: Instant) {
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

    fn refused(number: u64) -> Refused {
        Refused {
            number,
            target: format!("{}.example:443", number % 100),
            rule: "flow/x".into(),
            reason: String::new(),
        }
    }

    #[test]
    fn prx07_a_user_gets_their_own_and_no_more_than_the_last() {
        let all = Refusals::default();
        let (id, now) = (SandboxId::from_random_bytes([1; 16]), Instant::now());
        let new = |number| Explained {
            refused: Refused {
                reason: "x".repeat(1000),
                ..refused(number)
            },
            sandbox_id: id,
            ts_ns: 1,
            asked: String::new(),
        };
        let short = all.refused(id, 7, new(1), now);
        assert_eq!(short.reason.len(), MAX_SHORT);
        assert_eq!(all.explain(1, 7), Some(new(1)));
        assert_eq!(all.explain(1, 0), Some(new(1)));
        assert_eq!(all.explain(1, 8), None, "of another user");
        assert_eq!(all.explain(2, 7), None);
        // One user cannot push out what belongs to another.
        for n in 10..2000 {
            all.refused(id, 8, new(n), now);
        }
        assert!(all.explain(1, 7).is_some() && all.explain(10, 8).is_none());
        assert!(all.explain(1999, 8).is_some());
        assert_eq!(lock(&all.1)[&8].len(), EXPLAINED);
    }

    #[test]
    fn prx07_who_hears_of_what_and_how_often() {
        let all = Refusals::default();
        let id = SandboxId::from_random_bytes([1; 16]);
        let host = HostRule::try_from("a.example:443".to_owned()).unwrap();
        let of = |host, rule| {
            let why = all.of(id, host, rule);
            (why.rule, why.reason)
        };
        let plain = |rule: &str| (rule.to_owned(), reason(rule).to_owned());
        assert_eq!(of(Some(&host), UNLISTED), plain(UNLISTED));
        let why = || Why {
            rule: "flow/x".into(),
            reason: "you said no".into(),
            asked: String::new(),
        };
        all.because(id, &host, why());
        let said = ("flow/x".to_owned(), "you said no".to_owned());
        assert_eq!(of(Some(&host), ENGINE), said);
        // What the grant alone decides has nothing to do with that.
        assert_eq!(of(Some(&host), "net.allow_private").0, "net.allow_private");
        assert_eq!(of(None, "").0, REQUEST);

        let now = Instant::now();
        let new = refused;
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
        all.because(other, &host, why());
        assert!(lock(&all.0).keys().eq([&other]));
        all.ended(id, much_later + KEPT + AGAIN);
        assert!(lock(&all.0).keys().eq([&id]));
    }
}
