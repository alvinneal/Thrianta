//! What waits for the person, and what they answered. The windows only show
//! this. A question that nobody answers is denied. If the app cannot ask, or
//! ends, whoever asked is told nothing, and has to ask in another way.

use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::mpsc::{Receiver, Sender, channel};

pub const WAIT: u64 = 120_000; // milliseconds, as `waitFor` in link.ts
const MOST: usize = 32; // questions at once

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Answer {
    Deny,
    Once,
    Task,
    /// Nobody answered. No window can say this.
    #[serde(skip_deserializing)]
    Late,
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    File,
    Host,
    Program,
}

#[derive(Debug, Clone, Serialize)]
pub struct Before {
    pub what: String,
    pub about: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Question {
    pub id: String, // set here
    pub agent: String,
    pub project: String,
    pub title: String,
    pub what: String,
    pub kind: Kind,
    pub why: String,
    pub rule: String,
    pub model: String,
    pub once: String,
    pub task: String,
    pub before: Vec<Before>,
    pub ends: u64, // milliseconds since 1970. Set here.
    /// What "for this task" is about. Empty: nothing is remembered.
    #[serde(skip)]
    pub key: String,
}

// Only the samples have these until the app knows what an agent works on.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Running,
    Paused,
    Ready,
}

#[derive(Debug, Clone, Serialize)]
pub struct Task {
    pub text: String,
    pub agent: String,
    pub project: String,
    pub status: Status,
    pub since: u64,
    pub files: u32,
    pub flagged: u32,
    pub allowed: u32,
}

/// Changes of a sandbox that has ended, for the person to look at.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Ready {
    pub id: String,
    pub project: String,
}

/// An agent in a sandbox, also for a while after it has ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Run {
    pub id: String,
    pub agent: String,
    pub project: String,
    pub since: u64,     // milliseconds since 1970, by the clock of the Mac
    pub ended: u64,     // the same. 0: it runs
    pub paused: String, // why. Empty: it is not
}

/// Whether the log of the sandbox is as it was written.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LogCheck {
    pub state: LogState,
    pub why: String,
    pub records: u64,
    pub signed: u64, // up to this one
    pub key: String,
    pub at: u64, // milliseconds since 1970
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
#[cfg_attr(not(debug_assertions), allow(dead_code))] // only vm.rs makes them, for now
pub enum LogState {
    Good,
    Changed,
    /// It could not be checked.
    Unknown,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct View {
    pub task: Option<Task>,
    pub questions: Vec<Question>,
    pub ready: Vec<Ready>,
    pub runs: Vec<Run>, // the newest first
    pub log: Option<LogCheck>,
}

#[derive(Default)]
pub struct Desk {
    pub view: View,
    answers: Vec<Sender<Answer>>, // one for each question, in the same order
    asked: u64,
    allowed: HashSet<String>,   // the keys, until the app ends
    in_window: HashSet<String>, // questions that the person went to the main window for
}

impl Desk {
    /// The main window was opened. What waits now is there, so the island can go.
    /// Says whether something waits.
    pub fn opened(&mut self) -> bool {
        self.in_window = self.view.questions.iter().map(|q| q.id.clone()).collect();
        !self.in_window.is_empty()
    }

    /// The main window is gone. What nobody answered there needs the island again.
    pub fn closed(&mut self) {
        self.in_window.clear();
    }

    /// Whether a question is only in the island.
    pub fn needs_island(&self) -> bool {
        (self.view.questions.iter()).any(|q| !self.in_window.contains(&q.id))
    }

    /// Gives the id. The answer comes through the receiver, and an error there
    /// means that nobody can be asked here.
    pub fn ask(&mut self, mut q: Question, now: u64) -> (String, Receiver<Answer>) {
        let (send, receive) = channel();
        self.asked += 1;
        q.id = self.asked.to_string();
        let id = q.id.clone();
        if self.allowed.contains(&q.key) {
            let _ = send.send(Answer::Task); // the receiver is here
        } else if self.answers.len() < MOST {
            q.ends = now + WAIT;
            self.view.questions.push(q);
            self.answers.push(send);
        }
        (id, receive)
    }

    /// Only the first question is on the screen, so only that one can be
    /// answered, and not after its time.
    pub fn answer(&mut self, id: &str, how: Answer, now: u64) -> bool {
        if !self
            .view
            .questions
            .first()
            // Without words for it, a yes for the task was not offered.
            .is_some_and(|q| {
                q.id == id && now < q.ends && (how != Answer::Task || !q.task.is_empty())
            })
        {
            return false;
        }
        let q = self.close(0, Some(how), now);
        if how == Answer::Task && !q.key.is_empty() {
            self.allowed.insert(q.key);
        }
        true
    }

    /// Nobody waits for the answer any longer.
    pub fn withdraw(&mut self, id: &str, now: u64) {
        if let Some(i) = self.view.questions.iter().position(|q| q.id == id) {
            self.close(i, None, now);
        }
    }

    fn close(&mut self, i: usize, how: Option<Answer>, now: u64) -> Question {
        let (q, send) = (self.view.questions.remove(i), self.answers.remove(i));
        if let Some(how) = how {
            let _ = send.send(how); // whoever asked may be gone
        }
        // The next one was not seen until now.
        if i == 0
            && let Some(next) = self.view.questions.first_mut()
        {
            next.ends = now + WAIT;
        }
        q
    }

    /// Denies what waited too long. Says whether there is something new to show.
    pub fn tick(&mut self, now: u64) -> bool {
        let late = self.view.questions.first().is_some_and(|q| q.ends <= now);
        if late {
            self.close(0, Some(Answer::Late), now);
        }
        late
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn q(key: &str) -> Question {
        let s = String::new;
        Question {
            id: s(),
            agent: s(),
            project: s(),
            title: s(),
            what: s(),
            kind: Kind::File,
            why: s(),
            rule: s(),
            model: s(),
            once: s(),
            task: "t".into(),
            before: vec![],
            ends: 0,
            key: key.into(),
        }
    }

    #[test]
    fn once_only_is_once_only() {
        let mut d = Desk::default();
        let mut only = q("");
        only.task.clear();
        let (id, answer) = d.ask(only, 1);
        assert!(!d.answer(&id, Answer::Task, 2) && answer.try_recv().is_err());
        assert!(d.answer(&id, Answer::Once, 2) && answer.try_recv() == Ok(Answer::Once));
    }

    #[test]
    fn answers_reach_the_right_question() {
        let mut d = Desk::default();
        let ((a, for_a), (b, for_b)) = (d.ask(q("a"), 0), d.ask(q("b"), 0));
        assert!(!d.answer(&b, Answer::Once, 1), "b is not on the screen yet");
        assert!(d.answer(&a, Answer::Once, 1));
        assert!(!d.answer(&a, Answer::Task, 2), "a second click");
        assert_eq!(for_a.try_recv(), Ok(Answer::Once));
        assert!(for_b.try_recv().is_err());
        assert!(d.answer(&b, Answer::Deny, 3));
        assert_eq!(for_b.try_recv(), Ok(Answer::Deny));
    }

    #[test]
    fn no_answer_is_a_denial() {
        let mut d = Desk::default();
        let ((a, for_a), (_, for_b)) = (d.ask(q("a"), 0), d.ask(q("b"), 0));
        assert!(!d.tick(WAIT - 1));
        assert!(!d.answer(&a, Answer::Once, WAIT), "too late");
        assert!(d.tick(WAIT));
        assert_eq!(for_a.try_recv(), Ok(Answer::Late));
        assert!(for_b.try_recv().is_err(), "the next one has its full time");
        assert_eq!(d.view.questions[0].ends, 2 * WAIT);
        drop(d);
        assert!(for_b.recv().is_err(), "the app ended");
        assert!(serde_json::from_str::<Answer>("\"late\"").is_err());
    }

    #[test]
    fn only_for_this_task_is_remembered() {
        let mut d = Desk::default();
        let mut round = |key, how| {
            let (id, r) = d.ask(q(key), 0);
            let asked = d.answer(&id, how, 1);
            assert_eq!(r.try_recv(), Ok(if asked { how } else { Answer::Task }));
            asked
        };
        assert!(round("a", Answer::Once) && round("a", Answer::Deny) && round("a", Answer::Task));
        assert!(!round("a", Answer::Deny), "it was asked again");
        assert!(round("b", Answer::Deny));
        assert!(
            round("", Answer::Task) && round("", Answer::Task),
            "without a key"
        );
    }

    #[test]
    fn the_island_goes_when_the_window_opens() {
        let mut d = Desk::default();
        assert!(!d.opened() && !d.needs_island());
        let (a, _for_a) = d.ask(q("a"), 0);
        assert!(d.needs_island());
        assert!(d.opened() && !d.needs_island());
        d.closed();
        assert!(d.needs_island(), "it was closed without an answer");
        d.opened();
        let (b, _for_b) = d.ask(q("b"), 0);
        assert!(d.needs_island(), "a new one comes up");
        assert!(d.answer(&a, Answer::Deny, 1) && d.needs_island());
        assert!(d.answer(&b, Answer::Deny, 1) && !d.needs_island());
    }

    #[test]
    fn withdrawn_or_too_many() {
        let mut d = Desk::default();
        let ((a, for_a), (b, _for_b), (c, _for_c)) =
            (d.ask(q("a"), 0), d.ask(q("b"), 0), d.ask(q("c"), 0));
        d.withdraw(&b, 5);
        assert_eq!(d.view.questions[0].ends, WAIT, "the first one goes on");
        d.withdraw(&a, 5);
        assert!(for_a.recv().is_err());
        assert_eq!(
            (&d.view.questions[0].id, d.view.questions[0].ends),
            (&c, WAIT + 5)
        );
        d.withdraw("other", 5);
        for _ in 1..MOST {
            let _ = d.ask(q("x"), 0);
        }
        assert!(d.ask(q("more"), 0).1.recv().is_err());
        assert_eq!(d.view.questions.len(), MOST);
    }
}
