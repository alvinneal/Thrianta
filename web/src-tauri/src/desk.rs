//! What waits for the person, and what they answered. The windows only show
//! this. Whatever goes wrong is a denial: a question that nobody answers, and
//! one whose sender is gone, because the app ends.

use serde::{Deserialize, Serialize};
use std::sync::mpsc::{Receiver, Sender, channel};

pub const WAIT: u64 = 120_000; // milliseconds, as `waitFor` in link.ts
const NOTE: u64 = 4_000;
const MOST: usize = 32; // questions at once

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Answer {
    Deny,
    Once,
    Task,
}

// Not everything is used before the hook is connected.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, Serialize)]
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
    pub id: String,
    pub agent: String,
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
}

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

#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum What {
    Stopped,
    Late,
    Applied,
}

#[derive(Debug, Clone, Serialize)]
pub struct Note {
    pub id: u64,
    pub kind: What,
    pub what: String,
    pub count: u32,
    #[serde(skip)]
    until: u64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct View {
    pub task: Option<Task>,
    pub questions: Vec<Question>,
    pub note: Option<Note>,
}

#[derive(Default)]
pub struct Desk {
    pub view: View,
    answers: Vec<Sender<Answer>>, // one for each question, in the same order
    notes: u64,
}

impl Desk {
    /// The answer comes through the receiver. An error there is a denial.
    pub fn ask(&mut self, mut q: Question, now: u64) -> Receiver<Answer> {
        let (send, receive) = channel();
        // Two with the same id could be confused, so the second is denied.
        if self.answers.len() < MOST && self.view.questions.iter().all(|x| x.id != q.id) {
            q.ends = now + WAIT;
            self.view.questions.push(q);
            self.answers.push(send);
        }
        receive
    }

    /// Only the first question is on the screen, so only that one can be
    /// answered, and not after its time.
    pub fn answer(&mut self, id: &str, how: Answer, now: u64) -> bool {
        if !self
            .view
            .questions
            .first()
            .is_some_and(|q| q.id == id && now < q.ends)
        {
            return false;
        }
        self.close(how, now);
        true
    }

    fn close(&mut self, how: Answer, now: u64) -> Question {
        let q = self.view.questions.remove(0);
        // Whoever asked may be gone.
        let _ = self.answers.remove(0).send(how);
        // The next one was not seen until now.
        if let Some(next) = self.view.questions.first_mut() {
            next.ends = now + WAIT;
        }
        q
    }

    pub fn note(&mut self, kind: What, what: String, count: u32, now: u64) {
        self.notes += 1;
        self.view.note = Some(Note {
            id: self.notes,
            kind,
            what,
            count,
            until: now + NOTE,
        });
    }

    /// Denies what waited too long. Says whether there is something new to show.
    pub fn tick(&mut self, now: u64) -> bool {
        let mut new = false;
        if self.view.note.as_ref().is_some_and(|n| n.until <= now) {
            self.view.note = None;
            new = true;
        }
        if self.view.questions.first().is_some_and(|q| q.ends <= now) {
            let q = self.close(Answer::Deny, now);
            self.note(What::Late, q.what, 1, now);
            new = true;
        }
        new
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn q(id: &str) -> Question {
        let s = String::new;
        Question {
            id: id.into(),
            agent: s(),
            title: s(),
            what: s(),
            kind: Kind::File,
            why: s(),
            rule: s(),
            model: s(),
            once: s(),
            task: s(),
            before: vec![],
            ends: 0,
        }
    }

    #[test]
    fn answers_reach_the_right_question() {
        let mut d = Desk::default();
        let (a, b) = (d.ask(q("a"), 0), d.ask(q("b"), 0));
        assert!(
            !d.answer("b", Answer::Once, 1),
            "b is not on the screen yet"
        );
        assert!(d.answer("a", Answer::Once, 1));
        assert!(!d.answer("a", Answer::Task, 2), "a second click");
        assert_eq!(a.try_recv(), Ok(Answer::Once));
        assert!(b.try_recv().is_err());
        assert!(d.answer("b", Answer::Deny, 3));
        assert_eq!(b.try_recv(), Ok(Answer::Deny));
    }

    #[test]
    fn no_answer_is_a_denial() {
        let mut d = Desk::default();
        let (a, b) = (d.ask(q("a"), 0), d.ask(q("b"), 0));
        assert!(!d.tick(WAIT - 1));
        assert!(!d.answer("a", Answer::Once, WAIT), "too late");
        assert!(d.tick(WAIT));
        assert_eq!(a.try_recv(), Ok(Answer::Deny));
        assert!(b.try_recv().is_err(), "the next one has its full time");
        assert_eq!(d.view.questions[0].ends, 2 * WAIT);
        assert_eq!(d.view.note.as_ref().map(|n| n.kind), Some(What::Late));
        assert!(d.tick(WAIT + NOTE));
        assert!(d.view.note.is_none());
        drop(d);
        assert!(b.recv().is_err(), "the app ended");
    }

    #[test]
    fn the_same_id_or_too_many_are_denied() {
        let mut d = Desk::default();
        let _a = d.ask(q("a"), 0);
        assert!(d.ask(q("a"), 0).recv().is_err());
        for i in 1..MOST {
            let _ = d.ask(q(&i.to_string()), 0);
        }
        assert!(d.ask(q("more"), 0).recv().is_err());
        assert_eq!(d.view.questions.len(), MOST);
    }
}
