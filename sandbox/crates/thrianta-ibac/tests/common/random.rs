//! Random grants and requests, the same ones in every run.

use std::thread;
use thrianta_common::{
    bytes::RawBytes,
    grant::{HostRule, TaskGrant},
};
use thrianta_ibac::{
    decide::Decider,
    decision::Tightening,
    deps::Packages,
    request::{Address, ChangeKind, FileAction, Request},
    rules::Finding,
};
use thrianta_policy::Policy;

/// xorshift64*, always from the same start.
pub struct Random(pub u64);

impl Random {
    pub fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        (self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 33) as usize % n
    }

    pub fn pick<T: Copy>(&mut self, from: &[T]) -> T {
        from[self.below(from.len())]
    }

    /// Few names, so that rules and requests meet often.
    pub fn path(&mut self, tops: &[&str]) -> String {
        let mut path = self.pick(tops).to_owned();
        for _ in 0..self.below(4) {
            path += "/";
            path += self.pick(&["a", "b", "ab", ".git", "package.json"]);
        }
        path
    }

    pub fn rules(&mut self) -> Vec<String> {
        let one = |r: &mut Self| format!("{}{}", r.path(&["/workspace"]), r.pick(&["", "/"]));
        (0..self.below(3)).map(|_| one(self)).collect()
    }

    pub fn request(&mut self) -> Request {
        let path = self.path(&[
            "/workspace",
            "/workspace",
            "/workspace",
            "/tmp",
            "/usr",
            "x",
        ]);
        let path = RawBytes(path.into_bytes());
        use FileAction::*;
        match self.below(8) {
            0 => Request::Exec { path },
            1 => Request::Egress {
                target: HostRule::try_from(self.pick(&HOSTS).to_owned()).unwrap(),
                address: self.pick(&[Address::Unknown, Address::Public, Address::Private]),
            },
            2 | 3 => Request::Commit {
                runs: thrianta_common::request::Runs::ByPath,
                path,
                kind: self.pick(&[
                    ChangeKind::File,
                    ChangeKind::Directory,
                    ChangeKind::Symlink,
                    ChangeKind::Deleted,
                ]),
                size: 1,
                mode: 0o644,
                before: None,
                packages: Packages::None,
            },
            _ => Request::File {
                action: self.pick(&[Read, Write, Create, Delete, Rename, Chmod]),
                path,
                directory: self.below(2) == 0,
                setid: self.below(8) == 0,
            },
        }
    }

    pub fn finding(&mut self) -> Finding {
        Finding {
            outcome: self.pick(&[Tightening::Ask, Tightening::Deny]),
            rule: self.pick(&["flow", "volume", "scope-drift"]).into(),
            text: String::new(),
        }
    }
}

pub const HOSTS: [&str; 5] = [
    "a.org:443",
    "x.a.org:443",
    "*.a.org:443",
    "10.0.0.1:80",
    "b.org:80",
];

/// The rules of a grant, before they are written down.
#[derive(Clone, Default)]
pub struct Rules {
    /// read, write, ask, read_only, deny
    pub fs: [Vec<String>; 5],
    pub hosts: Vec<&'static str>,
    pub refuse_unlisted: bool,
    /// More sections, as text.
    pub rest: String,
}

pub const NAMES: [&str; 5] = ["read", "write", "ask", "read_only", "deny"];

impl Rules {
    pub fn random(r: &mut Random) -> Self {
        let mut fs = [(); 5].map(|()| r.rules());
        // Mostly as in real grants, or almost everything is refused.
        if r.below(4) > 0 {
            fs[0].push("/workspace/".into());
        }
        if r.below(2) > 0 {
            fs[1].push("/workspace/".into());
        }
        let hosts = (0..r.below(3)).map(|_| r.pick(&HOSTS)).collect();
        Self {
            fs,
            hosts,
            refuse_unlisted: r.below(2) == 0,
            ..Self::default()
        }
    }

    /// Only a few places, one in the other, so that rules meet in every way.
    pub fn close(r: &mut Random) -> Self {
        let places = ["/workspace/a", "/workspace/a/b", "/workspace/a/b/a"];
        let one = |r: &mut Random| format!("{}{}", r.pick(&places), r.pick(&["", "/"]));
        Self {
            fs: [(); 5].map(|()| (0..r.below(3)).map(|_| one(r)).collect()),
            ..Self::default()
        }
    }

    /// Also with programs, which not every grant can have.
    pub fn with_programs(r: &mut Random) -> Self {
        loop {
            let mut rules = Self::random(r);
            let all = ["/usr/a", "/usr/b", "/workspace/a", "/workspace/b/a"];
            let allow: Vec<&str> = all.into_iter().filter(|_| r.below(2) == 0).collect();
            let jit: Vec<&str> = allow.iter().copied().filter(|_| r.below(2) == 0).collect();
            rules.rest = format!(
                "[exec]\nmode = '{}'\nallow = {allow:?}\nallow_workspace = {}\njit = {jit:?}\n",
                r.pick(&["observe", "allowlist", "allowlist"]),
                r.pick(&[true, false]),
            );
            if TaskGrant::parse(rules.text().as_bytes()).is_ok() {
                return rules;
            }
        }
    }

    pub fn text(&self) -> String {
        let mut text = "version = 1\n[task]\ndescription = ''\nagent = 'a'\n[fs]\n".to_owned();
        for (name, list) in NAMES.iter().zip(&self.fs) {
            text += &format!("{name} = {list:?}\n");
        }
        let unlisted = if self.refuse_unlisted { "deny" } else { "ask" };
        let (hosts, rest) = (&self.hosts, &self.rest);
        text + &format!("[net]\nallow_hosts = {hosts:?}\nunlisted = '{unlisted}'\n{rest}")
    }

    pub fn grant(&self) -> TaskGrant {
        let text = self.text();
        TaskGrant::parse(text.as_bytes()).unwrap_or_else(|e| panic!("{e}\n{text}"))
    }

    pub fn compile(&self, decider: &Decider) -> Policy {
        decider.engine().compile(&self.grant()).unwrap()
    }
}

/// Cedar is slow without optimization, so the work is shared by four threads. Each
/// has its own start.
pub fn in_parallel<T: Send>(work: impl Fn(&Decider, &mut Random) -> T + Sync) -> Vec<T> {
    let decider = &Decider::new().unwrap();
    let work = &work;
    thread::scope(|scope| {
        let all = [0x5eed, 0xace, 0xbee, 0xcafe]
            .map(|start| scope.spawn(move || work(decider, &mut Random(start))));
        all.map(|t| t.join().unwrap()).into()
    })
}
