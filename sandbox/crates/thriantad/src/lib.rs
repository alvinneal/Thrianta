//! `thriantad`: the privileged daemon of the Thrianta sandbox (spec §5.2).
//! Started as `thrianta-sandbox daemon` (PKG-03).
//!
//! It puts the rules of a grant in force, which the kernel's programs then decide by,
//! and records what sandboxes do.
//!
//! Threads instead of tokio: a bounded handful of connections, and one monitor.

#![cfg_attr(test, allow(clippy::arithmetic_side_effects))]

pub mod archive;
mod argv;
mod asks;
mod cgroup;
mod commit;
mod create;
mod disk;
mod intent;
mod keys;
mod log;
mod monitor;
mod place;
mod proxy;
mod refusals;
mod renew;
mod rules;
mod sandboxes;
mod server;
mod store;
mod systemd;

use argv::ArgvKey;
use asks::Asks;
use cgroup::Slice;
pub use cgroup::{HOLD, holder};
use log::{Log, lock};
use sandboxes::{Registry, Sandbox, Saved};
use std::{
    cell::Cell,
    collections::{HashMap, HashSet},
    error::Error,
    ffi::OsString,
    fs::{self, DirBuilder, File, OpenOptions},
    io,
    os::unix::{
        fs::{DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _},
        net::UnixListener,
    },
    path::Path,
    process::ExitCode,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use thrianta_audit::{AuditError, PublicKey, Signer};
use thrianta_bpf::observe::{Observer, Start};
use thrianta_common::event::{EventClass, Severity};
use thrianta_policy::Engine;
use thrianta_sys::stub::{Stub, fork_patient_stub};

const STATE: &str = "/var/lib/thrianta";
/// AUD-01, DMN-02.
pub const AUDIT: &str = "/var/lib/thrianta/audit";
const KEYS: &str = "/var/lib/thrianta/keys";
const AUDIT_KEY: &str = "audit.ed25519";
const RUN: &str = "/run/thrianta";
const SOCKET: &str = "/run/thrianta/thriantad.sock";

/// How long the process of the self test waits, at most. It ends with the daemon anyway. As
/// long as a start can take with the rules of many sandboxes: systemd gives up after 90 s.
const PROBE_PATIENCE: Duration = Duration::from_secs(120);

struct Shared {
    pub slice: Slice,
    pub observer: Observer,
    pub log: Log,
    pub argv_key: ArgvKey,
    pub sandboxes: Registry,
    pub self_test_cgroup: u64,
    pub policy: Engine,
    /// POL-06, IR-11: who decides about what can wait for an answer. Never less strict than
    /// the grant.
    pub engine: Arc<dyn thrianta_engine::Engine>,
    pub finished: commit::Finished,
    pub refusals: refusals::Refusals,
    /// The monitor has written down everything that happened before this, on the kernel's
    /// clock.
    pub reached_ns: AtomicU64,
}

impl Shared {
    /// Waits until everything from before `ns` is written down. `false` if that takes longer
    /// than `most`.
    fn monitor_reaches(&self, ns: u64, most: Duration) -> bool {
        let start = Instant::now();
        while self.reached_ns.load(Ordering::Acquire) < ns {
            if start.elapsed() >= most {
                return false;
            }
            thread::sleep(Duration::from_millis(5));
        }
        true
    }
}

pub fn main(args: &[OsString]) -> ExitCode {
    if !args.is_empty() {
        eprintln!(
            "Usage: thrianta-sandbox daemon\nRuns as root, started by systemd. It takes no options."
        );
        return ExitCode::from(2);
    }
    if thrianta_sys::euid() != 0 {
        eprintln!("thriantad: must run as root");
        return ExitCode::FAILURE;
    }
    match run() {
        Ok(never) => match never {},
        Err(e) => {
            eprintln!("thriantad: {e}");
            ExitCode::FAILURE
        }
    }
}

/// The public half of the key that signs the audit log here. Only for root.
pub fn audit_key() -> io::Result<PublicKey> {
    let secret = keys::read(&Path::new(KEYS).join(AUDIT_KEY))?;
    Ok(Signer::new(&secret).public())
}

fn explain(e: AuditError) -> Box<dyn Error> {
    match e {
        AuditError::Unsigned => "the audit log has no signatures. It is from a version before \
            there were any, or somebody has removed them. The daemon does not go on with it. \
            To set it aside and start a new log that says so: \
            sudo thrianta-sandbox audit archive"
            .into(),
        e => e.into(),
    }
}

fn run() -> Result<std::convert::Infallible, Box<dyn Error>> {
    let mut kept = store::restored();
    // Until the threads start, only one may do something: umask is shared by all of them,
    // and the self test forks.
    thrianta_sys::umask(0o077); // DMN-02
    // Before there was any thread: one that has ended can still be in the way of a fork for
    // a moment, and then the daemon would not start. Before the lock, which a child would
    // hold as well.
    let probe = fork_patient_stub(PROBE_PATIENCE, |_, _| {
        u8::from(File::open("/proc/self/status").is_err())
    })?;
    private_dir(Path::new(STATE), 0o700)?;
    let _lock = only_one()?;
    let state = Path::new(STATE).join("sandboxes");
    let (audit, keys) = (Path::new(AUDIT), Path::new(KEYS));
    for dir in [audit, &state, keys] {
        private_dir(dir, 0o700)?;
    }

    let slice = Slice::open()?;
    let mut live = HashSet::new();
    for (id, cg) in slice.list()? {
        if let Some(id) = id.filter(|_| cg.populated().unwrap_or(true)) {
            live.insert(id);
        }
    }
    // Before anything in the kernel is touched. If this version cannot read the rules of
    // a sandbox that runs, everything stays as it is.
    let sandboxes = Registry::new(state);
    let (policy, saved, engine) = with_enough_stack(|| {
        let policy = Engine::new()?;
        let saved = sandboxes.saved(&policy, |id| live.contains(&id))?;
        // IBAC-52: without its rules, no sandbox starts.
        Ok((policy, saved, thrianta_engine::Local::new()?))
    })?;
    let engine: Arc<dyn thrianta_engine::Engine> = Arc::new(engine);
    let begun = keys.join(AUDIT_KEY).try_exists()?;
    let log = Log::open(
        audit,
        Signer::new(&*keys::open(keys, AUDIT_KEY)?),
        engine.clone(),
        begun,
    )
    .map_err(explain)?;
    let self_test_cgroup = Cell::new(0);
    let probe = Cell::new(Some(probe));
    let (observer, start) = Observer::start(&slice.file, !live.is_empty(), |observer| {
        let probe = probe.take().ok_or("the programs were tried already")?;
        prove_programs_run(&slice, observer, probe).map(|id| self_test_cgroup.set(id))
    })?;
    let argv_key = ArgvKey::open(keys)?;
    let shared = Arc::new(Shared {
        slice,
        observer,
        log,
        argv_key,
        sandboxes,
        self_test_cgroup: self_test_cgroup.get(),
        policy,
        engine,
        finished: commit::Finished::default(),
        refusals: refusals::Refusals::default(),
        reached_ns: AtomicU64::new(0),
    });
    let how = match start {
        Start::Loaded => "daemon started, kernel programs loaded",
        Start::Reattached => "daemon started, kernel programs kept from before",
        Start::Replaced => {
            "daemon started, kernel programs replaced by those of this version; what happened \
             meanwhile can be recorded twice"
        }
    };
    shared
        .log
        .daemon(None, EventClass::AuditGap, Severity::Low, how);
    // Before `reconcile`, which starts threads: this changes the umask. Who
    // connects already now waits until `serve`.
    let listener = listen()?;
    reconcile(&shared, saved, &mut kept)?;
    // Of sandboxes that are gone. Closing them ends their proxies.
    for id in kept.proxies.into_keys() {
        store::forget(store::Kind::Proxy, id);
    }
    for id in kept.intents.into_keys() {
        store::forget(store::Kind::Intent, id);
    }

    let monitored = shared.clone();
    thread::Builder::new()
        .name("monitor".into())
        .spawn(move || {
            // Returns only on an error. A daemon that records nothing must stop.
            let e = monitor::run(&monitored);
            eprintln!("thriantad: monitor stopped: {e:?}");
            std::process::exit(1);
        })?;
    store::ready()?;
    println!("thriantad: ready");
    server::serve(&listener, &shared)
}

/// Cedar refuses to decide if it finds less than 100 KB of stack. For the first thread of
/// a process, musl tells it how much is in use so far, and not how much there can be. So
/// policies are never used there.
fn with_enough_stack<T: Send>(
    f: impl FnOnce() -> Result<T, Box<dyn Error + Send + Sync>> + Send,
) -> Result<T, Box<dyn Error>> {
    let result = thread::scope(|s| {
        let thread = thread::Builder::new().stack_size(8 << 20);
        thread.spawn_scoped(s, f).map(|t| t.join())
    })?;
    match result {
        Ok(done) => done.map_err(|e| e as Box<dyn Error>),
        Err(_) => Err("reading the state of the sandboxes failed".into()),
    }
}

/// Held as long as a daemon runs, or something that must not happen next to one.
fn only_one() -> Result<File, Box<dyn Error>> {
    let lock = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(Path::new(STATE).join("lock"))?;
    if !thrianta_sys::try_lock(&lock)? {
        return Err("another thriantad is running".into());
    }
    Ok(lock)
}

/// A directory of root that nobody else can write to.
fn private_dir(path: &Path, mode: u32) -> io::Result<()> {
    match DirBuilder::new().mode(mode).create(path) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
        _ => {}
    }
    let m = fs::symlink_metadata(path)?;
    if m.is_dir() && m.uid() == 0 && m.mode() & 0o777 & !mode == 0 {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "{} is not a private directory of root",
            path.display()
        )))
    }
}

/// DMN-05. The socket's group is the daemon's own (`Group=thrianta` in the
/// unit), so no capability to change owners is needed.
fn listen() -> io::Result<UnixListener> {
    thrianta_sys::umask(0o027);
    private_dir(Path::new(RUN), 0o750)?;
    match fs::remove_file(SOCKET) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    thrianta_sys::umask(0o117); // the socket is created 0660 (SEC-06)
    let listener = UnixListener::bind(SOCKET);
    thrianta_sys::umask(0o077);
    listener
}

/// DOC-02: programs can be attached and still never be called. Lets the waiting process go on
/// in a cgroup and asks the kernel side whether it saw it.
fn prove_programs_run(
    slice: &Slice,
    observer: &Observer,
    mut probe: Stub,
) -> Result<u64, Box<dyn Error>> {
    let cg = slice.self_test()?;
    if observer.counters(cg.id)?.is_none() {
        observer.add(cg.id, false)?;
    }
    let (code, ran) = observer.ran_during(|| -> io::Result<_> {
        cg.add(probe.pid())?;
        probe.release("")?;
        Ok(probe.wait()?)
    })?;
    observer.remove(cg.id)?;
    // For a moment after `wait`, the kernel still counts the process.
    cg.kill_and_wait()?;
    cg.remove()?;
    if code? == 0 && ran {
        Ok(cg.id)
    } else {
        Err("the kernel does not run BPF LSM programs; see `thrianta-sandbox doctor`".into())
    }
}

/// DMN-03: takes over the sandboxes that are still running, and ends those it
/// cannot vouch for.
fn reconcile(
    shared: &Arc<Shared>,
    saved: Vec<Saved>,
    restored: &mut store::Restored,
) -> Result<(), Box<dyn Error>> {
    let mut saved: HashMap<_, _> = saved.into_iter().map(|s| (s.meta.sandbox_id, s)).collect();
    let observed = shared.observer.observed();
    let mut kept = Vec::new();
    for (id, cg) in shared.slice.list()? {
        let Some(id) = id else {
            eprintln!("thriantad: leaving unknown cgroup {} alone", cg.name);
            continue;
        };
        match saved.remove(&id) {
            Some(old)
                if old.meta.cgroup_id == cg.id && observed.contains(&cg.id) && old.complete() =>
            {
                let Saved { meta, rules } = old;
                kept.push(cg.id);
                if let Some(rules) = &rules {
                    rules.apply_again(&shared.observer, cg.id)?;
                }
                let ids = (id, meta.task_id);
                let agent = sandboxes::find_agent(&meta);
                let disk = disk::restore(&meta, &cg)?;
                let sandbox = Arc::new(Sandbox {
                    meta,
                    cgroup: cg,
                    agent,
                    placed: true.into(),
                    kill: false.into(),
                    ending: false.into(),
                    unchanged: false.into(),
                    proxy: Mutex::default(),
                    intent: Mutex::default(),
                    disk: Mutex::new(disk),
                    asks: Mutex::new(Asks::restored(rules.as_ref())),
                    rules: Mutex::new(rules),
                });
                shared.sandboxes.resume(sandbox.clone());
                if let Some(socket) = restored.proxies.remove(&id) {
                    proxy::follow(shared, &sandbox, socket)?;
                }
                if let Some(rules) = lock(&sandbox.rules).as_ref() {
                    rules.start_again(shared, &sandbox);
                }
                let isolated = sandbox.meta.upper_mb.is_some();
                if let Some(listener) = restored.intents.remove(&id) {
                    intent::follow(shared, &sandbox, listener)?;
                } else if isolated {
                    let what =
                        "daemon restarted; tool calls of the agent are not recorded any more";
                    shared
                        .log
                        .daemon(Some(ids), EventClass::AuditGap, Severity::Low, what);
                }
                let what = "daemon restarted; events from before the restart may be missing";
                shared
                    .log
                    .daemon(Some(ids), EventClass::AuditGap, Severity::Low, what);
                asks::after_restart(shared, &sandbox);
            }
            other => {
                cg.kill_and_wait()?;
                cg.remove()?;
                // CMT-07: also if the daemon was killed while it ended this one. Otherwise its
                // changes could not be applied, and would be discarded without a record.
                if let Some(Saved {
                    meta,
                    rules: Some(rules),
                }) = &other
                {
                    shared.sandboxes.retire(meta, rules)?;
                }
                let ids = other.map(|s| (id, s.meta.task_id));
                let what = format!("sandbox {id} was not fully set up or not observed");
                shared
                    .log
                    .daemon(ids, EventClass::SandboxKilled, Severity::Medium, &what);
                shared.sandboxes.forget(id)?;
            }
        }
    }
    for Saved { meta, rules } in saved.into_values() {
        let ids = (meta.sandbox_id, meta.task_id);
        if let Some(rules) = &rules {
            shared.sandboxes.retire(&meta, rules)?;
        }
        shared.log.daemon(
            Some(ids),
            EventClass::SandboxKilled,
            Severity::Info,
            "ended while the daemon was down",
        );
        shared.sandboxes.forget(meta.sandbox_id)?;
    }
    for id in observed.into_iter().filter(|id| !kept.contains(id)) {
        shared.observer.remove(id)?;
    }
    Ok(())
}
