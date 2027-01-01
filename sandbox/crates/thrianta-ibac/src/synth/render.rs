//! A grant as TOML, and back. `thrianta-common` only reads them.

use super::SynthError;
use std::fmt::{Display, Write as _};
use thrianta_common::grant::{
    AGENT_HOME, ExecMode, HoneytokenAction, HostPath, SandboxPath, TaskGrant, Unlisted,
};

/// A string of TOML, whatever is in it.
fn quoted(s: impl Display) -> String {
    let mut out = String::from("\"");
    for c in s.to_string().chars() {
        match c {
            '"' | '\\' => {
                out.push('\\');
                out.push(c);
            }
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04X}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn list(all: impl IntoIterator<Item = impl Display>) -> String {
    let all: Vec<String> = all.into_iter().map(quoted).collect();
    match all.as_slice() {
        [] => "[]".into(),
        [one] => format!("[{one}]"),
        more => format!("[\n  {},\n]", more.join(",\n  ")),
    }
}

/// `~/x` is shown as a place in the sandbox, `/home/agent/x`, which can also be
/// written as such. Reading it again tells which of the two it was.
pub(super) fn binds(grant: &TaskGrant) -> Result<Vec<String>, SynthError> {
    let written = |bind: &HostPath| {
        let inside = bind.inside().to_string_lossy().into_owned();
        let home = inside
            .strip_prefix(AGENT_HOME)
            .map(|rest| format!("~{rest}"));
        let mut both = home.into_iter().chain([inside]);
        both.find(|w| HostPath::try_from(w.clone()).as_ref() == Ok(bind))
            .ok_or(SynthError::Unlike)
    };
    grant.fs.extra_ro_binds.iter().map(written).collect()
}

/// The text of a grant that is read back as exactly this grant. Anything else is an
/// error, so what is shown to the user is what is enforced.
pub fn render(grant: &TaskGrant) -> Result<String, SynthError> {
    let (fs, exec, net) = (&grant.fs, &grant.exec, &grant.net);
    let (limits, commit, options) = (&grant.limits, &grant.commit, &grant.options);
    let paths = |all: &[SandboxPath]| list(all.iter().map(|p| p.as_str()));
    let mode = match exec.mode {
        ExecMode::Observe => "observe",
        ExecMode::Allowlist => "allowlist",
    };
    let honeytoken = match options.honeytoken_action {
        HoneytokenAction::Freeze => "freeze",
        HoneytokenAction::Alert => "alert",
    };
    let unlisted = match net.unlisted {
        Unlisted::Ask => "ask",
        Unlisted::Deny => "deny",
    };
    let binds = binds(grant)?;
    let text = format!(
        "version = {}\n\n\
         [task]\ndescription = {}\nagent = {}\n\n\
         [fs]\nread = {}\nwrite = {}\nask = {}\nread_only = {}\ndeny = {}\nextra_ro_binds = {}\n\n\
         [exec]\nmode = \"{mode}\"\nallow = {}\nallow_workspace = {}\njit = {}\n\n\
         [net]\nallow_hosts = {}\nunlisted = \"{unlisted}\"\nallow_private = {}\n\n\
         [env]\npass = {}\n\n\
         [limits]\nmemory_mb = {}\npids = {}\ncpu_pct = {}\nwall_clock_min = {}\ntmp_mb = {}\nupper_mb = {}\n\n\
         [commit]\nmax_files = {}\nmax_bytes = {}\nextra_sensitive = {}\n\n\
         [options]\nnested_userns = {}\nhoneytoken_action = \"{honeytoken}\"\nask_timeout_s = {}\n",
        grant.version,
        quoted(&grant.task.description),
        quoted(&grant.task.agent),
        paths(&fs.read),
        paths(&fs.write),
        paths(&fs.ask),
        paths(&fs.read_only),
        paths(&fs.deny),
        list(binds),
        paths(&exec.allow),
        exec.allow_workspace,
        paths(&exec.jit),
        list(&net.allow_hosts),
        list(&net.allow_private),
        list(&grant.env.pass),
        limits.memory_mb,
        limits.pids,
        limits.cpu_pct,
        limits.wall_clock_min,
        limits.tmp_mb,
        limits.upper_mb,
        commit.max_files,
        commit.max_bytes,
        list(&commit.extra_sensitive),
        options.nested_userns,
        options.ask_timeout_s,
    );
    let back = TaskGrant::parse(text.as_bytes()).map_err(SynthError::Grant)?;
    if back != *grant {
        return Err(SynthError::Unlike);
    }
    Ok(text)
}
