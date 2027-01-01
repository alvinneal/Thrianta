//! `run -- claude` without a grant (POL-02): the grant for Claude Code that we ship, and the
//! one file of the user's that it needs besides. Every other command without a grant can
//! only read.

use std::{
    ffi::OsString,
    os::unix::ffi::OsStrExt as _,
    path::{Path, PathBuf},
};
use thrianta_common::{escape::escape, grant::AGENT_HOME};

/// As it is in the packages, so that there is only one.
pub const CLAUDE_CODE: &str = include_str!("../../../packaging/grants/claude-code.toml");
/// Where its installer puts each version, below the home: one file that is the program.
const VERSIONS: &str = ".local/share/claude/versions";

#[derive(Debug, PartialEq, Eq)]
pub struct Preset {
    pub grant: String,
    pub command: Vec<OsString>,
}

/// `None` if the command is not `claude`. `Err` says what to do instead, safe to print.
pub fn of(command: &[OsString]) -> Option<Result<Preset, String>> {
    let (program, args) = command.split_first()?;
    if program != "claude" {
        return None;
    }
    let path = std::env::var_os("PATH").unwrap_or_default();
    let found = std::env::split_paths(&path)
        // An entry like `.` could mean the project, where an agent may have put anything.
        .filter(|dir| dir.is_absolute())
        .find_map(|dir| dir.join(program).canonicalize().ok());
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let home = home.and_then(|h| h.canonicalize().ok());
    Some(match found {
        Some(real) => for_program(&real, home.as_deref(), args),
        None => Err("there is no `claude` in your PATH. Install Claude Code first".into()),
    })
}

/// `real` has no symlinks in it.
fn for_program(real: &Path, home: Option<&Path>, args: &[OsString]) -> Result<Preset, String> {
    let command = |program: OsString| [&[program], args].concat();
    if real.starts_with("/usr") {
        return Ok(Preset {
            grant: CLAUDE_CODE.to_owned(),
            command: command(real.into()),
        });
    }
    let version = home.and_then(|h| real.strip_prefix(h.join(VERSIONS)).ok());
    let version = version.and_then(Path::to_str).filter(|v| is_version(v));
    let Some(version) = version else {
        return Err(format!(
            "`claude` is {}, which the sandbox does not show. Save the output of\n\
             `thrianta-sandbox grant` in a file outside of the project, add what it needs to\n\
             extra_ro_binds in [fs], and name the file with --grant",
            escape(real.as_os_str().as_bytes(), 4096)
        ));
    };
    // Only this version, and nothing else of the home. The launcher checks it like any other
    // path in a grant (LCH-05).
    let shown = format!("[fs]\nextra_ro_binds = [\"~/{VERSIONS}/{version}\"]\n");
    Ok(Preset {
        grant: CLAUDE_CODE.replacen("[fs]\n", &shown, 1),
        command: command(format!("{AGENT_HOME}/{VERSIONS}/{version}").into()),
    })
}

/// One name, and nothing that means something in TOML.
fn is_version(name: &str) -> bool {
    let known = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+');
    name.starts_with(|c: char| c.is_ascii_digit()) && name.bytes().all(known)
}

#[cfg(test)]
mod tests {
    use super::*;
    use thrianta_common::grant::TaskGrant;

    fn preset(real: &str) -> Result<Preset, String> {
        for_program(Path::new(real), Some(Path::new("/home/u")), &["-p".into()])
    }

    #[test]
    fn pol02_only_claude_has_a_grant_without_one() {
        for other in ["python3", "./claude", "/usr/bin/claude", "claude2", "codex"] {
            assert_eq!(of(&[other.into()]), None, "{other}");
        }
        assert_eq!(of(&[]), None);
    }

    #[test]
    fn pol02_the_shipped_grant_and_one_file_more() {
        let shipped = TaskGrant::parse(CLAUDE_CODE.as_bytes()).unwrap();
        let system = preset("/usr/bin/claude").unwrap();
        assert_eq!(system.grant, CLAUDE_CODE);
        assert_eq!(system.command, ["/usr/bin/claude", "-p"]);

        let own = preset("/home/u/.local/share/claude/versions/2.1.358").unwrap();
        let program = "/home/agent/.local/share/claude/versions/2.1.358";
        assert_eq!(own.command, [program, "-p"]);
        let mut grant = TaskGrant::parse(own.grant.as_bytes()).unwrap();
        let shown = std::mem::take(&mut grant.fs.extra_ro_binds);
        assert_eq!(shown.len(), 1);
        assert_eq!(shown[0].inside(), Path::new(program));
        assert_eq!(grant, shipped, "nothing else differs");
    }

    #[test]
    fn pol02_no_other_place_is_shown() {
        for elsewhere in [
            "/home/u/.local/share/claude/versions",
            "/home/u/.local/share/claude/versions/1/x",
            "/home/u/.local/share/claude/versions/1\"]\nwrite = [\"x",
            "/home/u/.local/share/claude/versions/..",
            "/home/u/.nvm/versions/node/v24/lib/node_modules/@anthropic-ai/claude-code/cli.js",
            "/home/v/.local/share/claude/versions/2.1.358",
            "/opt/claude/claude",
            "/usrx/claude",
        ] {
            let e = preset(elsewhere).unwrap_err();
            assert!(e.contains("extra_ro_binds"), "{elsewhere}: {e}");
        }
        assert!(for_program(Path::new("/opt/claude"), None, &[]).is_err());
    }
}
