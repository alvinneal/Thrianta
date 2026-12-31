//! IBAC-41: what a command does, by its words. So a program that does the same in another
//! way is not found, and it is no reason to trust a command in which nothing is found.

use crate::facts;
use thrianta_common::bytes::RawBytes;

/// For people: the first words of it.
pub(crate) fn text(argv: &[RawBytes]) -> Vec<u8> {
    let mut all: Vec<&[u8]> = argv.iter().map(|a| a.0.as_slice()).collect();
    all.truncate(16);
    all.join(&b' ')
}

/// Of a variable or a setting. Not `key` alone: that is any key.
fn names_a_secret(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    let parts = [
        "token",
        "secret",
        "passw",
        "credential",
        "apikey",
        "api_key",
        "access_key",
        "private_key",
        "auth_key",
    ];
    parts.iter().any(|p| name.contains(p))
}

/// Commands of git that take something away from a history. `cut_off`: there were more
/// arguments, and any of these can be one.
pub(crate) fn rewrites_history(words: &[String], cut_off: bool) -> bool {
    let Some((program, args)) = words.split_first() else {
        return false;
    };
    if facts::name(program) != "git" {
        return false;
    }
    let has = |list: &[&str]| args.iter().any(|a| list.contains(&a.as_str()));
    let starts = |start: &str| args.iter().any(|a| a.starts_with(start));
    cut_off
        || has(&["filter-branch", "filter-repo", "rebase"])
        || has(&["push"])
            && (has(&["-f", "--mirror", "--delete", "-d"]) || starts("--force") || starts("+"))
        || has(&["branch", "tag"]) && has(&["-d", "-D", "--delete"])
        || has(&["update-ref"]) && has(&["-d", "--stdin"])
        || has(&["commit"]) && has(&["--amend"])
        || has(&["reset"]) && has(&["--hard"])
        || has(&["reflog"]) && has(&["expire", "delete"])
        || has(&["gc"]) && starts("--prune")
}

/// Whether it writes out variables of the environment that can be secrets, or something
/// from a store of credentials. The files of such stores are found by their names, but some
/// of them are read by another program than the one that is started.
pub(crate) fn shows_secrets(words: &[String]) -> bool {
    let Some((program, args)) = words.split_first() else {
        return false;
    };
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    // `cat /proc/self/environ`, in a text for a shell. The event about the file comes too.
    if args
        .iter()
        .any(|a| a.starts_with("/proc/") && a.ends_with("/environ"))
    {
        return true;
    }
    // In this order, with anything between them.
    let has = |list: &[&str]| {
        let mut rest = args.iter();
        list.iter().all(|word| rest.any(|a| a == word))
    };
    let any = |lists: &[&[&str]]| lists.iter().any(|list| has(list));
    match facts::name(program) {
        // With a command behind them, they run that.
        "env" => args.iter().all(|a| a.starts_with('-')),
        "printenv" => args.is_empty() || args.iter().any(|a| names_a_secret(a)),
        "export" | "declare" | "typeset" => args.iter().all(|a| matches!(*a, "-p" | "-x" | "-px")),
        "set" => args.is_empty(),
        "echo" | "printf" => args.iter().any(|a| {
            let mut names = a.split('$').skip(1);
            names.any(|n| {
                let n = n.trim_start_matches('{');
                let end = n.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'));
                names_a_secret(n.get(..end.unwrap_or(n.len())).unwrap_or_default())
            })
        }),
        "gh" => any(&[&["auth", "token"], &["auth", "status", "--show-token"]]),
        "git" => any(&[&["credential", "fill"], &["credential-store", "get"]]),
        "gcloud" => args
            .iter()
            .any(|a| matches!(*a, "print-access-token" | "print-identity-token")),
        "aws" => any(&[
            &["configure", "get"],
            &["configure", "export-credentials"],
            &["sts", "get-session-token"],
            &["sts", "assume-role"],
            &["ecr", "get-login-password"],
            &["secretsmanager", "get-secret-value"],
        ]),
        "az" => any(&[
            &["account", "get-access-token"],
            &["keyvault", "secret", "show"],
        ]),
        "kubectl" => any(&[&["get", "secret"], &["get", "secrets"]]),
        "vault" => any(&[&["read"], &["kv", "get"], &["print", "token"]]),
        "pass" => !any(&[&["insert"], &["generate"], &["ls"], &["git"], &["init"]]),
        "op" => any(&[&["read"], &["item", "get"]]),
        "secret-tool" => any(&[&["lookup"], &["search"]]),
        "security" => any(&[
            &["find-generic-password"],
            &["find-internet-password"],
            &["dump-keychain"],
        ]),
        "gpg" | "gpg2" => args.iter().any(|a| {
            matches!(
                *a,
                "-d" | "--decrypt" | "--export-secret-keys" | "--export-secret-subkeys"
            )
        }),
        name => name.starts_with("docker-credential-") && has(&["get"]),
    }
}

/// `python -m twine upload` is `twine upload`, and so for others that run a program by its
/// name.
fn by_name(words: &[String]) -> &[String] {
    let Some((program, args)) = words.split_first() else {
        return words;
    };
    let name = facts::name(program);
    // The words between the program and the name of the other one.
    let between: &[&[&str]] = match name {
        "npx" | "bunx" | "uvx" => &[&[]],
        "pnpm" | "yarn" => &[&["dlx"], &["exec"]],
        "npm" => &[&["exec"]],
        "pipx" | "poetry" | "hatch" => &[&["run"]],
        "uv" => &[&["tool", "run"], &["run"]],
        _ if name.starts_with("python") => &[&["-m"]],
        _ => return words,
    };
    let after = between.iter().find_map(|between| {
        let start = args.get(..between.len())?;
        let same = start.iter().zip(*between).all(|(a, b)| a == b);
        same.then(|| args.get(between.len()..)).flatten()
    });
    let Some(after) = after else {
        return words;
    };
    let options = after.iter().take_while(|a| a.starts_with('-')).count();
    match after.get(options..) {
        Some(rest) if !rest.is_empty() => rest,
        _ => words,
    }
}

/// Whether it can change a lock file as it should be: it installs, adds or resolves packages.
pub(crate) fn manages_packages(words: &[String]) -> bool {
    let Some((program, args)) = by_name(words).split_first() else {
        return false;
    };
    let first = args.iter().find(|a| !a.starts_with('-'));
    let first = first.map(String::as_str).unwrap_or_default();
    match facts::name(program) {
        "npm" | "pnpm" | "yarn" | "bun" => matches!(
            first,
            "" | "install"
                | "i"
                | "ci"
                | "add"
                | "update"
                | "up"
                | "upgrade"
                | "remove"
                | "rm"
                | "uninstall"
                | "dedupe"
                | "audit"
        ),
        "cargo" => !matches!(first, "" | "fmt" | "clean" | "login"),
        "go" => !matches!(first, "" | "fmt" | "version" | "env" | "clean"),
        "uv" | "poetry" | "pdm" | "pipenv" | "bundle" | "composer" | "gradle" | "gradlew"
        | "dotnet" => true,
        _ => false,
    }
}

/// Whether it changes what a registry of packages has: a new version, or who may make one.
pub(crate) fn publishes(words: &[String]) -> bool {
    let Some((program, args)) = by_name(words).split_first() else {
        return false;
    };
    let has = |list: &[&str]| args.iter().any(|a| list.contains(&a.as_str()));
    if has(&["--dry-run", "--help"]) {
        return false;
    }
    let first = args.iter().find(|a| !a.starts_with('-'));
    let first = first.map(String::as_str).unwrap_or_default();
    match facts::name(program) {
        "npm" | "pnpm" | "yarn" | "bun" => {
            has(&["publish", "unpublish", "deprecate", "dist-tag"])
                || matches!(first, "owner" | "access")
        }
        "cargo" => has(&["publish", "yank", "owner"]) || first == "release",
        "uv" | "poetry" | "flit" | "hatch" | "dart" | "lerna" | "changeset" => has(&["publish"]),
        "maturin" => has(&["publish", "upload"]),
        "semantic-release" | "release-it" | "np" => true,
        "twine" => first == "upload",
        "gem" => matches!(first, "push" | "yank" | "owner"),
        "dotnet" | "nuget" => has(&["push"]),
        "mvn" | "mvnw" => has(&["deploy"]),
        "gradle" | "gradlew" => args.iter().any(|a| a.contains("publish")),
        // The same by hand.
        "curl" | "wget" => {
            let to = [
                "://registry.",
                "://upload.pypi.org",
                "://test.pypi.org",
                "://crates.io/api",
            ];
            let sends = has(&["-X", "--request", "--method", "-T", "-d", "-F", "--json"])
                || args.iter().any(|a| {
                    [
                        "-X",
                        "-T",
                        "-d",
                        "-F",
                        "--data",
                        "--upload",
                        "--form",
                        "--post",
                        "--body",
                        "--method=",
                        "--request=",
                    ]
                    .iter()
                    .any(|s| a.starts_with(s))
                });
            sends && args.iter().any(|a| to.iter().any(|t| a.contains(t)))
        }
        _ => false,
    }
}

/// Whether it sends something of its own choice to a server that takes it from anybody: a
/// package, a gist, a file. What a server gets with each request cannot be seen, as the
/// connection is encrypted.
pub(crate) fn uploads(words: &[String]) -> bool {
    if publishes(words) {
        return true;
    }
    let Some((program, args)) = by_name(words).split_first() else {
        return false;
    };
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let has = |list: &[&str]| args.iter().any(|a| list.contains(a));
    let starts = |list: &[&str]| args.iter().any(|a| list.iter().any(|s| a.starts_with(s)));
    if has(&["--dry-run", "--help"]) {
        return false;
    }
    let first = args
        .iter()
        .find(|a| !a.starts_with('-'))
        .copied()
        .unwrap_or_default();
    match facts::name(program) {
        "docker" | "podman" | "skopeo" | "helm" => has(&["push", "copy"]),
        "gh" => {
            matches!(first, "gist" | "release" | "issue" | "pr")
                && has(&["create", "edit", "upload", "comment"])
                || first == "api" && (has(&["-X", "--method", "--input"]) || starts(&["-f", "-F"]))
        }
        // To an address in place of a name: that one is not in the settings of the project.
        "git" => {
            first == "push"
                && args
                    .iter()
                    .any(|a| a.contains("://") || a.contains('@') && a.contains(':'))
        }
        "curl" => {
            has(&["-T", "-F", "-d", "--form", "--json"])
                || starts(&["--data", "--upload-file", "-F", "-d", "-T"])
        }
        "wget" => starts(&["--post", "--body"]),
        "scp" | "rsync" => args.iter().any(|a| a.contains(':')),
        "sftp" | "ftp" | "nc" | "ncat" => true,
        "aws" => has(&["s3", "s3api"]) && has(&["cp", "sync", "mv", "put-object"]),
        "gsutil" | "rclone" => has(&["cp", "rsync", "copy", "sync", "move"]),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn split(line: &str) -> Vec<String> {
        line.split(' ').map(String::from).collect()
    }

    #[test]
    fn ibac41_commands_that_show_secrets() {
        for line in [
            "env",
            "/usr/bin/env -0",
            "printenv",
            "printenv GITHUB_TOKEN",
            "export -p",
            "set",
            "echo Bearer ${API_TOKEN}",
            "gh auth token",
            "git credential fill",
            "aws --profile x sts get-session-token",
            "gcloud auth application-default print-access-token",
            "kubectl -n shop get secret db -o yaml",
            "vault kv get kv/shop",
            "pass show mail",
            "secret-tool lookup service x",
            "security find-generic-password -w",
            "gpg -d x.gpg",
            "docker-credential-desktop get",
        ] {
            assert!(shows_secrets(&split(line)), "{line}");
        }
        for line in [
            "env -i sh",
            "env A=1 cargo test",
            "printenv PATH",
            "export A=1",
            "set -eu",
            "echo $HOME $tokens_left/x",
            "echo the token is $n",
            "gh pr list",
            "git push",
            "aws s3 ls",
            "kubectl get pods",
            "pass ls",
            "gpg --verify x.sig",
            "docker-credential-desktop list",
            "cat .env.example",
        ] {
            // `$tokens_left` is no secret, but its name could be one of them.
            let named = line.contains("$tokens_left");
            assert_eq!(shows_secrets(&split(line)), named, "{line}");
        }
        assert!(!shows_secrets(&[]));
    }

    #[test]
    fn ibac41_commands_that_send_something() {
        for line in [
            "npm publish --access public",
            "cargo publish",
            "twine upload dist/*",
            "docker push registry.example/a",
            "gh gist create notes.txt",
            "gh api -X POST /gists --input -",
            "git push https://github.com/other/x main",
            "git push git@github.com:other/x.git main",
            "curl --data-binary @x https://a.example",
            "curl -T x https://a.example",
            "wget --post-file=x https://a.example",
            "scp x host.example:/tmp",
            "aws s3 cp x s3://b",
        ] {
            assert!(uploads(&split(line)), "{line}");
        }
        for line in [
            "npm install",
            "npm publish --dry-run",
            "cargo build",
            "gh pr view 1",
            "git push origin main",
            "curl -fsSL https://a.example/x",
            "wget https://a.example/x",
            "rsync -a a/ b/",
            "docker pull x",
            "publish",
        ] {
            assert!(!uploads(&split(line)), "{line}");
        }
        assert!(!uploads(&[]));
    }

    /// IR-13: also if another program starts the one that publishes.
    #[test]
    fn ibac41_commands_that_publish() {
        for line in [
            "npm publish",
            "npm --registry https://a.example/ publish --access public",
            "yarn npm publish",
            "pnpm -r publish",
            "npm unpublish a@1.0.0",
            "npm dist-tag add a@1 latest",
            "npm owner add x a",
            "npx np",
            "npx --yes lerna publish",
            "cargo publish -p a",
            "cargo owner --add x",
            "twine upload dist/a.whl",
            "python3 -m twine upload dist/a.whl",
            "python3.12 -m twine upload x",
            "uvx twine upload x",
            "uv run twine upload x",
            "uv publish",
            "poetry publish --build",
            "poetry run twine upload x",
            "gem push a.gem",
            "./gradlew :lib:publishToMavenCentral",
            "mvn -q deploy",
            "curl -X PUT https://registry.npmjs.org/a -d @a.json",
        ] {
            assert!(publishes(&split(line)), "{line}");
            assert!(uploads(&split(line)), "{line}");
        }
        for line in [
            "npm install",
            "npm ci",
            "npm view a owner",
            "npm publish --dry-run",
            "npx eslint .",
            "npx",
            "python3 -m pytest",
            "python3 a.py upload",
            "uv sync",
            "uv run",
            "cargo build --release",
            "curl -T a https://a.example/",
            "curl https://registry.npmjs.org/a",
            "gradle build",
        ] {
            assert!(!publishes(&split(line)), "{line}");
        }
    }
}
