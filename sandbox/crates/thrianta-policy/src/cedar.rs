//! The Cedar form of a grant, and decisions by it.

use crate::{
    Address, ChangeKind, FileAction, KernelRules, PROJECT, PolicyError, Request, Ruling, Runs,
    Verdict, check, is_normal, is_temporary, is_writable, read_only_binds, within,
};
use cedar_policy::{
    Authorizer, Context, Entities, Entity, EntityId, EntityTypeName, EntityUid, PolicySet,
    RestrictedExpression, Schema, ValidationMode, Validator,
};
use std::{
    collections::{BTreeSet, HashMap, HashSet},
    fmt::Write as _,
    str::FromStr as _,
};
use thrianta_common::{
    grant::{ExecMode, HostPattern, HostRule, SandboxPath, TaskGrant, Unlisted},
    request::is_metadata,
    sensitive,
};

const SCHEMA: &str = include_str!("../policies/schema.cedarschema");
/// Strictest first (§7.2).
const SETS: [(Verdict, &str); 3] = [
    (Verdict::Deny, include_str!("../policies/deny.cedar")),
    (Verdict::Ask, include_str!("../policies/ask.cedar")),
    (Verdict::Allow, include_str!("../policies/allow.cedar")),
];

/// The policies, which are the same for every grant.
pub struct Engine {
    schema: Schema,
    sets: Vec<(Verdict, PolicySet)>,
    authorizer: Authorizer,
}

/// A grant, compiled.
#[derive(Debug, Clone)]
pub struct Policy {
    pub kernel: KernelRules,
    extra_sensitive: Vec<String>,
    read_only_binds: Vec<String>,
    above_ask: BTreeSet<String>,
    above_refusal: BTreeSet<String>,
    /// The sandbox and its task.
    entities: Entities,
}

type Attributes = HashMap<String, RestrictedExpression>;
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

/// `kind` is always written in this file; `id` can be anything.
fn uid(kind: &str, id: &str) -> Result<EntityUid> {
    let kind = EntityTypeName::from_str(kind)?;
    Ok(EntityUid::from_type_name_and_id(kind, EntityId::new(id)))
}

fn set<'a>(kind: &str, ids: impl IntoIterator<Item = &'a str>) -> Result<RestrictedExpression> {
    let ids = ids
        .into_iter()
        .map(|id| Ok(RestrictedExpression::new_entity_uid(uid(kind, id)?)));
    Ok(RestrictedExpression::new_set(
        ids.collect::<Result<Vec<_>>>()?,
    ))
}

fn attributes<const N: usize>(all: [(&str, RestrictedExpression); N]) -> Attributes {
    all.map(|(name, value)| (name.to_owned(), value)).into()
}

fn text(s: impl Into<String>) -> RestrictedExpression {
    RestrictedExpression::new_string(s.into())
}

fn flag(b: bool) -> RestrictedExpression {
    RestrictedExpression::new_bool(b)
}

fn number(n: impl TryInto<i64>) -> RestrictedExpression {
    RestrictedExpression::new_long(n.try_into().unwrap_or(i64::MAX))
}

/// Cedar has only text. Two different paths never become the same: what is not
/// UTF-8 is written as `\xNN`, and a backslash is doubled.
fn encode(path: &[u8]) -> String {
    let mut out = String::with_capacity(path.len());
    for chunk in path.utf8_chunks() {
        out.push_str(&chunk.valid().replace('\\', r"\\"));
        for b in chunk.invalid() {
            let _ = write!(out, r"\x{b:02x}");
        }
    }
    out
}

/// The places that a rule can name to match this path.
fn places(path: &str) -> impl Iterator<Item = &str> {
    let above = path.match_indices('/').filter_map(|(at, slash)| {
        let end = at.checked_add(slash.len())?;
        path.get(..end)
    });
    above.chain([path])
}

/// All names of a rule that match this host.
fn host_names(target: &HostRule) -> Vec<String> {
    let mut names = Vec::new();
    let port = target.port;
    match &target.host {
        HostPattern::Exact(name) => {
            names.push(format!("{name}:{port}"));
            let mut rest = name.as_str();
            while let Some((_, above)) = rest.split_once('.') {
                names.push(format!("*.{above}:{port}"));
                rest = above;
            }
        }
        HostPattern::Ip(_) => names.push(host_name(target)),
        // No host has such a name.
        HostPattern::Suffix(_) => {}
    }
    names
}

fn host_name(rule: &HostRule) -> String {
    match rule.host {
        // 1.1.1.1 can also be written as ::ffff:1.1.1.1.
        HostPattern::Ip(ip) => HostRule {
            host: HostPattern::Ip(ip.to_canonical()),
            port: rule.port,
        }
        .to_string(),
        _ => rule.to_string(),
    }
}

/// For `ask`, `read_only` and `deny`: with everything in it, however it was written.
fn guarded(rules: &[SandboxPath]) -> Vec<String> {
    let whole =
        |r: &SandboxPath| format!("{}/", encode(r.as_str().as_bytes()).trim_end_matches('/'));
    rules.iter().map(whole).collect()
}

/// Above "/a/b/c/" are "/a" and "/a/b". Not "/", which nobody can move.
fn above(rules: &[SandboxPath]) -> BTreeSet<String> {
    guarded(rules)
        .iter()
        .flat_map(|rule| places(rule.trim_end_matches('/')))
        .filter_map(|p| p.strip_suffix('/').filter(|p| !p.is_empty()))
        .map(String::from)
        .collect()
}

fn denied(grant: &TaskGrant) -> Vec<SandboxPath> {
    [&grant.fs.deny[..], &grant.added.deny].concat()
}

fn task(grant: &TaskGrant) -> Result<Entity> {
    let listed = |rules: &[SandboxPath]| -> Vec<String> {
        rules
            .iter()
            .map(|r| encode(r.as_str().as_bytes()))
            .collect()
    };
    let place = |names: &[String]| set("Place", names.iter().map(String::as_str));
    let host = |rules: &[HostRule]| {
        let names: Vec<_> = rules.iter().map(host_name).collect();
        set("HostName", names.iter().map(String::as_str))
    };
    let guarded = |rules: &[SandboxPath]| place(&guarded(rules));
    let exec = &grant.exec;
    let attributes = attributes([
        ("read", place(&listed(&grant.fs.read))?),
        ("write", place(&listed(&grant.fs.write))?),
        ("ask", guarded(&grant.fs.ask)?),
        ("read_only", guarded(&grant.fs.read_only)?),
        ("deny", guarded(&denied(grant))?),
        ("added_ask", guarded(&grant.added.ask)?),
        ("hosts", host(&grant.net.allow_hosts)?),
        ("private_hosts", host(&grant.net.allow_private)?),
        ("ask_unlisted", flag(grant.net.unlisted == Unlisted::Ask)),
        ("any_program", flag(exec.mode == ExecMode::Observe)),
        ("programs", place(&listed(&exec.allow))?),
        ("writable_programs", flag(exec.allow_workspace)),
        ("jit", place(&listed(&exec.jit))?),
    ]);
    let agent = uid("Agent", &grant.task.agent)?;
    Ok(Entity::new(
        uid("Task", "this")?,
        attributes,
        [agent].into(),
    )?)
}

impl Engine {
    pub fn new() -> std::result::Result<Self, PolicyError> {
        let build = || -> Result<Self> {
            let (schema, _) = Schema::from_cedarschema_str(SCHEMA)?;
            let validator = Validator::new(schema.clone());
            let mut sets = Vec::new();
            for (verdict, text) in SETS {
                let set = PolicySet::from_str(text)?;
                let report = validator.validate(&set, ValidationMode::Strict);
                if !report.validation_passed_without_warnings() {
                    return Err(report.to_string().into());
                }
                sets.push((verdict, set));
            }
            Ok(Self {
                schema,
                sets,
                authorizer: Authorizer::new(),
            })
        };
        build().map_err(|e| PolicyError::Fixed(e.to_string()))
    }

    /// Fails if the kernel would allow something that Cedar does not, or the
    /// other way round (POL-05).
    pub fn compile(&self, grant: &TaskGrant) -> std::result::Result<Policy, PolicyError> {
        let entities = || -> Result<Entities> {
            let task = task(grant)?;
            let of = attributes([("task", RestrictedExpression::new_entity_uid(task.uid()))]);
            let sandbox = Entity::new(uid("Sandbox", "this")?, of, [task.uid()].into())?;
            Ok(Entities::from_entities(
                [task, sandbox],
                Some(&self.schema),
            )?)
        };
        let fs = &grant.fs;
        let policy = Policy {
            kernel: KernelRules::of(grant)?,
            extra_sensitive: grant.commit.extra_sensitive.clone(),
            read_only_binds: read_only_binds(fs),
            above_ask: above(&[&fs.ask[..], &grant.added.ask].concat()),
            above_refusal: above(&[&fs.read_only[..], &denied(grant)].concat()),
            entities: entities().map_err(|e| PolicyError::Grant(e.to_string()))?,
        };
        check::agree(self, &policy, grant)?;
        Ok(policy)
    }

    /// What Cedar says. Any error is a refusal.
    #[must_use]
    pub fn decide(&self, policy: &Policy, request: &Request<'_>) -> Ruling {
        self.judge(self.locate(policy, request).as_ref(), request)
    }

    /// What the request is about.
    pub(crate) fn locate(&self, policy: &Policy, request: &Request<'_>) -> Option<Located> {
        let resource = resource(policy, request).ok()?;
        let entities = policy.entities.clone();
        Some(Located {
            resource: resource.uid(),
            entities: entities.add_entities([resource], Some(&self.schema)).ok()?,
        })
    }

    /// Everything that is asked about a file, or a socket, is about the same,
    /// but for moving a directory.
    pub(crate) fn judge(&self, about: Option<&Located>, request: &Request<'_>) -> Ruling {
        let refused = |rule: &str| Ruling {
            verdict: Verdict::Deny,
            rule: rule.to_owned(),
        };
        match about.map(|a| self.ask_cedar(a, request)) {
            Some(Ok(Some(ruling))) => ruling,
            Some(Ok(None)) => refused("nothing allows it"),
            Some(Err(_)) | None => refused("error"),
        }
    }

    /// `None` if no rule matches.
    fn ask_cedar(&self, about: &Located, request: &Request<'_>) -> Result<Option<Ruling>> {
        let (action, context) = action(request);
        let context = context.iter().map(|(n, v)| ((*n).to_owned(), flag(*v)));
        let request = cedar_policy::Request::new(
            uid("Sandbox", "this")?,
            uid("Action", action)?,
            about.resource.clone(),
            Context::from_pairs(context)?,
            Some(&self.schema),
        )?;
        for (verdict, set) in &self.sets {
            let answer = self
                .authorizer
                .is_authorized(&request, set, &about.entities);
            // Cedar goes on without a policy that fails. We do not.
            if let Some(e) = answer.diagnostics().errors().next() {
                return Err(e.to_string().into());
            }
            if answer.decision() == cedar_policy::Decision::Allow {
                let names = answer.diagnostics().reason();
                let names = names.filter_map(|id| set.policy(id)?.annotation("id"));
                return Ok(Some(Ruling {
                    verdict: *verdict,
                    rule: names.min().unwrap_or("?").to_owned(),
                }));
            }
        }
        Ok(None)
    }
}

pub(crate) struct Located {
    resource: EntityUid,
    entities: Entities,
}

fn action(request: &Request<'_>) -> (&'static str, Vec<(&'static str, bool)>) {
    match *request {
        Request::File {
            action,
            directory,
            setid,
            ..
        } => (
            match action {
                FileAction::Read => "file_read",
                FileAction::Write => "file_write",
                FileAction::Create => "file_create",
                FileAction::Delete => "file_delete",
                FileAction::Rename => "file_rename",
                FileAction::Chmod => "file_chmod",
            },
            vec![("directory", directory), ("setid", setid)],
        ),
        Request::Exec { .. } => ("exec", Vec::new()),
        Request::MakeCode { .. } => ("make_code", Vec::new()),
        Request::Connect { .. } | Request::Socket { .. } => {
            ("net_connect", vec![("through_proxy", false)])
        }
        Request::Proxy { .. } => ("net_connect", vec![("through_proxy", true)]),
        Request::Commit { .. } => ("commit_change", Vec::new()),
    }
}

fn resource(policy: &Policy, request: &Request<'_>) -> Result<Entity> {
    match *request {
        Request::Socket {
            path: path @ [0, ..],
        } => {
            let name = encode(path);
            let attributes = attributes([("name", text(name.as_str()))]);
            let id = uid("AbstractSocket", &name)?;
            Ok(Entity::new(id, attributes, HashSet::new())?)
        }
        Request::File {
            path,
            action: FileAction::Rename,
            directory: true,
            ..
        } => file(policy, path, Extent::Content),
        Request::File { path, .. } | Request::Socket { path } => file(policy, path, Extent::Itself),
        Request::Exec { path } | Request::MakeCode { path } => {
            let writable = is_writable(path, &policy.read_only_binds);
            let more = [("writable", flag(writable))];
            at("Binary", path, Extent::Itself, more)
        }
        Request::Connect { ip, port } => {
            let target = HostRule {
                host: HostPattern::Ip(ip),
                port,
            };
            // Only the proxy asks which of the others are public, because a
            // process of the sandbox may connect to none of them.
            let own = ip.to_canonical().is_loopback();
            host(&target, if own { "loopback" } else { "private" })
        }
        Request::Proxy { target, address } => {
            let class = match (address, &target.host) {
                (_, h) if is_metadata(h) => "metadata",
                (Address::Public, _) => "public",
                (Address::Unknown, HostPattern::Exact(_)) => "unknown",
                // Whoever names an address has nothing to look up, and has to list it.
                (Address::Private | Address::Unknown, _) => "private",
            };
            host(target, class)
        }
        Request::Commit {
            path,
            kind,
            size,
            mode,
            runs,
        } => {
            let sensitive = class(policy, path, kind == ChangeKind::Directory, runs).is_some();
            let kind = match kind {
                ChangeKind::File => "file",
                ChangeKind::Directory => "directory",
                ChangeKind::Symlink => "symlink",
                ChangeKind::Deleted => "deleted",
            };
            let more = [
                ("kind", text(kind)),
                ("size", number(size)),
                ("mode", number(mode)),
                ("sensitive", flag(sensitive)),
            ];
            at("Change", path, Extent::Itself, more)
        }
    }
}

fn file(policy: &Policy, path: &[u8], extent: Extent) -> Result<Entity> {
    let in_workspace = within(path, PROJECT);
    let name = encode(path);
    let mut more = attributes([
        ("in_workspace", flag(in_workspace)),
        ("temporary", flag(is_temporary(path))),
        ("above_ask", flag(policy.above_ask.contains(&name))),
        ("above_refusal", flag(policy.above_refusal.contains(&name))),
    ]);
    if let Some(class) = class(policy, path, true, Runs::ByPath) {
        more.insert("sensitive_class".into(), text(class));
    }
    at("File", path, extent, more)
}

/// CMT-06
fn class<'a>(policy: &'a Policy, path: &[u8], directory: bool, runs: Runs) -> Option<&'a str> {
    let below = path.strip_prefix(PROJECT.as_bytes())?.strip_prefix(b"/")?;
    sensitive::kind(below, directory, &policy.extra_sensitive, runs)
}

/// What a request is about.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Extent {
    /// What has the name.
    Itself,
    /// All that is in it.
    Content,
}

/// Something at a path, with the places that it is in.
fn at<S: Into<String>>(
    kind: &str,
    path: &[u8],
    extent: Extent,
    more: impl IntoIterator<Item = (S, RestrictedExpression)>,
) -> Result<Entity> {
    if !is_normal(path) {
        return Err("not a normal path".into());
    }
    let path = encode(path);
    // Also "/a/b/" for "/a/b", as a rule for a directory covers that itself.
    let whole = format!("{}/", path.trim_end_matches('/'));
    let parents = places(&path).chain([whole.as_str()]);
    // "/a/b" is no place that what is in it is in.
    let parents = parents.filter(|p| extent == Extent::Itself || p.ends_with('/'));
    let parents = parents.map(|p| uid("Place", p)).collect::<Result<_>>()?;
    let mut attributes = attributes([("path", text(path.as_str()))]);
    attributes.extend(more.into_iter().map(|(name, value)| (name.into(), value)));
    Ok(Entity::new(uid(kind, &path)?, attributes, parents)?)
}

fn host(target: &HostRule, class: &str) -> Result<Entity> {
    let attributes = attributes([
        ("name", text(target.host.to_string())),
        ("port", number(target.port)),
        ("ip_class", text(class)),
    ]);
    let parents = host_names(target);
    let parents = parents.iter().map(|n| uid("HostName", n));
    let id = uid("Host", &target.to_string())?;
    Ok(Entity::new(
        id,
        attributes,
        parents.collect::<Result<_>>()?,
    )?)
}
