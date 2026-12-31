//! What rules know about the task besides the grant.

use crate::{
    classify::Because,
    facts::Facts,
    intent::{Forbid, Intent, TaskClass},
    profile::AgentProfile,
    synth::Proposal,
};
use serde::{Deserialize, Deserializer, Serialize, de::Error as _};
use std::collections::{BTreeMap, BTreeSet};
use thrianta_common::grant::{HostRule, SandboxPath, TaskGrant};

/// In force together with a grant, and recorded with it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Task {
    pub class: TaskClass,
    pub forbid: BTreeSet<Forbid>,
    /// Of the grant.
    pub hosts: Vec<HostRule>,
    /// What is sent there is the work itself.
    pub model_hosts: Vec<HostRule>,
    /// What a grant made for this task would let change. The grant in force can be a
    /// wider one that the user wrote.
    pub expected: Vec<SandboxPath>,
    /// The user has named the kind of task, or what may change. Then nothing is a guess,
    /// and more than that is asked about.
    #[serde(default)]
    pub declared: bool,
    /// How many files the project had. `None`: too many to count.
    pub files: Option<u64>,
    pub reported: Reported,
}

impl Task {
    #[must_use]
    pub fn new(
        intent: &Intent,
        proposal: &Proposal,
        grant: &TaskGrant,
        default: &TaskGrant,
        facts: &Facts,
        profile: Option<&AgentProfile>,
        reported: Reported,
    ) -> Self {
        // The shipped grants name nothing else.
        let model_hosts = profile.map_or(&default.net.allow_hosts, |p| &p.model_hosts);
        Self {
            class: proposal.class,
            forbid: intent.hints.forbid.clone(),
            hosts: grant.net.allow_hosts.clone(),
            model_hosts: model_hosts.clone(),
            expected: proposal.expected.clone(),
            declared: proposal.because == Because::Named || !intent.hints.paths.is_empty(),
            files: facts.files.known().copied(),
            reported,
        }
    }
}

/// Only packages with something to say about them are in it. It is part of the record
/// of a [`Context`](crate::run::Context), which has to fit in a line of the log.
pub const MAX_REPORT_BYTES: usize = 64 * 1024;

fn version<'de, D: Deserializer<'de>>(d: D) -> Result<u16, D::Error> {
    match u16::deserialize(d)? {
        1 => Ok(1),
        v => Err(D::Error::custom(format_args!("unsupported version {v}"))),
    }
}

/// IBAC-24: what is known about packages from elsewhere, for example OSV. Optional.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reported {
    #[serde(deserialize_with = "version")]
    v: u16,
    /// Package, version, and the name of what is known about it.
    packages: BTreeMap<String, BTreeMap<String, String>>,
}

impl Default for Reported {
    fn default() -> Self {
        Self {
            v: 1,
            packages: BTreeMap::new(),
        }
    }
}

impl Reported {
    pub fn parse(raw: &[u8]) -> Result<Self, String> {
        if raw.len() > MAX_REPORT_BYTES {
            return Err(format!("it is larger than {MAX_REPORT_BYTES} bytes"));
        }
        serde_json::from_slice(raw).map_err(|e| e.to_string())
    }

    /// `wanted` can have signs before the version, as in "^1.2.3".
    pub(super) fn about(&self, name: &str, wanted: &str) -> Option<&str> {
        let version = wanted.trim_start_matches(|c: char| !c.is_ascii_digit());
        self.packages.get(name)?.get(version).map(String::as_str)
    }
}
