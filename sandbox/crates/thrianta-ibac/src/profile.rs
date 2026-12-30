//! IBAC-23: what Thrianta's discovery knows about the agent.

use serde::{Deserialize, Deserializer, Serialize, de::Error as _};
use thrianta_common::grant::HostRule;

pub const PROFILE_VERSION: u16 = 1;
pub const MAX_PROFILE_BYTES: usize = 256 * 1024;
const MAX_LIST: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentProfile {
    #[serde(deserialize_with = "version")]
    pub v: u16,
    /// As `task.agent` in a grant.
    pub name: String,
    pub version: Option<String>,
    pub binary: Option<String>,
    /// Without them the agent does not work.
    pub model_hosts: Vec<HostRule>,
    #[serde(default)]
    pub mcp_servers: Vec<McpServer>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpServer {
    pub name: String,
    pub command: Option<String>,
    #[serde(default)]
    pub hosts: Vec<HostRule>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ProfileError {
    #[error("the agent profile is larger than {MAX_PROFILE_BYTES} bytes")]
    TooLarge,
    /// May quote the file: escape it before display (SEC-14).
    #[error("the agent profile does not parse: {0}")]
    Syntax(String),
    #[error("the agent profile has more than {MAX_LIST} hosts or servers")]
    TooMany,
}

fn version<'de, D: Deserializer<'de>>(d: D) -> Result<u16, D::Error> {
    match u16::deserialize(d)? {
        PROFILE_VERSION => Ok(PROFILE_VERSION),
        v => Err(D::Error::custom(format_args!(
            "unsupported profile version {v}"
        ))),
    }
}

impl AgentProfile {
    pub fn parse(raw: &[u8]) -> Result<Self, ProfileError> {
        if raw.len() > MAX_PROFILE_BYTES {
            return Err(ProfileError::TooLarge);
        }
        let profile: Self =
            serde_json::from_slice(raw).map_err(|e| ProfileError::Syntax(e.to_string()))?;
        let hosts = profile.mcp_servers.iter().map(|s| s.hosts.len());
        let most = hosts.chain([profile.model_hosts.len(), profile.mcp_servers.len()]);
        if most.max().unwrap_or_default() > MAX_LIST {
            return Err(ProfileError::TooMany);
        }
        Ok(profile)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ibac23_only_the_schema() {
        let good = r#"{"v":1,"name":"claude-code","version":null,"binary":null,"model_hosts":["api.anthropic.com:443"],"mcp_servers":[{"name":"x","command":"npx x"}]}"#;
        assert_eq!(
            AgentProfile::parse(good.as_bytes())
                .unwrap()
                .mcp_servers
                .len(),
            1
        );
        for (from, to) in [
            (r#""v":1"#, r#""v":2"#),
            (r#""v":1"#, r#""v":1,"token":"x""#),
            (":443", ""),
            (r#""command":"npx x""#, r#""env":{}"#),
        ] {
            let bad = AgentProfile::parse(good.replace(from, to).as_bytes());
            assert!(matches!(bad, Err(ProfileError::Syntax(_))), "{to}");
        }
        assert_eq!(
            AgentProfile::parse(&vec![b' '; MAX_PROFILE_BYTES + 1]),
            Err(ProfileError::TooLarge)
        );
        let many = format!("{:?}", vec!["a.org:443"; MAX_LIST + 1]);
        let many = good.replace(r#"["api.anthropic.com:443"]"#, &many);
        assert_eq!(
            AgentProfile::parse(many.as_bytes()),
            Err(ProfileError::TooMany)
        );
    }
}
