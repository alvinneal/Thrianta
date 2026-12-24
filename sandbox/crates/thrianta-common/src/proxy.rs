//! What the daemon and a proxy say to each other (DMN-17, PRX-06). There is
//! one proxy process per sandbox. Each message is one packet.

use crate::{event::Traffic, grant::HostRule, id::SandboxId};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::net::IpAddr;

/// systemd listens here, and starts a proxy for every connection. For root
/// only.
pub const SOCKET: &str = "/run/thrianta-proxy.sock";
/// Longest message of a proxy.
pub const MAX_REPORT: usize = 4096;
/// Longest message of the daemon. The rules are part of a grant, and that has a
/// limit too.
pub const MAX_SETUP: usize = 2 * crate::grant::MAX_GRANT_BYTES;

/// The first message, together with the listener.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Setup {
    pub sandbox_id: SandboxId,
    pub allow_hosts: Vec<HostRule>,
    pub allow_private: Vec<HostRule>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum FromProxy {
    /// It has the listener and serves the sandbox from now on.
    Ready {},
    Egress(Egress),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Egress {
    /// Answered with [`Recorded`] of the same number. Until then, nothing of
    /// the sandbox leaves the proxy.
    pub id: u64,
    /// `None` if the request was no request.
    pub target: Option<HostRule>,
    pub ip: Option<IpAddr>,
    pub allowed: bool,
    /// The entry of the grant that decided.
    pub rule: String,
    /// Set in the last message about a connection, which is not answered.
    pub ended: Option<Traffic>,
}

/// The daemon has written it down.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Recorded {
    pub id: u64,
}

/// `None` if it is anything else than this message.
pub fn decode<T: DeserializeOwned>(packet: &[u8]) -> Option<T> {
    serde_json::from_slice(packet).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dmn17_messages() {
        let e = Egress {
            id: 1,
            target: Some(HostRule::try_from("[::1]:443".to_owned()).unwrap()),
            ip: Some("::1".parse().unwrap()),
            allowed: true,
            rule: "x".into(),
            ended: Some(Traffic {
                bytes_up: 1,
                bytes_down: 2,
                duration_ms: 3,
            }),
        };
        for m in [FromProxy::Ready {}, FromProxy::Egress(e)] {
            let packet = serde_json::to_vec(&m).unwrap();
            assert_eq!(decode::<FromProxy>(&packet).unwrap(), m);
        }
        for bad in [
            &br#"{"type":"Ready","x":1}"#[..],
            br#"{"type":"Egress","id":1}"#,
            br#"{"type":"Recorded","id":1}"#,
            b"",
            b"\xff",
        ] {
            assert!(decode::<FromProxy>(bad).is_none());
        }
    }
}
