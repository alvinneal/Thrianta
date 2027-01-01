//! What the daemon and a proxy say to each other (DMN-17, PRX-06). There is
//! one proxy process per sandbox. Each message is one packet.

use crate::{event::Traffic, grant::HostRule, id::SandboxId, refused::Refused, request::Address};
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
    /// Whether the daemon wants to be asked about other hosts. If not, they are refused.
    pub ask_unlisted: bool,
    /// For how many seconds an answer can take.
    pub ask_s: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum FromProxy {
    /// It has the listener and serves the sandbox from now on.
    Ready {},
    Egress(Egress),
    /// PRX-03: may the agent connect to a host that is in no list? The name was not looked
    /// up, so the address is `Unknown`. IR-13: or to one of the grant, with the kind of
    /// address that was found? Answered with [`ToProxy::Answer`] of the same number, or
    /// never, which is a no.
    Ask {
        id: u64,
        target: HostRule,
        address: Address,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Egress {
    /// Answered with [`ToProxy::Recorded`] of the same number. Until then, nothing of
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

/// What the daemon sends after the [`Setup`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum ToProxy {
    /// It has written it down.
    Recorded {
        id: u64,
        /// PRX-07: what to tell the agent, if the connection was refused.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        refused: Option<Refused>,
    },
    Answer {
        id: u64,
        allowed: bool,
    },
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
        let target = HostRule::try_from("example.org:1".to_owned()).unwrap();
        let ask = FromProxy::Ask {
            id: 2,
            target,
            address: Address::Public,
        };
        for m in [FromProxy::Ready {}, FromProxy::Egress(e), ask] {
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
        assert!(decode::<ToProxy>(br#"{"type":"Recorded","id":1}"#).is_some());
        for bad in [
            &br#"{"type":"Answer","id":1}"#[..],
            br#"{"type":"Answer","id":1,"allowed":1}"#,
            br#"{"type":"Recorded","id":1,"allowed":true}"#,
            br#"{"id":1}"#,
        ] {
            assert!(decode::<ToProxy>(bad).is_none());
        }
    }
}
