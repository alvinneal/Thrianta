//! PRX-02: what the agent asks for. Every byte here is the agent's.

use thrianta_common::grant::{HostPattern, HostRule};

/// Longest request line with all headers.
pub const MAX_HEAD: usize = 16 * 1024;
const MAX_HEADERS: usize = 100;

/// Why a request is not one. Sent back to the agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct Bad(pub &'static str);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// `CONNECT host:port`
    Tunnel(HostRule),
    /// `GET http://host/path`, and the request to send there.
    Forward(HostRule, Vec<u8>),
}

impl Request {
    /// The host, which is never a wildcard.
    pub fn target(&self) -> &HostRule {
        match self {
            Self::Tunnel(t) | Self::Forward(t, _) => t,
        }
    }
}

/// Parses the start of a connection. `None`: it is not complete yet. Otherwise
/// also how many bytes it was.
pub fn parse(bytes: &[u8]) -> Result<Option<(Request, usize)>, Bad> {
    let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut request = httparse::Request::new(&mut headers);
    let len = match request.parse(bytes) {
        Ok(httparse::Status::Complete(n)) if n <= MAX_HEAD => n,
        Ok(httparse::Status::Partial) if bytes.len() < MAX_HEAD => return Ok(None),
        Ok(_) | Err(httparse::Error::TooManyHeaders) => {
            return Err(Bad("the headers are too long"));
        }
        Err(_) => return Err(Bad("malformed request")),
    };
    let (Some(method), Some(uri), Some(version)) = (request.method, request.path, request.version)
    else {
        return Err(Bad("malformed request"));
    };
    if !uri.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(Bad("malformed address"));
    }
    if method == "CONNECT" {
        return Ok(Some((Request::Tunnel(target(uri.to_owned())?), len)));
    }
    let (target, path) = absolute(uri)?;
    let head = rewrite(method, &target, &path, version, request.headers)?;
    Ok(Some((Request::Forward(target, head), len)))
}

/// `host:port`, in the same spelling as in a grant, but without wildcards.
fn target(authority: String) -> Result<HostRule, Bad> {
    match HostRule::try_from(authority) {
        Ok(t) if !matches!(t.host, HostPattern::Suffix(_)) => Ok(t),
        _ => Err(Bad("the address must be host:port")),
    }
}

fn absolute(uri: &str) -> Result<(HostRule, String), Bad> {
    let scheme = uri.get(..7).unwrap_or_default();
    let rest = uri
        .get(7..)
        .filter(|_| scheme.eq_ignore_ascii_case("http://"))
        .ok_or(Bad(
            "this is a proxy: use CONNECT, or an address that starts with http://",
        ))?;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, path) = rest.split_at_checked(end).ok_or(Bad("malformed address"))?;
    if path.contains('#') {
        return Err(Bad("malformed address"));
    }
    // The brackets of an IPv6 address contain colons too.
    let has_port = authority
        .rsplit_once(':')
        .is_some_and(|(_, port)| !port.contains(']'));
    let authority = if has_port {
        authority.to_owned()
    } else {
        format!("{authority}:80")
    };
    let slash = if path.starts_with('/') { "" } else { "/" };
    Ok((target(authority)?, format!("{slash}{path}")))
}

/// Headers between the agent and this proxy only (RFC 9110, 7.6.1).
const OURS: [&str; 7] = [
    "connection",
    "host",
    "keep-alive",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "upgrade",
];

/// The request as the server gets it: built from what was understood, so that
/// both understand the same. One request per connection, so that each is
/// checked.
fn rewrite(
    method: &str,
    target: &HostRule,
    path: &str,
    version: u8,
    headers: &[httparse::Header<'_>],
) -> Result<Vec<u8>, Bad> {
    let count = |name: &str| {
        let same = headers.iter().filter(|h| h.name.eq_ignore_ascii_case(name));
        same.count()
    };
    let (lengths, encodings) = (count("content-length"), count("transfer-encoding"));
    if lengths > 1 || encodings > 1 || (lengths == 1 && encodings == 1) {
        return Err(Bad("the length of the body is ambiguous"));
    }
    // `Connection` names further headers that are meant for this proxy.
    let mut dropped = Vec::new();
    for h in headers {
        if h.name.eq_ignore_ascii_case("connection") {
            let value = std::str::from_utf8(h.value).map_err(|_| Bad("malformed request"))?;
            dropped.extend(value.split(',').map(|n| n.trim().to_ascii_lowercase()));
        }
    }
    if dropped
        .iter()
        .any(|n| n == "content-length" || n == "transfer-encoding")
    {
        return Err(Bad("the length of the body is ambiguous"));
    }
    let host = if target.port == 80 {
        target.host.to_string()
    } else {
        target.to_string()
    };
    let mut head = format!("{method} {path} HTTP/1.{version}\r\nHost: {host}\r\n").into_bytes();
    for h in headers {
        let name = h.name.to_ascii_lowercase();
        if OURS.contains(&name.as_str()) || dropped.contains(&name) {
            continue;
        }
        for part in [h.name.as_bytes(), b": ", h.value, b"\r\n"] {
            head.extend_from_slice(part);
        }
    }
    head.extend_from_slice(b"Connection: close\r\n\r\n");
    Ok(head)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one(text: &str) -> Result<Request, Bad> {
        let full = format!("{text}\r\n\r\nrest");
        let (r, n) = parse(full.as_bytes())?.expect("complete");
        assert_eq!(&full[n..], "rest");
        for cut in 0..n {
            assert_eq!(parse(&full.as_bytes()[..cut]), Ok(None), "{cut} of {text}");
        }
        Ok(r)
    }

    #[test]
    fn prx02_tunnels() {
        for (text, host) in [
            ("api.example.org:443", "api.example.org:443"),
            ("API.Example.ORG:443", "api.example.org:443"),
            ("1.1.1.1:443", "1.1.1.1:443"),
            ("[2606:4700::1]:443", "[2606:4700::1]:443"),
        ] {
            let r = one(&format!("CONNECT {text} HTTP/1.1\r\nHost: other.example")).unwrap();
            assert_eq!(r.target().to_string(), host);
        }
        for bad in [
            "example.org",
            "example.org:",
            "example.org:0",
            "example.org:+443",
            "example.org:65536",
            "example.org:443/",
            "user@example.org:443",
            "http://example.org:443",
            "*.example.org:443",
            "example.org.:443",
            "example..org:443",
            "127.1:443",
            "0x7f.0.0.1:443",
            "2130706433:443",
            "0177.0.0.1:443",
            "[::1%25lo]:443",
            "::1:443",
            "ex%61mple.org:443",
            "exämple.org:443",
            ":443",
        ] {
            let text = format!("CONNECT {bad} HTTP/1.1\r\n\r\n");
            assert!(parse(text.as_bytes()).is_err(), "{bad}");
        }
    }

    #[test]
    fn prx02_plain_requests_are_rebuilt() {
        let r = one(
            "GET HTTP://Example.org?q=1 HTTP/1.1\r\nHost: evil.example\r\nAccept: */*\r\n\
             Proxy-Authorization: Basic x\r\nConnection: keep-alive, X-Mine\r\nx-mine: 1\r\n\
             Upgrade: h2c\r\nContent-Length: 4",
        );
        let Ok(Request::Forward(t, head)) = r else {
            panic!("{r:?}");
        };
        assert_eq!(t.to_string(), "example.org:80");
        assert_eq!(
            String::from_utf8(head).unwrap(),
            "GET /?q=1 HTTP/1.1\r\nHost: example.org\r\nAccept: */*\r\nContent-Length: 4\r\n\
             Connection: close\r\n\r\n"
        );
        let r = one("GET http://[2606:4700::1]/a HTTP/1.0").unwrap();
        assert_eq!(r.target().to_string(), "[2606:4700::1]:80");
        let r = one("GET http://example.org:8080/a//b HTTP/1.1").unwrap();
        let Request::Forward(_, head) = r else {
            panic!()
        };
        assert!(head.starts_with(b"GET /a//b HTTP/1.1\r\nHost: example.org:8080\r\n"));
    }

    #[test]
    fn prx02_refused() {
        for bad in [
            "GET / HTTP/1.1\r\nHost: example.org",
            "GET https://example.org/ HTTP/1.1",
            "GET ftp://example.org/ HTTP/1.1",
            "GET http:///etc/passwd HTTP/1.1",
            "GET http://user:pw@example.org/ HTTP/1.1",
            "GET http://example.org/#x HTTP/1.1",
            "GET http://a.example\\@b.example/ HTTP/1.1",
            "GET http://example.org/ HTTP/2.0",
            "GET http://example.org/ x HTTP/1.1",
            "POST http://a.example/ HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2",
            "POST http://a.example/ HTTP/1.1\r\nContent-Length: 1\r\nTransfer-Encoding: chunked",
            "POST http://a.example/ HTTP/1.1\r\nContent-Length: 1\r\nConnection: Content-Length",
            "GET http://a.example/ HTTP/1.1\r\nA : b",
            "GET http://a.example/ HTTP/1.1\r\nA: b\r\n folded",
            "GET http://a.example/ HTTP/1.1\r\nA\0: b",
        ] {
            assert!(parse(format!("{bad}\r\n\r\n").as_bytes()).is_err(), "{bad}");
        }
        let long = format!("GET http://a.example/{}", "a".repeat(MAX_HEAD));
        assert!(parse(long.as_bytes()).is_err());
        let many = "A: b\r\n".repeat(MAX_HEADERS + 1);
        let many = format!("GET http://a.example/ HTTP/1.1\r\n{many}\r\n");
        assert!(parse(many.as_bytes()).is_err());
    }
}
