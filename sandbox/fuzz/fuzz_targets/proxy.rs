#![no_main]
//! PRX-02: whatever the agent sends, the server gets exactly one request, for
//! the host that was checked, and nothing is hidden in it.
use libfuzzer_sys::fuzz_target;
use thrianta_common::grant::{HostPattern, HostRule};
use thrianta_proxy::request::{MAX_HEAD, Request, parse};

fuzz_target!(|data: &[u8]| {
    let Some((first, rest)) = data.split_first() else {
        return;
    };
    // Most of the interesting part comes after these.
    let start: &[u8] = [&b"CONNECT "[..], b"GET http://", b"POST http://a.example/ HTTP/1.1\r\n", b""]
        [usize::from(first % 4)];
    let bytes = [start, rest].concat();
    let Ok(Some((request, len))) = parse(&bytes) else {
        return;
    };
    assert!(len <= bytes.len() && len <= MAX_HEAD);
    // However it is cut, it is not taken for complete before it is.
    let cut = usize::from(*first).min(len - 1);
    assert_eq!(parse(&bytes[..cut]), Ok(None));
    let target = request.target();
    assert!(!matches!(target.host, HostPattern::Suffix(_)) && target.port != 0);
    assert_eq!(&HostRule::try_from(target.to_string()).unwrap(), target);
    let Request::Forward(target, head) = &request else {
        return;
    };

    let mut headers = [httparse::EMPTY_HEADER; 110];
    let mut sent = httparse::Request::new(&mut headers);
    let complete = sent.parse(head).unwrap();
    assert_eq!(complete, httparse::Status::Complete(head.len()));
    assert!(sent.path.unwrap().starts_with('/'));
    let values = |name: &str| -> Vec<&[u8]> {
        let same = sent.headers.iter().filter(|h| h.name.eq_ignore_ascii_case(name));
        same.map(|h| h.value).collect()
    };
    let host = values("host");
    assert_eq!(host.len(), 1);
    let host = std::str::from_utf8(host[0]).unwrap();
    let with_port = if target.port == 80 { format!("{host}:80") } else { host.to_owned() };
    assert_eq!(&HostRule::try_from(with_port).unwrap(), target);
    assert_eq!(values("connection"), [b"close"]);
    assert!(values("proxy-authorization").is_empty() && values("upgrade").is_empty());
    assert!(values("content-length").len() + values("transfer-encoding").len() <= 1);
});
