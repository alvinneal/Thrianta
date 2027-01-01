//! One request to a model server, over HTTP/1.1. The server is trusted no more than the
//! model: every answer has a limit, and there is one deadline for everything.

use crate::config::{Endpoint, Place};
use std::{
    io::{self, BufRead, BufReader, Read, Write},
    net::TcpStream,
    os::unix::net::UnixStream,
    time::{Duration, Instant},
};
use thrianta_ibac::judge::{
    JudgeError,
    client::{Patient, Until, connect},
};

const MAX_HEAD: usize = 16 * 1024;
const MAX_HEADERS: usize = 64;
/// A model that thinks first may say so at length.
const MAX_BODY: usize = 256 * 1024;

enum Stream {
    Tcp(TcpStream),
    Unix(UnixStream),
}

impl Patient for Stream {
    fn wait(&self, at_most: Duration) -> io::Result<()> {
        match self {
            Self::Tcp(s) => {
                s.set_read_timeout(Some(at_most))?;
                s.set_write_timeout(Some(at_most))
            }
            Self::Unix(s) => s.wait(at_most),
        }
    }
}

impl Read for &Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Stream::Tcp(s) => (&mut &*s).read(buf),
            Stream::Unix(s) => (&mut &*s).read(buf),
        }
    }
}

impl Write for &Stream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Stream::Tcp(s) => (&mut &*s).write(buf),
            Stream::Unix(s) => (&mut &*s).write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn left(end: Instant) -> io::Result<Duration> {
    let left = end.saturating_duration_since(Instant::now());
    if left < Duration::from_micros(1) {
        return Err(io::ErrorKind::TimedOut.into());
    }
    Ok(left)
}

fn open(place: &Place, end: Instant) -> io::Result<Stream> {
    match place {
        Place::Unix(path) => Ok(Stream::Unix(connect(path, left(end)?)?)),
        Place::Tcp(all) => {
            let mut last = io::ErrorKind::AddrNotAvailable.into();
            for address in all {
                match TcpStream::connect_timeout(address, left(end)?) {
                    Ok(stream) => {
                        stream.set_nodelay(true)?;
                        return Ok(Stream::Tcp(stream));
                    }
                    Err(e) => last = e,
                }
            }
            Err(last)
        }
    }
}

fn failed(e: &io::Error) -> JudgeError {
    match e.kind() {
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => JudgeError::Timeout,
        io::ErrorKind::FileTooLarge => JudgeError::TooLong,
        _ => JudgeError::Unavailable,
    }
}

/// The body of a good answer. A redirect is not followed: it is no good answer.
pub fn post(endpoint: &Endpoint, body: &[u8], end: Instant) -> Result<Vec<u8>, JudgeError> {
    exchange(endpoint, body, end).map_err(|e| failed(&e))
}

fn exchange(endpoint: &Endpoint, body: &[u8], end: Instant) -> io::Result<Vec<u8>> {
    let stream = open(&endpoint.place, end)?;
    let host = match &endpoint.place {
        Place::Tcp(all) => all.first().map(ToString::to_string).unwrap_or_default(),
        Place::Unix(_) => "localhost".into(),
    };
    let head = format!(
        "POST {}/chat/completions HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\n\
         Accept: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        endpoint.base,
        body.len()
    );
    let mut stream = Until::new(&stream, end);
    stream.write_all(head.as_bytes())?;
    stream.write_all(body)?;
    read_answer(&mut BufReader::new(stream))
}

fn bad(what: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what)
}

fn too_long() -> io::Error {
    io::ErrorKind::FileTooLarge.into()
}

enum Length {
    Known(usize),
    Chunks,
    /// To the end of the connection.
    Rest,
}

fn read_answer(from: &mut impl BufRead) -> io::Result<Vec<u8>> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        if line(from, &mut head, MAX_HEAD)? == 0 {
            return Err(bad("it ends in the headers"));
        }
    }
    let mut body = Vec::new();
    match length(&head)? {
        Length::Known(n) => {
            if n > MAX_BODY {
                return Err(too_long());
            }
            take(from, n, &mut body)?;
        }
        Length::Chunks => chunks(from, &mut body)?,
        Length::Rest => {
            let most = u64::try_from(MAX_BODY).unwrap_or(u64::MAX);
            from.take(most.saturating_add(1)).read_to_end(&mut body)?;
            if body.len() > MAX_BODY {
                return Err(too_long());
            }
        }
    }
    Ok(body)
}

/// Adds a line to `to`, which gets no longer than `max`.
fn line(from: &mut impl BufRead, to: &mut Vec<u8>, max: usize) -> io::Result<usize> {
    let room = max.checked_sub(to.len()).ok_or_else(too_long)?;
    let room = u64::try_from(room).unwrap_or(u64::MAX);
    let n = from.take(room).read_until(b'\n', to)?;
    if to.len() >= max {
        return Err(too_long());
    }
    Ok(n)
}

fn length(head: &[u8]) -> io::Result<Length> {
    let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut answer = httparse::Response::new(&mut headers);
    let parsed = answer.parse(head).map_err(|_| bad("malformed headers"))?;
    if parsed.is_partial() || answer.code != Some(200) {
        return Err(bad("the server refused"));
    }
    let mut length = Length::Rest;
    for header in answer.headers {
        let value = std::str::from_utf8(header.value).unwrap_or_default().trim();
        if header.name.eq_ignore_ascii_case("transfer-encoding") {
            if !value.eq_ignore_ascii_case("chunked") {
                return Err(bad("unknown encoding"));
            }
            return Ok(Length::Chunks);
        }
        if header.name.eq_ignore_ascii_case("content-length") {
            length = Length::Known(value.parse().map_err(|_| bad("malformed length"))?);
        }
    }
    Ok(length)
}

fn take(from: &mut impl BufRead, n: usize, to: &mut Vec<u8>) -> io::Result<()> {
    let n = u64::try_from(n).unwrap_or(u64::MAX);
    let got = from.take(n).read_to_end(to)?;
    if u64::try_from(got) != Ok(n) {
        return Err(bad("it ends in the middle"));
    }
    Ok(())
}

fn chunks(from: &mut impl BufRead, body: &mut Vec<u8>) -> io::Result<()> {
    loop {
        let mut size = Vec::new();
        line(from, &mut size, 256)?;
        let Ok(httparse::Status::Complete((_, size))) = httparse::parse_chunk_size(&size) else {
            return Err(bad("malformed chunk"));
        };
        let size = usize::try_from(size).map_err(|_| too_long())?;
        if size > MAX_BODY.saturating_sub(body.len()) {
            return Err(too_long());
        }
        if size == 0 {
            // What may follow is of no interest, as the connection ends here.
            return Ok(());
        }
        take(from, size, body)?;
        let mut end = Vec::new();
        take(from, 2, &mut end)?;
        if end != b"\r\n" {
            return Err(bad("malformed chunk"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(raw: &str) -> Result<String, JudgeError> {
        let body = read_answer(&mut raw.as_bytes()).map_err(|e| failed(&e))?;
        Ok(String::from_utf8(body).unwrap())
    }

    #[test]
    fn ibac60_answers_of_servers() {
        let ok = "HTTP/1.1 200 OK\r\n";
        for (rest, body) in [
            ("Content-Length: 2\r\n\r\n{}", "{}"),
            ("content-length: 2\r\n\r\n{}more", "{}"),
            ("\r\nto the end", "to the end"),
            (
                "Transfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n",
                "{}",
            ),
            (
                "Transfer-Encoding: Chunked\r\n\r\n1;a=b\r\n{\r\n1\r\n}\r\n0\r\nX: y\r\n\r\n",
                "{}",
            ),
        ] {
            assert_eq!(read(&format!("{ok}{rest}")).unwrap(), body, "{rest}");
        }
        let long = "x".repeat(MAX_BODY + 1);
        for (raw, error) in [
            (String::new(), JudgeError::Unavailable),
            ("\r\n\r\n".into(), JudgeError::Unavailable),
            (ok.into(), JudgeError::Unavailable),
            (
                format!("{ok}Content-Length: 3\r\n\r\n{{}}"),
                JudgeError::Unavailable,
            ),
            (
                format!("{ok}Content-Length: -3\r\n\r\n{{}}"),
                JudgeError::Unavailable,
            ),
            (
                format!("{ok}Content-Length: 999999999999\r\n\r\n"),
                JudgeError::TooLong,
            ),
            (format!("{ok}\r\n{long}"), JudgeError::TooLong),
            (format!("{ok}X: {long}\r\n\r\n"), JudgeError::TooLong),
            (
                format!("{ok}Transfer-Encoding: gzip\r\n\r\n"),
                JudgeError::Unavailable,
            ),
            (
                format!("{ok}Transfer-Encoding: chunked\r\n\r\nffffffffff\r\n"),
                JudgeError::TooLong,
            ),
            (
                format!("{ok}Transfer-Encoding: chunked\r\n\r\n2\r\n{{}}xx0\r\n"),
                JudgeError::Unavailable,
            ),
            (
                format!("{ok}Transfer-Encoding: chunked\r\n\r\n2\r\n{{}}\r\n"),
                JudgeError::Unavailable,
            ),
            (
                "HTTP/1.1 302 Found\r\nLocation: http://a/\r\n\r\n".into(),
                JudgeError::Unavailable,
            ),
            (
                "HTTP/1.1 500 No\r\nContent-Length: 2\r\n\r\n{}".into(),
                JudgeError::Unavailable,
            ),
        ] {
            assert_eq!(read(&raw), Err(error), "{:.80}", raw);
        }
    }
}
