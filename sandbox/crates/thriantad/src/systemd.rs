//! DMN-09: one transient scope per sandbox, made by systemd at our request. So systemd
//! knows the cgroup and its limits, and never takes them for something left behind.
//!
//! One method call over the system bus. A D-Bus library would be more code running as root
//! than these few messages.

use std::{
    io::{self, Read, Write},
    os::unix::net::UnixStream,
    path::Path,
    time::Duration,
};

const BUS: &str = "/run/dbus/system_bus_socket";
const TIMEOUT: Duration = Duration::from_secs(3);
/// Our answers are far shorter.
const MAX_ANSWER: usize = 64 << 10;
/// Messages to others, such as "you have a name now", before the answer.
const MAX_OTHERS: usize = 16;

/// Whether systemd manages the cgroups of this machine, as `sd_booted(3)` finds out.
pub fn runs() -> bool {
    Path::new("/run/systemd/system").is_dir()
}

pub enum Value<'a> {
    Text(&'a str),
    Yes,
    Number(u64),
    /// Only for `PIDs`.
    Pid(u32),
}

/// Asks for `name`, with the process in it that the properties name. When this returns,
/// systemd has accepted the job, and not finished it.
pub fn start_scope(name: &str, properties: &[(&str, Value<'_>)]) -> io::Result<()> {
    let mut bus = UnixStream::connect(BUS)?;
    bus.set_read_timeout(Some(TIMEOUT))?;
    bus.set_write_timeout(Some(TIMEOUT))?;
    log_in(&mut bus)?;
    let hello = Call {
        to: "org.freedesktop.DBus",
        path: "/org/freedesktop/DBus",
        interface: "org.freedesktop.DBus",
        method: "Hello",
        signature: "",
        body: &[],
    };
    call(&mut bus, 1, &hello)?;
    let start = Call {
        to: "org.freedesktop.systemd1",
        path: "/org/freedesktop/systemd1",
        interface: "org.freedesktop.systemd1.Manager",
        method: "StartTransientUnit",
        signature: "ssa(sv)a(sa(sv))",
        body: &unit(name, properties)?,
    };
    call(&mut bus, 2, &start)
}

/// As uid 0, which the kernel tells the bus about this connection. "30" is "0" in hex.
fn log_in(bus: &mut (impl Read + Write)) -> io::Result<()> {
    bus.write_all(b"\0AUTH EXTERNAL 30\r\n")?;
    let mut line = Vec::new();
    while !line.ends_with(b"\r\n") {
        if line.len() > 512 {
            return Err(unexpected());
        }
        let mut byte = [0u8; 1];
        bus.read_exact(&mut byte)?;
        line.extend_from_slice(&byte);
    }
    if !line.starts_with(b"OK ") {
        return Err(io::Error::other("the system bus does not accept us"));
    }
    bus.write_all(b"BEGIN\r\n")
}

struct Call<'a> {
    to: &'a str,
    path: &'a str,
    interface: &'a str,
    method: &'a str,
    signature: &'a str,
    body: &'a [u8],
}

fn call(bus: &mut (impl Read + Write), serial: u32, c: &Call<'_>) -> io::Result<()> {
    bus.write_all(&c.message(serial)?)?;
    for _ in 0..MAX_OTHERS {
        match answer(bus, serial)? {
            Answer::Done => return Ok(()),
            Answer::Refused(why) => {
                return Err(io::Error::other(format!("{} refused: {why}", c.method)));
            }
            Answer::Other => {}
        }
    }
    Err(unexpected())
}

fn unexpected() -> io::Error {
    io::Error::other("unexpected answer from the system bus")
}

/// The D-Bus wire format, little-endian. Positions count from the start of the message,
/// or of the body, which itself starts at a multiple of 8.
#[derive(Default)]
struct Out(Vec<u8>);

impl Out {
    fn align(&mut self, to: usize) {
        self.0.resize(self.0.len().next_multiple_of(to), 0);
    }
    fn u32(&mut self, n: u32) {
        self.align(4);
        self.0.extend_from_slice(&n.to_le_bytes());
    }
    fn text(&mut self, s: &str) -> io::Result<()> {
        self.u32(length(s.len())?);
        self.0.extend_from_slice(s.as_bytes());
        self.0.push(0);
        Ok(())
    }
    fn signature(&mut self, s: &str) -> io::Result<()> {
        self.0
            .push(u8::try_from(s.len()).map_err(|_| unexpected())?);
        self.0.extend_from_slice(s.as_bytes());
        self.0.push(0);
        Ok(())
    }
    /// An array of structs. Its length does not count the padding before the first.
    fn structs(&mut self, fill: impl FnOnce(&mut Self) -> io::Result<()>) -> io::Result<()> {
        self.u32(0);
        let at = self.0.len();
        self.align(8);
        let start = self.0.len();
        fill(self)?;
        let n = length(self.0.len().saturating_sub(start))?;
        let place = at
            .checked_sub(4)
            .and_then(|from| self.0.get_mut(from..at))
            .ok_or_else(unexpected)?;
        place.copy_from_slice(&n.to_le_bytes());
        Ok(())
    }
}

fn length(n: usize) -> io::Result<u32> {
    u32::try_from(n).map_err(|_| unexpected())
}

impl Call<'_> {
    fn message(&self, serial: u32) -> io::Result<Vec<u8>> {
        // Little-endian, a call, no flags, version 1.
        let mut out = Out(vec![b'l', 1, 0, 1]);
        out.u32(length(self.body.len())?);
        out.u32(serial);
        out.structs(|out| {
            for (field, kind, value) in [
                (1, "o", self.path),
                (2, "s", self.interface),
                (3, "s", self.method),
                (6, "s", self.to),
            ] {
                out.align(8);
                out.0.push(field);
                out.signature(kind)?;
                out.text(value)?;
            }
            if !self.signature.is_empty() {
                out.align(8);
                out.0.push(8);
                out.signature("g")?;
                out.signature(self.signature)?;
            }
            Ok(())
        })?;
        out.align(8);
        out.0.extend_from_slice(self.body);
        Ok(out.0)
    }
}

/// The arguments of `StartTransientUnit`: name, mode, properties, and no other units.
fn unit(name: &str, properties: &[(&str, Value<'_>)]) -> io::Result<Vec<u8>> {
    let mut out = Out::default();
    out.text(name)?;
    out.text("fail")?;
    out.structs(|out| {
        for (key, value) in properties {
            out.align(8);
            out.text(key)?;
            match value {
                Value::Text(s) => {
                    out.signature("s")?;
                    out.text(s)?;
                }
                Value::Yes => {
                    out.signature("b")?;
                    out.u32(1);
                }
                Value::Number(n) => {
                    out.signature("t")?;
                    out.align(8);
                    out.0.extend_from_slice(&n.to_le_bytes());
                }
                Value::Pid(pid) => {
                    out.signature("au")?;
                    out.u32(4); // bytes
                    out.u32(*pid);
                }
            }
        }
        Ok(())
    })?;
    out.structs(|_| Ok(()))?;
    Ok(out.0)
}

#[derive(Debug, PartialEq, Eq)]
enum Answer {
    Done,
    Refused(String),
    /// Not to our call.
    Other,
}

/// Reads one message.
fn answer(bus: &mut impl Read, serial: u32) -> io::Result<Answer> {
    let mut head = [0u8; 16];
    bus.read_exact(&mut head)?;
    let [order, kind, _, version, rest @ ..] = head;
    let ([body, _, fields], []) = rest.as_chunks::<4>() else {
        return Err(unexpected());
    };
    let size = |n: &[u8; 4]| {
        usize::try_from(u32::from_le_bytes(*n))
            .ok()
            .filter(|n| *n <= MAX_ANSWER)
    };
    let (Some(body), Some(fields)) = (size(body), size(fields)) else {
        return Err(unexpected());
    };
    if order != b'l' || version != 1 {
        return Err(unexpected());
    }
    // The fields start at 16, so here positions keep their alignment.
    let mut header = vec![0u8; fields.next_multiple_of(8)];
    bus.read_exact(&mut header)?;
    header.truncate(fields);
    let mut rest = vec![0u8; body];
    bus.read_exact(&mut rest)?;

    let (mut to, mut error) = (None, String::new());
    let mut fields = In {
        bytes: &header,
        at: 0,
    };
    while fields.at < fields.bytes.len() {
        fields.align(8);
        let field = fields.byte()?;
        match (field, fields.signature()?) {
            (5, b"u") => to = Some(fields.u32()?),
            (4, b"s") => error = fields.text()?,
            (_, b"u") => drop(fields.u32()?),
            (_, b"s" | b"o") => drop(fields.text()?),
            (_, b"g") => drop(fields.signature()?),
            _ => return Err(unexpected()),
        }
    }
    Ok(match (kind, to) {
        (2, Some(n)) if n == serial => Answer::Done,
        (3, Some(n)) if n == serial => Answer::Refused(error),
        _ => Answer::Other,
    })
}

struct In<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> In<'a> {
    fn align(&mut self, to: usize) {
        self.at = self.at.next_multiple_of(to);
    }
    fn take(&mut self, n: usize) -> io::Result<&'a [u8]> {
        let end = self.at.checked_add(n).ok_or_else(unexpected)?;
        let taken = self.bytes.get(self.at..end).ok_or_else(unexpected)?;
        self.at = end;
        Ok(taken)
    }
    fn byte(&mut self) -> io::Result<u8> {
        self.take(1)?.first().copied().ok_or_else(unexpected)
    }
    fn u32(&mut self) -> io::Result<u32> {
        self.align(4);
        let bytes = self.take(4)?.try_into().map_err(|_| unexpected())?;
        Ok(u32::from_le_bytes(bytes))
    }
    fn text(&mut self) -> io::Result<String> {
        let n = usize::try_from(self.u32()?).map_err(|_| unexpected())?;
        let s = String::from_utf8_lossy(self.take(n)?).into_owned();
        self.take(1)?;
        Ok(s)
    }
    fn signature(&mut self) -> io::Result<&'a [u8]> {
        let n = usize::from(self.byte()?);
        let s = self.take(n)?;
        self.take(1)?;
        Ok(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What a bus would send.
    fn message(kind: u8, fields: impl FnOnce(&mut Out)) -> Vec<u8> {
        let mut out = Out(vec![b'l', kind, 0, 1]);
        out.u32(0);
        out.u32(77);
        out.structs(|out| {
            fields(out);
            Ok(())
        })
        .unwrap();
        out.align(8);
        out.0
    }
    fn number(out: &mut Out, field: u8, n: u32) {
        out.align(8);
        out.0.push(field);
        out.signature("u").unwrap();
        out.u32(n);
    }
    fn word(out: &mut Out, field: u8, s: &str) {
        out.align(8);
        out.0.push(field);
        out.signature("s").unwrap();
        out.text(s).unwrap();
    }

    /// Written by hand from the D-Bus specification. The length of the fields is without the
    /// padding after them.
    #[test]
    fn dmn09_a_call_on_the_wire() {
        let c = Call {
            to: "a.b",
            path: "/p",
            interface: "a.b",
            method: "M",
            signature: "s",
            body: b"\x01\0\0\0x\0",
        };
        let want: &[u8] = b"l\x01\0\x01\x06\0\0\0\x07\0\0\0\x47\0\0\0\
            \x01\x01o\0\x02\0\0\0/p\0\0\0\0\0\0\
            \x02\x01s\0\x03\0\0\0a.b\0\0\0\0\0\
            \x03\x01s\0\x01\0\0\0M\0\0\0\0\0\0\0\
            \x06\x01s\0\x03\0\0\0a.b\0\0\0\0\0\
            \x08\x01g\0\x01s\0\0\
            \x01\0\0\0x\0";
        let got = c.message(7).unwrap();
        assert_eq!(got, want);
    }

    #[test]
    fn dmn09_properties() {
        let got = unit("n", &[("P", Value::Number(5)), ("Q", Value::Pid(9))]).unwrap();
        let mut r = In { bytes: &got, at: 0 };
        assert_eq!(r.text().unwrap(), "n");
        assert_eq!(r.text().unwrap(), "fail");
        let n = r.u32().unwrap() as usize;
        r.align(8);
        let start = r.at;
        assert_eq!(r.text().unwrap(), "P");
        assert_eq!(r.signature().unwrap(), b"t");
        r.align(8);
        assert_eq!(r.take(8).unwrap(), 5u64.to_le_bytes());
        r.align(8);
        assert_eq!(r.text().unwrap(), "Q");
        assert_eq!(r.signature().unwrap(), b"au");
        assert_eq!((r.u32().unwrap(), r.u32().unwrap()), (4, 9));
        assert_eq!(r.at - start, n);
        assert_eq!(r.u32().unwrap(), 0);
    }

    #[test]
    fn dmn09_answers() {
        let read = |m: &[u8]| answer(&mut &*m, 2);
        let done = message(2, |o| {
            word(o, 6, ":1.5");
            number(o, 5, 2);
        });
        assert_eq!(read(&done).unwrap(), Answer::Done);
        let other = message(2, |o| number(o, 5, 1));
        assert_eq!(read(&other).unwrap(), Answer::Other);
        let signal = message(4, |o| word(o, 3, "NameAcquired"));
        assert_eq!(read(&signal).unwrap(), Answer::Other);
        let refused = message(3, |o| {
            word(o, 4, "org.x.Denied");
            number(o, 5, 2);
        });
        assert_eq!(
            read(&refused).unwrap(),
            Answer::Refused("org.x.Denied".into())
        );
        // Cut off at every place, and too long.
        for n in 0..done.len() {
            assert!(read(&done[..n]).is_err(), "{n}");
        }
        for (at, byte) in [(0, b'B'), (3, 2), (6, 0xff), (14, 0xff)] {
            let mut bad = done.clone();
            bad[at] = byte;
            assert!(read(&bad).is_err(), "{at}");
        }
    }

    #[test]
    fn dmn09_login() {
        struct Bus(&'static [u8], Vec<u8>);
        impl Read for Bus {
            fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
                self.0.read(b)
            }
        }
        impl Write for Bus {
            fn write(&mut self, b: &[u8]) -> io::Result<usize> {
                self.1.write(b)
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut good = Bus(b"OK 0123\r\n", Vec::new());
        log_in(&mut good).unwrap();
        assert_eq!(good.1, b"\0AUTH EXTERNAL 30\r\nBEGIN\r\n");
        for bad in [&b"REJECTED EXTERNAL\r\n"[..], b"", b"OK", &[b'x'; 600]] {
            let mut bus = Bus(bad, Vec::new());
            assert!(log_in(&mut bus).is_err());
            assert!(!bus.1.ends_with(b"BEGIN\r\n"));
        }
    }
}
