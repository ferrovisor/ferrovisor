//! fv-exec — the protocol between the management daemon and the agent in a sandbox (ADR-061).
//!
//! One TCP connection carries one operation. The agent greets with [`Message::Hello`]; the daemon sends one request
//! ([`Message::Exec`], [`Message::Put`] or [`Message::Get`]) and the data that belongs to it; the agent ends the operation
//! with [`Message::Exit`], [`Message::Done`] or [`Message::Error`]. The daemon keeps its side open until then: closing it, also
//! only for writing, ends a running command.
//!
//! A frame is a type (1 byte), the length of the payload (4 bytes, little endian, at most [`MAX_PAYLOAD`]) and the
//! payload. Numbers are little endian; a byte string is its length (4 bytes) and its bytes. The other side may be hostile:
//! the decoder refuses unknown types, lengths over the limit, missing and trailing bytes, and never panics.
#![no_std]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

use alloc::vec::Vec;

/// Version of this protocol, in [`Message::Hello`].
pub const VERSION: u32 = 1;
/// TCP port of the agent on the worker network. The management API never publishes it.
pub const PORT: u16 = 1023;
/// Largest payload of a frame.
pub const MAX_PAYLOAD: usize = 64 * 1024;
/// Type and length.
pub const HEADER: usize = 5;
/// Most entries of `argv` and of `env`.
pub const MAX_STRINGS: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeError {
    /// unknown frame type
    Type,
    /// payload over [`MAX_PAYLOAD`]
    Length,
    /// the payload ends early, has bytes left over, or a value is not allowed
    Payload,
}

/// Why the agent could not do what it was asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    /// no such file or program
    NotFound = 1,
    /// not permitted, or not executable
    Denied = 2,
    /// a request the agent does not accept
    Invalid = 3,
    /// too many operations at once
    Busy = 4,
    /// the file is larger than the request allows
    TooBig = 5,
    /// any other failure
    Io = 6,
}

impl ErrorKind {
    fn from_u8(v: u8) -> Option<ErrorKind> {
        Some(match v {
            1 => ErrorKind::NotFound,
            2 => ErrorKind::Denied,
            3 => ErrorKind::Invalid,
            4 => ErrorKind::Busy,
            5 => ErrorKind::TooBig,
            6 => ErrorKind::Io,
            _ => return None,
        })
    }
}

/// How a command ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Code(i32),
    Signal(i32),
}

/// A command. Strings are bytes without NUL. The agent refuses an empty `argv`; an image's defaults (a file with one
/// encoded [`Message::Exec`]) have one.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Exec<'a> {
    /// kill the command after this many milliseconds (0: no limit)
    pub timeout_ms: u32,
    /// working directory, empty for the image's
    pub cwd: &'a [u8],
    pub argv: Vec<&'a [u8]>,
    /// `NAME=value`, on top of the image's environment
    pub env: Vec<&'a [u8]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message<'a> {
    /// agent: the first frame of every connection
    Hello {
        version: u32,
        vm_id: u32,
    },
    /// daemon: run a command; `Data` frames that follow are its standard input, `DataEnd` closes it
    Exec(Exec<'a>),
    /// daemon: write a regular file of `size` bytes, which follow as `Data`
    Put {
        path: &'a [u8],
        mode: u32,
        size: u64,
    },
    /// daemon: read a regular file of at most `max` bytes; it comes back as `Data`
    Get {
        path: &'a [u8],
        max: u64,
    },
    /// standard input (daemon) or the contents of a file (both)
    Data(&'a [u8]),
    /// daemon: end of standard input
    DataEnd,
    /// agent: output of the command
    Stdout(&'a [u8]),
    Stderr(&'a [u8]),
    /// agent: the command ended, nothing follows
    Exit {
        status: Status,
        timed_out: bool,
    },
    /// agent: the file was written or sent completely, nothing follows
    Done {
        size: u64,
    },
    /// agent: the operation failed, nothing follows. `text` is for people (any bytes)
    Error {
        kind: ErrorKind,
        text: &'a [u8],
    },
}

struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
        let (a, b) = self.0.split_at_checked(n).ok_or(DecodeError::Payload)?;
        self.0 = b;
        Ok(a)
    }
    fn u8(&mut self) -> Result<u8, DecodeError> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> Result<u32, DecodeError> {
        let mut b = [0; 4];
        b.copy_from_slice(self.take(4)?);
        Ok(u32::from_le_bytes(b))
    }
    fn u64(&mut self) -> Result<u64, DecodeError> {
        let mut b = [0; 8];
        b.copy_from_slice(self.take(8)?);
        Ok(u64::from_le_bytes(b))
    }
    /// Bytes without NUL (they become C strings).
    fn string(&mut self) -> Result<&'a [u8], DecodeError> {
        let n = self.u32()? as usize;
        let s = self.take(n)?;
        if s.contains(&0) {
            return Err(DecodeError::Payload);
        }
        Ok(s)
    }
    fn path(&mut self) -> Result<&'a [u8], DecodeError> {
        self.string().and_then(|p| {
            if p.first() == Some(&b'/') {
                Ok(p)
            } else {
                Err(DecodeError::Payload)
            }
        })
    }
    fn strings(&mut self) -> Result<Vec<&'a [u8]>, DecodeError> {
        let n = self.u32()? as usize;
        if n > MAX_STRINGS {
            return Err(DecodeError::Payload);
        }
        (0..n).map(|_| self.string()).collect()
    }
}

fn put_string(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(&(s.len() as u32).to_le_bytes());
    out.extend_from_slice(s);
}

/// Type and payload length of a frame.
pub fn decode_header(h: &[u8; HEADER]) -> Result<(u8, usize), DecodeError> {
    let len = u32::from_le_bytes([h[1], h[2], h[3], h[4]]) as usize;
    if !(1..=11).contains(&h[0]) {
        return Err(DecodeError::Type);
    }
    if len > MAX_PAYLOAD {
        return Err(DecodeError::Length);
    }
    Ok((h[0], len))
}

impl<'a> Message<'a> {
    /// The message in a payload of type `ty`.
    pub fn decode(ty: u8, payload: &'a [u8]) -> Result<Message<'a>, DecodeError> {
        if payload.len() > MAX_PAYLOAD {
            return Err(DecodeError::Length);
        }
        let mut r = Reader(payload);
        let m = match ty {
            1 => Message::Hello {
                version: r.u32()?,
                vm_id: r.u32()?,
            },
            2 => {
                let e = Exec {
                    timeout_ms: r.u32()?,
                    cwd: r.string()?,
                    argv: r.strings()?,
                    env: r.strings()?,
                };
                // a name, then `=`
                if !e
                    .env
                    .iter()
                    .all(|v| v.iter().position(|&b| b == b'=').is_some_and(|i| i > 0))
                {
                    return Err(DecodeError::Payload);
                }
                Message::Exec(e)
            }
            3 => Message::Put {
                path: r.path()?,
                mode: r.u32()?,
                size: r.u64()?,
            },
            4 => Message::Get {
                path: r.path()?,
                max: r.u64()?,
            },
            5 => return Ok(Message::Data(payload)),
            6 => Message::DataEnd,
            7 => return Ok(Message::Stdout(payload)),
            8 => return Ok(Message::Stderr(payload)),
            9 => {
                let kind = r.u8()?;
                let v = r.u32()? as i32;
                let status = match kind {
                    0 => Status::Code(v),
                    1 => Status::Signal(v),
                    _ => return Err(DecodeError::Payload),
                };
                let timed_out = match r.u8()? {
                    0 => false,
                    1 => true,
                    _ => return Err(DecodeError::Payload),
                };
                Message::Exit { status, timed_out }
            }
            10 => Message::Done { size: r.u64()? },
            11 => {
                let kind = ErrorKind::from_u8(r.u8()?).ok_or(DecodeError::Payload)?;
                return Ok(Message::Error { kind, text: r.0 });
            }
            _ => return Err(DecodeError::Type),
        };
        if !r.0.is_empty() {
            return Err(DecodeError::Payload);
        }
        Ok(m)
    }

    /// Append the frame to `out`. `Err` (and nothing appended) if it would not decode: a payload over the limit, a NUL in
    /// a string, a relative path.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), DecodeError> {
        let start = out.len();
        out.extend_from_slice(&[0; HEADER]);
        let ty = match self {
            Message::Hello { version, vm_id } => {
                out.extend_from_slice(&version.to_le_bytes());
                out.extend_from_slice(&vm_id.to_le_bytes());
                1
            }
            Message::Exec(e) => {
                out.extend_from_slice(&e.timeout_ms.to_le_bytes());
                put_string(out, e.cwd);
                for l in [&e.argv, &e.env] {
                    out.extend_from_slice(&(l.len() as u32).to_le_bytes());
                    l.iter().for_each(|s| put_string(out, s));
                }
                2
            }
            Message::Put { path, mode, size } => {
                put_string(out, path);
                out.extend_from_slice(&mode.to_le_bytes());
                out.extend_from_slice(&size.to_le_bytes());
                3
            }
            Message::Get { path, max } => {
                put_string(out, path);
                out.extend_from_slice(&max.to_le_bytes());
                4
            }
            Message::Data(d) => {
                out.extend_from_slice(d);
                5
            }
            Message::DataEnd => 6,
            Message::Stdout(d) => {
                out.extend_from_slice(d);
                7
            }
            Message::Stderr(d) => {
                out.extend_from_slice(d);
                8
            }
            Message::Exit { status, timed_out } => {
                let (k, v) = match status {
                    Status::Code(v) => (0, v),
                    Status::Signal(v) => (1, v),
                };
                out.push(k);
                out.extend_from_slice(&v.to_le_bytes());
                out.push(u8::from(*timed_out));
                9
            }
            Message::Done { size } => {
                out.extend_from_slice(&size.to_le_bytes());
                10
            }
            Message::Error { kind, text } => {
                out.push(*kind as u8);
                out.extend_from_slice(text);
                11
            }
        };
        let len = out.len() - start - HEADER;
        let check = Message::decode(ty, &out[start + HEADER..]).map(|_| ());
        if let Err(e) = check {
            out.truncate(start);
            return Err(e);
        }
        out[start] = ty;
        out[start + 1..start + HEADER].copy_from_slice(&(len as u32).to_le_bytes());
        Ok(())
    }
}

#[cfg(feature = "std")]
mod io {
    use super::{decode_header, DecodeError, Message, HEADER};
    use alloc::vec::Vec;
    use std::io::{Error, ErrorKind, Read, Result, Write};

    fn bad(e: DecodeError) -> Error {
        Error::new(ErrorKind::InvalidData, std::format!("bad frame: {e:?}"))
    }

    /// Read one frame into `buf` and decode it. A connection that ends is `UnexpectedEof`, a bad frame `InvalidData`.
    pub fn read_message<'a>(r: &mut impl Read, buf: &'a mut Vec<u8>) -> Result<Message<'a>> {
        let mut h = [0; HEADER];
        r.read_exact(&mut h)?;
        let (ty, len) = decode_header(&h).map_err(bad)?;
        buf.resize(len, 0);
        r.read_exact(buf)?;
        Message::decode(ty, buf).map_err(bad)
    }

    /// Write one frame with a single `write_all`.
    pub fn write_message(w: &mut impl Write, m: &Message<'_>) -> Result<()> {
        let mut v = Vec::new();
        m.encode(&mut v)
            .map_err(|e| Error::new(ErrorKind::InvalidInput, std::format!("{e:?}")))?;
        w.write_all(&v)
    }
}
#[cfg(feature = "std")]
pub use io::{read_message, write_message};

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec;

    fn all() -> Vec<Message<'static>> {
        vec![
            Message::Hello {
                version: VERSION,
                vm_id: 7,
            },
            Message::Exec(Exec {
                timeout_ms: 1500,
                cwd: b"/work",
                argv: vec![b"sh", b"-c", b"", b"\xff\xfe"],
                env: vec![b"A=", b"B=x=y"],
            }),
            Message::Exec(Exec::default()),
            Message::Put {
                path: b"/a/b",
                mode: 0o755,
                size: u64::MAX,
            },
            Message::Get {
                path: b"/",
                max: 1 << 20,
            },
            Message::Data(b"x\0y"),
            Message::Data(b""),
            Message::DataEnd,
            Message::Stdout(b"out"),
            Message::Stderr(b"err"),
            Message::Exit {
                status: Status::Code(-1),
                timed_out: false,
            },
            Message::Exit {
                status: Status::Signal(9),
                timed_out: true,
            },
            Message::Done { size: 0 },
            Message::Error {
                kind: ErrorKind::NotFound,
                text: b"no such file",
            },
        ]
    }

    #[test]
    fn every_message_survives_the_wire() {
        for m in all() {
            let mut b = vec![0xAA];
            m.encode(&mut b).unwrap();
            let (ty, len) = decode_header(b[1..1 + HEADER].try_into().unwrap()).unwrap();
            assert_eq!(b.len(), 1 + HEADER + len);
            assert_eq!(Message::decode(ty, &b[1 + HEADER..]), Ok(m));
        }
    }

    #[test]
    fn cut_and_padded_payloads_are_refused() {
        for m in all() {
            let mut b = vec![];
            m.encode(&mut b).unwrap();
            let open_ended = matches!(
                m,
                Message::Data(_) | Message::Stdout(_) | Message::Stderr(_) | Message::Error { .. }
            );
            if open_ended {
                continue;
            }
            let p = &b[HEADER..];
            for n in 0..p.len() {
                assert!(Message::decode(b[0], &p[..n]).is_err(), "{m:?} cut to {n}");
            }
            let mut long = p.to_vec();
            long.push(0);
            assert!(Message::decode(b[0], &long).is_err(), "{m:?} padded");
        }
    }

    #[test]
    fn limits() {
        assert_eq!(decode_header(&[0, 0, 0, 0, 0]), Err(DecodeError::Type));
        assert_eq!(decode_header(&[12, 0, 0, 0, 0]), Err(DecodeError::Type));
        assert_eq!(decode_header(&[5, 0, 0, 1, 0]), Ok((5, MAX_PAYLOAD)));
        assert_eq!(decode_header(&[5, 1, 0, 1, 0]), Err(DecodeError::Length));
        let refused = |m: Message<'_>| {
            let mut b = vec![1, 2];
            assert!(m.encode(&mut b).is_err(), "{m:?}");
            assert_eq!(b, [1, 2], "nothing is appended");
        };
        refused(Message::Data(&vec![0; MAX_PAYLOAD + 1]));
        refused(Message::Get {
            path: b"etc/passwd",
            max: 1,
        });
        for (argv, env) in [
            (vec![&b"a\0b"[..]], vec![]),
            (vec![], vec![&b"NOVALUE"[..]]),
            (vec![], vec![&b"=x"[..]]),
            (vec![&b"a"[..]; MAX_STRINGS + 1], vec![]),
        ] {
            refused(Message::Exec(Exec {
                argv,
                env,
                ..Exec::default()
            }));
        }
        // a count that promises more than the payload holds must not allocate for it
        let mut p = vec![0; 8];
        p.extend_from_slice(&u32::MAX.to_le_bytes());
        assert!(Message::decode(2, &p).is_err());
    }
}
