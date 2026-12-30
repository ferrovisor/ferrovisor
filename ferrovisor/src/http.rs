//! HTTP/1.1 over a byte stream: one request per connection (`Connection: close`), a `Content-Length` request body,
//! and a reply body framed by `Content-Length`, `Transfer-Encoding: chunked` or the end of the stream.
//!
//! The stream comes from a [`Connector`]: plain TCP today ([`Tcp`]); TLS is another connector later, without a change
//! of [`Client`](crate::Client)'s public API.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

/// Largest reply head (status line and headers) and body read into memory.
const MAX_HEAD: usize = 64 << 10;
pub(crate) const MAX_BODY: u64 = 64 << 20;

/// A connected byte stream.
pub(crate) trait Stream: Read + Write + Send {
    /// Read and write timeout of every following operation.
    fn set_timeout(&mut self, t: Duration) -> io::Result<()>;
    /// Something that ends the connection from another thread: a read that waits returns.
    fn closer(&self) -> io::Result<Closer> {
        Ok(Box::new(|| {}))
    }
}

pub(crate) type Closer = Box<dyn Fn() + Send + Sync>;

/// Opens a stream to the server for each request.
pub(crate) trait Connector: Send + Sync {
    fn connect(&self, timeout: Duration) -> io::Result<Box<dyn Stream>>;
}

/// Plain TCP to `host:port`.
pub(crate) struct Tcp {
    pub host: String,
    pub port: u16,
}

impl Stream for TcpStream {
    fn set_timeout(&mut self, t: Duration) -> io::Result<()> {
        self.set_read_timeout(Some(t))?;
        self.set_write_timeout(Some(t))
    }
    fn closer(&self) -> io::Result<Closer> {
        let s = self.try_clone()?;
        Ok(Box::new(move || {
            let _ = s.shutdown(std::net::Shutdown::Both);
        }))
    }
}

impl Tcp {
    fn try_connect(&self, timeout: Duration) -> io::Result<TcpStream> {
        let addrs: Vec<SocketAddr> = (self.host.as_str(), self.port).to_socket_addrs()?.collect();
        let mut last = io::Error::new(io::ErrorKind::NotFound, "the host name has no address");
        for a in addrs {
            match TcpStream::connect_timeout(&a, timeout) {
                Ok(s) => {
                    let _ = s.set_nodelay(true);
                    return Ok(s);
                }
                Err(e) => last = e,
            }
        }
        Err(last)
    }
}

impl Connector for Tcp {
    /// A failure names the address: `connect 192.0.2.10:8080: Connection refused (os error 111)` (same kind).
    fn connect(&self, timeout: Duration) -> io::Result<Box<dyn Stream>> {
        match self.try_connect(timeout) {
            Ok(s) => Ok(Box::new(s)),
            Err(e) => {
                let at = if self.host.contains(':') {
                    format!("[{}]:{}", self.host, self.port)
                } else {
                    format!("{}:{}", self.host, self.port)
                };
                Err(io::Error::new(e.kind(), format!("connect {at}: {e}")))
            }
        }
    }
}

/// The body of a request.
pub(crate) enum Body<'a> {
    None,
    Json(Vec<u8>),
    /// exactly `len` bytes from the reader (an image upload)
    Stream(&'a mut dyn Read, u64),
}

/// A request without its body.
pub(crate) struct Request<'a> {
    pub method: &'a str,
    /// path and query, already checked to be safe in a request line
    pub target: &'a str,
    /// value of the `Host` header
    pub host: &'a str,
    /// the bearer token, if any (never logged)
    pub token: Option<&'a str>,
}

/// A reply: status and body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Response {
    pub status: u16,
    pub body: Vec<u8>,
}

/// What can go wrong below the API: the connection, or a reply that is not HTTP.
#[derive(Debug)]
pub(crate) enum Failure {
    Io(io::Error),
    Protocol(String),
}

impl From<io::Error> for Failure {
    fn from(e: io::Error) -> Failure {
        Failure::Io(e)
    }
}

/// The request head as written on the wire.
pub(crate) fn head(r: &Request<'_>, body: &Body<'_>) -> String {
    let mut h = format!("{} {} HTTP/1.1\r\nHost: {}\r\n", r.method, r.target, r.host);
    if let Some(t) = r.token {
        h += &format!("Authorization: Bearer {t}\r\n");
    }
    match body {
        Body::None if r.method == "GET" => {}
        Body::None => h += "Content-Length: 0\r\n",
        Body::Json(b) => {
            h += &format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\n",
                b.len()
            )
        }
        Body::Stream(_, len) => {
            h += &format!("Content-Type: application/octet-stream\r\nContent-Length: {len}\r\n")
        }
    }
    h += "Connection: close\r\n\r\n";
    h
}

/// Send one request on `s`; [`read_started`] reads the reply.
pub(crate) fn send_only(
    s: &mut dyn Stream,
    r: &Request<'_>,
    body: Body<'_>,
) -> Result<(), Failure> {
    send(s, r, body).map_err(|(Sent::Source(e) | Sent::Net(e))| Failure::Io(e))
}

/// Read the head of a reply that is used while it still comes: the status, and what reads the body. It has to be chunked,
/// so that a cut one is seen.
pub(crate) fn read_started(s: Box<dyn Stream>) -> Result<Started, Failure> {
    let mut rd = BufReader::new(s);
    let h = read_head(&mut rd)?;
    if h.status >= 400 || !h.chunked {
        return read_body(&mut rd, &h).map(Started::Whole);
    }
    Ok(Started::Chunked(Chunks {
        r: rd,
        left: 0,
        first: true,
        done: false,
    }))
}

pub(crate) enum Started {
    /// an error, or a reply that did not come in chunks
    Whole(Response),
    Chunked(Chunks<BufReader<Box<dyn Stream>>>),
}

/// The bytes of a chunked body as they come. The end of the connection before the end mark is an error.
pub(crate) struct Chunks<R> {
    r: R,
    left: u64,
    first: bool,
    done: bool,
}

impl<R: BufRead> Read for Chunks<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let bad = |f| match f {
            Failure::Io(e) => e,
            Failure::Protocol(m) => io::Error::new(io::ErrorKind::UnexpectedEof, m),
        };
        if self.done || buf.is_empty() {
            return Ok(0);
        }
        if self.left == 0 {
            let mut budget = MAX_HEAD;
            if !self.first && !read_line(&mut self.r, &mut budget).map_err(bad)?.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "chunk without its line end",
                ));
            }
            self.first = false;
            let line = read_line(&mut self.r, &mut budget).map_err(bad)?;
            let size = line.split(';').next().unwrap_or("").trim();
            self.left = u64::from_str_radix(size, 16)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad chunk size"))?;
            if self.left == 0 {
                while !read_line(&mut self.r, &mut budget).map_err(bad)?.is_empty() {}
                self.done = true;
                return Ok(0);
            }
        }
        let n = self.left.min(buf.len() as u64) as usize;
        let n = self.r.read(&mut buf[..n])?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        self.left -= n as u64;
        Ok(n)
    }
}

/// Send one request on `s` and read the reply.
pub(crate) fn round_trip(
    s: &mut dyn Stream,
    r: &Request<'_>,
    body: Body<'_>,
) -> Result<Response, Failure> {
    let sent = match send(s, r, body) {
        // the data to upload failed: nothing the server says changes that
        Err(Sent::Source(e)) => return Err(Failure::Io(e)),
        Err(Sent::Net(e)) => Err(e),
        Ok(()) => Ok(()),
    };
    // A server that refuses a request (401 before an upload's body) answers and closes: the write may fail while a
    // complete reply is waiting. The reply wins; without one the write error is what happened.
    match (read_response(&mut BufReader::new(s)), sent) {
        (Ok(resp), _) => Ok(resp),
        (Err(_), Err(e)) => Err(Failure::Io(e)),
        (Err(e), Ok(())) => Err(e),
    }
}

/// Why sending failed: reading the upload's source, or the connection.
enum Sent {
    Source(io::Error),
    Net(io::Error),
}

fn send(s: &mut dyn Stream, r: &Request<'_>, body: Body<'_>) -> Result<(), Sent> {
    let h = head(r, &body);
    match body {
        Body::None => s.write_all(h.as_bytes()).map_err(Sent::Net)?,
        Body::Json(b) => {
            let mut all = h.into_bytes();
            all.extend_from_slice(&b);
            s.write_all(&all).map_err(Sent::Net)?
        }
        Body::Stream(rd, len) => {
            s.write_all(h.as_bytes()).map_err(Sent::Net)?;
            let mut buf = vec![0u8; 64 << 10];
            let mut done = 0u64;
            while done < len {
                let want = (len - done).min(buf.len() as u64) as usize;
                let n = match rd.read(&mut buf[..want]) {
                    Ok(0) => {
                        return Err(Sent::Source(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            format!("the data to upload ended after {done} of {len} bytes"),
                        )))
                    }
                    Ok(n) => n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(Sent::Source(e)),
                };
                s.write_all(&buf[..n]).map_err(Sent::Net)?;
                done += n as u64;
            }
        }
    }
    s.flush().map_err(Sent::Net)
}

fn read_line(r: &mut impl BufRead, budget: &mut usize) -> Result<String, Failure> {
    let mut line = Vec::new();
    let n = r
        .by_ref()
        .take(*budget as u64 + 1)
        .read_until(b'\n', &mut line)?;
    if n > *budget {
        return Err(Failure::Protocol("reply head too large".into()));
    }
    *budget -= n;
    if !line.ends_with(b"\n") {
        return Err(Failure::Protocol(
            "connection closed inside the reply head".into(),
        ));
    }
    String::from_utf8(line)
        .map(|l| l.trim_end().to_string())
        .map_err(|_| Failure::Protocol("reply head is not text".into()))
}

/// Parse a reply: status line, headers, body.
pub(crate) fn read_response(r: &mut impl BufRead) -> Result<Response, Failure> {
    let h = read_head(r)?;
    read_body(r, &h)
}

struct Head {
    status: u16,
    length: Option<u64>,
    chunked: bool,
}

fn read_head(r: &mut impl BufRead) -> Result<Head, Failure> {
    let mut budget = MAX_HEAD;
    let status_line = read_line(r, &mut budget)?;
    let mut it = status_line.split_whitespace();
    let status = match (it.next(), it.next()) {
        (Some(v), Some(code)) if v.starts_with("HTTP/1.") => {
            code.parse::<u16>().ok().filter(|c| (100..1000).contains(c))
        }
        _ => None,
    }
    .ok_or_else(|| Failure::Protocol(format!("not an HTTP reply: {status_line:?}")))?;
    let mut length: Option<u64> = None;
    let mut chunked = false;
    loop {
        let h = read_line(r, &mut budget)?;
        if h.is_empty() {
            break;
        }
        let Some((k, v)) = h.split_once(':') else {
            return Err(Failure::Protocol(format!("bad header line {h:?}")));
        };
        let v = v.trim();
        if k.eq_ignore_ascii_case("content-length") {
            length = Some(
                v.parse()
                    .map_err(|_| Failure::Protocol(format!("bad Content-Length {v:?}")))?,
            );
        } else if k.eq_ignore_ascii_case("transfer-encoding") {
            chunked = v
                .rsplit(',')
                .next()
                .is_some_and(|last| last.trim().eq_ignore_ascii_case("chunked"));
        }
    }
    Ok(Head {
        status,
        length,
        chunked,
    })
}

fn read_body(r: &mut impl BufRead, h: &Head) -> Result<Response, Failure> {
    let status = h.status;
    let body = if h.chunked {
        read_chunked(r)?
    } else if let Some(n) = h.length {
        if n > MAX_BODY {
            return Err(Failure::Protocol(format!(
                "reply body of {n} bytes is too large"
            )));
        }
        let mut b = vec![0u8; n as usize];
        r.read_exact(&mut b).map_err(|e| {
            if e.kind() == io::ErrorKind::UnexpectedEof {
                Failure::Protocol(format!("reply body shorter than its Content-Length {n}"))
            } else {
                Failure::Io(e)
            }
        })?;
        b
    } else {
        let mut b = Vec::new();
        r.take(MAX_BODY + 1).read_to_end(&mut b)?;
        if b.len() as u64 > MAX_BODY {
            return Err(Failure::Protocol("reply body is too large".into()));
        }
        b
    };
    Ok(Response { status, body })
}

fn read_chunked(r: &mut impl BufRead) -> Result<Vec<u8>, Failure> {
    let mut body = Vec::new();
    loop {
        let mut budget = MAX_HEAD;
        let line = read_line(r, &mut budget)?;
        let size = line.split(';').next().unwrap_or("").trim();
        let n = u64::from_str_radix(size, 16)
            .map_err(|_| Failure::Protocol(format!("bad chunk size {line:?}")))?;
        if n == 0 {
            // trailers up to the empty line
            while !read_line(r, &mut budget)?.is_empty() {}
            return Ok(body);
        }
        if body.len() as u64 + n > MAX_BODY {
            return Err(Failure::Protocol("reply body is too large".into()));
        }
        let start = body.len();
        body.resize(start + n as usize, 0);
        r.read_exact(&mut body[start..])
            .map_err(|_| Failure::Protocol("chunk shorter than announced".into()))?;
        let mut crlf = [0u8; 2];
        r.read_exact(&mut crlf)
            .map_err(|_| Failure::Protocol("chunk without its line end".into()))?;
        if &crlf != b"\r\n" {
            return Err(Failure::Protocol("chunk without its line end".into()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(raw: &[u8]) -> Result<Response, Failure> {
        read_response(&mut BufReader::new(raw))
    }

    #[test]
    fn chunks_are_read_as_they_come_and_a_cut_is_an_error() {
        let read = |raw: &[u8]| {
            let mut c = Chunks {
                r: raw,
                left: 0,
                first: true,
                done: false,
            };
            let mut b = Vec::new();
            c.read_to_end(&mut b).map(|_| b)
        };
        assert_eq!(read(b"3\r\nabc\r\n1;x\r\nd\r\n0\r\n\r\n").unwrap(), b"abcd");
        for cut in [
            &b""[..],
            b"3\r\nab",
            b"3\r\nabc",
            b"3\r\nabc\r\n",
            b"3\r\nabcd\r\n0\r\n\r\n",
            b"0\r\n",
            b"x\r\n",
        ] {
            assert!(read(cut).is_err(), "{cut:?}");
        }
    }

    #[test]
    fn content_length_chunked_and_end_of_stream() {
        let r = parse(b"HTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\n{}trailing").unwrap();
        assert_eq!((r.status, r.body.as_slice()), (201, &b"{}"[..]));
        let r = parse(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4;x=y\r\n{\"a\"\r\n3\r\n:1}\r\n0\r\nX-T: 1\r\n\r\n",
        )
        .unwrap();
        assert_eq!(r.body, b"{\"a\":1}");
        let r = parse(b"HTTP/1.0 404 Not Found\r\n\r\n{\"error\":\"x\"}").unwrap();
        assert_eq!(
            (r.status, r.body.as_slice()),
            (404, &b"{\"error\":\"x\"}"[..])
        );
    }

    #[test]
    fn broken_replies_are_errors_not_panics() {
        for bad in [
            &b""[..],
            b"HTTP/1.1 200 OK\r\n",
            b"SSH-2.0-x\r\n\r\n",
            b"HTTP/1.1 abc OK\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort",
            b"HTTP/1.1 200 OK\r\nContent-Length: x\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nno colon\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nab",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nabXY0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 99999999999\r\n\r\n",
        ] {
            assert!(parse(bad).is_err(), "{:?}", String::from_utf8_lossy(bad));
        }
        let mut huge = b"HTTP/1.1 200 OK\r\nX: ".to_vec();
        huge.resize(MAX_HEAD + 10, b'a');
        assert!(parse(&huge).is_err());
    }

    #[test]
    fn request_heads() {
        let r = Request {
            method: "GET",
            target: "/vms",
            host: "192.0.2.1:8080",
            token: None,
        };
        assert_eq!(
            head(&r, &Body::None),
            "GET /vms HTTP/1.1\r\nHost: 192.0.2.1:8080\r\nConnection: close\r\n\r\n"
        );
        let r = Request {
            method: "POST",
            target: "/reset",
            host: "h",
            token: Some("t0k"),
        };
        assert_eq!(
            head(&r, &Body::None),
            "POST /reset HTTP/1.1\r\nHost: h\r\nAuthorization: Bearer t0k\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        assert!(head(&r, &Body::Json(b"{}".to_vec()))
            .contains("Content-Type: application/json\r\nContent-Length: 2\r\n"));
    }
}
