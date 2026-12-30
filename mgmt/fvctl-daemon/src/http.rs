//! Minimal HTTP/1.1 server side: one request per connection, `Content-Length` bodies, no keep-alive. (The client is
//! `ferrovisor::Client`.)

use std::io::{BufRead, BufReader, Read, Write};

pub struct Request {
    pub method: String,
    pub path: String,
    pub body: Vec<u8>,
}

/// Request line and the headers fvctl looks at; the body is still in the reader.
pub struct Head {
    pub method: String,
    pub path: String,
    pub content_length: usize,
    /// the `Authorization` header, if any
    pub authorization: Option<String>,
}

/// Largest body read into memory (an image upload is streamed instead, see [`Head::content_length`]).
pub const MAX_BODY: usize = 1 << 20;

/// Parse the request line and headers. Hostile input yields `Err`, never a panic.
pub fn read_head(r: &mut impl BufRead) -> Result<Head, String> {
    let mut line = String::new();
    r.by_ref()
        .take(8192)
        .read_line(&mut line)
        .map_err(|e| e.to_string())?;
    let mut it = line.split_whitespace();
    let method = it.next().ok_or("empty request")?.to_string();
    let path = it.next().ok_or("no path")?.to_string();
    let mut content_length = 0usize;
    let mut authorization = None;
    for _ in 0..64 {
        let mut h = String::new();
        r.by_ref()
            .take(8192)
            .read_line(&mut h)
            .map_err(|e| e.to_string())?;
        let h = h.trim_end();
        if h.is_empty() {
            break;
        }
        if let Some((k, v)) = h.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse().map_err(|_| "bad content-length")?;
            } else if k.eq_ignore_ascii_case("authorization") {
                authorization = Some(v.trim().to_string());
            }
        }
    }
    Ok(Head {
        method,
        path,
        content_length,
        authorization,
    })
}

/// Read a body of `len` bytes (at most [`MAX_BODY`]).
pub fn read_body(r: &mut impl Read, len: usize) -> Result<Vec<u8>, String> {
    if len > MAX_BODY {
        return Err("body too large".into());
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).map_err(|e| e.to_string())?;
    Ok(body)
}

/// Parse one small request (head and body).
pub fn read_request(r: impl Read) -> Result<Request, String> {
    let mut r = BufReader::new(r);
    let h = read_head(&mut r)?;
    let body = read_body(&mut r, h.content_length)?;
    Ok(Request {
        method: h.method,
        path: h.path,
        body,
    })
}

/// A reply whose length is not known when it starts. Without [`Chunked::end`] the client sees a broken transfer.
pub struct Chunked<W: Write>(W);

impl<W: Write> Chunked<W> {
    pub fn start(mut w: W, status: u16, content_type: &str) -> std::io::Result<Self> {
        write!(
            w,
            "HTTP/1.1 {status} OK\r\nContent-Type: {content_type}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
        )?;
        Ok(Chunked(w))
    }

    /// One piece (an empty one would be the end mark and is left out).
    pub fn write(&mut self, d: &[u8]) -> std::io::Result<()> {
        if d.is_empty() {
            return Ok(());
        }
        let mut b = format!("{:x}\r\n", d.len()).into_bytes();
        b.extend_from_slice(d);
        b.extend_from_slice(b"\r\n");
        self.0.write_all(&b)
    }

    pub fn end(&mut self) -> std::io::Result<()> {
        self.0.write_all(b"0\r\n\r\n")
    }
}

pub fn write_response(mut w: impl Write, status: u16, body: &str) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        201 => "Created",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        401 => "Unauthorized",
        408 => "Request Timeout",
        503 => "Service Unavailable",
        409 => "Conflict",
        413 => "Payload Too Large",
        507 => "Insufficient Storage",
        422 => "Unprocessable Content",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        504 => "Gateway Timeout",
        _ => "Status",
    };
    write!(
        w,
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_requests() {
        let raw = b"POST /vms HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n\r\nabcd";
        let r = read_request(&raw[..]).unwrap();
        assert_eq!((r.method.as_str(), r.path.as_str()), ("POST", "/vms"));
        assert_eq!(r.body, b"abcd");
        assert!(read_request(&b""[..]).is_err());
        assert!(read_request(&b"GET\r\n\r\n"[..]).is_err());
        assert!(read_request(&b"POST /x HTTP/1.1\r\nContent-Length: zz\r\n\r\n"[..]).is_err());
        assert!(
            read_request(&b"POST /x HTTP/1.1\r\nContent-Length: 99999999\r\n\r\n"[..]).is_err()
        );
        // body shorter than announced
        assert!(read_request(&b"POST /x HTTP/1.1\r\nContent-Length: 10\r\n\r\nab"[..]).is_err());
    }

    #[test]
    fn writes_responses() {
        let mut v = Vec::new();
        write_response(&mut v, 404, "{}").unwrap();
        let s = String::from_utf8(v).unwrap();
        assert!(s.starts_with("HTTP/1.1 404 Not Found\r\n"));
        assert!(s.ends_with("\r\n\r\n{}"));
    }
}
