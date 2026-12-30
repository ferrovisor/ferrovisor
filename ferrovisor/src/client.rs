//! [`Client`]: blocking client of the management API.

use crate::api::{self, API_VERSION};
use crate::http::{self, Body, Connector, Failure, Request, Response, Tcp};
use serde::de::DeserializeOwned;
use serde::Serialize;
use std::fmt;
use std::io::{BufRead, BufReader, Read};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Environment variable with the bearer token, read by [`Client::new`].
pub const TOKEN_ENV: &str = "FVCTL_TOKEN";

/// Time a request may take unless the method says otherwise.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(60);
/// Time an image upload may take.
pub const UPLOAD_TIMEOUT: Duration = Duration::from_secs(600);
/// Extra time on top of a server-side wait (`wait=ready`, a template's snapshot) for the reply to arrive.
const WAIT_SLACK: Duration = Duration::from_secs(30);

/// Everything that can go wrong in a call.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The server answered with an error status; `message` is its `error` text (or the body, if it is not an
    /// [`api::ErrorReply`]).
    Api {
        /// The HTTP status.
        status: u16,
        /// The server's error text.
        message: String,
    },
    /// A template's snapshot or a fork's ready state did not come within the wait (the server answered 202). The VM
    /// exists: wait more ([`Client::vm`]) or destroy it.
    NotReady {
        /// The VM that was made.
        id: u32,
    },
    /// The server speaks another version of the API (`server` is `None` for a daemon older than API version 1).
    Version {
        /// The server's API version, if it reports one.
        server: Option<u32>,
        /// This client's API version ([`API_VERSION`]).
        client: u32,
    },
    /// Connecting, sending or receiving failed.
    Io(std::io::Error),
    /// The reply is not what the API promises (not HTTP, or JSON of another shape).
    Protocol(String),
    /// The call could not be made as asked (a bad URL, image name or token).
    Invalid(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Api { status, message } => write!(f, "HTTP {status}: {message}"),
            Error::NotReady { id } => write!(f, "VM {id} was not ready in time (it still exists)"),
            Error::Version {
                server: None,
                client,
            } => write!(
                f,
                "the server does not report an API version (a daemon older than API version 1); this client speaks API version {client}"
            ),
            Error::Version {
                server: Some(s),
                client,
            } => write!(
                f,
                "the server speaks API version {s}, this client speaks version {client}: use a client release for API version {s}"
            ),
            Error::Io(e) => write!(f, "{e}"),
            Error::Protocol(m) => write!(f, "unexpected reply: {m}"),
            Error::Invalid(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<Failure> for Error {
    fn from(f: Failure) -> Error {
        match f {
            Failure::Io(e) => Error::Io(e),
            Failure::Protocol(m) => Error::Protocol(m),
        }
    }
}

impl Error {
    /// The HTTP status of an [`Error::Api`].
    pub fn status(&self) -> Option<u16> {
        match self {
            Error::Api { status, .. } => Some(*status),
            _ => None,
        }
    }
}

/// The result of a call.
pub type Result<T> = std::result::Result<T, Error>;

/// The bearer token: kept out of `Debug` and `Display`.
#[derive(Clone)]
struct Token(String);

impl fmt::Debug for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Token(<redacted>)")
    }
}

fn check_token(t: &str) -> Result<()> {
    if t.is_empty() || t.bytes().any(|b| !(0x21..0x7f).contains(&b)) {
        return Err(Error::Invalid(
            "the token must be printable ASCII without spaces".into(),
        ));
    }
    Ok(())
}

/// The token from the environment variable's value: unset or empty is no token.
fn token_from_env(v: Option<String>) -> Result<Option<Token>> {
    match v.filter(|t| !t.is_empty()) {
        None => Ok(None),
        Some(t) => {
            check_token(&t).map_err(|_| {
                Error::Invalid(format!(
                    "{TOKEN_ENV} must be printable ASCII without spaces"
                ))
            })?;
            Ok(Some(Token(t)))
        }
    }
}

/// A path segment (image name, VM id) goes into the request line as it is: the daemon never percent-decodes.
fn segment(s: &str) -> Result<&str> {
    if s.is_empty()
        || s.bytes()
            .any(|b| !(0x21..0x7f).contains(&b) || b"/?#%".contains(&b))
    {
        return Err(Error::Invalid(format!(
            "{s:?}: a name must be printable ASCII without spaces and without / ? # %"
        )));
    }
    Ok(s)
}

/// A reply as the server sent it ([`Client::request`]): the HTTP status and the body bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    /// The HTTP status.
    pub status: u16,
    /// The body, as it came.
    pub body: Vec<u8>,
}

/// A method for the request line: upper-case ASCII letters.
fn check_method(m: &str) -> Result<&str> {
    if m.is_empty() || !m.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err(Error::Invalid(format!("{m:?}: not an HTTP method")));
    }
    Ok(m)
}

/// A request target for [`Client::request`]: starts with `/`, no white space and no control characters (it goes
/// into the request line as it is).
fn check_target(t: &str) -> Result<&str> {
    if !t.starts_with('/') || t.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(Error::Invalid(format!(
            "{t:?}: a request target starts with / and has no white space or control characters"
        )));
    }
    Ok(t)
}

/// Blocking client of the Ferrovisor management API (HTTP/1.1, one connection per request).
///
/// ```no_run
/// use ferrovisor::{api, Client};
/// use std::time::Duration;
///
/// let fv = Client::new("http://192.0.2.10:8080")?; // token from FVCTL_TOKEN
/// let t = fv.create_template(&api::CreateVm::new("vmlinux", "initramfs.cpio"), Duration::from_secs(120))?;
/// let fork = fv.fork_template(t.id, &api::Fork::default(), Duration::from_secs(30))?;
/// fv.destroy(fork.id)?;
/// # Ok::<(), ferrovisor::Error>(())
/// ```
///
/// Before its first call the client asks the server for its API version (`GET /version`) and refuses a server with
/// another one ([`Error::Version`]); [`Client::skip_version_check`] turns that off. Calls are not retried.
pub struct Client {
    connector: Box<dyn Connector>,
    /// `Host` header: `host:port` of the URL
    host: String,
    token: Option<Token>,
    timeout: Duration,
    check_version: bool,
    checked: AtomicBool,
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("host", &self.host)
            .field("token", &self.token)
            .field("timeout", &self.timeout)
            .field("check_version", &self.check_version)
            .finish()
    }
}

impl Client {
    /// A client of the API at `url` (`http://host:port`, or `host:port`; the port defaults to 8080). The token is
    /// taken from the environment variable `FVCTL_TOKEN` if it is set and not empty.
    pub fn new(url: &str) -> Result<Client> {
        let rest = if let Some(r) = url.strip_prefix("http://") {
            r
        } else if url.starts_with("https://") {
            return Err(Error::Invalid(
                "https is not supported yet: use http:// (the API has no TLS yet)".into(),
            ));
        } else if url.contains("://") {
            return Err(Error::Invalid(format!("{url:?}: only http:// URLs")));
        } else {
            url
        };
        let authority = rest.trim_end_matches('/');
        if authority.is_empty() || authority.contains(['/', '?', '#', '@']) {
            return Err(Error::Invalid(format!(
                "{url:?}: expected http://host:port with no path"
            )));
        }
        let (host, port) = match authority.rsplit_once(':') {
            Some((h, p)) if !h.ends_with(']') || h.starts_with('[') => match p.parse::<u16>() {
                Ok(p) if !h.is_empty() => (h, p),
                _ => return Err(Error::Invalid(format!("{url:?}: bad port"))),
            },
            _ => (authority, 8080),
        };
        let host = host.trim_start_matches('[').trim_end_matches(']');
        let mut c = Client::with_connector(
            Box::new(Tcp {
                host: host.to_string(),
                port,
            }),
            authority,
        );
        c.token = token_from_env(std::env::var(TOKEN_ENV).ok())?;
        Ok(c)
    }

    pub(crate) fn with_connector(connector: Box<dyn Connector>, host: &str) -> Client {
        Client {
            connector,
            host: host.to_string(),
            token: None,
            timeout: DEFAULT_TIMEOUT,
            check_version: true,
            checked: AtomicBool::new(false),
        }
    }

    /// Use this bearer token (instead of `FVCTL_TOKEN`).
    pub fn with_token(mut self, token: &str) -> Result<Client> {
        check_token(token)?;
        self.token = Some(Token(token.to_string()));
        Ok(self)
    }

    /// Send no token (a caller on the management VM's loopback interface needs none).
    pub fn without_token(mut self) -> Client {
        self.token = None;
        self
    }

    /// Time a request may take (default 60 s); uploads and waits have their own.
    pub fn with_timeout(mut self, t: Duration) -> Client {
        self.timeout = t;
        self
    }

    /// Do not ask the server for its API version before the first call.
    pub fn skip_version_check(mut self) -> Client {
        self.check_version = false;
        self
    }

    /// Does the client send a token?
    pub fn has_token(&self) -> bool {
        self.token.is_some()
    }

    // ---- the transport --------------------------------------------------------------------------------------------

    fn exchange(
        &self,
        method: &str,
        target: &str,
        body: Body<'_>,
        timeout: Duration,
    ) -> Result<Response> {
        let mut s = self.connector.connect(timeout).map_err(Error::Io)?;
        s.set_timeout(timeout).map_err(Error::Io)?;
        let req = Request {
            method,
            target,
            host: &self.host,
            token: self.token.as_ref().map(|t| t.0.as_str()),
        };
        Ok(http::round_trip(&mut *s, &req, body)?)
    }

    /// One call: version check first, then the request; an error status becomes [`Error::Api`].
    fn call(
        &self,
        method: &str,
        target: &str,
        body: Body<'_>,
        timeout: Duration,
    ) -> Result<Response> {
        self.ensure_version()?;
        let r = self.exchange(method, target, body, timeout)?;
        if r.status >= 400 {
            return Err(api_error(&r));
        }
        Ok(r)
    }

    fn ensure_version(&self) -> Result<()> {
        if self.check_version && !self.checked.load(Ordering::Acquire) {
            self.check_version_now()?;
        }
        Ok(())
    }

    fn get<T: DeserializeOwned>(&self, target: &str) -> Result<T> {
        decode(&self.call("GET", target, Body::None, self.timeout)?)
    }

    fn send<T: DeserializeOwned>(
        &self,
        method: &str,
        target: &str,
        body: &impl Serialize,
        timeout: Duration,
    ) -> Result<(u16, T)> {
        let b = serde_json::to_vec(body).map_err(|e| Error::Invalid(e.to_string()))?;
        let r = self.call(method, target, Body::Json(b), timeout)?;
        Ok((r.status, decode(&r)?))
    }

    // ---- requests as they are ------------------------------------------------------------------------------------

    /// Send `method target` (path and query, as the server sees them) with an optional JSON `body`, and return the
    /// reply as it came. For tools that pass the server's reply on unchanged, such as the `fvctl` command line;
    /// programs should use the typed methods. An error status is a [`Reply`] too, not an [`Error::Api`], and there is
    /// no version check: call [`Client::check_version_now`] first. `target` must start with `/` and have no white space
    /// or control characters ([`Error::Invalid`] otherwise); it is not percent-encoded.
    pub fn request(&self, method: &str, target: &str, body: Option<&[u8]>) -> Result<Reply> {
        let body = match body {
            Some(b) => Body::Json(b.to_vec()),
            None => Body::None,
        };
        let r = self.exchange(
            check_method(method)?,
            check_target(target)?,
            body,
            self.timeout,
        )?;
        Ok(Reply {
            status: r.status,
            body: r.body,
        })
    }

    /// [`Client::request`] with a body of exactly `len` bytes streamed from `data` (`application/octet-stream`), with
    /// the upload time limit: `PUT /images/{name}` as it is.
    pub fn request_stream(
        &self,
        method: &str,
        target: &str,
        data: &mut dyn Read,
        len: u64,
    ) -> Result<Reply> {
        let r = self.exchange(
            check_method(method)?,
            check_target(target)?,
            Body::Stream(data, len),
            UPLOAD_TIMEOUT.max(self.timeout),
        )?;
        Ok(Reply {
            status: r.status,
            body: r.body,
        })
    }

    // ---- version ---------------------------------------------------------------------------------------------------

    /// `GET /version`, without the check.
    pub fn version(&self) -> Result<api::Version> {
        let r = self.exchange("GET", "/version", Body::None, self.timeout)?;
        if r.status >= 400 {
            return Err(api_error(&r));
        }
        decode(&r)
    }

    /// Ask the server for its API version now; [`Error::Version`] if it is not [`API_VERSION`]. Calls do this once
    /// on their own unless [`Client::skip_version_check`] was used.
    pub fn check_version_now(&self) -> Result<api::Version> {
        let v = self.version()?;
        if v.api != Some(API_VERSION) {
            return Err(Error::Version {
                server: v.api,
                client: API_VERSION,
            });
        }
        self.checked.store(true, Ordering::Release);
        Ok(v)
    }

    /// Wait until the API answers `GET /version` (a machine that is still booting), polling every 2 s.
    pub fn wait_until_up(&self, timeout: Duration) -> Result<api::Version> {
        let end = Instant::now() + timeout;
        loop {
            let left = end.saturating_duration_since(Instant::now());
            match self.exchange(
                "GET",
                "/version",
                Body::None,
                left.clamp(Duration::from_millis(100), Duration::from_secs(5)),
            ) {
                Ok(r) if r.status == 200 => return decode(&r),
                Ok(_) | Err(Error::Io(_)) | Err(Error::Protocol(_))
                    if Instant::now() + Duration::from_secs(2) < end =>
                {
                    std::thread::sleep(Duration::from_secs(2))
                }
                Ok(r) => return Err(api_error(&r)),
                Err(e) => return Err(e),
            }
        }
    }

    // ---- hypervisor ----------------------------------------------------------------------------------------------

    /// `GET /stats`.
    pub fn stats(&self) -> Result<api::Stats> {
        self.get("/stats")
    }

    /// `GET /logs`: the daemon's recent log lines.
    pub fn logs(&self) -> Result<Vec<String>> {
        Ok(self.get::<api::Logs>("/logs")?.lines)
    }

    /// `GET /hvlog?offset=N`: the hypervisor's log of this boot from `offset`.
    pub fn hvlog(&self, offset: u64) -> Result<api::LogChunk> {
        self.get(&format!("/hvlog?offset={offset}"))
    }

    /// `GET /hvlog/prev?offset=N`: the hypervisor's log of the previous boot (404 if there is none).
    pub fn hvlog_prev(&self, offset: u64) -> Result<api::LogChunk> {
        self.get(&format!("/hvlog/prev?offset={offset}"))
    }

    /// `GET /volumes` (always empty for now).
    pub fn volumes(&self) -> Result<api::Volumes> {
        self.get("/volumes")
    }

    /// `POST /reset`: warm-reset the whole machine. Every VM is gone.
    pub fn reset(&self) -> Result<()> {
        self.call("POST", "/reset", Body::None, self.timeout)
            .map(drop)
    }

    /// `POST /restart`: restart the management VM after the reply (`None`: the planned restart).
    pub fn restart(&self, mode: Option<api::RestartMode>) -> Result<()> {
        let _: (u16, api::RestartRequested) =
            self.send("POST", "/restart", &api::Restart { mode }, self.timeout)?;
        Ok(())
    }

    // ---- VMs -----------------------------------------------------------------------------------------------------

    /// `GET /vms`.
    pub fn vms(&self) -> Result<Vec<api::Vm>> {
        self.get("/vms")
    }

    /// `GET /vms/{id}`.
    pub fn vm(&self, id: u32) -> Result<api::Vm> {
        self.get(&format!("/vms/{id}"))
    }

    /// `POST /vms`: create and start a VM.
    pub fn create_vm(&self, spec: &api::CreateVm) -> Result<api::Created> {
        Ok(self.send("POST", "/vms", spec, self.timeout)?.1)
    }

    /// `DELETE /vms/{id}`: stop and destroy a VM (a template too).
    pub fn destroy(&self, id: u32) -> Result<()> {
        self.call("DELETE", &format!("/vms/{id}"), Body::None, self.timeout)
            .map(drop)
    }

    /// `GET /vms/{id}/console?offset=N`.
    pub fn console(&self, id: u32, offset: u64) -> Result<api::Console> {
        self.get(&format!("/vms/{id}/console?offset={offset}"))
    }

    /// `POST /vms/{id}/fork`: fork a VM's snapshot and return at once.
    pub fn fork(&self, id: u32, spec: &api::Fork) -> Result<api::Forked> {
        Ok(self
            .send("POST", &format!("/vms/{id}/fork"), spec, self.timeout)?
            .1)
    }

    /// `POST /vms/{id}/fork?wait=ready&timeout_s=N`: fork and wait until the fork's agent is ready.
    /// [`Error::NotReady`] if it was not ready within `wait` (the fork exists).
    pub fn fork_ready(&self, id: u32, spec: &api::Fork, wait: Duration) -> Result<api::Forked> {
        self.fork_wait(&format!("/vms/{id}/fork"), spec, wait)
    }

    fn fork_wait(&self, path: &str, spec: &api::Fork, wait: Duration) -> Result<api::Forked> {
        let secs = wait.as_secs().clamp(1, 600);
        let (status, f): (u16, api::Forked) = self.send(
            "POST",
            &format!("{path}?wait=ready&timeout_s={secs}"),
            spec,
            Duration::from_secs(secs) + WAIT_SLACK,
        )?;
        if status != 201 || f.ready == Some(false) {
            return Err(Error::NotReady { id: f.id });
        }
        Ok(f)
    }

    // ---- sandboxes ------------------------------------------------------------------------------------------------

    /// `POST /vms/{id}/exec`: run a command in a sandbox and wait for its end. The output is cut at
    /// [`api::EXEC_OUTPUT_MAX`]; [`Client::exec_stream`] has all of it.
    pub fn exec(&self, id: u32, cmd: &api::Exec) -> Result<api::ExecResult> {
        let t = exec_time(cmd);
        Ok(self.send("POST", &format!("/vms/{id}/exec"), cmd, t)?.1)
    }

    /// `POST /vms/{id}/exec?stream=1`: run a command and get its output as it comes. With `destroy` the server destroys
    /// the VM when the command has ended or this client is gone. Dropping the stream ends the command.
    ///
    /// This returns when the request was sent; what the server refuses is the stream's first item ([`Error::Api`]).
    pub fn exec_stream(&self, id: u32, cmd: &api::Exec, destroy: bool) -> Result<ExecStream> {
        self.ensure_version()?;
        let timeout = exec_time(cmd);
        let body = serde_json::to_vec(cmd).map_err(|e| Error::Invalid(e.to_string()))?;
        let mut s = self.connector.connect(self.timeout).map_err(Error::Io)?;
        s.set_timeout(timeout).map_err(Error::Io)?;
        let closer = s.closer().map_err(Error::Io)?;
        let target = format!(
            "/vms/{id}/exec?stream=1{}",
            if destroy { "&destroy=1" } else { "" }
        );
        let req = Request {
            method: "POST",
            target: &target,
            host: &self.host,
            token: self.token.as_ref().map(|t| t.0.as_str()),
        };
        http::send_only(&mut *s, &req, Body::Json(body))?;
        Ok(ExecStream {
            state: Output::Sent(s),
            closer: Arc::new(closer),
        })
    }

    /// `PUT /vms/{id}/files`: write a file in a sandbox, with the octal permissions `mode`. Missing directories are made.
    pub fn write_file(
        &self,
        id: u32,
        path: &str,
        data: &[u8],
        mode: u32,
    ) -> Result<api::FileStored> {
        let target = format!("{}&mode={mode:o}", file_target(id, path)?);
        let (len, mut data) = (data.len() as u64, data);
        let t = UPLOAD_TIMEOUT.max(self.timeout);
        decode(&self.call("PUT", &target, Body::Stream(&mut data, len), t)?)
    }

    /// `GET /vms/{id}/files`: read a file of a sandbox, at most [`api::FILE_MAX`] bytes.
    pub fn read_file(&self, id: u32, path: &str) -> Result<Vec<u8>> {
        let t = UPLOAD_TIMEOUT.max(self.timeout);
        Ok(self
            .call("GET", &file_target(id, path)?, Body::None, t)?
            .body)
    }

    // ---- templates -----------------------------------------------------------------------------------------------

    /// `GET /templates`: VMs with a snapshot.
    pub fn templates(&self) -> Result<Vec<api::Vm>> {
        self.get("/templates")
    }

    /// `POST /templates?timeout_s=N`: create a VM that is snapshotted when its guest reports ready, and wait for the
    /// snapshot. [`Error::NotReady`] if it did not come within `wait` (the VM exists).
    pub fn create_template(&self, spec: &api::CreateVm, wait: Duration) -> Result<api::Created> {
        let secs = wait.as_secs().clamp(1, 600);
        let (status, c): (u16, api::Created) = self.send(
            "POST",
            &format!("/templates?timeout_s={secs}"),
            spec,
            Duration::from_secs(secs) + WAIT_SLACK,
        )?;
        if status != 201 || c.snapshot == Some(false) {
            return Err(Error::NotReady { id: c.id });
        }
        Ok(c)
    }

    /// `POST /templates/{id}/fork?wait=ready&timeout_s=N`: fork a template and wait until the fork's agent is ready.
    /// [`Error::NotReady`] if it was not ready within `wait` (the fork exists); 404 if `id` has no snapshot (yet).
    pub fn fork_template(&self, id: u32, spec: &api::Fork, wait: Duration) -> Result<api::Forked> {
        self.fork_wait(&format!("/templates/{id}/fork"), spec, wait)
    }

    /// `DELETE /templates/{id}` (404 if `id` is not a template).
    pub fn delete_template(&self, id: u32) -> Result<()> {
        self.call(
            "DELETE",
            &format!("/templates/{id}"),
            Body::None,
            self.timeout,
        )
        .map(drop)
    }

    // ---- images --------------------------------------------------------------------------------------------------

    /// `GET /images`.
    pub fn images(&self) -> Result<Vec<api::Image>> {
        self.get("/images")
    }

    /// `PUT /images/{name}`: store `len` bytes read from `data` as a sealed image. The body is streamed; `data` must
    /// yield exactly `len` bytes.
    pub fn upload_image(
        &self,
        name: &str,
        data: &mut dyn Read,
        len: u64,
    ) -> Result<api::ImageStored> {
        let target = format!("/images/{}", segment(name)?);
        let r = self.call(
            "PUT",
            &target,
            Body::Stream(data, len),
            UPLOAD_TIMEOUT.max(self.timeout),
        )?;
        decode(&r)
    }

    /// Upload the file at `path` as `name` unless a sealed image of that name and size is there already.
    pub fn ensure_image(&self, name: &str, path: &std::path::Path) -> Result<api::Image> {
        let mut f = std::fs::File::open(path).map_err(Error::Io)?;
        let size = f.metadata().map_err(Error::Io)?.len();
        if let Some(i) = self
            .images()?
            .into_iter()
            .find(|i| i.name == name && i.sealed && i.size == size)
        {
            return Ok(i);
        }
        let s = self.upload_image(name, &mut f, size)?;
        Ok(api::Image {
            id: s.id,
            name: s.name,
            size: s.size,
            written: s.size,
            sealed: true,
        })
    }

    /// `DELETE /images/{name}`.
    pub fn delete_image(&self, name: &str) -> Result<()> {
        let target = format!("/images/{}", segment(name)?);
        self.call("DELETE", &target, Body::None, self.timeout)
            .map(drop)
    }
}

/// How long to wait for a command: its own limit, and time for the server to notice.
fn exec_time(cmd: &api::Exec) -> Duration {
    let t = cmd.timeout_s.unwrap_or(api::EXEC_TIMEOUT_S);
    Duration::from_secs(t.min(api::EXEC_TIMEOUT_MAX_S)) + WAIT_SLACK
}

/// The target of a file in a sandbox, its path percent-encoded.
fn file_target(id: u32, path: &str) -> Result<String> {
    if !path.starts_with('/') || path.contains('\0') {
        return Err(Error::Invalid(format!("{path:?}: not an absolute path")));
    }
    let mut t = format!("/vms/{id}/files?path=");
    for b in path.bytes() {
        if b.is_ascii_alphanumeric() || b"/._-".contains(&b) {
            t.push(b as char);
        } else {
            t += &format!("%{b:02X}");
        }
    }
    Ok(t)
}

/// The output of a running command ([`Client::exec_stream`]), an [`api::ExecEvent`] at a time. The last one is `Exit` or
/// `Error`; a stream that breaks before it yields an [`Error`].
pub struct ExecStream {
    state: Output,
    closer: Arc<http::Closer>,
}

enum Output {
    /// the server has not answered: a command may be silent for long
    Sent(Box<dyn http::Stream>),
    Lines(BufReader<http::Chunks<BufReader<Box<dyn http::Stream>>>>),
    Ended,
}

impl fmt::Debug for ExecStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ExecStream")
    }
}

/// Ends a command from another thread ([`ExecStream::canceller`]).
#[derive(Clone)]
pub struct Canceller(Arc<http::Closer>);

impl fmt::Debug for Canceller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Canceller")
    }
}

impl Canceller {
    /// Close the connection: the server kills the command, and the stream yields an error.
    pub fn cancel(&self) {
        (self.0)()
    }
}

impl ExecStream {
    /// A handle that ends this command.
    pub fn canceller(&self) -> Canceller {
        Canceller(self.closer.clone())
    }
}

impl Iterator for ExecStream {
    type Item = Result<api::ExecEvent>;

    fn next(&mut self) -> Option<Self::Item> {
        // ended, unless the end of this function says otherwise
        let mut lines = match std::mem::replace(&mut self.state, Output::Ended) {
            Output::Ended => return None,
            Output::Lines(l) => l,
            Output::Sent(s) => match http::read_started(s) {
                Ok(http::Started::Chunked(c)) => BufReader::new(c),
                Ok(http::Started::Whole(r)) if r.status >= 400 => return Some(Err(api_error(&r))),
                Ok(http::Started::Whole(_)) => {
                    return Some(Err(Error::Protocol("not a stream".into())))
                }
                Err(e) => return Some(Err(e.into())),
            },
        };
        let r = read_event(&mut lines);
        if matches!(r, Ok(api::ExecEvent::Stdout(_) | api::ExecEvent::Stderr(_))) {
            self.state = Output::Lines(lines);
        }
        Some(r)
    }
}

fn read_event(lines: &mut impl BufRead) -> Result<api::ExecEvent> {
    /// More than the longest line: one frame of the sandbox in base64.
    const MAX_LINE: u64 = 1 << 20;
    let mut line = Vec::new();
    lines
        .take(MAX_LINE)
        .read_until(b'\n', &mut line)
        .map_err(Error::Io)?;
    if !line.ends_with(b"\n") {
        return Err(Error::Protocol("the output ended without a result".into()));
    }
    serde_json::from_slice(&line).map_err(|e| Error::Protocol(e.to_string()))
}

fn decode<T: DeserializeOwned>(r: &Response) -> Result<T> {
    serde_json::from_slice(&r.body).map_err(|e| {
        Error::Protocol(format!(
            "HTTP {}: {e}: {}",
            r.status,
            String::from_utf8_lossy(&r.body[..r.body.len().min(200)])
        ))
    })
}

fn api_error(r: &Response) -> Error {
    let message = match serde_json::from_slice::<api::ErrorReply>(&r.body) {
        Ok(e) => e.error,
        Err(_) => String::from_utf8_lossy(&r.body[..r.body.len().min(1000)])
            .trim()
            .to_string(),
    };
    Error::Api {
        status: r.status,
        message,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::Stream;
    use std::io;
    use std::sync::Mutex;

    /// A connection that replies with canned bytes and keeps what was written to it.
    struct Fake {
        replies: Arc<Mutex<Vec<Vec<u8>>>>,
        sent: Arc<Mutex<Vec<Vec<u8>>>>,
    }

    struct Conn {
        reply: io::Cursor<Vec<u8>>,
        sent: Arc<Mutex<Vec<Vec<u8>>>>,
        idx: usize,
    }

    impl Read for Conn {
        fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
            self.reply.read(b)
        }
    }
    impl io::Write for Conn {
        fn write(&mut self, b: &[u8]) -> io::Result<usize> {
            self.sent.lock().unwrap()[self.idx].extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    impl Stream for Conn {
        fn set_timeout(&mut self, _: Duration) -> io::Result<()> {
            Ok(())
        }
    }
    impl Connector for Fake {
        fn connect(&self, _: Duration) -> io::Result<Box<dyn Stream>> {
            let mut r = self.replies.lock().unwrap();
            if r.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "no more replies",
                ));
            }
            let mut s = self.sent.lock().unwrap();
            s.push(Vec::new());
            Ok(Box::new(Conn {
                reply: io::Cursor::new(r.remove(0)),
                sent: self.sent.clone(),
                idx: s.len() - 1,
            }))
        }
    }

    fn reply(status: u16, body: &str) -> Vec<u8> {
        format!(
            "HTTP/1.1 {status} X\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    /// A client whose connections answer `replies` in order; returns what was sent on each.
    fn client(replies: Vec<Vec<u8>>) -> (Client, Arc<Mutex<Vec<Vec<u8>>>>) {
        let sent = Arc::new(Mutex::new(Vec::new()));
        let c = Client::with_connector(
            Box::new(Fake {
                replies: Arc::new(Mutex::new(replies)),
                sent: sent.clone(),
            }),
            "192.0.2.10:8080",
        );
        (c, sent)
    }

    fn text(sent: &Arc<Mutex<Vec<Vec<u8>>>>, i: usize) -> String {
        String::from_utf8(sent.lock().unwrap()[i].clone()).unwrap()
    }

    const V1: &str = r#"{"abi":"0x50000","api":1}"#;

    #[test]
    fn request_line_headers_and_body() {
        let (c, sent) = client(vec![
            reply(200, V1),
            reply(201, r#"{"id":7,"ip":"10.200.0.2"}"#),
        ]);
        let c = c.with_token("s3cret").unwrap();
        let mut spec = api::CreateVm::new("k", "i");
        spec.net = true;
        let r = c.create_vm(&spec).unwrap();
        assert_eq!((r.id, r.ip), (7, Some("10.200.0.2".parse().unwrap())));
        assert_eq!(
            text(&sent, 0),
            "GET /version HTTP/1.1\r\nHost: 192.0.2.10:8080\r\nAuthorization: Bearer s3cret\r\nConnection: close\r\n\r\n"
        );
        let body = r#"{"kernel":"k","initramfs":"i","net":true}"#;
        assert_eq!(
            text(&sent, 1),
            format!("POST /vms HTTP/1.1\r\nHost: 192.0.2.10:8080\r\nAuthorization: Bearer s3cret\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
        );
    }

    #[test]
    fn the_version_is_checked_once_and_a_different_one_is_refused() {
        let (c, sent) = client(vec![reply(200, V1), reply(200, "[]"), reply(200, "[]")]);
        assert!(c.vms().unwrap().is_empty());
        assert!(c.images().unwrap().is_empty());
        assert_eq!(sent.lock().unwrap().len(), 3, "one version request in all");
        let (c, sent) = client(vec![reply(200, r#"{"abi":"0x50000","api":2}"#)]);
        let e = c.vms().unwrap_err();
        assert!(
            matches!(
                e,
                Error::Version {
                    server: Some(2),
                    client: 1
                }
            ),
            "{e:?}"
        );
        assert!(e.to_string().contains("API version 2"), "{e}");
        assert_eq!(sent.lock().unwrap().len(), 1, "nothing after the refusal");
        let (c, _) = client(vec![reply(200, r#"{"abi":"0x50000"}"#)]);
        let e = c.stats().unwrap_err();
        assert!(matches!(e, Error::Version { server: None, .. }));
        assert!(e.to_string().contains("older than API version 1"), "{e}");
        // without the check the old daemon is used as it is
        let (c, _) = client(vec![reply(200, "{\"lines\":[\"a\"]}")]);
        assert_eq!(c.skip_version_check().logs().unwrap(), ["a"]);
    }

    #[test]
    fn error_replies_carry_status_and_message() {
        let (c, _) = client(vec![
            reply(409, r#"{"error":"destroy: Busy"}"#),
            reply(502, "<html>bad gateway</html>"),
            reply(200, "not json"),
        ]);
        let c = c.skip_version_check();
        let e = c.destroy(3).unwrap_err();
        assert_eq!(e.status(), Some(409));
        assert!(matches!(&e, Error::Api { message, .. } if message == "destroy: Busy"));
        assert_eq!(e.to_string(), "HTTP 409: destroy: Busy");
        let e = c.vms().unwrap_err();
        assert!(
            matches!(&e, Error::Api { status: 502, message } if message == "<html>bad gateway</html>")
        );
        assert!(matches!(c.vms().unwrap_err(), Error::Protocol(_)));
        assert!(
            matches!(c.vms().unwrap_err(), Error::Io(_)),
            "connection refused"
        );
    }

    #[test]
    fn waits_that_time_out_are_not_ready_errors() {
        let (c, sent) = client(vec![
            reply(
                202,
                r#"{"id":9,"forked_from":4,"ip":null,"published":[],"ready":false}"#,
            ),
            reply(202, r#"{"id":4,"ip":null,"snapshot":false}"#),
            reply(
                201,
                r#"{"id":10,"forked_from":4,"ip":null,"published":[],"ready":true}"#,
            ),
        ]);
        let c = c.skip_version_check();
        let e = c
            .fork_template(4, &api::Fork::default(), Duration::from_secs(5))
            .unwrap_err();
        assert!(matches!(e, Error::NotReady { id: 9 }));
        assert!(text(&sent, 0)
            .starts_with("POST /templates/4/fork?wait=ready&timeout_s=5 HTTP/1.1\r\n"));
        assert!(text(&sent, 0).ends_with("\r\n\r\n{}"));
        let e = c
            .create_template(&api::CreateVm::new("k", "i"), Duration::from_secs(1000))
            .unwrap_err();
        assert!(matches!(e, Error::NotReady { id: 4 }));
        assert!(text(&sent, 1).starts_with("POST /templates?timeout_s=600 HTTP/1.1\r\n"));
        let f = c
            .fork_ready(4, &api::Fork::default(), Duration::from_secs(30))
            .unwrap();
        assert_eq!(f.id, 10);
        assert!(text(&sent, 2).starts_with("POST /vms/4/fork?wait=ready&timeout_s=30 "));
    }

    #[test]
    fn uploads_are_streamed_with_their_length() {
        let (c, sent) = client(vec![
            reply(201, r#"{"id":1,"name":"base","size":5}"#),
            reply(201, r#"{"id":1,"name":"x","size":5}"#),
        ]);
        let c = c.skip_version_check();
        let s = c.upload_image("base", &mut &b"hello"[..], 5).unwrap();
        assert_eq!((s.id, s.size), (1, 5));
        assert_eq!(
            text(&sent, 0),
            "PUT /images/base HTTP/1.1\r\nHost: 192.0.2.10:8080\r\nContent-Type: application/octet-stream\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello"
        );
        // a reader that ends early: an error, even though the server answered
        let e = c.upload_image("x", &mut &b"hel"[..], 5).unwrap_err();
        assert!(
            matches!(&e, Error::Io(io) if io.kind() == io::ErrorKind::UnexpectedEof),
            "{e:?}"
        );
        for bad in ["", "a b", "../x", "a?b", "a#b", "a%20b", "ä"] {
            assert!(
                matches!(
                    c.upload_image(bad, &mut &b""[..], 0),
                    Err(Error::Invalid(_))
                ),
                "{bad}"
            );
            assert!(
                matches!(c.delete_image(bad), Err(Error::Invalid(_))),
                "{bad}"
            );
        }
        assert_eq!(
            sent.lock().unwrap().len(),
            2,
            "bad names never reach the server"
        );
    }

    #[test]
    fn requests_as_they_are() {
        let (c, sent) = client(vec![
            reply(404, r#"{"error":"no such vm"}"#),
            reply(201, r#"{"id":1,"name":"x","size":3}"#),
            reply(200, "[]"),
        ]);
        // no version check, an error status is a reply
        let r = c.request("GET", "/vms/9", None).unwrap();
        assert_eq!(
            (r.status, r.body.as_slice()),
            (404, &br#"{"error":"no such vm"}"#[..])
        );
        assert_eq!(
            text(&sent, 0),
            "GET /vms/9 HTTP/1.1\r\nHost: 192.0.2.10:8080\r\nConnection: close\r\n\r\n"
        );
        let r = c
            .request_stream("PUT", "/images/x", &mut &b"abc"[..], 3)
            .unwrap();
        assert_eq!(r.status, 201);
        assert!(text(&sent, 1).ends_with("Content-Length: 3\r\nConnection: close\r\n\r\nabc"));
        c.request("POST", "/vms/2/fork?wait=ready", Some(b"{}"))
            .unwrap();
        assert!(text(&sent, 2).starts_with("POST /vms/2/fork?wait=ready HTTP/1.1\r\n"));
        assert!(text(&sent, 2).ends_with("Content-Length: 2\r\nConnection: close\r\n\r\n{}"));
        for (m, t) in [
            ("GET", "vms"),
            ("GET", "/vms/2 x"),
            ("GET", "/a\r\nX: y"),
            ("GET", "/a\tb"),
            ("get", "/vms"),
            ("G T", "/vms"),
            ("", "/vms"),
        ] {
            assert!(
                matches!(c.request(m, t, None), Err(Error::Invalid(_))),
                "{m} {t}"
            );
        }
        assert_eq!(
            sent.lock().unwrap().len(),
            3,
            "bad requests never reach the server"
        );
    }

    #[test]
    fn a_failed_connect_names_the_address() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);
        let c = Client::new(&format!("127.0.0.1:{port}")).unwrap();
        let e = c.request("GET", "/version", None).unwrap_err();
        let Error::Io(io) = &e else { panic!("{e:?}") };
        assert_eq!(io.kind(), io::ErrorKind::ConnectionRefused);
        assert!(
            e.to_string()
                .starts_with(&format!("connect 127.0.0.1:{port}: ")),
            "{e}"
        );
    }

    #[test]
    fn the_token_never_shows() {
        let (c, _) = client(vec![]);
        let c = c.with_token("tok-12345-secret").unwrap();
        assert!(c.has_token());
        let d = format!("{c:?} {c:#?}");
        assert!(
            !d.contains("tok-12345-secret") && d.contains("redacted"),
            "{d}"
        );
        assert!(!c.without_token().has_token());
        for bad in ["", "a b", "a\r\nX: y", "ä"] {
            let (c, _) = client(vec![]);
            let e = c.with_token(bad).unwrap_err();
            assert!(!e.to_string().contains(bad) || bad.is_empty());
        }
        // FVCTL_TOKEN: unset or empty is none; a bad one is refused without echoing it
        assert!(token_from_env(None).unwrap().is_none());
        assert!(token_from_env(Some(String::new())).unwrap().is_none());
        assert_eq!(
            token_from_env(Some("abc".into())).unwrap().unwrap().0,
            "abc"
        );
        let e = token_from_env(Some("x\ny-secret".into())).unwrap_err();
        assert!(!format!("{e} {e:?}").contains("secret"));
    }

    #[test]
    fn urls() {
        for (url, host) in [
            ("http://192.0.2.10:8080", "192.0.2.10:8080"),
            ("http://192.0.2.10:9000/", "192.0.2.10:9000"),
            ("192.0.2.10:8080", "192.0.2.10:8080"),
            ("http://localhost", "localhost"),
            ("http://[::1]:8080", "[::1]:8080"),
        ] {
            assert_eq!(Client::new(url).unwrap().host, host, "{url}");
        }
        for bad in [
            "https://192.0.2.10",
            "ftp://x",
            "http://",
            "http://h:x",
            "http://h/path",
            "http://u@h",
            "http://h:99999",
        ] {
            assert!(matches!(Client::new(bad), Err(Error::Invalid(_))), "{bad}");
        }
    }
}
