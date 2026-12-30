//! One regular file in or out.

use crate::Refused;
use fv_exec::{read_message, write_message, ErrorKind, Message, MAX_PAYLOAD};
use std::ffi::OsStr;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

fn invalid(why: &str) -> Refused {
    Refused(ErrorKind::Invalid, why.into())
}

/// Write `size` bytes to `path`: into a new file next to it that then takes its name, so nobody sees half a file and a
/// cut transfer leaves the old one. Missing directories are made.
pub fn put(rd: &mut impl Read, path: &[u8], mode: u32, size: u64) -> Result<u64, Refused> {
    static N: AtomicU32 = AtomicU32::new(0);
    let path = Path::new(OsStr::from_bytes(path));
    let (Some(dir), Some(_)) = (path.parent(), path.file_name()) else {
        return Err(invalid("not a file name"));
    };
    if path.is_dir() {
        return Err(invalid("is a directory"));
    }
    fs::create_dir_all(dir)?;
    let tmp: PathBuf = dir.join(format!(".fv-put-{}", N.fetch_add(1, Ordering::Relaxed)));
    let r = (|| {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        let (mut left, mut buf) = (size, Vec::new());
        while left > 0 {
            match read_message(rd, &mut buf)? {
                Message::Data(d) if !d.is_empty() && d.len() as u64 <= left => {
                    f.write_all(d)?;
                    left -= d.len() as u64;
                }
                _ => return Err(invalid("expected the bytes of the file")),
            }
        }
        f.set_permissions(fs::Permissions::from_mode(mode & 0o7777))?;
        fs::rename(&tmp, path)?;
        Ok(size)
    })();
    if r.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    r
}

/// Send the file at `path`, at most `max` bytes.
pub fn get(w: &mut impl Write, path: &[u8], max: u64) -> Result<u64, Refused> {
    let path = Path::new(OsStr::from_bytes(path));
    let too_big = || Refused(ErrorKind::TooBig, format!("larger than {max} bytes"));
    let m = fs::metadata(path)?;
    if !m.is_file() {
        return Err(invalid("not a regular file"));
    }
    if m.len() > max {
        return Err(too_big());
    }
    // read to the end, whatever the size says: it is 0 in /proc, and the file may grow
    let mut f = fs::File::open(path)?;
    let (mut buf, mut sent) = (vec![0; MAX_PAYLOAD], 0u64);
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            return Ok(sent);
        }
        sent += n as u64;
        if sent > max {
            return Err(too_big());
        }
        write_message(w, &Message::Data(&buf[..n]))?;
    }
}
