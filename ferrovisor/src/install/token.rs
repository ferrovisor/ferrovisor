//! `ferrovisor token`: a new API token and the `mgmt_token=` line that makes the hypervisor ask for it.
//!
//! The hypervisor takes `mgmt_token=` as 64 lower-case hex digits: the SHA-256 of the exact bytes a client sends after
//! `Authorization: Bearer ` (docs/06-boot-arguments.md, ADR-049). The management daemon compares the hash of the
//! presented token with it, in constant time.

use super::sha256::{hex, sha256};
use std::io::Read;

/// Random bytes in a new token: 256 bits.
pub const TOKEN_BYTES: usize = 32;
/// Prefix of generated tokens: makes a token recognisable in a shell history or a secret scanner, and a token
/// cannot be mistaken for the 64 hex digits of its hash.
pub const TOKEN_PREFIX: &str = "fvt_";
/// Shortest token `token --hash` accepts, in characters. 32 characters of a 16-letter alphabet are 128 bits; a
/// generated token has 68.
pub const MIN_TOKEN_LEN: usize = 32;
/// Fewest distinct characters a token must have (rejects `aaaa...` and `abababab...`).
pub const MIN_DISTINCT: usize = 10;
/// Longest token (the hypervisor does not care; HTTP header sizes and shells do).
pub const MAX_TOKEN_LEN: usize = 256;

/// `n` bytes from the operating system's generator (`/dev/urandom`, which does not block once the kernel's pool is
/// seeded, and is the interface on Linux and the BSDs).
pub fn random_bytes(n: usize) -> Result<Vec<u8>, String> {
    let mut f = std::fs::File::open("/dev/urandom")
        .map_err(|e| format!("cannot open /dev/urandom: {e} (this tool needs a Unix system)"))?;
    let mut buf = vec![0u8; n];
    f.read_exact(&mut buf)
        .map_err(|e| format!("cannot read /dev/urandom: {e}"))?;
    Ok(buf)
}

/// A token from 32 given random bytes: the prefix and 64 hex digits, safe in any shell and header.
pub fn token_from_bytes(bytes: &[u8; TOKEN_BYTES]) -> String {
    format!("{TOKEN_PREFIX}{}", hex(bytes))
}

/// The `mgmt_token=` line for `token`.
pub fn mgmt_token_line(token: &str) -> String {
    format!("mgmt_token={}", hex(&sha256(token.as_bytes())))
}

/// A token read from standard input: one trailing line break is dropped; whatever else is left must be printable
/// ASCII without spaces (the daemon cuts a token at white space, `FVCTL_TOKEN` must be one word) and strong enough.
pub fn check_token(raw: &str) -> Result<&str, String> {
    let t = raw
        .strip_suffix("\r\n")
        .or_else(|| raw.strip_suffix('\n'))
        .unwrap_or(raw);
    if t.is_empty() {
        return Err("no token on standard input".into());
    }
    if let Some(c) = t.chars().find(|c| !c.is_ascii_graphic()) {
        return Err(format!(
            "the token has a character that is not printable ASCII without spaces ({c:?}); clients could not send it"
        ));
    }
    if t.len() > MAX_TOKEN_LEN {
        return Err(format!(
            "the token is longer than {MAX_TOKEN_LEN} characters"
        ));
    }
    if t.len() < MIN_TOKEN_LEN {
        return Err(format!(
            "the token is too weak: {} characters, at least {MIN_TOKEN_LEN} are required (`ferrovisor token` makes one with 256 bits)",
            t.len()
        ));
    }
    let mut seen: Vec<char> = t.chars().collect();
    seen.sort_unstable();
    seen.dedup();
    if seen.len() < MIN_DISTINCT {
        return Err(format!(
            "the token is too weak: only {} different characters, at least {MIN_DISTINCT} are required",
            seen.len()
        ));
    }
    Ok(t)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_token_is_long_and_shell_safe() {
        let t = token_from_bytes(&[0xab; 32]);
        assert_eq!(t.len(), 4 + 64);
        assert!(t.starts_with("fvt_") && t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'));
    }

    #[test]
    fn generated_tokens_always_pass_the_strength_check() {
        for _ in 0..500 {
            let b: [u8; TOKEN_BYTES] = random_bytes(TOKEN_BYTES).unwrap().try_into().unwrap();
            let t = token_from_bytes(&b);
            assert_eq!(check_token(&t), Ok(t.as_str()));
        }
    }

    #[test]
    fn random_bytes_differ() {
        let a = random_bytes(32).unwrap();
        let b = random_bytes(32).unwrap();
        assert_eq!(a.len(), 32);
        assert_ne!(a, b);
        assert!(a.iter().any(|&x| x != 0));
    }

    #[test]
    fn hash_line_is_the_sha256_of_the_token() {
        // sha256("abc")
        assert_eq!(
            mgmt_token_line("abc"),
            "mgmt_token=ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn weak_and_odd_tokens_are_refused() {
        let good = token_from_bytes(&std::array::from_fn(|i| (i * 8 + 3) as u8));
        // a line break is not part of the token; a generated token passes
        assert_eq!(check_token(&format!("{good}\n")), Ok(good.as_str()));
        assert_eq!(check_token(&format!("{good}\r\n")), Ok(good.as_str()));
        assert_eq!(check_token(&good), Ok(good.as_str()));
        let e = check_token("hunter2\n").unwrap_err();
        assert!(e.contains("too weak") && e.contains("7 characters"), "{e}");
        let e = check_token(&"a".repeat(64)).unwrap_err();
        assert!(e.contains("different characters"), "{e}");
        assert!(check_token("").unwrap_err().contains("no token"));
        assert!(check_token("\n").unwrap_err().contains("no token"));
        let e = check_token(&format!("{good} x")).unwrap_err();
        assert!(e.contains("printable ASCII"), "{e}");
        assert!(check_token(&format!("{good}\n\n")).is_err());
        assert!(check_token(&"Ab1".repeat(100))
            .unwrap_err()
            .contains("longer"));
    }
}
