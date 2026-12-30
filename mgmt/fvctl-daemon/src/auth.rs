//! Bearer-token authentication of the management API (ADR-049): the hypervisor's boot arguments carry the SHA-256 of the token
//! (`mgmt_token=`), the daemon compares the hash of what a client sends in constant time. A request from the uplink without a
//! matching `Authorization: Bearer <token>` is refused (401) before its body is read. Callers on the loopback interface (the
//! management VM's own CLI) need no token: whoever is root in the management VM already owns it.

use std::net::IpAddr;

/// SHA-256 (FIPS 180-4): the function of the installation tool (`ferrovisor token`), so that the `mgmt_token=` line the
/// tool prints is the hash compared here. Host-tested against the NIST vectors in both places.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    ferrovisor::install::sha256(data)
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// A 64-digit lowercase hex string as 32 bytes.
pub fn parse_hash(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64
        || !s
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

/// Equal without an early exit.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

/// The token in an `Authorization` header value (`Bearer <token>`, scheme case-insensitive).
pub fn bearer(header: &str) -> Option<&str> {
    let (scheme, rest) = header.trim().split_once(char::is_whitespace)?;
    scheme
        .eq_ignore_ascii_case("bearer")
        .then(|| rest.trim())
        .filter(|t| !t.is_empty())
}

/// May this request go on? `hash` is the configured token hash (`None`: no token configured, the allow-list is all there is).
pub fn authorized(peer: Option<IpAddr>, header: Option<&str>, hash: Option<&[u8; 32]>) -> bool {
    let Some(hash) = hash else { return true };
    if peer.is_some_and(|p| p.is_loopback()) {
        return true;
    }
    header
        .and_then(bearer)
        .is_some_and(|t| ct_eq(&sha256(t.as_bytes()), hash))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_the_nist_vectors() {
        assert_eq!(
            hex(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex(&sha256(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        // a million 'a': several blocks, and the padding of a long message
        let m = vec![b'a'; 1_000_000];
        assert_eq!(
            hex(&sha256(&m)),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
        // every length around the block and padding boundaries agrees with itself (no panic)
        for n in 50..140 {
            let _ = sha256(&vec![7u8; n]);
        }
    }

    #[test]
    fn the_tools_token_line_is_what_the_daemon_compares() {
        let token = "fvt_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let line = ferrovisor::install::token::mgmt_token_line(token);
        let hash = parse_hash(line.strip_prefix("mgmt_token=").unwrap()).unwrap();
        assert!(authorized(
            Some("10.0.2.2".parse().unwrap()),
            Some(&format!("Bearer {token}")),
            Some(&hash)
        ));
    }

    #[test]
    fn hashes_parse_strictly() {
        let h = hex(&sha256(b"x"));
        assert_eq!(hex(&parse_hash(&h).unwrap()), h);
        for bad in ["", "abc", &h.to_uppercase(), &format!("{h}0"), &h[..63]] {
            assert!(parse_hash(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn bearer_header_and_decision() {
        assert_eq!(bearer("Bearer abc"), Some("abc"));
        assert_eq!(bearer("bearer   abc "), Some("abc"));
        for bad in ["", "Bearer", "Bearer  ", "Basic abc", "abc"] {
            assert_eq!(bearer(bad), None, "{bad}");
        }
        let hash = sha256(b"secret");
        let remote: Option<IpAddr> = Some("10.0.2.2".parse().unwrap());
        let local: Option<IpAddr> = Some("127.0.0.1".parse().unwrap());
        assert!(authorized(remote, Some("Bearer secret"), Some(&hash)));
        assert!(!authorized(remote, Some("Bearer secre"), Some(&hash)));
        assert!(!authorized(remote, Some("Bearer secrets"), Some(&hash)));
        assert!(!authorized(remote, Some("secret"), Some(&hash)));
        assert!(!authorized(remote, None, Some(&hash)));
        assert!(
            !authorized(None, None, Some(&hash)),
            "an unknown peer is a remote one"
        );
        assert!(
            authorized(local, None, Some(&hash)),
            "the local CLI needs no token"
        );
        assert!(authorized(remote, None, None), "no token configured");
        assert!(ct_eq(b"ab", b"ab") && !ct_eq(b"ab", b"ac") && !ct_eq(b"ab", b"a"));
    }
}
