//! The owner record: what the daemon keeps about a worker in the hypervisor (ADR-042), so that a
//! restarted daemon can rebuild its table and the nft rules from `VM_LIST`.
//!
//! Text format `FV1|<name>|<egress>|<ip or ->`; `egress` is `allow`, `deny` or comma separated
//! `a.b.c.d/len`. A worker with a time to live or published ports has `FV2|<name>|<egress>|<ip or ->|<expiry>|<pubs>|<allow>`:
//! `expiry` is Unix seconds or `-`, `pubs` is `public>guest` pairs separated by commas or `-`, `allow` is the client list of the
//! publications (`a.b.c.d/len` separated by `;`) or `-` (ADR-050). The hypervisor never looks inside; the record is at most [`OWNER_MAX`] bytes.

use crate::access::Cidr;
use crate::api::Egress;
use fv_hypercall::{Owner, OWNER_MAX};
use std::net::Ipv4Addr;

pub const NAME_MAX: usize = 64;

/// Printable ASCII without the separator.
pub fn name_ok(name: &str) -> bool {
    name.len() <= NAME_MAX
        && name
            .bytes()
            .all(|b| (0x20..=0x7E).contains(&b) && b != b'|')
}

/// What a fork has besides name, egress and address: when it ends and which of its ports are published to whom.
#[derive(Debug, PartialEq, Eq, Default, Clone)]
pub struct Extra {
    /// Unix seconds (wall clock) at which the daemon destroys the VM
    pub expiry: Option<u64>,
    /// `(public port, port in the VM)`
    pub pubs: Vec<(u16, u16)>,
    /// who may connect to the public ports
    pub allow: Vec<Cidr>,
}

pub fn encode(name: &str, egress: &Egress, ip: Option<Ipv4Addr>) -> Result<Owner, String> {
    encode_ext(name, egress, ip, &Extra::default())
}

pub fn encode_ext(
    name: &str,
    egress: &Egress,
    ip: Option<Ipv4Addr>,
    x: &Extra,
) -> Result<Owner, String> {
    if !name_ok(name) {
        return Err(format!(
            "name: at most {NAME_MAX} printable ASCII characters, no `|`"
        ));
    }
    let eg = match egress {
        Egress::AllowAll => "allow".to_string(),
        Egress::DenyAll => "deny".to_string(),
        Egress::Allow(l) => l
            .iter()
            .map(|c| c.to_string())
            .collect::<Vec<_>>()
            .join(","),
    };
    let ip = ip.map_or("-".to_string(), |i| i.to_string());
    let text = if *x == Extra::default() {
        format!("FV1|{name}|{eg}|{ip}")
    } else {
        let ex = x.expiry.map_or("-".to_string(), |e| e.to_string());
        let pubs = if x.pubs.is_empty() {
            "-".to_string()
        } else {
            x.pubs
                .iter()
                .map(|(p, g)| format!("{p}>{g}"))
                .collect::<Vec<_>>()
                .join(",")
        };
        let allow = if x.allow.is_empty() {
            "-".to_string()
        } else {
            x.allow
                .iter()
                .map(|c| c.to_string())
                .collect::<Vec<_>>()
                .join(";")
        };
        format!("FV2|{name}|{eg}|{ip}|{ex}|{pubs}|{allow}")
    };
    Owner::new(text.as_bytes()).ok_or_else(|| {
        format!("egress, client and port lists too long: the owner record is limited to {OWNER_MAX} bytes")
    })
}

#[derive(Debug, PartialEq, Eq)]
pub struct Record {
    pub name: String,
    pub egress: Egress,
    pub ip: Option<Ipv4Addr>,
    pub extra: Extra,
}

/// `None` for an empty, foreign or damaged record (the caller fails closed).
pub fn decode(o: &Owner) -> Option<Record> {
    let t = std::str::from_utf8(o.as_bytes()).ok()?;
    let mut f = t.split('|');
    let v2 = match f.next()? {
        "FV1" => false,
        "FV2" => true,
        _ => return None,
    };
    let (name, eg, ip) = (f.next()?, f.next()?, f.next()?);
    let mut extra = Extra::default();
    if v2 {
        let (ex, pubs, allow) = (f.next()?, f.next()?, f.next()?);
        extra.expiry = match ex {
            "-" => None,
            e => Some(e.parse().ok()?),
        };
        if pubs != "-" {
            for p in pubs.split(',') {
                let (a, b) = p.split_once('>')?;
                extra.pubs.push((a.parse().ok()?, b.parse().ok()?));
            }
        }
        if allow != "-" {
            extra.allow = allow
                .split(';')
                .map(Cidr::parse)
                .collect::<Option<Vec<_>>>()?;
        }
    }
    if f.next().is_some() || !name_ok(name) {
        return None;
    }
    let egress = match eg {
        "allow" => Egress::AllowAll,
        "deny" => Egress::DenyAll,
        "" => return None,
        l => Egress::Allow(l.split(',').map(Cidr::parse).collect::<Option<Vec<_>>>()?),
    };
    let ip = match ip {
        "-" => None,
        i => Some(i.parse().ok()?),
    };
    Some(Record {
        name: name.to_string(),
        egress,
        ip,
        extra,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(s: &str) -> Cidr {
        Cidr::parse(s).unwrap()
    }

    #[test]
    fn roundtrip() {
        for (name, eg, ip) in [
            ("w1", Egress::AllowAll, Some("10.200.0.2".parse().unwrap())),
            ("a b.c-d_e", Egress::DenyAll, None),
            (
                "",
                Egress::Allow(vec![c("10.0.2.100/32"), c("192.168.0.0/16")]),
                Some("10.200.1.7".parse().unwrap()),
            ),
        ] {
            let o = encode(name, &eg, ip).unwrap();
            assert_eq!(
                decode(&o),
                Some(Record {
                    name: name.into(),
                    egress: eg,
                    ip,
                    extra: Extra::default()
                })
            );
        }
    }

    #[test]
    fn limits() {
        assert!(encode(&"x".repeat(NAME_MAX), &Egress::AllowAll, None).is_ok());
        assert!(encode(&"x".repeat(NAME_MAX + 1), &Egress::AllowAll, None).is_err());
        assert!(encode("a|b", &Egress::AllowAll, None).is_err());
        assert!(encode("tab\t", &Egress::AllowAll, None).is_err());
        assert!(encode("ünï", &Egress::AllowAll, None).is_err());
        // a long egress list does not fit: refused with a message, never truncated
        let many: Vec<Cidr> = (0..40).map(|i| c(&format!("10.{i}.0.0/16"))).collect();
        let e = encode("w", &Egress::Allow(many), None).unwrap_err();
        assert!(e.contains("too long"), "{e}");
        // the largest list that fits survives the round trip
        let mut fit = vec![];
        for i in 0..40u8 {
            fit.push(c(&format!("10.{i}.0.0/16")));
            if encode("w", &Egress::Allow(fit.clone()), None).is_err() {
                fit.pop();
                break;
            }
        }
        assert!(fit.len() > 10);
        let o = encode("w", &Egress::Allow(fit.clone()), None).unwrap();
        assert_eq!(decode(&o).unwrap().egress, Egress::Allow(fit));
    }

    #[test]
    fn v2_carries_expiry_ports_and_clients() {
        let x = Extra {
            expiry: Some(1_794_700_000),
            pubs: vec![(20000, 5432), (20001, 80)],
            allow: vec![c("10.0.2.2/32"), c("192.0.2.0/24")],
        };
        let ip: Option<Ipv4Addr> = Some("10.200.0.7".parse().unwrap());
        let o = encode_ext("db", &Egress::DenyAll, ip, &x).unwrap();
        assert!(o
            .as_bytes()
            .starts_with(b"FV2|db|deny|10.200.0.7|1794700000|20000>5432,20001>80|"));
        let r = decode(&o).unwrap();
        assert_eq!(
            (r.name.as_str(), r.egress, r.ip, r.extra),
            ("db", Egress::DenyAll, ip, x)
        );
        // a time to live alone, and nothing extra stays FV1
        let t = Extra {
            expiry: Some(5),
            ..Extra::default()
        };
        assert_eq!(
            decode(&encode_ext("t", &Egress::AllowAll, None, &t).unwrap())
                .unwrap()
                .extra,
            t
        );
        assert!(encode("t", &Egress::AllowAll, None)
            .unwrap()
            .as_bytes()
            .starts_with(b"FV1|"));
        // too many clients do not fit: refused, not truncated
        let many = Extra {
            allow: (0..40).map(|i| c(&format!("10.{i}.0.0/16"))).collect(),
            pubs: vec![(20000, 1)],
            expiry: None,
        };
        assert!(encode_ext("w", &Egress::DenyAll, None, &many)
            .unwrap_err()
            .contains("too long"));
        // damaged v2 records fail closed
        for bad in [
            &b"FV2|w|deny|-|x|-|-"[..],
            b"FV2|w|deny|-|-|20000|-",
            b"FV2|w|deny|-|-|a>b|-",
            b"FV2|w|deny|-|-|-|10.0.0.0/33",
            b"FV2|w|deny|-|-|-|-|extra",
        ] {
            assert_eq!(decode(&Owner::new(bad).unwrap()), None, "{bad:?}");
        }
    }

    #[test]
    fn garbage_is_none() {
        for bad in [
            &b""[..],
            b"FV2|w|allow|-",
            b"FV1|w|allow",
            b"FV1|w|allow|-|extra",
            b"FV1|w||-",
            b"FV1|w|10.0.0.0/33|-",
            b"FV1|w|allow|10.200.0",
            b"FV1|a\x01|allow|-",
            b"\xff\xfe",
        ] {
            assert_eq!(decode(&Owner::new(bad).unwrap()), None, "{bad:?}");
        }
    }
}
