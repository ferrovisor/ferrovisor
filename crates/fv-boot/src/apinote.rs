//! The bar at the bottom of the screen once the management VM is on the network: where the API is, and who may use it.

use alloc::{format, string::String};

/// The management VM's address on the uplink, from the last `FV-MGMT-DHCP…:` line of its console
/// (`guest/mgmt/init.sh`: `FV-MGMT-DHCP:     inet 192.0.2.10/24 brd …`).
pub fn uplink_addr(console: &str) -> Option<&str> {
    let line = console.lines().rfind(|l| l.contains("FV-MGMT-DHCP"))?;
    let addr = line.split("inet ").nth(1)?.split(['/', ' ']).next()?;
    let four = addr.split('.').count() == 4 && addr.split('.').all(|p| p.parse::<u8>().is_ok());
    four.then_some(addr)
}

/// Who may use the API on the uplink.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    /// no `mgmt_admin=`: nobody
    Closed,
    /// `mgmt_admin=` and `mgmt_token=`
    Token,
    /// `mgmt_admin=` only: everybody in those networks
    Open,
}

impl Access {
    pub fn new(admin: bool, token: bool) -> Self {
        match (admin, token) {
            (false, _) => Access::Closed,
            (true, true) => Access::Token,
            (true, false) => Access::Open,
        }
    }

    /// The bar's text; short enough for 80 columns.
    pub fn note(self, addr: &str) -> String {
        match self {
            Access::Closed => format!("{addr}: API closed (no mgmt_admin= in fv.cfg)"),
            Access::Token => format!("API http://{addr}:8080 (token needed)"),
            Access::Open => {
                format!("API http://{addr}:8080 OPEN, NO TOKEN: trusted networks only")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_last_address_counts() {
        let c = "x\r\nFV-MGMT-DHCP:     inet 192.0.2.10/24 brd 192.0.2.255 scope global uplink0\r\nFV-MGMT-NET-OK\r\n";
        assert_eq!(uplink_addr(c), Some("192.0.2.10"));
        let late = format!("{c}FV-MGMT-DHCP-LATE:     inet 192.0.2.11/24 scope global uplink0\r\n");
        assert_eq!(uplink_addr(&late), Some("192.0.2.11"));
        for bad in [
            "",
            "FV-MGMT-DHCP:",
            "FV-MGMT-DHCP: inet 1.2.3/8",
            "FV-MGMT-DHCP: inet 1.2.3.400/8",
            "inet 192.0.2.1/24",
        ] {
            assert_eq!(uplink_addr(bad), None, "{bad}");
        }
    }

    #[test]
    fn the_note_says_who_may_use_the_api() {
        assert_eq!(Access::new(true, false), Access::Open);
        assert_eq!(Access::new(true, true), Access::Token);
        assert_eq!(Access::new(false, true), Access::Closed);
        for a in [Access::Closed, Access::Token, Access::Open] {
            assert!(a.note("192.168.100.200").len() <= 78, "{a:?}");
        }
        assert!(Access::Open.note("192.0.2.1").contains("NO TOKEN"));
    }
}
