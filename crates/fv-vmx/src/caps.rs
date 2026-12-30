//! VMX capability report, built from raw MSR values (pure → host-testable).

use crate::controls::*;
use core::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VmxCaps {
    pub revision: u32,
    pub true_controls: bool,
    pub vmcs_size: u32,
    pub pin: u64,
    pub procbased: u64,
    pub procbased2: u64,
    pub exit: u64,
    pub entry: u64,
    pub ept_vpid: u64,
    pub cr0_fixed0: u64,
    pub cr0_fixed1: u64,
    pub cr4_fixed0: u64,
    pub cr4_fixed1: u64,
    pub misc: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum CapError {
    /// (feature name)
    Missing(&'static str),
}

impl fmt::Display for CapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CapError::Missing(w) => write!(f, "required VMX feature missing: {w}"),
        }
    }
}

impl VmxCaps {
    /// `rd` reads an MSR. Secondary controls and EPT/VPID MSRs are only read when the
    /// primary controls allow the secondary-controls bit.
    pub fn from_msrs(mut rd: impl FnMut(u32) -> u64) -> VmxCaps {
        let basic = rd(MSR_VMX_BASIC);
        let tc = basic & (1 << 55) != 0;
        let pin = rd(if tc {
            MSR_VMX_TRUE_PINBASED
        } else {
            MSR_VMX_PINBASED
        });
        let procb = rd(if tc {
            MSR_VMX_TRUE_PROCBASED
        } else {
            MSR_VMX_PROCBASED
        });
        let exit = rd(if tc { MSR_VMX_TRUE_EXIT } else { MSR_VMX_EXIT });
        let entry = rd(if tc {
            MSR_VMX_TRUE_ENTRY
        } else {
            MSR_VMX_ENTRY
        });
        let (p2, ev) = if allowed1(procb) & proc::SECONDARY != 0 {
            (rd(MSR_VMX_PROCBASED2), rd(MSR_VMX_EPT_VPID_CAP))
        } else {
            (0, 0)
        };
        VmxCaps {
            revision: (basic & 0x7FFF_FFFF) as u32,
            true_controls: tc,
            vmcs_size: ((basic >> 32) & 0x1FFF) as u32,
            pin,
            procbased: procb,
            procbased2: p2,
            exit,
            entry,
            ept_vpid: ev,
            cr0_fixed0: rd(MSR_VMX_CR0_FIXED0),
            cr0_fixed1: rd(MSR_VMX_CR0_FIXED1),
            cr4_fixed0: rd(MSR_VMX_CR4_FIXED0),
            cr4_fixed1: rd(MSR_VMX_CR4_FIXED1),
            misc: rd(MSR_VMX_MISC),
        }
    }

    pub fn has_ept(&self) -> bool {
        allowed1(self.procbased2) & proc2::EPT != 0
    }
    pub fn has_vpid(&self) -> bool {
        allowed1(self.procbased2) & proc2::VPID != 0
    }
    pub fn has_unrestricted_guest(&self) -> bool {
        allowed1(self.procbased2) & proc2::UNRESTRICTED_GUEST != 0
    }
    pub fn has_preemption_timer(&self) -> bool {
        allowed1(self.pin) & pin::PREEMPTION_TIMER != 0
    }
    pub fn ept_2m(&self) -> bool {
        self.ept_vpid & (1 << 16) != 0
    }
    pub fn ept_1g(&self) -> bool {
        self.ept_vpid & (1 << 17) != 0
    }
    pub fn ept_wb(&self) -> bool {
        self.ept_vpid & (1 << 14) != 0
    }
    pub fn ept_walk4(&self) -> bool {
        self.ept_vpid & (1 << 6) != 0
    }
    pub fn ept_ad(&self) -> bool {
        self.ept_vpid & (1 << 21) != 0
    }
    pub fn invept_single(&self) -> bool {
        self.ept_vpid & (1 << 20) != 0 && self.ept_vpid & (1 << 25) != 0
    }
    pub fn invept_all(&self) -> bool {
        self.ept_vpid & (1 << 20) != 0 && self.ept_vpid & (1 << 26) != 0
    }
    pub fn invvpid_single(&self) -> bool {
        self.ept_vpid & (1 << 32) != 0 && self.ept_vpid & (1 << 41) != 0
    }
    pub fn invvpid_all(&self) -> bool {
        self.ept_vpid & (1 << 32) != 0 && self.ept_vpid & (1 << 42) != 0
    }

    /// Features Ferrovisor cannot run without (ADR-003). Fail fast with a clear message.
    pub fn check_required(&self) -> Result<(), CapError> {
        if allowed1(self.procbased) & proc::SECONDARY == 0 {
            return Err(CapError::Missing("secondary processor-based controls"));
        }
        if !self.has_ept() {
            return Err(CapError::Missing(
                "EPT (is nested EPT exposed by the outer hypervisor?)",
            ));
        }
        if !self.ept_walk4() || !self.ept_wb() {
            return Err(CapError::Missing(
                "4-level EPT walk with write-back memory type",
            ));
        }
        if !self.has_vpid() {
            return Err(CapError::Missing("VPID"));
        }
        if !self.has_unrestricted_guest() {
            return Err(CapError::Missing("unrestricted guest"));
        }
        if allowed1(self.procbased) & proc::USE_MSR_BITMAPS == 0
            || allowed1(self.procbased) & proc::USE_IO_BITMAPS == 0
        {
            return Err(CapError::Missing("MSR/I-O bitmaps"));
        }
        if allowed1(self.exit) & exit::ACK_INTR_ON_EXIT == 0 {
            return Err(CapError::Missing("acknowledge-interrupt-on-exit"));
        }
        if allowed1(self.exit) & (exit::LOAD_EFER | exit::SAVE_EFER)
            != (exit::LOAD_EFER | exit::SAVE_EFER)
            || allowed1(self.entry) & entry::LOAD_EFER == 0
        {
            return Err(CapError::Missing("EFER load/save controls"));
        }
        Ok(())
    }
}

impl fmt::Display for VmxCaps {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let y = |b: bool| if b { "yes" } else { "NO" };
        write!(
            f,
            "VMX caps: rev={:#x} true_ctls={} vmcs_size={} | EPT={} (2M={} 1G={} A/D={}) VPID={} unrestricted={} preempt_timer={} | INVEPT single={} all={} INVVPID single={} all={}",
            self.revision,
            y(self.true_controls),
            self.vmcs_size,
            y(self.has_ept()),
            y(self.ept_2m()),
            y(self.ept_1g()),
            y(self.ept_ad()),
            y(self.has_vpid()),
            y(self.has_unrestricted_guest()),
            y(self.has_preemption_timer()),
            y(self.invept_single()),
            y(self.invept_all()),
            y(self.invvpid_single()),
            y(self.invvpid_all()),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn good() -> HashMap<u32, u64> {
        let mut m = HashMap::new();
        m.insert(MSR_VMX_BASIC, (1u64 << 55) | (4096u64 << 32) | 0x12);
        m.insert(MSR_VMX_TRUE_PINBASED, 0xFFFF_FFFFu64 << 32);
        m.insert(MSR_VMX_TRUE_PROCBASED, 0xFFFF_FFFFu64 << 32);
        m.insert(MSR_VMX_TRUE_EXIT, 0xFFFF_FFFFu64 << 32);
        m.insert(MSR_VMX_TRUE_ENTRY, 0xFFFF_FFFFu64 << 32);
        m.insert(MSR_VMX_PROCBASED2, 0xFFFF_FFFFu64 << 32);
        m.insert(
            MSR_VMX_EPT_VPID_CAP,
            (1 << 6)
                | (1 << 14)
                | (1 << 16)
                | (1 << 17)
                | (1 << 20)
                | (1 << 25)
                | (1 << 26)
                | (1 << 32)
                | (1 << 41)
                | (1 << 42),
        );
        m
    }

    fn caps(m: &HashMap<u32, u64>) -> VmxCaps {
        VmxCaps::from_msrs(|n| *m.get(&n).unwrap_or(&0))
    }

    #[test]
    fn full_featured_cpu() {
        let c = caps(&good());
        assert_eq!(c.revision, 0x12);
        assert!(c.true_controls && c.has_ept() && c.has_vpid() && c.ept_1g() && c.invept_all());
        assert_eq!(c.check_required(), Ok(()));
        assert!(std::format!("{c}").contains("EPT=yes"));
    }

    #[test]
    fn nested_without_ept_is_reported() {
        let mut m = good();
        m.insert(
            MSR_VMX_PROCBASED2,
            (0xFFFF_FFFFu64 & !(proc2::EPT as u64)) << 32,
        );
        let e = caps(&m).check_required().unwrap_err();
        assert!(std::format!("{e}").contains("EPT"));
    }

    #[test]
    fn no_secondary_controls() {
        let mut m = good();
        m.insert(MSR_VMX_TRUE_PROCBASED, 0x7FFF_FFFFu64 << 32);
        assert!(matches!(
            caps(&m).check_required(),
            Err(CapError::Missing(_))
        ));
    }

    #[test]
    fn legacy_msrs_when_true_bit_clear() {
        let mut m = good();
        m.insert(MSR_VMX_BASIC, 0x12);
        m.insert(MSR_VMX_PINBASED, 0xFFFF_FFFFu64 << 32 | 0x16);
        let c = caps(&m);
        assert!(!c.true_controls);
        assert_eq!(c.pin & 0xFFFF_FFFF, 0x16);
    }
}
