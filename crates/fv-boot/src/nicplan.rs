//! Which NIC the management VM gets, and if none, why not (ADR-040).
//! Pure decision logic; the hypervisor fills in what it found (VT-d state, PCI scan, preflight
//! results) and prints the lines. The machine always comes up: "no NIC" is an outcome, not an error.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::args::NicArg;

/// What VT-d initialisation ended with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VtdState {
    On,
    /// `vtd=off` in the boot arguments
    OffByArg,
    /// no DMAR table / no DMA-remapping unit for PCI segment 0
    NoHardware,
    /// the unit was found but initialisation failed
    Failed(String),
}

/// An Ethernet controller (class 02:00) found on the PCI bus.
#[derive(Clone, Debug)]
pub struct NicCand {
    pub bdf: (u8, u8, u8),
    pub vendor: u16,
    pub device: u16,
    /// `Ok` if it can be passed through, else why not
    pub verdict: Result<(), String>,
}

pub struct NicInputs<'a> {
    pub sel: NicArg,
    pub vtd: &'a VtdState,
    /// PCI configuration space can be enumerated (ACPI MCFG present)
    pub pci_ok: bool,
    /// number of PCI functions found
    pub pci_functions: usize,
    pub cands: &'a [NicCand],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NicPlan {
    pub chosen: Option<(u8, u8, u8)>,
    /// why there is no NIC (None if one was chosen)
    pub reason: Option<String>,
    /// what to change in `fv.cfg` / firmware
    pub hint: Option<String>,
    /// `FV-NIC:` log lines, in order
    pub lines: Vec<String>,
    /// `reason_code` when there is no NIC (set by the caller, who owns the inputs)
    pub code: Option<&'static str>,
}

fn bdf_text(b: (u8, u8, u8)) -> String {
    format!("{:02x}:{:02x}.{}", b.0, b.1, b.2)
}

fn none(mut lines: Vec<String>, reason: String, hint: Option<String>) -> NicPlan {
    lines.push(format!(
        "FV-NIC: management VM starts WITHOUT NIC: {reason}"
    ));
    if let Some(h) = &hint {
        lines.push(format!("FV-NIC: hint: {h}"));
    }
    NicPlan {
        chosen: None,
        reason: Some(reason),
        hint,
        lines,
        code: None,
    }
}

/// Short code for the management kernel command line (`fvnonic=`): letters and dashes only.
pub fn reason_code(i: &NicInputs) -> &'static str {
    if i.sel == NicArg::None {
        "config-none"
    } else {
        match i.vtd {
            VtdState::OffByArg => "vtd-off",
            VtdState::NoHardware => "vtd-missing",
            VtdState::Failed(_) => "vtd-failed",
            VtdState::On if !i.pci_ok => "no-mcfg",
            VtdState::On if i.cands.is_empty() => "no-nic",
            VtdState::On => "not-assignable",
        }
    }
}

pub fn plan(i: &NicInputs) -> NicPlan {
    let mut lines = Vec::new();
    if i.sel == NicArg::None {
        return none(
            lines,
            "mgmt_nic=none".into(),
            Some("remove mgmt_nic=none (or set mgmt_nic=first) to pass an Ethernet controller through".into()),
        );
    }
    match i.vtd {
        VtdState::On => {}
        VtdState::OffByArg => {
            return none(
                lines,
                "VT-d is off (vtd=off), NIC passthrough needs DMA remapping".into(),
                Some("remove vtd=off from fv.cfg".into()),
            )
        }
        VtdState::NoHardware => {
            return none(
                lines,
                "no VT-d DMA remapping unit found (no DMAR table or no unit for PCI segment 0)"
                    .into(),
                Some("enable Intel VT-d / IOMMU in the firmware setup".into()),
            )
        }
        VtdState::Failed(e) => {
            return none(
                lines,
                format!("VT-d initialisation failed: {e}"),
                Some("see the 'vtd:' lines above; try vtd=trace, or update the firmware".into()),
            )
        }
    }
    if !i.pci_ok {
        return none(
            lines,
            "PCI configuration space cannot be enumerated (no ACPI MCFG table)".into(),
            Some("the firmware must provide an ACPI MCFG table".into()),
        );
    }
    for c in i.cands {
        match &c.verdict {
            Ok(()) => lines.push(format!(
                "FV-NIC: {} {:04x}:{:04x} ethernet eligible",
                bdf_text(c.bdf),
                c.vendor,
                c.device
            )),
            Err(why) => lines.push(format!(
                "FV-NIC: {} {:04x}:{:04x} ethernet rejected: {why}",
                bdf_text(c.bdf),
                c.vendor,
                c.device
            )),
        }
    }
    if i.cands.is_empty() {
        return none(
            lines,
            format!(
                "no Ethernet controller (PCI class 02:00) among {} PCI function(s)",
                i.pci_functions
            ),
            Some("check that the NIC is present and enabled in the firmware; pci=census lists every PCI function".into()),
        );
    }
    let found: Vec<String> = i.cands.iter().map(|c| bdf_text(c.bdf)).collect();
    let pick = match i.sel {
        NicArg::At { bus, dev, func } => match i.cands.iter().find(|c| c.bdf == (bus, dev, func)) {
            Some(c) => Some(c),
            None => {
                return none(
                    lines,
                    format!(
                        "mgmt_nic={} is not an Ethernet controller on this machine",
                        bdf_text((bus, dev, func))
                    ),
                    Some(format!(
                    "Ethernet controllers found: {}; set mgmt_nic=<one of them> or mgmt_nic=first",
                    found.join(", ")
                )),
                )
            }
        },
        _ => i.cands.iter().find(|c| c.verdict.is_ok()),
    };
    match pick {
        Some(c) if c.verdict.is_ok() => {
            lines.push(format!(
                "FV-NIC: passing {} {:04x}:{:04x} to the management VM",
                bdf_text(c.bdf),
                c.vendor,
                c.device
            ));
            NicPlan {
                chosen: Some(c.bdf),
                reason: None,
                hint: None,
                lines,
                code: None,
            }
        }
        other => {
            let why = other
                .and_then(|c| c.verdict.clone().err())
                .or_else(|| i.cands[0].verdict.clone().err())
                .unwrap_or_default();
            none(
                lines,
                format!("no Ethernet controller can be passed through ({why})"),
                Some(format!(
                    "candidates: {}; a NIC covered by an RMRR or with BARs on guest memory cannot be assigned, use another NIC",
                    found.join(", ")
                )),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cand(b: (u8, u8, u8), v: Result<(), &str>) -> NicCand {
        NicCand {
            bdf: b,
            vendor: 0x8086,
            device: 0x15f2,
            verdict: v.map_err(String::from),
        }
    }
    fn inputs<'a>(sel: NicArg, vtd: &'a VtdState, cands: &'a [NicCand]) -> NicInputs<'a> {
        NicInputs {
            sel,
            vtd,
            pci_ok: true,
            pci_functions: 12,
            cands,
        }
    }

    #[test]
    fn first_eligible_is_chosen() {
        let c = [cand((1, 0, 0), Err("RMRR")), cand((3, 0, 0), Ok(()))];
        let p = plan(&inputs(NicArg::First, &VtdState::On, &c));
        assert_eq!(p.chosen, Some((3, 0, 0)));
        assert!(p.reason.is_none());
        assert!(p.lines[0].contains("01:00.0 8086:15f2 ethernet rejected: RMRR"));
        assert!(p.lines.last().unwrap().contains("passing 03:00.0"));
    }

    #[test]
    fn explicit_bdf() {
        let c = [cand((1, 0, 0), Ok(())), cand((3, 0, 0), Ok(()))];
        let p = plan(&inputs(
            NicArg::At {
                bus: 3,
                dev: 0,
                func: 0,
            },
            &VtdState::On,
            &c,
        ));
        assert_eq!(p.chosen, Some((3, 0, 0)));
        let p = plan(&inputs(
            NicArg::At {
                bus: 9,
                dev: 0,
                func: 0,
            },
            &VtdState::On,
            &c,
        ));
        assert_eq!(p.chosen, None);
        assert!(p.reason.unwrap().contains("mgmt_nic=09:00.0"));
        assert!(p.hint.unwrap().contains("01:00.0, 03:00.0"));
        // an explicit but rejected NIC is not replaced by another one
        let c = [cand((1, 0, 0), Err("RMRR")), cand((3, 0, 0), Ok(()))];
        let p = plan(&inputs(
            NicArg::At {
                bus: 1,
                dev: 0,
                func: 0,
            },
            &VtdState::On,
            &c,
        ));
        assert_eq!(p.chosen, None);
        assert!(p.reason.unwrap().contains("RMRR"));
    }

    #[test]
    fn every_reason_has_text_hint_and_code() {
        let c = [cand((3, 0, 0), Ok(()))];
        let none_c: [NicCand; 0] = [];
        let failed = VtdState::Failed("queued invalidation".into());
        let cases = [
            (
                inputs(NicArg::None, &VtdState::On, &c),
                "mgmt_nic=none",
                "config-none",
            ),
            (
                inputs(NicArg::First, &VtdState::OffByArg, &c),
                "vtd=off",
                "vtd-off",
            ),
            (
                inputs(NicArg::First, &VtdState::NoHardware, &c),
                "no VT-d",
                "vtd-missing",
            ),
            (
                inputs(NicArg::First, &failed, &c),
                "queued invalidation",
                "vtd-failed",
            ),
            (
                inputs(NicArg::First, &VtdState::On, &none_c),
                "among 12 PCI",
                "no-nic",
            ),
        ];
        for (i, text, code) in cases {
            let p = plan(&i);
            assert_eq!(p.chosen, None);
            assert!(p.reason.as_ref().unwrap().contains(text), "{p:?}");
            assert!(p.hint.is_some(), "{p:?}");
            assert_eq!(reason_code(&i), code);
            assert!(
                p.lines[p.lines.len() - 2].starts_with("FV-NIC: management VM starts WITHOUT NIC")
            );
            assert!(p.lines.last().unwrap().starts_with("FV-NIC: hint: "));
        }
        let mut i = inputs(NicArg::First, &VtdState::On, &c);
        i.pci_ok = false;
        assert!(plan(&i).reason.unwrap().contains("MCFG"));
        assert_eq!(reason_code(&i), "no-mcfg");
        let c = [cand((3, 0, 0), Err("00:03.0: BAR overlaps guest RAM"))];
        let i = inputs(NicArg::First, &VtdState::On, &c);
        assert!(plan(&i).reason.unwrap().contains("BAR overlaps"));
        assert_eq!(reason_code(&i), "not-assignable");
    }
}
