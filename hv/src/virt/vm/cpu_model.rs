//! The guest CPU model's per-boot host facts (ADR-029): computed once, so a guest CPUID exit does
//! not need extra host CPUID instructions (each is a VM exit when the hypervisor runs nested).

use fv_vmx::cpuid::{guest_xcr0, SpecCtrl};

pub struct Model {
    pub max_basic: u32,
    pub max_ext: u32,
    /// XCR0 components a guest may enable (x87/SSE/AVX[/AVX-512])
    pub xcr0_allowed: u64,
    /// standard-format XSAVE size for `xcr0_allowed`
    pub xsave_size: u32,
    pub spec: SpecCtrl,
}

static MODEL: spin::Once<Model> = spin::Once::new();

pub fn get() -> &'static Model {
    MODEL.call_once(|| {
        let cpuid = core::arch::x86_64::__cpuid_count;
        let max_basic = cpuid(0, 0).eax;
        let host_xcr0 = if max_basic >= 0xD {
            let r = cpuid(0xD, 0);
            (((r.edx as u64) << 32) | r.eax as u64) & !fv_vmx::xcr0::SUPERVISOR
        } else {
            0
        };
        let xcr0_allowed = guest_xcr0(host_xcr0);
        // legacy area + header, then every allowed extended component at its fixed offset
        let mut xsave_size = if xcr0_allowed != 0 { 576 } else { 0 };
        for i in 2..64 {
            if xcr0_allowed & (1 << i) != 0 {
                let r = cpuid(0xD, i);
                xsave_size = xsave_size.max(r.ebx + r.eax);
            }
        }
        let f = crate::mitigations::init().features;
        Model {
            max_basic,
            max_ext: cpuid(0x8000_0000, 0).eax,
            xcr0_allowed,
            xsave_size,
            spec: SpecCtrl {
                ibrs_ibpb: f.ibrs_ibpb,
                stibp: f.stibp,
                l1d_flush: f.l1d_flush,
                arch_caps: f.arch_caps,
                ssbd: f.ssbd,
            },
        }
    })
}
