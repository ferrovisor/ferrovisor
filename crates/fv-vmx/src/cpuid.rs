//! Guest CPUID policy (docs/04-architecture.md § 6, ADR-029). A pure function from the host's raw
//! CPUID result to what the guest sees.
//!
//! **Allow-list:** a leaf or bit the guest sees is listed here, and was checked to be either
//! virtualized by the hypervisor or harmless to execute natively. Everything else reads as 0, so a
//! newer host CPU does not hand guests features nobody virtualized (CET, LA57, AMX, UINTR, KL, PKU,
//! RDT, PT, ...). The guest sees `host ∩ allow`, plus a few synthesized values (topology, APIC IDs,
//! x2APIC, TSC deadline, the KVM leaves). CR4 (`crate::cr4`) and XCR0 (`crate::xcr0`) refuse
//! exactly what is hidden here (SDM Vol 2A, CPUID; Vol 1 §13.2).

use crate::xcr0;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Leaf {
    pub eax: u32,
    pub ebx: u32,
    pub ecx: u32,
    pub edx: u32,
}

/// Speculation-control features the hypervisor emulates for the guest (IA32_SPEC_CTRL,
/// IA32_PRED_CMD, IA32_FLUSH_CMD, IA32_ARCH_CAPABILITIES; ADR-025). Each is shown in CPUID.7:EDX
/// only if set here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SpecCtrl {
    pub ibrs_ibpb: bool,
    pub stibp: bool,
    pub l1d_flush: bool,
    pub arch_caps: bool,
    pub ssbd: bool,
}

/// Inputs to the policy: per-boot host facts ([`Policy::host`] fields) and per-vCPU values.
#[derive(Debug, Clone, Copy)]
pub struct Policy {
    pub apic_id: u32,
    pub vcpus: u32,
    /// current guest CR4 (CPUID.1:ECX.OSXSAVE mirrors CR4.OSXSAVE)
    pub guest_cr4: u64,
    /// the INVPCID / RDTSCP secondary controls are enabled in the VMCS
    pub invpcid: bool,
    pub rdtscp: bool,
    pub host_max_basic: u32,
    pub host_max_ext: u32,
    /// XCR0 components the guest may enable ([`guest_xcr0`])
    pub xcr0_allowed: u64,
    /// XSAVE area size for all of `xcr0_allowed` (standard format)
    pub xsave_size: u32,
    pub spec: SpecCtrl,
}

/// Highest basic / extended leaf a guest sees.
pub const MAX_BASIC: u32 = 0xD;
pub const MAX_EXT: u32 = 0x8000_0008;

pub const KVM_SIGNATURE: [u8; 12] = *b"KVMKVMKVM\0\0\0";
pub const KVM_FEATURES: u32 = (1 << 3) | (1 << 24); // CLOCKSOURCE2 | CLOCKSOURCE_STABLE_BIT

const fn bits(list: &[u32]) -> u32 {
    let mut m = 0;
    let mut i = 0;
    while i < list.len() {
        m |= 1 << list[i];
        i += 1;
    }
    m
}

/// CPUID.1:ECX: SSE3 PCLMULQDQ SSSE3 FMA CX16 PCID SSE4.1 SSE4.2 MOVBE POPCNT AES XSAVE F16C RDRAND.
/// AVX (28) only with AVX in XCR0. Synthesized: x2APIC (21), TSC-deadline (24), OSXSAVE (27),
/// hypervisor (31). Hidden: DTES64 MONITOR DS-CPL VMX SMX EST TM2 CNXT-ID SDBG xTPR PDCM DCA.
pub const LEAF1_ECX: u32 = bits(&[0, 1, 9, 12, 13, 17, 19, 20, 22, 23, 25, 26, 29, 30]);
/// CPUID.1:EDX: FPU VME DE PSE TSC MSR PAE MCE CX8 APIC SEP MTRR PGE CMOV PAT PSE-36 CLFSH MMX
/// FXSR SSE SSE2 SS (+ HTT synthesized). Hidden: MCA PSN DS ACPI TM PBE.
pub const LEAF1_EDX: u32 = bits(&[
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 11, 12, 13, 15, 16, 17, 19, 23, 24, 25, 26, 27,
]);
/// CPUID.7.0:EBX: FSGSBASE TSC_ADJUST BMI1 AVX2* FDP_EXCPTN_ONLY SMEP BMI2 ERMS INVPCID† FPU-CS/DS
/// deprecation RDSEED ADX SMAP CLFLUSHOPT CLWB SHA. (* with AVX, † with the VMCS control.)
/// Hidden: SGX HLE RTM MPX RDT-M/A PT, AVX512PF/ER.
pub const LEAF7_EBX: u32 = bits(&[0, 1, 3, 5, 6, 7, 8, 9, 10, 13, 18, 19, 20, 23, 24, 29]);
/// AVX-512 bits of CPUID.7.0:EBX: F DQ IFMA CD BW VL (only with the AVX-512 XCR0 group).
pub const LEAF7_EBX_AVX512: u32 = bits(&[16, 17, 21, 28, 30, 31]);
/// CPUID.7.0:ECX: UMIP GFNI VAES VPCLMULQDQ RDPID‡ CLDEMOTE MOVDIRI MOVDIR64B (‡ with RDTSCP).
/// Hidden: PKU OSPKE WAITPKG CET_SS TME LA57 KL BUS_LOCK ENQCMD SGX_LC PKS.
pub const LEAF7_ECX: u32 = bits(&[2, 8, 9, 10, 22, 25, 27, 28]);
/// AVX-512 bits of CPUID.7.0:ECX: VBMI VBMI2 VNNI BITALG VPOPCNTDQ.
pub const LEAF7_ECX_AVX512: u32 = bits(&[1, 6, 11, 12, 14]);
/// CPUID.7.0:EDX: FSRM MD_CLEAR SERIALIZE (+ speculation controls from [`SpecCtrl`]).
/// Hidden: UINTR SRBDS_CTRL TSX_FORCE_ABORT HYBRID TSXLDTRK PCONFIG ARCH_LBR CET_IBT AMX CORE_CAP.
pub const LEAF7_EDX: u32 = bits(&[4, 10, 14]);
/// AVX-512 bits of CPUID.7.0:EDX: VP2INTERSECT FP16.
pub const LEAF7_EDX_AVX512: u32 = bits(&[8, 23]);
/// CPUID.7.1:EAX: AVX-VNNI* fast zero-length MOVSB, fast short STOSB/CMPSB (+ AVX512_BF16).
pub const LEAF7_1_EAX: u32 = bits(&[4, 10, 11, 12]);
pub const LEAF7_1_EAX_AVX512: u32 = bits(&[5]);
/// CPUID.0DH.1:EAX: XSAVEOPT XSAVEC. Hidden: XGETBV1, XSAVES, XFD.
pub const LEAF_D1_EAX: u32 = bits(&[0, 1]);
/// CPUID.80000001H:ECX: LAHF/SAHF LZCNT PREFETCHW.
pub const EXT1_ECX: u32 = bits(&[0, 5, 8]);
/// CPUID.80000001H:EDX: SYSCALL NX 1 GiB pages RDTSCP† LM.
pub const EXT1_EDX: u32 = bits(&[11, 20, 26, 27, 29]);

/// The XCR0 components a guest may enable: x87, SSE, AVX, and the AVX-512 group when the host has
/// all of it. No MPX, PKRU (PKU is hidden), AMX or anything newer.
pub fn guest_xcr0(host_supported: u64) -> u64 {
    let base = xcr0::X87 | xcr0::SSE | xcr0::AVX;
    let avx512 = xcr0::OPMASK | xcr0::ZMM_HI256 | xcr0::HI16_ZMM;
    let mut m = host_supported & base;
    if host_supported & avx512 == avx512 && m & xcr0::AVX != 0 {
        m |= avx512;
    }
    m
}

fn sig_word(i: usize) -> u32 {
    u32::from_le_bytes([
        KVM_SIGNATURE[i * 4],
        KVM_SIGNATURE[i * 4 + 1],
        KVM_SIGNATURE[i * 4 + 2],
        KVM_SIGNATURE[i * 4 + 3],
    ])
}

fn log2_ceil(n: u32) -> u32 {
    if n <= 1 {
        0
    } else {
        32 - (n - 1).leading_zeros()
    }
}

const ZERO: Leaf = Leaf {
    eax: 0,
    ebx: 0,
    ecx: 0,
    edx: 0,
};

/// Apply the policy to the host's `(leaf, sub)` result.
pub fn apply(leaf: u32, sub: u32, host: Leaf, p: &Policy) -> Leaf {
    let avx = p.xcr0_allowed & xcr0::AVX != 0;
    let avx512 = p.xcr0_allowed & xcr0::OPMASK != 0;
    let max_basic = p.host_max_basic.min(MAX_BASIC);
    let max_ext = p.host_max_ext.min(MAX_EXT);
    match leaf {
        0x4000_0000 => {
            return Leaf {
                eax: 0x4000_0001,
                ebx: sig_word(0),
                ecx: sig_word(1),
                edx: sig_word(2),
            };
        }
        0x4000_0001 => {
            return Leaf {
                eax: KVM_FEATURES,
                ..ZERO
            }
        }
        0x4000_0002..=0x7FFF_FFFF => return ZERO,
        l if l < 0x4000_0000 && l > max_basic => return ZERO,
        l if l >= 0x8000_0000 && l > max_ext => return ZERO,
        _ => {}
    }
    let mut r = host;
    match leaf {
        0 => r.eax = max_basic,
        1 => {
            let mut ecx = r.ecx & LEAF1_ECX;
            if avx {
                ecx |= r.ecx & (1 << 28);
            }
            ecx |= (1 << 21) | (1 << 24) | (1 << 31); // x2APIC, TSC-deadline, hypervisor
            if p.guest_cr4 & (1 << 18) != 0 {
                ecx |= 1 << 27;
            }
            r.ecx = ecx;
            r.edx &= LEAF1_EDX;
            if p.vcpus > 1 {
                r.edx |= 1 << 28;
            }
            r.ebx = (r.ebx & 0x0000_FFFF) | (p.vcpus.min(255) << 16) | ((p.apic_id & 0xFF) << 24);
        }
        // legacy cache/TLB descriptors
        2 => {}
        4 => {
            r.eax = (r.eax & 0x3FFF) | ((p.vcpus.saturating_sub(1).min(63)) << 26);
        }
        7 => match sub {
            0 => {
                r.eax = r.eax.min(1);
                let mut ebx = LEAF7_EBX;
                if !avx {
                    ebx &= !(1 << 5);
                }
                if !p.invpcid {
                    ebx &= !(1 << 10);
                }
                let mut ecx = LEAF7_ECX;
                if !p.rdtscp {
                    ecx &= !(1 << 22);
                }
                let mut edx = LEAF7_EDX;
                if avx512 {
                    ebx |= LEAF7_EBX_AVX512;
                    ecx |= LEAF7_ECX_AVX512;
                    edx |= LEAF7_EDX_AVX512;
                }
                for (bit, on) in [
                    (26, p.spec.ibrs_ibpb),
                    (27, p.spec.stibp),
                    (28, p.spec.l1d_flush),
                    (29, p.spec.arch_caps),
                    (31, p.spec.ssbd),
                ] {
                    if on {
                        edx |= 1 << bit;
                    }
                }
                r.ebx &= ebx;
                r.ecx &= ecx;
                r.edx &= edx;
            }
            1 => {
                let mut eax = LEAF7_1_EAX;
                if !avx {
                    eax &= !(1 << 4);
                }
                if avx512 {
                    eax |= LEAF7_1_EAX_AVX512;
                }
                r = Leaf {
                    eax: r.eax & eax,
                    ..ZERO
                };
            }
            _ => return ZERO,
        },
        0xB => {
            let id = p.apic_id;
            return match sub {
                0 => Leaf {
                    eax: 0,
                    ebx: 1,
                    ecx: 1 << 8,
                    edx: id,
                },
                1 => Leaf {
                    eax: log2_ceil(p.vcpus),
                    ebx: p.vcpus.max(1),
                    ecx: 1 | (2 << 8),
                    edx: id,
                },
                s => Leaf {
                    eax: 0,
                    ebx: 0,
                    ecx: s,
                    edx: id,
                },
            };
        }
        0xD => match sub {
            0 => {
                // EBX (size for the XCR0 in use, i.e. the guest's) comes from the host as is
                r.eax = p.xcr0_allowed as u32;
                r.edx = (p.xcr0_allowed >> 32) as u32;
                r.ecx = p.xsave_size;
            }
            1 => {
                r = Leaf {
                    eax: r.eax & LEAF_D1_EAX,
                    ebx: r.ebx,
                    ..ZERO
                };
            }
            i if i < 64 && p.xcr0_allowed & (1 << i) != 0 => {}
            _ => return ZERO,
        },
        0x8000_0000 => r.eax = max_ext,
        0x8000_0001 => {
            r.eax = 0;
            r.ebx = 0;
            r.ecx &= EXT1_ECX;
            r.edx &= EXT1_EDX;
            if !p.rdtscp {
                r.edx &= !(1 << 27);
            }
        }
        // brand string, L2 cache
        0x8000_0002..=0x8000_0004 | 0x8000_0006 => {}
        // invariant TSC only
        0x8000_0007 => {
            r = Leaf {
                edx: r.edx & (1 << 8),
                ..ZERO
            }
        }
        0x8000_0008 => {
            // physical address bits as on the host; linear address bits at most 48 (no LA57)
            let lin = ((r.eax >> 8) & 0xFF).min(48);
            r = Leaf {
                eax: (r.eax & 0xFF) | (lin << 8),
                ..ZERO
            };
        }
        // everything else (3, 5, 6, 8-0xA, 0xC, 0x8000_0005) is not offered
        _ => return ZERO,
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pol() -> Policy {
        Policy {
            apic_id: 3,
            vcpus: 4,
            guest_cr4: 0,
            invpcid: false,
            rdtscp: true,
            host_max_basic: 0x16,
            host_max_ext: 0x8000_0008,
            xcr0_allowed: 7,
            xsave_size: 832,
            spec: SpecCtrl::default(),
        }
    }
    fn all_ones() -> Leaf {
        Leaf {
            eax: !0,
            ebx: !0,
            ecx: !0,
            edx: !0,
        }
    }

    #[test]
    fn leaf1_masks_and_forces() {
        let r = apply(1, 0, all_ones(), &pol());
        assert_eq!(r.ecx & (1 << 5), 0, "VMX hidden");
        assert_eq!(r.ecx & (1 << 6), 0, "SMX hidden");
        assert_eq!(r.ecx & (1 << 15), 0, "PDCM hidden");
        assert_eq!(r.ecx & (1 << 3), 0, "MONITOR hidden");
        assert!(r.ecx & (1 << 21) != 0 && r.ecx & (1 << 31) != 0 && r.ecx & (1 << 24) != 0);
        assert_eq!(r.ecx & (1 << 27), 0, "OSXSAVE follows guest CR4 (clear)");
        let r = apply(
            1,
            0,
            all_ones(),
            &Policy {
                guest_cr4: 1 << 18,
                ..pol()
            },
        );
        assert!(r.ecx & (1 << 27) != 0);
        assert_eq!(r.ebx >> 24, 3, "initial APIC id");
        assert_eq!((r.ebx >> 16) & 0xFF, 4);
        assert!(r.edx & (1 << 28) != 0 && r.edx & (1 << 9) != 0);
        let single = apply(1, 0, all_ones(), &Policy { vcpus: 1, ..pol() });
        assert_eq!(single.edx & (1 << 28), 0, "no HTT for a single vCPU");
    }

    #[test]
    fn kvm_leaves() {
        let r = apply(0x4000_0000, 0, Leaf::default(), &pol());
        let mut s = [0u8; 12];
        s[0..4].copy_from_slice(&r.ebx.to_le_bytes());
        s[4..8].copy_from_slice(&r.ecx.to_le_bytes());
        s[8..12].copy_from_slice(&r.edx.to_le_bytes());
        assert_eq!(&s, b"KVMKVMKVM\0\0\0");
        assert_eq!(r.eax, 0x4000_0001);
        let f = apply(0x4000_0001, 0, all_ones(), &pol());
        assert_eq!(f.eax, (1 << 3) | (1 << 24), "only what we implement");
        assert_eq!(apply(0x4000_0005, 0, all_ones(), &pol()), Leaf::default());
    }

    #[test]
    fn topology_leaf_b() {
        let l0 = apply(0xB, 0, Leaf::default(), &pol());
        assert_eq!((l0.eax, l0.ebx, (l0.ecx >> 8) & 0xFF, l0.edx), (0, 1, 1, 3));
        let l1 = apply(0xB, 1, Leaf::default(), &pol());
        assert_eq!((l1.eax, l1.ebx, (l1.ecx >> 8) & 0xFF), (2, 4, 2));
        let l2 = apply(0xB, 2, Leaf::default(), &pol());
        assert_eq!((l2.ebx, (l2.ecx >> 8) & 0xFF, l2.ecx & 0xFF), (0, 0, 2));
    }

    #[test]
    fn zeroed_and_out_of_range_leaves() {
        for l in [6, 0xA, 0x15, 0x16, 0x1F] {
            assert_eq!(apply(l, 0, all_ones(), &pol()), Leaf::default(), "{l:#x}");
        }
        assert_eq!(apply(0x20, 0, all_ones(), &pol()), Leaf::default());
        assert_eq!(apply(0x8000_0020, 0, all_ones(), &pol()), Leaf::default());
        assert_eq!(apply(7, 2, all_ones(), &pol()), Leaf::default());
        for l in [3, 5, 8, 9, 0xC, 0xE, 0x10, 0x12, 0x14, 0x19, 0x8000_0005] {
            assert_eq!(apply(l, 0, all_ones(), &pol()), Leaf::default(), "{l:#x}");
        }
        assert_eq!(apply(0x5000_0000, 0, all_ones(), &pol()), Leaf::default());
    }

    #[test]
    fn max_leaves_capped() {
        assert_eq!(apply(0, 0, all_ones(), &pol()).eax, MAX_BASIC);
        assert_eq!(
            apply(
                0,
                0,
                all_ones(),
                &Policy {
                    host_max_basic: 0xB,
                    ..pol()
                }
            )
            .eax,
            0xB
        );
        let p = Policy {
            host_max_ext: 0x8000_0021,
            ..pol()
        };
        assert_eq!(apply(0x8000_0000, 0, all_ones(), &p).eax, MAX_EXT);
        assert_eq!(apply(0x8000_0021, 0, all_ones(), &p), Leaf::default());
    }

    #[test]
    fn hidden_features_never_leak() {
        // every bit the report (I4, B16, B24) names, on an "everything" host
        let p = Policy {
            xcr0_allowed: 0xE7,
            invpcid: true,
            spec: SpecCtrl {
                ibrs_ibpb: true,
                stibp: true,
                l1d_flush: true,
                arch_caps: true,
                ssbd: true,
            },
            ..pol()
        };
        let l1 = apply(1, 0, all_ones(), &p);
        for b in [3, 5, 6, 7, 8, 14, 15, 18] {
            assert_eq!(l1.ecx & (1 << b), 0, "1:ECX[{b}]");
        }
        for b in [18, 21, 22, 29, 31] {
            assert_eq!(l1.edx & (1 << b), 0, "1:EDX[{b}]");
        }
        let l7 = apply(7, 0, all_ones(), &p);
        assert_eq!(l7.eax, 1);
        for b in [2, 4, 11, 12, 14, 15, 25, 26, 27] {
            assert_eq!(l7.ebx & (1 << b), 0, "7:EBX[{b}]");
        }
        // PKU OSPKE WAITPKG CET_SS TME LA57 KL ENQCMD SGX_LC PKS
        for b in [3, 4, 5, 7, 13, 16, 23, 29, 30, 31] {
            assert_eq!(l7.ecx & (1 << b), 0, "7:ECX[{b}]");
        }
        // UINTR HYBRID TSXLDTRK PCONFIG ARCH_LBR CET_IBT AMX CORE_CAP
        for b in [5, 13, 15, 16, 18, 19, 20, 22, 24, 25, 30] {
            assert_eq!(l7.edx & (1 << b), 0, "7:EDX[{b}]");
        }
        let d1 = apply(0xD, 1, all_ones(), &p);
        assert_eq!((d1.eax, d1.ecx, d1.edx), (3, 0, 0), "XSAVEOPT XSAVEC only");
        let e8 = apply(0x8000_0008, 0, all_ones(), &p);
        assert_eq!((e8.eax >> 8) & 0xFF, 48, "no 57-bit linear addresses");
        assert_eq!(e8.ebx, 0);
        assert_eq!(apply(0x8000_0007, 0, all_ones(), &p).edx, 1 << 8);
    }

    #[test]
    fn xsave_leaf_follows_guest_xcr0() {
        // host: x87 SSE AVX MPX AVX-512 PKRU AMX
        let host = 0x602FF;
        assert_eq!(guest_xcr0(host), 0xE7);
        assert_eq!(guest_xcr0(0x1F), 7, "MPX dropped (Coffee Lake)");
        assert_eq!(guest_xcr0(0x67), 7, "incomplete AVX-512 group dropped");
        let p = Policy {
            xcr0_allowed: guest_xcr0(host),
            xsave_size: 2696,
            ..pol()
        };
        let d0 = apply(
            0xD,
            0,
            Leaf {
                eax: host as u32,
                ebx: 576,
                ecx: 11008,
                edx: 0,
            },
            &p,
        );
        assert_eq!((d0.eax, d0.ebx, d0.ecx, d0.edx), (0xE7, 576, 2696, 0));
        assert_ne!(
            apply(0xD, 5, all_ones(), &p),
            Leaf::default(),
            "opmask sub-leaf"
        );
        for i in [3, 4, 9, 17, 18, 62] {
            assert_eq!(
                apply(0xD, i, all_ones(), &p),
                Leaf::default(),
                "sub-leaf {i}"
            );
        }
        // AVX-512 CPUID bits only with the XCR0 group
        let without = apply(7, 0, all_ones(), &pol());
        assert_eq!(without.ebx & LEAF7_EBX_AVX512, 0);
        assert_eq!(
            apply(7, 0, all_ones(), &p).ebx & LEAF7_EBX_AVX512,
            LEAF7_EBX_AVX512
        );
        // no AVX in XCR0 -> no AVX, AVX2
        let none = Policy {
            xcr0_allowed: 3,
            ..pol()
        };
        assert_eq!(apply(1, 0, all_ones(), &none).ecx & (1 << 28), 0);
        assert_eq!(apply(7, 0, all_ones(), &none).ebx & (1 << 5), 0);
    }

    #[test]
    fn speculation_controls_follow_policy() {
        let r = apply(7, 0, all_ones(), &pol());
        assert_eq!(r.edx & 0xBC00_0000, 0);
        let p = Policy {
            spec: SpecCtrl {
                ibrs_ibpb: true,
                ssbd: true,
                ..SpecCtrl::default()
            },
            ..pol()
        };
        assert_eq!(
            apply(7, 0, all_ones(), &p).edx & 0xBC00_0000,
            (1 << 26) | (1 << 31)
        );
        // host without the bit: still hidden
        let r = apply(7, 0, Leaf::default(), &p);
        assert_eq!(r.edx, 0);
    }

    #[test]
    fn leaf7_masks() {
        let r = apply(7, 0, all_ones(), &pol());
        assert_eq!(r.ebx & (1 << 2), 0);
        assert_eq!(r.ebx & (1 << 10), 0, "INVPCID hidden without the control");
        assert_eq!(r.edx & ((1 << 26) | (1 << 27) | (1 << 31)), 0);
        let r = apply(
            7,
            0,
            all_ones(),
            &Policy {
                invpcid: true,
                ..pol()
            },
        );
        assert!(r.ebx & (1 << 10) != 0);
    }

    #[test]
    fn rdtscp_follows_control() {
        assert_eq!(
            apply(
                0x8000_0001,
                0,
                all_ones(),
                &Policy {
                    rdtscp: false,
                    ..pol()
                }
            )
            .edx & (1 << 27),
            0
        );
        assert!(apply(0x8000_0001, 0, all_ones(), &pol()).edx & (1 << 27) != 0);
    }
}
