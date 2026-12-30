//! Port I/O and MSR emulation.

use super::*;

impl Vcpu {
    // ------------------------------------------------------------------ port I/O
    pub(super) fn note_port(&self, port: u16, write: bool) {
        if !self.vm.note(Note::Port(port, write)) {
            return;
        }
        log::debug!(
            "unhandled port {} {:#x}",
            if write { "write" } else { "read" },
            port
        );
    }

    pub(super) fn port_in(&mut self, port: u16, size: u8) -> u32 {
        let ones = if size == 4 {
            0xFFFF_FFFF
        } else {
            (1u32 << (8 * size)) - 1
        };
        let vm = self.vm.clone();
        let mut d = vm.dev.lock();
        match port {
            0x3F8..=0x3FF => {
                let v = d.uart.read(port - 0x3F8) as u32;
                self.update_uart_irq(&mut d);
                v
            }
            0x20 | 0x21 => d.pic.read(0, port & 1 != 0) as u32,
            0xA0 | 0xA1 => d.pic.read(1, port & 1 != 0) as u32,
            0x40..=0x43 | 0x60 | 0x61 | 0x71 | 0x73 => {
                if port == 0x71 {
                    d.cmos.read_data() as u32
                } else {
                    0
                }
            }
            0x64 => 0, // keyboard controller: input buffer empty, no output
            0xCF8..=0xCFF => {
                let hw = d.pci_bdf.map(crate::pci::RealCfg);
                let hw = hw
                    .as_ref()
                    .map(|h| h as &dyn fv_devices::pci_virt::HostConfig);
                // SAFETY of the borrow dance: `pci` and `pci_bdf` are disjoint fields
                let (pci, _) = (&mut d.pci, ());
                pci.port_read(port, size, hw)
            }
            _ => {
                drop(d);
                self.note_port(port, false);
                ones
            }
        }
    }

    pub(super) fn port_out(&mut self, port: u16, size: u8, val: u32) -> Option<StopReason> {
        let _ = size;
        let vm = self.vm.clone();
        let mut d = vm.dev.lock();
        match port {
            0x3F8..=0x3FF => {
                let mut tx = [0u8; 1];
                let mut have = false;
                d.uart.write(port - 0x3F8, val as u8, &mut |c| {
                    tx[0] = c;
                    have = true;
                });
                if have {
                    d.uart_bytes += 1;
                    console_byte(&mut d, &self.vm, tx[0]);
                }
                self.update_uart_irq(&mut d);
            }
            0x20 | 0x21 => d.pic.write(0, port & 1 != 0, val as u8),
            0xA0 | 0xA1 => d.pic.write(1, port & 1 != 0, val as u8),
            0x70 => d.cmos.write_index(val as u8),
            0x71 => d.cmos.write_data(val as u8),
            0xCF9 => {
                if val & 0x4 != 0 {
                    return Some(StopReason::Reset);
                }
            }
            0xCF8..=0xCFF => {
                let hw = d.pci_bdf.map(crate::pci::RealCfg);
                let hw = hw
                    .as_ref()
                    .map(|h| h as &dyn fv_devices::pci_virt::HostConfig);
                let ev = d.pci.port_write(port, size, val, hw);
                drop(d);
                match ev {
                    Some(fv_devices::pci_virt::PciEvent::Msi(st)) => {
                        crate::passthrough::msi_update(&vm, st)
                    }
                    Some(fv_devices::pci_virt::PciEvent::Msix) => {
                        crate::passthrough::msix_resync(&vm)
                    }
                    None => {}
                }
            }
            0x40..=0x43 | 0x61 | 0x80 | 0x72 | 0x73 | 0x60 => {}
            0x64 => {
                if val as u8 == 0xFE {
                    return Some(StopReason::Reset);
                }
            }
            _ => {
                drop(d);
                self.note_port(port, true);
            }
        }
        None
    }

    // ------------------------------------------------------------------ MSRs
    pub(super) fn note_msr(&mut self, msr: u32, write: bool) {
        // recorded once per (MSR, direction); logged only within the guest's log budget
        if !self.vm.note(Note::Msr(msr, write)) || !self.vm.may_log() {
            return;
        }
        // known guest probes (RAPL, SMI count, ...) are expected; anything else is news
        let level = if fv_arch::msr::is_known_guest_probe(msr, write) {
            log::Level::Info
        } else {
            log::Level::Warn
        };
        log::log!(
            level,
            "unhandled MSR {} {:#x} -> #GP",
            if write { "write" } else { "read" },
            msr
        );
    }

    pub(super) fn rdmsr(&mut self, m: u32) -> Option<u64> {
        let now = self.guest_tsc();
        Some(match m {
            0x1B => self.apic_base,
            0x3A => 1, // IA32_FEATURE_CONTROL: locked, VMX not enabled
            0x3B => self.tsc_adjust,
            0x48 => self.spec_ctrl,
            // exists only when CPUID.7.0:EDX[29] is set on the host (the guest then sees the bit
            // too); vulnerability information only, no control bits (ADR-029)
            0x10A if crate::mitigations::init().features.arch_caps => {
                fv_arch::mitigations::guest_arch_caps(crate::mitigations::init().caps)
            }
            0x8B => 0,                                 // microcode revision
            0xCE | 0x140 => 0, // PLATFORM_INFO, MISC_FEATURES_ENABLES: no CPUID faulting etc.
            0xFE => 0x508,     // MTRRCAP: 8 variable, fixed, WC
            0x179 => 0,        // MCG_CAP: no banks
            0x1A0 => (1 << 0) | (1 << 11) | (1 << 12), // MISC_ENABLE: fast strings, no BTS/PEBS
            0x1D9 => 0,
            0x200..=0x20F => 0,
            0x250 | 0x258 | 0x259 | 0x268..=0x26F => 0x0606_0606_0606_0606,
            0x2FF => (1 << 11) | 6, // MTRR default type: enabled, WB
            0x6E0 => self.lapic().read_tsc_deadline(),
            lapic::MSR_BASE..=lapic::MSR_END => match self.lapic().read_msr(m, now) {
                Access::Ok(v) => v,
                Access::Gp => return None,
            },
            pvclock::MSR_KVM_WALL_CLOCK_NEW | pvclock::MSR_KVM_SYSTEM_TIME_NEW => {
                self.pvclock_gpa.map(|g| g | 1).unwrap_or(0)
            }
            _ => {
                self.note_msr(m, false);
                return None;
            }
        })
    }

    pub(super) fn wrmsr(&mut self, m: u32, v: u64) -> bool {
        let now = self.guest_tsc();
        match m {
            0x1B => self.apic_base = (v & !0xFF) | (self.apic_base & (1 << 8)),
            0x3B => self.tsc_adjust = v,
            0x48 => {
                // reserved / unimplemented bits fault like on hardware
                if !fv_arch::mitigations::spec_ctrl_write_ok(crate::mitigations::plan_now(), v) {
                    return false;
                }
                self.spec_ctrl = v;
            }
            0x49 => return crate::mitigations::guest_pred_cmd(v),
            0x10B => return crate::mitigations::guest_flush_cmd(v),
            0x1A4 => {} // prefetch control: accepted, no effect
            0x10 => log::debug!("guest TSC write ignored"),
            0x140 => {}
            0x8B
            | 0x1D9
            | 0x1A0
            | 0xFE
            | 0x200..=0x20F
            | 0x250
            | 0x258
            | 0x259
            | 0x268..=0x26F
            | 0x2FF
            | 0x179 => {}
            0x6E0 => {
                self.lapic().write_tsc_deadline(v);
                self.host_timer = None;
            }
            lapic::MSR_BASE..=lapic::MSR_END => {
                let r = self.lapic().write_msr(m, v, now);
                match r {
                    Access::Ok(fx) => {
                        if let Some(vec) = fx.eoi_vector {
                            let d = self.vm.dev.lock().ioapic.eoi(vec);
                            if let Some(d) = d {
                                self.deliver_irq(d);
                            }
                        }
                        if let Some(ipi) = fx.ipi {
                            self.send_ipi(ipi);
                        }
                        if fx.timer_changed {
                            self.host_timer = None;
                        }
                    }
                    Access::Gp => return false,
                }
            }
            pvclock::MSR_KVM_SYSTEM_TIME_NEW => {
                if v & 1 == 0 {
                    self.pvclock_gpa = None;
                } else {
                    self.pvclock_gpa = Some(v & !1);
                    self.write_pvclock();
                }
            }
            pvclock::MSR_KVM_WALL_CLOCK_NEW => {
                let b = pvclock::wall_clock_bytes(2, self.vm.wall_epoch as u32, 0);
                let mut ram = self.vm.ram();
                // no enable bit in this MSR (unlike SYSTEM_TIME): the value is the address (B25)
                let _ = ram.write(v, &b);
            }
            _ => {
                self.note_msr(m, true);
                return false;
            }
        }
        true
    }

    pub(super) fn write_pvclock(&mut self) {
        let Some(gpa) = self.pvclock_gpa else { return };
        let (mul, shift) = pvclock::time_scale(self.vm.tsc_hz);
        let tsc = self.guest_tsc();
        let since = tsc.wrapping_sub(self.vm.kvm_epoch_tsc);
        let ns = pvclock::scale_delta(since, mul, shift);
        let ti = pvclock::TimeInfo {
            version: 2,
            tsc_timestamp: tsc,
            system_time: ns,
            tsc_to_system_mul: mul,
            tsc_shift: shift,
            flags: pvclock::PVCLOCK_TSC_STABLE_BIT,
        };
        let mut ram = self.vm.ram();
        let _ = ram.write(gpa, &ti.to_bytes());
    }
}
