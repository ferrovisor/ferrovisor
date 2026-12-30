//! Interrupt delivery and IPIs.

use super::*;

impl Vcpu {
    /// An IOAPIC delivery: route to the matching vCPU(s) of this VM.
    pub(super) fn deliver_irq(&self, d: ioapic::Delivery) {
        if d.mode > 1 {
            log::debug!("ignoring IOAPIC delivery mode {}", d.mode);
            return;
        }
        let mask = lapic::ipi_targets(0, d.dest as u32, d.logical, 0, &self.vm.apic_ids);
        // no match (e.g. the guest routed to a CPU that does not exist): vCPU 0
        let mask = if mask == 0 { 1 } else { mask };
        for i in 0..self.vm.nvcpus {
            if mask & (1 << i) != 0 {
                self.vm.inject_to(i, d.vector, d.level);
                if d.mode == 1 {
                    break; // lowest priority: first match
                }
            }
        }
    }

    pub(super) fn update_uart_irq(&self, dev: &mut Devices) {
        let lvl = dev.uart.irq_level();
        if let Some(d) = dev.ioapic.set_line(4, lvl) {
            self.deliver_irq(d);
        }
    }

    /// ICR write: IPIs between the vCPUs of this VM, INIT and startup IPIs.
    pub(super) fn send_ipi(&self, ipi: lapic::Ipi) {
        let mask = lapic::ipi_targets(
            ipi.shorthand,
            ipi.dest,
            ipi.logical,
            self.idx,
            &self.vm.apic_ids,
        );
        for t in 0..self.vm.nvcpus {
            if mask & (1 << t) == 0 {
                continue;
            }
            match ipi.mode {
                0 | 1 => self.vm.inject_to(t, ipi.vector, false),
                // INIT: APs are already parked waiting for a SIPI; re-INIT of a running CPU
                // is not supported (Linux only INITs offline CPUs).
                5 => {}
                6 => {
                    self.vm.sipi[t].store(0x100 | ipi.vector as u32, Ordering::Release);
                    self.vm.kick(t);
                }
                m => log::debug!("ignoring IPI delivery mode {m}"),
            }
        }
    }
}
