//! Virtual x2APIC (MSR interface only). ISR/IRR/TMR, TPR/PPR priority logic, timer
//! (one-shot, periodic, TSC-deadline). Times are guest TSC ticks passed in by the caller.

pub const MSR_BASE: u32 = 0x800;
pub const MSR_END: u32 = 0x8FF;
pub const REG_ID: u32 = 0x802;
pub const REG_VERSION: u32 = 0x803;
pub const REG_TPR: u32 = 0x808;
pub const REG_APR: u32 = 0x809;
pub const REG_PPR: u32 = 0x80A;
pub const REG_EOI: u32 = 0x80B;
pub const REG_LDR: u32 = 0x80D;
pub const REG_SVR: u32 = 0x80F;
pub const REG_ISR0: u32 = 0x810;
pub const REG_TMR0: u32 = 0x818;
pub const REG_IRR0: u32 = 0x820;
pub const REG_ESR: u32 = 0x828;
pub const REG_LVT_CMCI: u32 = 0x82F;
pub const REG_ICR: u32 = 0x830;
pub const REG_LVT_TIMER: u32 = 0x832;
pub const REG_LVT_THERMAL: u32 = 0x833;
pub const REG_LVT_PMI: u32 = 0x834;
pub const REG_LVT_LINT0: u32 = 0x835;
pub const REG_LVT_LINT1: u32 = 0x836;
pub const REG_LVT_ERROR: u32 = 0x837;
pub const REG_TIMER_INIT: u32 = 0x838;
pub const REG_TIMER_CUR: u32 = 0x839;
pub const REG_TIMER_DCR: u32 = 0x83E;
pub const REG_SELF_IPI: u32 = 0x83F;

const LVT_MASKED: u32 = 1 << 16;
const SVR_ENABLED: u32 = 1 << 8;

/// Result of an MSR access.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Access<T> {
    Ok(T),
    /// the access must raise #GP in the guest
    Gp,
}

/// Side effect of a write that the VMM must perform.
#[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
pub struct WriteEffect {
    /// EOI for this vector (level-triggered sources: broadcast to the IOAPIC)
    pub eoi_vector: Option<u8>,
    /// IPI request: (destination apic id, vector, delivery mode, shorthand) — ICR write
    pub ipi: Option<Ipi>,
    /// the timer configuration changed: re-evaluate `next_deadline`
    pub timer_changed: bool,
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct Ipi {
    pub dest: u32,
    pub vector: u8,
    pub mode: u8,
    pub shorthand: u8,
    /// destination mode: true = logical (x2APIC cluster LDR matching)
    pub logical: bool,
}

#[derive(Debug, Clone)]
pub struct Lapic {
    pub id: u32,
    tpr: u8,
    svr: u32,
    isr: [u32; 8],
    irr: [u32; 8],
    tmr: [u32; 8],
    esr: u32,
    lvt: [u32; 7], // timer, thermal, pmi, lint0, lint1, error, cmci
    icr: u64,
    timer_init: u32,
    timer_dcr: u32,
    /// TSC of the moment the counter was (re)loaded, and the periodic/one-shot expiry
    timer_start: u64,
    timer_expiry: Option<u64>,
    tsc_deadline: u64,
    /// guest TSC frequency; the APIC timer's bus clock is [`BUS_HZ`]. Kept as a ratio: the
    /// integer "TSC ticks per bus tick" made the timer up to 45 % fast
    pub tsc_hz: u64,
}

/// APIC timer input clock before the divider (1 GHz, what the CPUID 0x15/0x16-less guest assumes
/// after calibrating against the TSC: the ratio only has to be consistent).
pub const BUS_HZ: u64 = 1_000_000_000;

const LVT_TIMER: usize = 0;
const LVT_THERMAL: usize = 1;
const LVT_PMI: usize = 2;
const LVT_LINT0: usize = 3;
const LVT_LINT1: usize = 4;
const LVT_ERROR: usize = 5;
const LVT_CMCI: usize = 6;

fn bit(v: &[u32; 8], vec: u8) -> bool {
    v[(vec / 32) as usize] >> (vec % 32) & 1 != 0
}
fn set(v: &mut [u32; 8], vec: u8, on: bool) {
    if on {
        v[(vec / 32) as usize] |= 1 << (vec % 32)
    } else {
        v[(vec / 32) as usize] &= !(1 << (vec % 32))
    }
}
fn highest(v: &[u32; 8]) -> Option<u8> {
    for i in (0..8).rev() {
        if v[i] != 0 {
            return Some((i * 32 + 31 - v[i].leading_zeros() as usize) as u8);
        }
    }
    None
}

/// Which of the vCPUs (APIC ids `ids`, ≤ 64) does an IPI/interrupt reach? Bit i = `ids[i]`.
/// x2APIC semantics: physical dest 0xFFFFFFFF broadcasts; logical dest = cluster + bitmask.
pub fn ipi_targets(shorthand: u8, dest: u32, logical: bool, sender: usize, ids: &[u32]) -> u64 {
    let all = if ids.len() >= 64 {
        u64::MAX
    } else {
        (1u64 << ids.len()) - 1
    };
    match shorthand {
        1 => 1u64 << sender,
        2 => all,
        3 => all & !(1u64 << sender),
        _ => {
            let mut m = 0u64;
            for (i, &id) in ids.iter().enumerate().take(64) {
                let hit = if logical {
                    let ldr = ((id >> 4) << 16) | (1 << (id & 0xF));
                    (dest >> 16) == (ldr >> 16) && (dest & 0xFFFF) & (ldr & 0xFFFF) != 0
                } else {
                    dest == 0xFFFF_FFFF || dest == id
                };
                if hit {
                    m |= 1 << i;
                }
            }
            m
        }
    }
}

impl Lapic {
    /// x2APIC logical destination register (derived from the id, SDM 3A 10.12.10.2).
    pub fn ldr(&self) -> u32 {
        ((self.id >> 4) << 16) | (1 << (self.id & 0xF))
    }

    pub fn new(id: u32) -> Self {
        Lapic {
            id,
            tpr: 0,
            svr: 0xFF,
            isr: [0; 8],
            irr: [0; 8],
            tmr: [0; 8],
            esr: 0,
            lvt: [LVT_MASKED; 7],
            icr: 0,
            timer_init: 0,
            timer_dcr: 0,
            timer_start: 0,
            timer_expiry: None,
            tsc_deadline: 0,
            tsc_hz: BUS_HZ,
        }
    }

    /// One-line state report: enable, TPR/PPR and the vectors set in IRR, ISR and TMR (diagnostics).
    pub fn diag(&self, out: &mut dyn core::fmt::Write) -> core::fmt::Result {
        write!(
            out,
            "lapic id {}: enabled={} tpr={:#04x} ppr={:#04x} lvt_timer={:#x}",
            self.id,
            self.enabled() as u8,
            self.tpr,
            self.ppr(),
            self.lvt[LVT_TIMER]
        )?;
        for (name, v) in [("irr", &self.irr), ("isr", &self.isr), ("tmr", &self.tmr)] {
            write!(out, " {name}=[")?;
            let mut first = true;
            for vec in 0..=255u8 {
                if bit(v, vec) {
                    write!(out, "{}{vec:#04x}", if first { "" } else { " " })?;
                    first = false;
                }
            }
            write!(out, "]")?;
        }
        Ok(())
    }

    pub fn enabled(&self) -> bool {
        self.svr & SVR_ENABLED != 0
    }

    /// Processor priority (SDM 3A §11.8.3.1): max(TPR class, highest in-service class).
    pub fn ppr(&self) -> u8 {
        let isrv = highest(&self.isr).unwrap_or(0);
        let t = self.tpr;
        if t >> 4 >= isrv >> 4 {
            t
        } else {
            isrv & 0xF0
        }
    }

    /// Request `vector` (edge). Vectors < 16 are illegal and set the error register.
    pub fn accept(&mut self, vector: u8, level: bool) {
        if vector < 16 {
            self.esr |= 1 << 6; // received illegal vector
            return;
        }
        set(&mut self.irr, vector, true);
        set(&mut self.tmr, vector, level);
    }

    /// Highest-priority pending vector that may be delivered now.
    pub fn pending(&self) -> Option<u8> {
        if !self.enabled() {
            return None;
        }
        let v = highest(&self.irr)?;
        if v >> 4 > self.ppr() >> 4 {
            Some(v)
        } else {
            None
        }
    }

    /// The CPU takes the interrupt: IRR -> ISR.
    pub fn ack(&mut self, vector: u8) {
        set(&mut self.irr, vector, false);
        set(&mut self.isr, vector, true);
    }

    /// EOI: clear the highest in-service vector. Returns it plus whether it was
    /// level-triggered (needs IOAPIC notification).
    pub fn eoi(&mut self) -> Option<(u8, bool)> {
        let v = highest(&self.isr)?;
        set(&mut self.isr, v, false);
        let lvl = bit(&self.tmr, v);
        set(&mut self.tmr, v, false);
        Some((v, lvl))
    }

    // ---- timer
    fn timer_mode(&self) -> u32 {
        (self.lvt[LVT_TIMER] >> 17) & 3
    }
    fn dcr_shift(&self) -> u32 {
        let v = (self.timer_dcr & 3) | ((self.timer_dcr & 8) >> 1);
        if v == 7 {
            0
        } else {
            v + 1
        }
    }
    fn count_to_tsc(&self, count: u32) -> u64 {
        let bus = (count as u128) << self.dcr_shift();
        (bus * self.tsc_hz.max(1) as u128 / BUS_HZ as u128).min(u64::MAX as u128) as u64
    }

    /// Next guest-TSC time at which `fire_timer` should be called.
    pub fn next_deadline(&self) -> Option<u64> {
        if self.lvt[LVT_TIMER] & LVT_MASKED != 0 && self.timer_mode() != 2 {
            // masked one-shot/periodic timers still count but never deliver
        }
        match self.timer_mode() {
            2 => (self.tsc_deadline != 0).then_some(self.tsc_deadline),
            _ => self.timer_expiry,
        }
    }

    /// Call when guest TSC >= next_deadline(). Raises the timer vector (unless masked).
    pub fn fire_timer(&mut self, now: u64) {
        let lvt = self.lvt[LVT_TIMER];
        match self.timer_mode() {
            2 => self.tsc_deadline = 0,
            1 => {
                let period = self.count_to_tsc(self.timer_init).max(1);
                let mut e = self.timer_expiry.unwrap_or(now);
                while e <= now {
                    e += period;
                }
                self.timer_expiry = Some(e);
            }
            _ => self.timer_expiry = None,
        }
        if lvt & LVT_MASKED == 0 {
            self.accept(lvt as u8, false);
        }
    }

    // ---- MSR interface
    pub fn read_msr(&self, msr: u32, now: u64) -> Access<u64> {
        let v = match msr {
            REG_ID => self.id as u64,
            REG_VERSION => 0x0006_0014, // version 0x14, 7 LVT entries (max index 6)
            REG_TPR => self.tpr as u64,
            REG_APR => self.ppr() as u64,
            REG_PPR => self.ppr() as u64,
            REG_LDR => self.ldr() as u64,
            REG_SVR => self.svr as u64,
            m if (REG_ISR0..REG_ISR0 + 8).contains(&m) => {
                self.isr[fv_arch::nospec::index((m - REG_ISR0) as usize, 8)] as u64
            }
            m if (REG_TMR0..REG_TMR0 + 8).contains(&m) => {
                self.tmr[fv_arch::nospec::index((m - REG_TMR0) as usize, 8)] as u64
            }
            m if (REG_IRR0..REG_IRR0 + 8).contains(&m) => {
                self.irr[fv_arch::nospec::index((m - REG_IRR0) as usize, 8)] as u64
            }
            REG_ESR => self.esr as u64,
            REG_LVT_CMCI => self.lvt[LVT_CMCI] as u64,
            REG_ICR => self.icr,
            REG_LVT_TIMER => self.lvt[LVT_TIMER] as u64,
            REG_LVT_THERMAL => self.lvt[LVT_THERMAL] as u64,
            REG_LVT_PMI => self.lvt[LVT_PMI] as u64,
            REG_LVT_LINT0 => self.lvt[LVT_LINT0] as u64,
            REG_LVT_LINT1 => self.lvt[LVT_LINT1] as u64,
            REG_LVT_ERROR => self.lvt[LVT_ERROR] as u64,
            REG_TIMER_INIT => self.timer_init as u64,
            REG_TIMER_CUR => match (self.timer_mode(), self.timer_expiry) {
                (0 | 1, Some(e)) if e > now => {
                    let ticks = ((e - now) as u128 * BUS_HZ as u128 / self.tsc_hz.max(1) as u128)
                        .min(u64::MAX as u128) as u64;
                    (ticks >> self.dcr_shift()).min(u32::MAX as u64)
                }
                _ => 0,
            },
            REG_TIMER_DCR => self.timer_dcr as u64,
            _ => return Access::Gp, // write-only (EOI, self-IPI) or reserved
        };
        Access::Ok(v)
    }

    pub fn write_msr(&mut self, msr: u32, val: u64, now: u64) -> Access<WriteEffect> {
        let mut fx = WriteEffect::default();
        match msr {
            REG_TPR => self.tpr = val as u8,
            REG_EOI => {
                if val != 0 {
                    return Access::Gp;
                }
                if let Some((v, lvl)) = self.eoi() {
                    if lvl {
                        fx.eoi_vector = Some(v);
                    }
                }
            }
            REG_SVR => self.svr = (val as u32) & 0x1FF,
            REG_ESR => {
                if val != 0 {
                    return Access::Gp;
                }
                self.esr = 0;
            }
            REG_LVT_CMCI | REG_LVT_THERMAL | REG_LVT_PMI | REG_LVT_LINT0 | REG_LVT_LINT1
            | REG_LVT_ERROR => {
                let i = match msr {
                    REG_LVT_CMCI => LVT_CMCI,
                    REG_LVT_THERMAL => LVT_THERMAL,
                    REG_LVT_PMI => LVT_PMI,
                    REG_LVT_LINT0 => LVT_LINT0,
                    REG_LVT_LINT1 => LVT_LINT1,
                    _ => LVT_ERROR,
                };
                self.lvt[i] = (val as u32) & 0x0001_E7FF;
            }
            REG_LVT_TIMER => {
                let old_mode = self.timer_mode();
                self.lvt[LVT_TIMER] = (val as u32) & 0x0007_00FF;
                if self.timer_mode() != old_mode {
                    self.timer_expiry = None;
                    self.tsc_deadline = 0;
                }
                fx.timer_changed = true;
            }
            REG_TIMER_DCR => {
                self.timer_dcr = (val as u32) & 0xB;
            }
            REG_TIMER_INIT => {
                self.timer_init = val as u32;
                if self.timer_mode() != 2 {
                    self.timer_start = now;
                    self.timer_expiry = if self.timer_init == 0 {
                        None
                    } else {
                        Some(now + self.count_to_tsc(self.timer_init))
                    };
                }
                fx.timer_changed = true;
            }
            REG_ICR => {
                self.icr = val;
                let ipi = Ipi {
                    dest: (val >> 32) as u32,
                    vector: val as u8,
                    mode: ((val >> 8) & 7) as u8,
                    shorthand: ((val >> 18) & 3) as u8,
                    logical: val & (1 << 11) != 0,
                };
                fx.ipi = Some(ipi);
            }
            REG_SELF_IPI => {
                fx.ipi = Some(Ipi {
                    dest: self.id,
                    vector: val as u8,
                    mode: 0,
                    shorthand: 1,
                    logical: false,
                });
            }
            _ => return Access::Gp, // read-only or reserved
        }
        Access::Ok(fx)
    }

    /// IA32_TSC_DEADLINE MSR (0x6E0)
    pub fn read_tsc_deadline(&self) -> u64 {
        if self.timer_mode() == 2 {
            self.tsc_deadline
        } else {
            0
        }
    }
    pub fn write_tsc_deadline(&mut self, val: u64) {
        if self.timer_mode() == 2 {
            self.tsc_deadline = val;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lapic() -> Lapic {
        let mut l = Lapic::new(0);
        l.write_msr(REG_SVR, 0x1FF, 0);
        l
    }

    #[test]
    fn ipi_target_selection() {
        let ids = [0u32, 1, 2, 3, 16];
        assert_eq!(ipi_targets(0, 2, false, 0, &ids), 0b00100);
        assert_eq!(ipi_targets(0, 0xFFFF_FFFF, false, 0, &ids), 0b11111);
        assert_eq!(ipi_targets(1, 0, false, 3, &ids), 0b01000);
        assert_eq!(ipi_targets(3, 0, false, 1, &ids), 0b11101);
        assert_eq!(ipi_targets(2, 0, false, 1, &ids), 0b11111);
        // logical: cluster 0 members 1 and 2 -> mask bits for ids 1,2
        assert_eq!(ipi_targets(0, 0b0110, true, 0, &ids), 0b00110);
        // id 16 is cluster 1, bit 0
        assert_eq!(ipi_targets(0, (1 << 16) | 1, true, 0, &ids), 0b10000);
        assert_eq!(ipi_targets(0, 99, false, 0, &ids), 0);
    }

    #[test]
    fn priority_ordering_and_ppr() {
        let mut l = lapic();
        l.accept(0x31, false);
        l.accept(0x61, false);
        assert_eq!(l.pending(), Some(0x61));
        l.ack(0x61);
        // 0x31 (class 3) cannot preempt in-service class 6
        assert_eq!(l.pending(), None);
        assert_eq!(l.ppr(), 0x60);
        l.accept(0x71, false);
        assert_eq!(l.pending(), Some(0x71));
        l.ack(0x71);
        assert_eq!(l.eoi(), Some((0x71, false)));
        assert_eq!(l.eoi(), Some((0x61, false)));
        assert_eq!(l.pending(), Some(0x31));
    }

    #[test]
    fn tpr_masks_lower_classes() {
        let mut l = lapic();
        l.write_msr(REG_TPR, 0x40, 0);
        l.accept(0x45, false); // same class as TPR: blocked
        l.accept(0x50, false);
        assert_eq!(l.pending(), Some(0x50));
        l.ack(0x50);
        assert_eq!(l.pending(), None);
        assert_eq!(l.read_msr(REG_PPR, 0), Access::Ok(0x50));
    }

    #[test]
    fn disabled_apic_delivers_nothing_and_illegal_vector() {
        let mut l = Lapic::new(0);
        l.accept(0x40, false);
        assert_eq!(l.pending(), None);
        l.write_msr(REG_SVR, 0x1FF, 0);
        assert_eq!(l.pending(), Some(0x40));
        l.accept(5, false);
        assert_eq!(l.read_msr(REG_ESR, 0), Access::Ok(1 << 6));
    }

    #[test]
    fn diag_lists_pending_and_in_service_vectors() {
        let mut l = Lapic::new(0);
        l.accept(0x21, false);
        l.accept(0x30, true);
        l.ack(0x30);
        let mut s = std::string::String::new();
        l.diag(&mut s).unwrap();
        assert!(s.contains("irr=[0x21] isr=[0x30] tmr=[0x30]"), "{s}");
    }

    #[test]
    fn eoi_reports_level_triggered() {
        let mut l = lapic();
        l.accept(0x50, true);
        l.ack(0x50);
        let fx = match l.write_msr(REG_EOI, 0, 0) {
            Access::Ok(f) => f,
            _ => panic!(),
        };
        assert_eq!(fx.eoi_vector, Some(0x50));
        assert_eq!(l.write_msr(REG_EOI, 1, 0), Access::Gp);
        // spurious EOI with empty ISR is harmless
        assert_eq!(
            l.write_msr(REG_EOI, 0, 0),
            Access::Ok(WriteEffect::default())
        );
    }

    #[test]
    fn tsc_deadline_timer() {
        let mut l = lapic();
        l.write_msr(REG_LVT_TIMER, 0x40 | (2 << 17), 0);
        assert_eq!(l.next_deadline(), None);
        l.write_tsc_deadline(1000);
        assert_eq!(l.next_deadline(), Some(1000));
        assert_eq!(l.read_tsc_deadline(), 1000);
        l.fire_timer(1000);
        assert_eq!(l.next_deadline(), None);
        assert_eq!(l.pending(), Some(0x40));
        // masked timer: fires but raises nothing
        let mut m = lapic();
        m.write_msr(REG_LVT_TIMER, 0x40 | (2 << 17) | LVT_MASKED as u64, 0);
        m.write_tsc_deadline(5);
        m.fire_timer(5);
        assert_eq!(m.pending(), None);
    }

    #[test]
    fn oneshot_and_periodic() {
        let mut l = lapic();
        l.tsc_hz = 10 * BUS_HZ;
        l.write_msr(REG_TIMER_DCR, 0b1011, 0); // divide by 1
        l.write_msr(REG_LVT_TIMER, 0x41, 0); // one-shot
        l.write_msr(REG_TIMER_INIT, 100, 500);
        assert_eq!(l.next_deadline(), Some(1500));
        assert_eq!(l.read_msr(REG_TIMER_CUR, 1000), Access::Ok(50));
        l.fire_timer(1500);
        assert_eq!(l.next_deadline(), None);
        assert_eq!(l.read_msr(REG_TIMER_CUR, 2000), Access::Ok(0));
        // periodic re-arms
        l.write_msr(REG_LVT_TIMER, 0x42 | (1 << 17), 0);
        l.write_msr(REG_TIMER_INIT, 10, 0);
        assert_eq!(l.next_deadline(), Some(100));
        l.fire_timer(100);
        assert_eq!(l.next_deadline(), Some(200));
        l.fire_timer(450); // late: skip missed periods
        assert_eq!(l.next_deadline(), Some(500));
    }

    #[test]
    fn register_access_rules() {
        let mut l = lapic();
        assert_eq!(l.read_msr(REG_EOI, 0), Access::Gp);
        assert_eq!(l.read_msr(0x8F0, 0), Access::Gp);
        assert_eq!(l.write_msr(REG_ID, 1, 0), Access::Gp);
        assert_eq!(l.write_msr(REG_PPR, 1, 0), Access::Gp);
        assert_eq!(l.read_msr(REG_VERSION, 0), Access::Ok(0x0006_0014));
        // self IPI
        let fx = match l.write_msr(REG_SELF_IPI, 0x77, 0) {
            Access::Ok(f) => f,
            _ => panic!(),
        };
        assert_eq!(
            fx.ipi,
            Some(Ipi {
                dest: 0,
                vector: 0x77,
                mode: 0,
                shorthand: 1,
                logical: false
            })
        );
        // ICR carries destination in the high half
        let fx = match l.write_msr(REG_ICR, (3u64 << 32) | (6 << 8) | 0x9f, 0) {
            Access::Ok(f) => f,
            _ => panic!(),
        };
        assert_eq!(
            fx.ipi,
            Some(Ipi {
                dest: 3,
                vector: 0x9f,
                mode: 6,
                shorthand: 0,
                logical: false
            })
        );
    }

    #[test]
    fn timer_scale_is_not_truncated() {
        // B19: a 1.8 GHz TSC gave 1 TSC tick per bus tick (timers 45 % fast)
        let mut l = lapic();
        l.tsc_hz = 1_800_000_000;
        l.write_msr(REG_TIMER_DCR, 0b1011, 0); // divide by 1
        l.write_msr(REG_LVT_TIMER, 0x41, 0);
        l.write_msr(REG_TIMER_INIT, 1_000_000, 0); // 1 ms of bus clock
        assert_eq!(l.next_deadline(), Some(1_800_000));
        assert_eq!(l.read_msr(REG_TIMER_CUR, 900_000), Access::Ok(500_000));
    }
}
