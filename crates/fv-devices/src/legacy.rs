//! Legacy PC ports Linux touches during boot even with `acpi=off pci=off`:
//! 8259 PIC (state only), CMOS RTC, PIT/port 0x61 stubs, keyboard-controller reset.

/// Calendar time -> Unix seconds (UTC), for the CMOS RTC. Valid for 1970..2099.
pub fn unix_time(year: u32, month: u32, day: u32, hour: u32, min: u32, sec: u32) -> u64 {
    let leap = |y: u32| (y.is_multiple_of(4) && !y.is_multiple_of(100)) || y.is_multiple_of(400);
    const CUM: [u32; 12] = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334];
    let mut days: u64 = 0;
    for y in 1970..year {
        days += if leap(y) { 366 } else { 365 };
    }
    days += CUM[(month.clamp(1, 12) - 1) as usize] as u64;
    if month > 2 && leap(year) {
        days += 1;
    }
    days += day.saturating_sub(1) as u64;
    days * 86400 + hour as u64 * 3600 + min as u64 * 60 + sec as u64
}

pub fn bcd_to_bin(v: u8) -> u8 {
    (v >> 4) * 10 + (v & 0xF)
}
pub fn bin_to_bcd(v: u8) -> u8 {
    ((v / 10) << 4) | (v % 10)
}

/// Inverse of `unix_time` (seconds -> y/m/d h:m:s).
pub fn civil(t: u64) -> (u32, u32, u32, u32, u32, u32) {
    let mut days = t / 86400;
    let rem = t % 86400;
    let leap = |y: u32| (y.is_multiple_of(4) && !y.is_multiple_of(100)) || y.is_multiple_of(400);
    let mut year = 1970;
    loop {
        let d = if leap(year) { 366 } else { 365 };
        if days < d {
            break;
        }
        days -= d;
        year += 1;
    }
    let ml = [
        31,
        if leap(year) { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    let mut month = 0;
    while days >= ml[month] as u64 {
        days -= ml[month] as u64;
        month += 1;
    }
    (
        year,
        month as u32 + 1,
        days as u32 + 1,
        (rem / 3600) as u32,
        (rem % 3600 / 60) as u32,
        (rem % 60) as u32,
    )
}

/// CMOS RTC: index port 0x70, data port 0x71. Time is a snapshot (seconds since epoch)
/// supplied by the VMM; registers are returned in binary 24 h mode (status B = 0x06).
#[derive(Debug, Clone)]
pub struct Cmos {
    index: u8,
    pub epoch_secs: u64,
    ram: [u8; 128],
}

impl Cmos {
    pub fn new(epoch_secs: u64) -> Self {
        Self {
            index: 0,
            epoch_secs,
            ram: [0; 128],
        }
    }
    pub fn write_index(&mut self, v: u8) {
        self.index = v & 0x7F;
    }
    pub fn read_data(&self) -> u8 {
        let (y, mo, d, h, mi, s) = civil(self.epoch_secs);
        match self.index {
            0 => s as u8,
            2 => mi as u8,
            4 => h as u8,
            6 => (((self.epoch_secs / 86400) + 4) % 7 + 1) as u8,
            7 => d as u8,
            8 => mo as u8,
            9 => (y % 100) as u8,
            0x0A => 0x26, // 32.768 kHz, no update in progress
            0x0B => 0x06, // 24 h, binary
            0x0D => 0x80, // battery good
            0x32 => (y / 100) as u8,
            i => self.ram[i as usize],
        }
    }
    pub fn write_data(&mut self, v: u8) {
        if self.index >= 0x0E && self.index != 0x32 {
            self.ram[self.index as usize] = v;
        }
    }
}

/// 8259 PIC pair: remembers the interrupt mask registers only (ICW/OCW writes accepted).
#[derive(Debug, Clone)]
pub struct Pic {
    pub imr: [u8; 2],
}
impl Default for Pic {
    fn default() -> Self {
        Self { imr: [0xFF; 2] }
    }
}
impl Pic {
    /// `which`: 0 = master (0x20/0x21), 1 = slave (0xA0/0xA1); `data`: port bit 0.
    pub fn read(&self, which: usize, data: bool) -> u8 {
        if data {
            self.imr[which]
        } else {
            0 // IRR/ISR: nothing pending
        }
    }
    pub fn write(&mut self, which: usize, data: bool, v: u8) {
        if data {
            self.imr[which] = v;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unix_time_known_values() {
        assert_eq!(unix_time(1970, 1, 1, 0, 0, 0), 0);
        assert_eq!(unix_time(2000, 3, 1, 0, 0, 0), 951_868_800);
        assert_eq!(unix_time(2026, 11, 3, 12, 30, 15), 1_793_709_015);
        assert_eq!(unix_time(2024, 2, 29, 23, 59, 59), 1_709_251_199);
    }

    #[test]
    fn civil_roundtrip() {
        for t in [
            0u64,
            951_868_800,
            1_709_251_199,
            1_793_709_015,
            4_102_444_799,
        ] {
            let (y, mo, d, h, mi, s) = civil(t);
            assert_eq!(unix_time(y, mo, d, h, mi, s), t);
        }
        assert_eq!(civil(1_793_709_015), (2026, 11, 3, 12, 30, 15));
    }

    #[test]
    fn bcd() {
        assert_eq!(bcd_to_bin(0x59), 59);
        assert_eq!(bin_to_bcd(42), 0x42);
    }

    #[test]
    fn cmos_registers() {
        let mut c = Cmos::new(1_793_709_015);
        let mut rd = |i: u8| {
            c.write_index(i);
            c.read_data()
        };
        assert_eq!((rd(4), rd(2), rd(0)), (12, 30, 15));
        assert_eq!((rd(7), rd(8), rd(9), rd(0x32)), (3, 11, 26, 20));
        assert_eq!(rd(0x0B), 0x06);
        assert_eq!(rd(0x0A) & 0x80, 0, "update-in-progress never set");
        c.write_index(0x40);
        c.write_data(0xAB);
        assert_eq!(c.read_data(), 0xAB);
    }

    #[test]
    fn pic_mask_state() {
        let mut p = Pic::default();
        assert_eq!(p.read(0, true), 0xFF);
        p.write(1, true, 0xFB);
        assert_eq!(p.read(1, true), 0xFB);
        assert_eq!(p.read(0, false), 0);
    }
}
