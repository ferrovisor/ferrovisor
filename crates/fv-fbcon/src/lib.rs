//! fv-fbcon — text console on a linear 32-bit framebuffer (UEFI GOP), pure logic.
//!
//! Needed on machines without a serial port: the log must stay visible on the monitor
//! after ExitBootServices. Rendering is write-only (the framebuffer is uncached; reading it
//! is very slow) and incremental; when the screen is full it is cleared and output restarts
//! at the top ("page mode") — a scroll would need a full redraw per line.
#![no_std]

use font8x8::legacy::BASIC_LEGACY;

/// Pixel byte order of the framebuffer (GOP `PixelFormat`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PixelOrder {
    Rgb,
    Bgr,
}

/// Where pixels go. The hypervisor implements it with volatile writes; tests with a Vec.
pub trait Surface {
    /// Store one 32-bit pixel word at pixel index `idx` (= y * stride + x).
    fn put(&mut self, idx: usize, word: u32);
}

pub const FG: u32 = 0xE0_E0_E0;
pub const BG: u32 = 0x00_00_20;
pub const GREEN: u32 = 0x20_D0_20;
pub const RED: u32 = 0xE0_20_20;
pub const YELLOW: u32 = 0xE0_C0_20;

const GLYPH: usize = 8;
/// Height of a band in text rows.
const BAND: usize = 5;

pub struct FbConsole<S: Surface> {
    surf: S,
    width: usize,
    height: usize,
    stride: usize,
    order: PixelOrder,
    scale: usize,
    cols: usize,
    rows: usize,
    col: usize,
    row: usize,
    fg: u32,
    /// rows from the bottom that a status band covers: text stays above it
    band: usize,
    /// number of times the page was cleared because it was full
    pub pages: u32,
}

impl<S: Surface> FbConsole<S> {
    /// `stride` is in pixels. Returns `None` for a framebuffer too small to be useful.
    pub fn new(
        surf: S,
        width: usize,
        height: usize,
        stride: usize,
        order: PixelOrder,
    ) -> Option<Self> {
        if width < 320 || height < 200 || stride < width {
            return None;
        }
        // Aim for >= 100 columns, as log lines are long; scale the 8x8 font by 2 when the
        // screen is wide enough.
        let scale = if width >= 1600 { 2 } else { 1 };
        let cell = GLYPH * scale;
        let mut c = Self {
            surf,
            width,
            height,
            stride,
            order,
            scale,
            cols: width / cell,
            rows: height / cell,
            col: 0,
            row: 0,
            fg: FG,
            band: 0,
            pages: 0,
        };
        c.clear();
        Some(c)
    }

    pub fn cols(&self) -> usize {
        self.cols
    }
    pub fn rows(&self) -> usize {
        self.rows
    }
    pub fn surface(&self) -> &S {
        &self.surf
    }

    fn word(&self, rgb: u32) -> u32 {
        match self.order {
            PixelOrder::Rgb => {
                // memory bytes R,G,B,x little endian => word = x<<24 | B<<16 | G<<8 | R
                ((rgb & 0xFF) << 16) | (rgb & 0xFF00) | ((rgb >> 16) & 0xFF)
            }
            PixelOrder::Bgr => rgb & 0xFF_FFFF,
        }
    }

    fn fill_rect(&mut self, x: usize, y: usize, w: usize, h: usize, rgb: u32) {
        let word = self.word(rgb);
        for yy in y..(y + h).min(self.height) {
            for xx in x..(x + w).min(self.width) {
                self.surf.put(yy * self.stride + xx, word);
            }
        }
    }

    pub fn clear(&mut self) {
        let h = match self.band {
            0 => self.height,
            b => (self.rows - b) * GLYPH * self.scale,
        };
        self.fill_rect(0, 0, self.width, h, BG);
        self.col = 0;
        self.row = 0;
    }

    fn draw_glyph(&mut self, col: usize, row: usize, ch: u8, fg: u32) {
        let g = BASIC_LEGACY[(ch & 0x7F) as usize];
        let (fgw, bgw) = (self.word(fg), self.word(BG));
        let s = self.scale;
        let (x0, y0) = (col * GLYPH * s, row * GLYPH * s);
        for (gy, bits) in g.iter().enumerate() {
            for gx in 0..GLYPH {
                let w = if bits & (1 << gx) != 0 { fgw } else { bgw };
                for dy in 0..s {
                    for dx in 0..s {
                        let idx = (y0 + gy * s + dy) * self.stride + x0 + gx * s + dx;
                        self.surf.put(idx, w);
                    }
                }
            }
        }
    }

    fn newline(&mut self) {
        self.col = 0;
        self.row += 1;
        if self.row >= self.rows - self.band {
            self.clear();
            self.pages += 1;
        }
    }

    pub fn set_color(&mut self, rgb: u32) {
        self.fg = rgb;
    }

    pub fn put_byte(&mut self, b: u8) {
        match b {
            b'\n' => self.newline(),
            b'\r' => self.col = 0,
            // the boot prompt echoes "\u{8} \u{8}" for Backspace: move the cursor back
            0x08 => self.col = self.col.saturating_sub(1),
            b'\t' => {
                let n = 4 - self.col % 4;
                for _ in 0..n {
                    self.put_byte(b' ');
                }
            }
            _ => {
                if self.col >= self.cols {
                    self.newline();
                }
                let ch = if (0x20..0x7F).contains(&b) { b } else { b'?' };
                let (c, r, fg) = (self.col, self.row, self.fg);
                self.draw_glyph(c, r, ch, fg);
                self.col += 1;
            }
        }
    }

    pub fn write_str(&mut self, s: &str) {
        for b in s.bytes() {
            self.put_byte(b);
        }
    }

    /// A [`Self::banner`] that stays: from now on the text ends above it.
    pub fn status(&mut self, msg: &str, rgb: u32) {
        self.banner(msg, rgb);
        self.band = BAND.min(self.rows - 1);
        if self.row >= self.rows - self.band {
            self.clear();
            self.pages += 1;
        }
    }

    /// Fill a horizontal band (`rows_n` text rows from the bottom) with a colour and print
    /// `msg` centred in it: the final PASS / FAIL banner.
    pub fn banner(&mut self, msg: &str, rgb: u32) {
        let cell = GLYPH * self.scale;
        let rows_n = BAND.min(self.rows);
        let y = (self.rows - rows_n) * cell;
        let (w, h) = (self.width, rows_n * cell);
        self.fill_rect(0, y, w, h, rgb);
        // text in the middle row, black on colour
        let mid = self.rows - rows_n / 2 - 1;
        let start = self.cols.saturating_sub(msg.len()) / 2;
        let word_fg = 0x00_00_00;
        for (i, b) in msg.bytes().take(self.cols).enumerate() {
            let g = BASIC_LEGACY[(b & 0x7F) as usize];
            let (fgw, bgw) = (self.word(word_fg), self.word(rgb));
            let s = self.scale;
            let (x0, y0) = ((start + i) * cell, mid * cell);
            for (gy, bits) in g.iter().enumerate() {
                for gx in 0..GLYPH {
                    let wv = if bits & (1 << gx) != 0 { fgw } else { bgw };
                    for dy in 0..s {
                        for dx in 0..s {
                            self.surf
                                .put((y0 + gy * s + dy) * self.stride + x0 + gx * s + dx, wv);
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec;
    use std::vec::Vec;

    struct Mem(Vec<u32>);
    impl Surface for Mem {
        fn put(&mut self, idx: usize, word: u32) {
            self.0[idx] = word; // panics on out-of-bounds writes: that is the test
        }
    }

    fn console(w: usize, h: usize, stride: usize, o: PixelOrder) -> FbConsole<Mem> {
        FbConsole::new(Mem(vec![0; stride * h]), w, h, stride, o).unwrap()
    }

    #[test]
    fn backspace_moves_the_cursor_back_and_overwrites() {
        let mut c = console(1024, 768, 1024, PixelOrder::Bgr);
        c.write_str("ab");
        c.write_str("\u{8} \u{8}");
        c.write_str("c");
        assert_eq!((c.col, c.row), (2, 0));
        // at column 0 it stays there
        c.write_str("\r\u{8}");
        assert_eq!(c.col, 0);
    }

    #[test]
    fn geometry() {
        let c = console(1920, 1080, 1920, PixelOrder::Bgr);
        assert_eq!((c.cols(), c.rows()), (120, 67));
        let c = console(1024, 768, 1024, PixelOrder::Bgr);
        assert_eq!((c.cols(), c.rows()), (128, 96));
        assert!(FbConsole::new(Mem(vec![0; 10]), 100, 100, 100, PixelOrder::Bgr).is_none());
    }

    #[test]
    fn pixel_order() {
        let c = console(640, 480, 640, PixelOrder::Bgr);
        assert_eq!(c.word(0x11_22_33), 0x11_22_33);
        let c = console(640, 480, 640, PixelOrder::Rgb);
        assert_eq!(c.word(0x11_22_33), 0x33_22_11);
    }

    #[test]
    fn clipped_to_stride_and_wraps_and_pages() {
        // stride larger than width (padding) must never be written
        let mut c = console(800, 600, 832, PixelOrder::Bgr);
        let cols = c.cols();
        let rows = c.rows();
        for _ in 0..(cols * rows * 2 + 7) {
            c.put_byte(b'A');
        }
        assert!(c.pages >= 1);
        let m = &c.surface().0;
        for y in 0..600 {
            for x in 800..832 {
                assert_eq!(m[y * 832 + x], 0, "padding written at {x},{y}");
            }
        }
    }

    #[test]
    fn text_stays_above_a_status_band() {
        let mut c = console(800, 600, 800, PixelOrder::Bgr);
        c.status("API", YELLOW);
        let band_at = (c.rows() - BAND) * GLYPH * 800;
        let before = c.surface().0[band_at..].to_vec();
        assert!(before.contains(&YELLOW));
        for _ in 0..(c.cols() * c.rows() * 2) {
            c.put_byte(b'A');
        }
        assert!(c.pages >= 1);
        assert!(c.surface().0[band_at..] == before[..], "band overwritten");
    }

    #[test]
    fn glyph_drawn() {
        let mut c = console(640, 480, 640, PixelOrder::Bgr);
        c.write_str("A");
        let lit = (0..8 * 8)
            .filter(|i| c.surface().0[(i / 8) * 640 + i % 8] == FG)
            .count();
        assert!(lit > 10);
        // non-ASCII and control bytes never panic
        c.write_str("é\x01\x7f\t\r\n");
        c.banner("FV-TEST: PASS", GREEN);
    }
}
