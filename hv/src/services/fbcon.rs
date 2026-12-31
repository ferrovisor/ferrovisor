//! UEFI GOP framebuffer log sink (machines without serial). Rendering lives in `fv-fbcon`;
//! this file only finds the framebuffer and does the raw pixel stores.

use core::sync::atomic::{AtomicBool, Ordering};
use fv_fbcon::{FbConsole, PixelOrder, Surface};
use fv_log::Sink;
use uefi::boot;
use uefi::proto::console::gop::{GraphicsOutput, PixelFormat};

struct RawFb {
    base: *mut u32,
    words: usize,
}

// SAFETY: the framebuffer is plain memory-mapped RAM owned exclusively by this console; all
// access goes through the `FB` mutex.
unsafe impl Send for RawFb {}

impl Surface for RawFb {
    fn put(&mut self, idx: usize, word: u32) {
        if idx < self.words {
            store(self.base, idx, word);
        }
    }
}

fn store(base: *mut u32, idx: usize, word: u32) {
    // SAFETY: `idx < words` was checked by the caller and `base..base+words` is the GOP
    // framebuffer, identity-mapped (UEFI tables, later `mem::map_mmio`).
    unsafe { core::ptr::write_volatile(base.add(idx), word) }
}

static FB: spin::Mutex<Option<FbConsole<RawFb>>> = spin::Mutex::new(None);
/// False while the framebuffer might not be mapped (during the page-table switch).
static USABLE: AtomicBool = AtomicBool::new(false);
static ACTIVE: AtomicBool = AtomicBool::new(false);
/// (base, bytes) of the framebuffer for `map_after_switch`.
static REGION: spin::Mutex<(u64, u64)> = spin::Mutex::new((0, 0));

pub struct FbSink;
pub static SINK: FbSink = FbSink;

impl Sink for FbSink {
    fn write_str(&self, s: &str) {
        if let Some(mut g) = FB.try_lock() {
            if let Some(fb) = g.as_mut() {
                fb.write_str(s);
                flush();
            }
        }
    }
    fn enabled(&self) -> bool {
        USABLE.load(Ordering::Relaxed)
    }
}

/// Drain the write-combining buffers so that the text shows up now (also before a halt).
fn flush() {
    // SAFETY: SFENCE has no preconditions; SSE is part of x86-64.
    unsafe { core::arch::x86_64::_mm_sfence() };
}

pub fn active() -> bool {
    ACTIVE.load(Ordering::Relaxed)
}

/// Locate the GOP framebuffer and start the console. Returns a description for the log.
pub fn init() -> Result<(), &'static str> {
    if active() {
        return Ok(());
    }
    let h = boot::get_handle_for_protocol::<GraphicsOutput>().map_err(|_| "no GOP")?;
    let mut gop =
        boot::open_protocol_exclusive::<GraphicsOutput>(h).map_err(|_| "GOP open failed")?;
    let mi = gop.current_mode_info();
    let order = match mi.pixel_format() {
        PixelFormat::Rgb => PixelOrder::Rgb,
        PixelFormat::Bgr => PixelOrder::Bgr,
        _ => return Err("GOP pixel format unsupported (Bitmask/BltOnly)"),
    };
    let (w, hgt) = mi.resolution();
    let stride = mi.stride();
    let mut f = gop.frame_buffer();
    let (base, size) = (f.as_mut_ptr(), f.size());
    let words = (stride * hgt).min(size / 4);
    let raw = RawFb {
        base: base as *mut u32,
        words,
    };
    let c = FbConsole::new(raw, w, hgt, stride, order).ok_or("framebuffer too small")?;
    *REGION.lock() = (base as u64, size as u64);
    *FB.lock() = Some(c);
    USABLE.store(true, Ordering::SeqCst);
    ACTIVE.store(true, Ordering::SeqCst);
    Ok(())
}

pub fn info() -> alloc::string::String {
    match FB.lock().as_ref() {
        Some(c) => alloc::format!("{}x{} cells at {:#x}", c.cols(), c.rows(), REGION.lock().0),
        None => alloc::string::String::from("off"),
    }
}

/// Call right before the CR3 switch: the framebuffer is unmapped until `map_after_switch`.
pub fn suspend() {
    USABLE.store(false, Ordering::SeqCst);
}

/// Map the framebuffer in the hypervisor's own page tables (write-combining) and resume output.
pub fn resume() {
    if !active() {
        return;
    }
    let (base, size) = *REGION.lock();
    if crate::mem::map_framebuffer(base, size).is_ok() {
        USABLE.store(true, Ordering::SeqCst);
    }
}

/// Coloured status band at the bottom; it stays while the log goes on above it.
pub fn status_banner(msg: &str, rgb: u32) {
    if !active() || !USABLE.load(Ordering::Relaxed) {
        return;
    }
    if let Some(mut g) = FB.try_lock() {
        if let Some(fb) = g.as_mut() {
            fb.status(msg, rgb);
            flush();
        }
    }
}

/// Big PASS/FAIL band at the bottom of the screen (called from the final exit path).
pub fn final_banner(pass: bool) {
    if !active() || !USABLE.load(Ordering::Relaxed) {
        return;
    }
    // try_lock: the exit path may be a panic while the lock is held.
    let mut g = match FB.try_lock() {
        Some(g) => g,
        None => return,
    };
    if let Some(fb) = g.as_mut() {
        if pass {
            fb.banner(
                "FV-TEST: PASS - machine halted, safe to power off",
                fv_fbcon::GREEN,
            );
        } else {
            fb.banner(
                "FV-TEST: FAIL - see log above, machine halted",
                fv_fbcon::RED,
            );
        }
        flush();
    }
}
