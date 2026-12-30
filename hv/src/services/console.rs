//! Log sinks and the global logger. UEFI ConOut is only a sink while boot services live.

use core::sync::atomic::{AtomicBool, Ordering};
use fv_arch::port::HwPort;
use fv_boot::args::{BootArgs, SerialCfg};
use fv_log::uart::{Debugcon, Uart16550};
use fv_log::{Context, Logger, Sink};

pub static LOGGER: Logger = Logger::new();
static UART: Uart16550<HwPort> = Uart16550::new(0x3F8, HwPort);
static DEBUGCON: Debugcon<HwPort> = Debugcon::new(HwPort);
static CONOUT: ConOut = ConOut;

/// Set right before ExitBootServices; firmware must never be touched afterwards.
pub static FIRMWARE_GONE: AtomicBool = AtomicBool::new(false);

struct ConOut;
impl Sink for ConOut {
    fn write_str(&self, s: &str) {
        if FIRMWARE_GONE.load(Ordering::Relaxed) {
            return;
        }
        uefi::system::with_stdout(|out| {
            let mut buf = [0u16; 128];
            let mut n = 0;
            for c in s.chars() {
                if c == '\n' {
                    buf[n] = '\r' as u16;
                    n += 1;
                }
                buf[n] = if (c as u32) < 0x80 {
                    c as u16
                } else {
                    '?' as u16
                };
                n += 1;
                if n >= 126 {
                    buf[n] = 0;
                    if let Ok(s) = uefi::CStr16::from_u16_with_nul(&buf[..=n]) {
                        let _ = out.output_string(s);
                    }
                    n = 0;
                }
            }
            buf[n] = 0;
            if let Ok(s) = uefi::CStr16::from_u16_with_nul(&buf[..=n]) {
                let _ = out.output_string(s);
            }
        });
    }
    fn enabled(&self) -> bool {
        !FIRMWARE_GONE.load(Ordering::Relaxed)
    }
}

fn context() -> Context {
    // Before the BSP's per-CPU block is active everything is CPU 0.
    let cpu = crate::percpu::current().map(|p| p.index).unwrap_or(0);
    Context {
        cpu,
        vm: None,
        vcpu: 0,
    }
}

/// Early console before boot arguments are known: debugcon + 16550 at 0x3F8.
pub fn init_early() {
    LOGGER.init_clock();
    LOGGER.add_sink(&DEBUGCON);
    UART.init();
    LOGGER.add_sink(&UART);
    fv_log::set_context_fn(context);
    let _ = log::set_logger(&LOGGER);
    fv_log::set_max_level(log::LevelFilter::Info);
}

/// Apply `log=` and `serial=` once the boot arguments are parsed.
/// debugcon stays on (harmless, QEMU-only). `serial=none` drops the 16550 and uses UEFI
/// ConOut instead (until ExitBootServices). Non-default UART ports are accepted but the
/// static UART keeps using 0x3F8 until SPCR support lands.
pub fn apply_args(args: &BootArgs) {
    if args.serial == SerialCfg::None {
        LOGGER.clear_sinks();
        LOGGER.add_sink(&DEBUGCON);
        LOGGER.add_sink(&CONOUT);
    }
    if args.fb {
        match crate::fbcon::init() {
            Ok(()) => {
                let replayed = replay_ring_to_fb();
                // ConOut draws on the same framebuffer: the GOP console replaces it.
                LOGGER.clear_sinks();
                LOGGER.add_sink(&DEBUGCON);
                if args.serial != SerialCfg::None {
                    LOGGER.add_sink(&UART);
                }
                LOGGER.add_sink(&crate::fbcon::SINK);
                if replayed > 0 {
                    log::info!("display: replayed {replayed} bytes of the earlier log");
                }
            }
            Err(e) => log::warn!("display=fb requested but unavailable: {e}"),
        }
    }
    let lvl = args
        .log
        .as_ref()
        .and_then(|l| fv_log::parse_level(l.as_str()))
        .unwrap_or(log::LevelFilter::Info);
    fv_log::set_max_level(lvl);
}

/// The framebuffer console was opened after the first log lines: draw what the RAM ring holds so
/// the screen shows the log from the start (nothing when the ring is off or still empty).
fn replay_ring_to_fb() -> usize {
    use fv_log::Sink;
    let mut off = 0u64;
    let mut total = 0usize;
    let mut buf = [0u8; 512];
    while let Some((start, _total, n)) = crate::logring::read(fv_hypercall::LOG_CUR, off, &mut buf)
    {
        if n == 0 {
            break;
        }
        crate::fbcon::SINK.write_str(&alloc::string::String::from_utf8_lossy(&buf[..n]));
        off = start + n as u64;
        total += n;
    }
    total
}

/// The boot prompt changed `display=`, `serial=` or `log=`: set the sinks up again. Only the
/// direction "more output" is supported (e.g. `display=fb` typed at the prompt); the log lines
/// before this point stay in the ring and on serial.
pub fn reconfigure(before: &BootArgs, after: &BootArgs) {
    let same = before.fb == after.fb
        && before.serial == after.serial
        && before.log.map(|l| l.as_str().len()) == after.log.map(|l| l.as_str().len())
        && before.log.as_ref().map(|l| l.as_str()) == after.log.as_ref().map(|l| l.as_str());
    if same {
        return;
    }
    apply_args(after);
    add_ring_sink();
    if crate::fbcon::active() && !before.fb {
        log::info!("display: framebuffer console {}", crate::fbcon::info());
    }
}

/// Mirror the log into the RAM ring (after `apply_args`, which rebuilds the sink list).
pub fn add_ring_sink() {
    if crate::logring::active() {
        LOGGER.add_sink(&crate::logring::SINK);
        if let Some(m) = crate::logring::take_init_message() {
            log::info!("{m}");
        }
    }
}

/// Print without taking the logger lock unconditionally (fatal paths).
#[macro_export]
macro_rules! fatal {
    ($($arg:tt)*) => {{
        $crate::console::LOGGER.raw(format_args!($($arg)*));
        $crate::console::LOGGER.raw(format_args!("\n"));
    }};
}
