//! Pre-boot key prompt (ADR-040). Runs before ExitBootServices, so the
//! firmware's own keyboard support (USB included) does the input; no driver in the hypervisor.
//! `boot_wait=0` skips it entirely. The menu logic is `fv_boot::lineedit`, host-tested.

use core::time::Duration;

use fv_boot::args::{BootArgs, NicArg};
use fv_boot::lineedit::{Key, Menu, Outcome};
use uefi::boot;
use uefi::proto::console::text::{Key as UKey, ScanCode};
use uefi::CString16;

fn out(s: &str) {
    if let Ok(c) = CString16::try_from(s) {
        uefi::system::with_stdout(|o| {
            let _ = o.output_string_lossy(&c);
        });
    }
}

/// A key typed on the firmware console, if any.
fn poll() -> Option<Key> {
    match uefi::system::with_stdin(|i| i.read_key()) {
        Ok(Some(UKey::Printable(c))) => Some(match char::from(c) {
            '\r' | '\n' => Key::Enter,
            '\u{8}' => Key::Backspace,
            ch => Key::Char(ch),
        }),
        Ok(Some(UKey::Special(ScanCode::ESCAPE))) => Some(Key::Escape),
        // serial terminals send 0x7f for Backspace; the firmware reports it as Delete
        Ok(Some(UKey::Special(ScanCode::DELETE))) => Some(Key::Backspace),
        Ok(Some(UKey::Special(_))) => Some(Key::Char('\0')),
        _ => None,
    }
}

fn console_has_input() -> bool {
    uefi::table::system_table_raw().is_some_and(|st| {
        // SAFETY: the system table pointer is valid while boot services are active.
        let st = unsafe { st.as_ref() };
        !st.stdin.is_null() && !st.boot_services.is_null()
    })
}

/// Wait `wait_s` seconds for a key; with one, run the menu. `text` is the current arguments as text
/// (`fv.cfg` and load options): shown, and what `e` offers for editing. Returns the (possibly
/// edited) arguments; an edited line replaces them all.
pub fn run(args: BootArgs, text: &str, wait_s: u32) -> BootArgs {
    if wait_s == 0 {
        return args;
    }
    if !console_has_input() {
        log::info!("FV-BOOT: no console input, boot menu skipped");
        return args;
    }
    out(&alloc::format!(
        "Ferrovisor: press any key within {wait_s} s for the boot menu\r\n"
    ));
    let mut pressed = false;
    for _ in 0..wait_s.saturating_mul(10) {
        if poll().is_some() {
            pressed = true;
            break;
        }
        boot::stall(Duration::from_millis(100));
    }
    if !pressed {
        log::info!("FV-BOOT: no key, continuing");
        return args;
    }
    out(&alloc::format!("\r\n{}\r\n", Menu::TEXT));
    if crate::logring::crash_info().0 > 0 {
        out(&alloc::format!("{}\r\n", Menu::TEXT_CRASHED));
    }
    if !text.is_empty() {
        out(&alloc::format!("Current arguments: {text}\r\n"));
    }
    let mut menu = Menu::with_initial(text);
    let mut shown = 0usize;
    loop {
        let Some(k) = poll() else {
            boot::stall(Duration::from_millis(20));
            continue;
        };
        let was_editing = menu.line().is_some();
        let outcome = menu.feed(k);
        // echo: the edited line grows or shrinks at its end
        match (was_editing, menu.line()) {
            (false, Some(l)) => {
                out("arguments> ");
                out(l);
                shown = l.len();
            }
            (_, Some(l)) => {
                if l.len() > shown {
                    out(&l[shown..]);
                } else {
                    for _ in l.len()..shown {
                        out("\u{8} \u{8}");
                    }
                }
                shown = l.len();
            }
            (true, None) => out("\r\n"),
            _ => {}
        }
        match outcome {
            Outcome::Pending => {}
            Outcome::Continue => {
                log::info!("FV-BOOT: boot menu: continue");
                return args;
            }
            Outcome::Halt => {
                log::warn!("FV-BOOT: boot menu: halt requested");
                loop {
                    boot::stall(Duration::from_secs(1));
                }
            }
            Outcome::ClearCrashes => {
                crate::logring::clear_crashes();
                log::info!("FV-BOOT: boot menu: crash counter cleared");
                return args;
            }
            Outcome::NoNic => {
                log::info!("FV-BOOT: boot menu: management VM without NIC");
                let mut a = args;
                a.mgmt_nic = Some(NicArg::None);
                return a;
            }
            Outcome::Edited(line) => {
                log::info!("FV-BOOT: boot menu: arguments `{line}`");
                return BootArgs::parse(&line);
            }
        }
    }
}
