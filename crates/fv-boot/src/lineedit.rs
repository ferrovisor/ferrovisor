//! The pre-boot menu as a state machine (ADR-040): keys in, outcome out.
//! The UEFI console glue lives in `hv/src/prompt.rs`; everything decidable is here and host-tested.

use alloc::string::String;

/// Longest line the editor accepts (the boot arguments are limited to `MAX_ARGS_BYTES`).
pub const MAX_LINE: usize = crate::args::MAX_ARGS_BYTES;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Key {
    Char(char),
    Enter,
    Backspace,
    Escape,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// keep reading keys (redraw `Menu::line()` while editing)
    Pending,
    /// boot normally
    Continue,
    /// stop here (nothing started yet)
    Halt,
    /// boot without a NIC for the management VM (`mgmt_nic=none`)
    NoNic,
    /// forget the consecutive-crash count (leaves safe mode; harmless if there were none)
    ClearCrashes,
    /// extra boot arguments typed by the operator, highest priority for this boot
    Edited(String),
}

#[derive(Default)]
pub struct Menu {
    editing: Option<String>,
    /// what the editor starts with: the current arguments (from `fv.cfg` and the load options)
    initial: String,
}

impl Menu {
    pub const TEXT: &'static str =
        "Enter = boot   e = edit boot arguments   n = boot without NIC   h = halt";
    /// Shown additionally when the previous boot(s) ended in a host crash.
    pub const TEXT_CRASHED: &'static str = "c = clear the crash counter and boot normally";

    pub fn new() -> Menu {
        Menu::default()
    }

    /// A menu whose editor starts with `text` (cut to `MAX_LINE`); the edited line replaces it.
    pub fn with_initial(text: &str) -> Menu {
        let end = text.len().min(MAX_LINE);
        Menu {
            editing: None,
            initial: text[..end].into(),
        }
    }

    /// The line being edited, if the operator is in the editor.
    pub fn line(&self) -> Option<&str> {
        self.editing.as_deref()
    }

    pub fn feed(&mut self, k: Key) -> Outcome {
        let Some(line) = self.editing.as_mut() else {
            return match k {
                Key::Enter => Outcome::Continue,
                Key::Char('e' | 'E') => {
                    self.editing = Some(self.initial.clone());
                    Outcome::Pending
                }
                Key::Char('n' | 'N') => Outcome::NoNic,
                Key::Char('h' | 'H') => Outcome::Halt,
                Key::Char('c' | 'C') => Outcome::ClearCrashes,
                _ => Outcome::Pending,
            };
        };
        match k {
            Key::Enter => Outcome::Edited(self.editing.take().unwrap_or_default()),
            Key::Escape => {
                self.editing = None;
                Outcome::Pending
            }
            Key::Backspace => {
                line.pop();
                Outcome::Pending
            }
            // printable ASCII only: the arguments are ASCII and may reach the kernel command line
            Key::Char(c) if (' '..='~').contains(&c) && line.len() < MAX_LINE => {
                line.push(c);
                Outcome::Pending
            }
            Key::Char(_) => Outcome::Pending,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn type_str(m: &mut Menu, s: &str) {
        for c in s.chars() {
            assert_eq!(m.feed(Key::Char(c)), Outcome::Pending);
        }
    }

    #[test]
    fn simple_choices() {
        assert_eq!(Menu::new().feed(Key::Enter), Outcome::Continue);
        assert_eq!(Menu::new().feed(Key::Char('n')), Outcome::NoNic);
        assert_eq!(Menu::new().feed(Key::Char('H')), Outcome::Halt);
        assert_eq!(Menu::new().feed(Key::Char('c')), Outcome::ClearCrashes);
        let mut m = Menu::new();
        assert_eq!(m.feed(Key::Char('x')), Outcome::Pending);
        assert_eq!(m.feed(Key::Escape), Outcome::Pending);
        assert_eq!(m.feed(Key::Backspace), Outcome::Pending);
        assert_eq!(m.line(), None);
    }

    #[test]
    fn editing_a_line() {
        let mut m = Menu::new();
        assert_eq!(m.feed(Key::Char('e')), Outcome::Pending);
        assert_eq!(m.line(), Some(""));
        type_str(&mut m, "mgmt_memm=700");
        for _ in 0..5 {
            m.feed(Key::Backspace);
        }
        type_str(&mut m, "=700 vtd=off");
        assert_eq!(m.line(), Some("mgmt_mem=700 vtd=off"));
        assert_eq!(
            m.feed(Key::Enter),
            Outcome::Edited("mgmt_mem=700 vtd=off".into())
        );
    }

    #[test]
    fn editor_starts_with_the_current_arguments() {
        let mut m = Menu::with_initial("display=fb mgmt_mem=512");
        m.feed(Key::Char('e'));
        assert_eq!(m.line(), Some("display=fb mgmt_mem=512"));
        for _ in 0..3 {
            m.feed(Key::Backspace);
        }
        type_str(&mut m, "700");
        assert_eq!(
            m.feed(Key::Enter),
            Outcome::Edited("display=fb mgmt_mem=700".into())
        );
        // escape and re-enter: the original text again
        let mut m = Menu::with_initial("a=1");
        m.feed(Key::Char('e'));
        m.feed(Key::Char('x'));
        m.feed(Key::Escape);
        m.feed(Key::Char('e'));
        assert_eq!(m.line(), Some("a=1"));
        // longer than the limit: cut
        let long = "a".repeat(MAX_LINE + 10);
        let mut m = Menu::with_initial(&long);
        m.feed(Key::Char('e'));
        assert_eq!(m.line().unwrap().len(), MAX_LINE);
    }

    #[test]
    fn escape_leaves_the_editor_and_keys_are_filtered() {
        let mut m = Menu::new();
        m.feed(Key::Char('e'));
        type_str(&mut m, "abc");
        m.feed(Key::Char('\u{e4}'));
        m.feed(Key::Char('\t'));
        assert_eq!(m.line(), Some("abc"));
        assert_eq!(m.feed(Key::Escape), Outcome::Pending);
        assert_eq!(m.line(), None);
        // a fresh editor starts empty, backspace on an empty line is harmless
        m.feed(Key::Char('e'));
        m.feed(Key::Backspace);
        assert_eq!(m.line(), Some(""));
    }

    #[test]
    fn line_length_is_bounded() {
        let mut m = Menu::new();
        m.feed(Key::Char('e'));
        for _ in 0..(MAX_LINE + 50) {
            m.feed(Key::Char('a'));
        }
        assert_eq!(m.line().unwrap().len(), MAX_LINE);
    }
}
