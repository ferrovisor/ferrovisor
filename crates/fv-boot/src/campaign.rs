//! `hw_all`: run the hardware scenarios one after the other across reboots and keep the result of
//! each, so a single boot of one stick tests as much as possible even if a stage hangs.
//!
//! State lives in the log of the previous boot (the RAM ring survives a warm reset): every boot
//! starts by re-printing the results it inherited as `FV-ALL: result <stage> ...` lines, then
//! announces `FV-ALL: running <stage>` and hands over to the stage. The next boot finds the stage's
//! outcome in that log (`FV-TEST: PASS` / `FAIL ...`); no verdict means the stage hung or reset the
//! machine. Pure text logic, host-testable.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

/// Order: least to most risky. Each one is an ordinary scenario.
pub const STAGES: &[&str] = &[
    "hw_probe",
    "hw_smoke",
    "hw_vtd",
    "hw_linux",
    "hw_linux_smp",
    "hw_boot_time",
    "hw_fork_many",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    Pass,
    Fail(String),
    /// no verdict: hang, watchdog reset or power cut; carries the last progress line
    Hung(String),
}

impl Status {
    pub fn word(&self) -> &'static str {
        match self {
            Status::Pass => "PASS",
            Status::Fail(_) => "FAIL",
            Status::Hung(_) => "HUNG",
        }
    }
    pub fn detail(&self) -> &str {
        match self {
            Status::Pass => "",
            Status::Fail(d) | Status::Hung(d) => d,
        }
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub done: Vec<(String, Status)>,
}

impl Report {
    pub fn next(&self) -> Option<&'static str> {
        STAGES
            .iter()
            .copied()
            .find(|s| !self.done.iter().any(|(d, _)| d == s))
    }
    pub fn all_pass(&self) -> bool {
        self.done.iter().all(|(_, s)| *s == Status::Pass)
    }
}

/// The text after the log line prefix (`[ts] cpuN ctx LEVEL module: `) up to the marker, if any.
fn after<'a>(line: &'a str, marker: &str) -> Option<&'a str> {
    line.find(marker).map(|i| line[i + marker.len()..].trim())
}

fn short(s: &str) -> String {
    // drop the log prefix, keep the message, bounded
    let msg = s.split_once(": ").map_or(s, |(_, m)| m);
    msg.chars().take(100).collect()
}

/// Recover the campaign state from the previous boot's log.
pub fn parse(prev: &str) -> Report {
    let mut rep = Report::default();
    let lines: Vec<&str> = prev.lines().collect();
    if lines.iter().any(|l| l.contains("FV-ALL: complete")) {
        return rep; // finished campaign: a new boot starts a new one
    }
    for l in &lines {
        if let Some(r) = after(l, "FV-ALL: result ") {
            let mut it = r.splitn(3, ' ');
            let (Some(stage), Some(word)) = (it.next(), it.next()) else {
                continue;
            };
            let detail = it.next().unwrap_or("").to_string();
            let st = match word {
                "PASS" => Status::Pass,
                "FAIL" => Status::Fail(detail),
                _ => Status::Hung(detail),
            };
            if !rep.done.iter().any(|(d, _)| d == stage) {
                rep.done.push((stage.to_string(), st));
            }
        }
    }
    // the stage that was running when the previous boot ended
    if let Some(pos) = lines.iter().rposition(|l| l.contains("FV-ALL: running ")) {
        let stage = after(lines[pos], "FV-ALL: running ").unwrap_or("");
        if !stage.is_empty() && !rep.done.iter().any(|(d, _)| d == stage) {
            let tail = &lines[pos + 1..];
            let verdict = tail.iter().rev().find_map(|l| {
                after(l, "FV-TEST: ").map(|v| {
                    if v.starts_with("PASS") {
                        Status::Pass
                    } else {
                        Status::Fail(
                            v.trim_start_matches("FAIL")
                                .trim()
                                .chars()
                                .take(100)
                                .collect(),
                        )
                    }
                })
            });
            let st = verdict.unwrap_or_else(|| {
                let last = tail
                    .iter()
                    .rev()
                    .find(|l| l.contains("FV-HW:") || l.contains("FV-"))
                    .or(tail.last())
                    .map_or("no output", |l| l);
                Status::Hung(short(last))
            });
            rep.done.push((stage.to_string(), st));
        }
    }
    rep
}

/// The line a boot prints for an inherited or fresh result (parsed again by the next boot).
pub fn result_line(stage: &str, st: &Status) -> String {
    let mut s = alloc::format!("FV-ALL: result {stage} {}", st.word());
    if !st.detail().is_empty() {
        s += " ";
        s += st.detail();
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn l(m: &str) -> String {
        alloc::format!("[   123456] cpu0 hv INFO  hv::scenarios: {m}")
    }

    #[test]
    fn log_of_a_real_bare_metal_leg() {
        // previous-boot log of hw_all's first leg on the lab box (2026-11-08)
        let log = include_str!("../tests/data/hw_all_leg1.log");
        let r = parse(log);
        assert_eq!(r.done, [("hw_probe".to_string(), Status::Pass)]);
        assert_eq!(r.next(), Some("hw_smoke"));
    }

    #[test]
    fn first_boot_has_no_state() {
        assert_eq!(parse("").next(), Some("hw_probe"));
        assert_eq!(parse("logring: boot #1\nsomething else").done.len(), 0);
    }

    #[test]
    fn passed_stage_is_recorded_and_next_follows() {
        let log = [
            l("FV-ALL: running hw_probe"),
            l("FV-PROBE: acpi tables: FACP"),
            l("FV-TEST: PASS"),
        ]
        .join("\n");
        let r = parse(&log);
        assert_eq!(r.done, [("hw_probe".to_string(), Status::Pass)]);
        assert_eq!(r.next(), Some("hw_smoke"));
    }

    #[test]
    fn failed_and_hung_stages_do_not_stop_the_campaign() {
        let boot2 = [
            l(&result_line("hw_probe", &Status::Pass)),
            l("FV-ALL: running hw_smoke"),
            l("FV-HW: stage 2: guest touches unmapped memory"),
            l("FV-TEST: FAIL stage 2: boom"),
        ]
        .join("\n");
        let r2 = parse(&boot2);
        assert_eq!(
            r2.done[1],
            ("hw_smoke".into(), Status::Fail("stage 2: boom".into()))
        );
        // third boot: the inherited lines are re-printed, then hw_vtd hangs (no verdict)
        let mut boot3: Vec<String> = r2
            .done
            .iter()
            .map(|(s, st)| l(&result_line(s, st)))
            .collect();
        boot3.push(l("FV-ALL: running hw_vtd"));
        boot3.push(l("FV-VTD-STEP: about to ENABLE DMA TRANSLATION"));
        let r3 = parse(&boot3.join("\n"));
        assert_eq!(r3.done.len(), 3);
        assert!(
            matches!(&r3.done[2], (s, Status::Hung(d)) if s == "hw_vtd" && d.contains("ENABLE DMA"))
        );
        assert_eq!(r3.next(), Some("hw_linux"));
        assert!(!r3.all_pass());
    }

    #[test]
    fn complete_campaign_restarts_and_every_stage_runs_once() {
        let mut lines = alloc::vec![];
        for s in STAGES {
            lines.push(l(&result_line(s, &Status::Pass)));
        }
        let full = parse(&lines.join("\n"));
        assert_eq!(full.next(), None);
        assert!(full.all_pass());
        lines.push(l("FV-ALL: complete"));
        assert_eq!(parse(&lines.join("\n")).done.len(), 0);
    }
}
