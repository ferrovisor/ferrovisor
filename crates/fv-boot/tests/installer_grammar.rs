//! The installation tool (`ferrovisor config check`, crate `ferrovisor`) carries its own table of the keys of `fv.cfg`
//! and their value rules (ADR-058). This test runs the tool's validator and the hypervisor's parser on the same texts
//! and fails when they disagree, so a change of `args.rs` or `config.rs` that the table does not follow breaks CI.
//!
//! It compares:
//! 1. the set of keys: every `"key" =>` arm of `BootArgs::parse` against the table (read from the source text);
//! 2. for every key and a corpus of values (including every boundary of the ranges in `fv_boot::config`): whether the
//!    tool accepts `key=value` exactly when the hypervisor parses it without an `unknown` count and `resolve` makes no
//!    note;
//! 3. the ranges and defaults in the table against the constants of `fv_boot::config`;
//! 4. whole files (comments, line breaks, duplicates, `mgmt_admin` accumulating): the number of errors of the tool
//!    against `unknown` plus the range notes of the hypervisor;
//! 5. the keys of `docs/06-boot-arguments.md` against the table, and its example.
//!
//! Known, on purpose: the tool is stricter for `log=` (the hypervisor falls back to `info` for a word that is not a
//! level) and for an empty string value; for those only "tool accepts => hypervisor accepts" is required.

use ferrovisor::install::bootcfg::{self, Rule, Severity, Tier};
use fv_boot::args::BootArgs;
use fv_boot::config::{self, resolve};

/// How many problems the hypervisor sees in a text: invalid or unknown tokens plus values replaced by defaults.
fn hv_problems(text: &str) -> usize {
    let a = BootArgs::parse(text);
    let (_, notes) = resolve(&a);
    // `resolve` adds one summary note for the invalid tokens; the range notes are the others
    a.unknown as usize + notes.len() - usize::from(a.unknown > 0)
}

fn tool_errors(text: &str) -> usize {
    bootcfg::check_text(text).errors()
}

#[test]
fn keys_of_the_table_are_the_keys_of_the_parser() {
    let src = include_str!("../src/args.rs");
    let start = src
        .find("pub fn parse(text: &str)")
        .expect("BootArgs::parse");
    let end = src.find("pub fn parse_ucs2").expect("parse_ucs2");
    // the arms of the `match k` have a fixed indentation; the value arms inside them are indented deeper
    let indent = " ".repeat(20);
    let mut parser_keys: Vec<&str> = src[start..end]
        .lines()
        .filter(|l| l.starts_with(&format!("{indent}\"")))
        .filter_map(|l| {
            l.trim_start()
                .strip_prefix('"')?
                .split_once('"')
                .map(|(k, _)| k)
        })
        .collect();
    parser_keys.sort_unstable();
    assert!(
        parser_keys.len() > 25,
        "the key arms were not found: {parser_keys:?}"
    );
    let mut table: Vec<&str> = bootcfg::KEYS.iter().map(|k| k.name).collect();
    table.sort_unstable();
    assert_eq!(
        parser_keys, table,
        "keys of fv_boot::args::BootArgs::parse and of ferrovisor::install::bootcfg::KEYS differ"
    );
}

fn corpus() -> Vec<String> {
    let mut v: Vec<String> = [
        "0",
        "1",
        "2",
        "3",
        "7",
        "63",
        "64",
        "65",
        "100",
        "255",
        "256",
        "257",
        "511",
        "512",
        "513",
        "1023",
        "1024",
        "1025",
        "3071",
        "3072",
        "3073",
        "4194303",
        "4194304",
        "4194305",
        "56",
        "57344",
        "57345",
        "4294967295",
        "4294967296",
        "18446744073709551615",
        "18446744073709551616",
        "-1",
        "+5",
        "01",
        "1e3",
        "0x10",
        "abc",
        "",
        "on",
        "off",
        "none",
        "first",
        "auto",
        "fb",
        "hw",
        "reset",
        "halt",
        "strict",
        "census",
        "quiesce",
        "noquirks",
        "noaspm",
        "trace",
        "flush",
        "default",
        "info",
        "debug",
        "warn",
        "error",
        "loud",
        "0x0",
        "0x3f8",
        "0X3F8",
        "0xffff",
        "0x10000",
        "0x1_0",
        "0x",
        "0xg",
        "0x+10",
        "0xffffffff",
        "0x100000000",
        "0xffff_ffff_ffff_ffff",
        "0x1_0000_0000_0000_0000",
        "3f8",
        "03:00.0",
        "0000:03:00.0",
        "ff:1f.7",
        "00:00.8",
        "00:20.0",
        "100:00.0",
        "0:0.0",
        "1:2.3",
        "00:00:00.0",
        "0001:03:00.0",
        "03:00",
        "192.0.2.0/24",
        "192.0.2.0/32",
        "192.0.2.0/33",
        "192.0.2.0/0",
        "192.0.2.0/",
        "192.0.2.0",
        "1.2.3/24",
        "1.2.3.4.5/24",
        "256.0.0.1/8",
        "1.2.3.4/008",
        "1.2.3.4/0008",
        "192.0.2.0/24,198.51.100.0/24",
        "192.0.2.0/24,",
        ",192.0.2.0/24",
        "192.0.2.0/24,,198.51.100.0/24",
        "-1.2.3.4/8",
        "boot",
        "a_name_with_32_chars_exactly_ok_ab",
        "a_name_that_is_longer_than_thirty_two_chars_xx",
        "a_name_that_is_longer_than_sixty_four_chars_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "x-y.z",
        "é",
        "✓",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let h = "0123456789abcdef".repeat(4);
    v.push(h.clone());
    v.push(h[..63].to_string());
    v.push(format!("{h}0"));
    v.push(h.to_uppercase());
    v.push(format!("g{}", &h[1..]));
    // every range boundary the hypervisor knows, and its neighbours
    for c in [
        config::MGMT_MEM_MIN,
        config::MGMT_MEM_MAX,
        config::MGMT_MEM_DEFAULT,
        config::GUEST_MEM_MAX,
        config::GUEST_LOW_MIN,
        config::GUEST_LOW_DEFAULT,
        config::MGMT_VCPUS_DEFAULT,
        config::MGMT_VCPUS_MAX,
        config::HEAP_DEFAULT,
        config::HEAP_MAX,
        config::POOL_MIN,
        config::POOL_MAX,
        u64::from(config::FORK_COW_DEFAULT),
        u64::from(config::BOOT_WAIT_DEFAULT),
        u64::from(config::BOOT_WAIT_MAX),
        u64::from(config::CRASH_LIMIT_DEFAULT),
        u64::from(config::CRASH_LIMIT_MAX),
        u64::from(config::HEALTHY_DEFAULT),
        u64::from(config::HEALTHY_MAX),
    ] {
        for d in [c.wrapping_sub(2), c.wrapping_sub(1), c, c + 1, c + 2] {
            v.push(d.to_string());
        }
    }
    v.sort();
    v.dedup();
    v
}

#[test]
fn tool_and_hypervisor_agree_on_every_key_and_value() {
    let corpus = corpus();
    let mut accepted = 0;
    let mut checked = 0;
    for key in bootcfg::KEYS {
        // the tool is stricter here, see the module comment
        let stricter = matches!(key.rule, Rule::LogLevel | Rule::Str(_));
        for v in &corpus {
            let text = format!("{}={v}\n", key.name);
            let hv_ok = hv_problems(&text) == 0;
            let tool_ok = tool_errors(&text) == 0;
            checked += 1;
            if stricter {
                assert!(
                    !tool_ok || hv_ok,
                    "{text:?}: the tool accepts what the hypervisor rejects"
                );
                if matches!(key.rule, Rule::Str(_)) && !v.is_empty() {
                    assert_eq!(
                        tool_ok, hv_ok,
                        "{text:?}: tool {tool_ok}, hypervisor {hv_ok}"
                    );
                }
            } else {
                assert_eq!(
                    tool_ok, hv_ok,
                    "{text:?}: tool accepts = {tool_ok}, hypervisor accepts = {hv_ok} (rule {:?})",
                    key.rule
                );
            }
            accepted += usize::from(tool_ok);
        }
    }
    for w in ["off", "error", "warn", "info", "debug", "trace"] {
        assert_eq!(tool_errors(&format!("log={w}\n")), 0);
    }
    // the corpus is not trivial: many pairs are accepted and many are not
    assert!(
        accepted > 150 && accepted < checked / 2,
        "{accepted} of {checked}"
    );
}

#[test]
fn every_keys_default_and_example_parse_in_the_hypervisor() {
    for k in bootcfg::KEYS {
        for v in [k.default, k.example] {
            if v.is_empty() || v.starts_with('<') {
                continue;
            }
            assert_eq!(
                hv_problems(&format!("{}={v}\n", k.name)),
                0,
                "{}={v}",
                k.name
            );
        }
    }
}

#[test]
fn ranges_are_those_of_the_hypervisor() {
    let range = |name: &str| match bootcfg::lookup(name).unwrap().rule {
        Rule::Uint { min, max, even, .. } => (min, max, even),
        r => panic!("{name}: {r:?}"),
    };
    assert_eq!(
        range("mgmt_mem"),
        (config::MGMT_MEM_MIN, config::MGMT_MEM_MAX, true)
    );
    assert_eq!(range("mgmt_vcpus"), (1, config::MGMT_VCPUS_MAX, false));
    assert_eq!(
        range("guest_low"),
        (config::GUEST_LOW_MIN, config::GUEST_LOW_DEFAULT, true)
    );
    assert_eq!(
        range("heap"),
        (config::HEAP_DEFAULT, config::HEAP_MAX, false)
    );
    assert_eq!(range("pool"), (config::POOL_MIN, config::POOL_MAX, false));
    assert_eq!(range("fork_cow"), (1, 100, false));
    assert_eq!(
        range("boot_wait"),
        (0, u64::from(config::BOOT_WAIT_MAX), false)
    );
    assert_eq!(
        range("crash_limit"),
        (0, u64::from(config::CRASH_LIMIT_MAX), false)
    );
    assert_eq!(
        range("healthy_s"),
        (1, u64::from(config::HEALTHY_MAX), false)
    );
    assert_eq!(bootcfg::ADMIN_MAX, fv_boot::args::AdminList::MAX);
    // the defaults shown in the table are the hypervisor's
    let d = |n: &str| bootcfg::lookup(n).unwrap().default.to_string();
    assert_eq!(d("mgmt_mem"), config::MGMT_MEM_DEFAULT.to_string());
    assert_eq!(d("mgmt_vcpus"), config::MGMT_VCPUS_DEFAULT.to_string());
    assert_eq!(d("heap"), config::HEAP_DEFAULT.to_string());
    assert_eq!(d("fork_cow"), config::FORK_COW_DEFAULT.to_string());
    assert_eq!(d("guest_low"), config::GUEST_LOW_DEFAULT.to_string());
    assert_eq!(d("boot_wait"), config::BOOT_WAIT_DEFAULT.to_string());
    assert_eq!(d("crash_limit"), config::CRASH_LIMIT_DEFAULT.to_string());
    assert_eq!(d("healthy_s"), config::HEALTHY_DEFAULT.to_string());
}

#[test]
fn whole_files_are_read_the_same_way() {
    let h = "ab".repeat(32);
    let nets9: Vec<String> = (0..9).map(|i| format!("192.0.2.{i}/32")).collect();
    let texts: Vec<String> = vec![
        String::new(),
        "# only a comment\n\n   \t\n".into(),
        "display=fb mgmt_mem=512 # mgmt_mem=1\r\nlog=info\r\n\tserial=none".into(),
        "display=fb\ndisplay=none\ndisplay=bogus\nsmt=on smt=off\nboot_wait=1 boot_wait=500 boot_wait=601\n".into(),
        "mgmt_admin=192.0.2.0/24\nmgmt_admin=198.51.100.0/24,203.0.113.0/24\nmgmt_admin=10.0.0.0/33\n".into(),
        format!("mgmt_admin={}\n", nets9.join(",")),
        format!(
            "mgmt_admin={}\nmgmt_admin=10.0.0.0/8\nmgmt_admin=10.1.0.0/16\nmgmt_admin=10.2.0.0/16\n",
            nets9[..7].join(",")
        ),
        format!("mgmt_admin={}\nmgmt_admin={}\n", nets9[..4].join(","), nets9[4..8].join(",")),
        format!("mgmt_token={h}#comment\nmgmt_token={h}\n"),
        "mgmt_token=ab#cd\n".into(),
        "vtd=off vtd=on vtd=trace vtd=flush pci=census pci=quiesce pci=noquirks pci=noaspm\n".into(),
        "bogus=1\nsmt\nsmt=\n=on\nmgmt_mem=\n==\nboot_wait=1=2\n".into(),
        "mgmt_mem=768 mgmt_vcpus=2 heap=96 mgmt_nic=first boot_wait=0 on_panic=explode bogus_key=1".into(),
        "pool=auto pool=1024 pool=auto pool=100\nring=off ring=0xdead_0000 ring=zzz\nucode_min=0x2f ucode=strict ucode=loose\n".into(),
        "mgmt_mem=\"512\"\nmgmt_mem='512'\n".into(),
        "mgmt_mem = 512\n".into(),
    ];
    for t in &texts {
        assert_eq!(tool_errors(t), hv_problems(t), "text {t:?}");
    }
}

#[test]
fn a_file_the_hypervisor_would_ignore_is_an_error_for_the_tool() {
    // `core::str::from_utf8` fails in hv/src/lib.rs: the whole file is dropped
    assert!(String::from_utf8(b"display=fb\n\xff".to_vec()).is_err());
    assert_eq!(bootcfg::check_bytes(b"display=fb\n\xff").errors(), 1);
}

/// The first column of the tables of `docs/06-boot-arguments.md`: the key in backticks.
fn documented_keys() -> Vec<String> {
    include_str!("../../../docs/06-boot-arguments.md")
        .lines()
        .filter(|l| l.starts_with("| `"))
        // the first cell may name several keys (`ucode_min=0xREV`, `ucode=strict`); words without `=` are values
        .flat_map(|l| {
            l.split('|')
                .nth(1)
                .unwrap_or("")
                .split('`')
                .skip(1)
                .step_by(2)
        })
        .filter(|seg| seg.contains('='))
        .map(|seg| seg.split('=').next().unwrap().to_string())
        .filter(|k| !k.is_empty() && k.chars().all(|c| c.is_ascii_lowercase() || c == '_'))
        .collect()
}

#[test]
fn documented_keys_are_in_the_table_and_the_production_ones_are_documented() {
    let docs = documented_keys();
    assert!(docs.len() > 20, "{docs:?}");
    for k in &docs {
        assert!(
            bootcfg::lookup(k).is_some(),
            "docs/06-boot-arguments.md documents `{k}`, which the tool does not know"
        );
    }
    for k in bootcfg::KEYS.iter().filter(|k| k.tier == Tier::Production) {
        assert!(
            docs.iter().any(|d| d == k.name),
            "production key `{}` is not in docs/06-boot-arguments.md",
            k.name
        );
    }
}

#[test]
fn the_documented_example_and_the_scenarios_argument_sets_validate() {
    // the fenced block under "## Example" of the documentation
    let doc = include_str!("../../../docs/06-boot-arguments.md");
    let ex = doc.split("## Example").nth(1).expect("example section");
    let block = ex.split("```").nth(1).expect("fenced block");
    let r = bootcfg::check_text(block);
    assert_eq!(r.errors(), 0, "{}", r.render("docs/06 example"));
    assert!(r.settings.len() >= 4);
    assert_eq!(hv_problems(block), 0);

    // argument sets of the production scenarios of the tests repository (`prod_*.toml`): the valid ones
    let hash = "374f64d90ac53c2b5d068aeaee1646d3a1ba4bdc6c8df15a581aacc5b77037f5";
    let with_token = format!("mgmt_token={hash}");
    let valid: Vec<Vec<&str>> = vec![
        vec!["display=fb", "boot_wait=10", "mgmt_nic=none"],
        vec!["display=fb", "boot_wait=1", "mgmt_nic=none"],
        vec!["healthy_s=3", "mgmt_nic=none"],
        vec!["boot_wait=10"],
        vec!["boot_wait=10", "mgmt_nic=none"],
        vec!["vtd=off"],
        vec!["boot_wait=1", "mgmt_nic=none"],
        vec!["guest_low=1024"],
        vec!["pool=2048"],
        vec!["mgmt_admin=192.0.2.0/24", &with_token],
    ];
    for set in &valid {
        let text = set.join("\n");
        assert_eq!(bootcfg::check_text(&text).errors(), 0, "{set:?}");
        assert_eq!(hv_problems(&text), 0, "{set:?}");
    }
    // the invalid set of `prod_boot_args`: the tool names what the hypervisor ignores
    let bad =
        "mgmt_mem=768 mgmt_vcpus=2 heap=96 mgmt_nic=first boot_wait=0 on_panic=explode bogus_key=1";
    let r = bootcfg::check_text(bad);
    let keys: Vec<&str> = r
        .findings
        .iter()
        .filter(|f| f.severity == Severity::Error)
        .map(|f| f.key.as_str())
        .collect();
    assert_eq!(keys, ["on_panic", "bogus_key"]);
    assert_eq!(hv_problems(bad), 2);
}

/// `config new` writes what the hypervisor reads without a note.
#[test]
fn a_generated_file_is_clean_for_the_hypervisor() {
    let given = vec![
        ("mgmt_admin".to_string(), "192.0.2.0/24".to_string()),
        ("mgmt_token".to_string(), "cd".repeat(32)),
        ("mgmt_mem".to_string(), "1024".to_string()),
        ("on_panic".to_string(), "halt".to_string()),
    ];
    let (text, _) = bootcfg::render_new(&given).unwrap();
    assert_eq!(hv_problems(&text), 0);
    let a = BootArgs::parse(&text);
    assert_eq!(a.mgmt_mem, Some(1024));
    assert_eq!(a.mgmt_token.unwrap().as_str(), "cd".repeat(32));
    assert!(!a.mgmt_admin.is_empty());
    let (empty, _) = bootcfg::render_new(&[]).unwrap();
    assert_eq!(hv_problems(&empty), 0);
    assert_eq!(BootArgs::parse(&empty).mgmt_mem, None);
}
