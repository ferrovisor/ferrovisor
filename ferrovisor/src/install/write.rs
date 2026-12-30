//! `ferrovisor write`: put the image and `fv.cfg` on a mounted EFI system partition or stick. It never partitions,
//! formats or mounts, and it refuses a block device.

use super::bootcfg;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

/// Where the firmware looks for the image of an x86-64 machine, below the root of the FAT file system.
pub const IMAGE_PATH: &str = "EFI/BOOT/BOOTX64.EFI";
/// Where the hypervisor reads its arguments (`hv/src/lib.rs`: `\fv.cfg`): the root of the file system it was loaded from.
pub const CONFIG_PATH: &str = "fv.cfg";

/// The numbers of a PE/COFF file's headers that the check reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeInfo {
    /// COFF machine type
    pub machine: u16,
    /// optional header subsystem
    pub subsystem: u16,
}

const MACHINE_X64: u16 = 0x8664;
const SUBSYSTEM_EFI_APPLICATION: u16 = 10;

/// Does this look like a PE32+ EFI application for x86-64? (UEFI spec 2.6, Microsoft PE format: `MZ`, the offset at
/// 0x3C, `PE\0\0`, machine 0x8664, optional-header magic 0x20B, subsystem 10.)
pub fn check_pe(b: &[u8]) -> Result<PeInfo, String> {
    let u16_at = |o: usize| b.get(o..o + 2).map(|s| u16::from_le_bytes([s[0], s[1]]));
    let u32_at = |o: usize| {
        b.get(o..o + 4)
            .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    };
    if b.get(..2) != Some(b"MZ") {
        return Err("not a PE/COFF file: it does not start with `MZ`".into());
    }
    let pe = u32_at(0x3C).ok_or("truncated: no PE header offset")? as usize;
    if b.get(pe..pe + 4) != Some(b"PE\0\0") {
        return Err("not a PE/COFF file: no `PE` signature where the DOS header points".into());
    }
    let machine = u16_at(pe + 4).ok_or("truncated COFF header")?;
    if machine != MACHINE_X64 {
        return Err(format!(
            "machine type {machine:#06x}: not x86-64 (0x8664); an x86-64 machine cannot load it"
        ));
    }
    let opt = pe + 24;
    let magic = u16_at(opt).ok_or("truncated optional header")?;
    if magic != 0x20B {
        return Err(format!(
            "optional header magic {magic:#x}: not PE32+ (0x20b)"
        ));
    }
    let subsystem = u16_at(opt + 68).ok_or("truncated optional header")?;
    if subsystem != SUBSYSTEM_EFI_APPLICATION {
        return Err(format!(
            "subsystem {subsystem}: not an EFI application (10); the firmware would not start it"
        ));
    }
    Ok(PeInfo { machine, subsystem })
}

#[cfg(unix)]
fn is_block_device(m: &fs::Metadata) -> bool {
    use std::os::unix::fs::FileTypeExt;
    m.file_type().is_block_device()
}
#[cfg(not(unix))]
fn is_block_device(_: &fs::Metadata) -> bool {
    false
}

/// The directory must exist and be a directory: a block device or a regular file is refused with a message that
/// says what to do.
pub fn check_target(dir: &Path) -> Result<(), String> {
    let m = fs::metadata(dir).map_err(|e| {
        format!(
            "{}: {e}. Mount the EFI system partition or stick first and give its mount point",
            dir.display()
        )
    })?;
    if is_block_device(&m) {
        return Err(format!(
            "{} is a block device. This tool never partitions, formats or mounts: mount the (FAT32) file system first, \
             for example `sudo mount /dev/sdX1 /mnt/esp`, and give the mount point",
            dir.display()
        ));
    }
    if !m.is_dir() {
        return Err(format!("{} is not a directory", dir.display()));
    }
    Ok(())
}

/// The file system type of the mount that holds `path` according to the text of `/proc/self/mountinfo`.
pub fn fs_type_of(mountinfo: &str, path: &Path) -> Option<String> {
    // mount points have white space as \040 and the like
    let unescape = |s: &str| {
        let b = s.as_bytes();
        let mut out = Vec::new();
        let mut i = 0;
        while i < b.len() {
            let octal = (b[i] == b'\\' && i + 4 <= b.len())
                .then(|| std::str::from_utf8(&b[i + 1..i + 4]).ok())
                .flatten()
                .and_then(|o| u8::from_str_radix(o, 8).ok());
            match octal {
                Some(n) => {
                    out.push(n);
                    i += 4;
                }
                None => {
                    out.push(b[i]);
                    i += 1;
                }
            }
        }
        String::from_utf8_lossy(&out).into_owned()
    };
    let mut best: Option<(usize, String)> = None;
    for l in mountinfo.lines() {
        let Some((pre, post)) = l.split_once(" - ") else {
            continue;
        };
        let (Some(mount), Some(fstype)) = (
            pre.split_whitespace().nth(4),
            post.split_whitespace().next(),
        ) else {
            continue;
        };
        let mount = unescape(mount);
        if path.starts_with(&mount) {
            let depth = Path::new(&mount).components().count();
            if best.as_ref().is_none_or(|(d, _)| depth >= *d) {
                best = Some((depth, fstype.to_string()));
            }
        }
    }
    best.map(|(_, t)| t)
}

/// What to do.
#[derive(Clone, Debug)]
pub struct Plan {
    /// the image file
    pub image: PathBuf,
    /// the mounted file system
    pub dir: PathBuf,
    /// the configuration file to put at the root
    pub config: Option<PathBuf>,
    /// replace a different existing file
    pub force: bool,
}

/// What happened to one file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Done {
    /// the written path
    pub path: PathBuf,
    /// size in bytes
    pub bytes: usize,
    /// the file was there with this content already
    pub unchanged: bool,
    /// a different file was replaced (only with `force`)
    pub replaced: bool,
}

fn existing(path: &Path, new: &[u8], force: bool) -> Result<(bool, bool), String> {
    match fs::read(path) {
        Ok(old) if old == new => Ok((true, false)),
        Ok(old) => {
            if force {
                Ok((false, true))
            } else {
                Err(format!(
                    "{} exists and differs ({} bytes, the new one has {}); run again with --force to replace it",
                    path.display(),
                    old.len(),
                    new.len()
                ))
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok((false, false)),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

/// Write `data` to `path` through a temporary file in the same directory and a rename, so that a reader (the
/// firmware, after a power cut) sees the old file or the whole new one.
pub fn write_atomic(path: &Path, data: &[u8]) -> Result<(), String> {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let tmp = path.with_file_name(format!(".{name}.fvtmp"));
    let res = (|| -> std::io::Result<()> {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        fs::rename(&tmp, path)?;
        if let Some(d) = path.parent() {
            if let Ok(d) = fs::File::open(d) {
                let _ = d.sync_all();
            }
        }
        Ok(())
    })();
    if let Err(e) = res {
        let _ = fs::remove_file(&tmp);
        return Err(format!("{}: {e}", path.display()));
    }
    Ok(())
}

/// What `run` found before it writes anything.
#[derive(Debug)]
pub struct Checked {
    /// problems and warnings of the configuration, rendered
    pub config_report: String,
    /// notes for the user
    pub notes: Vec<String>,
}

/// Do the work: validate everything first, then write. `mountinfo` is the text of `/proc/self/mountinfo` if known.
pub fn run(p: &Plan, mountinfo: Option<&str>) -> Result<(Vec<Done>, Checked), String> {
    check_target(&p.dir)?;
    let image = fs::read(&p.image).map_err(|e| format!("{}: {e}", p.image.display()))?;
    if let Err(e) = check_pe(&image) {
        return Err(format!("{}: {e}", p.image.display()));
    }
    let mut checked = Checked {
        config_report: String::new(),
        notes: vec![],
    };
    let config = match &p.config {
        None => None,
        Some(c) => {
            let bytes = fs::read(c).map_err(|e| format!("{}: {e}", c.display()))?;
            let r = bootcfg::check_bytes(&bytes);
            checked.config_report = r.render(&c.display().to_string());
            if r.errors() > 0 {
                return Err(format!(
                    "{}\n{} error(s) in {}: nothing was written. Fix them (`ferrovisor config check {}`)",
                    checked.config_report.trim_end(),
                    r.errors(),
                    c.display(),
                    c.display()
                ));
            }
            Some(bytes)
        }
    };
    if let (Some(mi), Ok(real)) = (mountinfo, fs::canonicalize(&p.dir)) {
        if let Some(t) = fs_type_of(mi, &real) {
            if !matches!(t.as_str(), "vfat" | "msdos") {
                checked.notes.push(format!(
                    "{} is on a `{t}` file system; UEFI firmware reads FAT (vfat) only. Check that this is the mounted ESP or stick",
                    p.dir.display()
                ));
            }
        }
    }
    let img_path = p.dir.join(IMAGE_PATH);
    let cfg_path = p.dir.join(CONFIG_PATH);
    let (img_same, img_replace) = existing(&img_path, &image, p.force)?;
    let cfg_state = match &config {
        Some(c) => Some(existing(&cfg_path, c, p.force)?),
        None => None,
    };
    let mut done = vec![];
    if !img_same {
        if let Some(d) = img_path.parent() {
            fs::create_dir_all(d).map_err(|e| format!("{}: {e}", d.display()))?;
        }
        write_atomic(&img_path, &image)?;
    }
    done.push(Done {
        path: img_path,
        bytes: image.len(),
        unchanged: img_same,
        replaced: img_replace,
    });
    if let (Some(c), Some((same, replace))) = (&config, cfg_state) {
        if !same {
            write_atomic(&cfg_path, c)?;
        }
        done.push(Done {
            path: cfg_path,
            bytes: c.len(),
            unchanged: same,
            replaced: replace,
        });
    } else if cfg_path.exists() {
        checked.notes.push(format!(
            "{} was left as it is (no --config given)",
            cfg_path.display()
        ));
    } else {
        checked.notes.push("no fv.cfg written: the hypervisor starts with its defaults (API closed on the network); make one with `ferrovisor config new`".into());
    }
    Ok((done, checked))
}

/// A minimal PE32+ header that passes [`check_pe`], for tests.
#[cfg(test)]
pub fn fake_pe(machine: u16, subsystem: u16, size: usize) -> Vec<u8> {
    let mut b = vec![0u8; size.max(0x200)];
    b[..2].copy_from_slice(b"MZ");
    b[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    b[0x80..0x84].copy_from_slice(b"PE\0\0");
    b[0x84..0x86].copy_from_slice(&machine.to_le_bytes());
    b[0x98..0x9A].copy_from_slice(&0x20Bu16.to_le_bytes());
    b[0x98 + 68..0x98 + 70].copy_from_slice(&subsystem.to_le_bytes());
    b
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("fv-write-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn pe_check() {
        assert_eq!(
            check_pe(&fake_pe(0x8664, 10, 0x400)),
            Ok(PeInfo {
                machine: 0x8664,
                subsystem: 10
            })
        );
        assert!(check_pe(b"").unwrap_err().contains("MZ"));
        assert!(check_pe(b"\x7fELF....").unwrap_err().contains("MZ"));
        let mut b = fake_pe(0x8664, 10, 0x400);
        b[0x80] = b'X';
        assert!(check_pe(&b).unwrap_err().contains("`PE` signature"));
        assert!(check_pe(&fake_pe(0xAA64, 10, 0x400))
            .unwrap_err()
            .contains("not x86-64"));
        assert!(check_pe(&fake_pe(0x8664, 3, 0x400))
            .unwrap_err()
            .contains("not an EFI application"));
        let mut b = fake_pe(0x8664, 10, 0x400);
        b[0x98] = 0x0B;
        b[0x99] = 0x01;
        assert!(check_pe(&b).unwrap_err().contains("not PE32+"));
        assert!(check_pe(&b[..0x90]).is_err());
        // an offset that points outside the file does not panic
        let mut b = fake_pe(0x8664, 10, 0x200);
        b[0x3C..0x40].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(check_pe(&b).is_err());
    }

    #[test]
    fn writes_image_and_config_and_is_idempotent() {
        let d = tmp("ok");
        let img = d.join("hv.efi");
        let cfg = d.join("my.cfg");
        let esp = d.join("esp");
        fs::create_dir(&esp).unwrap();
        fs::write(&img, fake_pe(0x8664, 10, 0x1000)).unwrap();
        fs::write(&cfg, "display=fb\nboot_wait=3\n").unwrap();
        let plan = Plan {
            image: img.clone(),
            dir: esp.clone(),
            config: Some(cfg.clone()),
            force: false,
        };
        let (done, _) = run(&plan, None).unwrap();
        assert_eq!(done.len(), 2);
        assert_eq!(done[0].path, esp.join("EFI/BOOT/BOOTX64.EFI"));
        assert_eq!(done[0].bytes, 0x1000);
        assert!(!done[0].unchanged);
        assert_eq!(
            fs::read(esp.join("fv.cfg")).unwrap(),
            b"display=fb\nboot_wait=3\n"
        );
        assert_eq!(fs::read(esp.join(IMAGE_PATH)).unwrap().len(), 0x1000);
        // no temporary file stays behind
        let names: Vec<_> = fs::read_dir(esp.join("EFI/BOOT"))
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names.len(), 1);
        // again: unchanged
        let (done, _) = run(&plan, None).unwrap();
        assert!(done.iter().all(|x| x.unchanged));
        // a different image is not replaced without --force
        fs::write(&img, fake_pe(0x8664, 10, 0x2000)).unwrap();
        let e = run(&plan, None).unwrap_err();
        assert!(e.contains("--force"), "{e}");
        assert_eq!(fs::read(esp.join(IMAGE_PATH)).unwrap().len(), 0x1000);
        let (done, _) = run(
            &Plan {
                force: true,
                ..plan.clone()
            },
            None,
        )
        .unwrap();
        assert!(done[0].replaced && !done[0].unchanged);
        assert_eq!(fs::read(esp.join(IMAGE_PATH)).unwrap().len(), 0x2000);
        // a different configuration is protected the same way
        fs::write(&cfg, "display=none\n").unwrap();
        assert!(run(&plan, None)
            .unwrap_err()
            .contains("fv.cfg exists and differs"));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn nothing_is_written_when_something_is_wrong() {
        let d = tmp("bad");
        let esp = d.join("esp");
        fs::create_dir(&esp).unwrap();
        let img = d.join("hv.efi");
        fs::write(&img, fake_pe(0x8664, 10, 0x400)).unwrap();
        let bad_cfg = d.join("bad.cfg");
        fs::write(&bad_cfg, "mgmt_mem=1\nbogus=2\n").unwrap();
        let e = run(
            &Plan {
                image: img.clone(),
                dir: esp.clone(),
                config: Some(bad_cfg),
                force: false,
            },
            None,
        )
        .unwrap_err();
        assert!(
            e.contains("2 error(s)") && e.contains("nothing was written"),
            "{e}"
        );
        assert!(!esp.join("EFI").exists());
        // not a PE file
        let junk = d.join("junk");
        fs::write(&junk, b"hello").unwrap();
        let e = run(
            &Plan {
                image: junk,
                dir: esp.clone(),
                config: None,
                force: false,
            },
            None,
        )
        .unwrap_err();
        assert!(e.contains("MZ"), "{e}");
        // target missing / a file
        let e = run(
            &Plan {
                image: img.clone(),
                dir: d.join("nope"),
                config: None,
                force: false,
            },
            None,
        )
        .unwrap_err();
        assert!(e.contains("Mount"), "{e}");
        let e = run(
            &Plan {
                image: img.clone(),
                dir: img.clone(),
                config: None,
                force: false,
            },
            None,
        )
        .unwrap_err();
        assert!(e.contains("not a directory"), "{e}");
        assert!(!esp.join("EFI").exists());
        // without --config nothing is written for fv.cfg, and a note says so
        let (done, c) = run(
            &Plan {
                image: img,
                dir: esp.clone(),
                config: None,
                force: false,
            },
            None,
        )
        .unwrap();
        assert_eq!(done.len(), 1);
        assert!(c.notes[0].contains("no fv.cfg written"));
        let _ = fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn a_block_device_is_refused() {
        // any block device node that exists on the machine; skip where there is none readable
        let Some(dev) = [
            "/dev/sda",
            "/dev/vda",
            "/dev/nvme0n1",
            "/dev/loop0",
            "/dev/dm-0",
            "/dev/mapper/control",
        ]
        .iter()
        .map(Path::new)
        .find(|p| fs::metadata(p).is_ok_and(|m| is_block_device(&m))) else {
            eprintln!("no block device node visible: skipping");
            return;
        };
        let e = check_target(dev).unwrap_err();
        assert!(e.contains("block device") && e.contains("mount"), "{e}");
    }

    #[test]
    fn mountinfo_lookup() {
        let mi = "22 1 8:2 / / rw,relatime - ext4 /dev/sda2 rw\n40 22 8:1 / /boot/efi rw - vfat /dev/sda1 rw\n41 22 0:30 / /mnt/my\\040stick rw - vfat /dev/sdb1 rw\n";
        assert_eq!(
            fs_type_of(mi, Path::new("/boot/efi/EFI")).as_deref(),
            Some("vfat")
        );
        assert_eq!(
            fs_type_of(mi, Path::new("/home/x")).as_deref(),
            Some("ext4")
        );
        assert_eq!(
            fs_type_of(mi, Path::new("/mnt/my stick/a")).as_deref(),
            Some("vfat")
        );
        assert_eq!(
            fs_type_of(mi, Path::new("/boot/efi2")).as_deref(),
            Some("ext4")
        );
    }
}
