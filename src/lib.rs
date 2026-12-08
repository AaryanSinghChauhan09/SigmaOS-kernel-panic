#![forbid(unsafe_code)]
//! SigmaOS-kernel-panic — panic/oops record detection.
//!
//! Sources: /sys/fs/pstore (persistent panic logs), journalctl -k
//! previous boot, dmesg tail. Classifies panic signatures.

use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    Panic,
    Oops,
    BUG,
    WARNING,
    SoftLockup,
    HardLockup,
    RCUStall,
    Unknown,
}

impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Panic => "panic",
            Self::Oops => "oops",
            Self::BUG => "BUG",
            Self::WARNING => "warning",
            Self::SoftLockup => "soft-lockup",
            Self::HardLockup => "hard-lockup",
            Self::RCUStall => "rcu-stall",
            Self::Unknown => "unknown",
        }
    }
}

/// Kernel signatures → kind, ordered by severity of match.
const SIGS: &[(&str, Kind)] = &[
    ("Kernel panic - not syncing", Kind::Panic),
    ("panic:", Kind::Panic),
    ("Oops:", Kind::Oops),
    ("BUG: unable to handle", Kind::BUG),
    ("kernel BUG at", Kind::BUG),
    ("WARNING:", Kind::WARNING),
    ("soft lockup", Kind::SoftLockup),
    ("hard LOCKUP", Kind::HardLockup),
    ("watchdog: BUG: soft lockup", Kind::SoftLockup),
    ("rcu_sched self-detected stall", Kind::RCUStall),
    ("rcu_preempt self-detected stall", Kind::RCUStall),
];

/// Classify a kernel log line.
pub fn classify(line: &str) -> Option<Kind> {
    for (sig, k) in SIGS {
        if line.contains(sig) {
            return Some(*k);
        }
    }
    None
}

/// Extract panic-relevant lines from a log blob.
pub fn scan_log(text: &str) -> Vec<(usize, Kind, String)> {
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if let Some(k) = classify(line) {
            out.push((i + 1, k, line.trim().to_string()));
        }
    }
    out
}

/// List pstore records (persistent panic dumps).
pub fn pstore_records(dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir(dir) else {
        return out;
    };
    for e in rd.flatten() {
        out.push(e.file_name().to_string_lossy().into_owned());
    }
    out.sort();
    out
}

/// Fetch previous-boot kernel log tail via journalctl.
pub fn previous_boot_kmsg(lines: usize) -> Result<String, String> {
    let out = std::process::Command::new("journalctl")
        .args([
            "-k",
            "-b",
            "-1",
            "-n",
            &lines.to_string(),
            "--no-pager",
            "-o",
            "cat",
        ])
        .output()
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err("journalctl failed (no previous boot or no perms)".into());
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Fetch current dmesg tail.
pub fn current_kmsg(lines: usize) -> Result<String, String> {
    let out = std::process::Command::new("dmesg")
        .args(["-T", "-l", "err,crit,alert,emerg", "-n", &lines.to_string()])
        .output()
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(format!(
            "dmesg failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Tainted flags from /proc/sys/kernel/tainted (bitmask → names).
pub fn taint_flags(value: u32) -> Vec<&'static str> {
    const FLAGS: &[(u32, &str)] = &[
        (1, "proprietary-module"),
        (2, "forced-module"),
        (4, "smp-on-up"),
        (8, "smp"),
        (16, "preempt"),
        (32, "softirq-disabled"),
        (64, "livepatch"),
        (128, "out-of-tree"),
        (256, "unsigned-module"),
        (512, "softlockup"),
        (1024, "livepatch-forced"),
        (2048, "module-hw-bad"),
        (4096, "oops"),
        (8192, "proprietary-firmware"),
    ];
    FLAGS
        .iter()
        .filter(|(b, _)| value & b != 0)
        .map(|(_, n)| *n)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_signatures() {
        assert_eq!(
            classify("Kernel panic - not syncing: Fatal exception"),
            Some(Kind::Panic)
        );
        assert_eq!(
            classify("BUG: unable to handle page fault"),
            Some(Kind::BUG)
        );
        assert_eq!(
            classify("watchdog: BUG: soft lockup"),
            Some(Kind::SoftLockup)
        );
        assert_eq!(
            classify("rcu_sched self-detected stall"),
            Some(Kind::RCUStall)
        );
        assert_eq!(classify("random info line"), None);
    }

    #[test]
    fn scan_log_finds_events() {
        let t = "line1\nKernel panic - not syncing: x\nline3\nBUG: unable to handle y\n";
        let v = scan_log(t);
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].1, Kind::Panic);
        assert_eq!(v[1].1, Kind::BUG);
    }

    #[test]
    fn taint_decode() {
        assert!(taint_flags(4096).contains(&"oops"));
        assert!(taint_flags(1).contains(&"proprietary-module"));
        assert!(taint_flags(0).is_empty());
        assert_eq!(taint_flags(4097).len(), 2);
    }

    #[test]
    fn pstore_lists_records() {
        let d = std::env::temp_dir().join(format!("sigmaos-kp-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("dmesg-ramoops-0"), b"x").unwrap();
        std::fs::write(d.join("console-ramoops-0"), b"y").unwrap();
        let v = pstore_records(&d);
        assert_eq!(v.len(), 2);
        let _ = std::fs::remove_dir_all(&d);
    }
}
