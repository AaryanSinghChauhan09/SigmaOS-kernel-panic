#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-3.0-or-later
//! sigmaos-kpanic — kernel panic/oops detector.
//!
//! Usage:
//!   sigmaos-kpanic pstore [dir]      # list /sys/fs/pstore records
//!   sigmaos-kpanic scan [lines]      # scan current dmesg errors
//!   sigmaos-kpanic previous [lines]  # scan previous-boot kmsg
//!   sigmaos-kpanic taint            # decode /proc/sys/kernel/tainted
//!
//! Env SIGMAOS_PSTORE overrides pstore dir.

use kernel_panic as lib;
use std::path::PathBuf;
use std::process::ExitCode;

fn print_scan(v: &[(usize, lib::Kind, String)]) {
    for (line, k, text) in v {
        println!("{:<12} line {:<5} {}", k.label(), line, text);
    }
    println!("{} event(s)", v.len());
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("usage: sigmaos-kpanic <pstore|scan|previous|taint> [args]");
        return ExitCode::from(2);
    }
    match args[1].as_str() {
        "pstore" => {
            let dir = args.get(2).map(PathBuf::from).unwrap_or_else(|| {
                PathBuf::from(
                    std::env::var("SIGMAOS_PSTORE").unwrap_or_else(|_| "/sys/fs/pstore".into()),
                )
            });
            let v = lib::pstore_records(&dir);
            for r in &v {
                println!("{r}");
            }
            println!("{} record(s)", v.len());
            if v.is_empty() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        "scan" => {
            let lines: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(500);
            match lib::current_kmsg(lines) {
                Ok(t) => {
                    let v = lib::scan_log(&t);
                    print_scan(&v);
                    if v.iter().any(|(_, k, _)| {
                        matches!(k, lib::Kind::Panic | lib::Kind::Oops | lib::Kind::BUG)
                    }) {
                        ExitCode::FAILURE
                    } else {
                        ExitCode::SUCCESS
                    }
                }
                Err(e) => {
                    eprintln!("{e}");
                    ExitCode::FAILURE
                }
            }
        }
        "previous" => {
            let lines: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(2000);
            match lib::previous_boot_kmsg(lines) {
                Ok(t) => {
                    let v = lib::scan_log(&t);
                    print_scan(&v);
                    if v.is_empty() {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::FAILURE
                    }
                }
                Err(e) => {
                    eprintln!("{e}");
                    ExitCode::FAILURE
                }
            }
        }
        "taint" => {
            let v = std::fs::read_to_string("/proc/sys/kernel/tainted")
                .ok()
                .and_then(|t| t.trim().parse::<u32>().ok())
                .unwrap_or(0);
            let flags = lib::taint_flags(v);
            if flags.is_empty() {
                println!("kernel untainted (0)");
            } else {
                println!("tainted ({v}): {}", flags.join(", "));
            }
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("usage: sigmaos-kpanic <pstore|scan|previous|taint> [args]");
            ExitCode::from(2)
        }
    }
}
