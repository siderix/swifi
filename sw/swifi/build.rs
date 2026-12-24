// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 SWiFi Contributors @ UCSD
//! Stamps the build with its commit and UTC timestamp so `swifi --version` identifies builds.
use std::process::Command;

fn git_out(args: &[&str]) -> Option<String> {
    let o = Command::new("git").args(args).output().ok()?;
    o.status.success().then(|| String::from_utf8(o.stdout).ok()).flatten().map(|s| s.trim().to_string())
}

fn main() {
    let commit = git_out(&["rev-parse", "--short=10", "HEAD"]).unwrap_or_else(|| "release".to_string());
    let dirty = git_out(&["status", "--porcelain", "--untracked-files=no", "--", "."])
        .map(|s| !s.is_empty())
        .unwrap_or(false);
    let time = Command::new("date")
        .args(["-u", "+%Y-%m-%dT%H:%MZ"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| "unknown".to_string());
    println!("cargo:rustc-env=SWIFI_BUILD={commit}{} {time}", if dirty { "-dirty" } else { "" });
    for p in ["HEAD", "index"] {
        if let Some(gp) = git_out(&["rev-parse", "--path-format=absolute", "--git-path", p]) {
            println!("cargo:rerun-if-changed={gp}");
        }
    }
    println!("cargo:rerun-if-changed=src");
}
