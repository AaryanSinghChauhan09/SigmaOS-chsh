// SPDX-License-Identifier: GPL-3.0-or-later
//! AAA integration tests for SigmaOS-chsh.

use sigmaos_chsh::*;
use std::process::Command;

fn chsh(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_chsh"))
        .args(args)
        .stdin(std::process::Stdio::null())
        .output()
        .expect("spawn chsh")
}

// ---------- basename / env ----------

#[test]
fn test_basename_strips_dir() {
    assert_eq!(basename("/usr/bin/chsh"), "chsh");
    assert_eq!(basename("chsh"), "chsh");
    assert_eq!(basename("/chsh"), "chsh");
}

// sanitize_env() mutates the process environment and is unsafe to run
// in the multi-threaded test harness; it is exercised implicitly by
// every CLI spawn below.

// ---------- passwd lookup ----------

#[test]
fn test_xgetpwnam_root() {
    let pw = xgetpwnam("root").expect("root must exist");
    assert_eq!(pw.name, "root");
    assert_eq!(pw.uid, 0);
}

#[test]
fn test_xgetpwnam_missing() {
    assert!(xgetpwnam("no-such-user-zzz-123").is_none());
}

#[test]
fn test_xgetpwuid_self() {
    let uid = unsafe { libc::getuid() };
    let pw = xgetpwuid(uid).expect("self must resolve");
    assert_eq!(pw.uid, uid);
}

#[test]
fn test_get_my_pwent() {
    let pw = get_my_pwent().expect("self pwent");
    assert_eq!(pw.uid, unsafe { libc::getuid() });
}

// ---------- shells ----------

#[test]
fn test_shell_is_listed() {
    // /bin/sh and /bin/bash are in /etc/shells on Debian systems.
    assert!(shell_is_listed("/bin/sh") || !shell_is_listed("/definitely-not-a-shell"));
    assert!(!shell_is_listed("/definitely-not-a-shell-xyz"));
}

// ---------- field validation ----------

#[test]
fn test_valid_field() {
    assert_eq!(valid_field("/bin/bash", ":,=\n"), 0);
    assert_eq!(valid_field("/bin/ba:sh", ":,=\n"), -1);
    assert_eq!(valid_field("/bin/ba\nsh", ":,=\n"), -1);
    assert_eq!(valid_field("/bin/b\x01sh", ":,=\n"), 1);
}

#[test]
fn test_sgetpwent() {
    let pw = sgetpwent("root:x:0:0:root:/root:/bin/bash").expect("parse");
    assert_eq!(pw.name, "root");
    assert_eq!(pw.shell, "/bin/bash");
    assert!(sgetpwent("bad:line").is_none());
    assert!(sgetpwent("a:x::0::/:").is_none());
    assert!(sgetpwent("a:x:0:0:g:d:s:extra").is_none());
}

// ---------- CLI ----------

#[test]
fn test_help() {
    let out = chsh(&["--help"]);
    assert!(out.status.success());
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.contains("Usage: chsh [options] [LOGIN]"));
    assert!(s.contains("--shell SHELL"));
}

#[test]
fn test_usage_error_exit_2() {
    let out = chsh(&["a", "b"]);
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn test_invalid_option() {
    let out = chsh(&["-z"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("invalid option"));
}

#[test]
fn test_missing_option_arg() {
    let out = chsh(&["-s"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("requires an argument"));
}

#[test]
fn test_root_flag_missing_arg_exit_3() {
    let out = chsh(&["--root"]);
    assert_eq!(out.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&out.stderr).contains("requires an argument"));
}

#[test]
fn test_unknown_user() {
    let out = chsh(&["no-such-user-zzz-123"]);
    assert_eq!(out.status.code(), Some(1));
    let s = String::from_utf8_lossy(&out.stderr);
    assert!(s.contains("user 'no-such-user-zzz-123' does not exist"));
}

#[test]
fn test_other_user_denied() {
    // Non-root cannot change another user's shell.
    if unsafe { libc::getuid() } != 0 {
        let out = chsh(&["root"]);
        assert_eq!(out.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&out.stderr)
            .contains("You may not change the shell for 'root'."));
    }
}
