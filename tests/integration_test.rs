//! Integration tests for sigmaos-permission-manager.

use std::process::Command;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_sigmaos-permission-manager"))
}

fn write_policy(dir: &std::path::Path, name: &str, text: &str) -> String {
    let p = dir.join(name);
    std::fs::write(&p, text).unwrap();
    p.to_string_lossy().into_owned()
}

#[test]
fn check_allow_and_deny_exit_codes() {
    let dir = std::env::temp_dir().join(format!("pm-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let pol = write_policy(
        &dir,
        "p1.policy",
        "user:alice write /home/alice/* allow\n* delete /etc/* deny\n",
    );

    // alice write allowed → exit 0
    let out = bin()
        .args([
            "check",
            "write",
            "/home/alice/x",
            "--policy",
            &pol,
            "--user",
            "alice",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("allow"));

    // bob write denied by fallthrough? No — default allow; but delete /etc denied
    let out = bin()
        .args([
            "check",
            "delete",
            "/etc/passwd",
            "--policy",
            &pol,
            "--user",
            "bob",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stdout).contains("deny"));

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn last_match_wins_via_cli() {
    let dir = std::env::temp_dir().join(format!("pm-test2-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let pol = write_policy(
        &dir,
        "p2.policy",
        "uid:1000 read /data/* allow\nuid:1000 read /data/secret deny\n",
    );
    let out = bin()
        .args([
            "check",
            "read",
            "/data/secret",
            "--policy",
            &pol,
            "--uid",
            "1000",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1)); // last rule denies

    let out = bin()
        .args([
            "check",
            "read",
            "/data/public",
            "--policy",
            &pol,
            "--uid",
            "1000",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn missing_policy_is_deny_all() {
    let out = bin()
        .args([
            "check",
            "read",
            "/etc/passwd",
            "--policy",
            "/nonexistent/policy",
            "--uid",
            "0",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1)); // deny-all default
}

#[test]
fn explain_lists_matching_rules() {
    let dir = std::env::temp_dir().join(format!("pm-test3-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let pol = write_policy(
        &dir,
        "p3.policy",
        "uid:0 read /etc/* allow\nuid:0 write /etc/* deny\n",
    );
    let out = bin()
        .args([
            "explain",
            "write",
            "/etc/hosts",
            "--policy",
            &pol,
            "--uid",
            "0",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.contains("line 2"));
    assert!(s.contains("decided by last match"));
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn rules_and_status_and_doctor() {
    let dir = std::env::temp_dir().join(format!("pm-test4-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let pol = write_policy(&dir, "p4.policy", "* read /* allow\n");

    let out = bin().args(["rules", "--policy", &pol]).output().unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("default:"));

    // doctor with no policy env → reports no policy file (or parses env one)
    let out = bin().arg("doctor").output().unwrap();
    assert!(out.status.success());
    let _ = dir; // silence unused in case of refactor
}

#[test]
fn bad_action_is_error() {
    let out = bin().args(["check", "teleport", "/x"]).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn parse_error_policy_reports_line() {
    let dir = std::env::temp_dir().join(format!("pm-test5-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let pol = write_policy(
        &dir,
        "bad.policy",
        "user:a read /x allow\nuser:b bogus /y allow\n",
    );
    let out = bin().args(["rules", "--policy", &pol]).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("line 2"));
    std::fs::remove_dir_all(&dir).ok();
}
