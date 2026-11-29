//! Exercise the CLI dispatch, not just the underlying provider object.
use std::process::{Command, Output};

fn query(home: &std::path::Path, subcommand: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_xodus-cli"))
        .env_clear()
        .env("HOME", home)
        .env("XDG_STATE_HOME", home.join("state"))
        .env("SSL_CERT_FILE", home.join("absent-certificate-file"))
        .env("SSL_CERT_DIR", home.join("absent-certificate-dir"))
        .args(["--credential-store", "portable", "--profile", "fresh", "--provider-status"])
        .args(subcommand)
        .output()
        .unwrap()
}

#[test]
fn status_needs_no_https_or_profile_initialization() {
    let home = tempfile::tempdir().unwrap();
    let out = query(home.path(), &[]);
    assert!(out.status.success());
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json, serde_json::json!({"schema":1,"provider":"portable","state":"ready","code":"credential-provider-ready"}));
    assert_eq!(home.path().read_dir().unwrap().count(), 0);
}

#[test]
fn status_with_a_subcommand_is_refused_before_dispatch() {
    let home = tempfile::tempdir().unwrap();
    let out = query(home.path(), &["login"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8(out.stderr).unwrap().contains("credential-status-conflict"));
    assert_eq!(home.path().read_dir().unwrap().count(), 0);
}
