//! A panic's message on stderr, redacted. The hook is the whole process's, so this file is its own
//! test binary: one test runs itself again as the process that panics, and the others make the
//! binary panic by closing the pipe its stdout writes to.

use std::fs;
use std::process::{Command, Output};

mod common;

const CHILD: &str = "WHIMBREL_TEST_PANIC_WITH";

#[test]
fn a_secret_in_a_panics_message_is_redacted_on_stderr() {
    if let Ok(token) = std::env::var(CHILD) {
        whimbrel::redact_panics("whimbrel");
        panic!("the token {token} leaked");
    }
    let token = common::token();
    let out = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "a_secret_in_a_panics_message_is_redacted_on_stderr",
            "--nocapture",
        ])
        .env(CHILD, &token)
        .env_remove("RUST_BACKTRACE")
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{err}");
    assert!(
        err.contains(
            "whimbrel: thread 'a_secret_in_a_panics_message_is_redacted_on_stderr' panicked at \
             tests/panic.rs:"
        ) && err.contains("the token [redacted] leaked"),
        "{err}"
    );
    assert!(!err.contains(&token), "{err}");
}

/// The binary run with `args`, its stdout a pipe already closed, so its first print panics.
fn with_stdout_closed(args: &[&str]) -> Output {
    let (read, write) = std::io::pipe().unwrap();
    drop(read);
    Command::new(env!("CARGO_BIN_EXE_whimbrel"))
        .args(args)
        .stdout(write)
        .env_remove("RUST_BACKTRACE")
        .output()
        .unwrap()
}

#[test]
fn the_binary_sets_the_hook_before_anything_else() {
    let out = with_stdout_closed(&["--version"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(101), "{err}");
    assert!(
        err.starts_with("whimbrel: thread 'main' panicked at ")
            && err.contains("failed printing to stdout: Broken pipe"),
        "{err}"
    );
}

#[test]
fn once_the_config_is_loaded_a_panic_is_redacted_by_its_patterns() {
    let d = tempfile::tempdir().unwrap();
    let config = d.path().join("config.toml");
    fs::write(
        &config,
        format!(
            "host = \"h\"\nstate_dir = {:?}\n[secret_patterns]\npatterns = ['Broken pipe']\n",
            d.path().join("state")
        ),
    )
    .unwrap();
    let out = with_stdout_closed(&["dry-run", "--config", config.to_str().unwrap()]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(101), "{err}");
    assert!(
        err.starts_with("whimbrel: thread 'main' panicked at ")
            && err.contains("failed printing to stdout: [redacted]"),
        "{err}"
    );
}
