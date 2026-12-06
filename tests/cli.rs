//! The binary's --version and --help: the version checked against values worked out here rather
//! than whimbrel::COMMIT.

use std::process::Command;

mod common;

#[test]
fn version_names_the_binary_and_the_commit_it_was_built_from() {
    let out = Command::new(env!("CARGO_BIN_EXE_whimbrel"))
        .arg("--version")
        .output()
        .unwrap();
    assert!(out.status.success());
    // CI builds and tests with WHIMBREL_COMMIT set; a local build has none.
    let commit = std::env::var("WHIMBREL_COMMIT").unwrap_or_else(|_| "unknown".into());
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        format!("whimbrel {} ({commit})\n", env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn version_and_help_exit_quietly_when_stdout_is_closed() {
    for arg in ["--version", "--help"] {
        let out = Command::new(env!("CARGO_BIN_EXE_whimbrel"))
            .arg(arg)
            .stdout(common::stdout_closed())
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!((out.status.code(), err.as_ref()), (Some(0), ""), "{arg}");
    }
}
