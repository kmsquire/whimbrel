//! whimbrel, a friendly watch for your hosts.
//!
//! The contract is the command line, the config file and the result-row format, all described in
//! the README and `docs/config.md`. The items here are public only so the crate's own integration
//! tests reach them: they aren't a library API, and any release may change them.
//!
//! A run ([`run::run`]) builds the configured checks (`checks`), runs them, and tells each
//! channel (`channels`) what changed since it was last told. The ledger behind that is
//! [`deliver`], and [`StateDir`] keeps it on disk. The run returns a [`run::Report`], and the log
//! line and a dry run's printout are each rendered from it.

use std::io::{self, Write};
use std::process::ExitCode;

use secret_patterns::SecretPatterns;

mod alert;
pub mod channels;
mod check;
pub mod checks;
pub mod config;
pub mod heartbeat;
mod ledger;
pub mod process;
pub mod request;
pub mod rows;
pub mod run;
pub mod secret_patterns;
pub mod sentence;
mod state;

pub use alert::{Alert, Frame};
pub use check::{
    At, Check, CheckDir, CheckResult, Configured, Finding, Kind, Level, Run, Shared, run_checks,
    sentence_case,
};
pub use ledger::{Channel, DuplicateChannel, Form, Outcome, REMIND_AFTER_SECS, State, deliver};
pub use run::Mode;
pub use state::{Locked, StateDir};
pub use toml;

/// The commit this build came from: `WHIMBREL_COMMIT` at compile time, which CI sets, or
/// "unknown" for a local build.
pub const COMMIT: &str = match option_env!("WHIMBREL_COMMIT") {
    Some(commit) if !commit.is_empty() => commit,
    _ => "unknown",
};

/// `<name> <version> (<commit>)`, as `--version` prints it.
pub fn version_line(name: &str, version: &str) -> String {
    format!("{name} {version} ({COMMIT})")
}

/// Write a panic's message to stderr through [`say`], redacted by the built-ins, in place of
/// Rust's own hook, which would write it as it is. `main` sets it before [`run`], so it's set
/// before any config is loaded, and the tests that call [`run`] keep Rust's. Each command sets
/// it again with the config's patterns once the config is loaded.
pub fn redact_panics(name: &str) {
    // Compiled at the first panic, so a run doesn't pay for built-ins its config turns off. Its
    // own copy: a panic while `SecretPatterns::builtins` compiles would wait here on that lock.
    let builtins = std::sync::OnceLock::new();
    panics_go_through(name, move || {
        builtins
            .get_or_init(SecretPatterns::builtins_afresh)
            .clone()
    });
}

/// Set the panic hook: each panic's message goes through [`say`], redacted by what `gate`
/// returns, with the thread's name and, when `RUST_BACKTRACE` asks for one, a backtrace, as
/// Rust's own hook writes them.
fn panics_go_through(name: &str, gate: impl Fn() -> SecretPatterns + Send + Sync + 'static) {
    let program = name.to_string();
    std::panic::set_hook(Box::new(move |info| {
        let thread = std::thread::current();
        let thread = thread.name().unwrap_or("<unnamed>");
        let mut line = format!("{program}: thread '{thread}' {info}");
        let backtrace = std::backtrace::Backtrace::capture();
        if backtrace.status() == std::backtrace::BacktraceStatus::Captured {
            line = format!("{line}\n{backtrace}");
        }
        complain(&gate(), &line);
    }));
}

/// [`panics_go_through`] the config's patterns, once it's loaded.
fn redact_panics_with(name: &str, config: &config::Config) {
    let patterns = config.secret_patterns().clone();
    panics_go_through(name, move || patterns.clone());
}

/// The command line: `name` and `version` are the program's, for `--version` and usage.
pub fn run(name: &str, version: &str, mut args: impl Iterator<Item = String>) -> ExitCode {
    let usage = format!(
        "usage: {name} run --config FILE\n       {name} dry-run --config FILE\n       \
         {name} secrets --config FILE [--allow-non-terminal]\n       {name} --version"
    );
    let mode = match args.next().as_deref() {
        Some("--version" | "-V") => {
            print_stdout(&format!("{}\n", version_line(name, version)));
            return ExitCode::SUCCESS;
        }
        Some("--help" | "-h") => {
            print_stdout(&format!(
                "{usage}\n\n\
                 run      runs the checks and tells each channel what changed since it was last told.\n\
                 dry-run  says what each channel would be sent, and changes nothing.\n\
                 secrets  shows where each secret the secrets check counts is: the file and line, or\n\
                 \x20        the journal entry, the pattern, and the token masked. It writes only to a\n\
                 \x20        terminal, unless --allow-non-terminal; never prints a whole token; and changes\n\
                 \x20        nothing.\n\
                 \x20        Run it as an account that can read the logs, usually root.\n"
            ));
            return ExitCode::SUCCESS;
        }
        Some("run") => run::Mode::Run,
        Some("dry-run") => run::Mode::DryRun,
        Some("secrets") => return secrets(name, &usage, args),
        _ => {
            complain(&SecretPatterns::builtins(), &usage);
            return ExitCode::from(2);
        }
    };
    let path = match (args.next().as_deref(), args.next(), args.next()) {
        (Some("--config"), Some(path), None) => std::path::PathBuf::from(path),
        _ => {
            complain(&SecretPatterns::builtins(), &usage);
            return ExitCode::from(2);
        }
    };
    let Some(config) = load(
        name,
        &path,
        &mut std::io::stderr(),
        config::Config::warnings,
    ) else {
        return ExitCode::from(2);
    };
    redact_panics_with(name, &config);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    run::once(&config, &path, name, mode, now).into()
}

/// The config at `path`, as every command loads it: a refusal, or each of `warnings` about it,
/// written to `err` under `name`. The one place a command loads a config, so none of them skips
/// a warning.
fn load(
    name: &str,
    path: &std::path::Path,
    err: &mut dyn std::io::Write,
    warnings: fn(&config::Config) -> Vec<String>,
) -> Option<config::Config> {
    match config::Config::load(path) {
        Ok(config) => {
            for warning in warnings(&config) {
                let _ = say(
                    err,
                    config.secret_patterns(),
                    &format!("{name}: warning: {warning}"),
                );
            }
            Some(config)
        }
        // A config that didn't load has no patterns of its own, and its error can quote a line
        // of it, so the built-ins redact it.
        Err(e) => {
            let _ = say(err, &SecretPatterns::builtins(), &format!("{name}: {e}"));
            None
        }
    }
}

/// The `secrets` command: `--config FILE`, and `--allow-non-terminal` to write to a pipe, a file
/// or anything else that isn't a terminal. What it prints shows where secrets are, so by default
/// it writes only where a person is likely reading. That's a guard against an accident, such as
/// output piped into a log, not a boundary: a program can pose as a terminal.
fn secrets(name: &str, usage: &str, args: impl Iterator<Item = String>) -> ExitCode {
    let (mut path, mut allow_non_terminal) = (None, false);
    let mut args = args.peekable();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--config" if path.is_none() && args.peek().is_some() => {
                path = args.next().map(std::path::PathBuf::from);
            }
            "--allow-non-terminal" if !allow_non_terminal => allow_non_terminal = true,
            _ => {
                complain(&SecretPatterns::builtins(), usage);
                return ExitCode::from(2);
            }
        }
    }
    let Some(path) = path else {
        complain(&SecretPatterns::builtins(), usage);
        return ExitCode::from(2);
    };
    // SAFETY: isatty only reads the descriptor's state.
    if !allow_non_terminal && unsafe { libc::isatty(libc::STDOUT_FILENO) } != 1 {
        complain(
            &SecretPatterns::builtins(),
            &format!(
                "{name}: secrets prints where secrets are, so it writes only to a terminal; \
                 to write it to a pipe or a file anyway, add --allow-non-terminal"
            ),
        );
        return ExitCode::from(2);
    }
    let Some(config) = load(
        name,
        &path,
        &mut std::io::stderr(),
        config::Config::warnings,
    ) else {
        return ExitCode::from(2);
    };
    redact_panics_with(name, &config);
    let mut out = std::io::stdout().lock();
    match checks::secrets::show(&config, &mut out) {
        Ok(()) => ExitCode::SUCCESS,
        // A reader that stopped reading, as `head` does, wanted no more: see `reader_gone_is_fine`.
        Err(checks::secrets::ShowError::Output(e)) if e.kind() == io::ErrorKind::BrokenPipe => {
            ExitCode::SUCCESS
        }
        Err(checks::secrets::ShowError::Config(e)) => {
            complain(config.secret_patterns(), &format!("{name}: {e}"));
            ExitCode::from(2)
        }
        Err(checks::secrets::ShowError::Output(e)) => {
            complain(
                config.secret_patterns(),
                &format!("{name}: couldn't write the output: {e}"),
            );
            ExitCode::from(1)
        }
    }
}

/// Write `line` to `out` with every match of `gate` replaced: every line whimbrel writes to
/// stderr or the log goes through here, so none of them skips redaction.
pub(crate) fn say(out: &mut dyn Write, gate: &SecretPatterns, line: &str) -> io::Result<()> {
    writeln!(out, "{}", gate.redact(line))
}

/// `text` to stdout, as `print!` writes it, except that a reader that has gone away isn't a
/// failure: see [`reader_gone_is_fine`]. Any other failure panics, as `print!` does, which is
/// also how the panic hook's tests make the binary panic.
pub(crate) fn print_stdout(text: &str) {
    if let Err(e) = reader_gone_is_fine(io::stdout().write_all(text.as_bytes())) {
        panic!("failed printing to stdout: {e}");
    }
}

/// `written`, with a reader that has gone away, as `head` goes once it has its lines, taken as
/// success. Like `cat` or `grep`, whimbrel then prints nothing more about it, and the command
/// goes on and exits as it would have: a closed stdout changes neither what a run does nor its
/// status.
pub(crate) fn reader_gone_is_fine(written: io::Result<()>) -> io::Result<()> {
    match written {
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        written => written,
    }
}

/// `line` to stderr, through [`say`]. Nothing else writes to stderr.
pub(crate) fn complain(gate: &SecretPatterns, line: &str) {
    let _ = say(&mut io::stderr(), gate, line);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_commit_is_unknown_or_a_full_sha() {
        assert!(
            COMMIT == "unknown"
                || (COMMIT.len() == 40 && COMMIT.bytes().all(|b| b.is_ascii_hexdigit())),
            "{COMMIT:?}"
        );
    }

    #[test]
    fn the_version_line_is_name_version_then_the_commit_in_parentheses() {
        let line = version_line("whimbrel", "1.2.3");
        let commit = line
            .strip_prefix("whimbrel 1.2.3 (")
            .and_then(|rest| rest.strip_suffix(')'));
        assert_eq!(commit, Some(COMMIT), "{line}");
    }

    #[test]
    fn every_command_loads_its_config_through_one_loader_that_prints_its_warnings() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("w.toml");
        let text = format!("host = \"h\"\nstate_dir = {:?}\n", d.path().join("state"));
        std::fs::write(&path, text).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let mut err = Vec::new();
        let said = |_: &config::Config| vec!["it does nothing".to_string()];
        assert!(load("w", &path, &mut err, said).is_some());
        assert_eq!(
            String::from_utf8(err).unwrap(),
            "w: warning: it does nothing\n"
        );
        // A config it refuses is said once, with no warnings.
        let mut err = Vec::new();
        assert!(load("w", &d.path().join("none.toml"), &mut err, said).is_none());
        let err = String::from_utf8(err).unwrap();
        assert!(err.starts_with("w: ") && !err.contains("warning"), "{err}");
        // No command loads a config any other way, so none skips the warnings: outside the
        // tests, only `load` calls `Config::load`.
        let src = include_str!("lib.rs");
        let code = &src[..src.find("#[cfg(test)]").unwrap()];
        assert_eq!(code.matches("Config::load(").count(), 1);
    }

    /// Each `.rs` file under `dir`, with its code up to its `mod tests`, comment lines left out.
    fn code_in(dir: &std::path::Path, out: &mut Vec<(String, String)>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                code_in(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let src = std::fs::read_to_string(&path).unwrap();
                let code = src.split("#[cfg(test)]\nmod tests").next().unwrap();
                let code: Vec<&str> = code
                    .lines()
                    .filter(|l| !l.trim_start().starts_with("//"))
                    .collect();
                out.push((path.display().to_string(), code.join("\n")));
            }
        }
    }

    /// What reaches the process's stdout or stderr, or starts a program that could inherit them,
    /// through a `use` or not. Matched against each line in lowercase.
    const REACHES_OUT: &[&str] = &[
        "print!",
        "println!",
        "eprint",
        "dbg!",
        "stderr",
        "stdout()",
        "io::stdout",
        "stdout_fileno",
        ".stdout(",
        "stdio::inherit",
        "from_raw_fd",
        "libc::write",
        "/dev/",
        ".status()",
        ".spawn()",
    ];

    /// The only lines that may match [`REACHES_OUT`]: the file, the line, and how many times.
    const MAY_REACH_OUT: &[(&str, &str, usize)] = &[
        // `print_stdout`, which --version, --help and a dry run's printout write through.
        (
            "src/lib.rs",
            "if let Err(e) = reader_gone_is_fine(io::stdout().write_all(text.as_bytes())) {",
            1,
        ),
        // The two `load` calls, which write through `say`.
        ("src/lib.rs", "&mut std::io::stderr(),", 2),
        (
            "src/lib.rs",
            "if !allow_non_terminal && unsafe { libc::isatty(libc::STDOUT_FILENO) } != 1 {",
            1,
        ),
        // The panic hook's backtrace, which isn't a program.
        (
            "src/lib.rs",
            "if backtrace.status() == std::backtrace::BacktraceStatus::Captured {",
            1,
        ),
        // The secrets command's output, which masks every token.
        ("src/lib.rs", "let mut out = std::io::stdout().lock();", 1),
        // `complain`.
        (
            "src/lib.rs",
            "let _ = say(&mut io::stderr(), gate, line);",
            1,
        ),
        // An alert, which its frame redacted.
        (
            "src/channels/print.rs",
            "writeln!(io::stdout(), \"{}\", alert.full)",
            1,
        ),
        // The log, with no file set.
        (
            "src/run.rs",
            "None => crate::reader_gone_is_fine(crate::say(&mut io::stdout(), gate, line)),",
            1,
        ),
        // Every program whimbrel runs, with its stdout read and its stderr thrown away.
        ("src/process.rs", ".stdout(Stdio::piped())", 2),
        ("src/process.rs", ".stderr(Stdio::null())", 2),
        (
            "src/process.rs",
            "let mut child = command.spawn().map_err(|_| Unfinished::NotStarted)?;",
            1,
        ),
        ("src/process.rs", ".spawn()", 1),
    ];

    #[test]
    fn only_say_writes_to_stderr_or_the_log() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut files = Vec::new();
        code_in(&root.join("src"), &mut files);
        assert!(files.len() > 20, "{files:?}");
        let mut seen = vec![0; MAY_REACH_OUT.len()];
        let mut stray = Vec::new();
        for (path, code) in &files {
            let path = path.strip_prefix(&format!("{}/", root.display())).unwrap();
            for line in code.lines().map(str::trim) {
                let lower = line.to_lowercase();
                if !REACHES_OUT.iter().any(|p| lower.contains(p)) {
                    continue;
                }
                match MAY_REACH_OUT
                    .iter()
                    .position(|&(p, l, _)| p == path && l == line)
                {
                    Some(i) => seen[i] += 1,
                    None => stray.push(format!("{path}: {line}")),
                }
            }
        }
        assert_eq!(
            stray,
            Vec::<String>::new(),
            "write to stderr through complain, and the log through say, which redact"
        );
        let counts: Vec<usize> = MAY_REACH_OUT.iter().map(|&(_, _, n)| n).collect();
        assert_eq!(seen, counts, "{MAY_REACH_OUT:#?}");
    }

    #[test]
    fn say_redacts_what_it_writes() {
        let token = format!("ghp_{}", "a".repeat(36));
        let mut out = Vec::new();
        say(
            &mut out,
            &SecretPatterns::builtins(),
            &format!("x {token} y"),
        )
        .unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), "x [redacted] y\n");
    }

    #[test]
    fn anything_else_is_a_usage_error() {
        let none: [String; 0] = [];
        assert_eq!(
            run("whimbrel", "0.0.0", none.into_iter()),
            ExitCode::from(2)
        );
        for bad in [
            &["frobnicate"][..],
            &["run"],
            &["run", "--config"],
            &["dry-run", "--config", "a", "b"],
        ] {
            let args = bad.iter().map(|s| s.to_string());
            assert_eq!(run("whimbrel", "0.0.0", args), ExitCode::from(2), "{bad:?}");
        }
    }
}
