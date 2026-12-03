//! The updates check against a stand-in program, curl and apt-cache. Nothing here reaches the
//! network.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use whimbrel::checks::updates::KIND;
use whimbrel::run::Mode;
use whimbrel::{Finding, Level};

mod common;

use common::curl::Stub;

const DAY: u64 = 24 * 60 * 60;

/// A program that prints `version.out` from the directory it's handed and exits with
/// `version.rc`, 0 by default. The directory is an argument, since the check runs the shared
/// script its link resolves to.
const PROG: &str = r#"#!/bin/sh
cat "$1/version.out" 2>/dev/null
exit "$(cat "$1/version.rc" 2>/dev/null || echo 0)"
"#;

/// An apt-cache that keeps its argv and prints `policy`.
const APT_CACHE: &str = r#"#!/bin/sh
d=$(dirname "$0")
printf '%s\n' "$@" > "$d/apt-args"
printf '%s\n' "$LC_ALL" > "$d/apt-lc-all"
cat "$d/policy"
"#;

struct Host {
    dir: tempfile::TempDir,
    curl: Stub,
}

impl Host {
    fn new() -> Self {
        let h = Host {
            dir: tempfile::tempdir().unwrap(),
            curl: Stub::new(),
        };
        common::stub(h.dir.path(), "prog", PROG);
        // A hard link, not the usual one: the check runs the program a link resolves to, and
        // this one finds its test's files beside itself.
        let shared = common::stub(h.dir.path(), "apt-cache.link", APT_CACHE);
        fs::hard_link(fs::canonicalize(shared).unwrap(), h.path("apt-cache")).unwrap();
        fs::create_dir(h.path("state")).unwrap();
        h
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn installed(&self, out: &str) {
        fs::write(self.path("version.out"), out).unwrap();
    }

    /// GitHub's latest release, as its API answers.
    fn released(&self, tag: &str) {
        self.curl
            .reply(&serde_json::json!({ "tag_name": tag, "prerelease": false }).to_string());
        self.curl.answer("200", 0);
    }

    /// The source can't be reached, and nothing it was asked before is kept as asked now.
    fn source_down(&self) {
        self.curl.answer("000", 7);
        self.curl.forget_calls();
    }

    fn run_with(&self, source: &str, day: u64, mode: Mode) -> Finding {
        self.run_at(source, at(day), mode)
    }

    fn run_at(&self, source: &str, now: SystemTime, mode: Mode) -> Finding {
        // apt reads the installed version itself.
        // apt reads the installed version itself.
        let table = if source.starts_with("apt") {
            format!("apt_cache = {:?}\n{source}", self.path("apt-cache"))
        } else {
            format!(
                "installed = [{:?}, {:?}]\nversion = 'prog (\\S+)'\n{source}",
                self.path("prog").to_str().unwrap(),
                self.dir.path().to_str().unwrap()
            )
        };
        common::run_with_curl(
            &KIND,
            &table,
            "the test host",
            &self.path("state"),
            mode,
            now,
            &self.curl.curl(),
        )
    }

    fn run(&self, day: u64) -> Finding {
        self.run_with("github = \"owner/prog\"", day, Mode::Run)
    }
}

/// `day` days and a second past the epoch, so day 0 is a real time.
fn at(day: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(day * DAY + 1)
}

const SEE_GITHUB: &str = "curl -sS https://api.github.com/repos/owner/prog/releases/latest";

/// Behind, a person needs the release, not the API call.
const RELEASE_PAGE: &str = "https://github.com/owner/prog/releases/latest";

#[test]
fn the_latest_installed_is_ok_and_github_is_asked_for_the_latest_release() {
    let h = Host::new();
    h.installed("prog 1.4.0\n");
    h.released("v1.4.0");
    assert_eq!(h.run(0), Finding::ok());
    assert_eq!(
        h.curl.config("url"),
        "https://api.github.com/repos/owner/prog/releases/latest"
    );
}

#[test]
fn behind_is_warn_naming_both_versions_with_the_latest_as_fingerprint() {
    let h = Host::new();
    h.installed("prog 1.2.3\n");
    h.released("v1.10.0");
    assert_eq!(
        h.run(0),
        Finding::warn()
            .says("The test host has prog 1.2.3, and 1.10.0 is out.")
            .see(RELEASE_PAGE)
            .fingerprint("1.10.0")
    );
}

#[test]
fn ahead_of_the_source_is_ok() {
    let h = Host::new();
    h.installed("prog 2.0.0-beta.1\n");
    h.released("v1.9.9");
    assert_eq!(h.run(0), Finding::ok());
}

#[test]
fn an_installed_version_it_cant_read_is_warn() {
    let h = Host::new();
    h.released("v1.4.0");
    let couldnt = Finding::warn()
        .says("The test host's watch couldn't read which prog is installed.")
        .see(format!(
            "{} {}",
            h.path("prog").display(),
            h.dir.path().display()
        ));
    h.installed("something else\n");
    assert_eq!(
        h.run(0),
        couldnt.clone().details(
            "Reading the installed version: its output has nothing the version pattern matches."
        )
    );
    h.installed("prog 1.4.0\n");
    fs::write(h.path("version.rc"), "1").unwrap();
    assert_eq!(
        h.run(0),
        couldnt.details("Reading the installed version: it exited with status 1.")
    );
}

#[test]
fn the_source_is_asked_at_most_once_a_day_and_answers_from_its_cache_between() {
    let h = Host::new();
    h.installed("prog 1.2.3\n");
    h.released("v1.2.3");
    assert_eq!(h.run(0), Finding::ok());
    h.released("v1.3.0");
    h.curl.forget_calls();
    // Later the same day: the cached answer, and no fetch.
    assert_eq!(h.run(0), Finding::ok());
    assert!(!h.curl.called());
    assert_eq!(h.run(1).level, Level::Warn);
    assert!(h.curl.called());
}

#[test]
fn a_failed_fetch_with_a_fresh_answer_reports_from_it() {
    let h = Host::new();
    h.installed("prog 1.2.3\n");
    h.released("v1.3.0");
    let behind = Finding::warn()
        .says("The test host has prog 1.2.3, and 1.3.0 is out.")
        .see(RELEASE_PAGE)
        .fingerprint("1.3.0");
    assert_eq!(h.run(0), behind);
    h.source_down();
    assert_eq!(h.run(2), behind);
    assert!(h.curl.called(), "asked again after a day");
}

#[test]
fn a_failed_fetch_with_an_answer_over_two_days_old_is_warn_saying_its_age() {
    let h = Host::new();
    h.installed("prog 1.3.0\n");
    h.released("v1.3.0");
    assert_eq!(h.run(0), Finding::ok());
    h.source_down();
    let f = h.run(3);
    assert_eq!(
        f.problems,
        Finding::warn()
            .says("The test host's watch last read the latest prog from GitHub 3 days ago, when it was \
                 1.3.0.")
            .see(SEE_GITHUB)
            .problems
    );
    assert_eq!(f.level, Level::Warn);
    assert_eq!(
        f.details.as_deref(),
        Some("Asking GitHub: couldn't connect to GitHub.")
    );
}

#[test]
fn a_failed_fetch_is_retried_only_a_day_later() {
    let h = Host::new();
    h.installed("prog 1.3.0\n");
    h.source_down();
    let couldnt = Finding::warn()
        .says("The test host's watch couldn't read the latest prog from GitHub.")
        .see(SEE_GITHUB);
    assert_eq!(h.run(0).problems, couldnt.problems);
    assert!(h.curl.called());
    h.released("v1.3.0");
    h.curl.forget_calls();
    assert_eq!(h.run(0).problems, couldnt.problems);
    assert!(!h.curl.called());
    assert_eq!(h.run(1), Finding::ok());
}

#[test]
fn a_reply_without_a_version_is_a_failed_fetch() {
    let h = Host::new();
    h.installed("prog 1.3.0\n");
    h.curl.reply(r#"{"message": "Not Found"}"#);
    let f = h.run(0);
    assert_eq!(f.level, Level::Warn);
    assert_eq!(
        f.details.as_deref(),
        Some("Asking GitHub: GitHub gave no version.")
    );
}

#[test]
fn a_homebrew_formula_gives_its_stable_version() {
    let h = Host::new();
    h.installed("prog 1.2.3\n");
    h.curl
        .reply(r#"{"versions": {"stable": "1.2.4", "head": "HEAD"}}"#);
    assert_eq!(
        h.run_with("brew = \"prog\"", 0, Mode::Run),
        Finding::warn()
            .says("The test host has prog 1.2.3, and 1.2.4 is out.")
            .to_fix("brew upgrade prog")
            .fingerprint("1.2.4")
    );
    assert_eq!(
        h.curl.config("url"),
        "https://formulae.brew.sh/api/formula/prog.json"
    );
}

#[test]
fn a_dry_run_keeps_nothing() {
    let h = Host::new();
    h.installed("prog 1.2.3\n");
    h.released("v1.2.3");
    assert_eq!(
        h.run_with("github = \"owner/prog\"", 0, Mode::DryRun),
        Finding::ok()
    );
    assert_eq!(fs::read_dir(h.path("state")).unwrap().count(), 0);
}

const FIX_RULE: &str =
    "fix must be a command of at most 200 bytes, with no backtick, control or format character";

#[test]
fn a_table_must_name_one_plain_source_and_a_program() {
    for (table, why) in [
        (
            "installed = [\"p\"]\nversion = '.'",
            "name exactly one of github, brew and apt",
        ),
        (
            "installed = [\"/p\"]\nversion = '.'\ngithub = \"o/n\"\napt = \"n\"",
            "unknown field `github`, expected one of `apt`, `apt_cache`, `fix`, `timeout_secs`",
        ),
        (
            "installed = [\"/p\"]\nversion = '.'\ngithub = \"o/n\"\nbrew = \"n\"",
            "name exactly one of github, brew and apt",
        ),
        (
            "installed = [\"p\"]\nversion = '.'\ngithub = \"o/n\"",
            "installed must start with the program's absolute path",
        ),
        (
            "installed = [\"/p\"]\nversion = '.'\nbrew = \"n\"\napt_cache = \"/x\"",
            "unknown field `apt_cache`, expected one of `installed`, `version`, `github`, `brew`, \
             `fix`, `timeout_secs`",
        ),
        (
            "installed = [\"p\"]\nversion = '.'\ngithub = \"o\"",
            "github must be owner/name",
        ),
        (
            "installed = [\"p\"]\nversion = '.'\ngithub = \"o/n/x\"",
            "github must be owner/name",
        ),
        (
            "installed = [\"p\"]\nversion = '.'\ngithub = \"o/n;x\"",
            "github must be owner/name",
        ),
        (
            "installed = [\"p\"]\nversion = '.'\ngithub = \"../n\"",
            "github must be owner/name",
        ),
        (
            "installed = [\"p\"]\nversion = '.'\nbrew = \"a b\"",
            "brew must be a formula's name",
        ),
        ("apt = \"-x\"", "apt must be a package's name"),
        (
            "apt = \"x\"\napt_cache = \"apt-cache\"",
            "apt_cache must be an absolute path",
        ),
        (
            "installed = []\nversion = '.'\ngithub = \"o/n\"",
            "installed must start with the program's absolute path",
        ),
        (
            "installed = [\"/p\"]\ngithub = \"o/n\"",
            "missing field `version`",
        ),
        (
            "installed = [\"/p\"]\napt = \"x\"",
            "unknown field `installed`, expected one of `apt`, `apt_cache`, `fix`, `timeout_secs`",
        ),
        (
            "installed = [\"/p\"]\nversion = '('\nbrew = \"x\"",
            "version isn't a pattern whimbrel can use",
        ),
        ("apt = \"x\"\nfix = \"\"", FIX_RULE),
        ("apt = \"x\"\nfix = \" \"", FIX_RULE),
        ("apt = \"x\"\nfix = \"a `b` c\"", FIX_RULE),
        ("apt = \"x\"\nfix = \"a\\nb\"", FIX_RULE),
        ("apt = \"x\"\nfix = \"a\\u200Bb\"", FIX_RULE),
        (
            "installed = [\"/p\"]\nversion = '.'\ngithub = \"o/n\"\nfix = \"a\\u202Eb\"",
            FIX_RULE,
        ),
        (
            &*format!("apt = \"x\"\nfix = \"{}\"", "a".repeat(201)),
            FIX_RULE,
        ),
    ] {
        let parsed: whimbrel::toml::Table = whimbrel::toml::from_str(table).unwrap();
        assert_eq!(
            common::configure(&KIND, parsed).err().as_deref(),
            Some(why),
            "{table:?}"
        );
    }
}

#[test]
fn an_answer_it_cant_keep_is_warn_and_still_says_its_behind() {
    let h = Host::new();
    h.installed("prog 1.2.3\n");
    h.released("v1.3.0");
    // A file where the check's own directory goes.
    fs::write(h.path("state").join("updates"), "").unwrap();
    assert_eq!(
        h.run(0),
        Finding::warn()
            .says("The test host has prog 1.2.3, and 1.3.0 is out.")
            .see(RELEASE_PAGE)
            .fingerprint("1.3.0")
            .says("The test host's watch couldn't keep the latest prog in its state directory.")
            .see(format!(
                "ls -ld {}",
                h.path("state").join("updates").display()
            ))
    );
}

#[test]
fn stale_and_behind_says_both_and_keeps_the_latest_as_fingerprint() {
    let h = Host::new();
    h.installed("prog 1.2.3\n");
    h.released("v1.3.0");
    assert_eq!(h.run(0).fingerprint.as_deref(), Some("1.3.0"));
    h.source_down();
    let f = h.run(3);
    assert_eq!(
        f.problems
            .iter()
            .map(|p| p.what.as_str())
            .collect::<Vec<_>>(),
        [
            "The test host has prog 1.2.3, and 1.3.0 is out.",
            "The test host's watch last read the latest prog from GitHub 3 days ago, when it was \
             1.3.0.",
        ]
    );
    assert_eq!(f.fingerprint.as_deref(), Some("1.3.0"));
}

#[test]
fn an_answer_kept_for_another_source_isnt_used() {
    let h = Host::new();
    h.installed("prog 1.2.3\n");
    h.released("v9.0.0");
    assert_eq!(h.run(0).level, Level::Warn);
    h.released("v1.2.3");
    h.curl.forget_calls();
    assert_eq!(
        h.run_with("github = \"other/prog\"", 0, Mode::Run),
        Finding::ok()
    );
    assert!(h.curl.called(), "the new source is asked the same day");
}

/// apt-cache's policy for `prog`, with these versions.
fn policy(h: &Host, installed: &str, candidate: &str) {
    fs::write(
        h.path("policy"),
        format!("prog:\n  Installed: {installed}\n  Candidate: {candidate}\n  Version table:\n"),
    )
    .unwrap();
}

#[test]
fn apt_with_the_candidate_installed_is_ok_and_asks_only_apt_cache() {
    let h = Host::new();
    policy(&h, "1:1.2.3-1ubuntu0.2", "1:1.2.3-1ubuntu0.2");
    assert_eq!(h.run_with("apt = \"prog\"", 0, Mode::Run), Finding::ok());
    assert_eq!(
        fs::read_to_string(h.path("apt-args")).unwrap(),
        "policy\nprog\n"
    );
    assert!(!h.curl.called());
}

#[test]
fn apt_with_a_new_revision_of_the_same_version_is_warn() {
    let h = Host::new();
    policy(&h, "1:1.2.3-1ubuntu0.1", "1:1.2.3-1ubuntu0.2");
    assert_eq!(
        h.run_with("apt = \"prog\"", 0, Mode::Run),
        Finding::warn()
            .says("The test host has prog 1:1.2.3-1ubuntu0.1, and apt has 1:1.2.3-1ubuntu0.2.")
            .to_fix("apt-get install --only-upgrade prog")
            .fingerprint("1:1.2.3-1ubuntu0.2")
    );
}

#[test]
fn apt_with_the_package_not_installed_says_so_rather_than_behind() {
    let h = Host::new();
    policy(&h, "(none)", "1.2.3-1");
    assert_eq!(
        h.run_with("apt = \"prog\"", 0, Mode::Run),
        Finding::warn()
            .says("The test host doesn't have prog installed.")
            .see("apt-cache policy prog")
    );
}

#[test]
fn apt_with_no_candidate_is_warn() {
    let h = Host::new();
    policy(&h, "1.2.3-1", "(none)");
    assert_eq!(
        h.run_with("apt = \"prog\"", 0, Mode::Run),
        Finding::warn()
            .says("The test host's watch couldn't read the latest prog from apt.")
            .see("apt-cache policy prog")
    );
}

#[test]
fn an_installed_program_others_could_change_isnt_run() {
    let h = Host::new();
    h.released("v1.2.3");
    let program = h.path("open-prog");
    fs::write(&program, "#!/bin/sh\necho prog 1.2.3\n").unwrap();
    fs::set_permissions(&program, fs::Permissions::from_mode(0o775)).unwrap();
    let table = format!(
        "installed = [{:?}]\nversion = 'prog (\\S+)'\ngithub = \"owner/prog\"",
        program.to_str().unwrap()
    );
    let f = common::run_with_curl(
        &KIND,
        &table,
        "the test host",
        &h.path("state"),
        Mode::Run,
        at(0),
        &h.curl.curl(),
    );
    assert_eq!(
        f.problems,
        Finding::warn()
            .says(
                "The test host's program that says which prog is installed isn't safe to run: \
                 other accounts can write it.",
            )
            .see(format!("ls -l {}", program.display()))
            .problems
    );
}

#[test]
fn the_first_stale_run_says_why_the_source_failed_though_it_doesnt_ask() {
    let h = Host::new();
    h.installed("prog 1.2.3\n");
    h.released("v1.2.3");
    assert_eq!(h.run(0), Finding::ok());
    h.source_down();
    // A day later it asks, fails, and the answer is still fresh.
    assert_eq!(h.run(2), Finding::ok());
    h.curl.forget_calls();
    // Two hours on, the answer is over two days old, and it isn't time to ask.
    let f = h.run_at(
        "github = \"owner/prog\"",
        at(2) + Duration::from_secs(2 * 60 * 60),
        Mode::Run,
    );
    assert!(!h.curl.called());
    assert_eq!(f.level, Level::Warn);
    assert_eq!(
        f.details.as_deref(),
        Some("Asking GitHub: couldn't connect to GitHub.")
    );
}

#[test]
fn a_tag_whose_version_isnt_its_first_numbers_cant_be_compared_rather_than_ok() {
    let h = Host::new();
    h.installed("prog 8.10.0\n");
    h.released("curl-8_11_1");
    assert_eq!(
        h.run(0),
        Finding::warn()
            .says(
                "The test host's watch can't tell whether prog 8.10.0 is behind 8, the latest \
                 from GitHub."
            )
            .see(SEE_GITHUB)
    );
}

#[test]
fn an_installed_prerelease_is_behind_its_release() {
    let h = Host::new();
    h.installed("prog 2.0.0-rc1\n");
    h.released("v2.0.0");
    assert_eq!(
        h.run(0),
        Finding::warn()
            .says("The test host has prog 2.0.0-rc1, and 2.0.0 is out.")
            .see(RELEASE_PAGE)
            .fingerprint("2.0.0")
    );
}

#[test]
fn a_clock_that_was_ahead_doesnt_freeze_the_answer() {
    let h = Host::new();
    h.installed("prog 1.2.3\n");
    h.released("v1.2.3");
    assert_eq!(h.run(365), Finding::ok());
    h.released("v1.3.0");
    h.curl.forget_calls();
    // The clock set right: the last request is in the future, so it asks again.
    assert_eq!(h.run(1).level, Level::Warn);
    assert!(h.curl.called());
}

#[test]
fn a_daily_run_a_little_early_still_asks() {
    let h = Host::new();
    h.installed("prog 1.2.3\n");
    h.released("v1.2.3");
    assert_eq!(h.run(10), Finding::ok());
    h.curl.forget_calls();
    h.run_at(
        "github = \"owner/prog\"",
        at(11) - Duration::from_secs(20),
        Mode::Run,
    );
    assert!(h.curl.called());
}

#[test]
fn apt_cache_runs_in_the_c_locale_so_its_fields_arent_translated() {
    let h = Host::new();
    policy(&h, "1.2.3-1", "1.2.3-1");
    assert_eq!(h.run_with("apt = \"prog\"", 0, Mode::Run), Finding::ok());
    assert_eq!(fs::read_to_string(h.path("apt-lc-all")).unwrap(), "C\n");
}

#[test]
fn apt_cache_that_fails_is_warn_saying_why() {
    let h = Host::new();
    // No policy file, so the stub's cat fails, and it exits 1.
    assert_eq!(
        h.run_with("apt = \"prog\"", 0, Mode::Run),
        Finding::warn()
            .says("The test host's watch couldn't read apt's versions of prog.")
            .see("apt-cache policy prog")
            .details("Running apt-cache: it exited with status 1.")
    );
}

#[test]
fn the_documented_pattern_still_sees_an_installed_prerelease() {
    let h = Host::new();
    h.installed("jq-1.7rc1\n");
    h.released("jq-1.7");
    let table = format!(
        "installed = [{:?}, {:?}]\nversion = 'jq-(\\d+(?:\\.\\d+)+)'\ngithub = \"jqlang/jq\"",
        h.path("prog").to_str().unwrap(),
        h.dir.path().to_str().unwrap()
    );
    let f = common::run_with_curl(
        &KIND,
        &table,
        "the test host",
        &h.path("state"),
        Mode::Run,
        at(0),
        &h.curl.curl(),
    );
    assert_eq!(
        f,
        Finding::warn()
            .says("The test host has jq 1.7-rc1, and 1.7 is out.")
            .see("https://github.com/jqlang/jq/releases/latest")
            .fingerprint("1.7")
    );
}

#[test]
fn an_apt_cache_others_could_change_isnt_run() {
    let h = Host::new();
    let program = h.path("open-apt-cache");
    fs::write(&program, "#!/bin/sh\n").unwrap();
    fs::set_permissions(&program, fs::Permissions::from_mode(0o775)).unwrap();
    let table = format!(
        "apt = \"prog\"\napt_cache = {:?}",
        program.to_str().unwrap()
    );
    assert_eq!(
        common::run(&KIND, &table, "the test host", &h.path("state"), Mode::Run),
        Finding::warn()
            .says("The test host's apt-cache isn't safe to run: other accounts can write it.")
            .see(format!("ls -l {}", program.display()))
    );
}

#[test]
fn a_hosts_own_fix_replaces_the_default_when_behind_and_only_then() {
    let fix = "sudo /usr/local/bin/update-prog --yes";
    let h = Host::new();
    h.installed("prog 1.2.3\n");
    h.released("v1.3.0");
    let github = format!("github = \"owner/prog\"\nfix = {fix:?}");
    assert_eq!(
        h.run_with(&github, 0, Mode::Run),
        Finding::warn()
            .says("The test host has prog 1.2.3, and 1.3.0 is out.")
            .to_fix(fix)
            .fingerprint("1.3.0")
    );
    // Can't read what's installed: the diagnostic stays.
    h.installed("nothing here\n");
    let f = h.run_with(&github, 0, Mode::Run);
    assert_eq!(
        f.problems[0].next,
        Some(whimbrel::sentence::Next::See(format!(
            "{} {}",
            h.path("prog").display(),
            h.dir.path().display()
        )))
    );
    h.curl.reply(r#"{"versions": {"stable": "1.2.4"}}"#);
    h.installed("prog 1.2.3\n");
    assert_eq!(
        h.run_with(&format!("brew = \"prog\"\nfix = {fix:?}"), 2, Mode::Run)
            .problems[0]
            .next,
        Some(whimbrel::sentence::Next::ToFix(fix.into()))
    );
    policy(&h, "1.2.3-1", "1.2.3-2");
    assert_eq!(
        h.run_with(&format!("apt = \"prog\"\nfix = {fix:?}"), 0, Mode::Run),
        Finding::warn()
            .says("The test host has prog 1.2.3-1, and apt has 1.2.3-2.")
            .to_fix(fix)
            .fingerprint("1.2.3-2")
    );
}

#[test]
fn a_fix_of_200_bytes_is_taken_and_any_valid_fix_keeps_the_sentence_rule() {
    let h = Host::new();
    policy(&h, "1.2.3-1", "1.2.3-2");
    for fix in [
        "a".repeat(200),
        "x. See y - z? ! https://example.com/a. To fix: b --c".to_string(),
    ] {
        let f = h.run_with(&format!("apt = \"prog\"\nfix = {fix:?}"), 0, Mode::Run);
        assert_eq!(
            f.problems[0].next,
            Some(whimbrel::sentence::Next::ToFix(fix.clone()))
        );
        let said = f.sentence(&whimbrel::sentence::Commands::default());
        assert_eq!(
            whimbrel::sentence::breaks("updates", &said),
            Vec::<String>::new(),
            "{said}"
        );
    }
}
