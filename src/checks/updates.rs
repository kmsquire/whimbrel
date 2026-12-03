//! Whether an installed program is behind the latest release from a source: GitHub's releases, a
//! Homebrew formula, or apt's candidate.
//!
//! ```toml
//! [[check]]
//! kind = "updates"
//! key = "updates-jq"
//! about = "jq's version"
//! installed = ["/usr/bin/jq", "--version"]
//! version = 'jq-(\d+(?:\.\d+)+)'
//! github = "jqlang/jq"
//! ```
//!
//! GitHub and Homebrew are asked at most about once a day, and their answer kept in the check's
//! own directory. apt is local, so `apt-cache policy` is read every run, for both versions.
//!
//! whimbrel often runs as root, so the `installed` program is vetted every run as a `command`
//! check's is, and run the same way: see [`command`](super::command).

use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::LazyLock;
use std::time::{Duration, UNIX_EPOCH};

use regex::Regex;
use serde::{Deserialize, Serialize};

use super::command::{own_account, plain_command, vet};
use crate::check::{At, Check, Finding, Kind, Shared, sentence_case};
use crate::config::from_table;
use crate::process::{self, Unfinished};
use crate::request::{Curl, Part, Request};
use crate::rows::UNSAFE;
use crate::sentence::{Next, quoted};

const HOUR: u64 = 60 * 60;
const DAY: u64 = 24 * HOUR;

/// How long after the last request the source is asked again: a day, less an hour, so a daily
/// timer that fires a little early still asks every day.
const DUE: u64 = DAY - HOUR;

/// How old the last answer may be before a failed fetch is a WARN.
const STALE: u64 = 2 * DAY;

/// The file in the check's own directory that keeps the source's last answer.
const CACHE: &str = "latest.json";

/// The most of a program's output read: a version is a line.
const OUTPUT_MAX: u64 = 64 * 1024;

/// The longest version shown, so a source's odd answer can't make an alert too long to send.
const VERSION_MAX: usize = 64;

/// The longest `fix`: a command, not a script, and kept well inside what a channel takes.
const FIX_MAX: usize = 200;

/// `updates`, keyed `updates` and recovering as "the program's version" unless its table says
/// otherwise.
pub const KIND: Kind = Kind {
    name: "updates",
    key: "updates",
    about: "the program's version",
    build,
};

fn build(table: toml::Table, shared: &Shared) -> Result<Box<dyn Check>, String> {
    if table.contains_key("apt") {
        build_apt(table)
    } else {
        build_release(table, shared)
    }
}

fn timeout_secs() -> u64 {
    60
}

/// Plain enough for a URL, a command a sentence gives, and the sentence itself.
fn plain(name: &str, extra: &[u8]) -> bool {
    !name.is_empty()
        && !name.starts_with(['-', '.'])
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b) || extra.contains(&b))
}

/// The host's own command that updates the program, for the behind alert's "To fix:". It goes in
/// backticks in an alert someone may paste, so it can't close them or hide anything.
fn behind_fix(given: Option<String>) -> Result<Option<Next>, String> {
    match given {
        Some(c)
            if c.trim().is_empty()
                || c.len() > FIX_MAX
                || c.contains('`')
                || UNSAFE.is_match(&c) =>
        {
            Err(format!(
                "fix must be a command of at most {FIX_MAX} bytes, with no backtick, control or \
                 format character"
            ))
        }
        c => Ok(c.map(Next::ToFix)),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReleaseTable {
    installed: Vec<String>,
    version: String,
    github: Option<String>,
    brew: Option<String>,
    fix: Option<String>,
    #[serde(default = "timeout_secs")]
    timeout_secs: u64,
}

fn build_release(table: toml::Table, shared: &Shared) -> Result<Box<dyn Check>, String> {
    let t: ReleaseTable = from_table(table)?;
    let source = match (t.github, t.brew) {
        (Some(repo), None) => match repo.split_once('/') {
            Some((owner, name)) if plain(owner, b"") && plain(name, b"") => Source::GitHub {
                name: name.to_string(),
                repo,
            },
            _ => return Err("github must be owner/name".into()),
        },
        (None, Some(formula)) if plain(&formula, b"@+") => Source::Homebrew(formula),
        (None, Some(_)) => return Err("brew must be a formula's name".into()),
        _ => return Err("name exactly one of github, brew and apt".into()),
    };
    if t.installed
        .first()
        .is_none_or(|p| !Path::new(p).is_absolute())
    {
        return Err("installed must start with the program's absolute path".into());
    }
    let version = Regex::new(&t.version).map_err(|_| "version isn't a pattern whimbrel can use")?;
    let timeout = process::timeout_secs("timeout_secs", t.timeout_secs)?;
    let behind = behind_fix(t.fix)?.unwrap_or_else(|| source.update());
    let mut curl = shared.curl.clone();
    curl.timeout = timeout;
    Ok(Box::new(Release {
        installed: t.installed,
        version,
        source,
        behind,
        curl,
        timeout,
    }))
}

/// A source of releases on the network, by names checked plain.
enum Source {
    GitHub { repo: String, name: String },
    Homebrew(String),
}

impl Source {
    fn service(&self) -> &'static str {
        match self {
            Source::GitHub { .. } => "GitHub",
            Source::Homebrew(_) => "Homebrew",
        }
    }

    /// What a sentence calls the program.
    fn name(&self) -> &str {
        match self {
            Source::GitHub { name, .. } => name,
            Source::Homebrew(formula) => formula,
        }
    }

    fn url(&self) -> String {
        match self {
            Source::GitHub { repo, .. } => {
                format!("https://api.github.com/repos/{repo}/releases/latest")
            }
            Source::Homebrew(formula) => {
                format!("https://formulae.brew.sh/api/formula/{formula}.json")
            }
        }
    }

    /// What to run when the program is behind. whimbrel can't know how a program from GitHub was
    /// installed, so that's the release's page, for a person to read: in backticks, so a channel
    /// doesn't make a link of it, and harmless if pasted.
    fn update(&self) -> Next {
        match self {
            Source::GitHub { repo, .. } => {
                Next::See(format!("https://github.com/{repo}/releases/latest"))
            }
            Source::Homebrew(formula) => Next::ToFix(format!("brew upgrade {formula}")),
        }
    }

    /// The version in its reply: a GitHub release's tag, which is never a prerelease or a draft,
    /// or a formula's stable version.
    fn version<'a>(&self, reply: &'a serde_json::Value) -> Option<&'a str> {
        match self {
            Source::GitHub { .. } => reply["tag_name"].as_str(),
            Source::Homebrew(_) => reply["versions"]["stable"].as_str(),
        }
    }
}

/// A program's installed version against the latest from GitHub or Homebrew.
pub struct Release {
    installed: Vec<String>,
    version: Regex,
    source: Source,
    /// The behind alert's second sentence: the host's `fix`, or the source's update.
    behind: Next,
    curl: Curl,
    timeout: Duration,
}

/// The source's last answer, and when it was asked.
#[derive(Default, Serialize, Deserialize)]
struct Cache {
    /// Where it was asked, so an answer for a source the config no longer names is never used.
    url: String,
    latest: Option<Answer>,
    /// When the source was last asked, whether or not it answered.
    tried: Option<u64>,
    /// Why the last request failed, until one succeeds.
    error: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct Answer {
    /// As [`Version::shown`] gives it.
    version: String,
    read: u64,
}

/// Why there's no installed version to compare.
enum NotInstalled {
    /// The program failed the vetting a `command` check's gets.
    Unsafe(String),
    Unreadable(String),
}

impl Check for Release {
    /// OK when what's installed is at least the latest. WARN when it's behind, when either can't
    /// be read or the two can't be compared, or when the source's last answer is over two days
    /// old. Behind, the latest version is the fingerprint, so a newer release while still behind
    /// is news again.
    fn run(&self, at: &At) -> Finding {
        let now = at.now.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let (cache, kept) = self.refresh(at, now);
        let installed = self.installed();
        let f = self.assess(&sentence_case(at.host), now, installed, &cache);
        if kept {
            return f;
        }
        let f = if f.problems.is_empty() {
            Finding::warn()
        } else {
            f
        };
        f.says(format!(
            "{}'s watch couldn't keep the latest {} in its state directory.",
            sentence_case(at.host),
            self.source.name()
        ))
        .see(format!(
            "ls -ld {}",
            quoted(&at.state.path().display().to_string())
        ))
    }
}

impl Release {
    /// The cache, after asking the source if that's due, and whether it could be kept. One that
    /// can't be kept can't remember it asked, so the source is asked every run until it can.
    fn refresh(&self, at: &At, now: u64) -> (Cache, bool) {
        let url = self.source.url();
        let mut cache: Cache = at
            .state
            .read(CACHE)
            .ok()
            .flatten()
            .and_then(|b| serde_json::from_slice::<Cache>(&b).ok())
            .filter(|c| c.url == url)
            .unwrap_or_default();
        // Asked about once a day, success or not, so a source that's down or rate-limits isn't
        // asked every run; a day-old answer is fresh enough for a release. A last request in the
        // future means the clock moved back, and the source is asked again.
        if cache.tried.is_some_and(|t| t <= now && now - t < DUE) {
            return (cache, true);
        }
        cache.url = url;
        cache.tried = Some(now);
        match self.latest(&cache.url) {
            Ok(version) => {
                cache.latest = Some(Answer { version, read: now });
                cache.error = None;
            }
            Err(e) => cache.error = Some(e),
        }
        let json = serde_json::to_vec(&cache).expect("a cache serializes");
        let kept = at.state.write(CACHE, &json).is_ok();
        (cache, kept)
    }

    /// What `installed` and `cache` say together, at `now`.
    fn assess(
        &self,
        host: &str,
        now: u64,
        installed: Result<Version, NotInstalled>,
        cache: &Cache,
    ) -> Finding {
        let (service, name) = (self.source.service(), self.source.name());
        let see = format!("curl -sS {}", self.source.url());
        let program = quoted(&self.installed[0]);
        let mut f = Finding::warn();
        let mut why = Vec::new();
        let installed = match installed {
            Ok(v) => Some(v),
            Err(NotInstalled::Unsafe(e)) => {
                f = f
                    .says(format!(
                        "{host}'s program that says which {name} is installed isn't safe to run: \
                         {e}."
                    ))
                    .see(format!("ls -l {program}"));
                None
            }
            Err(NotInstalled::Unreadable(e)) => {
                why.push(format!("Reading the installed version: {e}."));
                let cmd: Vec<String> = self.installed.iter().map(|a| quoted(a)).collect();
                f = f
                    .says(format!(
                        "{host}'s watch couldn't read which {name} is installed."
                    ))
                    .see(cmd.join(" "));
                None
            }
        };
        let latest = cache
            .latest
            .as_ref()
            .and_then(|a| Some((Version::parse(&a.version)?, a.read)));
        if let (Some(installed), Some((latest, _))) = (&installed, &latest) {
            let (i, l) = (&installed.shown, &latest.shown);
            match installed.against(latest) {
                Verdict::Current => {}
                Verdict::Behind => {
                    f = f
                        .says(format!("{host} has {name} {i}, and {l} is out."))
                        .next(self.behind.clone())
                        .fingerprint(l.clone());
                }
                Verdict::Incomparable => {
                    f = f
                        .says(format!(
                            "{host}'s watch can't tell whether {name} {i} is behind {l}, the \
                             latest from {service}."
                        ))
                        .see(&see);
                }
            }
        }
        let error = || {
            cache
                .error
                .as_ref()
                .map(|e| format!("Asking {service}: {e}."))
        };
        match &latest {
            None => {
                why.extend(error());
                f = f
                    .says(format!(
                        "{host}'s watch couldn't read the latest {name} from {service}."
                    ))
                    .see(&see);
            }
            Some((latest, read)) if *read > now => {
                why.extend(error());
                f = f
                    .says(format!(
                        "{host}'s clock is behind the time its watch last read the latest {name} \
                         from {service}, when it was {}.",
                        latest.shown
                    ))
                    .see(&see);
            }
            Some((latest, read)) if now - read > STALE => {
                why.extend(error());
                f = f
                    .says(format!(
                        "{host}'s watch last read the latest {name} from {service} {} days ago, \
                         when it was {}.",
                        (now - read) / DAY,
                        latest.shown
                    ))
                    .see(&see);
            }
            Some(_) => {}
        }
        if f.problems.is_empty() {
            return Finding::ok();
        }
        if !why.is_empty() {
            f = f.details(why.join(" "));
        }
        f
    }

    /// The installed version, from the command's output by the configured pattern: where its
    /// first group starts if it has one, else where the whole match does, to the end of that line.
    /// So a prerelease tag right after a group that took only the numbers still counts.
    fn installed(&self) -> Result<Version, NotInstalled> {
        let real = vet(Path::new(&self.installed[0])).map_err(NotInstalled::Unsafe)?;
        let command = plain_command(&real, &self.installed[1..], own_account().as_ref());
        let out = output(command, self.timeout).map_err(NotInstalled::Unreadable)?;
        let unreadable = |why: &str| NotInstalled::Unreadable(why.to_string());
        let caps = self
            .version
            .captures(&out)
            .ok_or_else(|| unreadable("its output has nothing the version pattern matches"))?;
        let start = caps.get(1).or(caps.get(0)).map_or(0, |m| m.start());
        Version::parse(out[start..].lines().next().unwrap_or(""))
            .ok_or_else(|| unreadable("the version it gave has no number"))
    }

    /// The latest version from the source, as [`Version::shown`] gives it, or why not.
    fn latest(&self, url: &str) -> Result<String, String> {
        let service = self.source.service();
        let body = Request::get(service, [Part::plain(url)]).fetch(&self.curl)?;
        let reply: serde_json::Value =
            serde_json::from_slice(&body).map_err(|_| format!("{service}'s reply isn't JSON"))?;
        self.source
            .version(&reply)
            .and_then(Version::parse)
            .map(|v| v.shown)
            .ok_or_else(|| format!("{service} gave no version"))
    }
}

/// A program's output, read whole, or why not.
fn output(command: Command, timeout: Duration) -> Result<String, String> {
    let read = |mut out: std::process::ChildStdout| -> io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        (&mut out).take(OUTPUT_MAX + 1).read_to_end(&mut bytes)?;
        // The rest is read and dropped, so a program with more to say isn't left blocked.
        io::copy(&mut out, &mut io::sink())?;
        Ok(bytes)
    };
    match process::stream_command(command, timeout, read) {
        Err(Unfinished::NotStarted) => Err("it couldn't be started".into()),
        Err(Unfinished::TimedOut) => Err(format!(
            "it didn't finish within {} seconds",
            timeout.as_secs()
        )),
        Err(Unfinished::TooMuch) => Err("it printed more than 64 KiB".into()),
        Err(Unfinished::HeldOpen) => {
            Err("something it started kept its output open after it exited".into())
        }
        Err(Unfinished::Unread) | Ok((_, Err(_))) => Err("its output couldn't be read".into()),
        Ok((_, Ok(bytes))) if bytes.len() as u64 > OUTPUT_MAX => {
            Err("it printed more than 64 KiB".into())
        }
        Ok((status, Ok(bytes))) => match status.code() {
            Some(0) => Ok(String::from_utf8_lossy(&bytes).into_owned()),
            Some(code) => Err(format!("it exited with status {code}")),
            None => Err("it was stopped by a signal".into()),
        },
    }
}

/// A version's numbers, and whether it's a prerelease, as found in whatever a program or a
/// source printed.
#[derive(Debug, PartialEq, Eq)]
struct Version {
    parts: Vec<u64>,
    prerelease: bool,
    /// How a sentence shows it: the numbers, and a prerelease's tag. Always plain, and short,
    /// whatever was printed.
    shown: String,
}

/// How an installed version stands against the latest.
#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    Current,
    Behind,
    Incomparable,
}

impl Version {
    /// The first run of dot-separated numbers in `text`, and a prerelease tag right after it:
    /// `1.2.3` from `v1.2.3` or `prog-1.2.3`, a prerelease from `2.0.0-rc1`. None if it holds no
    /// number, or more than [`VERSION_MAX`] of them.
    fn parse(text: &str) -> Option<Version> {
        static NUMBERS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\d+(?:\.\d+)*").unwrap());
        static PRERELEASE: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"^[-.~_]?(?i)(alpha|beta|rc|pre|dev)(\d{0,9})(?:[^a-z]|$)").unwrap()
        });
        let found = NUMBERS.find(text)?;
        let core = found.as_str();
        if core.len() > VERSION_MAX {
            return None;
        }
        let parts = core
            .split('.')
            .map(|p| p.parse().ok())
            .collect::<Option<Vec<u64>>>()?;
        let tag = PRERELEASE.captures(&text[found.end()..]);
        let shown = match &tag {
            Some(t) => format!("{core}-{}{}", t[1].to_lowercase(), &t[2]),
            None => core.to_string(),
        };
        Some(Version {
            parts,
            prerelease: tag.is_some(),
            shown,
        })
    }

    /// Part by part as numbers, a missing part as zero: `1.10` is after `1.9`, `1.2` is `1.2.0`,
    /// and a prerelease is before its release. When the latest has fewer parts and its own match,
    /// the installed one's further parts can't be weighed: the latest's version probably isn't its
    /// first run of numbers, as in `curl-8_11_1`.
    fn against(&self, latest: &Version) -> Verdict {
        let shared = self.parts.len().min(latest.parts.len());
        match self.parts[..shared].cmp(&latest.parts[..shared]) {
            std::cmp::Ordering::Less => return Verdict::Behind,
            std::cmp::Ordering::Greater => return Verdict::Current,
            std::cmp::Ordering::Equal => {}
        }
        if latest.parts[shared..].iter().any(|&p| p > 0) {
            Verdict::Behind
        } else if self.parts[shared..].iter().any(|&p| p > 0) {
            Verdict::Incomparable
        } else if self.prerelease && !latest.prerelease {
            Verdict::Behind
        } else {
            Verdict::Current
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AptTable {
    apt: String,
    #[serde(default = "apt_cache")]
    apt_cache: PathBuf,
    fix: Option<String>,
    #[serde(default = "timeout_secs")]
    timeout_secs: u64,
}

fn apt_cache() -> PathBuf {
    "/usr/bin/apt-cache".into()
}

fn build_apt(table: toml::Table) -> Result<Box<dyn Check>, String> {
    let t: AptTable = from_table(table)?;
    if !plain(&t.apt, b"+") {
        return Err("apt must be a package's name".into());
    }
    if !t.apt_cache.is_absolute() {
        return Err("apt_cache must be an absolute path".into());
    }
    let behind = behind_fix(t.fix)?
        .unwrap_or_else(|| Next::ToFix(format!("apt-get install --only-upgrade {}", t.apt)));
    Ok(Box::new(Apt {
        behind,
        package: t.apt,
        apt_cache: t.apt_cache,
        timeout: process::timeout_secs("timeout_secs", t.timeout_secs)?,
    }))
}

/// An apt package's installed version against its candidate, both from one `apt-cache policy`:
/// as fresh as the host's last `apt update`, which isn't the watch's to run. They're compared
/// whole, since a security fix is usually a new revision of the same upstream version, and
/// apt's candidate is already its own pick of the newest it may install.
pub struct Apt {
    package: String,
    /// The behind alert's second sentence: the host's `fix`, or apt's upgrade of the package.
    behind: Next,
    apt_cache: PathBuf,
    timeout: Duration,
}

impl Check for Apt {
    /// OK when the installed version is the candidate; WARN when they differ, when the package
    /// isn't installed, or when either can't be read. Behind, the candidate is the fingerprint.
    fn run(&self, at: &At) -> Finding {
        let host = sentence_case(at.host);
        let package = &self.package;
        let see = format!("apt-cache policy {package}");
        let real = match vet(&self.apt_cache) {
            Ok(real) => real,
            Err(why) => {
                return Finding::warn()
                    .says(format!("{host}'s apt-cache isn't safe to run: {why}."))
                    .see(format!(
                        "ls -l {}",
                        quoted(&self.apt_cache.display().to_string())
                    ));
            }
        };
        let args = ["policy".to_string(), package.clone()];
        let mut command = plain_command(&real, &args, own_account().as_ref());
        // Its field names are translated otherwise.
        command.env("LC_ALL", "C");
        let out = match output(command, self.timeout) {
            Ok(out) => out,
            Err(why) => {
                return Finding::warn()
                    .says(format!(
                        "{host}'s watch couldn't read apt's versions of {package}."
                    ))
                    .see(see)
                    .details(format!("Running apt-cache: {why}."));
            }
        };
        let (installed, candidate) = (
            policy_field(&out, package, "Installed:"),
            policy_field(&out, package, "Candidate:"),
        );
        let mut f = Finding::warn();
        match installed {
            Some("(none)") => {
                f = f
                    .says(format!("{host} doesn't have {package} installed."))
                    .see(&see);
            }
            Some(v) if debian_version(v) => {}
            _ => {
                f = f
                    .says(format!(
                        "{host}'s watch couldn't read which {package} is installed."
                    ))
                    .see(&see);
            }
        }
        match (
            installed.filter(|v| debian_version(v)),
            candidate.filter(|v| debian_version(v)),
        ) {
            (_, None) => {
                f = f
                    .says(format!(
                        "{host}'s watch couldn't read the latest {package} from apt."
                    ))
                    .see(&see);
            }
            (Some(installed), Some(candidate)) if installed != candidate => {
                f = f
                    .says(format!(
                        "{host} has {package} {installed}, and apt has {candidate}."
                    ))
                    .next(self.behind.clone())
                    .fingerprint(candidate);
            }
            _ => {}
        }
        if f.problems.is_empty() {
            Finding::ok()
        } else {
            f
        }
    }
}

/// `field`'s value in `package`'s own section of `apt-cache policy`'s output. apt-cache may match
/// a name it doesn't know as a pattern and list other packages, so only the section headed by the
/// package's name, alone or with an architecture, counts.
fn policy_field<'a>(out: &'a str, package: &str, field: &str) -> Option<&'a str> {
    let mut lines = out.lines();
    lines.find(|l| {
        l.strip_prefix(package)
            .and_then(|rest| rest.strip_suffix(':'))
            .is_some_and(|arch| {
                arch.is_empty() || arch.strip_prefix(':').is_some_and(|a| plain(a, b""))
            })
    })?;
    lines
        .take_while(|l| l.starts_with(char::is_whitespace))
        .find_map(|l| l.trim().strip_prefix(field))
        .map(str::trim)
}

/// Whether `v` is a version as Debian spells one, which a sentence may show as it is. `(none)`,
/// apt's word for no version, isn't.
fn debian_version(v: &str) -> bool {
    v.len() <= VERSION_MAX
        && v.starts_with(|c: char| c.is_ascii_digit())
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".+~:-".contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(text: &str) -> Version {
        Version::parse(text).unwrap()
    }

    #[test]
    fn a_version_is_its_first_numbers_and_any_prerelease_tag() {
        assert_eq!(v("v1.2.3").shown, "1.2.3");
        assert_eq!(v("jq-1.7.1\n").parts, [1, 7, 1]);
        assert_eq!(v("7").parts, [7]);
        assert_eq!(v("2.0.0-RC1").shown, "2.0.0-rc1");
        assert!(v("1.2.3beta").prerelease);
        assert!(!v("1.2.3-1").prerelease);
        // A word that only starts like a tag isn't one.
        assert!(!v("1.2.3-precise1").prerelease);
        assert!(!v("1.2.3-devuan1").prerelease);
        assert!(v("1.2.3-rc.1").prerelease);
        assert_eq!(Version::parse("none"), None);
        assert_eq!(Version::parse("99999999999999999999.1"), None);
        assert_eq!(Version::parse(&"1.".repeat(40)), None);
    }

    #[test]
    fn versions_compare_as_numbers_padded_with_zeros() {
        assert_eq!(v("1.9").against(&v("1.10")), Verdict::Behind);
        assert_eq!(v("1.10").against(&v("1.9")), Verdict::Current);
        assert_eq!(v("1.2.0").against(&v("1.2")), Verdict::Current);
        assert_eq!(v("1.2").against(&v("1.2.1")), Verdict::Behind);
        assert_eq!(v("2").against(&v("1.99.99")), Verdict::Current);
    }

    #[test]
    fn a_prerelease_is_behind_its_release() {
        assert_eq!(v("2.0.0-rc1").against(&v("2.0.0")), Verdict::Behind);
        assert_eq!(v("2.0.0").against(&v("2.0.0")), Verdict::Current);
        assert_eq!(v("2.0.1-rc1").against(&v("2.0.0")), Verdict::Current);
    }

    #[test]
    fn a_latest_with_fewer_parts_that_match_cant_be_weighed() {
        // curl-8_11_1 reads as 8.
        assert_eq!(
            v("8.10.0").against(&v("curl-8_11_1")),
            Verdict::Incomparable
        );
        assert_eq!(v("9.9p1").against(&v("V_9_9_P1")), Verdict::Incomparable);
    }

    #[test]
    fn only_the_packages_own_section_of_a_policy_counts() {
        let out = "libfoo2:\n  Installed: 2.0\n  Candidate: 2.1\nfoo:amd64:\n  Installed: 1.0\n  \
                   Candidate: 1.1\n  Version table:\n";
        assert_eq!(policy_field(out, "foo", "Installed:"), Some("1.0"));
        assert_eq!(policy_field(out, "foo", "Candidate:"), Some("1.1"));
        assert_eq!(policy_field(out, "bar", "Installed:"), None);
        assert_eq!(
            policy_field("foo:\nbar:\n  Installed: 1\n", "foo", "Installed:"),
            None
        );
        // Multi-arch: the native section comes first.
        let multi = "libc6:\n  Installed: 2.35-0ubuntu3.8\n  Candidate: 2.35-0ubuntu3.9\n  Version \
                     table:\n *** 2.35-0ubuntu3.8 100\nlibc6:i386:\n  Installed: (none)\n";
        assert_eq!(
            policy_field(multi, "libc6", "Installed:"),
            Some("2.35-0ubuntu3.8")
        );
    }
}
