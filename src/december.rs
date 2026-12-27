//! The December 2026 check: someone unknown registered nikkelauncher.com, a name the
//! launcher connected to. The launcher update of December 27, 2026 uses nikke-global.com
//! instead. In each NIKKE install this checks that redirecturl.ini is there and which of the
//! two domains it names. It does not look for malware: that is the November check in `scan.rs`.

use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering::Relaxed;

use crate::guide::{Action, Answer, Part, Step, Tone, answer, block_answer, copy, full_scan_parts, hosts_parts, scan_folder_step, step, text};
use crate::i18n::{Lang, msg, tr};
use crate::locate::{Discovery, LAUNCHER_EXES, Progress, TargetKind, find_ci};
use crate::report;
use crate::scan::{Finding, FindingKind, Group, ScanResult, Severity, Verdict};

pub const DOMAINS: [&str; 3] = ["nikkelauncher.com", "www.nikkelauncher.com", "cache.nikkelauncher.com"];
pub const GUIDE_URL: &str = "https://gist.github.com/MotherSphere/0639d6dcbf40e2f522710e5e6c12653f";

/// The file, below the install folder. `Launcher/qblink` holds another file with the same name.
const FILE: [&str; 3] = ["Launcher", "intl_service", "redirecturl.ini"];
/// The file of an updated launcher names this domain, which belongs to NIKKE.
const OFFICIAL: &str = "nikke-global.com";
/// The file of a launcher from before the update names this one.
const OLD: &str = "www.nikkelauncher.com";
/// Far more than the file needs.
const MAX_READ: u64 = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Fine,
    /// A good file, of a launcher that is not updated yet.
    Old,
    Missing,
    Empty,
    /// It has text, but names neither domain.
    Changed,
    Unreadable,
}

/// The file's path in an install, with the letter case on disk, and its state.
fn check_file(install: &Path) -> (PathBuf, State) {
    let path = FILE.iter().fold(install.to_path_buf(), |p, part| find_ci(&p, &[part]).unwrap_or_else(|| p.join(part)));
    let mut bytes = Vec::new();
    let state = match fs::File::open(&path).and_then(|f| f.take(MAX_READ).read_to_end(&mut bytes)) {
        Ok(_) => state_of(&bytes),
        Err(err) if matches!(err.kind(), io::ErrorKind::NotFound | io::ErrorKind::NotADirectory) => State::Missing,
        Err(_) => State::Unreadable,
    };
    (path, state)
}

fn state_of(bytes: &[u8]) -> State {
    // A power cut can leave a file with its full size and only zero bytes in it.
    if bytes.iter().all(|b| *b == 0 || b.is_ascii_whitespace()) {
        return State::Empty;
    }
    let text = String::from_utf8_lossy(bytes).to_ascii_lowercase();
    let has = |domain| text.lines().map(str::trim_start).any(|l| !l.starts_with([';', '#']) && names(l, domain));
    // The file has several addresses. The pages of the launcher come from the `www` one.
    if has("www.nikke-global.com") || (has(OFFICIAL) && !has(OLD)) {
        State::Fine
    } else if has(OLD) {
        State::Old
    } else {
        State::Changed
    }
}

/// Whether `line` names `domain` or a name below it, and not a longer one such as
/// `not-nikke-global.com` or `nikke-global.com.example`.
fn names(line: &str, domain: &str) -> bool {
    line.match_indices(domain).any(|(i, _)| {
        let before = line[..i].chars().next_back();
        let mut after = line[i + domain.len()..].chars();
        let part = |c: char| c.is_alphanumeric() || c == '-';
        let ends = match after.next() {
            Some('.') => !after.next().is_some_and(part),
            next => !next.is_some_and(part),
        };
        !before.is_some_and(part) && ends
    })
}

fn has_launcher(install: &Path) -> bool {
    LAUNCHER_EXES.iter().any(|exe| find_ci(install, &["Launcher", exe]).is_some())
}

/// The findings of each install, and the verdict.
pub fn check(discovery: &Discovery, progress: &Progress) -> (Vec<Group>, Verdict) {
    let installs: Vec<_> = discovery.targets.iter().filter(|t| t.kind == TargetKind::InstallDir).collect();
    progress.checks_total.store(installs.len(), Relaxed);
    let mut groups = Vec::new();
    let mut verdict = Verdict::NotFound;
    for target in installs {
        if progress.cancelled() {
            break;
        }
        progress.show(&target.path);
        let finding = if has_launcher(&target.path) {
            let (path, state) = check_file(&target.path);
            // The worst launcher decides.
            verdict = match (state, verdict) {
                (State::Fine, Verdict::NotFound) => Verdict::FileOk,
                (State::Old, Verdict::NotFound | Verdict::FileOk) => Verdict::LauncherOld,
                (State::Fine | State::Old, worse) => worse,
                _ => Verdict::FileProblem,
            };
            file_finding(&path, state)
        } else {
            Finding::new(FindingKind::Info, Severity::Info, msg("finding.no_launcher.title"), msg("finding.no_launcher.detail")).at(&target.path)
        };
        progress.findings[finding.severity as usize].fetch_add(1, Relaxed);
        progress.checks_done.fetch_add(1, Relaxed);
        groups.push(Group { label: msg(target.kind.key()), path: Some(target.path.clone()), findings: vec![finding] });
    }
    (groups, verdict)
}

fn file_finding(path: &Path, state: State) -> Finding {
    let (severity, title, detail) = match state {
        State::Fine => (Severity::Info, "finding.file_fine.title", "finding.file_fine.detail"),
        State::Old => (Severity::Warning, "finding.file_old.title", "finding.file_old.detail"),
        State::Missing => (Severity::Critical, "finding.file_missing.title", "finding.file_bad.detail"),
        State::Empty => (Severity::Critical, "finding.file_empty.title", "finding.file_bad.detail"),
        State::Changed => (Severity::Critical, "finding.file_changed.title", "finding.file_bad.detail"),
        State::Unreadable => (Severity::Warning, "finding.file_unreadable.title", "finding.file_unreadable.detail"),
    };
    let kind = if state == State::Old { FindingKind::LauncherOld } else { FindingKind::LauncherFile };
    let finding = Finding::new(kind, severity, msg(title), msg(detail)).at(path);
    match state {
        // The closest folder that is there.
        State::Missing => finding.open(path.ancestors().skip(1).find(|p| p.is_dir()).unwrap_or(path)),
        _ => finding,
    }
}

fn files(r: &ScanResult) -> impl Iterator<Item = &Finding> {
    r.groups.iter().flat_map(|g| &g.findings).filter(|f| matches!(f.kind, FindingKind::LauncherFile | FindingKind::LauncherOld))
}

/// The files this program could not read.
fn unreadable(r: &ScanResult) -> impl Iterator<Item = &Finding> {
    files(r).filter(|f| f.kind == FindingKind::LauncherFile && f.severity == Severity::Warning)
}

pub fn answers(r: &ScanResult, lang: Lang) -> Vec<Answer> {
    let t = |key| tr(lang, key);
    let mut lines: Vec<String> = files(r)
        .map(|f| {
            let path = f.path.as_ref().map(|p| p.display().to_string()).unwrap_or_default();
            msg("report.location").arg("label", f.title.clone()).arg("path", path).render(lang)
        })
        .collect();
    // A launcher the scan did not reach can have a bad file, so its "Yes" is not green.
    let gaps = r.groups.iter().flat_map(|g| &g.findings).any(|f| f.kind == FindingKind::Coverage);
    let sure = r.verdict == Verdict::FileOk && !gaps && r.stats.depth_limit.is_none();
    let (reply, tone) = if files(r).any(|f| f.severity == Severity::Critical) {
        ("answer.no", Tone::Bad)
    } else if r.verdict == Verdict::NotFound {
        lines.push(report::summary(r, lang).into());
        ("answer.cannot_tell", Tone::Unsure)
    } else if unreadable(r).next().is_some() {
        ("answer.cannot_tell", Tone::Unsure)
    } else {
        ("answer.yes", if sure { Tone::Good } else { Tone::Unsure })
    };
    if r.verdict == Verdict::FileOk {
        lines.push(t("answer.file.updated").into());
    }
    if gaps {
        lines.push(t("answer.ran.gaps").into());
    }
    if let Some(depth) = r.stats.depth_limit {
        lines.push(msg("answer.ran.quick").arg("depth", depth.to_string()).render(lang));
    }
    lines.push(t("answer.file.not_november").into());
    let mut out = vec![answer(t("answer.file.question"), t(reply), tone, lines)];
    // An updated launcher does not use the old domain, so blocking it no longer matters.
    if matches!(r.verdict, Verdict::FileProblem | Verdict::LauncherOld) {
        out.push(block_answer(r, t("answer.blocked.question"), None, lang));
    }
    out
}

pub fn steps(r: &ScanResult, lang: Lang) -> Vec<Step> {
    let mut out = Vec::new();
    match r.verdict {
        Verdict::NotFound => out.push(scan_folder_step(r, lang)),
        Verdict::FileProblem => out.push(keep_closed_step(lang)),
        Verdict::LauncherOld => out.push(step(tr(lang, "step.update.title"), vec![text(lang, "step.update.text")])),
        _ => {}
    }
    let lines = match &r.hosts {
        Some(h) => report::block_lines(h),
        None => DOMAINS.iter().map(|d| format!("0.0.0.0 {d}")).collect(),
    };
    if !lines.is_empty() && matches!(r.verdict, Verdict::FileProblem | Verdict::LauncherOld) {
        let mut parts = hosts_parts(&lines, lang);
        if r.verdict == Verdict::LauncherOld {
            parts.insert(0, text(lang, "step.block.if_old"));
        }
        parts.push(text(lang, "step.block.tested"));
        out.push(step(tr(lang, "step.block.title_december"), parts));
    }
    if r.verdict == Verdict::FileProblem {
        let unreadable: Vec<&Finding> = unreadable(r).collect();
        if !unreadable.is_empty() {
            let mut parts = vec![text(lang, "step.by_hand.text")];
            for path in unreadable.iter().filter_map(|f| f.path.as_ref()) {
                let shown = path.display().to_string();
                parts.push(Part::Code(shown.clone()));
                parts.push(Part::Actions(vec![Action::Reveal(path.clone()), copy(lang, "ui.button.copy_path", shown)]));
            }
            out.push(step(tr(lang, "step.by_hand.title"), parts));
        }
        if files(r).any(|f| f.severity == Severity::Critical) {
            out.push(step(tr(lang, "step.reinstall.title"), vec![text(lang, "step.reinstall.text")]));
            out.push(step(tr(lang, "step.check_again.title"), vec![text(lang, "step.check_again.text")]));
        }
    }
    if matches!(r.verdict, Verdict::FileOk | Verdict::LauncherOld) && r.stats.depth_limit.is_some() {
        out.push(step(tr(lang, "step.full_scan.title"), full_scan_parts(r, lang)));
    }
    if r.verdict == Verdict::LauncherOld {
        out.push(step(tr(lang, "step.blank.title"), vec![text(lang, "step.blank.text")]));
    }
    out
}

fn keep_closed_step(lang: Lang) -> Step {
    let mut parts = vec![text(lang, "step.keep_closed.text")];
    if cfg!(windows) {
        parts.push(text(lang, "step.close.task_manager"));
        parts.push(Part::Actions(vec![Action::TaskManager]));
    } else {
        let cmd = r"pkill -f 'nikke_launcher(_google)?\.exe|tbs_browser\.exe'";
        parts.push(text(lang, "step.close.pkill"));
        parts.push(Part::Code(cmd.into()));
        parts.push(Part::Actions(vec![copy(lang, "common.copy_command", cmd)]));
    }
    step(tr(lang, "step.keep_closed.title"), parts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::tests::Fixture;
    use crate::scan::{HostsStatus, Incident};

    /// Made-up content: only the names matter.
    const GOOD: &[u8] = b"first line\r\nname = www.nikke-global.com\r\n";
    const BEFORE_UPDATE: &[u8] = b"first line\r\nname = www.nikkelauncher.com\r\n";

    fn hosts(r: &mut ScanResult, blocked: Option<bool>) {
        let domains = DOMAINS.map(|d| (d, blocked)).to_vec();
        r.hosts = Some(HostsStatus { path: "/etc/hosts".into(), note: None, domains });
    }

    fn titles(r: &ScanResult) -> Vec<String> {
        steps(r, Lang::En).into_iter().map(|s| s.title).collect()
    }

    #[test]
    fn december_file_states() {
        let cases: [(&[u8], State); 18] = [
            (GOOD, State::Fine),
            (b"NAME = \"://NIKKE-GLOBAL.COM\"", State::Fine),
            (b"name = https://ui.nikke-global.com/login", State::Fine),
            // Both domains: the launcher is updated.
            (b"a = www.nikke-global.com\nb = www.nikkelauncher.com", State::Fine),
            (b"a = www.nikke-global.com\nb = cache.nikkelauncher.com", State::Fine),
            (b"a = www.nikkelauncher.com\nb = cache.nikke-global.com", State::Old),
            (BEFORE_UPDATE, State::Old),
            (b"NAME = WWW.NIKKELAUNCHER.COM", State::Old),
            (b"; name = www.nikke-global.com\nname = www.nikkelauncher.com", State::Old),
            (b"", State::Empty),
            (b" \r\n\r\n", State::Empty),
            (&[0; 64], State::Empty),
            (b"first line\r\nsecond line\r\n", State::Changed),
            (b"; name = www.nikkelauncher.com", State::Changed),
            (b"name = cache.nikkelauncher.com", State::Changed),
            // Names that only look like the official one.
            (b"name = not-nikke-global.com", State::Changed),
            (b"name = nikke-global.com.example.net", State::Changed),
            (b"name = nikke-global.community", State::Changed),
        ];
        for (bytes, state) in cases {
            assert_eq!(state_of(bytes), state, "{}", String::from_utf8_lossy(bytes));
        }
    }

    #[test]
    fn december_updated_launcher() {
        let fx = Fixture::new("december-updated");
        fx.file("NIKKE/Launcher/nikke_launcher.exe", b"MZ");
        // The letter case on disk does not matter.
        fx.file("NIKKE/Launcher/Intl_Service/RedirectUrl.ini", GOOD);
        let mut r = fx.scan_for(Incident::December);
        assert_eq!((r.verdict, r.verdict.exit_code()), (Verdict::FileOk, 0));
        // The old domain no longer matters, blocked or not.
        hosts(&mut r, Some(false));
        assert!(titles(&r).is_empty());
        let a = answers(&r, Lang::En);
        assert_eq!((a.len(), a[0].reply, a[0].tone), (1, "Yes", Tone::Good));
        assert!(report::render(&r, Lang::En).contains("Nothing to do."));
        // After a quick scan the "Yes" is not green, and the full scan is a step.
        r.stats.depth_limit = Some(5);
        assert_eq!(answers(&r, Lang::En)[0].tone, Tone::Unsure);
        assert_eq!(titles(&r), ["Run the full scan"]);
    }

    #[test]
    fn december_launcher_before_the_update() {
        let fx = Fixture::new("december-old");
        fx.file("a/NIKKE/Launcher/nikke_launcher.exe", b"MZ");
        fx.file("a/NIKKE/Launcher/intl_service/redirecturl.ini", GOOD);
        fx.file("b/NIKKE/Launcher/nikke_launcher.exe", b"MZ");
        fx.file("b/NIKKE/Launcher/intl_service/redirecturl.ini", BEFORE_UPDATE);
        let mut r = fx.scan_for(Incident::December);
        assert_eq!((r.verdict, r.verdict.exit_code()), (Verdict::LauncherOld, 1));
        hosts(&mut r, Some(false));
        assert_eq!(titles(&r), ["Update the launcher", "Block nikkelauncher[.]com", "If the launcher opens on a blank window"]);
        let a = answers(&r, Lang::En);
        assert_eq!([a[0].reply, a[1].reply], ["Yes", "No"]);
        assert_eq!(a[0].tone, Tone::Unsure);
        hosts(&mut r, Some(true));
        assert_eq!(titles(&r), ["Update the launcher", "If the launcher opens on a blank window"]);
    }

    #[test]
    fn december_missing_file_in_one_of_two_installs() {
        let fx = Fixture::new("december-missing");
        fx.file("a/NIKKE/Launcher/nikke_launcher.exe", b"MZ");
        fx.file("a/NIKKE/Launcher/intl_service/redirecturl.ini", GOOD);
        fx.file("b/NIKKE_GOOGLE/Launcher/nikke_launcher_google.exe", b"MZ");
        // The file of the same name in qblink does not count.
        fx.file("b/NIKKE_GOOGLE/Launcher/qblink/redirecturl.ini", GOOD);
        let mut r = fx.scan_for(Incident::December);
        assert_eq!((r.verdict, r.verdict.exit_code()), (Verdict::FileProblem, 2));
        hosts(&mut r, Some(false));
        assert_eq!(
            titles(&r),
            ["Keep the launcher closed", "Block nikkelauncher[.]com", "Reinstall the launcher", "Scan again before you open the launcher"]
        );
        let bad = files(&r).find(|f| f.severity == Severity::Critical).unwrap();
        assert_eq!(bad.title.en(), "redirecturl.ini is missing");
        assert_eq!(bad.path.as_deref(), Some(fx.0.join("b/NIKKE_GOOGLE/Launcher/intl_service/redirecturl.ini").as_path()));
        assert_eq!(bad.open_path.as_deref(), Some(fx.0.join("b/NIKKE_GOOGLE/Launcher").as_path()));
        assert_eq!(answers(&r, Lang::En)[0].reply, "No");
    }

    #[cfg(unix)]
    #[test]
    fn december_unreadable_file() {
        let fx = Fixture::new("december-unreadable");
        fx.file("NIKKE/Launcher/nikke_launcher.exe", b"MZ");
        // Reading a folder as a file fails for every user, root included.
        fx.dir("NIKKE/Launcher/intl_service/redirecturl.ini");
        let mut r = fx.scan_for(Incident::December);
        assert_eq!(r.verdict, Verdict::FileProblem);
        hosts(&mut r, Some(true));
        assert_eq!(titles(&r), ["Keep the launcher closed", "Check the file by hand"]);
        assert_eq!(answers(&r, Lang::En)[0].reply, "Cannot tell");
    }

    #[test]
    fn december_needs_a_launcher() {
        // An install whose launcher program is gone keeps its logs.
        let fx = Fixture::new("december-none");
        fx.file("NIKKE/Launcher/intl_service/debug.log", b"k2f_chan registered");
        let r = fx.scan_for(Incident::December);
        assert_eq!((r.verdict, r.verdict.exit_code()), (Verdict::NotFound, 3));
        assert!(r.groups[0].findings[0].title.en().starts_with("No launcher program"));
        assert!(titles(&r)[0].starts_with("Scan the folder"));
        // The November check of the same folder still finds the agent.
        assert_eq!(fx.scan_for(Incident::November).verdict, Verdict::Infected);
    }

    #[test]
    fn december_report_in_every_language() {
        let fx = Fixture::new("december-report");
        fx.file("NIKKE/Launcher/nikke_launcher.exe", b"MZ");
        for contents in [b"", BEFORE_UPDATE, GOOD] {
            fx.file("NIKKE/Launcher/intl_service/redirecturl.ini", contents);
            let mut r = fx.scan_for(Incident::December);
            hosts(&mut r, Some(false));
            r.stats.depth_limit = Some(5);
            for lang in Lang::ALL {
                let text = report::render(&r, lang);
                assert!(text.contains(GUIDE_URL), "{text}");
                // The lines to block the old domain, except for an updated launcher.
                assert_eq!(text.contains("0.0.0.0 cache.nikkelauncher.com"), contents != GOOD, "{text}");
                // Nothing of the November check, and every {name} has its value.
                for other in ["insightjs", "89.127.233.127", "k2f", report::GIST_URL] {
                    assert!(!text.contains(other), "{other} in:\n{text}");
                }
                let unfilled = text.split('{').skip(1).filter_map(|s| s.split_once('}')).find(|(n, _)| n.bytes().all(|b| b.is_ascii_lowercase()));
                assert!(unfilled.is_none(), "{unfilled:?} in:\n{text}");
            }
        }
    }
}
