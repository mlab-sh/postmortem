//! `postmortem scan` — static analysis of dependency code.

use crate::cmd::common::{self, detect_and_parse};
use crate::{analyze, baseline, cli, config, detect, enrich, gochi, model, report, ui};

use anyhow::Result;

use std::path::{Path, PathBuf};

/// `postmortem scan <paths>...` — scan each path in sequence. Exit code: 2 if no
/// supported ecosystem was found at any path, 1 if any scan tripped the severity
/// gate, else 0.
pub(crate) fn run_scan(args: cli::ScanArgs) -> Result<()> {
    if args.paths.len() > 1
        && (args.webhook.is_some() || !matches!(args.format(), cli::Format::Terminal))
    {
        anyhow::bail!(
            "machine formats (--json/--html/--sarif/--webhook) support a single path; got {}",
            args.paths.len()
        );
    }

    if args.baseline.is_some() && args.paths.len() > 1 {
        anyhow::bail!("--baseline supports a single path; got {}", args.paths.len());
    }
    let ui = ui::Ui::new(!args.no_progress);
    let mut any_detected = false;
    let mut gate_tripped = false;
    let mut unresolved = false;

    // An image is a single target and conflicts with paths, so it is handled
    // before the loop rather than inside it.
    if let Some(reference) = &args.image {
        let scan = match common::open_image(reference, args.layers, &ui, &cli::OmitSet::scopes(&args.omit)) {
            Ok(s) => s,
            // Matches the exit code `scan` already uses for "nothing could be
            // scanned", so CI cannot read an unreadable image as a clean run.
            Err(e) => {
                eprintln!("error: {e:#}");
                std::process::exit(2);
            }
        };
        // The code being analyzed is inside the image; the policy that governs
        // the analysis comes from the working directory. A `postmortem.conf`
        // shipped in someone else's image must not be able to suppress findings
        // about that image.
        let content_root = scan.image.root().to_path_buf();
        let config_root = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        let tripped = scan_parsed(
            &scan.detected,
            scan.deps.clone(),
            scan.diags.clone(),
            scan.findings.clone(),
            &content_root,
            &config_root,
            &format!("image {reference}"),
            &args,
            &ui,
        )?;
        std::process::exit(if tripped { 1 } else { 0 });
    }

    for path in &args.paths {
        let root = match path.canonicalize() {
            Ok(r) => r,
            Err(e) => {
                ui.note(format!("cannot resolve path {}: {e}", path.display()));
                // As in `tree`: a mistyped path next to a good one must not pass.
                unresolved = true;
                continue;
            }
        };
        match scan_path(&root, &args, &ui)? {
            Some(tripped) => {
                any_detected = true;
                gate_tripped |= tripped;
            }
            None => ui.note(format!(
                "no supported ecosystem detected at {}",
                root.display()
            )),
        }
    }

    if !any_detected || unresolved {
        std::process::exit(2);
    }
    std::process::exit(if gate_tripped { 1 } else { 0 });
}

/// Scan a single already-canonicalized project root. Returns `None` when no
/// supported ecosystem is present, otherwise `Some(gate_tripped)` where
/// `gate_tripped` is true if any finding meets or exceeds `--severity`.
fn scan_path(target: &Path, args: &cli::ScanArgs, ui: &ui::Ui) -> Result<Option<bool>> {
    let Some((detected, deps, diagnostics)) =
        detect_and_parse(target, ui, &cli::OmitSet::scopes(&args.omit))?
    else {
        return Ok(None);
    };
    // A pinned manifest/lockfile target belongs to its parent project: that
    // directory is what `postmortem.conf` autoload and test-path filtering use.
    let owned_root;
    let root = if target.is_file() {
        owned_root = target.parent().unwrap_or(target).to_path_buf();
        owned_root.as_path()
    } else {
        target
    };
    scan_parsed(
        &detected,
        deps,
        diagnostics,
        Vec::new(),
        root,
        root,
        &root.display().to_string(),
        args,
        ui,
    )
    .map(Some)
}

/// Analyze and report an already-parsed target.
///
/// `content_root` is where the code lives — a project directory, or an extracted
/// image. `config_root` is where `postmortem.conf` is looked up. They coincide
/// for a directory scan and differ for an image, whose own files must never
/// supply the policy applied to it. `label` is what the report calls the target.
#[allow(clippy::too_many_arguments)]
fn scan_parsed(
    detected: &[detect::Detected],
    deps: Vec<model::Dependency>,
    mut diagnostics: Vec<model::Diagnostic>,
    // `extra` is what the caller already has: for an image, the findings from
    // what it declares about itself. They go through the same suppression and
    // severity gate as everything else.
    extra: Vec<model::Finding>,
    content_root: &Path,
    config_root: &Path,
    label: &str,
    args: &cli::ScanArgs,
    ui: &ui::Ui,
) -> Result<bool> {
    // Before the scan: a baseline that cannot be read must not cost one.
    let baseline = args.baseline.as_deref().map(baseline::Baseline::load).transpose()?;
    // Resolve the config: explicit --config wins; otherwise auto-load <root>/postmortem.conf
    // unless --no-config is set.
    let cfg_path = if args.no_config {
        None
    } else if let Some(p) = &args.config {
        Some(p.clone())
    } else {
        let candidate = config_root.join(config::DEFAULT_FILENAME);
        candidate.is_file().then_some(candidate)
    };
    let config = match cfg_path {
        Some(p) => match config::Config::load(&p) {
            Ok(c) => {
                ui.note(format!("loaded config from {}", p.display()));
                c
            }
            Err(e) => {
                ui.note(format!(
                    "warn: failed to load config {}: {e:#}",
                    p.display()
                ));
                config::Config::default()
            }
        },
        None => config::Config::default(),
    };
    let config = config.merge_cli(&args.skip_category, args.min_severity);
    let mut raw_findings = if args.skip_analyze {
        Vec::new()
    } else {
        diagnostics.extend(analyze::code_not_scanned(detected, &deps));
        let f = analyze::run_all(detected, &deps, ui);
        analyze::drop_test_iocs(f, args.allow_test_files, content_root)
    };
    raw_findings.extend(extra);
    let applied = config.apply(raw_findings, chrono::Local::now().date_naive());
    let mut findings = applied.findings;
    if applied.suppressed > 0 {
        ui.note(format!(
            "config suppressed {} finding(s)",
            applied.suppressed
        ));
    }
    // Lapsed rules go to stderr unconditionally — the progress UI is suppressed
    // off-TTY, and an exception nobody renewed must be visible in CI too.
    for e in &applied.expired {
        eprintln!("warn: ignore rule no longer applies — {e}");
    }
    let known = baseline.map_or(0, |b| b.retain_new(&mut findings, label));
    if known > 0 {
        // In the report itself, so that a filtered one never passes for whole.
        diagnostics.push(model::Diagnostic {
            ecosystem: "*".into(),
            kind: model::DIAG_INFO.into(),
            message: format!("{known} finding(s) already in the baseline are not shown"),
        });
    }
    if args.enrich {
        let enrich_phase = ui.phase("enriching findings");
        enrich::annotate(&mut findings);
        let n = findings.iter().filter(|f| f.enrich_url.is_some()).count();
        enrich_phase.done(format!("enriched {n} finding(s)"));
    }

    let report = model::Report {
        // 3: every dependency carries a `scope` (prod / dev / optional).
        schema_version: 3,
        root: label.to_string(),
        ecosystems: detected.iter().map(|e| e.name().to_string()).collect(),
        diagnostics,
        dependencies: deps,
        findings,
    };
    match args.format() {
        // The webhook replaces the terminal report, as in every other command.
        cli::Format::Terminal if args.webhook.is_some() => {}
        cli::Format::Terminal => {
            report::terminal::render(&report, !args.no_deps, args.details);
            let (mood, msg) = scan_verdict(&report, args.skip_analyze, known);
            gochi::say(mood, msg);
        }
        cli::Format::Json => {
            let out = report::json::render(&report)?;
            cli::OutputTarget::resolve(args.output.as_deref(), "json").write(&out)?;
        }
        cli::Format::Html => {
            let out = report::html::render(&report);
            cli::OutputTarget::resolve(args.output.as_deref(), "html").write(&out)?;
        }
        cli::Format::Sarif => {
            let out = report::sarif::render(&report)?;
            cli::OutputTarget::resolve(args.output.as_deref(), "sarif").write(&out)?;
        }
    }

    if args.webhook.is_some() {
        crate::webhook::deliver_opt(args.webhook.as_deref(), &report::json::render(&report)?)?;
    }

    let gate_tripped = report.findings.iter().any(|f| f.severity >= args.severity);
    Ok(gate_tripped)
}

/// gochi's closing verdict for a static scan: a mood + a severity breakdown, or
/// an all-clear. Bad on any critical/high, alert on softer findings.
fn scan_verdict(report: &model::Report, skipped: bool, known: usize) -> (gochi::Mood, String) {
    use model::Severity::*;
    let (mut crit, mut high, mut med, mut low) = (0, 0, 0, 0);
    for f in &report.findings {
        match f.severity {
            Critical => crit += 1,
            High => high += 1,
            Medium => med += 1,
            Low => low += 1,
            Info => {}
        }
    }
    let total = crit + high + med + low;
    if total == 0 {
        if skipped {
            return (
                gochi::Mood::Alert,
                "inventory only — no code was scanned (--skip-analyze)".into(),
            );
        }
        let unread = |d: &model::Diagnostic| d.kind == model::DIAG_CODE_NOT_SCANNED;
        if report.diagnostics.iter().any(unread) {
            return (
                gochi::Mood::Alert,
                "no malicious patterns found, but some dependency code was not scanned".into(),
            );
        }
        if known > 0 {
            return (
                gochi::Mood::Happy,
                format!("nothing new — {known} finding(s) already in the baseline"),
            );
        }
        return (
            gochi::Mood::Happy,
            "clean — no malicious patterns found".into(),
        );
    }
    let mood = if crit + high > 0 {
        gochi::Mood::Bad
    } else {
        gochi::Mood::Alert
    };
    (
        mood,
        format!("{total} finding(s): {crit} critical · {high} high · {med} medium · {low} low"),
    )
}
