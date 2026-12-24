//! postmortem — supply-chain auditing for a project's dependencies, and for
//! the machine's own packages.
//!
//! This file is dispatch and nothing else. Every command lives in its own
//! module under `cmd`, over a shared core: `detect` + `parsers` build the
//! graph, `analyze` reads the code, `resolve` is the only networked part, and
//! `report` renders. Work that more than one command needs sits in
//! `cmd::common` and `cmd::gate_policy`.

mod analyze;
mod archsec;
mod audit;
mod baseline;
mod blast;
mod cache;
mod ci;
mod cli;
mod cmd;
mod color;
mod config;
mod cpe;
mod detect;
mod diff;
mod enrich;
mod fix;
mod gate;
mod gochi;
mod harden;
mod hook;
mod image;
mod human;
mod inspect;
mod license;
mod ghost;
mod hunt;
mod lifecycle;
mod model;
mod osv;
mod parsers;
mod pr;
mod report;
mod resolve;
mod sbom;
mod scope;
mod scripts;
mod semver;
mod settings;
mod system;
mod timeline;
mod tree;
mod typosquat;
mod ui;
mod vuln;
mod watch;
mod encoding;
mod webhook;
mod why;
mod yaml;

use anyhow::Result;
use clap::Parser;

/// 0 = ran, nothing to report; 1 = a check failed (each command exits with it
/// itself); 2 = the run could not do what was asked. Returning the `Result`
/// from `main` would exit 1 on any error, and CI could not tell a mistyped path
/// from a real risk.
fn main() -> std::process::ExitCode {
    quiet_broken_pipe();
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Error: {e:?}");
            std::process::ExitCode::from(2)
        }
    }
}

fn run() -> Result<()> {
    let cli = cli::Cli::parse();
    settings::set_cli_overrides(settings::NetworkOverrides {
        proxy: cli.proxy,
        no_proxy: cli.no_proxy,
        ca_cert: cli.ca_cert,
    })?;
    match cli.command {
        cli::Command::Scan(args) => cmd::scan::run_scan(args),
        cli::Command::Tree(args) => cmd::tree::run_tree(args),
        cli::Command::Diff(args) => cmd::diff::run_diff(args),
        cli::Command::Sbom(args) => cmd::sbom::run_sbom(args),
        cli::Command::Why(args) => cmd::why::run_why(args),
        cli::Command::Audit(args) => cmd::audit::run_audit(args),
        cli::Command::Licenses(args) => cmd::licenses::run_licenses(args),
        cli::Command::Fix(args) => cmd::fix::run_fix(args),
        cli::Command::Scripts(args) => cmd::scripts::run_scripts(args),
        cli::Command::Ghost(args) => cmd::ghost::run_ghost(args),
        cli::Command::Hunt(args) => cmd::hunt::run_hunt(args),
        cli::Command::Hook(args) => cmd::hook::run_hook(args),
        cli::Command::Watch(args) => cmd::watch::run_watch(args),
        cli::Command::Timeline(args) => cmd::timeline::run_timeline(args),
        cli::Command::Allowlist(args) => cmd::allowlist::run_allowlist(args),
        cli::Command::Ci(a) => cmd::ci::run_ci(a),
        cli::Command::Cache(args) => cmd::cache::run_cache(args),
        cli::Command::System(args) => cmd::system::run_system(args),
        cli::Command::Harden(args) => cmd::harden::run_harden(args),
        cli::Command::Help => {
            cmd::overview::print_overview();
            Ok(())
        }
    }
}

/// `postmortem tree --json | head`: once `head` exits, the next print hits a
/// closed pipe and std's `print!` panics, dumping a backtrace hint on the
/// terminal. End quietly instead, with the status a shell gives a process
/// killed by SIGPIPE. Only a broken stdout pipe: any other write failure (a
/// full disk under `> file`) still panics with its message.
fn quiet_broken_pipe() {
    let default = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let msg = info.payload().downcast_ref::<String>().map_or("", String::as_str);
        // os error 32 = EPIPE on Unix; 232 = ERROR_NO_DATA and
        // 109 = ERROR_BROKEN_PIPE on Windows (std maps all three to BrokenPipe).
        if msg.starts_with("failed printing to stdout")
            && ["(os error 32)", "(os error 232)", "(os error 109)"].iter().any(|c| msg.ends_with(c))
        {
            std::process::exit(141);
        }
        default(info);
    }));
}
