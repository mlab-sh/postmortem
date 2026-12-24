//! `scan --baseline`: hide the findings a prior `scan --json` already holds.
//!
//! A finding is recognised by its package, severity, category, detail, evidence
//! and file, but not by its line, nor by the package's version or where it is
//! installed: an unrelated edit, an upgrade or another machine must not bring
//! the whole list back. Anything else that differs makes the finding new.

use std::collections::HashSet;
use std::path::Path;

use anyhow::{Context, Result};

use crate::model::{Finding, Report};
use crate::report::sarif::split_location;

type Key = (String, usize, &'static str, String, Option<String>, String);

pub struct Baseline(HashSet<Key>);

impl Baseline {
    /// Load a baseline from a `scan --json` file.
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading baseline {}", path.display()))?;
        let r: Report = serde_json::from_str(&text).with_context(|| {
            format!("parsing baseline {} (expected `scan --json` output)", path.display())
        })?;
        Ok(Baseline(r.findings.iter().map(|f| key(f, &r.root)).collect()))
    }

    /// Drop from `findings`, scanned at `root`, those the baseline holds.
    /// Returns how many.
    pub fn retain_new(&self, findings: &mut Vec<Finding>, root: &str) -> usize {
        let before = findings.len();
        findings.retain(|f| !self.0.contains(&key(f, root)));
        before - findings.len()
    }
}

fn key(f: &Finding, root: &str) -> Key {
    let file = split_location(f.location.as_deref(), root).0.unwrap_or_default();
    (
        f.dependency.clone(),
        f.severity as usize,
        f.category.as_str(),
        f.detail.clone(),
        f.evidence.clone(),
        in_package(&file.replace('\\', "/"), &f.dependency),
    )
}

/// The part of `file` below its package's own directory: `src/lib.rs` for
/// `~/.cargo/registry/src/index-1/ring-0.17.14/src/lib.rs`. The path unchanged
/// when no directory is named after the package (a Go module with upper case in
/// its last segment, a git checkout): such a finding only matches on a machine
/// with the same layout.
fn in_package(file: &str, dependency: &str) -> String {
    let name = dependency.rsplit('/').next().unwrap_or(dependency);
    let is_dir = |part: &str| {
        part.strip_prefix(name).is_some_and(|rest| {
            rest.is_empty()
                || rest
                    .strip_prefix(['-', '@'])
                    .is_some_and(|v| v.trim_start_matches('v').starts_with(|c: char| c.is_ascii_digit()))
        })
    };
    let mut rest = file;
    while let Some((part, below)) = rest.split_once('/') {
        if is_dir(part) {
            return below.to_string();
        }
        rest = below;
    }
    file.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Category, Severity};

    fn finding(dep: &str, detail: &str, loc: &str) -> Finding {
        Finding {
            dependency: dep.into(),
            severity: Severity::Medium,
            category: Category::SensitiveApi,
            detail: detail.into(),
            location: Some(loc.into()),
            evidence: None,
            enrich_url: None,
        }
    }

    #[test]
    fn only_what_changed_is_new() {
        let old = [
            finding("<project>", "uses exec", "/ci/app/src/a.js:10"),
            finding("ring", "uses exec", "/ci/.cargo/registry/src/i-1/ring-0.17.8/src/a.rs:3"),
        ];
        let base = Baseline(old.iter().map(|f| key(f, "/ci/app")).collect());
        let mut now = vec![
            // Another checkout, another line, another version: known.
            finding("<project>", "uses exec", "/me/app/src/a.js:99"),
            finding("ring", "uses exec", "/me/.cargo/registry/src/i-1/ring-0.17.14/src/a.rs:4"),
            // Another API, file or package: new.
            finding("<project>", "uses exec, eval", "/me/app/src/a.js:10"),
            finding("ring", "uses exec", "/me/.cargo/registry/src/i-1/ring-0.17.14/build.rs:3"),
            finding("rin", "uses exec", "/me/.cargo/registry/src/i-1/rin-0.17.14/src/a.rs:3"),
        ];
        assert_eq!(base.retain_new(&mut now, "/me/app"), 2);
        assert_eq!(now.len(), 3);
        // A severity that rises is new too.
        let mut worse = vec![finding("<project>", "uses exec", "/me/app/src/a.js:10")];
        worse[0].severity = Severity::High;
        assert_eq!(base.retain_new(&mut worse, "/me/app"), 0);
    }

    #[test]
    fn a_file_is_named_from_its_package() {
        let at = |f, d| in_package(f, d);
        assert_eq!(at("/h/go/pkg/mod/github.com/x/yaml@v3.0.1/a/b.go", "github.com/x/yaml"), "a/b.go");
        assert_eq!(at("node_modules/@s/pkg/i.js", "@s/pkg"), "i.js");
        assert_eq!(at("/c/ring-core/src/a.rs", "ring"), "/c/ring-core/src/a.rs");
        assert_eq!(at("src/a.js", "<project>"), "src/a.js");
    }
}
