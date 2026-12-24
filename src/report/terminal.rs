use comfy_table::{Cell, Table, presets::UTF8_FULL};
use crate::color::Paint;

use std::collections::HashMap;

use crate::model::{Finding, Report, Severity};

pub fn render(report: &Report, show_deps: bool, details: bool) {
    println!(
        "{} {}",
        "postmortem".bold(),
        format!("scan of {}", report.root).dimmed()
    );
    println!("ecosystems: {}", report.ecosystems.join(", ").cyan());

    let direct = report.dependencies.iter().filter(|d| d.direct).count();
    println!(
        "dependencies: {} total, {} direct, {} transitive",
        report.dependencies.len().to_string().bold(),
        direct.to_string().green(),
        (report.dependencies.len() - direct).to_string().yellow()
    );

    if !report.diagnostics.is_empty() {
        crate::tree::render_diagnostics(&report.diagnostics);
    }

    print_findings_summary(report);

    if show_deps && !report.dependencies.is_empty() {
        let mut table = Table::new();
        table.load_preset(UTF8_FULL);
        table.set_header(vec!["name", "version", "kind", "parents"]);
        let mut deps: Vec<_> = report.dependencies.iter().collect();
        deps.sort_by(|a, b| {
            b.direct
                .cmp(&a.direct)
                .then_with(|| a.name.cmp(&b.name))
                .then_with(|| a.version.cmp(&b.version))
        });
        for d in deps.iter().take(200) {
            let kind = if d.direct { "direct" } else { "transitive" };
            let parents = if d.parents.is_empty() {
                "-".to_string()
            } else {
                let mut p: Vec<String> =
                    d.parents.iter().map(|(n, v)| format!("{n}@{v}")).collect();
                p.sort();
                if p.len() > 3 {
                    let extra = p.len() - 3;
                    let mut s = p[..3].join(", ");
                    s.push_str(&format!(" (+{extra})"));
                    s
                } else {
                    p.join(", ")
                }
            };
            table.add_row(vec![
                Cell::new(&d.name),
                Cell::new(&d.version),
                Cell::new(kind),
                Cell::new(parents),
            ]);
        }
        println!("{table}");
        if report.dependencies.len() > 200 {
            println!(
                "{}",
                format!(
                    "... {} more dependencies omitted",
                    report.dependencies.len() - 200
                )
                .dimmed()
            );
        }
    }

    if !report.findings.is_empty() {
        let has_enrich = report.findings.iter().any(|f| f.enrich_url.is_some());
        let mut table = Table::new();
        table.load_preset(UTF8_FULL);
        let mut header = vec!["severity", "dependency", "category", "detail", "location"];
        if has_enrich {
            header.push("enrich");
        }
        table.set_header(header);
        let mut findings: Vec<_> = report.findings.iter().collect();
        findings.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then_with(|| a.dependency.cmp(&b.dependency))
        });
        let rows = if details {
            findings.into_iter().map(|f| vec![f]).collect()
        } else {
            by_package(findings)
        };
        let grouped = rows.iter().any(|r| r.len() > 1);
        for r in &rows {
            let f = r[0];
            let detail = match r.len() {
                1 => f.detail.clone(),
                n => format!("{} (+{} more)", f.detail, n - 1),
            };
            let mut row = vec![
                Cell::new(sev_label(f.severity)),
                Cell::new(&f.dependency),
                Cell::new(categories(r)),
                Cell::new(detail),
                Cell::new(f.location.as_deref().unwrap_or("")),
            ];
            if has_enrich {
                row.push(Cell::new(f.enrich_url.as_deref().unwrap_or("")));
            }
            table.add_row(row);
        }
        println!("{table}");
        if grouped {
            println!(
                "{}",
                "findings below high are grouped by package — --details lists each one".dimmed()
            );
        }
    }
}

/// Critical and high findings one by one, then one group per package for the
/// rest: a big tree raises thousands of those, and they buried the few that
/// matter. `findings` come worst first, and so does each group.
fn by_package(findings: Vec<&Finding>) -> Vec<Vec<&Finding>> {
    let mut rows: Vec<Vec<&Finding>> = Vec::new();
    let mut group: HashMap<&str, usize> = HashMap::new();
    for f in findings {
        if f.severity >= Severity::High {
            rows.push(vec![f]);
        } else if let Some(&i) = group.get(f.dependency.as_str()) {
            rows[i].push(f);
        } else {
            group.insert(&f.dependency, rows.len());
            rows.push(vec![f]);
        }
    }
    rows
}

/// `ioc` for one finding, `ioc ×12, sensitive_api ×3` for a group.
fn categories(row: &[&Finding]) -> String {
    let mut counts: Vec<(&str, usize)> = Vec::new();
    for f in row {
        let c = f.category.as_str();
        match counts.iter_mut().find(|(n, _)| *n == c) {
            Some((_, n)) => *n += 1,
            None => counts.push((c, 1)),
        }
    }
    let one = |(c, n): &(&str, usize)| if *n == 1 { c.to_string() } else { format!("{c} ×{n}") };
    counts.iter().map(one).collect::<Vec<_>>().join(", ")
}

fn print_findings_summary(report: &Report) {
    if report.findings.is_empty() {
        println!("findings: {}", "none".green());
        return;
    }
    let mut counts = [0usize; 5];
    for f in &report.findings {
        counts[f.severity as usize] += 1;
    }
    println!(
        "findings: {} critical, {} high, {} medium, {} low, {} info",
        counts[Severity::Critical as usize].to_string().red().bold(),
        counts[Severity::High as usize].to_string().red(),
        counts[Severity::Medium as usize].to_string().yellow(),
        counts[Severity::Low as usize].to_string().blue(),
        counts[Severity::Info as usize].to_string().dimmed()
    );
}

fn sev_label(s: Severity) -> String {
    match s {
        Severity::Critical => "CRITICAL".red().bold().to_string(),
        Severity::High => "HIGH".red().to_string(),
        Severity::Medium => "MEDIUM".yellow().to_string(),
        Severity::Low => "LOW".blue().to_string(),
        Severity::Info => "INFO".dimmed().to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Category;

    #[test]
    fn only_findings_below_high_are_grouped() {
        let f = |dep: &str, severity, category| Finding {
            dependency: dep.into(),
            severity,
            category,
            detail: String::new(),
            location: None,
            evidence: None,
            enrich_url: None,
        };
        let all = [
            f("a", Severity::High, Category::Ioc),
            f("a", Severity::High, Category::Ioc),
            f("a", Severity::Medium, Category::Ioc),
            f("b", Severity::Medium, Category::Ioc),
            f("a", Severity::Low, Category::SensitiveApi),
            f("a", Severity::Low, Category::SensitiveApi),
        ];
        let rows = by_package(all.iter().collect());
        let sizes: Vec<_> = rows.iter().map(|r| (r[0].dependency.as_str(), r.len())).collect();
        assert_eq!(sizes, [("a", 1), ("a", 1), ("a", 3), ("b", 1)]);
        assert_eq!(categories(&rows[2]), "ioc, sensitive_api ×2");
    }
}
