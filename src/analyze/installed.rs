//! Where each dependency's own code sits on disk, for the ecosystems that do
//! not keep it in `node_modules/` or `site-packages/`.
//!
//! Rust, Go and Ruby install into a machine-wide cache shared by every project
//! (`~/.cargo/registry/src`, the Go module cache, a gem directory), so the
//! project walk never reaches them. Scanning those caches whole would read the
//! dependencies of every project on the machine, and every version of each, so
//! the lookup goes the other way: each `(name, version)` of the lockfile is
//! turned into the one directory that holds exactly that release, and nothing
//! else is read.
//!
//! PHP (`vendor/`), Go (`vendor/`) and Perl (Carton's `local/`) install inside
//! the project, where the walk already reads them; they are listed here so the
//! findings in them are attributed to the package instead of to `<project>`.
//!
//! Nothing here runs a tool (`go env`, `gem env`, `bundle config`): the
//! locations come from the same environment variables and defaults those tools
//! read, so a scan stays a pure read of the disk.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use crate::detect::Detected;
use crate::model::{Dependency, Ecosystem};

use super::Lang;

/// One dependency's installed code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DepDir {
    pub name: String,
    pub version: String,
    pub ecosystem: Ecosystem,
    /// A directory, or for Perl a single module file.
    pub path: PathBuf,
    pub lang: Lang,
}

impl DepDir {
    /// `name@version`, the label install-hook findings carry.
    pub fn label(&self) -> String {
        format!("{}@{}", self.name, self.version)
    }

    /// Is `file` part of this dependency? Component-wise, so `vendor/a/b`
    /// does not claim `vendor/a/bc/x.php`.
    pub fn contains(&self, file: &Path) -> bool {
        file.starts_with(&self.path)
    }
}

/// The environment the lookup reads. A struct rather than `std::env` calls so
/// the tests can point it at a temporary directory: no test may mutate the
/// process environment while others run.
#[derive(Debug, Default, Clone)]
pub struct Env {
    pub home: Option<PathBuf>,
    pub cargo_home: Option<PathBuf>,
    pub gomodcache: Option<PathBuf>,
    pub gopath: Option<String>,
    pub gem_home: Option<PathBuf>,
    pub gem_path: Option<String>,
    pub bundle_path: Option<PathBuf>,
    /// System-wide gem directories (`/Library/Ruby/Gems/*`, …). Empty in tests.
    pub system_gem_roots: Vec<PathBuf>,
}

impl Env {
    pub fn from_process() -> Env {
        let var = |k: &str| std::env::var_os(k).filter(|v| !v.is_empty());
        Env {
            home: crate::settings::home_dir(),
            cargo_home: var("CARGO_HOME").map(PathBuf::from),
            gomodcache: var("GOMODCACHE").map(PathBuf::from),
            gopath: var("GOPATH").map(|v| v.to_string_lossy().into_owned()),
            gem_home: var("GEM_HOME").map(PathBuf::from),
            gem_path: var("GEM_PATH").map(|v| v.to_string_lossy().into_owned()),
            bundle_path: var("BUNDLE_PATH").map(PathBuf::from),
            system_gem_roots: [
                "/Library/Ruby/Gems",
                "/System/Library/Frameworks/Ruby.framework/Versions/Current/usr/lib/ruby/gems",
                "/opt/homebrew/lib/ruby/gems",
                "/usr/local/lib/ruby/gems",
                "/var/lib/gems",
                "/usr/lib/ruby/gems",
                "/usr/share/gems",
            ]
            .iter()
            .map(PathBuf::from)
            .collect(),
        }
    }
}

/// Every dependency of `deps` whose code is on disk, in `deps` order.
pub fn locate(detected: &[Detected], deps: &[Dependency], env: &Env) -> Vec<DepDir> {
    let has = |e: Ecosystem| deps.iter().any(|d| d.ecosystem == e);
    let roots = |f: fn(&Detected) -> bool| -> Vec<&Path> {
        detected.iter().filter(|d| f(d)).map(|d| d.root()).collect()
    };
    let php_roots = roots(|d| matches!(d, Detected::Php { .. }));
    let go_roots = roots(|d| matches!(d, Detected::Go { .. }));
    let ruby_roots = roots(|d| matches!(d, Detected::Ruby { .. }));
    let perl_roots = roots(|d| matches!(d, Detected::Perl { .. }));

    let cargo = has(Ecosystem::Rust).then(|| Cargo::new(env));
    let gomod = has(Ecosystem::Go).then(|| go_mod_cache(env)).flatten();
    let gems = if has(Ecosystem::Ruby) {
        gem_dirs(env, &ruby_roots)
    } else {
        Vec::new()
    };
    let perl = if has(Ecosystem::Perl) {
        carton_modules(&perl_roots)
    } else {
        Vec::new()
    };

    let mut out = Vec::new();
    let mut seen: HashSet<PathBuf> = HashSet::new();
    for d in deps {
        let found: Vec<(PathBuf, Lang)> = match d.ecosystem {
            Ecosystem::Rust => cargo
                .as_ref()
                .and_then(|c| c.find(d))
                .map(|p| vec![(p, Lang::Rust)])
                .unwrap_or_default(),
            Ecosystem::Go => go_roots
                .iter()
                .map(|r| r.join("vendor").join(&d.name))
                .find(|p| p.is_dir())
                .or_else(|| {
                    let p = gomod.as_ref()?.join(format!(
                        "{}@{}",
                        go_escape(&d.name),
                        go_escape(&d.version)
                    ));
                    p.is_dir().then_some(p)
                })
                .map(|p| vec![(p, Lang::Go)])
                .unwrap_or_default(),
            Ecosystem::Ruby => gem_dir(&gems, &d.name, &d.version)
                .map(|p| vec![(p, Lang::Ruby)])
                .unwrap_or_default(),
            Ecosystem::Php => php_roots
                .iter()
                .map(|r| r.join("vendor").join(&d.name))
                .find(|p| p.is_dir())
                .map(|p| vec![(p, Lang::Php)])
                .unwrap_or_default(),
            Ecosystem::Perl => perl
                .iter()
                .filter(|(dist, _)| *dist == d.name)
                .map(|(_, f)| (f.clone(), Lang::Perl))
                .collect(),
            _ => Vec::new(),
        };
        for (path, lang) in found {
            if seen.insert(path.clone()) {
                out.push(DepDir {
                    name: d.name.clone(),
                    version: d.version.clone(),
                    ecosystem: d.ecosystem,
                    path,
                    lang,
                });
            }
        }
    }
    out
}

// ---- Rust ----------------------------------------------------------------

/// Cargo's unpacked sources: `registry/src/<index>/<name>-<version>` for
/// registry crates, `git/checkouts/<repo>-<hash>/<short rev>` for git ones.
struct Cargo {
    /// One per registry index (crates.io's sparse index, a mirror, …).
    registry_srcs: Vec<PathBuf>,
    checkouts: PathBuf,
}

impl Cargo {
    fn new(env: &Env) -> Cargo {
        let home = env
            .cargo_home
            .clone()
            .or_else(|| env.home.as_ref().map(|h| h.join(".cargo")))
            .unwrap_or_default();
        Cargo {
            registry_srcs: subdirs(&home.join("registry").join("src")),
            checkouts: home.join("git").join("checkouts"),
        }
    }

    fn find(&self, d: &Dependency) -> Option<PathBuf> {
        let source = d.resolved_url.as_deref()?;
        if source.starts_with("registry+") || source.starts_with("sparse+") {
            let leaf = format!("{}-{}", d.name, d.version);
            return self
                .registry_srcs
                .iter()
                .map(|s| s.join(&leaf))
                .find(|p| p.is_dir());
        }
        let git = source.strip_prefix("git+")?;
        let (url, rev) = git.rsplit_once('#')?;
        let url = url.split(['?', '#']).next()?;
        let repo = url
            .trim_end_matches('/')
            .rsplit('/')
            .next()?
            .trim_end_matches(".git");
        // Cargo names the checkout after the first 7 hex digits of the commit.
        let short = rev.get(..7)?;
        let prefix = format!("{repo}-");
        subdirs(&self.checkouts)
            .into_iter()
            .filter(|p| file_name(p).is_some_and(|n| n.starts_with(&prefix)))
            .map(|p| p.join(short))
            .filter(|p| p.is_dir())
            .find_map(|co| crate_in_checkout(&co, &d.name))
    }
}

/// The directory of crate `name` inside a git checkout: the root for a
/// single-crate repository, a member two levels down at most for a workspace.
fn crate_in_checkout(co: &Path, name: &str) -> Option<PathBuf> {
    let is_it = |dir: &Path| {
        std::fs::read_to_string(dir.join("Cargo.toml"))
            .ok()
            .and_then(|t| t.parse::<toml::Table>().ok())
            .and_then(|t| t.get("package")?.get("name")?.as_str().map(|n| n == name))
            .unwrap_or(false)
    };
    if is_it(co) {
        return Some(co.to_path_buf());
    }
    for a in subdirs(co) {
        if is_it(&a) {
            return Some(a);
        }
        if let Some(b) = subdirs(&a).into_iter().find(|b| is_it(b)) {
            return Some(b);
        }
    }
    None
}

// ---- Go ------------------------------------------------------------------

/// `GOMODCACHE`, else `<first GOPATH entry>/pkg/mod`, else `~/go/pkg/mod` —
/// `go env GOMODCACHE`'s own order.
fn go_mod_cache(env: &Env) -> Option<PathBuf> {
    let p = env.gomodcache.clone().or_else(|| {
        let first = env
            .gopath
            .as_deref()
            .and_then(|g| std::env::split_paths(g).find(|p| !p.as_os_str().is_empty()));
        first
            .or_else(|| env.home.as_ref().map(|h| h.join("go")))
            .map(|g| g.join("pkg").join("mod"))
    })?;
    p.is_dir().then_some(p)
}

/// The module cache's case encoding: every upper-case letter becomes `!` and
/// its lower-case form, so `github.com/BurntSushi/toml` lives under
/// `github.com/!burnt!sushi/toml` on case-insensitive filesystems too.
pub fn go_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    for c in s.chars() {
        if c.is_ascii_uppercase() {
            out.push('!');
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

// ---- Ruby ----------------------------------------------------------------

/// Every `gems/` directory a `Gemfile.lock` may have been installed into,
/// most specific first: the project's bundle path, then the user's, then the
/// interpreters' (rbenv, asdf, Homebrew, the system's).
fn gem_dirs(env: &Env, roots: &[&Path]) -> Vec<PathBuf> {
    let mut bases: Vec<PathBuf> = Vec::new();
    // A bundle path holds `ruby/<abi>/gems`; a GEM_HOME holds `gems` directly.
    let mut bundle_paths: Vec<PathBuf> = Vec::new();
    for r in roots {
        if let Some(p) = bundle_config_path(&r.join(".bundle").join("config")) {
            bundle_paths.push(if p.is_absolute() { p } else { r.join(p) });
        }
        bundle_paths.push(r.join("vendor").join("bundle"));
    }
    bundle_paths.extend(env.bundle_path.clone());
    if let Some(h) = &env.home
        && let Some(p) = bundle_config_path(&h.join(".bundle").join("config"))
    {
        bundle_paths.push(p);
    }
    for b in bundle_paths {
        bases.extend(subdirs(&b.join("ruby")));
    }
    bases.extend(env.gem_home.clone());
    if let Some(gp) = &env.gem_path {
        bases.extend(std::env::split_paths(gp).filter(|p| !p.as_os_str().is_empty()));
    }
    if let Some(h) = &env.home {
        bases.extend(subdirs(&h.join(".gem").join("ruby")));
        for mgr in [
            h.join(".rbenv").join("versions"),
            h.join(".asdf/installs/ruby"),
        ] {
            for v in subdirs(&mgr) {
                bases.extend(subdirs(&v.join("lib/ruby/gems")));
            }
        }
    }
    for s in &env.system_gem_roots {
        bases.extend(subdirs(s));
        bases.push(s.clone()); // `/usr/share/gems` is a GEM_HOME itself
    }
    let mut seen = HashSet::new();
    bases
        .into_iter()
        .map(|b| b.join("gems"))
        .filter(|g| g.is_dir() && seen.insert(g.clone()))
        .collect()
}

/// `BUNDLE_PATH: "vendor/bundle"` from a Bundler config file.
fn bundle_config_path(file: &Path) -> Option<PathBuf> {
    let text = std::fs::read_to_string(file).ok()?;
    text.lines().find_map(|l| {
        let v = l.trim().strip_prefix("BUNDLE_PATH:")?;
        let v = v.trim().trim_matches(['"', '\'']);
        (!v.is_empty()).then(|| PathBuf::from(v))
    })
}

/// `<gems>/<name>-<version>`. `Gemfile.lock` records a platform gem's
/// platform in its version (`1.16.0-arm64-darwin`), so the exact name is
/// tried first; a bare version may still have been installed as a platform
/// build, which is the `<name>-<version>-*` fallback.
fn gem_dir(gems: &[PathBuf], name: &str, version: &str) -> Option<PathBuf> {
    let exact = format!("{name}-{version}");
    let platform = format!("{exact}-");
    gems.iter().find_map(|g| {
        let p = g.join(&exact);
        if p.is_dir() {
            return Some(p);
        }
        subdirs(g)
            .into_iter()
            .find(|p| file_name(p).is_some_and(|n| n.starts_with(&platform)))
    })
}

// ---- Perl ----------------------------------------------------------------

/// `(distribution, module file)` for every module Carton installed under
/// `local/`. Modules are laid out by package name, not by distribution, so
/// only cpanm's `install.json` receipts say which distribution owns which file.
fn carton_modules(roots: &[&Path]) -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    for r in roots {
        let lib = r.join("local").join("lib").join("perl5");
        for arch in subdirs(&lib) {
            for receipt in subdirs(&arch.join(".meta")) {
                let Some(json) = std::fs::read_to_string(receipt.join("install.json"))
                    .ok()
                    .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
                else {
                    continue;
                };
                let Some(dist) = json["dist"].as_str().and_then(dist_name) else {
                    continue;
                };
                let Some(provides) = json["provides"].as_object() else {
                    continue;
                };
                for module in provides.keys() {
                    let rel = format!("{}.pm", module.replace("::", "/"));
                    // Pure-Perl modules sit at the top, XS ones under the arch dir.
                    if let Some(f) = [lib.join(&rel), arch.join(&rel)]
                        .into_iter()
                        .find(|f| f.is_file())
                    {
                        out.push((dist.to_string(), f));
                    }
                }
            }
        }
    }
    out
}

/// `Moo-2.005005` → `Moo`, the name `cpanfile.snapshot` gives the dependency.
fn dist_name(id: &str) -> Option<&str> {
    let id = id.strip_suffix("-TRIAL").unwrap_or(id);
    let (name, v) = id.rsplit_once('-')?;
    v.trim_start_matches('v')
        .starts_with(|c: char| c.is_ascii_digit())
        .then_some(name)
}

// ---- helpers -------------------------------------------------------------

fn subdirs(dir: &Path) -> Vec<PathBuf> {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut v: Vec<PathBuf> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    v.sort();
    v
}

fn file_name(p: &Path) -> Option<&str> {
    p.file_name()?.to_str()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{LicenseSource, Scope};
    use std::fs;

    fn dep(eco: Ecosystem, name: &str, version: &str, url: Option<&str>) -> Dependency {
        Dependency {
            name: name.into(),
            version: version.into(),
            ecosystem: eco,
            direct: true,
            scope: Scope::Prod,
            licenses: Vec::new(),
            license_source: LicenseSource::Unknown,
            resolved_url: url.map(Into::into),
            integrity: None,
            parents: Vec::new(),
        }
    }

    fn tmp(label: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("pm-installed-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn mkdir(p: &Path) -> PathBuf {
        fs::create_dir_all(p).unwrap();
        p.to_path_buf()
    }

    const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";

    #[test]
    fn a_registry_crate_is_found_at_its_exact_version_only() {
        let t = tmp("cargo");
        let src = t.join("cargo/registry/src/index.crates.io-1949cf8c6b5b557f");
        let serde = mkdir(&src.join("serde-1.0.200"));
        mkdir(&src.join("serde-1.0.100")); // another project's version: not ours
        let env = Env {
            cargo_home: Some(t.join("cargo")),
            ..Env::default()
        };
        let deps = [
            dep(Ecosystem::Rust, "serde", "1.0.200", Some(CRATES_IO)),
            dep(Ecosystem::Rust, "absent", "0.1.0", Some(CRATES_IO)),
            dep(Ecosystem::Rust, "local", "0.1.0", None), // a path dependency
        ];
        let found = locate(&[], &deps, &env);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].path, serde);
        assert_eq!(found[0].label(), "serde@1.0.200");
    }

    #[test]
    fn a_git_crate_is_found_inside_its_workspace_checkout() {
        let t = tmp("cargo-git");
        let co = t.join("cargo/git/checkouts/tokio-0123456789abcdef/a1b2c3d");
        let member = mkdir(&co.join("tokio-util"));
        fs::write(
            co.join("Cargo.toml"),
            "[workspace]\nmembers = [\"tokio-util\"]\n",
        )
        .unwrap();
        fs::write(
            member.join("Cargo.toml"),
            "[package]\nname = \"tokio-util\"\nversion = \"0.7.0\"\n",
        )
        .unwrap();
        let env = Env {
            cargo_home: Some(t.join("cargo")),
            ..Env::default()
        };
        let d = dep(
            Ecosystem::Rust,
            "tokio-util",
            "0.7.0",
            Some("git+https://github.com/tokio-rs/tokio.git?branch=master#a1b2c3d4e5f60718"),
        );
        assert_eq!(locate(&[], &[d], &env)[0].path, member);
    }

    #[test]
    fn go_modules_are_found_under_their_case_escaped_path() {
        let t = tmp("go");
        let m = mkdir(&t.join("mod/github.com/!burnt!sushi/toml@v1.3.2"));
        let env = Env {
            gomodcache: Some(t.join("mod")),
            ..Env::default()
        };
        let d = dep(Ecosystem::Go, "github.com/BurntSushi/toml", "v1.3.2", None);
        assert_eq!(locate(&[], &[d], &env)[0].path, m);
        assert_eq!(go_escape("v2.0.0+incompatible"), "v2.0.0+incompatible");
    }

    #[test]
    fn gopath_is_the_fallback_for_the_module_cache() {
        let t = tmp("gopath");
        let m = mkdir(&t.join("gp/pkg/mod/golang.org/x/net@v0.20.0"));
        let env = Env {
            gopath: Some(t.join("gp").to_string_lossy().into_owned()),
            ..Env::default()
        };
        let d = dep(Ecosystem::Go, "golang.org/x/net", "v0.20.0", None);
        assert_eq!(locate(&[], &[d], &env)[0].path, m);
    }

    #[test]
    fn gems_are_found_in_the_bundle_path_and_as_platform_builds() {
        let t = tmp("ruby");
        let root = mkdir(&t.join("proj"));
        mkdir(&root.join(".bundle"));
        fs::write(
            root.join(".bundle/config"),
            "---\nBUNDLE_PATH: \"gems-here\"\n",
        )
        .unwrap();
        let rack = mkdir(&root.join("gems-here/ruby/3.3.0/gems/rack-3.0.8"));
        let noko = mkdir(&t.join("home/.gem/ruby/3.3.0/gems/nokogiri-1.16.0-arm64-darwin"));
        let env = Env {
            home: Some(t.join("home")),
            ..Env::default()
        };
        let detected = [Detected::Ruby {
            root: root.clone(),
            manifest: None,
            lockfile: root.join("Gemfile.lock"),
        }];
        let deps = [
            dep(Ecosystem::Ruby, "rack", "3.0.8", None),
            dep(Ecosystem::Ruby, "nokogiri", "1.16.0", None),
        ];
        let found = locate(&detected, &deps, &env);
        assert_eq!(found[0].path, rack);
        assert_eq!(found[1].path, noko);
    }

    #[test]
    fn composer_vendor_dirs_are_attributed_component_wise() {
        let t = tmp("php");
        let a = mkdir(&t.join("vendor/acme/log"));
        mkdir(&t.join("vendor/acme/logger"));
        let detected = [Detected::Php {
            root: t.clone(),
            manifest: None,
            lockfile: t.join("composer.lock"),
        }];
        let found = locate(
            &detected,
            &[dep(Ecosystem::Php, "acme/log", "1.0.0", None)],
            &Env::default(),
        );
        assert_eq!(found[0].path, a);
        assert!(found[0].contains(&t.join("vendor/acme/log/src/A.php")));
        assert!(!found[0].contains(&t.join("vendor/acme/logger/src/A.php")));
    }

    #[test]
    fn carton_receipts_map_module_files_to_their_distribution() {
        let t = tmp("perl");
        let lib = t.join("local/lib/perl5");
        let meta = mkdir(&lib.join("darwin-2level/.meta/Moo-2.005005"));
        fs::write(
            meta.join("install.json"),
            r#"{"dist":"Moo-2.005005","provides":{"Moo":{"file":"lib/Moo.pm"},"Moo::Role":{"file":"lib/Moo/Role.pm"}}}"#,
        )
        .unwrap();
        mkdir(&lib.join("Moo"));
        fs::write(lib.join("Moo.pm"), "package Moo;").unwrap();
        fs::write(lib.join("Moo/Role.pm"), "package Moo::Role;").unwrap();
        let detected = [Detected::Perl {
            root: t.clone(),
            manifest: None,
            lockfile: None,
        }];
        let found = locate(
            &detected,
            &[dep(Ecosystem::Perl, "Moo", "2.005005", None)],
            &Env::default(),
        );
        let files: Vec<_> = found.iter().map(|d| d.path.clone()).collect();
        assert_eq!(files, vec![lib.join("Moo.pm"), lib.join("Moo/Role.pm")]);
        assert_eq!(dist_name("Foo-Bar-1.01-TRIAL"), Some("Foo-Bar"));
    }
}
