# Changelog

All notable changes to postmortem are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [v2.10.0]

### Added

- **`scan --baseline <FILE>`** reports, and gates on, only the findings absent
  from a prior `scan --json`. Lines, package versions and install paths are not
  compared, so a baseline works on another machine.
- **C#, F# and Visual Basic source scanning.** IOC, obfuscation, sensitive-API
  and behaviour checks run over a .NET project's own source, and in
  `system inspect --deep`. NuGet packages are compiled and still not read.

### Changed

- **`serde_yaml` and `chrono` are gone.** YAML is read by `serde-saphyr` and
  dates by `jiff`: `serde_yaml` is unmaintained and wraps an unsafe C-derived
  parser, which here read untrusted lockfiles. Unused `thiserror` is dropped.
- **Dependency code that was not read is no longer "clean".** `scan` and
  `audit` raise a `code_not_scanned` diagnostic for each ecosystem whose
  packages are not installed, or that postmortem cannot analyze. `audit` then
  grades **WARN** instead of CLEAN (its exit code stays 0) and lists them under
  `code_not_scanned` in its JSON. The `scan` HTML report now shows diagnostics.
- **`scan` groups its terminal findings by package.** Critical and high findings
  keep a line each; the others become one line per package. `--details` lists
  them all. JSON, HTML and SARIF are unchanged.
- **Every request names postmortem.** `User-Agent: postmortem/<version>` is now
  set where the HTTP agent is built, so the calls that still went out as
  `ureq/2.12.1` (vuln.mlab.sh, the Arch Security Tracker, the vcpkg baseline)
  send it too. Nothing else is added: no identifier, no usage data.
- **Reports go to stdout when it is redirected.** Without `-o`, `--json`,
  `--html`, `--sarif`, `--gitlab` and `sbom` always wrote a dated file in the
  current directory, so `postmortem scan . --json | jq` read nothing. They still
  do on a terminal. **A CI job that collected `postmortem-*.json` must now pass
  `-o <file>`.**
- **An error exits 2, never 1.** `sbom`, `licenses`, `why`, `diff`, `scripts`,
  `fix`, `ghost`, `hunt`, `harden` and the rest returned 1 for a mistyped path,
  the code of a failed check. **1 now only means that a check failed.** A script
  that tested for exactly 1 to catch errors must test for 2.

### Fixed

- **The GitHub Action ran v2.2.0, whatever tag was used.** `version` now defaults
  to the release the action comes from, and each release moves the `v2` tag, so
  `mlab-sh/postmortem@v2` runs the latest 2.x. Set `version` to pin one.
- `harden` shows N/A, not PASS, for controls with nothing to check (an empty
  folder), and its `hunt` advice uses a syntax that exists.
- The README, wiki and `help` list everything that uses the network - including
  that `--vulns` and `fix` upload most lockfiles whole - and all 20 ecosystems.
- `--gitlab` timestamps carried a fraction and a UTC offset, which GitLab's
  report schema rejects.
- `scan --webhook` and `tree --webhook` sent nothing; the JSON report is now
  delivered, and a failed delivery exits 2. `tree --html`, `--sarif` and
  `--gitlab` still write their file next to a webhook.
- `--sarif` left out the diagnostics that the documentation promised. `scan` and
  `tree` now write them as tool notifications, which open no alert.
- `scan` with several paths exited 0 when one did not exist; it exits 2, as
  `tree` does.
- `audit` on a directory with no supported ecosystem exited without a message.
- **OIDs reported as IPv4 addresses.** `1.3.6.1.5.5.7.3.1` matched as
  `1.3.6.1`; four numbers taken from a longer dotted number are now dropped.
  An OID of exactly four numbers (`2.5.4.3`) cannot be told from an address and
  is still reported.

### Security

- Updated `rustls`, `rustls-webpki`, `webpki-roots`, `serde_json`, `url` and
  `rustix` past their RustSec advisories.

## [v2.9.3]

### Added

- **The dependencies' own code is scanned for Rust, Go, Ruby, PHP and Perl,
  not only npm and PyPI.** Each `(name, version)` of the lockfile is mapped to
  the directory that holds exactly that release — `~/.cargo/registry/src`
  (`CARGO_HOME`) and git checkouts, the Go module cache (`GOMODCACHE` /
  `GOPATH`, case-escaped paths), gem directories (`BUNDLE_PATH` and
  `.bundle/config`, `GEM_HOME`/`GEM_PATH`, `~/.gem`, rbenv, asdf, Homebrew and
  system Ruby), `vendor/`, Carton's `local/` — and only those are read, never
  the whole cache. No tool is run to find them. IOC, obfuscation,
  sensitive-API and behaviour run over that code, and findings are named after
  the package instead of `<project>` (which also fixes PHP and Go `vendor/`
  findings, previously all attributed to the project).
- **Install-time code for those ecosystems**: a crate's `build.rs` (or
  `package.build`) and proc-macros, a gem's `ext/**/extconf.rb`, a Composer
  plugin (`"type": "composer-plugin"`). They are ordinary, so — as with
  `setup.py` — one is reported only when it reaches for the network or for
  credentials (High, Critical with more), or pairs two weaker signals (shell,
  base64, eval: Medium). Shown by `scan`, `audit` and `scripts`.
- `why --blast` now answers "runtime only" instead of "unknown" for a Rust, Go,
  Ruby, PHP or Perl package whose code is on disk, per package rather than per
  project.
- This content scan is a fast, offline first pass. For a broader and more
  detailed scan of source code, use [inkdex](https://inkdex.mlab.sh).

### Fixed

- **IPv6 false positives on code.** `DFA::DEAD`, `dfa::DFA` and `"12::34"`
  parse as compressed IPv6 addresses; letter-only candidates are now dropped,
  and only global unicast (`2000::/3`) and IPv4-mapped addresses are reported.
  On this repository's 178 crates it removed 115 such findings.


## [v2.9.2]

### Added

- **RPM packages for Fedora, RHEL, Rocky, Alma and openSUSE.** Every release
  now ships signed `x86_64` and `aarch64` `.rpm` files, published in the dnf /
  zypper repository at <https://pkg.mlab.sh/rpm>
  (`sudo curl -fsSL https://pkg.mlab.sh/rpm/mlab.repo -o /etc/yum.repos.d/mlab.repo`),
  signed with the same key as the apt repository. They are also attached to the
  GitHub release.


## [v2.9.1]

### Changed

- **The apt repository is now shared by every mlab tool.** The release only
  uploads its `.deb` files to the R2 pool; the index at <https://apt.mlab.sh> is
  rebuilt and signed by [mlab-sh/apt](https://github.com/mlab-sh/apt) whenever
  the pool changes. Nothing changes for users: same URL, same signing key
  (`postmortem.asc`, also published as `mlab.asc`), same `Origin`/`Label`.


## [v2.9.0]

### Added

- **`harden`: the CIRSEC dependency baseline (CB-DEP), evaluated.** 36 controls
  on how a project consumes packages, embedded verbatim from
  [cirsec/baselines](https://baselines.cirsec.org/b/dependencies), each reported
  `PASS` / `FAIL` / `MANUAL` / `SKIP` / `N/A` / `WAIVED` with its evidence and,
  on failure, the baseline's remediation. `--level baseline|hardened` (`high`
  accepted); parameters follow the profile (release age 48h / 72h, …) and can be
  overridden within the baseline's bounds. Offline it reads package-manager
  config (release-age gate in npm / pnpm / yarn / bun / uv / pip units, script
  policy, registries, scope mappings, TLS bypasses), lockfiles (hashes, sources,
  non-registry packages), pipelines and Dockerfiles (frozen installs, secrets in
  install steps, cache keys, scanners, SBOM), Dependabot / Renovate (coverage,
  cooldown, automerge) and CODEOWNERS; `--online` adds installed versions younger
  than the window, newborn packages, dropped provenance and archived repos;
  `--vulns` adds malicious-package (MAL-) and open advisories. `[harden]` in
  `postmortem.conf` sets level, approved `registries`, `internal_scopes`,
  `params` and expirable `[[harden.waive]]`. Exits 1 on a failed control, 2 on
  unusable settings. `harden info` lists every control with severity, profile,
  CIRSEC assessment and postmortem coverage (15 auto, 2 online, 11 partial,
  8 manual). See [harden](wiki/Harden.md).
- **`tree.fresh_hours` / `tree.newborn_days`** in `~/.postmortem/config.yml`:
  the release-age (48h) and newborn-package (30d) windows behind the
  `fresh-release` and `newborn-package` signals are now settings instead of
  constants.
- **`harden` recognises 21 CI platforms** (GitHub Actions, Forgejo/Gitea,
  GitLab, CircleCI, Azure, Bitbucket, Jenkins, Travis, Drone, Woodpecker,
  Buildkite, Cloud Build, CodeBuild, Cirrus, Semaphore, AppVeyor, Tekton,
  Harness, Bitrise, Codemagic, Taskcluster) instead of a fixed file list, for
  every pipeline check. CB-DEP-VULN-001 now reads cron schedules (GitHub,
  Forgejo, Azure, CircleCI, Jenkins) and fails one rarer than
  `scan_interval_hours`, treats jobs gated on scheduled pipelines and
  UI-only schedules as `MANUAL`, ignores scanners named only in comments, and
  says where to check each platform's remote settings.
- **CB-DEP-CI-001 and CB-DEP-CI-004 beyond GitHub.** Pipelines are parsed into
  install steps and caches for GitHub/Forgejo Actions, GitLab CI, Azure
  Pipelines, CircleCI, Bitbucket, Drone/Woodpecker and Jenkins, each by its own
  secret model (GitLab `environment`/`secrets`/`id_tokens`, Azure `env`
  mappings, CircleCI contexts, Bitbucket deployments, `from_secret`, Jenkins
  `withCredentials`/`credentials()`), and each cache by its own key syntax.
  Only dependency caches are judged; a GitHub key must hash a lockfile, not any
  file. Platform-wide variables and fork cache isolation are flagged to check
  remotely.


## [v2.8.0]

### Added
- **.NET / NuGet ecosystem.** `packages.lock.json` gives the full graph (edges
  resolved per target framework, frameworks merged, project-reference children
  counted as direct, `contentHash` kept as integrity); without it the
  `*.csproj` / `*.fsproj` / `*.vbproj` `<PackageReference>`s are read, with
  versions from the nearest `Directory.Packages.props`, and a `flat_graph`
  diagnostic. `--online` resolves repos and licenses through deps.dev; `sbom`
  emits `pkg:nuget/…`; `fix` suggests `dotnet add package`. No C# content
  scan or typosquat corpus yet. See [.NET](wiki/DotNet.md).
- **Swift / iOS: CocoaPods and SwiftPM.** `Podfile.lock` gives the full graph
  (subspecs folded into their pod, `DEPENDENCIES` as the direct set); a pod from `:git:`
  resolves to that repo, not to the same-named trunk pod. `Package.resolved`
  (v1-v3, at the root or inside an `.xcworkspace` / `.xcodeproj`) gives a flat
  pin list named by repo path (`github.com/apple/swift-nio`), direct set from
  `Package.swift`. `--online`: trunk for pods (new `cocoapods` endpoint),
  the path itself for SwiftPM. See [Swift / iOS](wiki/Swift.md).
- **Dart / Flutter.** `pubspec.lock`: the direct set and the dev split of
  direct packages come from the lockfile; the graph is flat (no edges). `sdk`
  and `path` packages are left out. `--online` through pub.dev (new `pub_dev`
  endpoint); a git package resolves to its own repo, and a private pub
  server's package is never looked up on pub.dev. `--vulns` uploads the
  lockfile to vuln.mlab.sh. See [Dart / Flutter](wiki/Dart.md).
- **Elixir / Erlang (Hex).** `mix.lock` is read with a small Elixir term
  reader: full graph with edges, package names (not app names), private
  organisations as `org/pkg`, git deps resolved to their own repo. Direct set
  and dev/test split from `mix.exs` `deps`. `--online` through hex.pm (new
  `hex` endpoint); `--vulns` uploads the lockfile to vuln.mlab.sh. Plausible
  (169 packages): 98 direct, 19 advisories. See [Elixir / Hex](wiki/Elixir.md).
- **C / C++: Conan and vcpkg.** Conan: `conan.lock` v2 (flat; `build_requires`
  as dev) and v1 (graph), else `conanfile.txt` / `conanfile.py`; `@user/channel`
  packages are never matched to ConanCenter. vcpkg: the build's
  `vcpkg_installed/vcpkg/status` gives the full graph with exact versions,
  else `vcpkg.json` (features included, overlay ports kept off the registry).
  `--online` reads conan-center-index recipes and microsoft/vcpkg ports.
  Vulnerabilities: Conan goes to vuln.mlab.sh as OSV `ConanCenter` (nearly
  empty); vcpkg has no OSV ecosystem and is reported unassessed. Both enable
  the C/C++ source scan of the project. See [C / C++](wiki/Cpp.md).
- **Scala / sbt and Clojure / Leiningen.** Both publish Maven coordinates and
  are reported as `java`, detected as `scala` / `clojure`; neither has a
  lockfile, so the declared set is read, flat. sbt: `build.sbt` +
  `project/*.scala`, `%%` suffixed from `scalaVersion`, identifiers resolved
  to the nearest `val` (comments ignored), `% Test` as dev. Leiningen:
  `project.clj` read with a Clojure reader, `:profiles` as dev,
  `:managed-dependencies` for missing versions. `--vulns` sends OSV `Maven`
  coordinates to vuln.mlab.sh (riemann: 22 advisories). `--online` falls back
  to **Clojars** (new `clojars` endpoint) when deps.dev has no record, and
  resolves **JitPack** coordinates (`com.github.<user>.<repo>`) to their GitHub
  repo: lichess goes from 18 unchecked packages to 2. See [JVM](wiki/Java.md).
- **Haskell, R, Perl, Julia.** Haskell: `cabal.project.freeze` or
  `stack.yaml.lock` (extra-deps; snapshot packages `managed`), direct set from
  `*.cabal` / `package.yaml`. R: `renv.lock` (edges from `Requirements`,
  CRAN / Bioconductor / git remotes), direct set from `DESCRIPTION`. Perl:
  Carton's `cpanfile.snapshot` (distribution graph through `provides`) and
  `cpanfile` phases. Julia: `Manifest.toml` v1 / v2 with `Project.toml`,
  stdlibs left out. `--online` through Hackage, crandb, MetaCPAN (new
  `hackage`, `crandb`, `metacpan` endpoints) and the General registry.
  `--vulns` sends OSV `Hackage`, `CRAN` / `Bioconductor` and `Julia`
  coordinates to vuln.mlab.sh (SciMLBenchmarks: 104 JLSEC advisories in
  `*_jll` wrappers); Perl has no OSV ecosystem and is unassessed. See
  [Haskell](wiki/Haskell.md), [R](wiki/R.md), [Perl](wiki/Perl.md),
  [Julia](wiki/Julia.md).
- **Bun, Deno and Conda.** Bun: `bun.lock` (the JSONC text lockfile) joins the
  Node lockfiles, nesting resolved like `node_modules`; a lone binary
  `bun.lockb` gets an explicit hint instead of "no supported lockfile".
  Deno: `deno.lock` v3-v5 - npm packages as `node`, JSR packages as the new
  `jsr` ecosystem (`--online` through api.jsr.io, new `jsr` endpoint), URL
  imports counted in a diagnostic. Conda: `conda-lock.yml` (multi-platform
  graph, pip entries as `python`) and `environment.yml`; `--online` reads
  conda-forge feedstock recipes. `--vulns` sends the npm and PyPI packages of
  all three to vuln.mlab.sh (Fresh: 31, Elysia: 46 advisories); JSR and conda
  packages have no OSV ecosystem. See [Node](wiki/Node.md),
  [Deno](wiki/Deno.md), [Conda](wiki/Conda.md).

- **`create-issue` in the GitHub Action.** When the gate trips, the action
  opens an issue explaining it: the exceeded thresholds and what each measures,
  the vulnerable and risky packages (from the SARIF), how to fix or allowlist
  them. One issue per branch — later failures refresh it and comment, and it
  closes once the gate passes again. Skipped on pull requests; needs
  `permissions: issues: write`. New inputs `issue-label`, `issue-assignees`,
  `close-issue-on-pass`, new output `issue-url`. See
  [CI Gate](wiki/CI-Gate.md#opening-an-issue-when-the-gate-trips).

### Changed

- **`--vulns` for C/C++ and conda's native libraries, through NVD CPE.** OSV
  barely covers ConanCenter and has nothing for vcpkg or conda, so these were
  effectively unassessed. A curated table of 62 native libraries (openssl,
  zlib, sqlite, curl, libxml2, libssh2, krb5, icu, python, ...), each checked
  against vuln.mlab.sh, sends them as CPE coordinates (`{"cpe": …}`), matched
  server-side against NVD's configurations; a library not in the table is
  never matched by name. Conan keeps its OSV coordinate too (answers merged,
  each advisory once); vcpkg is assessed once a build pinned real versions.
  rippled: 0 → 24 advisories (openssl 3.6.3: 22, sqlite 3.53.0: 2);
  01-ai/Yi (conda): 2 → 15 vulnerable packages.
- **conda's Python packages are checked against PyPI.** A conda package that
  depends on `python` (noarch or a compiled extension such as numpy) is a
  Python distribution, and is now sent as a PyPI coordinate under its PyPI
  name (`pytorch` → `torch`, `brotli-python` → `brotli`, ...). The pytorch
  channel's `torchtriton` is never sent: its PyPI namesake is the December
  2022 dependency-confusion malware. Yi: 15 → 36 vulnerable packages (aiohttp,
  transformers, urllib3, jinja2, requests, ...). A package declared by two
  lockfiles of one project (torch in `requirements.txt` and the conda lock)
  is now reported once.
- **vcpkg without a build is versioned from its registry baseline** for
  `--vulns`: microsoft/vcpkg's `versions/baseline.json` at the
  `builtin-baseline` commit (override wins, `version>=` is a floor), fetched
  once per commit and cached (`vcpkg-baseline/`). OpenTTD: 0 → 26 advisories.
- **`low-stars` bar per ecosystem, and a switch to turn it off.** One global
  `min_stars: 20` fired on most of a niche ecosystem: 95 of Mousetrap.jl's
  nodes, 25 of Plausible's, most of CPAN. Defaults are now off for Perl and 5
  for Elixir, R, Haskell and Julia (measured: 3-4% of their repos under 5
  stars, 12-15% under 20; CPAN's median is 3); a Julia `*_jll` wrapper never
  gets it. `tree.min_stars_by_ecosystem` overrides per ecosystem (`0` = off),
  `tree.low_stars: false` or `--no-low-stars` (`tree`, `audit`, `system`,
  `diff`) drops it entirely. High-risk counts: Plausible 25 → 6, Mousetrap.jl
  95 → 7, singleCellTK 29 → 7.
- **`--vulns` covers every ecosystem vuln.mlab.sh can read.** yarn, pnpm,
  poetry, uv, Pipfile, `pom.xml`, `gradle.lockfile` and `packages.lock.json`
  were skipped as "not covered by the advisory API"; they are now uploaded.
  What mlab cannot parse is sent as OSV coordinates: `go.mod` without `go.sum`,
  a `.csproj` without lockfile, SwiftPM pins (`SwiftURL`). Only CocoaPods stays
  unassessed (no OSV ecosystem).
- **A registry rate limit with a short window is waited for.** On a 429 that
  says when it lifts (`Retry-After`, `x-ratelimit-reset`) within a minute, the
  request is retried once after that wait instead of failing. hex.pm's 100
  requests a minute turned 58 of Plausible's 169 packages into
  `resolve-failed`; now none. GitHub keeps its own handling.

### Fixed

- **`postmortem … | head` no longer prints a panic.** Once the reader of
  stdout exits, the next print failed with a broken pipe and std panicked;
  postmortem now ends quietly (status 141, like a filter killed by SIGPIPE).
  Any other stdout write failure still reports.
- **A renamed GitHub repo no longer ends every repo stat of the run.** GitHub
  answers a renamed repo's API call with a 301; ureq dropped `Authorization` on
  the redirect, the retry went out anonymous, hit the 60/h IP limit, and its 403
  read as the token being spent. Auth headers now follow same-host redirects.
  On Plausible, 361 of 385 nodes had no stats; now 1. When the quota really is
  spent, a warning now says how many packages were left unchecked.
- **`--vulns` coordinate scans past 512 packages.** vuln.mlab.sh answers at most
  512 coordinates per request and drops the rest, which then read as clean;
  coordinates are now sent in chunks of 512. A 429 with `Retry-After` is waited
  out once, and anonymous runs upload one lockfile at a time (the anonymous
  cooldown is ~10 s).
- **Crashes on hostile lockfiles.** A deeply nested `mix.lock` or `project.clj`
  overflowed the stack (process abort); a malformed `bun.lock` could panic on
  a char boundary. Both readers now fail with a parse error.
- **Parser fixes from real lockfiles** (checked against files generated in
  Docker by bun 1.4, deno 2.9, dart 3.13, mix 1.20, dotnet 9, swift 6.4,
  conan 2.33, julia 1.13, carton 1.0, conda-lock 4, cabal 3.16, renv 1.3):
  - renv ≥ 1.1 writes `Depends` / `Imports` / `LinkingTo` instead of
    `Requirements`: these now give the edges (was a flat graph and a wrong
    "renv < 1.0" diagnostic).
  - Julia ≥ 1.11 records stdlib versions: stdlibs are now recognized by the
    absence of `git-tree-sha1` / `repo-url` / `path` (20 stdlibs were reported
    as General packages on a 1.9 manifest). `Manifest-vX.Y.toml` is detected.
  - deno: `optionalDependencies` edges (109 false roots on denoland/fresh),
    an ambiguous bare `jsr:` name picks the specified version, v2 locks parse.
  - Conan 1.x lock whose root node has a real `ref` (was 0 direct, no edges);
    multi-line `requires` / `test_requires` / `tool_requires` in
    `conanfile.py` (rippled: 11 → 22 direct); `tree conanfile.txt` was parsed
    as a Python requirements file; stable output order without a lock.
  - vcpkg: a feature's plain entry no longer overrides the top-level
    `version>=`; overrides accept `version-semver` / `-date` / `-string`.
  - sbt: `scalaVersion in ThisBuild`, `crossScalaVersions` and `x.head` forms
    (was a wrong `_2.12` suffix); a `'"'` char literal no longer breaks
    comment stripping; `val` resolution was quadratic (8 000 deps: 34 s →
    0.03 s).
  - Leiningen: `#?(:clj …)` reader conditionals, composite profiles. The
    Clojars fallback is limited to `project.clj` deps — Maven, Gradle and sbt
    coordinates missing on deps.dev were being sent to clojars.org. JitPack
    repos drop the Scala binary suffix.
  - Haskell: git / url `extra-deps` in `stack.yaml.lock` were dropped;
    `if` / `else` lines in a `.cabal` became dependencies; `pkg:sublib`
    continuations ended the block.
  - Perl: one-line phase blocks (`on 'test' => sub { requires …; }`),
    `-TRIAL` dists.
  - conda: pip names are PEP 503-normalized for the direct set;
    `numpy[version='>=1.26']` specs.
  - CocoaPods subspecs are folded into one node per pod (were N nodes and an
    invalid purl); SwiftPM registry pins are named by their identity.
  - Dart: `pub.dartlang.org` (pre-2023 locks) is pub.dev, not a private server.
  - Elixir: umbrella apps' deps are the direct set; tuples outside the `deps`
    list are no longer taken as direct deps.
  - .NET: `Version="$(Prop)"` is expanded from the csproj or the nearest
    `Directory.Build.props` / `Directory.Packages.props`.
- **`hunt`, `watch`, `diff --pr` and image scans see the new ecosystems.** Their
  filename lists still had only the original seven.
- **`sbom`: Maven purls are `pkg:maven/group/artifact`** (were
  `pkg:maven/group:artifact`).
- **GitLab report: file hint for every ecosystem** (mlab's `NuGet` / `PyPI` /
  `Hex` spelling missed the lowercase match; all but npm fell back to
  `lockfile`).
- **A hex.pm 429 wait no longer holds a slot** of the pool shared with npm,
  PyPI and deps.dev.
- `--help`: "Twenty language ecosystems"; `ci` had `cache`'s description.
- **GitHub Action: SARIF is now uploaded when the gate trips.** The upload step
  lacked `always()`, so a failing gate skipped it and Code Scanning never saw
  the findings of exactly the run that needed them.

## [2.7.2]

Fixes from a field test on n8n, Strapi, Zed, Airflow and an `npx n8n` install.

### Added

- **`uv.lock`** (Python). The full graph with edges. Workspace members
  (`editable` / `virtual` sources) are the project itself: their dependencies
  are the direct set, and `dev-dependencies` are classed as dev. Airflow,
  unreadable until now, gives 840 packages. Also watched by `hunt`, `watch`,
  `pr` and the pre-commit `hook`.
- **Any requirements file by name.** `postmortem tree requirements/base.txt`
  (or `constraints.txt`) is read as a requirements file. Before, only the
  exact name `requirements.txt` was accepted. Directory detection is
  unchanged.
- **`timeline` lists unpublished versions** as an `unpublished` event (notable,
  red). The packument's `time` map keeps them, and they used to be skipped. The
  next release is still compared with the last *published* one. An installed
  version that was unpublished is still reported as `installed_missing`.

### Fixed

- **pnpm ≥ 11 lockfiles read as empty.** pnpm 11+ writes a multi-document
  `pnpm-lock.yaml`: pnpm's own `packageManagerDependencies` lock, `---`, then
  the project lock. Only the first document was parsed, so n8n (pnpm 12.4.2)
  gave 0 nodes. The project document (always the last) is read now: 3 767
  nodes.
- **GitHub Actions expression injection: 16/16 false positives** on n8n,
  Strapi and Zed. The check fired when an untrusted `${{ }}` was anywhere in a
  file that had a `run:`. It now looks only at executed text: `run:` values
  (inline or `|`/`>` blocks) and `actions/github-script`'s `script:`. An
  expression in `env:` (the recommended fix), `if:`, `concurrency.group` or a
  reusable workflow's `with:` is no longer reported.
- **Poisoned-pipeline false positives.** "Checks out untrusted PR code" fired
  on `head_ref` / `head.sha` anywhere in the file. It now needs the PR head in a
  checkout `ref:` / `repository:`, or a `gh pr checkout` / `git fetch … pull/`
  in a step. n8n's `ci-owners-required-reviews.yml` (`ref: master`) is no
  longer High. A `pull_request_target` / `workflow_run` named only in a YAML
  comment no longer counts as a trigger.
- **`hunt` false exposure on yarn Berry.** `hunt color-name@2.0.1` reported
  Strapi as exposed for 430 days. A Berry `dependencies:` line
  (`color-name: "npm:1.1.3"`) took its version from the next block
  (`color-convert@npm:^2.0.1` → `version: 2.0.1`). The version line must now
  directly follow the name. This also removes the "gone now" vs "→ HEAD"
  contradiction it produced.
- **Bitcoin address false positives.** Candidates are now verified with
  Base58Check (double SHA-256), so SVG icon paths, base64 CA certificates, wasm
  blobs and API write keys no longer match. A wallet address (Bitcoin or
  Ethereum) in a comment is a docs example and is skipped, like a URL there.
  On `npx n8n`: 38 high findings → 1 (a real address used as a parameter
  example).
- **`NO_COLOR` was ignored.** owo-colors' `.red()` / `.bold()` always emit
  ANSI. Every colour now goes through `src/color.rs`, which honours `NO_COLOR`
  (set and non-empty).

### Changed

- **Embedded URL / domain findings are one per (package, host).** The IOC is
  the host. `docs.n8n.io` appearing 3 000 times in `n8n-nodes-base` is one
  finding, kept at its first location in path order.
- **A domain list is one finding.** A file with 500 or more domain names (the
  Public Suffix List in `psl`, disposable-mail lists) gives a single Low
  `domain list (N embedded domain names)` finding instead of N Medium ones.
  On `npx n8n` (2.7 GB, 1 975 packages) the scan goes from 57 049 findings to
  9 400. URL/domain findings go from 51 274 to 3 662, at the same speed (~12 s).

## [2.7.1]

### Added

- **`--proxy`, `--no-proxy`, `--ca-cert`** — global flags, accepted by every
  command (before or after the subcommand). `--proxy` overrides `network.proxy`
  for one run, `--no-proxy` (comma-separated, suffix-matched) adds to
  `network.no_proxy`, `--ca-cert` trusts the root CAs in a PEM file. A bad
  `--ca-cert` or `--proxy` on the command line is a fatal error, before any
  request is made.
- **`network.ca_cert`** in `~/.postmortem/config.yml`: a PEM file of extra root
  CAs (a TLS-inspecting proxy's, an internal mirror's). **Added to** the public
  roots, not a replacement, and used by both the proxied and the direct
  (`no_proxy`) connections and by `--webhook`. Unreadable in the file → a
  warning and the public roots, like a bad `network.proxy`.
- Flags are never written back to `config.yml` when postmortem saves a GitHub
  token from its prompt.

## [2.7.0]

A performance release, with the detection bugs the profiling turned up. Every
command was compared against v2.6.0 on real projects (eleven Node, Python,
Rust, Go and PHP trees; five Linux distributions in containers; the macOS host):
identical dependency sets, identical exit codes, and every finding difference
is one of the fixes listed under **Fixed**. The threading model and the rules
that keep the output stable are on the new [Performance](wiki/Performance.md)
wiki page.

Measured on a 67 160-file Node project (M-series laptop, warm page cache, best
of three):

| command | v2.6.0 | 2.7.0 | |
|---|---|---|---|
| `scan` | 7.67s | 1.37s | 5.6× |
| `audit` | 5.75s | 1.16s | 5.0× |
| `scripts` | 5.42s | 0.31s | 17× |
| `why --blast <pkg>` | 5.58s | 0.22s | 25× |
| `tree --online`, cold registry cache, no token | 140.4s | 6.1s | 23× |
| `system` — apt / dnf / pacman | 2.83 / 1.44 / 1.30s | 1.30 / 0.47 / 0.80s | 1.6–3× |
| `tree` — poetry.lock, 3 060 packages | 6.98s | 0.23s | 30× |

### Fixed

- **IOC line numbers were wrong for any repeated value.** The line of a finding
  was found by searching the file for its text from the start, so every
  occurrence of a URL reported the line of the first — and the search itself
  made the pass O(findings × file size). Lines now come from the match offset.
  Locations in `--json` output and baselines keyed on `path:line` shift to the
  correct lines.
- **A URL could hide behind a noise host in its query string.** The noise check
  was `url.contains(host)`, so `https://evil.tk/?r=github.com` was suppressed as
  GitHub. It now compares the parsed host. `json-schema.org` joined the noise
  list — it had only ever been silenced by accident, as a substring of
  `schema.org`.
- **One invalid UTF-8 byte made a file invisible.** Every analyzer read files
  as UTF-8 and silently skipped any that were not; a single Latin-1 byte in a
  comment was enough to evade every detector. Files are now read lossily.
- **npm packuments over 10 MB lost their provenance signals.** ureq refuses
  bodies over 10 MB, the fetch failed without a trace, nothing was cached, and
  it was paid again every run. `@typescript-eslint/*` (15.9 MB) is one:
  eight packages in a real project gain the `provenance-removed` signal they
  had been missing. Bodies are now read up to 64 MiB.
- **A project's virtualenv was scanned twice**, doubling every finding in it
  (2 300 duplicates on one real project).
- **`hunt` could panic** on a lockfile whose 400-byte context window ended
  inside a multi-byte character, and its history replay matched names
  literally while its current-state check treated PyPI's `-`, `_` and `.` as
  equal — so a package pinned now could show no history window.
- **`--vulns` re-uploaded some lockfiles on every run**: an advisory without a
  summary made the cached scan unreadable, so it was deleted and refetched.

### Changed

- **Analysis runs on every core and reads each file once.** v2.5.0 merged the
  content analyzers into one parallel pass, but the behaviour, workflow,
  Dockerfile, IDE-hook and install-hook analyzers still each walked the whole
  tree, one after another, on one thread — 90 % of a scan's wall time, with
  the parallel pass lasting 0.4 s of 5.7. The project is now walked once, in
  parallel, and every analyzer selects from that listing; the analyzers run
  concurrently; the behaviour markers ride on the content pass's reads of
  `node_modules`; marker lists are matched by one Aho-Corasick automaton per
  language. `scripts` runs only the install-hook analyzers it reports on, and
  `why --blast` only the target package's files.
- **Findings reported in walk order now come sorted by path**, the same on
  every machine (directory order was filesystem-dependent). The set is
  unchanged; a `--json` diff against an older report will show the move once.
- **The resolver limits requests per host, not packages.** It used to resolve
  two packages at a time without a GitHub token — throttling npm, PyPI and
  every cache hit to GitHub's pace. It now runs 16 workers with per-host limits
  on requests actually sent (GitHub 2, or 8 with a token; crates.io 1; others
  8), fetches each npm package's history once per name instead of once per
  version and derives the registry record from it (one request per package
  instead of two), deduplicates repo lookups across packages of the same repo,
  remembers a 404 repo for a day, stops calling GitHub once it reports its rate
  limit spent, keeps connections alive, retries a transient 5xx once, and runs
  `--vulns` uploads alongside resolution.
- **`system` runs each backend's queries concurrently**, long integrity sweeps
  first; dnf batches its `rpm` queries; the Windows layers are read four at a
  time and Authenticode results are cached per run; `system inspect` skips the
  integrity sweeps it never displays; `inspect --deep` clones and audits four
  repositories at a time; `--layers` resolves whiteouts by prefix range.
- **Lockfile parsers build reverse indexes** instead of quadratic parent scans
  (poetry, Cargo, Gemfile), pnpm and Yarn Berry parse into typed structures, and
  terminal output is buffered.
- **`why` is bounded** at 10 000 paths per installed version; past that the JSON
  carries `"truncated": true` and, when countable, `"total_paths"`. Neither
  field appears on real-world graphs (the largest seen has 2 535 paths).
- The `vuln-scan` cache key is now a stable hash; existing entries are
  refetched once. `system --vulns` caches each package's answer, clean ones
  included, for 12 hours. See [Cache](wiki/Cache.md).
- A malformed (non-mapping) entry in a pnpm or Yarn Berry lockfile now fails the
  parse with a `parse_failed` diagnostic instead of being skipped.
- Homebrew: a formula from a third-party tap is read from the tap checkout
  instead of through `brew cat` (one Ruby start per package).

## [2.6.0]

### Added

- **`postmortem hunt`** — incident response for the day an attack drops. Give
  it the compromised packages (`name@version`, `@scope/name@version`, `name`
  for any version, or `--feed` a list in `name@version` / `name,version` form)
  and one or more directories (`--in`, default `.`); it answers, per target:
  which projects pin it **now**, whether it is **installed** (npm:
  `node_modules`), and — from each pinning file's git history — **every window
  it was pinned**, from the commit that brought it in (author, subject, date)
  to the one that removed it. A package removed last week is still an
  exposure: its install scripts ran on every machine that installed it in
  between. Exits 1 on any exposure, past or present.

  Built to be fast across a whole disk, in three parallel passes:
  - **discovery** with `ignore`'s parallel walker, pruning dependency, build
    and cache directories (`node_modules`, `target`, `vendor`, `dist`, dot-dirs,
    `~/Library`, …) *before* descending: 124 projects across a whole home
    directory (4 878 directories visited) in 132 ms;
  - **current state** with the same parsers as every other command, one
    project per core;
  - **history** with one `git log --first-parent` plus one `git cat-file
    --batch` stream per pinning file, scanned by a single regex over every
    target name — a 500-line feed costs one pass per revision, like one target.
  Measured: 2 targets over the whole home directory, 116 repositories replayed,
  1.45 s end to end.

  All seven ecosystems (npm/pnpm/yarn, Python, Rust, Ruby, PHP, Go, Java).
  `--no-history` skips the replay; `--json` / `--webhook` / `-o` as everywhere.

- **`postmortem ghost`** — does what npm serves match the source it claims?
  The attacks that hurt most put their payload only in the published tarball
  (event-stream's `flatmap-stream`, ua-parser-js, the xz release tarball): the
  repository everyone reviewed was clean, the artifact everyone installed was
  not, and every analyzer that reads the repo reads the clean half.

  For each npm dependency (direct by default, `--all` for transitive,
  `--package` for one), `ghost` fetches the registry tarball and checks out the
  repository at the commit npm recorded (`gitHead`) — or, without one, the
  release tag (`v1.2.3`, `1.2.3`, `name@1.2.3`, …). A monorepo is followed to
  the package's own directory. Every published file is compared with its
  source, and the analyzers run on **only the difference**; a finding whose
  evidence the source already contains (a URL a bundle copied from `src/`) is
  dropped. Each package gets one verdict:

  | verdict | meaning |
  |---|---|
  | `ghost` | the tarball carries code, or an install hook, the source does not explain — exits 1 |
  | `unverifiable` | no repo, private repo, or no commit/tag for the version — never counted as clean |
  | `rebuilt` | files differ (a build step ran), nothing in the difference is unexplained |
  | `identical` | every published file is byte-identical to the source |

  Build output is judged differently from hand-written code, because bundles
  legitimately inline code the repo never contains: in a package with a build
  step (a `build`/`prepack`/… script, a `Makefile`, a bundler or `tsconfig`
  config — at the package or the repo root) only high-severity findings count,
  and obfuscation only in the event-stream shape, code that *executes* a
  decoded blob. Vendored code (`compiled/`, `vendor/`) needs critical. Tuned on
  real projects: prettier's parsers (decode tables, no exec), next's
  `globalThis` polyfill (exec, no blob) and esbuild's generated `lib/main.js`
  (built from the root `Makefile`) are all `rebuilt`, while the event-stream
  payload still reads `ghost` inside a built package.

  A `gitHead` that the repository does not have is reported as a note: the
  version was published from a commit that was never pushed, or was
  force-pushed away.

  `--json` / `--webhook` / `-o` like every other command. Needs `git` and
  `tar` (both shipped with macOS, Linux and Windows 10+). The tarball is
  capped at 50 MiB and unpacked by `tar`, which refuses `..` and absolute
  member names; `git` never prompts for credentials and never fetches LFS
  objects. The scratch workspace under `~/.postmortem/ghost/` is deleted as it
  goes.

### Changed

- The "package.json found but no supported lockfile" warning names the
  directory it is about.

## [2.5.1]

Output parity for `system`: every command that emits JSON can now also write
it to a file.

### Added

- **`system -o/--output <FILE>`** — with `--json`, writes the forest to a file
  instead of stdout (`-` is stdout). Without `-o` it still prints to stdout, so
  existing pipes keep working; `-o` without `--json` is refused.
- **`system inspect --json`** — the focused subtree as JSON, same shape as
  `system --json`. With `--deep`, a JSON report replaces the Markdown one:
  per-dependency reputation plus, per cloned repo, its vuln count and
  **every** finding (the Markdown caps each repo at 50).
- **`system inspect -o/--output <FILE>`** — where the output goes. `-` is stdout.
  Defaults: stdout for the subtree, `postmortem-inspect-<pkg>.md` (`.json` with
  `--json`) for `--deep`.

### Changed

- JSON printed to stdout (`-o -`, `system --json`) now always ends with a
  newline.
- `system inspect --deep`'s "report written to" line moved to stderr, so
  `-o -` yields just the report on stdout.

## [2.5.0]

A performance release. No new detection surface, no flags, no output changes —
the same answers, measured against v2.4.0 on eleven real projects across five
ecosystems: identical dependency sets, identical exit codes, **not one finding
lost**. Three gained, and they are the point of the first fix below.

Measured on a 3 954-file Node project (M-series laptop, warm page cache, best
of three):

| command | v2.4.0 | 2.5.0 | |
|---|---|---|---|
| `scan` | 2.75s | 0.54s | 5.1× |
| `audit` | 2.70s | 0.53s | 5.1× |
| `scripts` | 2.68s | 0.54s | 4.9× |
| `system` (Homebrew) | 2.87s | 1.45s | 2.0× |
| `scan` of one 1 MiB minified bundle | 0.59s | 0.11s | 5.5× |
| `scan` of 12 002 small files | 2.72s | 1.12s | 2.4× |

### Fixed

- **IOC detection was quadratic on minified code, and blind to it.** For every
  match, `in_comment` walked back to the start of the line to see whether the
  match sat in a comment. A minified bundle is *one* line, hundreds of KB wide,
  and it yields thousands of matches — every `a.b` property access matches the
  domain pattern — so the walk ran once per match over the whole line. A single
  1 MiB bundle cost 0.59s of a 2.7s scan; same bytes with a newline every 200
  characters cost 0.10s.

  The backward scan is now capped at 4 KiB. Every line up to that width behaves
  exactly as before; past it the answer is `false`, which is also the *correct*
  answer — a `//` 200 KB earlier on a minified line is a protocol separator or a
  regex literal, never a comment opener. That was not a cosmetic distinction:
  because a single stray `//` made everything after it on the line read as a
  comment, **postmortem was discarding every URL, domain and address inside
  minified bundles** — which is exactly where an implant hides. The three new
  findings across the test corpus are all URLs inside one such bundle.

### Changed

- **One pass over the source tree instead of eight.** IOC, obfuscation and
  sensitive-API detection each walked the tree and read every file themselves,
  for the same files and the same bytes. On the 3 954-file project that came to
  8 traversals, 36 508 directory entries visited, and 15 025 `read_to_string`
  calls against 3 954 files on disk. The three are pure functions of
  `(path, text)`, so they now share one walk and one read, and run across a pool
  of scoped threads — the analysis was single-threaded end to end before this.

  What made three walks look natural was three identical copies of the `Lang`
  enum, one per analyzer, with identical variants and identical extension
  tables. They are now one enum in `analyze::util`, re-exported where the old
  paths were used.

- **The directory walk stopped paying for stats it already had.** Each entry
  cost an `is_file()` and a `metadata()` — two `stat` syscalls — on top of the
  `readdir` that had already reported the file type. The walk now uses the entry
  it was handed, and tests the name (free) before the one syscall it still pays,
  the `metadata` behind the 1 MiB size cap. The Dockerfile scan asked for *every*
  file and discarded the non-Dockerfiles itself, paying that syscall ~4 000 times
  per scan to keep a handful of paths; its name test moved into the walk.

  Symlinked files are still read. The old `is_file()` followed links; the entry
  the walk hands back does not, so the link is resolved explicitly. Without
  that, pnpm — whose `node_modules` is almost entirely symlinks into a
  content-addressed store — would have gone unscanned with no error anywhere.
  `follow_links(false)` is unchanged, so the walk still does not descend
  through linked directories and a link loop cannot hang it.

- **`system` runs its Homebrew queries concurrently.** `brew info`, `brew
  tap-info` and `brew outdated` are independent, and each is about a second of
  Ruby interpreter start-up; they ran end to end. So did the per-package `brew
  cat` that reads a third-party formula's install recipe. All of them now go out
  across a pool. The command was 100% blocked in `poll()` — waiting on
  subprocesses, computing nothing.

### Fixed (test data)

- **The Node test fixtures are back.** The `patch` commit before this one
  deleted all 28 vendored files under `tests/fixtures/*/node_modules/` — the
  `event-stream` / `flatmap-stream` tree the malicious-Node tests scan, and the
  licence and scope fixtures with it. Twenty integration tests had been asserting
  against an empty directory ever since, and no CI run happened between that
  commit and this one to catch it. Restored from the parent commit; the suite is
  770/770 again. This is exactly the accident `.gitignore` warns about above
  those paths: the fixtures *are* the test data, and a sweep of `node_modules`
  takes them out.

### Note

Findings from the shared content pass are sorted by location before they are
emitted. Worker threads finish in arbitrary order, and an unsorted report would
shift run to run — a moving diff in `--json` output and in the gate's baseline.

## [2.4.0]

### Added

- **`--image <ref>` on `scan`, `tree`, `audit` and `sbom`.** A container image is
  now a target the way a directory is. `docker create` + `docker export` flattens
  it into a temporary directory that is deleted when the command ends, and
  **nothing inside the image is ever executed** — the point is to read an
  artifact whose code you do not yet trust. Both of its layers land in one graph:
  every application found inside it, and the OS package database underneath them,
  so `risk:dep`, the gate, the SBOM and `--vulns` see the whole artifact instead
  of half of it. The application layer is the existing detection and parsers with
  a different root; the only new reading is the OS one.
- **The apk backend reads an alternate root.** It is the first of the OS backends
  to stop assuming the machine it runs on, which is what lets an Alpine-based
  image be inventoried from a macOS laptop with no apk installed. Verified
  against `apk info` inside the container: same 15 packages, no additions, no
  omissions. Debian and rpm images are detected and reported as *not examined*
  rather than silently contributing nothing.
- **Debian, Ubuntu and the rpm distributions read from an image too.** dpkg's
  database is text, so it is now *parsed* rather than queried through
  `dpkg-query` / `apt-mark` / `dpkg-divert`: those tools only ever describe the
  machine they run on, and reading the files they read is what lets a Debian
  image be inventoried from a macOS laptop that has never seen dpkg. rpm's
  database is a binary store, so it is read with `rpm --root`, which does need an
  `rpm` binary present — and says so plainly when there is none. Checked against
  each distribution's own tool on a stock base image: **identical package sets,
  no additions and no omissions**, on Debian 12 (88), Ubuntu 24.04 (92),
  AlmaLinux 9 (101), Rocky 9 (147) and Fedora 41 (124).
- **Where the rpm database lives is probed, not assumed.** `_dbpath` is a
  property of the rpm *doing the reading*: Fedora moved its database to
  `/usr/lib/sysimage/rpm` while RHEL 9 and its rebuilds keep `/var/lib/rpm`.
  Reading an AlmaLinux image from a Fedora machine with the default therefore
  found an empty directory and reported **zero packages** — a silent, confident,
  wrong answer, and the worst failure a scanner has.
- **podman and nerdctl join docker** as image acquisition runtimes; whichever is
  on `PATH` is used. podman matters because it is the default on Fedora and RHEL,
  where Docker is often absent entirely. Apple's `container` is deliberately not
  supported: its `export` materialises a root filesystem only once the container
  has been *started*, and starting an image is precisely what a tool built to
  read untrusted artifacts must never do.
- **Dockerfiles are analyzed by `scan`.** A Dockerfile is the same object the
  `system` backends already read for Homebrew formulae, PKGBUILDs and maintainer
  scripts — a build recipe whose every instruction runs as root — except that it
  is the one recipe nearly every project keeps in its own repository, where a
  lockfile scanner never looks. Flagged: a base pinned by tag rather than digest,
  a remote script piped to a shell, `ADD` from a URL, a credential in `ENV`/`ARG`,
  verification switched off, and no `USER` instruction. A `FROM` naming an earlier
  stage of the same file is not an unpinned base, and a valueless `ARG NPM_TOKEN`
  bakes nothing in; neither is flagged.
- **`tree --image <ref> --layers` stacks the image itself and attributes every
  package to the build step that introduced it.** Acquisition goes through `save`
  rather than `export`, so no container is created at all, and each layer carries
  the instruction from the image's own build history. The result is a report that
  names the line to change: not "this image contains a vulnerable curl" but
  "curl entered at `RUN apt-get install -y --no-install-recommends curl`". It
  costs roughly twice the image's size in scratch space, which is why it is
  opt-in. Whiteouts are applied in order, so a file the author deliberately
  deleted in a later layer stays deleted — verified end to end against the
  runtime's own flattening: identical package sets on Alpine, Debian, Ubuntu and
  a purpose-built three-layer image.
- **Credentials an image deleted but still ships are found.** A layer does not
  delete anything: it records that a path should be hidden, and the file goes on
  living in the layer below, in a blob that ships with the image. So the usual fix
  for a leaked build secret — `RUN npm ci && rm /root/.npmrc` — removes nothing.
  The flattened filesystem is clean, every scanner that looks only at the
  flattened filesystem says so, and anyone who can pull the image reads the token
  back out with `tar`. `--layers` on `scan` and `audit` reports it as critical,
  naming both the build step that added the file and the one that hid it.
  Replacing a file counts too, since a sanitised config copied over a real one
  hides just as little.

  Two filters keep it quiet: the path has to look like somewhere credentials live,
  and the **content** has to look like a credential. On a purpose-built image
  carrying four deleted files, the `.npmrc` with a real token and the SSH private
  key are reported; the `.pem` holding a public certificate and the `.env` holding
  only `APP_ENV=prod` are not. On stock `debian`, `ubuntu` and `node:20-alpine`,
  nothing is reported at all. Without `--layers` the check cannot run, and the
  report says so rather than looking clean of a class of finding nobody looked for.
- **`--layers` works on `scan` and `audit`**, not only on `tree`.
- **The image's own configuration is analyzed.** A Dockerfile is only available
  to whoever holds the repository; the config is available to anyone who can pull
  the image, and it is what actually ships. `scan --image` and `audit --image` now
  report a credential set in `Env` or `Labels` (critical — in a pushed image that
  is a leaked secret readable by everyone with pull access, and deleting the file
  later does not take it back out of the config), a start command that fetches a
  remote script and pipes it to a shell (high — it runs on every start of every
  container from the image), and a main process running as root (low). The rules
  are shared with the Dockerfile analyzer rather than restated, so a recipe and
  the artifact it built cannot be judged by different standards. On stock
  `alpine`, `debian`, `node:20-alpine` and `distroless`, the only finding is the
  root one, which is true of all four.
- **Credential-name matching now works per segment rather than by substring.**
  `contains("auth")` fired on `AUTHOR_NAME`, and a check that cries wolf on an
  author's name is a check people switch off.
- **Distroless images are inventoried.** They keep one dpkg stanza per package
  in `var/lib/dpkg/status.d/` and have no `status` file at all, so postmortem
  reported the images people pick *for* their small attack surface as containing
  no packages whatsoever. Both layouts are read now; `gcr.io/distroless/base-debian12`
  comes back with its 7 packages, matching its stanzas exactly.
- **`diff` compares two container images.** An `image://<ref>` on either side
  compares built artifacts instead of source trees, which is the review a lockfile
  diff cannot give you: the OS layer moves underneath the application, and that is
  where compromises land. A source tree on one side and an image on the other
  works too, and answers what the build added on top of what the project declares.
- **Vulnerability intelligence spans both layers of an image.** Lockfiles go
  through the mlab SBOM scan, OS packages through the OSV route `system --vulns`
  already used, and the OS release is read from the **image's** `etc/os-release`.
  A release cannot fall through to the scanning machine's: matching an Alpine
  image against the host's Debian advisories would be confidently wrong, so an
  image with no release file reports that it could not be matched.

### Changed

- **The tree hid packages nothing depends on.** Roots were the direct
  dependencies, falling back to parent-less nodes only when *nothing* was marked
  direct. A package that was neither declared direct nor reachable from one
  rendered nowhere at all, while still being counted, scanned and exported — the
  tree quietly understated what was installed. Roots are now the direct
  dependencies *and* anything nothing else depends on. Real data produces this:
  Alpine's `ssl_client` has no reverse dependency in the apk database, and a
  package sitting in an image with no manifest naming it has no parent either.
- **A signal whose premise could not be checked is reported but not scored.**
  Inside an image no package can be shown to come from a third party, so install
  scripts and rpm scriptlets are still statically analyzed — reading an untrusted
  artifact and looking at none of the code it runs would be worse — but their
  findings arrive at `Info` with no risk points and an `[unattributed source]`
  tag. Those analyzers were calibrated on untrusted install code, and a URL in a
  distribution's own maintainer script is how the distribution works: scoring
  them took a stock `debian:12` to 60/100. It now scores 20.
- **`dpkg-query` counted packages that are not installed.** A package removed but
  not purged keeps a `deinstall ok config-files` stanza, and it was entering the
  graph — and the vulnerability scan — despite shipping no code. Only packages in
  state `installed` are now reported.
- **Diagnostics gained an `info` kind**, for facts about how a scan was obtained
  rather than holes in it. The platform a multi-arch reference resolved to is one
  — worth carrying into `--json`, but not something that should drag an `audit`
  verdict down the way an unparsed lockfile does.
- **`postmortem.conf` and the `[gate]` policy are read from the working directory
  when the target is an image**, never from inside it. A configuration file
  shipped in someone else's image must not be able to suppress findings about
  that image.

### Fixed

- **`--image` failed outright on an image that declares no command.** Acquisition
  goes through `create`, and `create` refuses an image with neither `Cmd` nor
  `Entrypoint` — which is exactly what a distroless or scratch-derived base looks
  like. A placeholder argv is passed now; nothing is ever started, so it is never
  resolved or run.
- **The Linux release binaries would not start on Debian 12 or Ubuntu 22.04.**
  They were linked on `ubuntu-latest` — 24.04, glibc 2.39 — and a glibc binary
  never runs against a glibc older than the one it was built with. The two GNU
  targets are pinned to 22.04, which lowers the floor to glibc 2.35.

## [2.3.1] - 2026-08-27

### Added

- **Webhook authentication.** `--webhook` could only reach a collector that
  accepted anonymous requests. It now carries a credential: `bearer`, `basic`,
  or an arbitrary header name — `X-API-Key`, and whatever else a collector
  expects. The credential is **never a command-line argument**: `ps` shows it to
  every user on the machine, shells record it, and CI prints the command it ran.
  It comes from the environment or from `config.yml`, like the registry tokens.
  A scheme configured with no credential behind it is an error rather than a
  silent anonymous POST, and the credential is applied after the configured
  `headers`, so a stray entry there cannot quietly replace it with something
  weaker.
- **Windows binaries, a Scoop bucket, and a signed apt repository.** Releases
  publish Windows zips alongside the macOS and Linux tarballs, `scoop bucket add
  postmortem` installs them, and Debian and Ubuntu install from `apt.mlab.sh`.
  The repository is signed and the key fingerprint is published in the README,
  so it can be checked before the repository is trusted.

### Changed

- **A credential over plain HTTP is refused outright**, not warned about.
  Sending the report itself in clear text is a trade-off a deployment may
  accept; handing a bearer token to everything on the path is not one, and no
  scan is worth it. A collector on the loopback address stays exempt.
- The UTF-16LE base64 encoder the Windows backend uses to drive PowerShell moved
  into `encoding`, where basic authentication shares it rather than growing a
  second copy.

## [2.3.0] - 2026-08-26

### Added

- **`system` runs on Windows.** A Windows machine has no single package
  manager, so the backend reads every layer and merges them into one inventory:
  WinGet, MSIX/AppX, Chocolatey, Scoop, and everything Add/Remove Programs
  records — including the software no manager claims. On top of the inventory it
  reads what the machine actually *runs*: auto-start entries, scheduled tasks,
  services and drivers, image hijacks and BITS jobs, and the privilege posture
  (UAC, LSA, `PATH` and ACL weaknesses, Defender policy, firmware) — with
  network posture, meaning the hosts file, proxies, DNS and root CAs, under
  `--deep`. Every binary is checked against its Authenticode signature,
  calibrated around the fact that Microsoft ships `Developer`-signed packages of
  its own. All of it shells out to tools already present on the machine; no
  Windows-specific crate is pulled in.
- **Provenance signals beyond npm.** The release-history comparison behind
  `dormant-release`, `new-publisher`, `provenance-removed`, `fresh-release` and
  `newborn-package` was npm-only. crates.io and PyPI publish a history too, and
  now feed the same signals. Rust gets five of them for **no additional
  request**: the crate record already fetched for the repository and the license
  carries every version, with `created_at`, `published_by` and `trustpub_data`
  — Trusted Publishing, crates.io's equivalent of an npm attestation. Python
  gets the three time-relative ones from one further call to the name-only
  project document, because the version-pinned one postmortem fetches (a licence
  is per-version) carries no release map.
- **Maintainer sets for Python.** PyPI's `ownership.roles` names every account
  that can publish, so `tree --human` and `why --blast` now attribute Python
  packages instead of counting them as unattributed.

- **Typosquat detection for Maven, and a real corpus for Go.** The corpus
  generator ranked every registry by download count, but ecosyste.ms returns
  `downloads: null` for Go and Maven — so neither was ever in its target list.
  Go ran on 59 hand-curated module paths and Java had no corpus at all. Both are
  now built from `dependent_packages_count`, which ranks them sanely
  (`golang.org/x/sys`, `junit:junit`, `guava` at the top): Go goes from 59 to
  1 207 paths and Maven gets 1 200 `group:artifact` coordinates.

  Maven is not Packagist with another separator, and the rules say so. A name
  that carries its own version is not a near-miss of itself (Scala's `_2.12` /
  `_2.13`, `retrofit` → `retrofit2`, `kotlin-stdlib-jre7` vs `-jre8`), and two
  coordinates sharing a groupId are siblings rather than impostors, because
  Central verifies a groupId against a domain its publisher controls. The
  "same name, other vendor" rule stays off there — an artifactId is unique only
  within its group. Both rules apply to Go for the same reasons
  (`gopkg.in/yaml.v1` vs `.v3`; `github.com/aws/…/service/sqs` vs `sts`).
  Measured against 1 200 legitimate packages ranked just below each corpus:
  0 false positives on Maven, 2 on Go, down from 65 and 11 before the rules.
- **Fixed: a Go module path with a capital letter was flagged as a typosquat of
  itself.** 67 of the popular paths carry one (`github.com/BurntSushi/toml`,
  `Azure`, `Microsoft`) and the input was lowercased while the corpus was not,
  so the membership test missed and the name came back one edit from itself.
- **Two install-time execution paths npm runs and its own flag does not record.**
  A dependency npm builds locally — a `git+`, `file:`, `link:` or
  remote-tarball source — also runs its `prepare` on the installing machine, and
  a package with a `binding.gyp` and no install script of its own gets
  `node-gyp rebuild` synthesised for it. npm gates both behind `allowScripts`,
  but computes `hasInstallScript` as `preinstall || install || postinstall`
  alone, so `scripts` — the command whose job is to help you decide what to
  approve — was silent on exactly the packages npm was asking about. Both now
  appear in `scripts` and `scan`. A **registry** dependency's `prepare` stays
  unreported: it ran at publish time on the publisher's machine, and
  `"prepare": "tsc"` is half of npm.
- Which lifecycle scripts count as install-time now lives in one place rather
  than three diverging lists.

### Changed

- **A signal that could not be evaluated is no longer reported as clean.** The
  verdicts became tri-state: the anomaly, its absence, and *this registry does
  not publish what the comparison needs*. A single `false` covering the last two
  was harmless while one ecosystem was involved; across three it would have
  implied checks nobody ran. `install-script-added` stays npm's alone (no other
  registry records what a package runs at install time), `new-publisher` is
  unanswerable on PyPI (no per-release uploader), and PyPI's PEP 740
  attestations need a per-file request that is not made — all three now read as
  unevaluated rather than clean. The full matrix is in the online-resolution
  documentation.
- **`main.rs` and `resolve.rs` were split up.** `main.rs` had grown to 2 489
  lines holding every command's orchestration and rendering, and `resolve.rs` to
  2 369 holding repository identity, registry reads, history reads, scoring and
  the network layer at once. Both were the files any further work on provenance
  had to touch. `main.rs` is now dispatch only, with one module per command
  under `cmd/` and the shared work in `cmd::common` / `cmd::gate_policy`;
  `resolve` became a module split by concern (`repo`, `registry`, `history`,
  `signal`, `net`). No behaviour changed: the code moved verbatim, and each
  test moved next to what it tests.
- **Cache record format 4 → 5**, for that shape change. Entries written by 2.2.0
  and earlier are refetched on first use: no action needed, the first online run
  is simply slower.

## [2.2.0] - 2026-08-18

The largest release so far: eight new commands, and a pass over every existing
one. The theme running through it is that **postmortem now tells you what it
does not know** — a graph it could not fully resolve, a script it has not read,
a license it could not determine, and a gate it could not evaluate all say so
explicitly instead of reporting a clean result.

### Added — new commands

| Command | What it does |
|---|---|
| `licenses` | License inventory across the graph, with a deny / allow / fail-on-unknown policy. SPDX normalization and aliasing. |
| `fix` | Turns the vulnerability report into the change that clears it: minimum upgrade target, direct command, or override snippet. Never writes to a manifest. |
| `scripts` | Which dependencies execute code at install time, whether each is approved, and what its script actually does. Reads npm 11.17's native `allowScripts` approvals. |
| `hook` | Installs a git pre-commit hook that scans staged dependency changes. Detects and refuses to clobber a foreign hook. |
| `watch` | Re-scans whenever a lockfile changes. No file-watching dependency — polling on size and mtime. |
| `timeline` | Lays a package's release history out in order: maintainer handovers, install scripts appearing, repository moves. |
| `allowlist` | Every suppression the project declares, with how long each has left to run. `--expired` lists the lapsed ones. |
| `ci` | Prints a ready-to-commit pipeline for GitLab CI, Azure DevOps, Jenkins or GitHub Actions. |

### Added — existing commands

- **`tree --human`** — the maintainer graph: which accounts control the largest
  share of your tree, measured by what a compromise of each would reach.
  Concentration is a set union, not a sum, so overlapping reach is not
  double-counted.
- **`why --blast`** — blast radius. Separates what a package's *position* in the
  graph would expose (a ceiling) from what its current code is observed to do
  (a floor).
- **`diff` takes a GitHub PR URL** — `postmortem diff https://github.com/o/r/pull/42`
  fetches both sides and diffs them. Only manifests are downloaded, and always
  from the base repository even when the PR comes from a fork.
- **`diff` assesses risk and vulnerabilities**, not just set membership: what a
  change *introduces*, not merely what it adds.
- **`--omit dev|optional`** on `scan`, `tree` and `audit`. Scope is propagated by
  reachability, so a package that also ships in production is never dropped.
- **`--gitlab`** on `tree` and `audit` — a native GitLab Dependency Scanning
  report. GitLab does not read SARIF; publishing SARIF there yields a green
  pipeline with an empty security widget.
- **`tree --html`**, and machine output (`--json`) for `audit`, `why` and `diff`.
- **The CI gate now applies to `audit`**, sharing `tree`'s `[gate]` policy and
  threshold flags.
- **`cache` gained actions** — `info`, `path` and `prune`.
- **Corporate networks**: a `[network]` block in `postmortem.conf` for proxies,
  `no_proxy`, and internal registry/host endpoints. Deliberately configuration
  only — not CLI flags, not environment variables.
- **Typosquatting corpus expanded** across every ecosystem.

### Changed

- **The on-disk cache is now versioned.** Every record is wrapped in an envelope
  carrying a format version (currently 4); a record whose version does not match
  is treated as a cache miss and refetched. Previously a cached record written by
  an older postmortem was deserialized against the newer shape, and because serde
  defaults a missing `Option` field to `None` rather than failing, a field added
  after the record was written silently read as absent — a stale cache could
  report "no license", "no fix", "no maintainers" indefinitely. Caches written by
  2.1.2 and earlier carry no envelope and are refetched on first use: no action
  needed, the first online run is simply slower.
- **`scan --json` schema version 2 → 3.** Findings now carry dependency scope
  and license fields, and the report carries diagnostics.
- **Suppressions are unified and expirable.** `[[ignore]]` rules accept an
  `expires` date; a lapsed rule stops suppressing and is reported rather than
  silently ignored.
- `help` was rewritten to group commands by the question they answer.

### Fixed

- **`audit` never applied `postmortem.conf`.** It was the third command
  bypassing project policy; all three now load it.
- **The fix target was silently dropped on one of two advisory parse paths**, so
  `fix` could report "no known fix" for an advisory that had one. The
  version-less code path was removed entirely so no path can lose it again.
- **Typosquatting false positives.** Scoped names such as `@babel/core` were
  matched on their last segment only, flagging `@babel/core` as a typosquat of
  `cors`. Full names are now checked for corpus membership, and scoped names
  only match on verbatim reuse. On a real project: 9 false positives → 0.
- **`why --blast` claimed "runtime only" without evidence** when dependency code
  was not present to scan. It now reports the trigger as unknown.
- **An incomplete dependency graph is now a diagnostic**, not a silent success.
  Go and Java are marked as flat graphs, and Go `replace` directives are
  surfaced.
- `wiki/Configuration.md` documented a `[[suppress]]` table that does not exist;
  the real table is `[[ignore]]`, and with `deny_unknown_fields` a copy-paste
  from the docs failed.

### Notes

- `postmortem ci` templates pin the release matching the binary that printed
  them, so a generated pipeline can never reference a version that does not
  exist.
- The `github-action` `version` input now defaults to `v2.2.0`.
- Test suite grew from 224 to 516 tests.

## [2.1.2] - 2026-08-16

- Homebrew formula and release packaging fixes.

## [2.1.1] - 2026-08-05

- Source-code security scanning.
- System security auditing improvements.
- gochi companion updates.

## [2.1.0] - 2026-08-04

- `diff` and `sbom` commands (CycloneDX 1.5).
- OS package manager backends: apt/dpkg, dnf/rpm, pacman/AUR, Nix, and apk.
- IOC detection.
- Lua and shell script scanning.
- Test and fixture directories excluded from the default scan.

## [2.0.1] - 2026-08-04

- GitHub Action fixes.

## [2.0.0] - 2026-08-04

- Initial 2.x release.

[2.3.1]: https://github.com/mlab-sh/postmortem/releases/tag/v2.3.1
[2.3.0]: https://github.com/mlab-sh/postmortem/releases/tag/v2.3.0
[2.2.0]: https://github.com/mlab-sh/postmortem/releases/tag/v2.2.0
[2.1.2]: https://github.com/mlab-sh/postmortem/releases/tag/v2.1.2
[2.1.1]: https://github.com/mlab-sh/postmortem/releases/tag/v2.1.1
[2.1.0]: https://github.com/mlab-sh/postmortem/releases/tag/v2.1.0
[2.0.1]: https://github.com/mlab-sh/postmortem/releases/tag/v2.0.1
[2.0.0]: https://github.com/mlab-sh/postmortem/releases/tag/v2.0.0
