# `postmortem tree`

Reconstruct and render the **dependency forest** from your lockfiles. Offline by
default; `--online` and `--vulns` are opt-in network steps.

```bash
postmortem tree <paths>... [options]
```

## Offline (default)

Builds the recursive dependency graph straight from the lockfiles - the same
parsers `scan` uses - with diamond/cycle dedup (`(*)`) and depth control. See
[Ecosystems & Hosts](Ecosystems-and-Hosts) for the supported lockfiles, and each
ecosystem's page for its quirks: [Node](Node) · [Python](Python) · [Rust](Rust) ·
[Ruby](Ruby) · [PHP](PHP) · [Go](Go) · [Java](Java).

```bash
postmortem tree . --depth 2
```

```
my-project (node)
├── express@4.18.2
│   ├── accepts@1.3.8
│   └── ...
└── ...

312 nodes · 24 direct · 288 transitive · depth 6 · 41 deduped
```

## `--online` - source-repo reputation

Resolves each dependency to its source repository and pulls reputation stats
(stars, age, last activity, archived), producing a **`(risk:dep)`** score per
node. Full details in [Online resolution](Online-Resolution).

```bash
postmortem tree . --online              # (risk:dep) + flags + gochi recap
postmortem tree . --online --languages  # + repo language / breakdown
```

## `--vulns` - known vulnerabilities

Scans the lockfile against the mlab SBOM API (`vuln.mlab.sh`, OSV/GHSA/CVE) and
lists advisories per package, worst-severity first. Independent of `--online`.

Every advisory lookup goes through vuln.mlab.sh. Lockfiles it reads are uploaded
as is (npm, yarn, pnpm, Cargo, poetry, uv, Pipfile, requirements, composer,
Gemfile, go.sum, pom.xml, gradle.lockfile, packages.lock.json, pubspec.lock, mix.lock); the rest are
parsed locally and sent as OSV coordinates (`go.mod` without `go.sum`, a
`.csproj` alone, SwiftPM's `Package.resolved`, `build.sbt` and `project.clj` as
`Maven`, Haskell as `Hackage`, `renv.lock` as `CRAN` / `Bioconductor`,
`Manifest.toml` as `Julia`, the npm / PyPI packages of `bun.lock`, `deno.lock`
and conda files, Conan as `ConanCenter` - nearly
empty in OSV). CocoaPods, vcpkg and Perl have no OSV ecosystem (nor do JSR and conda packages): they are reported as
unassessed.

```bash
postmortem tree . --vulns
postmortem tree . --online --vulns      # reputation + CVEs together
```

## Options

| Flag | Description |
| --- | --- |
| `--depth <N>` | Limit the tree to N levels below each root. |
| `--human` | Show the maintainer graph instead of the tree. Needs `--online`. |
| `--online` | Resolve source repos + reputation/provenance signals (network). |
| `--languages` | With `--online`, add each repo's language breakdown (one extra cached call/repo). |
| `--vulns` | Query known vulnerabilities via `vuln.mlab.sh` (network). |
| `--json` / `--sarif` / `--html` | Emit the resolved forest as JSON, SARIF for Code Scanning, or a self-contained HTML report. One target only, unless `--allow-multiple`. |
| `--allow-multiple` | Allow `--json`/`--sarif` with several targets - **the output shape changes**, see [Several targets](#several-targets). |
| `-o, --output <FILE>` | Output file (`-` = stdout). Defaults to stdout when it is redirected, and to a dated file on a terminal. |
| `--omit <dev\|optional>` | Drop a dependency set. Repeatable. A package reachable from production is always kept — see [Dependency scopes](Dependency-Scopes). |
| `--no-progress` | Disable the animated progress UI. |
| **Gate flags** | `--max-risk` `--max-dep` `--max-high` `--max-sus` `--max-vulns` `--fail-on-vuln` `--allow` `--baseline` `--config` - see [CI gate](CI-Gate). |

## Targets: directories and pinned lockfiles

A target is either a **project directory** - only that directory is inspected,
there is no recursion into subprojects - or an explicit **manifest/lockfile**:

```bash
postmortem tree packages/api/yarn.lock
```

Pinning a file selects one ecosystem, and one **lockfile flavor** when several
coexist. This matters because a directory picks a single lockfile per ecosystem
by a fixed priority (`package-lock.json` › `npm-shrinkwrap.json` ›
`pnpm-lock.yaml` › `yarn.lock`; `poetry.lock` › `Pipfile.lock` ›
`requirements.txt`; `pom.xml` › `gradle.lockfile`) - so a stale
`package-lock.json` left next to your real `yarn.lock` silently wins. Pinning the
file settles it.

The parent directory still supplies the manifest (`package.json`, `Cargo.toml`,
…), so direct-vs-transitive classification is unaffected, and it stays the tree
`root` and the place `postmortem.conf` is looked up.

## Several targets

`tree` takes any number of targets and resolves them in sequence; the
[gate](CI-Gate) trips if **any** of them trips. This replaces a CI build matrix
for a monorepo:

```bash
postmortem tree packages/api packages/web services/worker/go.mod \
  --online --max-high 0
```

The terminal view renders each target as it goes. Machine formats stay
**single-target by default** - `--json` keeps emitting one bare tree object, the
shape every existing consumer expects. Passing several targets with
`--json`/`--sarif` is an error until you opt in with `--allow-multiple`, which
**changes the output shape**:

| Format | Without the flag | With `--allow-multiple` |
| --- | --- | --- |
| `--json` | one `Tree` object | an **array** of `Tree` objects (always, even for one target) |
| `--sarif` | one `runs[]` entry | one `runs[]` entry **per target**, each with its own `SRCROOT` |

Multi-run SARIF is valid 2.1.0 and GitHub Code Scanning ingests it as a single
upload, so a monorepo needs one gate job, not one per package.

A target that cannot be read - a typo, a lockfile with no manifest beside it, a
file that isn't a manifest at all - is a **configuration error (exit 2)**, never
a silently skipped one. A green build must mean everything was checked.

## `--human` — the maintainer graph

A dependency tree is usually read as a list of packages, but packages are not
what gets compromised — **accounts** are. One phished maintainer publishes to
every package they own, and everything downstream inherits it.

```bash
postmortem tree . --online --human
```

```
maintainer graph  .

  466 package(s), 465 with a known maintainer, 1 without

   REACH  MAINTAINER                   OWNS  SHARE
     125  sindresorhus                   59  27%
     100  isaacs                         39  21%
      72  qix                             6  15%
      ...
      46  dfcreative                      1  10%

  3 account(s) control 189 of 466 packages (41%)

(T_T)  one compromised account at the top reaches 125 package(s)
```

### Reach, not the package count

Each account is measured by **reach** — everything that transitively depends on
any package it controls — not by how many packages it owns. Look at the two ends
of that table: `qix` owns 6 packages and reaches 72; `dfcreative` owns **one**
and reaches 46. Owning a package everything depends on beats owning fifty
leaves, and only reach shows it.

### The headline is a union, never a sum

Reaches overlap heavily — two accounts on the same package each reach everything
above it. "3 accounts control 41%" is the size of the **union** of their reach,
computed as a set. Adding the three numbers would give 297 of 466 and be
meaningless.

### Coverage is part of the answer

Maintainer sets are free only where the registry document postmortem already
fetches carries them:

| Ecosystem | Maintainers | Cost |
| --- | --- | --- |
| **npm** | packument `maintainers` | free — already fetched for provenance |
| **Packagist** | package `maintainers` | free — already fetched |
| **PyPI** | project JSON `ownership.roles` (Owner and Maintainer alike — both can publish) | free — already fetched for provenance |
| crates.io, RubyGems | would need another call per package (`/owners`) | not queried |

Packages with no attribution are counted and reported:

```
⚠ 1 package(s) have no maintainer data (node), so the real concentration
  can only be higher than shown
```

A concentration figure over a half-attributed tree means something very
different from the same figure over a fully-attributed one, so the gap is stated
rather than hidden. Note the direction of the error: unattributed packages can
only *add* to someone's reach, never subtract, so the number shown is a floor.

Needs `--online`; `--json` works alongside it.

## `--html` — the shareable report

A single self-contained file, no external assets, no JavaScript. Where
[`scan --html`](Scan) reports *findings in code*, this reports *packages and
their provenance* — so the main table is the flagged packages, worst-first, with
the source repo each resolved to and the signals it raised:

```bash
postmortem tree . --online --vulns --html -o report.html
```

| Section | Contents |
| --- | --- |
| Summary cards | dependencies, direct / transitive, max depth, worst risk, high-risk count, vulns |
| Diagnostics | present only when the graph is incomplete |
| Flagged packages | severity, package, source repo (+ stars), `risk`, `dep`, the signals raised |
| Vulnerabilities | severity, package, advisory id, summary |
| Full forest | the whole tree, collapsed by default |

Sections that depend on an opt-in flag **say so** rather than rendering an empty
table: without `--online` the flagged-packages section reads "Not assessed —
re-run with `--online`", because an empty table would read as "we looked and
found nothing".

With `--allow-multiple`, one page per target is concatenated.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Resolved; no active gate tripped. |
| `1` | A [CI gate](CI-Gate) threshold was exceeded. |
| `2` | No supported ecosystem was found, or a target was unusable / the gate was misconfigured. |

## JSON output

`--json` emits the serializable `Tree`/`Node` model (repo, stars, signals,
severity, `risk`/`dep`, language) - the foundation for feeding the graph into
downstream tooling, or as a `--baseline` for the diff gate.
