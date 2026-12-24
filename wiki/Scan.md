# `postmortem scan`

Static analysis of your dependency graph for **malicious code patterns**. Reads
lockfiles + on-disk package sources; makes **no network calls**.

```bash
postmortem scan <paths>... [options]
```

Multiple paths are scanned in sequence. Machine formats (`--json` / `--html` /
`--sarif` / `--webhook`) require a single path.

## What it looks for

Each finding has a **severity** (`info` → `critical`) and a **category**:

| Category | Detects |
| --- | --- |
| `ioc` | Indicators of compromise - hard-coded IPs, bare/suspicious domains, exfil URLs. |
| `obfuscation` | Encoded/packed payloads, eval chains, and other obfuscation tells. |
| `install_hook` | `preinstall`/`install`/`postinstall` lifecycle scripts that run on install. |
| `sensitive_api` | Calls to sensitive APIs (process spawning, filesystem, network). |

Findings can carry an `--enrich` deep-link into mlab.sh (WHOIS / passive DNS /
abuse) - **links only, no HTTP is made**.

See [Source-code scanning](Source-Code-Scanning) for the full analyzer ×
language coverage matrix.

## Code that was not scanned

No findings only means something where there was code to read. When none of an
ecosystem's packages could be read, the scan says so instead of "clean", with a
`code_not_scanned` diagnostic in the terminal, `--json`, `--html` and
`--sarif` (as a tool notification, not an alert):

- the packages are not installed (no `node_modules`, no virtualenv, an empty
  cargo registry or module cache) - install them and scan again;
- postmortem has no analyzer for that ecosystem's packages: .NET, Java, Swift,
  Dart, Elixir, Haskell, R, Julia, Conda, Conan, vcpkg, JSR. For .NET, Java and
  C / C++ the project's own source is still scanned.

When only some packages are missing (often builds for another platform), an
`info` diagnostic gives the count. The exit code does not change.

## Options

| Flag | Description |
| --- | --- |
| `--json` / `--html` / `--sarif` | Emit a machine format instead of the terminal view. SARIF feeds GitHub Code Scanning. |
| `--webhook <URL>` | POST the JSON report to a collector instead of printing it - see [Configuration](Configuration). With `--html` or `--sarif`, that file is written too. |
| `-o, --output <FILE>` | Write to a file (`-` forces stdout). Defaults to stdout when it is redirected, and to `postmortem-report-[date].<ext>` on a terminal. |
| `--severity <SEV>` | Minimum severity that trips a non-zero exit (CI gate). Default: `high`. |
| `--baseline <FILE>` | Report, and gate on, only the findings absent from a prior `scan --json`. See [Only new findings](#only-new-findings). |
| `--details` | Terminal only: one line per finding. By default critical and high findings have their own line, and the others are grouped into one line per package. |
| `--min-severity <SEV>` | Hide findings below this severity from the report. |
| `--skip-category <C,...>` | Hide whole categories (`ioc`, `obfuscation`, `install_hook`, `sensitive_api`). |
| `--allow-test-files` | Report IOC findings inside test/fixture directories too. Off by default: test code routinely embeds fake IPs, URLs, and domains that are pure noise. |
| `--skip-analyze` | Emit only the SBOM (dependency inventory), no analysis. |
| `--no-deps` | Terminal only: omit the dependency table, show findings only. |
| `--enrich` | Attach mlab.sh investigation links to IOC findings. |
| `--config <FILE>` / `--no-config` | Point at a `postmortem.conf`, or disable its auto-loading. See [Configuration](Configuration). |
| `--omit <dev\|optional>` | Drop a dependency set. Repeatable. A package reachable from production is always kept — see [Dependency scopes](Dependency-Scopes). |
| `--no-progress` | Disable the animated progress UI. |

## Only new findings

```bash
postmortem scan . --json -o scan-baseline.json     # record what is there today
postmortem scan . --baseline scan-baseline.json    # report and fail on the rest
```

A finding is known when the baseline holds one with the same package, severity,
category, detail, evidence and file. The line, the package's version and the
place it is installed do not count, so the file can be recorded on one machine
and used on another. An obfuscated file that changes is reported again.

The number of findings left out is an `info` diagnostic in every format. To
refresh the baseline, record it again **without** `--baseline`. One path at a
time, and not with `--image`. `tree` and `audit` have their own
[baseline](CI-Gate#diff-mode-baseline), made from `tree --json`.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Scanned; nothing at or above `--severity`. |
| `1` | A finding met or exceeded `--severity` (gate tripped). |
| `2` | No supported ecosystem was found at any path, a path does not exist, or any other error. |

## Suppressing findings

Drop a `postmortem.conf` (TOML) in the project to suppress known-accepted
findings; it is auto-loaded unless `--no-config` is set. See
[Configuration](Configuration).
