# Source-code scanning

The **content analyzers** read package/dependency source files and flag malicious
or suspicious code. They power [`scan`](Scan) and the deep audit of
[`system inspect --deep`](Homebrew#inspect-a-single-package).

> These analyzers are a fast, offline first pass: pattern- and entropy-based
> checks over the files they reach. For a broader and more detailed scan of
> source code, use [inkdex](https://inkdex.mlab.sh).

## What each analyzer detects

| Analyzer | Looks for |
| --- | --- |
| **IOC** | Indicators of compromise in source - hard-coded IPs, suspicious/bare domains, exfil URLs, wallet addresses. Language-agnostic (text + allowlists). One URL/domain finding per (package, host). A file holding 500+ domain names is reported once, as a Low `domain list`. Bitcoin addresses must pass Base58Check. Wallet addresses and URLs in comments are skipped. |
| **Obfuscation** | High-entropy blobs, long `\xNN`/`\uNNNN` runs, base64 blobs, and per-language markers (`eval()`, base64 decode, `include_bytes!`, inline asm, `pack/unpack`, …). |
| **Sensitive-API** | Dangerous primitives per language - process spawning, raw sockets, dynamic loading, HTTP clients. Also EtherHiding markers (`eth_call` — C2 fetched from a smart contract). |
| **Install-hooks** | Install-time code execution (see below) - ecosystem-specific, not language-generic. |
| **IDE / agent hooks** | Autostart that runs code without an install: `.vscode/tasks.json` (`runOn: folderOpen`), `.claude`/`.cursor` `settings.json` (`SessionStart`), dropped loaders, and Python `.pth` files that execute at interpreter startup. |
| **Behaviour** | High-signal malicious objectives with tight, rarely-legit markers: credential/secret harvesting (cloud-metadata, `~/.aws`/`.ssh`/`.npmrc`, TruffleHog), self-propagation/worm (writing `.github/workflows`, minting npm tokens), persistence (LaunchAgent/systemd/cron/Run-key), paste/webhook exfil. |
| **GitHub Actions** | Workflow risk in `.github/workflows/*.yml` — see [GitHub Actions](GitHub-Actions). |

## Language coverage

| Language | Extensions | IOC | Obfuscation | Sensitive-API |
| --- | --- | --- | --- | --- |
| JavaScript / TypeScript | `js mjs cjs ts` | yes | yes | yes |
| Python | `py` | yes | yes | yes |
| Rust | `rs` | yes | yes | yes |
| Ruby | `rb` | yes | yes | yes |
| PHP | `php` | yes | yes | yes |
| Go | `go` | yes | yes | yes |
| Java / Kotlin | `java kt` | yes | yes | yes |
| C# / F# / Visual Basic | `cs csx fs fsx vb` | yes | yes | yes |
| C / C++ | `c h cpp cc cxx hpp hh hxx` | yes | yes | yes |
| Perl | `pl pm t` | yes | yes | yes |
| Shell | `sh bash zsh ksh` | yes | yes | yes |
| Lua | `lua` | yes | yes | yes |

Shell and Lua cover the OS-package install-hook surface (Debian maintainer
scripts, pacman `.install`, RPM scriptlets which are shell or Lua).

Adding a language: extend that analyzer's `Lang` enum (extensions), plus the
per-language patterns for Obfuscation and Sensitive-API. IOC needs only the
extensions. Next candidate: Swift.

## Test directories

By default, **IOC** findings inside test or fixture directories (`test`, `tests`,
`testdata`, `__tests__`, `spec`, `fixtures`, `__mocks__`) are dropped: test code
routinely embeds fake IPs, URLs, and domains that are pure noise. The check is
relative to the scanned project root. Pass `--allow-test-files` to keep them.
Only IOC is filtered; obfuscation, sensitive-API, and install-hook findings in
tests are always kept.

## Install-hooks & autostart (ecosystem-specific)

| Ecosystem | Detects |
| --- | --- |
| **Node** | Lifecycle scripts in `package.json` (`preinstall` / `install` / `postinstall`). |
| **Python** | Payload in `setup.py`; `.pth` files that run code at every interpreter startup (`litellm_init.pth`-style). |
| **Rust** | `build.rs` (or `package.build`) and proc-macro crates that use network clients or credential paths. |
| **Ruby** | `ext/**/extconf.rb` / `mkrf_conf.rb` (run by `gem install`) with the same signals. |
| **PHP** | Composer plugins (`"type": "composer-plugin"`, run on every `composer install`) with the same signals. |
| **Any** | IDE/agent autostart config a dependency ships (`.vscode`/`.claude`), which runs on repo-open with no install. |

## Where each scan runs

The analyzers execute in two different contexts:

**1. `scan` / `tree`** - runs only for the **detected ecosystem** (i.e. a package
manager was found), over specific directories:

| Ecosystem | Scanned |
| --- | --- |
| Node (with `node_modules`) | install-hooks + IOC + Obfuscation + Sensitive-API over `node_modules` |
| Python | install-hooks + all three over the repo + site-packages |
| Rust | all three over `src/`, and over each crate in the cargo registry; build scripts / proc-macros |
| Go | all three over the repo (and `vendor/`), and over each module in the module cache |
| Ruby | all three over the repo, and over each installed gem; `extconf.rb` |
| PHP | all three over the repo, `vendor/` included; Composer plugins |
| Perl | all three over the repo, Carton's `local/` included |
| Java, .NET, C / C++ (Conan, vcpkg), Deno | all three over the repo only |

### Where dependency code is found

Caches are shared by every project on the machine, so they are never walked
whole: each `(name, version)` of the lockfile is turned into the one directory
holding that release, and a package that is not there is not read, which the
report [says](Scan#code-that-was-not-scanned). No
tool (`go env`, `gem env`, `bundle config`) is run.

| Ecosystem | Looked up in |
| --- | --- |
| Rust | `$CARGO_HOME` (default `~/.cargo`)`/registry/src/*/<name>-<version>`; git deps in `git/checkouts/<repo>-*/<7-char rev>`, the member crate found by its `Cargo.toml` |
| Go | `vendor/<module>`, else `$GOMODCACHE`, else `<first GOPATH>/pkg/mod`, else `~/go/pkg/mod`, as `<module>@<version>` with upper case escaped (`!burnt!sushi`) |
| Ruby | `BUNDLE_PATH` (env, project then user `.bundle/config`), `vendor/bundle`, `GEM_HOME`, `GEM_PATH`, `~/.gem/ruby/*`, rbenv, asdf, Homebrew and system gem dirs; `<name>-<version>` or a platform build `<name>-<version>-*` |
| PHP | `vendor/<vendor>/<package>` |
| Perl | Carton's `local/lib/perl5`, files mapped to their distribution through cpanm's `.meta/*/install.json` |

Findings in those directories are named after the package, not `<project>`.
Not yet covered: Bundler git gems (`bundler/gems/`), Go `replace` targets.

**2. `system inspect --deep`** - runs **every analyzer × every language** over the
whole cloned source tree, regardless of ecosystem detection
(`analyze::scan_source_tree`). This is the only path that scans C / C++ / Perl.

| | scan / tree | deep-inspect |
| --- | --- | --- |
| The ecosystem languages | yes (per detection) | yes (everything) |
| C / C++ / Perl | only with Conan, vcpkg or Carton | yes |
