# Ecosystems & Hosts

## Language ecosystems

postmortem parses lockfiles for **20 ecosystems**. Offline parsing (the graph)
works for all of them; the registry column is used by
[`tree --online`](Online-Resolution) to find each package's source repo. Each
ecosystem has its own page with lockfiles, quirks, and exceptions.

| Ecosystem | Package managers / lockfiles | Online registry |
| --- | --- | --- |
| [**Node**](Node) | npm, pnpm, yarn, Bun (`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `bun.lock`) | npm registry |
| [**Deno**](Deno) | `deno.lock` (npm + JSR) | npm registry, JSR |
| [**Python**](Python) | pip, Poetry (`requirements.txt`, `poetry.lock`) | PyPI |
| [**Rust**](Rust) | Cargo (`Cargo.lock`) | crates.io |
| [**Ruby**](Ruby) | Bundler (`Gemfile.lock`) | RubyGems |
| [**PHP**](PHP) | Composer (`composer.lock`) | Packagist |
| [**Go**](Go) | modules (`go.mod`, `go.sum`) | *(none - the module path is the repo)* |
| [**Java**](Java) | Maven, Gradle, sbt, Leiningen (`pom.xml`, `build.gradle`, `build.sbt`, `project.clj`) | deps.dev, Clojars |
| [**.NET**](DotNet) | NuGet (`packages.lock.json`, `*.csproj`) | deps.dev |
| [**CocoaPods**](Swift) | `Podfile.lock` | CocoaPods trunk |
| [**SwiftPM**](Swift) | `Package.resolved` | *(none - the package path is the repo)* |
| [**Dart / Flutter**](Dart) | pub (`pubspec.lock`) | pub.dev |
| [**Elixir / Erlang**](Elixir) | Hex (`mix.lock`) | hex.pm |
| [**Conan**](Cpp) | `conan.lock`, `conanfile.txt` / `.py` | conan-center-index recipes |
| [**Conda**](Conda) | `environment.yml`, `conda-lock.yml` | conda-forge feedstocks |
| [**Haskell**](Haskell) | Cabal, Stack (`cabal.project.freeze`, `stack.yaml.lock`) | Hackage |
| [**R**](R) | renv (`renv.lock`) | crandb |
| [**Perl**](Perl) | Carton (`cpanfile.snapshot`, `cpanfile`) | MetaCPAN |
| [**Julia**](Julia) | Pkg (`Manifest.toml`) | General registry |
| [**vcpkg**](Cpp) | `vcpkg.json`, `vcpkg_installed/vcpkg/status` | microsoft/vcpkg ports |
| [**Homebrew**](Homebrew) | via [`system`](System) | formulae.brew.sh |
| [**pacman**](Pacman) | via [`system`](System) | AUR RPC *(+ homepage → repo)* |
| [**apt / dpkg**](Apt) | via [`system`](System) | *(none - homepage → repo)* |
| [**dnf / rpm**](Dnf) | via [`system`](System) | *(none - homepage → repo)* |
| [**Nix**](Nix) | via [`system`](System) | *(none - store closure + signatures)* |
| [**apk**](Apk) | via [`system`](System) | *(none - homepage → repo)* |

> Go, Java, SwiftPM, Dart, Conan 2 (and .NET without `packages.lock.json`, vcpkg without a build) are **flat-graph** ecosystems offline (transitive parent edges
> can't be reconstructed without the toolchain). postmortem emits a
> **diagnostic** when the graph is incomplete, so a small result is never
> silently read as "clean".

### Typosquat corpora

The offline near-miss check covers six ecosystems, each against its **own**
corpus of popular names — see [Typosquatting](Typosquatting):

| Ecosystem | npm | PyPI | crates.io | RubyGems | Packagist | Go | Java | OS |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Entries | 5 000 | 2 000 | 1 200 | 1 200 | 1 200 | curated | — | — |

### Dev / production split

How well each ecosystem supports [`--omit dev`](Dependency-Scopes) depends on
what its lockfile records:

| Support | Ecosystems | Source |
| --- | --- | --- |
| **Complete** (transitives included) | PHP, Python (pipenv), Java (Gradle) | The lockfile resolves the dev tree itself. |
| **Seeded** (direct deps, then propagated) | Node, Rust, Python (poetry), Ruby, Java (Maven), Elixir, Dart (direct only - no edges), Conan, vcpkg | The manifest classifies direct deps; the graph does the rest. |
| **None** | Go, Python (`requirements.txt`), .NET, CocoaPods, SwiftPM | No distinction exists in the format. |

## Code hosts

Reputation stats (stars, creation date, last activity, archived, primary
language) are pulled from three hosts:

| Host | API | Auth (optional) |
| --- | --- | --- |
| **GitHub** | `api.github.com` | `GITHUB_TOKEN` (raises the 60/h anonymous limit) |
| **GitLab** | `gitlab.com/api/v4` (nested groups supported) | `GITLAB_TOKEN` |
| **Codeberg** | `codeberg.org/api/v1` (Forgejo) | `CODEBERG_TOKEN` |

A repo on any other host still resolves (its slug is shown) but its stats come
back unavailable. See [Configuration](Configuration) for tokens.

### Mirror rewrites

Some canonical SCM hosts have no stats API but mirror to GitHub. postmortem
rewrites those automatically:

- **Apache gitbox** (`gitbox.apache.org`, `git-wip-us.apache.org`) →
  `github.com/apache/<repo>`.
- **Go vanity import paths** → their GitHub mirror:
  `golang.org/x/<r>` → `golang/<r>`, `k8s.io/<r>` → `kubernetes/<r>`,
  `sigs.k8s.io/<r>` → `kubernetes-sigs/<r>`, `gopkg.in/<pkg>.vN` →
  `go-<pkg>/<pkg>` (and `gopkg.in/<user>/<pkg>.vN` → `<user>/<pkg>`).

Hosts and paths that don't map (Bitbucket, sr.ht, `google.golang.org/*`) resolve
to *no repository* - reported honestly as **unchecked**, never guessed.
