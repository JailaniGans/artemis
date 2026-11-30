# Contributing to ARTEMIS

Thanks for taking the time to improve ARTEMIS. This guide is meant to get you
from a fresh clone to a tested pull request without guessing how the project is
put together.

ARTEMIS is a reconnaissance tool for systems you are allowed to test. Keep that
in mind when writing examples, tests and documentation: do not add stealth
features, automatic WAF evasion or anything that only makes sense for
unauthorized access.

## What you need

- Rust 1.98 or newer (the crate uses edition 2024).
- `cargo`, `rustfmt` and `clippy`.
- Windows only, optional: WiX Toolset v3 for building the MSI. You do **not**
  have to install it manually; `installer/build-msi.ps1` downloads the binaries
  into `%LOCALAPPDATA%\artemis-build` if it cannot find them.
- No network access is needed for the test suite.

```powershell
git clone https://github.com/JailaniGans/artemis.git
cd artemis
cargo build
cargo test
```

To try the CLI from the build directory:

```powershell
cargo run -- scan https://example.com --max-pages 5
```

Or install it once and iterate against the real command:

```powershell
cargo install --path . --force
artemis scan https://example.com --max-pages 5
```

## The development loop

Run these before opening a pull request:

```powershell
cargo fmt --check
cargo clippy --all-targets
cargo test
cargo build --release
```

The CI workflow runs the same checks on every push and pull request. If Clippy
reports a warning, fix it rather than suppressing it unless there is a clear
reason in a comment.

To build the Windows installer:

```powershell
powershell -ExecutionPolicy Bypass -File .\installer\build-msi.ps1
```

Pass `-SkipBuild` to reuse an existing `target\release\artemis.exe`. The result is
`dist\artemis-<version>-x64.msi` plus a `.sha256` file. The installer is per user
and needs no administrator rights.

## How the code is organized

| Path | Responsibility |
| --- | --- |
| `src/cli/` | Clap command tree, flag application, value parsers |
| `src/core/` | Settings, scan context, engine orchestration, counters |
| `src/crawler/` | Frontier, scheduler, deduplication, scope, robots |
| `src/discovery/` | HTML, links, forms, JavaScript, sitemap, OpenAPI, active probes |
| `src/fetcher/` | HTTP client, retries, redirects, cache integration |
| `src/analysis/` | Endpoint and parameter correlation |
| `src/output/` | Terminal report rendering |
| `src/storage/` | SQLite history, report models, cache |
| `src/transport/` | Opt-in lab request transformations |
| `src/utils/` | URL/domain normalization, redaction, time, errors |
| `installer/` | WiX source, icon, license RTF, MSI build script |

The important rule is that each layer has one job. Discovery code produces typed
records; the engine decides what to queue and when to probe; the report renderer
only formats what the engine already decided. Avoid reaching across those
boundaries just to save a function call.

## Adding a discovery source

Discovery sources live in `src/discovery/`. A source normally exposes an
`analyze_*` function that takes the response body, the final URL and the relevant
settings, and returns a typed analysis struct with URLs, parameters and
observations.

1. Add the module to `src/discovery/mod.rs`.
2. Reuse `DiscoveredUrl`, `Confidence`, `DiscoverySource` and `EvidenceKind`
   instead of inventing new report shapes.
3. Gate the source behind `DiscoverySources` in `src/core/config.rs` and add the
   matching `--discover` keyword in `src/cli/validators.rs` or the config parser.
4. Queue the results through the engine so scope, robots and rate limits still
   apply.
5. Add parser tests with inline fixtures. Do not make tests depend on a live
   website.

The metadata parser in `src/discovery/metadata.rs` and the sitemap parser in
`src/discovery/sitemap.rs` are good examples of the expected shape.

## Adding a transport technique

The transport layer is deliberately modular. Each technique has:

- a configuration type in `src/transport/config.rs` (or in the technique's own
  module when it is large),
- a small trait for the behavior,
- a concrete implementation,
- a summary representation so the terminal report can explain what happened,
- tests that exercise the implementation directly.

The existing modules are the template:

- `src/transport/bytes.rs` — binary-safe byte operations.
- `src/transport/raw.rs` — serialized HTTP/1.1 previews.
- `src/transport/proxy.rs` — explicit endpoints and rotation.
- `src/transport/headers.rs` — header mutation and diffs.
- `src/transport/tls.rs` — TLS profile registry.
- `src/transport/payload.rs` — encoder/normalizer pipeline.

When you add a technique, wire it into `TransportRuntime` in
`src/transport/mod.rs`, expose it through `TransportSummary`, and only then touch
the fetcher. Keep the layer opt-in: a default scan must not change behavior.
Validation must reject incomplete or conflicting configuration before any
traffic is sent.

## Testing conventions

- Tests must be deterministic and offline. Use inline HTML, XML, JSON or byte
  fixtures rather than live sites.
- Prefer testing the unit that owns the behavior, not the whole CLI.
- When fixing a parser bug, add a regression test with the smallest input that
  reproduces it.
- If a test needs a temporary directory, use the existing `tempfile` dev
  dependency.
- Keep public types serializable where the report or history needs them, and add
  `#[serde(default)]` when introducing new fields to an existing report type so
  old stored scans still load.

## Pull requests

A good pull request is small and explains itself:

1. Say what problem the change solves and how you verified it.
2. Include tests for behavior changes.
3. Keep formatting-only changes out of functional commits.
4. Update the README or CONTRIBUTING if a flag, config field or build step
   changed.
5. Do not bump the version in a feature PR; releases are cut separately.

If you are unsure about a design, open an issue or a draft pull request first.
It is easier to agree on a shape before the implementation is finished.

## Credit

ARTEMIS is created and maintained by Jailani
([JailaniGans](https://github.com/JailaniGans)). The credit appears in the ASCII
banner, the crate roots, the installer and the README. Contributors are welcome
to add their own name to the Credits section of the README in the same pull
request.
