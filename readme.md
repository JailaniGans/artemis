# ARTEMIS

ARTEMIS is a command-line reconnaissance tool. It crawls a target, parses HTML,
JavaScript, sitemaps and OpenAPI documents, probes a bounded path wordlist, and
confirms hidden query parameters with differential requests. Results are printed
to the terminal; scan history is stored in SQLite.

Created by [Jailani](https://github.com/JailaniGans). Licensed under MIT.

## Install

### Windows MSI

Download the latest MSI from the
[releases page](https://github.com/JailaniGans/artemis/releases/latest) and
double-click it. The installer is per-user, requires no administrator rights,
installs under `%LOCALAPPDATA%\Programs\ARTEMIS`, adds that folder to your
`PATH`, and creates a Start Menu shortcut.

Open a **new** terminal afterwards:

```powershell
artemis --version
```

### Cargo

```powershell
cargo install --git https://github.com/JailaniGans/artemis.git
```

### Build from source

```powershell
git clone https://github.com/JailaniGans/artemis.git
cd artemis
cargo build --release
.\target\release\artemis.exe --version
```

## Quick start

```powershell
artemis scan https://example.com
```

Scan multiple targets in one run:

```powershell
artemis scan https://example.com https://example.org --max-pages 100
```

ARTEMIS writes no HTML or JSON report files. The report is the terminal output;
the only persisted data is the local scan history database.

## Commands

| Command | Purpose |
| --- | --- |
| `artemis scan <TARGET>...` | Crawl, discover endpoints, and probe paths/parameters |
| `artemis history list` | List recent scans |
| `artemis history show <SCAN_ID>` | Print a stored scan report |
| `artemis config` | Print or export the effective configuration |

```powershell
artemis history list --limit 10
artemis history show scan-1796071783162-1ee03263
artemis config --format json
```

## Common options

| Option | Meaning |
| --- | --- |
| `--discover <SOURCES>` | `html`, `links`, `forms`, `javascript`, `robots`, `sitemap`, `openapi`, `metadata`, `all`, `none` |
| `--scope <MODE>` | `origin`, `host` or `domain` |
| `--include-path`, `--exclude-path` | Restrict or skip path prefixes (repeatable) |
| `--max-pages`, `--max-depth`, `--max-urls` | Crawl limits |
| `--concurrency`, `--rate`, `--timeout` | Request pacing |
| `--max-path-probes`, `--max-parameter-probes` | Active probe budgets |
| `--parameter-endpoints`, `--parameter-names` | Parameter probing limits |
| `--no-active-paths`, `--no-active-parameters` | Disable active discovery |
| `--no-robots`, `--allow-private-network` | Override safety defaults |
| `-H "Name: Value"`, `--user-agent` | Custom headers |
| `--no-database`, `--database <PATH>` | Disable or relocate scan history |

Run `artemis scan --help` for the full list.

Defaults: concurrency 8, timeout 15s, 500 pages, 200 wordlist entries, 200 path
probes, 120 parameter probes across 8 endpoints and 24 names.

## Configuration

```powershell
artemis config --defaults --write artemis.toml
artemis scan https://example.com --config artemis.toml
```

## Transport layer (opt-in)

The transport layer is for labs and systems you control. It supports explicit
proxies, header mutation, descriptive TLS profiles, a payload encoder/normalizer
pipeline, and raw-byte request previews. Every feature is opt-in and validated
before traffic is sent. ARTEMIS has no automatic WAF evasion, stealth mode,
proxy scraping or browser impersonation.

See `artemis scan --help` for the `--proxy`, `--mutate-header`, `--tls-profile`,
`--payload-*` and `--byte-op` flags.

## History storage

- Windows: `%APPDATA%\artemis\artemis.db`
- Linux/macOS: `~/.local/share/artemis/artemis.db` (or the platform data dir)

Use `--no-database` for a scan that leaves no record.

## Safety

Use ARTEMIS only on systems you own or are authorized to test. Scope rules,
rate limits and the private-network guard exist to make the safe option the
default. They are not a substitute for permission.

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md) for the module layout and development
workflow. CI runs formatting, Clippy, tests, a release build and an MSI build.

To build the Windows installer:

```powershell
powershell -ExecutionPolicy Bypass -File .\installer\build-msi.ps1
```

This writes `dist\artemis-<version>-x64.msi` and a SHA-256 file. WiX Toolset v3
is downloaded automatically if it is not already available.

## Credits

ARTEMIS is created and maintained by **Jailani**
([JailaniGans](https://github.com/JailaniGans)). The credit also appears in the
ASCII banner, the crate roots and the installer. Contributors are welcome.

## License

MIT. See [LICENSE](LICENSE).
