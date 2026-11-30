# ARTEMIS

**Active web reconnaissance with hidden path and parameter discovery.**

ARTEMIS crawls a target, parses HTML, JavaScript, sitemaps, robots.txt and OpenAPI
documents, probes a bounded path wordlist, and confirms hidden query parameters
with differential requests. Results are printed to the terminal; there are no
HTML, JSON, NDJSON or CSV report files.

```
    _    ____  _____ _____ __  __ ___ ____
   / \  |  _ \|_   _| ____|  \/  |_ _/ ___|
  / _ \ | |_) | | | |  _| | |\/| || |\___ \
 / ___ \|  _ <  | | | |___| |  | || | ___) |
/_/   \_\_| \_\ |_| |_____|_|  |_|___|____/
```

## Install

ARTEMIS is a Rust 2024 binary. Build it once and invoke the installed command:

```powershell
git clone https://github.com/JailaniGans/artemis.git
cd artemis
cargo install --path . --force
artemis --version
```

`cargo install` puts `artemis` in `%USERPROFILE%\.cargo\bin` on Windows and
`~/.cargo/bin` on Linux/macOS. Make sure that directory is on `PATH`.

To build without installing:

```powershell
cargo build --release
.\target\release\artemis.exe scan https://example.com
```

## Quick start

```powershell
# Scan a target (active path and parameter discovery are on by default)
artemis scan https://example.com

# Keep the scan small and fast
artemis scan https://example.com --max-pages 50 --max-path-probes 50

# Multiple targets
artemis scan https://example.com example.org

# Inspect previous scans
artemis history list --limit 10
artemis history show <SCAN_ID>

# Print the effective configuration
artemis config --format toml
artemis config --defaults --format json
```

Banners and progress go to stderr; the report goes to stdout. Use `--quiet` to
suppress banners/progress, `--no-color` for plain output, and `-v`/`-vv` for
debug logs.

## What a scan does

1. **Seeds and scopes** each target (`origin`, `host` or `domain`).
2. **Fetches robots.txt** and applies its rules when `respect_robots` is on.
3. **Crawls** HTML links, forms, inline scripts, JavaScript files, sitemaps and
   OpenAPI documents, within `--max-pages`, `--max-depth` and `--max-urls`.
4. **Probes active paths** from the built-in wordlist or `--wordlist <FILE>`.
5. **Probes hidden parameters** by comparing a baseline request, a control
   parameter and candidate parameter names.
6. **Prints** endpoints, parameters, forms, JavaScript findings, sitemaps,
   OpenAPI documents, errors and transport diagnostics.

Active probing is bounded by `--max-path-probes`, `--max-parameter-probes`,
`--parameter-endpoints` and `--parameter-names`. Every active request is an
ordinary GET subject to the per-host rate limit, scope rules and robots policy.

### Discovery sources

`--discover` accepts a comma-separated list:

| Source | Meaning |
| --- | --- |
| `html` | Links, forms and metadata in HTML |
| `links` | Anchor and resource URLs |
| `forms` | Form actions and field names |
| `javascript` | Endpoints and parameters extracted from JS |
| `robots` | robots.txt entries |
| `sitemap` | XML sitemaps and sitemap indexes (including gzip) |
| `openapi` | OpenAPI/Swagger documents |
| `metadata` | Title, description, generator and technology hints |
| `all` / `none` | Enable or disable everything |

## Output

The terminal report contains:

- targets, scope, timing and request counters;
- active-discovery counters (probes requested vs. hits/confirmations);
- endpoint and parameter tables with confidence and sources;
- artifacts: pages, responses, forms, JavaScript, sitemaps, OpenAPI, robots,
  redirects and external references;
- transport diagnostics when the lab transport layer is enabled.

Scan history is stored in SQLite (`--database <PATH>` or the platform data
directory). Use `--no-database` to disable reading and writing history. The
`history` command renders stored reports with the same terminal formatter.

## Transport layer (lab use)

The transport layer is **opt-in**. It exists for reproducibility and parser/
filter testing against systems you are allowed to test. It is deliberately
modular: each technique has its own module and trait under `src/transport/`.

> ARTEMIS does not discover proxies automatically, does not impersonate a
> specific browser, and does not randomize requests to evade a WAF. Nothing in
> this layer is enabled unless you ask for it.

Any transport flag auto-enables the layer; `--enable-transport` enables it
explicitly without other transforms. Configure, validate and report exactly what
was applied, or the scan fails before sending traffic.

### Explicit proxies

```powershell
artemis scan https://example.com `
  --proxy http://127.0.0.1:8080 `
  --proxy socks5h://127.0.0.1:1080 `
  --proxy-rotation round-robin
```

- Supported schemes: `http`, `https`, `socks5`, `socks5h`.
- Rotation: `sticky` (default), `round-robin`, `random`.
- Only endpoints you provide are used. Credentials are redacted in reports.
- Duplicate or malformed endpoints are rejected during validation.

### Header mutation

```powershell
artemis scan https://example.com `
  --mutate-user-agent "ARTEMIS-lab/1.0" `
  --mutate-header "X-Lab: enabled" `
  --remove-header "X-Powered-By" `
  --preserve-header "Authorization"
```

- `--mutate-user-agent` values are applied in rotation; repeat the flag for a list.
- `--mutate-header` sets or replaces a header; `--remove-header` deletes one.
- `--preserve-header` makes the mutator refuse to change that name. Configuring a
  mutation that conflicts with a preserved header is a validation error.
- The report shows a before/after diff. Sensitive values (tokens, cookies,
  authorization) are redacted in the diff.

### TLS profiles

```powershell
artemis scan https://example.com --tls-profile tls12
```

| Profile | Behavior |
| --- | --- |
| `default` | Backend defaults; TLS 1.2 and 1.3; ALPN h2, http/1.1 |
| `tls12` | Force TLS 1.2 |
| `tls13` | Require TLS 1.3 |
| `http1` | Force HTTP/1.1 |

Profiles configure the connector only. ARTEMIS reports the honest fingerprint
(for example, "rustls default suite selection") and does **not** claim browser
cipher/extension impersonation. The HTTP layer stays independent from the TLS
profile.

### Payload pipeline

The pipeline composes as **Payload → Encoder(s) → Normalizer(s) → HTTP request**.
The transformed value replaces the default `1` used by differential parameter
probes.

```powershell
artemis scan https://example.com `
  --payload-value "lab" `
  --payload-encoder base64 `
  --payload-encoder hex `
  --payload-normalizer trim `
  --payload-normalizer "suffix=-x"
```

- Encoders (in order): `identity`, `base64`, `hex`, `reverse`.
- Normalizers (after encoders): `trim`, `lowercase`, `uppercase`,
  `collapse-whitespace`, `prefix=<value>`, `suffix=<value>`.
- Values are percent-encoded as a query component before use.
- Each stage is bounded by `max_output_bytes`; runaway output is rejected.
- The report lists every stage and the resulting value.

### Binary-safe byte operations

```powershell
artemis scan https://example.com `
  --byte-op "replace=4142:414243:all" `
  --byte-op "insert=0:4c4142" `
  --byte-op "xor=5a"
```

Accepted forms:

```
replace=<find-hex>:<with-hex>[:all]
insert=<offset>:<hex>
delete=<offset>:<length>
xor=<hex-byte>
hex-encode | hex-decode | reverse
```

Operations work on raw bytes, never on assumed UTF-8. The report includes
before/after previews with non-printable bytes escaped. Byte operations are
applied to the **serialized HTTP/1.1 request preview for diagnostics**; the
parsed request is still sent through the normal HTTP backend. The preview is a
transformation plan, not a raw-byte transmission mode. Use
`--no-transport-preview` to omit previews.

## Configuration

ARTEMIS loads TOML from `--config <FILE>`, `$ARTEMIS_CONFIG`, or the platform
config directory (`artemis/config.toml`). Generate a starting point with:

```powershell
artemis config --defaults --format toml
```

Relevant transport fields:

```toml
[transport]
enabled = true
proxies = ["http://127.0.0.1:8080"]
proxy_rotation = "round-robin"
tls_profile = "tls12"
show_preview = true

[transport.headers]
user_agents = ["ARTEMIS-lab/1.0"]
remove = ["X-Powered-By"]
preserve = ["Authorization"]

[transport.headers.set]
X-Lab = "enabled"

[transport.payload]
value = "lab"
encoders = [{ kind = "base64" }]
normalizers = [{ kind = "suffix", value = "-x" }]
max_output_bytes = 8192

[transport.raw]
ops = [{ op = "xor", key = 90 }]
```

Validation is strict: configuring a transform while `transport.enabled = false`
is an error rather than a silent no-op.

## Safety and scope

ARTEMIS is a reconnaissance tool for authorized testing. Keep it inside scope:

- scope modes: `--scope origin|host|domain`;
- path filters: `--include-path` / `--exclude-path`;
- private/special-use addresses are blocked unless `--allow-private-network`;
- per-host rate limiting, retries, timeouts and body/total byte caps;
- robots.txt is respected by default (`--no-robots` to ignore it);
- active requests are bounded and use ordinary GET requests.

There is no automatic WAF evasion, stealth mode or third-party proxy scraping.

## Project layout

```
src/
  cli/          argument definitions and validators
  core/         settings, scan context, engine and state
  crawler/      frontier, scheduler and robots policy
  discovery/    HTML, JS, forms, links, sitemap, OpenAPI and active probing
  fetcher/      HTTP backend, cache and response handling
  analysis/     endpoint/parameter correlation
  output/       terminal renderer
  storage/      SQLite history and report models
  transport/    modular lab transport layer
    bytes.rs      binary-safe byte operations and traces
    raw.rs        serialized HTTP/1.1 request previews
    proxy.rs      explicit proxy endpoints and rotation
    headers.rs    header mutation, preserved headers and diffs
    tls.rs        explicit TLS connector profiles
    payload.rs    encoder/normalizer payload pipelines
    config.rs     validated transport settings
  utils/        URL/domain normalization, redaction, time and errors
```

## Development

```powershell
cargo fmt --check
cargo check --all-targets
cargo test
cargo build --release
```

The test suite covers URL normalization, redaction, discovery parsers, crawler
policy, storage, and every transport technique.

## License

MIT. See [`LICENSE`](LICENSE).
