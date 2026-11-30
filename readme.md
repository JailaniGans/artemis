# ARTEMIS

ARTEMIS is a reconnaissance tool you run from the terminal. You give it a target
you are allowed to test, and it walks the site the way a curious engineer would:
it reads the page, follows the links, opens the JavaScript, checks robots.txt,
looks at sitemaps and API descriptions, then quietly asks the server whether a
few paths and parameter names exist that nobody linked to.

You do not configure a project, write a plugin, or open a dashboard. You install
the binary once, type `artemis scan https://example.com`, and read the report it
prints. Everything the scan learns stays in that report and, if you want, in a
small local history database. There are no HTML dashboards or exported report
bundles to manage.

The rest of this document follows the way you would actually use the tool: first
one plain scan, then how to read it, then how to steer it, and only after that
the optional transport workbench for lab testing.

## Installing it once

On Windows, the easiest path is the MSI from the GitHub releases page. Download
`artemis-<version>-x64.msi`, double-click it, and step through the installer. It
installs per user, so there is no administrator prompt, places the binary under
`%LOCALAPPDATA%\Programs\ARTEMIS`, adds that folder to your user `PATH`, and adds
a Start Menu shortcut. When it finishes, open a **new** terminal and type:

```powershell
artemis --version
```

The MSI is the only artifact most people need. The release page also carries a
portable ZIP for people who prefer to unpack a binary themselves.

If you already have a Rust toolchain and would rather build from source, either
install from a clone:

```powershell
cargo install --path . --force
artemis --version
```

or build a release binary:

```powershell
cargo build --release
.\target\release\artemis.exe --version
```

`cargo install` puts `artemis` in `%USERPROFILE%\.cargo\bin` on Windows and
`~/.cargo/bin` on Linux or macOS. If that directory is on `PATH`, the command is
simply `artemis`. The MSI is Windows-only; the Cargo build is the portable path
for other platforms.

To remove the MSI install later, use **Settings → Apps → Installed apps →
ARTEMIS → Uninstall**. The uninstaller removes the PATH entry and the Start Menu
shortcut as well as the program files.

## The first scan

Start with the smallest useful command:

```powershell
artemis scan https://example.com
```

While it runs, progress and log lines appear on stderr. When it finishes, the
report is written to stdout, so you can still pipe it somewhere else without the
banner getting in the way. The first thing you will notice is a short summary:
how long the scan took, how many requests went out, how much came back, and how
many endpoints and observations were recorded. Below that are the active
discovery counters, the endpoint and parameter tables, and an artifact breakdown.

What actually happened, in order, is this. ARTEMIS normalized the target and
fixed its scope. It fetched `robots.txt` and remembered the rules. It queued the
seed page, fetched it, and parsed the HTML for links, forms, inline scripts and
metadata. Anything in scope was queued, then fetched and parsed in turn, up to
the crawl limits. JavaScript files were read for endpoint strings. Sitemaps and
OpenAPI documents, if found, were parsed for more URLs and parameters. Along the
way it sent a bounded set of wordlist requests for paths that were never linked,
and then compared baseline and parameterized responses to see whether adding a
query name changed the page in a meaningful way.

The point is that a single command produces evidence, not guesses. Every endpoint
in the report carries the source that led to it and a confidence label. A link
found in the page HTML is stronger evidence than a path that merely appeared in a
wordlist request and returned a 200. The report keeps that distinction visible.

## Reading what came back

The summary is the scan's vital signs. `Requests` splits into successful, failed
and blocked. `Discovered` counts endpoints, unique paths and parameters.
`Fetched` separates HTML pages from other resources, and `Runtime` shows cache
hits, retries, robots blocks and average response time. If a scan looks empty,
this section usually tells you why: a failed seed, a scope that was too narrow, a
rate limit that was too aggressive, or a robots policy that blocked the paths you
expected.

The `Active discovery` section answers a narrower question: did the tool actually
send the wordlist and parameter probes, and did any of them produce evidence?

```
Active discovery
  Path probes:       2 requested, 0 returned a non-error response
  Parameter probes:  2 requested, 0 confirmed by differential response
```

The first number is the honest count of requests that left the machine. The
second is how many of those produced something worth recording. Seeing probes
requested but no hits is normal on a small static site; it means the tool did its
job and the site simply did not expose those paths. Seeing zero requested means
the wordlist was empty, the budget was zero, or robots and scope filtered
everything out before a request was made.

The endpoint table is where the crawl becomes concrete. Each row has a URL, the
methods seen, a confidence level, status codes and the sources that produced it.
`SEED` is your original target, `HTML_SCRIPT` is a script reference found in the
page, `WORDLIST` is a path that survived an active probe. The parameter table
does the same for query names, noting whether a parameter was merely observed in
a URL or confirmed through a differential probe.

At the bottom, artifacts give you a quick sense of coverage: pages, responses,
forms, JavaScript files, sitemaps, OpenAPI documents, robots records, redirects
and external references. This is often the fastest way to notice that a site is
mostly client-rendered, or that it publishes an OpenAPI document you should read,
or that it has far more external links than internal ones.

### A real report, read line by line

Here is an actual scan, trimmed to the parts worth discussing:

```
$ artemis scan https://unja.ac.id

Summary
  Duration   47.66 s
  Requests   178 (166 ok, 12 failed, 0 blocked)
  Discovered 177 endpoints | 177 unique paths | 0 parameters | 177 observations
  Fetched    177 pages | 1 other resources | 0 JS files | 71724 bytes
  Runtime    0 cache hits | 0 retries | 0 robots blocks | 2052.4 ms avg

Active discovery
  Path probes:       176 requested, 164 returned a non-error response
  Parameter probes:  0 requested, 0 confirmed by differential response

  Path wordlist hits
  PATH HIT                                             STATUS  CONFIDENCE  SOURCES
  ---------------------------------------------------  ------  ----------  --------
  https://unja.ac.id/.well-known                       301     medium      WORDLIST
  https://unja.ac.id/.well-known/change-password       301     medium      WORDLIST
  https://unja.ac.id/.well-known/openid-configuration  301     medium      WORDLIST
  https://unja.ac.id/about                             301     medium      WORDLIST
  https://unja.ac.id/admin                             301     medium      WORDLIST
  https://unja.ac.id/admin/login                       301     medium      WORDLIST
  https://unja.ac.id/api                               301     medium      WORDLIST
  https://unja.ac.id/backup.sql                        301     medium      WORDLIST
  ... 156 more active path hits

Artifacts
  Pages: 177 | Responses: 177 | Observations: 177 | Errors: 0
  Forms: 0 | JavaScript: 48 | Sitemaps: 0 | OpenAPI: 0
  Robots: 1 | Redirects: 165 | External references: 1
```

On paper, "164 returned a non-error response" sounds like 164 hidden paths. Then
you look at the `STATUS` column and notice that every row is `301`. A 301 is a
redirect, not a page. Many sites rewrite unknown paths to a canonical host, a
landing page or a login screen, which produces exactly this shape: a long list of
medium-confidence path hits that all point somewhere else.

ARTEMIS keeps the status visible and reports these at medium confidence because a
redirect is weaker evidence than a 200 with distinct content. When most wordlist
hits are redirects, the report prints a note reminding you to check whether they
share one destination. If all 164 land on the same page, you have found one
catch-all rule, not 164 paths. If instead you see a mix of `200`, `401` and `403`
with different body sizes, the list becomes genuinely interesting.

This example also shows why the budgets matter. The default scan spent 47 seconds
and 178 requests on a site that answered almost everything with a redirect. If
that is more than you wanted, lower the budget and the rate before widening
anything else:

```powershell
artemis scan https://unja.ac.id --max-path-probes 50 --rate 2
```

## Steering the crawl

The defaults are deliberately conservative, but every scan is different, and the
flags exist to keep a scan aimed at the right part of a site.

If you already know where the interesting application lives, say so. Scope and
path filters keep the crawl from wandering into marketing pages or logout links:

```powershell
artemis scan https://example.com `
  --include-path /app `
  --exclude-path /logout `
  --scope host
```

`--scope origin` stays on the exact scheme, host and port. `--scope host` allows
the same host on another scheme or port. `--scope domain` widens to sibling
subdomains and is useful when you are testing an estate rather than one host. The
default is `host`. Private and special-use addresses are blocked unless you pass
`--allow-private-network`, which exists for local labs and should stay off for
anything public.

You can also decide which discovery sources are worth the requests:

```powershell
artemis scan https://example.com --discover links,forms,javascript
```

The names are `html`, `links`, `forms`, `javascript`, `robots`, `sitemap`,
`openapi` and `metadata`. `all` enables everything and `none` turns passive
discovery off, which is occasionally useful when you only want the active probes.
If a site is heavy and slow, narrowing discovery often matters more than lowering
the page limit.

Finally, decide how much work the scan is allowed to do. `--max-pages`,
`--max-depth` and `--max-urls` bound the crawl. `--rate` sets requests per second
per host, while `--concurrency`, `--timeout` and `--retries` control how the
client behaves when the server is slow or flaky. For a quick look at a large
site, something like this keeps the scan to a few minutes:

```powershell
artemis scan https://example.com `
  --max-pages 50 `
  --max-depth 3 `
  --rate 2 `
  --max-path-probes 50
```

## The part people come for: paths and parameters

Passive crawling only finds what the site links to. ARTEMIS also asks the server
about names that were never linked, which is where the interesting results
usually hide.

Path probing uses a built-in wordlist, or one you provide:

```powershell
artemis scan https://example.com --wordlist .\paths.txt
```

The file is one path per line, and `#` starts a comment. The tool loads a bounded
number of entries, prefixes each one with the target origin, checks scope and
robots, and sends an ordinary GET. Requests are subject to the same rate limit as
the rest of the scan. A path that returns a non-error response is recorded with
its status and marked as a wordlist finding. Budgets are explicit:
`--wordlist-limit` controls how many entries are loaded, `--max-path-probes`
controls how many requests are sent across all targets, and `--no-active-paths`
turns the whole technique off.

Parameter probing is more subtle, because almost any query string can change a
page. ARTEMIS does not call a parameter "found" just because the response length
moved. It first establishes a baseline for an endpoint, then sends a control
parameter with a random name, and only if that control leaves the page unchanged
does it try the real candidate names. A candidate is recorded only when its
response differs from the baseline in a way the control did not. That is why the
report says "confirmed by differential response" instead of simply listing every
name that was tried.

You can tune the search:

```powershell
artemis scan https://example.com `
  --parameter-endpoints 4 `
  --parameter-names 12 `
  --max-parameter-probes 60
```

`--parameter-endpoints` limits how many pages are chosen for probing,
`--parameter-names` limits how many candidate names are tried per page, and
`--max-parameter-probes` caps the total. `--no-active-parameters` disables the
technique entirely. On a site with a real search page or an API, this section is
often the difference between a list of URLs and a list of things you can actually
interact with.

## Keeping a record

By default, a completed scan is saved to a local SQLite database. That is what
makes `artemis history` useful:

```powershell
artemis history list --limit 10
artemis history show <SCAN_ID>
```

The listing gives you timestamps, targets and summary counters; `show` renders a
stored report through the same terminal formatter, so it looks like the scan you
just ran. Use `--database <PATH>` to choose a different file, or `--no-database`
when you want a scan that leaves no history at all. The database lives outside
the repository by default, under the platform data directory.

There is also a configuration inspector, which is handy when you are not sure
which defaults are in effect or what a config file actually resolved to:

```powershell
artemis config --format toml
artemis config --defaults --format json
```

`--write <FILE>` saves the effective configuration instead of printing it.

## The lab transport layer

Everything above is ordinary reconnaissance. The transport layer is a separate
workbench for reproducible request testing against systems you control or are
explicitly allowed to test. It is opt-in, it is modular, and it tries hard not to
surprise you.

The design rule is simple: a technique is either configured exactly, validated
before traffic is sent, and reported in the output, or it is not active at all.
There is no automatic proxy discovery, no browser impersonation, and no
randomization whose only purpose would be to slip past a WAF. If you add a
transport flag, ARTEMIS turns the layer on; if you do not, the scan path is the
same as it always was.

### Pointing requests at a proxy

If you already have a proxy, pass it explicitly:

```powershell
artemis scan https://example.com `
  --proxy http://127.0.0.1:8080 `
  --proxy socks5h://127.0.0.1:1080 `
  --proxy-rotation round-robin
```

HTTP, HTTPS, SOCKS5 and SOCKS5H endpoints are supported. Rotation can be
`sticky`, `round-robin` or `random`; sticky uses the first endpoint for the whole
scan, which is what you want when a session needs to stay consistent. Credentials
in proxy URLs are redacted in the report, and duplicate or malformed endpoints
are rejected during validation rather than failing halfway through a scan.

### Changing headers without losing the ones that matter

Header mutation is for cases where you need to label traffic, test how a server
treats a header, or compare responses with a controlled User-Agent:

```powershell
artemis scan https://example.com `
  --mutate-user-agent "ARTEMIS-lab/1.0" `
  --mutate-header "X-Lab: enabled" `
  --remove-header "X-Powered-By" `
  --preserve-header "Authorization"
```

`--mutate-user-agent` is the mutator's User-Agent rotation and can be repeated.
`--mutate-header` sets or replaces a header, and `--remove-header` deletes one.
`--preserve-header` is a guardrail: the mutator refuses to touch that name, and
configuration that would both preserve and mutate the same header is an error.
The report shows a before/after diff, with sensitive values redacted, so you can
see exactly what changed without leaking a token into a log.

### Choosing a TLS profile

TLS profiles are selected explicitly and live outside the HTTP layer:

```powershell
artemis scan https://example.com --tls-profile tls12
```

The built-in profiles are `default`, `tls12`, `tls13` and `http1`. `default`
keeps the backend's TLS 1.2/1.3 support and ALPN `h2` plus `http/1.1`. `tls12`
and `tls13` pin the protocol version, which is useful when one endpoint behaves
differently from the rest of a site. `http1` forces HTTP/1.1.

The report prints the profile and an honest fingerprint line, for example
"rustls default suite selection". ARTEMIS does not claim to impersonate a
browser's cipher list or extension order, because it does not.

### Composing a payload

Payload transforms are useful when you want a probe value to pass through a
specific representation before it becomes a query parameter. The pipeline is
literal: the base value goes through encoders in order, then normalizers in
order, and the result is percent-encoded as a query component:

```powershell
artemis scan https://example.com `
  --payload-value "lab" `
  --payload-encoder base64 `
  --payload-encoder hex `
  --payload-normalizer trim `
  --payload-normalizer "suffix=-x"
```

Encoders are `identity`, `base64`, `hex` and `reverse`. Normalizers are `trim`,
`lowercase`, `uppercase`, `collapse-whitespace`, `prefix=<value>` and
`suffix=<value>`. Each stage is bounded, so a transform that explodes the value
is rejected instead of being sent. The report lists the stages and the final
value, which makes the request easy to reproduce by hand.

### Working at the byte level

Sometimes the thing you need to test is not a header or a query value but the
shape of the request itself. ARTEMIS exposes deterministic, binary-safe byte
operations for that:

```powershell
artemis scan https://example.com `
  --byte-op "replace=4142:414243:all" `
  --byte-op "insert=0:4c4142" `
  --byte-op "xor=5a"
```

The accepted forms are `replace=<find-hex>:<with-hex>[:all]`,
`insert=<offset>:<hex>`, `delete=<offset>:<length>`, `xor=<hex-byte>`,
`hex-encode`, `hex-decode` and `reverse`. They operate on raw bytes rather than
assuming UTF-8, and the report shows before/after previews with non-printable
bytes escaped.

One honest limitation matters here: the preview is a serialized HTTP/1.1 request
plan, and the byte operations are applied to that preview for diagnostics. The
actual request still goes through the normal HTTP backend. This is not a raw
packet transmitter, and the report says so. Use `--no-transport-preview` if you
do not want the previews in the output.

## Putting it in a configuration file

When a scan gets long enough that you keep repeating flags, move them into TOML.
ARTEMIS reads `--config <FILE>`, then `$ARTEMIS_CONFIG`, then the platform config
directory. A minimal lab configuration looks like this:

```toml
concurrency = 4
requests_per_second = 2.0
scope = "host"

[discovery]
html = true
links = true
forms = true
javascript = true
robots = true
sitemap = true
openapi = true
metadata = true

[transport]
enabled = true
proxies = ["http://127.0.0.1:8080"]
proxy_rotation = "sticky"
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

Generate a complete starting file with `artemis config --defaults --write
artemis.toml`, then trim it. Validation is strict on purpose: if a transform is
configured while `transport.enabled = false`, the scan fails with an explanation
instead of silently ignoring your settings.

## Where the boundaries are

ARTEMIS is built for authorized testing. The tool will not stop you from pointing
it at the wrong host, so the scope controls, private-network guard and rate limit
exist to make the right thing the easy thing. Respect robots.txt unless you have
a reason not to (`--no-robots`), keep probes bounded, and use the transport layer
only against systems you control or have written permission to test.

There is no stealth mode, no WAF evasion, and no automatic proxy scraping. That
is a deliberate product decision, not a missing feature.

## Inside the code

The repository is organized by what each part of a scan does. `src/cli` defines
the command surface and validators. `src/core` holds settings, the scan context,
the engine and counters. `src/crawler` contains the frontier, scheduler, scope
checks and robots policy. `src/discovery` has the parsers for HTML, links, forms,
JavaScript, sitemaps, OpenAPI and the active path/parameter probes.
`src/fetcher` is the HTTP backend with retries, redirects and caching;
`src/analysis` correlates endpoints and parameters; `src/output` renders the
terminal report; and `src/storage` owns SQLite history and report models.

The transport workbench lives under `src/transport`, one module per technique:
`bytes.rs`, `raw.rs`, `proxy.rs`, `headers.rs`, `tls.rs`, `payload.rs` and
`config.rs`. Each technique sits behind a small trait, so adding another one does
not require touching the crawler or the report writer.

## Building and testing

If you are changing the code, the useful loop is:

```powershell
cargo fmt --check
cargo check --all-targets
cargo test
cargo build --release
```

The test suite covers URL normalization, redaction, discovery parsers, crawler
policy, storage and every transport technique. The current suite has 75 tests.

To build the Windows MSI installer from a release binary:

```powershell
powershell -ExecutionPolicy Bypass -File .\installer\build-msi.ps1
```

The script reads the version from `Cargo.toml`, builds `target\release\artemis.exe`
unless you pass `-SkipBuild`, finds or downloads WiX Toolset v3 under
`%LOCALAPPDATA%\artemis-build`, and writes
`dist\artemis-<version>-x64.msi` with a SHA-256 file. It needs no administrator
rights, and neither does the resulting installer.

## Contributing

Contributions are welcome. Start with [`CONTRIBUTING.md`](CONTRIBUTING.md), which
covers the development loop, the module layout, how to add a discovery source or
a transport technique, and what a good pull request looks like. The GitHub
Actions workflow in `.github/workflows/ci.yml` runs formatting, Clippy and the
test suite on every push and pull request.

If you are adding a transport technique, keep the pattern: a small trait, a
validated configuration type, a focused module under `src/transport/`, and tests
that do not require network access. If you are adding a discovery source, keep it
inside `src/discovery/` and route findings through the existing confidence and
deduplication types rather than inventing a parallel report shape.

## Credits

ARTEMIS is created and maintained by **Jailani** ([JailaniGans](https://github.com/JailaniGans)).
The credit also appears in the ASCII banner and in the crate roots, and the MSI
is authored under the same name. Contributors are welcome to add themselves to
this section in their pull request.

## License

MIT. See [`LICENSE`](LICENSE).
