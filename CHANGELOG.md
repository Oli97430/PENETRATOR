# Changelog

All notable changes to **PENETRATOR** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- **WebSocket live scan streaming** — new `/ws/scan` endpoint streams scan log
  lines as they happen and the final result over a single connection. API-key
  authenticated and SSRF-guarded, with **10 scan types**: `ports`, `headers`,
  `cors`, `sqli`, `xss`, `subdomains`, `tech`, `whois`, `waf`, `secrets`.
- **Real-time web dashboard** (`docs/dashboard.html`) — browser UI that connects
  to `/ws/scan` and renders the live log and results as a scan runs.
- **Secrets scanner** — `secrets_scan()` (`gui/engine/discovery.py`) hunts leaked
  credentials with **18 regex patterns** (AWS access/secret keys, GitHub tokens,
  Google / Stripe / Slack / SendGrid / Twilio / Mailgun / Firebase / Azure keys,
  Heroku keys, Slack webhooks, JWTs, PEM private keys, and generic `key=…`
  secrets). Scans a URL (page body + linked JS) or a local file / directory tree
  (depth-limited).
- **Results cache** — `cache_get()` / `cache_set()` / `cache_clear()` in
  `gui/engine/_core.py`. TTL configurable via `PENETRATOR_CACHE_TTL`
  (default **300s**), capped at **200 entries** with LRU eviction.
- **Streaming SARIF export** — `SarifStream` class (`gui/engine/reporting.py`)
  flushes findings to disk incrementally (every *N* results) instead of buffering
  an entire run in memory.
- **New async scanners** (`gui/engine/async_scan.py`): `check_security_headers_async`,
  `tech_fingerprint_async`, and `waf_detect_async`.
- **Authenticated scanning** — a session/auth context (`set_auth_context()` /
  `clear_auth_context()` / `auth_status()` in `gui/engine/_core.py`, and the
  REST `POST|GET|DELETE /config/auth`) lets every web scanner reach login-gated
  surfaces. Cookies, custom headers, or a bearer token are merged into scan
  requests via `merge_auth()` / `auth_cookies()` — injected only into
  target-directed requests, never into third-party OSINT calls. Values are never
  echoed back (`auth_status()` returns only names + a boolean).
- **Async engine wired into the REST/WS API** — `/scan/ports`, `/scan/buster`,
  and `/scan/subdomains` (and the WebSocket `ports` / `subdomains` scans) now
  call the async scanners (`scan_ports_async`, `buster_async`,
  `find_subdomains_async`), which were previously implemented but unreachable.
  New `scan_port_list_async()` probes an explicit comma-separated port list
  concurrently instead of one port at a time.
- **Shared pooled HTTP session** — `get_session()` / `reset_session()`
  (`gui/engine/_core.py`) provide one process-wide connection-pooled
  `requests.Session` with retry/backoff, so serial same-host bursts (e.g. the up
  to 20 linked JS files fetched by `secrets_scan` and `js_endpoint_extract`)
  reuse keep-alive connections.
- **Dashboard served from the API origin** — new `GET /dashboard` route serves
  `docs/dashboard.html` from the API so its WebSocket connects same-origin
  (`ws://` on http, `wss://` on https) with no mixed-content block. The dashboard
  now derives its WebSocket host from `window.location` and exposes a host
  override field.
- **Landing page social metadata** — the landing page (`docs/index.html`) now
  carries **Open Graph + Twitter Card meta tags** and an emoji **favicon** for
  rich link previews.
- **GitHub Pages CI** — `.github/workflows/pages.yml` auto-deploys `docs/`
  (landing page + dashboard) to GitHub Pages on every push that touches `docs/`.
- **Coverage gate in CI** — `pytest --cov-fail-under=60`; coverage XML uploaded
  to Codecov on the Python 3.12 job.
- **mypy type-check step** in CI (advisory) over `gui/engine/` and `penetrator_api.py`.
- **Multi-stage Dockerfile** — dependencies built in a `builder` stage and copied
  into a slim runtime image (no build toolchain in the final image).
- **Repository discoverability** — **20 GitHub topics** set (penetration-testing,
  pentesting, security-tools, ethical-hacking, osint, fastapi, websocket,
  vulnerability-scanner, web-security, network-security, reconnaissance,
  security-audit, sql-injection, xss, bug-bounty, cybersecurity, infosec,
  hacking-tools, windows, python) plus the project **homepage**
  (https://oli97430.github.io/PENETRATOR/).
- **New feature & regression tests** — added `tests/test_new_features.py`
  covering the secrets scanner (URL/file/directory modes), `SarifStream`, the
  results cache (TTL + LRU), the auth context, the pooled session, the hardened
  SSRF classifier, and the async scanner runner bodies.

### Changed
- **Engine is now a package.** The single `gui/engine.py` (~7,600 lines) was split
  into a `gui/engine/` package of **15 sub-modules** — `_core`, `recon`,
  `passwords`, `web`, `forensic`, `osint`, `network`, `async_scan`, `advanced`,
  `automation`, `integrations`, `defense`, `auth`, `discovery`, `reporting`.
  `gui/engine/__init__.py` re-exports every public name, so existing
  `from gui.engine import X` imports keep working unchanged.
- **Docker image** rebuilt as a multi-stage build for a smaller runtime footprint.
- **CI quality gates hardened** — `ruff check .` is now **blocking** (intentional
  engine star-import patterns suppressed in `pyproject.toml`); a **blocking strict
  mypy** step guards `gui/engine/_core.py` (full-surface mypy stays advisory);
  new-code coverage is enforced by a **diff-cover ≥85%** gate on changed lines.
- **Reproducible builds** — dependencies are now hash-pinned in `requirements.lock`
  (generated by `scripts/lock-deps.*`) and installed with `--require-hashes` in CI,
  the Dockerfile builder stage, and the release workflow.

### Security
- **SSRF protection hardened** (`penetrator_api.py`) — the target classifier now
  **fails closed** on resolution failure (blocking DNS-rebinding attempts),
  normalizes obfuscated IP literals (decimal / hex / dotted-octal), unwraps
  IPv4-mapped IPv6, and blocks CGNAT (100.64/10), NAT64, and all reserved /
  non-globally-routable ranges via an `is_global` catch-all.
- **Secrets scan constrained over the network** — the WebSocket/REST `secrets`
  scan now refuses non-URL (local filesystem path) targets, closing an
  arbitrary-local-file-read vector where an authenticated client could walk the
  API host's own disk.

### Fixed
- **Async WAF detection** — `waf_detect_async` now forwards response cookies to
  the signature matcher (was passing an empty string), so cookie-based WAF
  fingerprints (Incapsula, F5 BIG-IP, Barracuda) match in the async path too.
- **Dashboard reconnect loop** — the connection probe no longer oscillates
  between Connected/Disconnected against a healthy server; reconnection now uses
  exponential backoff with jitter and a max-attempts cap.
- **Dashboard mixed-content** — the dashboard derives its WebSocket URL from the
  page origin (`wss://` on HTTPS) instead of a hardcoded `ws://localhost:8000`,
  so it works when served over HTTPS / from the API origin.
- **Web contrast (WCAG AA)** — the `--text-muted` token on the landing page and
  dashboard was darkened-to-light to meet the 4.5:1 contrast minimum.

## [1.9.0] — 2026-05-24

### Added — 22-point quality & security roadmap (major items)
- **500 tests** (up from 200) — test_engine_coverage.py (144 tests), test_api.py (129 tests),
  test_db.py (20 tests), test_plugins.py (7 tests)
- **SSRF protection** — all API scan endpoints block internal/private IPs (127.x, 10.x,
  172.16.x, 192.168.x, 169.254.x, ::1, fc00::/7). Configurable via `PENETRATOR_SSRF_PROTECTION`
- **Input validation** — all URL/domain/port fields validated with Pydantic `field_validator`
  (scheme enforcement, FQDN check, port 1-65535 range)
- **Request-ID middleware** — `X-Request-Id` header on every response for tracing
- **CORS support** — configurable origins via `PENETRATOR_CORS_ORIGINS`
- **Structured JSON logging** — API logs emit `{"ts", "level", "logger", "msg"}` format
- **Retry helper** — `_retry()` with exponential backoff for transient HTTP errors
- **`py.typed` marker** — PEP 561 compliance for type checkers
- **mypy config** in pyproject.toml

### Changed
- **User-Agent stealth** — all 42 hardcoded `"PENETRATOR/1.0"` strings replaced with
  `random_ua()` (rotates 15 realistic UAs); `UA_POOL` moved to module top for early access
- **TLS verification configurable** — 20 `verify=False` → `verify=TLS_VERIFY` (env: `PENETRATOR_TLS_VERIFY`)
- **Timeouts configurable** — ~80 hardcoded `timeout=8/10` → `timeout=REQUEST_TIMEOUT`
  (env: `PENETRATOR_TIMEOUT`, default 10s)
- **Rate limiter async-safe** — wrapped with `asyncio.Lock` for correct concurrent access
- **Version bump** to 1.9.0 across banner, API, pyproject.toml, executive reports
- **`.env.example`** expanded with all new environment variables

### Security
- SSRF protection blocks scanning internal networks via the API
- Input validation prevents malformed URLs/domains reaching engine functions
- Rate limiter now uses `asyncio.Lock` preventing race conditions under concurrent load

## [1.8.1] — 2026-05-17

### Security — Full code review hardening (11 fixes)
- **API info leak plugged** — all 38 endpoints no longer expose `str(exc)` to clients;
  internal errors logged server-side, generic "Scan failed" returned
- **Default API key refusal** — startup now raises `RuntimeError` if key is `changeme`
  (was: warning only)
- **Rate limiter hardened** — stale IPs evicted, hard cap at 10K tracked IPs, rejects
  requests with unknown client
- **Session thread safety** — `_session` dict protected by `threading.Lock`
- **asyncio.run() fallback** — replaced broad `except RuntimeError` with precise
  `_run_async()` helper across 7 async functions
- **nuclei_run** — template path validated (rejects `..` and absolute paths outside cwd)
- **nmap_import** — XML entity expansion (billion-laughs) defense added
- **privesc_checklist** — Linux branch uses `shlex.split()` instead of `shell=True`
- **Scope check** — substring match replaced with proper domain-suffix matching
- **JWT brute temp file** — `finally: os.unlink()` prevents disk leak
- **Port scan efficiency** — comma-separated list now scans only specified ports

## [1.8.0] — 2026-05-12

### Added — 17-point improvement roadmap (all items implemented)
- **CLI Phase 11 submenu**: 15 new Phase 11 tools accessible from CLI
- **API expanded** from 14 to **43 endpoints** (+4 async variants)
- **Async scan variants**: `sqli_detect_async`, `xss_reflected_async`, `cors_test_async`,
  `open_redirect_test_async` — use aiohttp for concurrent probing, fallback to sync
- **API key startup warning** when key is default `changeme`
- **Rate limiting middleware** (60 req/min per IP, configurable via `PENETRATOR_RATE_LIMIT`)
- **DB path** configurable via `PENETRATOR_DB_PATH` environment variable
- **200 mock tests** (up from 193) — including async fallback tests
- **Full docstrings**: 0 functions without docstrings (was 55 missing)
- **Silent exceptions**: 19 bare `except: pass` blocks now log at `muted` level
- **ES/DE languages** selectable in CLI language picker (was EN/FR/ZH only)
- **`.env.example`** documents all environment variables
- **README rewrite** with REST API docs, Docker section, plugin spec, env var table
- **buster()** UA randomized via `random_ua()` (was static `PENETRATOR/1.0`)

## [1.7.2] — 2026-05-12

### Fixed — Polish passes 4, 5 & 6 (40 bugs)
- **requests.Session leak** — 20 functions now properly close sessions (connection
  pool leak on every invocation across: buster, sqli_detect, xss_reflected,
  username_search, graphql_field_enum, open_redirect_test, ssrf_scan, crlf_test,
  race_condition_test, swagger_discovery, broken_auth_test, mass_assignment_test,
  rate_limit_test, s3_bucket_enum, azure_blob_check, git_exposure_check,
  github_dorking, paste_monitor, domain_reputation, lfi_scan)
- **http_smuggling_detect** HTTPS double-close falsely recorded every probe as a
  connection error (SSLSocket.close already closes underlying fd)
- **snmp_walk** double-close on success path (let `finally` handle it exclusively)
- **executive_report** subdomains rendered as raw Python tuples instead of `host (ip)`
- **executive_report** stale version string 1.5.0 → 1.7.2
- **attack_chain URL double-scheme**: normalized once at top — no more
  `http://https://example.com` when target is a full URL (18 branches affected)
- **session_set** added to 7 core functions that were missing it: check_security_headers,
  cors_test, open_redirect_test, sqli_detect, xss_reflected, ssrf_scan, lfi_scan
- **cors_test** early cancellation now reaches session_set (was early-returning)
- **API exception handler** returns clean JSON for HTTPException (was re-raising)
- **API scan_ports** comma-separated filter uses O(1) set lookup; filters to exact
  requested ports rather than scanning entire min..max range
- **URL scheme guard** added to csrf_analyze, cookie_audit, js_endpoint_extract
- **_should_stop()** added to username_search, race_condition_test
- **scan_ports** port range clamped to valid 1-65535
- Removed dead "HTTP Repeater" comment block
- Redundant import removed from attack_chain
- Dockerfile: non-root user, HEALTHCHECK; no baked-in API key
- Tests: fixed socket import NameError
- **ct_monitor** crt.sh URL: bare `%` → `%25` (malformed percent-encoding corrupted
  queries for domains starting with hex characters)
- **rsa_key_analyze** fallback key-size estimate `len(der)*4` → `(len(der)-38)*8`
  (was ~2.6x too low, falsely flagging every 2048/3072-bit key as weak)
- **cis_benchmark** PASS_MIN_LEN validator matched line numbers, not the actual value
  (false-positive "password length OK" even when set to 5)
- **cupp_wordlist** raw comma-separated keywords string leaked into password base
  (generated nonsense candidates like `"dog,cat,hacker123"`)
- **API key** comparison now uses `hmac.compare_digest` (timing-safe)
- **API** RequestValidationError returns 422 (was downgraded to 500); internal errors
  no longer leak file paths or SQL details to clients
- **db.py** all 10 connection sites wrapped in `try/finally` (connection leak on exception)
- 6 vacuous test assertions strengthened with real value checks

### Added
- 8 regression tests: attack_chain URL normalization (3) + cors_test session_set (2)
  + outputs key contract (1) + unknown step graceful handling (1)
  + scan_diff detects removed ports (1)

## [1.7.1] — 2026-05-10

> Superseded by 1.7.2 (same fix set, incomplete at time of tag)

## [1.7.0] — 2026-05-08

### Added — Phase 11: Advanced Tools & Architecture

#### Security Tools (15 new)
- **JWT None-Algorithm Attack** — forge tokens with `alg: none` (CVE-2015-9235)
- **JWT Key Confusion** — RS256 → HS256 attack using public key as HMAC secret
- **CSRF Token Analyzer** — audit form CSRF protections, SameSite cookies, custom headers
- **Cookie Security Audit** — check Secure/HttpOnly/SameSite/Prefix attributes
- **OAuth2 Redirect Tester** — test redirect_uri bypass variants
- **Subdomain Permutation** — altdns-style permutation scanner
- **Virtual Host Discovery** — brute-force Host header to find hidden vhosts
- **JS Endpoint Extractor** — extract API endpoints from inline/external JS
- **HTTP Parameter Discovery** — find hidden GET/POST parameters
- **Technology Fingerprinting** — Wappalyzer-style detection (headers, HTML, cookies)
- **DNS Rebinding Check** — detect domains resolving to private/internal IPs
- **HTTP/2 Smuggling Detector** — CL/TE desync pattern probing
- **Prototype Pollution Scanner** — client/server-side __proto__ injection testing
- **SSTI Scanner** — Server-Side Template Injection across 10 engines
- **Insecure Deserialization Tester** — Java/PHP/Python/Node/.NET payload detection

#### Architecture Features (8 new)
- **CVSS v3.1 Calculator** — full base score calculation from vector strings
- **Scan Profiles** — predefined quick/standard/deep scanning profiles
- **Scope Management** — in-scope/out-of-scope target rules via SQLite
- **SARIF v2.1.0 Export** — standards-compliant security findings export
- **SQLite Persistence** — sessions, findings, and scope stored in `data/penetrator.db`
- **REST API** — FastAPI-based headless interface (13 endpoints + /health)
- **Docker Support** — Dockerfile + docker-compose for containerized deployment
- **PCI-DSS & CIS Benchmarks** — basic compliance checking

### Fixed — Phase 11 Polish (20 bugs)

#### HIGH severity (4)
- `run_profile` now reads `"outputs"` key from `attack_chain` (was `"results"`)
- `attack_chain` dispatcher expanded with 17 new step aliases for all profile step names
- CVSS v3.1 Scope-Changed formula corrected: `(iss * 0.9731 - 0.02) ** 13` (was `(iss - 0.02) ** 15`)
- `csrf_analyze` dead loop removed; SameSite cookie parsing no longer splits on date commas

#### MEDIUM severity (7)
- `session_set` added to 6 functions: jwt_none_attack, jwt_key_confusion, dns_rebinding_check, http2_smuggling, prototype_pollution_scan, insecure_deser_test
- JWT functions use `"forged"` flag (was misleading `"vulnerable"` unconditionally true)
- `prototype_pollution_scan` JSON POST body now varies per payload type
- Base64 URL-safe padding fixed: `(4 - len(s) % 4) % 4` (was adding 4 when already aligned)
- `http2_smuggling` clarified as CL/TE desync probe via HTTP/1.1
- Insecure deserialization Python pickle hex prefix corrected to valid opcode

#### API / Infrastructure (5)
- All API endpoints wrapped with try/except → clean JSON error responses
- SARIF endpoint restricted to `data/reports/` directory (prevents arbitrary file writes)
- API port parsing documented; comma-separated ports now validated
- Deprecated `@app.on_event("startup")` replaced with FastAPI lifespan context manager
- `.dockerignore` created; Dockerfile removes redundant pip install
- Global exception handler returns structured `{"error": ..., "type": ...}` JSON

### Changed
- VERSION bumped to 1.7.0
- API version updated to 1.7.0

## [1.6.0] — 2026-05-03

### Added — Features (30 new — Automation, Stealth & Defense)

#### Automation & Orchestration (5)
- **Attack Chain** — sequentially run recon → scan → exploit steps on a target.
- **Risk Correlator** — cross-references session findings and assigns severity scores.
- **Scan Diff** — compares two scan results and highlights changes.
- **Smart Payload Generator** — WAF-aware payload mutation (Cloudflare, ModSecurity, AWS, generic).
- **Executive Report** — generates a summary report suitable for non-technical stakeholders.

#### Stealth & Evasion (5)
- **Proxy Configuration** — route all requests through SOCKS5/HTTP proxy.
- **User-Agent Rotation** — randomized UA strings per request from a curated pool.
- **Throttled Requests** — rate-limited scanning with configurable min/max delays.
- **Proxy Rotation** — round-robin through a proxy list.
- **WAF Bypass Tester** — encoding tricks (double-URL, hex, unicode) to evade filters.

#### Tool Integrations (5)
- **Nmap XML Import** — parses Nmap XML output into session memory.
- **Nuclei Runner** — launches Nuclei with custom templates.
- **Burp Export Parser** — imports Burp Suite XML exports.
- **Metasploit RPC** — checks MSF RPC connectivity and module count.
- **Shodan Lookup** — queries Shodan InternetDB for host intelligence.

#### Email & Phishing Defense (4)
- **SPF/DKIM/DMARC Checker** — validates email authentication DNS records.
- **Email Header Analyzer** — extracts hops, SPF/DKIM results, delays.
- **Homoglyph Detector** — finds lookalike characters in domain names.
- **Phishing URL Analyzer** — scores URLs for suspicious patterns.

#### Mobile & IoT (4)
- **APK Analyzer** — extracts permissions, activities, and secrets from Android packages.
- **MQTT Tester** — anonymous connect + subscribe to wildcard topics.
- **Firmware Strings Extractor** — pulls interesting strings from binary firmware images.
- **UPnP Scanner** — discovers SSDP devices on the local network.

#### Blue Team / Defense (4)
- **Honeypot Detector** — fingerprints honeypot services via timing and banner analysis.
- **Log Analyzer** — pattern-matches attack signatures in log text.
- **YARA Scanner** — runs YARA rules against suspect files.
- **Baseline Snapshot & Compare** — filesystem integrity monitoring.

#### Compliance & Frameworks (3)
- **OWASP Top 10 Mapper** — maps findings to OWASP categories.
- **PCI DSS Quick Check** — validates basic PCI requirements on a target.
- **CIS Benchmark** — runs platform-specific hardening checks (Windows/Linux).

### Added — Architecture
- 7 new GUI categories: **Automation**, **Stealth & Evasion**, **Integrations**,
  **Email & Phishing Defense**, **Mobile & IoT**, **Blue Team**, **Compliance**.
- 7 new CLI sub-menus in `penetrator_cli.py`.
- `gui/engine.py` grew from ~4030 → ~5660 lines (all pure-logic, testable).
- 99 new i18n keys × 5 languages = 495 new translations.
- Sidebar now shows **22 tool categories** (was 15).
- CLI main menu expanded to **25 entries** (was 18).

### Changed
- Version bumped to **1.6.0**.
- README.md fully rewritten: 102 tools, 22 categories, updated badges and feature list.
- `gui/theme.py` — 7 new category accent colours.
- Total i18n coverage: **447 keys × 5 languages = 2235 entries**, 0 missing.

## [1.5.0] — 2026-05-03

### Added — Tools (30 new — Advanced Penetration Testing)

#### Web Advanced (6)
- **SSRF Scanner** — tests parameters for Server-Side Request Forgery with
  internal-network payloads (127.0.0.1, IMDS, file://, gopher://).
- **XXE Injection Tester** — sends XML External Entity payloads to XML endpoints.
- **CRLF Injection** — header injection / HTTP response splitting detection.
- **Race Condition Tester** — fires N concurrent requests to detect TOCTOU bugs.
- **WebSocket Fuzzer** — connects to WS endpoints and injects SQLi/XSS/proto payloads.
- **LFI Scanner** — tests for Local File Inclusion via path traversal + PHP wrappers.

#### Network (5)
- **UDP Port Scanner** — top-23 UDP ports with protocol-specific probes (DNS, NTP, SNMP, SSDP).
- **IPv6 Scanner** — discovers live IPv6 hosts on a /64 subnet.
- **DNS Zone Transfer (AXFR)** — attempts zone transfers on all NS for a domain.
- **SNMP Walker** — brute-forces community strings and reads sysDescr OID.
- **ARP Spoof Detector** — reads the ARP table and flags duplicate MAC→IP mappings.

#### API Security (4)
- **Swagger/OpenAPI Discovery** — brute-forces 22 common API documentation paths.
- **Broken Auth Tester** — requests without token, invalid token, wrong-user token.
- **Mass Assignment Scanner** — injects role/admin/isAdmin fields, detects acceptance.
- **Rate Limit Tester** — sends rapid requests to verify rate-limiting enforcement.

#### Crypto & TLS (3)
- **Cipher Suite Grader** — analyzes negotiated + available ciphers, grades A–F.
- **RSA Key Analyzer** — checks key size, exponent, Fermat factorization.
- **Certificate Transparency Monitor** — queries crt.sh for recently issued certs.

#### Cloud & Infrastructure (7)
- **S3 Bucket Enumerator** — tests domain-derived bucket names for public access.
- **Azure Blob Checker** — probes *.blob.core.windows.net containers.
- **Git Exposure Checker** — detects exposed .git/HEAD, .git/config, .env files.
- **Firebase DB Scanner** — tests Realtime Database for open read/write rules.
- **LDAP Anonymous Bind** — checks if LDAP allows unauthenticated queries.
- **SMB Share Enumerator** — lists shares via null session (net view / smbclient).
- **Kerberos User Enumeration** — discovers valid AD accounts via AS-REQ.

#### OSINT Advanced (3)
- **GitHub Dorking** — searches public repos for leaked secrets tied to a domain.
- **Paste Site Monitor** — checks Pastebin/psbdmp for domain-related leaks.
- **Domain Reputation** — aggregates Shodan InternetDB, AbuseIPDB, ThreatCrowd.

#### Exploitation Helpers (2)
- **Privilege Escalation Checklist** — runs Linux/Windows privesc enumeration commands.
- **Local File Inclusion Scanner** — (listed under Web Advanced above).

### Added — Architecture
- 4 new GUI categories: **API Security**, **Crypto & TLS**, **Cloud & Infrastructure**,
  **Network Attacks** — with dedicated sidebar icons and accent colours.
- 3 new CLI modules: `modules/api_security.py`, `modules/crypto_tools.py`,
  `modules/cloud_security.py`.
- `gui/engine.py` grew from 2172 → ~4030 lines (all pure-logic, testable).
- 77 new i18n keys × 5 languages = 385 new translations.

### Changed
- Version bumped to **1.5.0**.
- Sidebar now shows **15 tool categories** (was 11).
- CLI main menu expanded to **18 entries** (was 14).

## [1.4.0] — 2026-04-26

### Added — Tools (8 new)
- **Async directory buster** — aiohttp-based, ~5× faster on big wordlists.
- **Async subdomain finder** — asyncio DNS resolution.
- **Wayback Machine OSINT** — historical URLs from the Internet Archive,
  highlights `.env` / `.git` / `admin` / `api` / `dump` patterns.
- **GraphQL field enumeration** — brute-force common field names when
  introspection is OFF.
- **HTTP request smuggling detector** — single-pass CL.TE / TE.CL / TE.TE
  desync probes.
- **TLS chain tool** — runs TLS scan on every TLS-likely port from the last
  port scan (cross-tool memory).
- **Save workspace** (Settings) — exports session memory + log to `.penetrator`.
- **Load workspace** (Settings) — restores a saved session.

### Added — UX
- **Ctrl+P quick launcher** — VS Code-style fuzzy command palette
  (Up/Down/Enter/Esc).
- **PDF report export** (via fpdf2) and **Markdown report export**
  alongside HTML / JSON / TXT.
- **Cross-tool session memory** — `last_target` / `last_open_ports` /
  `last_subdomains` accessible to chain tools.

### Added — CLI parity
- 36 menu items now in Info Gathering / Web Attacks / Password Tools
  (was 17 in v1.3.x). The CLI calls the **same engine** as the GUI through
  `core/cli_bridge.py` — every Phase-2/3/7 tool is now reachable from the
  classic terminal UI.

### Added — DevOps
- **Auto-release on tag**: pushing `v*.*.*` builds the exe and creates a
  GitHub Release with notes extracted from CHANGELOG.md (no more manual
  `gh release create`).
- **CodeQL** Python analysis (per-PR + weekly schedule).
- **Bandit** security scan with summary report on every push.
- **pytest-cov + Codecov** badge.
- 5 new badges on README (CI / CodeQL / Security / Codecov / latest release).

### Changed
- 289 i18n keys × 5 languages, 0 missing.
- `Image.getdata()` already replaced in v1.3.1; engine now also writes session
  state on every port scan.

## [1.3.1] — 2026-04-26

### Added
- **Settings panel** gains a *Preferences* section: clear saved form values
  + open project on GitHub.
- **CLI smoke tests** (`tests/test_cli.py`): version format, banner render,
  i18n singleton, menu instantiation. Brings test suite to **27/27**.

### Changed
- Status bar, first-run dialog title, search placeholder, completion toast
  message, close-confirmation popup, and auto-updater banner all now go
  through `t()` — fully translated in EN / FR / ZH / ES / DE.
- Auto-updater message now shows "you have v{current}" on a separate line.
- `Image.getdata()` replaced with the modern `image.load()` pixel-access API
  (Pillow 14 will remove `getdata`).
- Ruff `--fix` pass cleaned 10 issues automatically; remaining warnings are
  documented advisory output (sent to GitHub Step Summary, no error annotations).

### Fixed
- CI no longer floods PRs with red `##[error]` annotations from advisory
  ruff output.
- `tkinterdnd2` is now bundled inside the standalone exe — drag-and-drop
  works out of the box for users on the .exe distribution.

### i18n
- 13 new `ui.*` keys (`ready`, `welcome`, `cancel`, `quit`,
  `task_running_quit`, `update_available`, `update_current`,
  `task_finished_in`, `filter_placeholder`, …).
- 4 new `menu.settings.*` keys (`clear_form_memory`, `form_memory_cleared`,
  `open_repo`, `preferences`).
- **271 keys × 5 languages = 1355 entries**, all resolved.

## [1.3.0] — 2026-04-26

### Added — Tools (6 new)
- **Async port scanner** (`scan_ports_async`) — asyncio rewrite, ~2× faster on
  small ranges and far better on /16-style enumeration.
- **CORS misconfiguration tester** — probes 5 hostile origins and flags risky
  reflection / wildcard + creds combos.
- **Open Redirect tester** — 5 redirect-payload variants on every URL parameter.
- **WAF detection** — 13 fingerprints (Cloudflare, AWS, Akamai, Imperva, F5,
  Barracuda, ModSecurity, Wallarm, StackPath, Fastly, Azure FD, Google Cloud
  Armor) + generic-block heuristic.
- **GraphQL introspection tester** — POSTs `__schema` query, reports if
  introspection is enabled and how many types are exposed.
- **Cloud IMDS probe** — checks AWS / Azure / GCP / Oracle / DigitalOcean /
  Alibaba / Hetzner metadata endpoints, directly or via a `{TARGET}` SSRF URL
  template.

### Added — UX
- **HTML report export** — beautifully styled dark-themed log report
  (`Save → .html`).
- **Drag-and-drop** files into file fields when `tkinterdnd2` is installed.

### Fixed
- CI now installs `pytest` (was missing from the workflow → tests skipped).
- `compileall` scope corrected (was choking on `locales/`).
- Lint step demoted to advisory output and ruff config relaxed for legacy
  modules (no more red CI status from style nits).

### Changed
- 5 locales updated to 258 keys each (full coverage of new tools).

### Added — Tools (7 new)
- **crt.sh subdomain enumeration** via Certificate Transparency logs.
- **Banner grabbing** — port scan + grab service banners on open ports.
- **TLS / SSL Scanner** — cert chain, expiry, legacy SSLv3 / TLS 1.0 / 1.1 probe.
- **Subdomain Takeover Detector** — 17 service fingerprints (S3, GitHub Pages,
  Heroku, Azure, Fastly, Shopify, etc.).
- **HIBP Pwned Password check** via k-anonymity API (no key needed).
- **JWT Decoder** + **JWT HMAC brute-force** (HS256/384/512).
- **HTTP Repeater** — Burp-like custom request sender.

### Added — UX
- **Stop button** on every tool — cooperative cancellation via
  `threading.Event` + engine-level `_should_stop()` checks in long loops.
- **Form memory** — every tool remembers its inputs across launches
  (passwords and large textareas excluded).
- **Sidebar search bar** — live-filter categories.
- **JSON export** of the log console alongside `.txt`.
- **Completion toast** — Windows toast or bell+flash when a long task (>15s)
  ends while the window is unfocused.
- **Auto-updater** — checks GitHub Releases on launch and announces newer
  versions in the log.
- **Plugin system** — drop a `.py` file in `plugins/` defining a `PLUGIN`
  dict, and PENETRATOR loads it into the matching category panel.

### Added — i18n
- **Spanish (es)** locale — full translation, 244 keys.
- **German (de)** locale — full translation, 244 keys.
- 5 supported languages: EN / FR / ZH / ES / DE — live switchable.

### Added — Project hygiene
- GitHub Actions CI: compile + pytest + locale check on Win 3.10/3.11/3.12.
- pytest suite (`tests/`) — 21 functional checks of `gui.engine.*`.
- `tests/check_locales.py` — validates every translation key across all locales.
- Dependabot config (weekly pip + monthly actions).
- Issue + PR templates (bug, feature request).
- `CONTRIBUTING.md` and full `pyproject.toml` (ruff + pytest config).
- Pre-commit hooks (ruff format + lint + whitespace).
- Branch protection on `main` (no force-push, no delete).

### Changed
- 12 hardcoded English strings in `gui/tools.py` moved to `ui.*` i18n keys.
- `PENETRATOR.spec` now excludes matplotlib / numpy / scipy / jupyter — exe
  download trimmed by ~30 MB.

## [1.1.0] — 2026-04-25

### Added
- **Modern dark GUI** built on CustomTkinter with sidebar navigation, input forms
  per tool, shared live log console, and bottom status bar.
- **First-run language picker** (modal) — pick EN / FR / 中文 on first launch.
- **Live language switching** — change UI language without restart.
- **Bottom status bar** — live clock, version, language, author, busy/idle indicator.
- **Keyboard shortcuts** — `Ctrl+L` clear log · `Ctrl+S` save log · `Ctrl+Q` quit ·
  `Ctrl+,` settings · `F1` about.
- **Last-category persistence** — re-opens on the previously used category.
- **Save log** button — exports the console to a timestamped `.txt`.
- **Confirm-on-close** when a task is still running.
- **Window icon** (`assets/logo.ico`) — dagger silhouette on dark bg.
- **One-click installer** — `install.bat` / `install.ps1` detects Python, installs
  deps, installs `sqlmap`, drops a desktop shortcut.
- **Standalone `PENETRATOR.exe`** built with PyInstaller (no Python required).
- **42 tools** across 11 categories — info gathering, wordlist, SQLi, web attacks,
  password tools, steganography, XSS, reverse engineering, forensic, payload
  generator, OSINT.

### Changed
- CLI entry point renamed to `penetrator_cli.py` to free `penetrator.py` for the GUI.
- Pure-logic functions extracted to `gui/engine.py`, shared between GUI and CLI.

## [1.0.0] — 2026-04-22

### Added
- Initial Python 3 CLI port — Rich-based menu UI with 11 categories.
- Full i18n support (English / Français / 中文) with JSON locale files.
- Auto-installer (Windows): `install.bat` + `install.ps1`.
