# Changelog

## v0.6.7 - 2026-11-23

- **SQLite Driver Consolidation**:
  - Migrated `DatabasePrinter` (`internal/printers/sqlite3.go`, `sqlite3_test.go`) and `tests/integration/integration_test.go` onto `database/sql` + pure-Go `modernc.org/sqlite` (matching `export.go`), dropping `zombiezen.com/go/sqlite` from `go.mod` and `go.sum`.
- **Modularity, Decomposition & Dead-Code Cleanup**:
  - Split `internal/config/config.go` (`config_flags.go` for `flagOptions`, `registerFlags`, `flagsRequiringValue`, `permuteArgs`) and decomposed `internal/printers/dashboard.go` into `dashboard.go`, `dashboard_single.go`, `dashboard_multi.go`, and `dashboard_render.go`.
  - Removed unused legacy helpers (`Config.Get*`, `PrinterConfig.Get*`, `calcMinAvgMaxRttTime`, `BuildMultiProtocolNegotiatePacket`, `ParseHostPortArgs`, and duplicate `TestParseHostPort`).
  - Synchronized protocol count references (`60` canonical `consts.Protocol` identifiers) across Go docstrings (`consts.go`, `factory.go`, `probers.go`, `cmd/netping_test.go`) and Markdown docs (`README.md`, `ARCHITECTURE.md`, `TESTING.md`).
- **DRY Printers, Diagnostics & Build-Injected User-Agents**:
  - Extracted `internal/printers/summary.go` (`calcPacketLossPercent`, `buildSummaryFields`) shared across `plain.go`, `color.go`, `json.go`, `csv.go`, and `sqlite3.go`; prevented duplicate `"Statistics have been saved to:"` output in `CSVPrinter.Done()` / multi-target mode (`cmd/netping.go`); cleaned remaining `TCPing`/`TCPinging` UI and log strings while preserving `tcping_*` Prometheus metrics.
  - Replaced `tlsVersionToString` and repeated TLS key/value blocks across `entra.go`, `kms.go`, and `winrm.go` with `appendTLSKVDiags` (`pkg/probers/probers.go`).
  - Added `pkg/consts/version.go` (`Version`, `DefaultUserAgent`) synced with `internal/config.version` (`-ldflags` in `Makefile`), replacing hardcoded `User-Agent` strings across `entra`, `kms`, `o365`, `sso`, `storage`, `winrm`, and `http` probers; added scoped `gosec` annotations for `--tls-skip-verify` and `--tls-ca`.
- **Web Canvas Unification, Harness Hardening & Cross-Platform UI Sign-Off**:
  - Consolidated `drawChart()` onto shared `renderChartOnContext()` in `pkg/web/dashboard.html` (~300 lines of duplication removed) and deferred `LIVE MONITORING` until `evtSource.onopen` (with responsive `startSessionIdleChecker()` polling and `DISCONNECTED` on `evtSource.onerror`).
  - Hardened `tests/integration/integration_test.go` with `t.TempDir()` auto-building (`ensureTestBinary`) and `exec.Command` error checks, added `Makefile` targets (`test-unit`, `test-e2e`, `test-ui`, `test-all`), and completed the Chromium Playwright E2E suite (`dashboard.spec.ts`, `auth.spec.ts`, `xss-security.spec.ts`); verified on both Windows and WSL Linux with `go vet`, strict `golangci-lint` (`0 issues`), `gosec` (`0 issues`), `govulncheck`, `go test -race -count=1 ./...`, targeted `-tags=integration` checks, and all 8 Playwright Web UI tests.

## v0.6.6 - 2026-11-22

- **HTTP Client Reuse & Socket Performance**:
  - Reused persistent per-prober `http.Transport` and `http.Client` instances across `Ping()` invocations in `SSOing` and `WinRMing`, eliminating per-probe transport allocation overhead while preserving fresh latency telemetry.
  - Standardized platform socket tuning and hop-limit helpers (`sockopt_linux.go` with `TCP_QUICKACK`, `sockopt_unix.go`, `sockopt_windows.go`) across TCP/TLS and traceroute probers, replacing `ttl_posix.go` and `ttl_windows.go`.
- **Cross-Platform Error Mapping & POSIX Terminal Detection**:
  - Replaced hardcoded OS `errno` numbers in `ClassifyError` (`pkg/utils`) and `traceroute.go` with OS-native constants via `errors_unix.go` (`golang.org/x/sys/unix`) and `errors_windows.go` (`golang.org/x/sys/windows`), evaluated before generic `net.Error.Timeout()` checks so Unix `ETIMEDOUT` and Windows `WSAETIMEDOUT` match consistently, alongside `IsConnectionRefused` and `IsPermissionError` (including `os.ErrPermission`).
  - Updated `vt_other.go` to check `term.IsTerminal(int(os.Stdout.Fd()))` so piped or redirected POSIX stdout cleanly suppresses ANSI color escape sequences.
- **Typed Domain Errors & Granular Diagnostic Exit Codes**:
  - Introduced `ExitCoder`, `CodedError`, `WithExitCode`, `ExitCodeForError`, `ExitAuthError (8)`, and `ExitPermissionError (9)` in `pkg/consts`.
  - Wired typed domain errors across DNS (`ResolutionError` -> `3`), NIC (`InterfaceError` -> `4`), CSV/SQLite storage printers (`Err()` / `ExitStorageError` -> `7`), auth/TLS/guardrail validation (`ExitAuthError` -> `8`), local socket/bind permission failures (`ExitPermissionError` -> `9`), and non-zero `--traceroute` failure/unreachable exit handling (`1`/`3`/`5`/`9`/`130`) in `cmd/netping.go`.
- **Phase 2 Testing & Cross-Platform Verification**:
  - Added unit tests for `ExitCoder` wrappers, platform `errno` classification (`errors_unix_test.go`, `errors_windows_test.go`), `SSOing`/`WinRMing` client reuse, socket tuning (`phase2_test.go`), and full CLI subprocess E2E coverage (`TestCLI_ExitCodes_And_NonTTY_E2E`, `TestCLI_SIGINT_ExitInterrupted_Unix`, `TestCLI_ExitPermissionError_Unix`) covering exit codes (`0–9`, `130`), piped ANSI suppression, and non-zero `--traceroute`; verified on Windows and WSL Linux with `go vet`, strict `golangci-lint` (`0 issues`), `go test -race -count=1 ./...`, and integration tests.

## v0.6.5 - 2026-11-21

- **Concurrency, Data Race Elimination & Lock-Free Snapshots**:
  - Locked `Statistics` getters (`IPStr`, `PortStr`, `StartTimeFormatted`, `EndTimeFormatted`, `ProtocolStr`), added atomic stat mutators (`RecordSuccessWithDetails`, `RecordFailureWithDowntime`, `UpdateResolvedIP`, `PrepareForPrintStats`, `Finalize`), and introduced `Statistics.View() ViewSnapshot` alongside `Snapshot()` so HTTP handlers, Prometheus exporters, DNS retries, and all printers (`plain`, `color`, `json`, `csv`, `sqlite3`, `dashboard`) read immutable snapshots without data races or recursive lock deadlocks.
  - Added `HTTPTraceCollector` (`pkg/probers/httptrace_helper.go`) to synchronize `httptrace.ClientTrace` callbacks across transport goroutines (`http`, `sso`, `winrm`, `entra`, `kms`, `o365`, `storage`).
  - Fixed `DynamicEngine` outer `probeLoop` exit on `ctx.Done()`, removed `runtime.LockOSThread()` across probers, and added cancel-aware semaphore acquisition, per-probe timeouts, uptime/downtime `Finalize`, and `--resolve-every-probe` support to `MultiProber`.
- **Bounded Memory & Shutdown Synchronization**:
  - Capped TUI dashboard `probeHistory` at `maxTUIProbeHistory = 2000` (`appendProbeHistory` with `clear`), completed `cloneStats` field copying, and replaced sleep-based `DashboardPrinter` / `MultiDashboardPrinter` shutdown with `doneCh` channel synchronization.
  - Added capacity-and-TTL eviction (`SetStatsLimits`, 4096 entries / 24h TTL) to `DynamicTargetRegistry`, and added history slice compaction (`trimProbeHistory` + `clear`) in `web.Broadcaster`.
- **Protocol, Network, DNS & TLS Driver Fixes**:
  - **gRPC**: Sent proper 5-byte length-prefixed request frame, drained `resp.Body` before reading HTTP/2 `Trailer` headers, respected `opts.IP` and `UseTLS`, and bracketed IPv6 hosts.
  - **ICMP & Traceroute**: Added unprivileged Linux `SOCK_DGRAM` ICMP fallback (`icmp_socket_linux.go`), `context.AfterFunc` deadline unblocking, Echo Reply validation (`parseICMPEchoReply`), IPv6 hop-limit support (`ttl_posix.go`, `ttl_windows.go`), ICMP `TimeExceeded`/`DestUnreachable` listener (`parseTracerouteICMPReply`), `ECONNREFUSED` vs drop classification, and 250ms bounded reverse DNS lookups.
  - **DNS, NIC, Utils & Prometheus**: Fixed dual-stack IPv6 selection in `selectAddress`, added 30s `HasGlobalIPv6()` cache, honored `NewResolver` timeouts, fixed `selectRandomIP` error returns, added `DialerForNetwork` with invalid-target guards, fixed `SecondsToDuration` sub-millisecond precision, and added multi-target Prometheus `Jitter`/uptime/downtime parity.
  - **Uniform TLS Verification & IPv6 URLs**: Added configurable `--tls-skip-verify` and `--tls-ca` flags wired through `FactoryOptions` and `buildProberTLSConfig` across all TLS/HTTP probers, standardized IPv6 bracketed URL formatting (`buildHTTPTargetURL`, `parseOrBuildHTTPURL`), extracted `parseDNSAnswerRR`, and resolved all strict `golangci-lint` (`bodyclose`, `nilerr`, `unparam`, `unused`, `errcheck`) findings.
- **Testing & Cross-Platform Verification**:
  - Added concurrent `-race`, gRPC HTTP/2 trailer, ICMP/traceroute parsing, LRU/TTL registry eviction, TUI history bounding, IPv6 URL/TLS config, DNS/NIC, `MultiProber`, and sub-millisecond timing unit tests; verified with `go vet`, strict `golangci-lint` (`0 issues`), `go test -race -count=1 ./...`, and integration tests on both Windows and WSL Linux.

## v0.6.4 - 2026-11-20

- **Web Authentication Overhaul (`ctop`-Aligned Session Security)**:
  - Replaced the Argon2id keystore (`--generate-api-key`, `--api-key-store`, `--api-key-hash`) with pure-stdlib, constant-time bearer token authentication (`--web-auth-token`, `--persistent-token`, `--token-file`, `NETPING_WEB_AUTH_TOKEN`), removing `golang.org/x/crypto` from `go.mod` and eliminating `GO-2026-5932`.
  - Added server-side session management with `HttpOnly; SameSite=Strict` cookies (`/api/v1/auth/login`, `/api/v1/auth/logout`, `/api/v1/auth/status`), per-IP exponential backoff rate limiting (`429 Too Many Requests`), configurable session idle lock (`--session-timeout`), and the interactive `#authModal` Security Guard UI (`#logoutBtn` lock trigger and `DISCONNECTED` SSE indicator) in the Web Dashboard.
  - Enforced TLS guardrails (`--web-tls-cert`, `--web-tls-key`) for remote web/metrics binds, loopback-only defaults (`127.0.0.1:3000`) on `--listen` / `--trigger-mode`, strict origin allowlisting (`--web-cors-origin`, removing wildcard `*`), and unauthenticated remote `--trigger-mode` protection (`--allow-insecure-trigger`).
- **XSS Neutralization & Web API Security Hardening**:
  - Eliminated DOM XSS vectors across the Web Dashboard (`dashboard.html`) by replacing `.innerHTML` template interpolation in event logs, fleet tables, sparklines, tooltips, and legends with safe DOM element creation (`textContent`).
  - Added strict response security headers (`Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`, `Referrer-Policy: no-referrer`), URL query-token rejection, export path sandboxing (`--web-export-dir`), `POST`/`DELETE` enforcement on `/api/v1/reset`, `http.MaxBytesReader` payload caps, and a self-contained `/docs` OpenAPI viewer with zero external CDN dependencies.
- **SSRF, Protocol DoS & Export Durability Fixes**:
  - Added `validateJWKSURL` SSRF validation in the SSO/OIDC prober to block private, loopback, link-local metadata, and disallowed schemes on public IdP probes.
  - Hardened Redis (`RESP` bulk size cap), SSH (pre-banner line limit), Memcached & Rsync (line/key caps), and WebSocket (pre-dial CRLF rejection, CSPRNG frame masking keys, response body closure) probers against DoS and injection attacks.
  - Neutralized CSV/TSV formula injection (CWE-1236) and ANSI/DEL escape sequences in exports/logs, tightened file permissions to `0600`, replaced async subprocess export saving with synchronous atomic temp-file (`Sync` + `Rename`) and atomic SQLite writes, and refactored `cmd/netping.go` (`main() -> os.Exit(run())`) so deferred printer flushing and ephemeral token cleanup always execute on exit.
- **Testing & Cross-Platform Verification**:
  - Expanded security unit tests across `pkg/auth`, `pkg/web`, `pkg/probers`, `pkg/utils`, `internal/config`, `internal/printers`, and `cmd`.
  - Added a Playwright headless Chromium E2E security suite (`tests/e2e/playwright/`) covering `#authModal` login/logout sessions, `429` rate limiting, XSS neutralization, and self-contained `/docs` headers; verified across both Windows and WSL Linux with `go test -race`, `gosec`, `govulncheck`, and Chromium Playwright.

## v0.6.3 - 2026-08-28

- **WAF-Resilient Probing & Detection Engine (`--waf`)**:
  - Added dedicated `--waf` preset mode designed for origins protected by Web Application Firewalls (Cloudflare, Imperva/Incapsula, Akamai, AWS CloudFront / AWS WAF, Fastly, F5 BIG-IP / ASM, Sucuri, Azure Front Door).
  - Emulates modern browser headers (`User-Agent: Chrome/128`, `Sec-Ch-Ua`, `Sec-Fetch-*`, `Accept: text/html,...`, `Accept-Language: en-US,en;q=0.9`, `Upgrade-Insecure-Requests: 1`), defaults HTTP verb to `GET` (bypassing WAF `HEAD` blackholing), and adjusts default timeout to 5.0s to absorb anti-bot JavaScript challenge evaluation delays.
  - Deep diagnostics (`--diags`) actively inspects response headers, cookies, TLS certificates, and HTML markers to identify and report detected WAF / CDN vendors.
- **Granular HTTP Method & User-Agent Controls**:
  - Added `--method <verb>` (alias `--http-method`) allowing explicit selection of HTTP verbs (`GET`, `HEAD`, `POST`, `OPTIONS`, `PUT`, `DELETE`, etc.) for HTTP/HTTPS probes.
  - Added `--user-agent <string>` (alias `--ua`) for injecting custom User-Agent headers.
- **RFC-Compliant HTTP/2 `:authority` Port Handling**:
  - Standardized URL formatting to omit default ports (`:80` for HTTP, `:443` for HTTPS), preventing strict HTTP/2 reverse proxies from dropping streams with explicit standard port suffixes.
- **MongoDB Atlas & SRV Auto-Discovery (`mongodb+srv`)**:
  - Added native `mongodb+srv://` URI schema and `--protocol mongodb+srv` (aliases: `mongo+srv`, `mongosrv`, `atlas`) support.
  - Automatically executes `_mongodb._tcp.<cluster>` DNS SRV queries on Atlas and replica set parent hostnames, resolving all underlying shard member endpoints and probing each node with mandatory TLS (`MONGODBS`).
- **Web Dashboard Latency Comparison (TTFB Waterfall)**:
  - Added multi-phase latency breakdown visualization for single-target web monitoring, supporting **Curves**, **Grouped Bars**, and **Stacked 100%** contribution modes for DNS, TCP, TLS, and Server Wait stages.

## v0.6.2 - 2026-08-27

- **Windows Remote Management (WinRM / WinRMS)**: Added native WS-Management SOAP prober (`--protocol winrm` / `winrms` on Ports 5985/5986) with deep inspection (`--diags`) of OS product versions, authentication schemes (`Negotiate, Kerberos, NTLM, CredSSP`), and TLS ciphers.
- **Microsoft Entra ID (Azure Active Directory)**: Added native Entra ID tenant discovery and health prober (`--protocol entra` on Port 443) with cloud environment detection, token endpoints, and active JWKS X.509 signing key expiration audits.
- **KMS & Secrets Vaults**: Added unified multi-vault probing engine (`--protocol kms` / `vault`) supporting HashiCorp Vault (health & seal alerts), Azure Key Vault (tenant ID extraction), CyberArk EPV/Conjur, AWS KMS, and GCP Cloud KMS. See [docs/KMS.md](docs/KMS.md).

## v0.6.1 - 2026-08-25

- **Single Sign-On (SSO) & Federation Probing Engine**:
  - **OpenID Connect (OIDC 1.0)**: Added native latency and discovery probing (`--protocol oidc`) on Port 443 with deep inspection (`--diags`) extracting issuer, endpoints, token signing algorithms, scopes, and active JWKS X.509 signing key expiration audits.
  - **SAML 2.0 Identity Federation**: Added SAML metadata prober (`--protocol saml`) parsing XML `EntityDescriptor`, SSO/SLO bindings (`HTTP-Redirect`, `HTTP-POST`), NameID formats, and `<ds:X509Certificate>` validity with $<30\text{d}$ expiration warnings and expired alerts.
  - **OAuth 2.0 Authorization Server (RFC 8414)**: Added OAuth 2.0 metadata prober (`--protocol oauth2`) dissecting token endpoints, grant types, client authentication methods, and PKCE (`S256`) security verification.
  - **Unified SSO Auto-Discovery**: Added `--protocol sso` for automatic endpoint type inference from target URIs.
  - **Documentation**: See [docs/SSO.md](docs/SSO.md) for full protocol specifications, XML/JSON schemas, and architecture details.
- **Kerberos v5 Protocol Probing Engine (RFC 4120)**:
  - **Dual-Transport Probing**: Added native Kerberos KDC latency probing on Port 88 over both **TCP** (`--protocol kerberos`) and **UDP** (`--protocol kerberos-udp`) via RFC 4120 ASN.1 DER `AS-REQ` generation.
  - **Deep Protocol Inspection (`--diags`)**: Extracts message types (`KRB-ERROR`/`AS-REP`), symbolic error codes (0–76+), authoritative Realm/SPN identities, microsecond clock skew ($\ge 300\text{s}$ critical alerts), supported cipher suites (AES-256, AES-128, RC4), and pre-authentication mechanisms.
  - **Documentation**: See [docs/KERBEROS.md](docs/KERBEROS.md) for full protocol specifications, wire framing, and architecture details.

## v0.6.0 - 2026-08-24

- **REST Trigger API & Daemon Operating Mode**:
  - **On-Demand Dynamic Probe Triggering**: Added `POST /api/v1/trigger` enabling remote systems to execute network diagnostic probes on demand across all 49 supported application layer protocols.
  - **Rich Trigger Payload Options**: Complete support for count-limited iterations (`count`), interval pacing (`interval`), custom payload send/expect matching (`send_data`/`expect_data`), fast teardown (`fast_close`), SLA latency thresholds (`max_latency_ms`), retry backoff loops, and Layer-4 traceroute discovery (`traceroute`).
  - **Dual Operating Modes**: Added idle trigger listener daemon (`--trigger-mode`, `--listen <addr>`, `--trigger-concurrency <n>`) alongside existing CLI subscriber mode (`--web`), starting cleanly with zero initial targets.
  - **Dynamic Fleet Registry Synchronization**: Real-time integration of dynamically triggered probe targets into the Web UI dashboard, historical event queries (`/api/v1/probes`), and standing metrics (`/api/v1/metrics`, `/api/v1/targets`).
- **Argon2id Authentication & Keystore Management**:
  - **CLI Key Generation**: Added `--generate-api-key <path>` to generate high-entropy 256-bit API keys (`np_live_...`) with OWASP-standard Argon2id hashing (`m=65536, t=3, p=4`).
  - **Zero-Downtime Hot-Reloading Keystore**: Added JSON keystore persistence with file permission hardening (`0600`) and live modification detection without daemon restarts.
  - **Dual-Header Authentication Middleware**: Full support for `X-API-Key` and `Authorization: Bearer <key>` authentication schemes, structured 401 JSON error responses, and CORS preflight (`OPTIONS`) handling.
  - **In-Memory Security Hygiene**: Cryptographic memory wiping via `auth.ZeroBytes` and constant-time key validation (`subtle.ConstantTimeCompare`) against timing attacks.
- **HTTP Probe Method Dispatching**:
  - **Dynamic Method Routing**: Supports payload transmission (`--send` / `send_data` via HTTP `POST`) and response body assertion (`--expect` / `expect_data` via HTTP `GET`) across CLI and trigger API, while preserving standard lightweight `HEAD` requests by default.
- **Terminal Compatibility & Legacy Console Mode**:
  - Added `--legacy-console` CLI flag and `NETPING_LEGACY_CONSOLE=1` support to force CP437/VGA-safe block characters (`_`, `▄`, `█`) on terminal clients lacking Unicode fractional block glyphs (e.g. PuTTY with Lucida Console / Consolas).
- **Reverse Proxy & Subpath Mounting**:
  - Added `--url-prefix` (and `--base-path`) CLI flag and `NETPING_URL_PREFIX` environment variable to host the Web Dashboard and REST API at arbitrary subpaths (e.g. `/probe`).
  - Added dynamic base-path and API resolvers in the frontend SPA to resolve all telemetry metrics, exports, and SSE streams relative to the mounting subpath.
  - Added `X-Accel-Buffering: no` header on `/api/v1/stream` to prevent Nginx/proxy buffer stalls on live event streams.
  - Added automated 301 trailing-slash redirects for clean browser relative asset resolution.
- **Testing & Verification**:
  - Comprehensive unit test suites across `pkg/auth`, `pkg/engine`, `pkg/web`, `internal/config`, and `cmd`.
  - 8-stage end-to-end lifecycle testing covering key generation, idle daemon startup, REST authentication, probe triggering, SSE streaming, and dashboard visualization.
  - 100% data-race free under `go test -race ./...`.

## v0.5.2 - 2026-08-23

- **Interactive Web Dashboard**:
  - **Enhanced Latency Waveform**: Real-time hover tooltips, drag/wheel zoom with reset, and X-axis timestamp scale.
  - **Enterprise Controls & View Menu**: Maximize Waveform or Event Stream views (window-bounded), toggle Line vs Bar chart mode, and context-aware action states.
  - **Live Event Stream Filter**: Universal search bar filtering incoming probe events across all fields.
  - **API Specs Popup Modal**: Embedded Swagger UI/OpenAPI viewer with dedicated tab option.
  - **Composite PNG Snapshot**: Telemetry export combining target fleet metrics and waveform chart.
  - **Sticky Header**: Pinned header with solid background mask.
- **Engine Precision & Performance**:
  - **Wire-Level HTTP Timing**: Measures true network RTT from TCP connection start to first byte response (`TTFB`).
  - **Detached Async Saves**: Zero-latency-spike background export process on Windows and POSIX.
  - **Dynamic History Buffer**: Expandable in-memory retention buffer up to 5M events (`--history-limit`) with REST API controls (`/api/v1/config/history`).

## v0.5.1 - 2026-08-21

- **Features & Protocol Diagnostics**:
  - **Oracle Database (`--protocol oracle`)**: Added `TNS RESEND` (0x0B) automatic frame negotiation, 16-bit TNS protocol version mapping (TNS v316 -> Oracle 19c/21c/23c), and dynamic database service routing via `--service` / `--oracle-service`.
  - **SAP HANA (`--protocol hana`)**: Upgraded to native 14-byte SQLDBC protocol v4.20 handshake, automated instance number and role deduction (`SystemDB SQL` on port 39013 vs Tenant DB), and Authenticate part framing.
  - **LDAP / LDAPS (`--protocol ldap` / `ldaps`)**: Added RFC 4512 RootDSE search to extract domain `BaseDN` (`defaultNamingContext`), Domain Controller hostname (`dnsHostName`), and ASN.1 BER ResultCode name mapping.
  - **Microsoft 365 (`--protocol o365`)**: Added rich diagnostics displaying HTTP status, TLS cipher, Front-End server routing tags (`X-FEServer`, `request-id`), and certificate validity.
  - **gRPC (`--protocol grpc` / `grpcs`)**: Added canonical gRPC status code name mapping (e.g. `0 OK`, `12 UNIMPLEMENTED`, `16 UNAUTHENTICATED`), server headers, and TLS handshake metrics.
  - **Message Brokers (`--protocol rabbitmq` / `kafka`)**: Added AMQP 0-9-1 `Connection.Start` server properties/cluster/auth extraction and Kafka `ApiVersions` supported API count decoding.
  - **WebSocket (`--protocol ws` / `wss`)**: Added HTTP 101 upgrade status, Pong frame (`0xA`), and server header diagnostics.
- **Refactoring & Architecture (DRY)**:
  - **Database Engine Modularization**: Decomposed monolithic `db.go` `Ping()` into isolated protocol methods (`probePostgres`, `probeMySQL`, `probeMSSQL`, `probeOracle`, `probeMongoDB`, `probeCassandra`, `probeSAPHANA`).
  - **Unified Structs & Helpers**: Embedded `DBOptions` directly into `DBing`, unified network dialing and TLS inspection in `(d *DBing) dial(ctx)`, and introduced reusable BSON/TNS/ASN.1 extraction helpers.
- **Testing & Verification**:
  - Expanded unit test coverage across database, queue, directory, and WebSocket packages; verified end-to-end against live production endpoints (Gmail/Outlook IMAPS, Google Cloud gRPC, Forumsys LDAP, Echo WebSocket, SAP HANA).

## v0.5.0 - 2026-08-20

Modernization and evolution into **`netping`** — an enterprise-grade multi-protocol network diagnostics and latency measurement suite. For the complete engineering architecture and design specification, see [`docs/MODERNIZATION.md`](docs/MODERNIZATION.md).

- **Multi-Protocol Engine (15+ Protocols)**: Added Layer 3 to Layer 7 probers for HTTP/HTTPS (TTFB breakdown), TLS/SSL, UDP, ICMP Ping, WebSocket RFC 6455, gRPC Health, DNS/DoT/DoH, Redis, Memcached, Mail (SMTP/IMAP/POP3), Directory Services (LDAP/LDAPS), Databases (Postgres, MySQL, MSSQL, Oracle, MongoDB, Cassandra, SAP HANA), Cloud Buckets (S3, Blob, GCS), Message Queues (Kafka, RabbitMQ), and Microsoft 365 / Graph.
- **Protocol Handshake Diagnostics Engine (`--diags` / `--diagnostics`)**: Real-time extraction of TLS cipher/version, certificate expiration, HTTP headers, database banners, cloud request IDs, and DNS RCODEs across CLI, TUI, and Web UI.
- **Interactive 120-Column TUI Dashboard (`--dashboard` / `-ui`)**: Live terminal dashboard with a 106-point latency waveform chart, 5-column SLA/jitter KPI cards, scrolling event log, and underlying output format delegation upon exit.
- **Zero-Dependency Web Dashboard (`--web` / `--web-addr`)**: Embedded real-time web server with Server-Sent Events (SSE) streaming and dynamic HTML5 Canvas 2D latency timeline charts.
- **Resilience & Socket Controls**: Exponential backoff retry engine with jitter (`--retry`), `SO_LINGER=0` fast teardown (`--fast-close`), continuous dynamic DNS re-resolution (`--resolve-every-probe`), SLA latency threshold limits (`--max-latency`), and hop-by-hop traceroute discovery (`--traceroute`).
- **Concurrent Multi-Target Probing**: Simultaneous parallel probing of multiple target endpoints with aggregated summary matrix comparison.
- **Comprehensive Data Ingestion & Exports**: Native support for JSON (`-j` / `--json`), Pretty JSON (`--pretty`), Newline-Delimited JSON (`--ndjson`), JSON Lines (`--jsonl`), CSV (`--csv`), TSV (`--tsv`), SQLite3 database (`--db`), and standing Prometheus metrics endpoint (`--metrics-addr`).
- **Thread-Safe Architecture & Exit Codes**: Implemented immutable `stats.Snapshot` copy-on-read model, strict DAG package dependency hierarchy, and standardized diagnostic exit codes (`0`, `1`, `2`, `3`, `4`, `5`, `6`, `7`, `130`).

## v0.0.0 - Baseline

Used `wip/v3` branch from https://github.com/pouriyajamshidi/tcping for MVP functional specs.