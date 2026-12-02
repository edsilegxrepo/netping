# `netping` — Testing Strategy, Architecture & Verification Guide

This document outlines the testing architecture, suite structure, positive/negative logic flows, technical requirements, comprehensive test registry, code coverage benchmarks, and troubleshooting procedures for **`netping`**.

---

## 1. Architecture, Design and Principles of the Test Suite

`netping` is designed for high-precision network diagnostics, active telemetry collection, and dynamic REST triggering. The testing suite guarantees sub-millisecond accuracy, zero memory corruption, deterministic failure isolation, and zero data races across Linux and Windows environments.

### Core Testing Principles
1. **Deterministic Execution**: Zero flaky tests. Timeouts, backoffs, and retries use controllable monotonic clocks and explicit context deadlines.
2. **Isolation & Ephemeral Artifacts**: All filesystem outputs (CSV, TSV, SQLite3, Keystores) write strictly to temporary directories created via `t.TempDir()`.
3. **Zero Data Races**: Every package must execute cleanly under Go's race detector (`go test -race`).
4. **Wire-Level Mock Protocol Handshakes**: All 60 Layer 3 to Layer 7 protocol identifiers are validated against in-memory TCP/TLS/UDP/HTTP/DNS mock servers simulating real-world server responses, handshake errors, and latency breakdowns.
5. **Session & Boundary Validation**: Bearer token files (`0o400`), constant-time SHA-256 checks, 100-entry LRU session expiration, sliding-window rate limits, export directory sandboxing, and Playwright browser DOM XSS escaping are verified end-to-end.

```mermaid
graph TB
    subgraph TestHarness ["Test Execution Harness"]
        UnitTestRunner["Go Unit Test Engine (go test ./...)"]
        RaceDetector["Race Detector (-race)"]
        IntegrationHarness["Integration Suite (-tags=integration)"]
        PlaywrightUI["Playwright Browser Suite (make test-ui)"]
    end

    subgraph MockServices ["In-Memory Wire Mock & Docker Fixtures"]
        TCPMock["TCP/TLS Listener Fixtures"]
        HTTPMock["httptest.Server (HTTP/1.1 & HTTP/2)"]
        DBMock["Docker DBs & Wire Mocks (PG/MySQL/MSSQL/Oracle/HANA/Mongo)"]
        QueueMock["Docker Cache/Vault/KDC & Broker Mocks"]
        DNSMock["In-Memory DNS Resolver"]
    end

    subgraph TargetModules ["Tested System Modules"]
        Probers["pkg/probers (60 L3-L7 Protocol IDs)"]
        Engine["pkg/engine (Dynamic Triggers & Semaphores)"]
        Auth["pkg/auth (Tokens, LRU Sessions & Rate Limiter)"]
        Stats["pkg/stats (RFC 3550 Jitter & Streaks)"]
        Web["pkg/web (SSE Stream, REST API & Dashboard UI)"]
        Printers["internal/printers (TUI, SQLite3, CSV, JSON)"]
        Config["internal/config (Flag Permutation & Targets)"]
    end

    UnitTestRunner --> TargetModules
    RaceDetector --> TargetModules
    IntegrationHarness --> MockServices
    PlaywrightUI --> Web
    MockServices --> TargetModules
```

### 1.1. Test Suite Directory Structure

```
netping/
├── cmd/
│   ├── netping_test.go          # Full 8-stage lifecycle, multi-protocol dispatch, and payload bounds.
│   └── signal_unix_test.go      # Unix SIGINT/SIGTERM handling and exit-code propagation.
├── internal/
│   ├── app/app_test.go          # Signal context trapping & cancellation lifecycle.
│   ├── config/config_test.go    # CLI flags, argument permutation, and target matrix.
│   ├── config/helpers_test.go   # URI schemas, host:port parsing, and version comparator.
│   ├── dns/dns_test.go          # Custom nameservers, dual-stack filtering, and retry backoff.
│   ├── nic/nic_test.go          # Outbound network interface binding & dialer construction.
│   └── printers/*_test.go       # Plain, CSV, SQLite3, Export (incl. Benchmarks), Printer, and Dashboard TUI.
├── pkg/
│   ├── auth/auth_test.go        # CSPRNG bearer tokens, 0o400 files, 100-entry LRU sessions, rate limiter.
│   ├── consts/*_test.go         # Protocol aliases, default IANA ports, coded exit errors, enums.
│   ├── engine/engine_test.go    # Dynamic trigger execution, worker semaphores, and SLA alarms.
│   ├── metrics/prometheus_test.go # OpenMetrics formatting, scrape endpoints, and TLS exporter.
│   ├── probers/factory_test.go  # Centralized prober builder pattern validation across 60 protocol identifiers.
│   ├── probers/kerberos_test.go # RFC 4120 Kerberos v5 mock TCP/UDP KDC server, clock skew, and ASN.1 dissection.
│   ├── probers/sso_test.go      # OIDC discovery/JWKS, SAML 2.0 XML cert audit, and OAuth 2.0 PKCE mocks.
│   ├── probers/entra_test.go    # Microsoft Entra ID tenant/cloud discovery & JWKS expiration tests.
│   ├── probers/kms_test.go      # HashiCorp Vault, Azure Key Vault, CyberArk, AWS/GCP KMS mocks.
│   ├── probers/winrm_test.go    # WinRM/WinRMS WS-Management Identify SOAP & 401 challenge mocks.
│   ├── probers/traceroute_test.go # Localhost Layer-4 hop discovery & onHop streaming callback test.
│   ├── probers/multi_prober_test.go # Multi-target concurrent fleet throttling and cancellation tests.
│   ├── probers/phase*_test.go   # Phase 0-2 security bounds, timeouts, and regression suites.
│   ├── probers/probers_test.go  # Wire-level mock servers for databases, queues, mail, HTTP, SMB, Rsync.
│   ├── stats/stats_test.go      # RFC 3550 jitter calculation, streak tracking, and snapshots.
│   ├── utils/*_test.go          # Percentile ranks, backoff jitter, OS error classifiers, sparklines.
│   └── web/server_test.go       # Embedded Web dashboard, SSE broadcaster, auth middleware, REST API.
└── tests/
    ├── e2e/playwright/          # Browser E2E tests (auth/session/TLS, dashboard UX/canvas, XSS/CSP/export).
    └── integration/             # Live endpoint & Docker container E2E suite (-tags=integration).
```

---

## 2. Logic Flow of the Tests: Main Categories & Assertions

Testing covers four primary execution tiers with distinct positive and negative testing paths:

```mermaid
sequenceDiagram
    autonumber
    actor Tester as Test Engine
    participant Engine as Prober / Trigger Engine
    participant Mock as In-Memory Server / Socket
    participant Store as Keystore / SQLite / CSV
    participant Stats as Statistics Accumulator

    rect rgb(240, 255, 240)
        Note over Tester,Stats: Positive Testing (Happy Paths)
        Tester->>Engine: Send Valid Request (e.g. GET /api/v1/trigger with valid Bearer key)
        Engine->>Mock: Dial & Execute L4/L7 Handshake
        Mock-->>Engine: Return Protocol Frame (SYN-ACK / SSL / Banner)
        Engine->>Stats: RecordSuccess(rtt, now)
        Engine->>Store: Append to Keystore / Write CSV / Persist SQLite
        Stats-->>Tester: Assert RTT > 0, PacketLoss = 0%, Error = nil (PASS)
    end

    rect rgb(255, 240, 240)
        Note over Tester,Stats: Negative Testing (Failure & Edge Cases)
        Tester->>Engine: Send Invalid Token / Oversized Body (>1MB) / Closed Port
        Engine->>Engine: Reject via http.MaxBytesReader / Auth Validator
        Engine->>Mock: Connection Reset (ECONNRESET) / Timeout
        Mock-->>Engine: Connection Refused / No Response
        Engine->>Stats: RecordFailure("Connection Refused", now)
        Stats-->>Tester: Assert HTTP 401/413, ErrorCode Categorized, Exit Code Mapped (PASS)
    end
```

---

## 3. Technical Requirements and Setup

### 3.1. Environment Requirements
- **Go Runtime**: Go 1.26.3 (`go.mod`).
- **Node.js & Playwright**: Node.js + `@playwright/test` (`tests/e2e/playwright/`) with Chromium for UI E2E verification (`make test-ui`).
- **Docker (Windows WSL2 or Linux)**: Required only for container-backed live E2E suites (`make test-e2e`).
- **Environment Variables**:
  - `CGO_ENABLED=0` (Supported for unit/coverage tests via `make test-cover` / `make test-short`; `CGO_ENABLED=1` is required for `-race` runs).
  - `PAGER=cat` (Ensures non-paging execution in automated CI runners).

### 3.2. Constraints & Policies
- **No Residual Files**: Never write files to working repository directories during tests; always use `t.TempDir()`.
- **Parallel Execution Safety**: All tests calling `t.Parallel()` must use private instances of `stats.Statistics`, `web.Broadcaster`, and `engine.DynamicTargetRegistry`.

---

## 4. List of Tests

### 4.1. Unit & Component Test Registry

| Logical Group | Test Name | Technical Purpose / Description | Success Criteria (PASS/FAIL) |
| :--- | :--- | :--- | :--- |
| **Authentication** | `TestGenerateAuthTokenAndCompare` | Generates `>=64`-char base62 CSPRNG tokens and validates constant-time SHA-256 comparison. | PASS if tokens match `MinAuthTokenLength`, stay unique, and reject mismatches/empty strings. |
| **Authentication** | `TestSecureTokenFileLifecycle` | Persists and rotates token files with owner-only `0o400` permissions in `0o700` dirs. | PASS if short tokens are rejected, `0o400` rewrite succeeds, and cleanup removes file. |
| **Authentication** | `TestSessionStore_LifecycleLRUAndTTL` | Exercises 100-entry LRU session cap, idle TTL expiration, revocation, and validation. | PASS if oldest entry evicts above 100, idle sessions expire, and revoked IDs fail. |
| **Authentication** | `TestLoginRateLimiter` | Tests per-IP sliding-window brute-force throttling, success reset, and bounded map pruning. | PASS if >5 attempts within window block, other IPs stay allowed, and map stays bounded. |
| **CLI & Dispatch** | `TestDiagnosticExitCodes` | Verifies exit code mapping constants for usage, storage, and timeout errors. | PASS if ExitGeneralError=1, ExitUsageError=2, ExitStorageError=7. |
| **CLI & Security** | `TestTrigger_OversizedPayload_MaxBytesProtection` | Posts 2MB payload to `/api/v1/trigger` enforcing 1MB boundary limit. | PASS if server returns HTTP 400/413 Bad Request without memory bloat. |
| **Configuration** | `TestFlagsRequiringValue` | Validates value-requiring flag set against command-line registrations. | PASS if all non-boolean flags expect trailing value arguments. |
| **Configuration** | `TestResolveTargetPool` | Validates Cartesian matrix expansion across hosts, ports, and protocols. | PASS if multi-target arrays expand correctly with default ports. |
| **Configuration** | `TestParseHostPort` | Validates host:port parsing, IPv6 bracket extraction, and default port fallback. | PASS if IPv4/IPv6 strings split cleanly to valid host and uint16 port. |
| **Configuration** | `TestCheckForUpdates` | Simulates GitHub release API response parsing and version comparison. | PASS if semantic version comparison correctly identifies newer releases. |
| **DNS Resolution** | `TestDNSDialAddress` | Validates custom nameserver address normalization (`host`, `IP:port`). | PASS if IPv4/IPv6 custom DNS strings parse to valid dial endpoints. |
| **DNS Resolution** | `TestCustomDNSLookup_Fallback` | Tests resolution fallback to system resolver on custom DNS timeout. | PASS if resolver falls back gracefully and records resolution duration. |
| **Network Interface** | `TestNewNetworkInterface_ValidLocalIP` | Tests outbound socket binding to host loopback / active NIC addresses. | PASS if dialer.LocalAddr binds cleanly to designated local IP. |
| **Network Interface** | `TestNewNetworkInterface_AutoDetect` | Verifies auto-detection of default outbound network interface and gateway. | PASS if non-empty local IP is selected without errors. |
| **Printers (TUI)** | `TestSparklineRenderingModes` | Tests `shouldUseCompatGlyphs()` across environment overrides and modern/fallback block glyph sets. | PASS if legacy 3-glyph and modern 8-glyph modes render accurately. |
| **Probers (Factory)** | `TestBuildPinger_AllProtocols` | Instantiates prober instances across all 60 supported protocol identifiers. | PASS if BuildPinger produces non-nil Pinger for every protocol constant. |
| **Probers (Kerberos)**| `TestBuildKerberosASREQ` | Validates RFC 4120 DER `AS-REQ` generation with nonce, timestamp, and cipher suites. | PASS if `[APPLICATION 10]` DER packet is generated with principal and realm. |
| **Probers (Kerberos)**| `TestKerberos_ErrorCodeNames` | Validates mapping table for RFC 4120 symbolic error names (0 through 76+). | PASS if all standard error codes resolve to correct symbolic names. |
| **Probers (Kerberos)**| `TestKerberos_ETypeNames` | Validates cipher suite name table (AES256, AES128, RC4, Camellia, DES). | PASS if all 11 cipher identifiers map to standard names. |
| **Probers (Kerberos)**| `TestKerberos_DefaultOptions` | Validates default Port 88, hostname realm fallback, and custom port configuration. | PASS if Port 88 and uppercase realm defaults apply cleanly. |
| **Probers (Kerberos)**| `TestKerberos_DissectKRBError` | Dissects ASN.1 `KRB-ERROR` context tags (error code, realm, SPN, timestamp, PA-DATA). | PASS if all fields and supported PA-DATA methods are extracted. |
| **Probers (Kerberos)**| `TestKerberos_ASN1Helpers_WrapAndLength` | Validates DER length encoding across short (<128), medium (128-255), and long (>255) bounds. | PASS if ASN.1 length bytes encode and decode with zero buffer overflows. |
| **Probers (Kerberos)**| `TestKerberos_ASN1Helpers_Parsers` | Tests ASN.1 integer, string, generalized time, and principal name primitives. | PASS if all ASN.1 data types parse with boundary protection. |
| **Probers (Kerberos)**| `TestKerberos_ParseEDataPAData_AllTypes` | Validates PA-DATA sequence extraction for timestamp, etype-info2, and FAST armoring. | PASS if all pre-auth mechanisms and cipher suites are enumerated. |
| **Probers (Kerberos)**| `TestKerberos_ClockSkewCriticalAlert` | Tests microsecond clock skew calculation and $|\Delta t| \ge 300\text{s}$ warning trigger. | PASS if critical alert string is appended on $\ge 300\text{s}$ drift. |
| **Probers (Kerberos)**| `TestKerberos_UnexpectedResponses` | Asserts negative handling on short payloads, invalid application tags, and fatal errors. | PASS if malformed/unexpected responses return descriptive errors. |
| **Probers (Kerberos)**| `TestKerberos_TCP_MockServer_KRBError` | In-memory TCP mock server validating 4-byte stream framing and `--diags` telemetry. | PASS if TCP length framing exchanges and diagnostics are populated. |
| **Probers (Kerberos)**| `TestKerberos_TCP_MockServer_ASRep` | In-memory TCP mock server validating `AS-REP` ticket delivery response. | PASS if `Msg: AS-REP (11) │ Status: OK` is reported. |
| **Probers (Kerberos)**| `TestKerberos_TCP_InvalidLengthHeader`| Validates TCP stream framing protection against oversized length headers (>65536). | PASS if prober aborts and returns invalid length error. |
| **Probers (Kerberos)**| `TestKerberos_UDP_MockServer_KRBError` | In-memory UDP mock server validating raw datagram exchange and `KRB-ERROR` parsing. | PASS if UDP datagram transmits, parses, and computes latency. |
| **Probers (Kerberos)**| `TestKerberos_Timeout` | Validates context deadline expiration when KDC does not respond. | PASS if timeout error is returned cleanly without goroutine leak. |
| **Probers (SSO)**     | `TestSSO_OIDC_Discovery_And_JWKS` | Mock OIDC discovery JSON and JWKS server extracting signing algs, scopes, and key cert validity. | PASS if issuer, endpoints, signing algorithms, and nearest cert expiry days are decoded. |
| **Probers (SSO)**     | `TestSSO_OIDC_Expired_And_Warning_JWKS` | Validates JWKS cert expiration calculation and `<30d` warning / expired critical alerts. | PASS if `[CRITICAL: Cert Expired]` and `[WARNING: Nearest Cert Expires in X days]` trigger. |
| **Probers (SSO)**     | `TestSSO_SAML2_Metadata_ValidCert` | Mock SAML 2.0 XML metadata server parsing EntityID, SSO bindings, NameID formats, and signing cert. | PASS if XML DOM parses and valid certificate validity window is extracted. |
| **Probers (SSO)**     | `TestSSO_SAML2_Metadata_ExpiringSoon_And_Expired` | Validates SAML signing cert expiration alerts for expiring `<30d` and expired certificates. | PASS if `[WARNING: X days left]` and `[CRITICAL: EXPIRED on YYYY-MM-DD]` are flagged. |
| **Probers (SSO)**     | `TestSSO_OAuth2_AuthorizationServer` | Mock RFC 8414 OAuth 2.0 AS server dissecting token endpoints, grants, auth methods, and PKCE S256. | PASS if all RFC 8414 metadata fields are extracted and `PKCE: [S256]` is verified. |
| **Probers (SSO)**     | `TestSSO_OAuth2_Missing_S256` | Tests RFC 8414 metadata without S256 PKCE support flagging missing security warning. | PASS if `PKCE: [plain only - S256 missing]` notice is rendered. |
| **Probers (SSO)**     | `TestSSO_AutoDetection` | Tests automatic protocol deduction from URI paths (`/metadata.xml`, `/oauth/token`, etc.). | PASS if OIDC, SAML, and OAuth2 types are inferred accurately from path. |
| **Probers (SSO)**     | `TestSSO_ErrorHandling_And_Non200` | Tests HTTP 500 error status responses and missing target configuration errors. | PASS if non-success status codes return structured errors without crashing. |
| **Probers (SSO)**     | `TestSSO_Factory_Integration` | Validates BuildPinger instantiation for OIDC, SAML, OAUTH2, and SSO protocol constants. | PASS if BuildPinger produces initialized SSOing instances. |
| **Probers (HTTP/S)** | `TestHTTPing_Ping_Success` | Probes mock HTTP server collecting DNS, TCP, TLS, and TTFB trace timings. | PASS if TTFB > 0, HTTPStatus = 200, and RTT is within bounds. |
| **Probers (HTTP/S)** | `TestHTTPing_WAFMode_and_Options` | Tests multi-layer WAF detection (`Cloudflare + Imperva`) and custom port URL generation. | PASS if detected WAF string matches combined vendor signatures. |
| **Probers (HTTP/S)** | `TestHTTPing_SendDataAndExpectData` | Validates method dispatch (HEAD default, POST with body, GET with expect substring matching). | PASS if POST transmits payload and GET asserts expected response substring. |
| **Probers (Database)** | `TestDBing_Postgres_Handshake` | Simulates PostgreSQL SSLRequest and StartupMessage protocol handshakes. | PASS if SSL capability and server version are parsed into Diagnostics. |
| **Probers (Database)** | `TestDBing_MySQL_Handshake` | Simulates MySQL HandshakeV10 greeting frame decoding. | PASS if proto version, thread ID, and auth plugin are extracted. |
| **Probers (Database)** | `TestDBing_MSSQL_Handshake` | Simulates MSSQL TDS 7.x/8.0 PRELOGIN token exchange. | PASS if server response token is recognized and parsed. |
| **Probers (Database)** | `TestDBing_MongoDB_Handshake` | Simulates MongoDB OP_QUERY `isMaster` wire handshake. | PASS if wire reply is parsed and latency recorded. |
| **Probers (Database)** | `TestDBing_SAPHANA_Handshake` | Simulates SAP HANA SQL segment connection handshake. | PASS if connect acknowledge segment is recognized. |
| **Probers (Queue)** | `TestQueueProber_Kafka` | Validates Kafka `ApiVersions` request wire protocol negotiation. | PASS if API version response header is decoded without auth. |
| **Probers (Queue)** | `TestQueueProber_RabbitMQ` | Validates AMQP 0-9-1 `Connection.Start` frame exchange. | PASS if broker version string is extracted into Diagnostics. |
| **Probers (Mail)** | `TestMailProber_SMTP_STARTTLS` | Simulates SMTP 220 banner parsing and STARTTLS command sequence. | PASS if TLS upgrade succeeds and cipher suite is reported. |
| **Probers (Storage)** | `TestStorageProber_S3_Azure_GCS` | Simulates unauthenticated bucket HEAD requests to AWS/Azure/GCS endpoints. | PASS if endpoint latency is recorded and HTTP headers are captured. |
| **Probers (Directory)** | `TestLDAPProber_Handshake` | Simulates LDAP anonymous bind / root DSE search frame exchange. | PASS if LDAP search response is recognized. |
| **Probers (Traceroute)**| `TestRunTraceroute_Loopback` | Executes TTL-incrementing Layer-4 TCP probe sequence. | PASS if consecutive hops return TTL-exceeded / SYN-ACK responses. |
| **Statistics** | `TestRecordSuccess_RFC3550Jitter` | Validates running latency aggregates and RFC 3550 jitter calculation. | PASS if Jitter adheres to $J_i = J_{i-1} + (|D| - J_{i-1})/16$. |
| **Statistics** | `TestSnapshot_Immutability` | Verifies copy-on-read snapshot safety under concurrent write operations. | PASS if reading snapshot values causes zero race conditions. |
| **Statistics** | `TestStreakTracking` | Tracks consecutive success and failure streak counters. | PASS if streaks reset accurately on state transitions. |
| **Metrics** | `TestPrometheusExporter` | Scrapes GET `/metrics` verifying OpenMetrics syntax and gauge values. | PASS if `netping_up`, `netping_probe_duration_seconds` are exported. |
| **Dynamic Engine** | `TestDynamicEngineTCPExecution` | Dispatches dynamic probe request through worker semaphore. | PASS if TriggerResponse returns success and registers target in fleet. |
| **Dynamic Engine** | `TestDynamicEngine_ConcurrencyLimit` | Validates worker semaphore rejection under saturated context cancellation. | PASS if canceled request aborts immediately without leaked slots. |
| **Dynamic Engine** | `TestDynamicEngine_TracerouteExecution` | Triggers dynamic traceroute via DynamicEngine. | PASS if hops array is returned in TriggerResponse. |
| **Dynamic Engine** | `TestDynamicEngine_MultipleProbes` | Triggers multi-probe execution (count=3) with per-probe breakdown. | PASS if resp.Probes contains exactly 3 probe results. |
| **Dynamic Engine** | `TestDynamicEngine_SSO_All3Protocols_Execution` | Dispatches dynamic on-demand trigger probes across OIDC, SAML, and OAuth 2.0. | PASS if all 3 protocols execute through DynamicEngine and return status 200 + diagnostics. |
| **Printers (TUI)**   | `TestDashboard_FailureMessagesNeverCauseScroll` | Tests single/multi target models across 5 terminal sizes ($80\times20 \to 160\times50$) and modal states. | PASS if lines $\le H-1$ with zero terminal scrolling or modal overflow. |
| **Web & SSE** | `TestBroadcaster_BroadcastAndSubscribe` | Streams real-time ProbeEvents to concurrent SSE subscriber channels. | PASS if subscriber receives event payload with identical sequence number. |
| **Web & SSE** | `TestBroadcaster_Concurrent` | Streams high-volume events across 50 concurrent SSE subscriber goroutines. | PASS if zero deadlocks, zero dropped events, and zero race conditions occur. |
| **Web & Dashboard** | `TestLatencyComparison_BreakdownDeliveryAndDashboard` | Validates stage breakdown serialization, SSE streaming, REST history, dashboard modes (Curves, Bars, Stacked %), fleet mode restrictions, and compact tooltip diagnostics. | PASS if all latency stages stream accurately and dashboard components render cleanly. |
| **Web Server** | `TestWebServer_REST_Endpoints` | Tests `/api/v1/health`, `/api/v1/targets`, `/api/v1/metrics`, `/api/v1/probes`. | PASS if all endpoints return valid JSON and HTTP 200. |
| **Probers (Entra ID)** | `TestEntra_*` | Probes sovereign cloud defaults, JWKS `x5c` key expiry warnings, and invalid responses. | PASS if tenant metadata, cipher/TLS telemetry, and expiry alerts parse accurately. |
| **Probers (KMS/Vault)**| `TestKMS_*` | Simulates HashiCorp Vault (unsealed/standby/sealed 503), Azure KV, CyberArk, AWS/GCP KMS. | PASS if provider auto-detection, seal alerts, and request IDs match expected values. |
| **Probers (WinRM/S)** | `TestWinRM_*` | Simulates WS-Management `Identify` SOAP 200 XML and 401 `WWW-Authenticate` challenges. | PASS if vendor/OS versions, auth schemes, and TLS details parse cleanly. |
| **Web Server** | `TestWebServer_Phase0SecurityAndSessionFlow` | Validates auth login/logout, Zero-Leak query ban, CSP/CORS, export sandbox, POST-only reset. | PASS if invalid tokens, query tokens, traversal paths, and unauthorized resets are blocked. |
| **Printers & Export** | `TestExportSingleTarget_Formats` | Exports historical telemetry into CSV, TSV, JSON, and SQLite3 files. | PASS if generated files are non-empty and ANSI box characters are stripped. |
| **Utilities** | `TestSanitizeSingleLine` | Strips newlines, carriage returns, tabs, unprintable control bytes $<32$, and collapses spaces. | PASS if control characters are stripped and ANSI color escapes are preserved. |
| **Utilities** | `TestCalculatePercentile` | Calculates P50, P90, P95, and P99 SLAs using linear interpolation. | PASS if percentile values match exact mathematical interpolation. |
| **Utilities** | `TestClassifyError` | Maps OS socket error strings to canonical error taxonomy codes. | PASS if `ECONNREFUSED` maps to `"Connection Refused"`. |

---

### 4.2. End-to-End (E2E) & Integration Test Registry (`tests/integration/`)

All integration and E2E tests are executed with `-tags=integration` and probe against live production endpoints and local multi-target test harnesses:

| Category | Test Function Name | Target Service / Wire Protocol | Verification Scope & Success Criteria |
| :--- | :--- | :--- | :--- |
| **L4 / Transport** | `TestLive_TCP_Cloudflare` | `1.1.1.1:443` (TCP) | PASS if raw TCP SYN-ACK completes with RTT > 0. |
| **L4 / Transport** | `TestLive_TLS_Cloudflare` | `one.one.one.one:443` (TLS) | PASS if TLS handshake succeeds with non-zero cert expiry and TLS diags. |
| **L4 / Transport** | `TestLive_UDP_GoogleDNS` | `8.8.8.8:53` (UDP) | PASS if UDP root query completes with RTT > 0. |
| **L3 / Network** | `TestLive_ICMP_Cloudflare` | `1.1.1.1` (ICMP) | PASS if ICMP echo completes cleanly (or skips gracefully if sockets restricted). |
| **L7 Web Protocols** | `TestLive_HTTP_Cloudflare` | `1.1.1.1:80` (HTTP) | PASS if HTTP status, TTFB, and server headers are parsed. |
| **L7 Web Protocols** | `TestLive_HTTPS_Cloudflare` | `1.1.1.1:443` (HTTPS) | PASS if TLS 1.3 certificate expiration and cipher suite are extracted. |
| **L7 Web Protocols** | `TestLive_WebSocket_Echo` | `echo.websocket.org:443` (WSS) | PASS if WebSocket 101 Switching Protocols handshake completes. |
| **L7 Web Protocols** | `TestLive_gRPC_GooglePubSub` | `pubsub.googleapis.com:443` (gRPC) | PASS if HTTP/2 frame and ALPN `h2` negotiation complete. |
| **DNS Resolution** | `TestLive_DNS_UDP_Google` | `8.8.8.8:53` (DNS UDP) | PASS if standard DNS query resolves with NOERROR RCODE. |
| **DNS Resolution** | `TestLive_DNS_DoT_Cloudflare` | `1.1.1.1:853` (DNS over TLS) | PASS if TLS wrapped DNS query negotiates successfully. |
| **DNS Resolution** | `TestLive_DNS_DoH_Cloudflare` | `1.1.1.1:443` (DNS over HTTPS) | PASS if DoH HTTP/2 GET wire query returns valid answer. |
| **Cloud Storage** | `TestLive_Storage_S3` | `s3.amazonaws.com:443` (S3) | PASS if AWS S3 endpoint responds with HTTP 200/403/307. |
| **Cloud Storage** | `TestLive_Storage_AzureBlob` | `blob.core.windows.net:443` (Blob) | PASS if Azure Storage responds with HTTP status. |
| **Cloud Storage** | `TestLive_Storage_GCS` | `storage.googleapis.com:443` (GCS) | PASS if Google Cloud Storage responds with HTTP status. |
| **Enterprise Cloud**| `TestLive_O365_Graph` | `graph.microsoft.com:443` (O365) | PASS if Microsoft 365 endpoint negotiates TLS and returns HTTP status. |
| **Directory Services**| `TestLive_LDAP_ForumSys` | `ldap.forumsys.com:389` (LDAP) | PASS if LDAP root DSE search packet responds. |
| **Directory Services**| `TestLive_LDAPS_ForumSys` | `ldap.forumsys.com:636` (LDAPS) | PASS if LDAPS TLS tunnel establishes and returns root DSE. |
| **Mail & Transport**| `TestLive_Mail_SMTP_STARTTLS`| `smtp.gmail.com:587` (SMTP) | PASS if 220 banner is read and STARTTLS command sequence succeeds. |
| **Mail & Transport**| `TestLive_Mail_SMTPS` | `smtp.gmail.com:465` (SMTPS) | PASS if implicit SMTPS TLS handshake completes. |
| **Mail & Transport**| `TestLive_Mail_IMAPS` | `imap.gmail.com:993` (IMAPS) | PASS if IMAP over TLS greeting is decoded. |
| **Mail & Transport**| `TestLive_Mail_POP3S` | `pop.gmail.com:995` (POP3S) | PASS if POP3 over TLS `+OK` greeting is decoded. |
| **Remote Access** | `TestLive_SSH_GitHub` | `github.com:22` (SSH) | PASS if SSH-2.0 banner (`SSH-2.0-...`) is extracted into Diags. |
| **File Transfer** | `TestLive_FTP_Rebex` | `test.rebex.net:21` (FTP) | PASS if FTP 220 greeting banner and `FEAT` capabilities are captured. |
| **File Transfer** | `TestLive_FTPS_Rebex` | `test.rebex.net:990` (FTPS) | PASS if implicit FTPS TLS handshake and `FEAT` capabilities succeed. |
| **Databases** | `TestLive_DB_PostgreSQL` | Docker `postgresqldb` (`:5432`) | PASS if SSLRequest / StartupMessage exchanges succeed (`PostgreSQL`). |
| **Databases** | `TestLive_DB_MySQL` | Docker `mysqldb` (`:3306`) | PASS if HandshakeV10 greeting frame decodes server version. |
| **Databases** | `TestLive_DB_MSSQL` | Docker `mssqldb` (`:1433`) | PASS if TDS PRELOGIN token frame exchanges (`SQL Server`). |
| **Databases** | `TestLive_DB_Oracle` | Docker `oracledb` (`:1521`) | PASS if TNS connect request handshake completes (`TNS`). |
| **Databases** | `TestLive_DB_SAPHANA` | Docker `hanadb` (`:39013`) | PASS if SAP HANA SQL segment connection acknowledges within 30s readiness window. |
| **Databases** | `TestLive_DB_SAPHANA_Port39013`| Docker `hanadb` (`:39013`) | PASS if explicit port `39013` connects cleanly. |
| **Databases & Cache** | `TestLive_Redis_Docker_E2E` | Docker `netping-redis` (`:6379`) | PASS on prober + CLI subprocess (`redis`) with `Version:` and `Role:` diags. |
| **Databases & Cache** | `TestLive_Memcached_Docker_E2E` | Docker `netping-memcached` (`:11211`) | PASS on prober + CLI subprocess (`memcached`) with `Version:` and `Conns:` diags. |
| **Databases & Cache** | `TestLive_MongoDB_Direct_Docker_E2E` | Docker `netping-mongo` (`:27017`) | PASS on prober + CLI subprocess (`mongodb`) with `MongoDB` diags. |
| **Databases & Cache** | `TestLive_MongoDB_SRV_Atlas_E2E` | Atlas / CLI (`mongodb+srv`) | PASS if SRV shard auto-discovery resolves replica members end-to-end. |
| **Database Fleet** | `TestLive_DB_All5Protocols_Concurrent_E2E` | 5 Databases Concurrent | PASS if PG, MySQL, MSSQL, Oracle, and HANA probe concurrently without errors. |
| **CLI & Web E2E** | `TestLive_CLI_FlagCombinations_E2E` | Full CLI Flag Permutations | PASS across all flag matrix sub-tests (`--diags`, `--json`, `--send`, `--expect`, `--fast-close`). |
| **CLI & Web E2E** | `TestLive_WAF_CLI_Diags_E2E` / `TestLive_HTTP_Method_UA_CLI_E2E` | Live CLI (`--waf`, `--method`, `--user-agent`) | PASS if CLI returns HTTP 200 and expected diagnostics. |
| **Fleet E2E** | `TestLive_MultiTarget_Parallel_Fleet_E2E`| Multi-Target Fleet Probing | PASS if workers probe in parallel and aggregate into `MultiTargetSummary`. |
| **Export E2E** | `TestLive_MultiTarget_Outputs_AllFormats_E2E` | CSV, TSV, SQLite3, JSON, JSONL, NDJSON | PASS across all 6 sub-tests: all generated files parse cleanly. |
| **Entra & KMS** | `TestLive_Entra_E2E` / `_CLI_Diags_E2E` | `login.microsoftonline.com` (`entra`) | PASS if Entra discovery + JWKS metadata are printed by prober & CLI. |
| **Entra & KMS** | `TestLive_AWSKMS_E2E` / `TestLive_GCPKMS_E2E` / `TestLive_KMS_CLI_Diags_E2E` | AWS KMS / GCP KMS | PASS if cloud KMS headers and request IDs are verified. |
| **Vault Docker E2E** | `TestLive_HashiCorpVault_E2E` | Docker `netping-vault` (`:8200`) | Auto-starts `hashicorp/vault:latest`; PASS on HTTP 200 unsealed leader status. |
| **Kerberos KDC** | `TestLive_Kerberos_TCP_E2E` | MIT KDC Container (`:88` TCP) | PASS if TCP 4-byte framing connects, receives `KRB-ERROR`/`AS-REP`, and parses realm. |
| **Kerberos KDC** | `TestLive_Kerberos_UDP_E2E` | MIT KDC Container (`:88` UDP) | PASS if UDP datagram exchanges with KDC container and extracts diagnostics. |
| **Kerberos KDC** | `TestLive_Kerberos_CLI_Diags_E2E`| CLI Subprocess with `--diags` | PASS if CLI output contains `[DIAG]`, `Kerberos v5`, `ClockSkew:`, and Realm. |
| **SSO / OIDC**   | `TestLive_SSO_OIDC_Google_E2E` | Live OIDC (`accounts.google.com`) | PASS if HTTP 200, Issuer, TokenEndpoint, and JWKS key count are decoded. |
| **SSO / SAML**   | `TestLive_SSO_SAML_Microsoft_E2E` | Live SAML (`login.microsoftonline.com`) | PASS if HTTP 200, EntityID, SSO Bindings, and Signing Certificate are extracted. |
| **SSO / OAuth2** | `TestLive_SSO_OAuth2_Microsoft_E2E` | Live OAuth 2.0 (`login.microsoftonline.com`) | PASS if HTTP 200, RFC 8414 TokenEndpoint, and AuthMethods are parsed. |
| **SSO / CLI**    | `TestLive_SSO_CLI_Diags_E2E` | CLI Subprocess (`--protocol oidc --diags`) | PASS if CLI output contains `[DIAG]`, `Protocol: OIDC`, `Issuer:`, and `JWKS:`. |
| **Web REST E2E** | `TestLive_Web_REST_API_Full_E2E` | Live Embedded Web & REST API | PASS across all 10 sub-tests: Dashboard, Health, Metrics, Targets, Probes, Swagger, Config, Export, Reset. |
| **Web Reverse Proxy** | `TestLive_Web_ReverseProxy_URLPrefix_E2E` | `--url-prefix /probe` | PASS across 7 sub-tests: slash redirect, prefixed assets/APIs/SSE, unprefixed 404. |

---

### 4.3. Kerberos KDC Container E2E Integration Suite

The Kerberos End-to-End integration suite tests live Key Distribution Center (KDC) authentication handshakes, transport framing, and deep diagnostics against an automated MIT Kerberos container (`gcavalcante8808/krb5-server:latest`).

#### Container Topology & Environment:
- **Image**: `gcavalcante8808/krb5-server:latest`
- **Container Name**: `kdc-e2e-server`
- **Exposed Ports**: `88/tcp` (TCP stream framing) and `88/udp` (raw datagrams)
- **Environment Variables**:
  - `KRB5_REALM=EXAMPLE.COM`
  - `KRB5_KDC=127.0.0.1`
  - `KRB5_PASS=AdminPassword123!`

#### Cross-Platform Host Resolution (`getKDCHost()`):
- **Windows (WSL2 Docker)**: Targets `dockerHost` (`cs-main-wsl001.csysinet.com` / WSL virtual switch IP) to ensure UDP datagrams cross the Hyper-V virtual adapter boundary (since WSL2's localhost proxy forwards only TCP).
- **Linux (Native Docker)**: Targets `127.0.0.1` directly on the local network namespace.

#### Running Kerberos Integration Tests:
```bash
go test -tags=integration -v ./tests/integration -run "TestLive_Kerberos"
```

#### Verified Test Scenarios:
1. **`TestLive_Kerberos_TCP_E2E`**: Establishes TCP connection, sends 4-byte prefixed `AS-REQ`, parses `KRB-ERROR`/`AS-REP` reply payload, and validates RTT and realm.
2. **`TestLive_Kerberos_UDP_E2E`**: Transmits raw DER datagram, parses KDC reply (`KDC_ERR_C_PRINCIPAL_UNKNOWN (6)`), authoritative SPN (`krbtgt/EXAMPLE.COM`), and measures sub-millisecond UDP latency.
3. **`TestLive_Kerberos_CLI_Diags_E2E`**: Executes the compiled `netping` binary (`netping --host <kdc> --port 88 --protocol kerberos --count 2 --diags`) in a sub-process and asserts structured diagnostic output.

---

### 4.4. Single Sign-On (SSO) & Federation Integration Suite

The SSO End-to-End integration suite verifies federated authentication and authorization endpoints across **OpenID Connect (OIDC)**, **SAML 2.0**, and **OAuth 2.0**:

#### Running SSO Integration Tests:
```bash
go test -tags=integration -v ./tests/integration -run "TestLive_SSO"
```

#### Verified Test Scenarios:
1. **`TestLive_SSO_OIDC_Google_E2E`**: Performs live OIDC discovery probe against `accounts.google.com`, validates HTTP 200, and verifies parsed `issuer`, `token_endpoint`, and active JWKS signing keys.
2. **`TestLive_SSO_SAML_Microsoft_E2E`**: Probes Microsoft Entra ID SAML 2.0 metadata (`login.microsoftonline.com`), parses `entityID` (`https://sts.windows.net/`), `SingleSignOnService` bindings, and audits the X.509 signing certificate.
3. **`TestLive_SSO_OAuth2_Microsoft_E2E`**: Probes Microsoft Entra ID OAuth 2.0 Authorization Server metadata, validates HTTP 200, and extracts RFC 8414 token endpoints and client authentication methods.
4. **`TestLive_SSO_CLI_Diags_E2E`**: Executes CLI binary (`netping --host accounts.google.com --protocol oidc --count 1 --diags`) verifying end-to-end console output formatting and `[DIAG]` structured tree.

---

### 4.5. Playwright Browser Web UI E2E Suite (`tests/e2e/playwright/`)

Runs a compiled `netping` binary headless with Chromium against live embedded dashboards, reverse-proxy prefixes, TLS listeners, and simulated SSE attack streams (`make test-ui` — `9` specs):
- **`auth.spec.ts` (4 specs)**: `#authModal` gating, `HttpOnly` cookie session unlock & logout, `429` login rate limiting, `?token=`/`?auth=` query rejection + accelerated `--session-timeout` auto-lock, and HTTPS TLS (`--web-tls-cert`/`--web-tls-key`) `Secure` cookie verification.
- **`dashboard.spec.ts` (2 specs)**: KPI cards, fleet table row transitions, log stream filtering, Curves/Bars/Stacked % latency modes, zoom controls, exports, SSE disconnect badge, and `--url-prefix /probe` reverse-proxy routing + OpenAPI `/docs` modal.
- **`xss-security.spec.ts` (3 specs)**: DOM/tooltip/legend XSS neutralization (`escapeHTML`), `/docs` zero-external-network isolation & security headers (`nosniff`, `X-Frame-Options`, CSP), and `#exportModal` path-traversal rejection + `POST`-only reset enforcement.

---

## 5. Code Coverage Report

### 5.1. Measured Statement Coverage (`make test-cover`)

| Package Path | Component Responsibilities | Coverage % |
| :--- | :--- | :---: |
| `internal/app` | Signal trapping & process lifecycle management | **100.0%** |
| `internal/config` | Flag parsing, argument permutation & target expansion | **69.3%** |
| `internal/dns` | Custom DNS nameserver resolution & retry backoff | **80.2%** |
| `internal/nic` | Network interface binding & socket dialer construction | **80.4%** |
| `internal/printers` | TUI dashboard, SQLite3, CSV, TSV, JSON formatters | **73.5%** |
| `pkg/auth` | CSPRNG tokens, `0o400` storage, LRU sessions & rate limiting | **81.8%** |
| `pkg/consts` | Protocol constants, port mapping & coded exit errors | **74.3%** |
| `pkg/engine` | Dynamic trigger orchestration & worker semaphores | **77.1%** |
| `pkg/metrics` | Embedded Prometheus/OpenMetrics HTTP & TLS exporter | **93.1%** |
| `pkg/probers` | 60 L3–L7 protocol IDs, wire parsers & multi-prober | **79.5%** |
| `pkg/stats` | RFC 3550 jitter, streak tracking & snapshots | **50.3%** |
| `pkg/utils` | Percentile ranks, error taxonomy, backoff & sparklines | **86.8%** |
| `pkg/web` | Embedded web/HTTPS server, auth middleware, SSE & REST API | **74.0%** |
| `cmd` | CLI entrypoint (unit lifecycle tests; full binary also covered via `tests/integration` & Playwright) | **4.5%** |

### 5.2. How to Generate and Refresh Coverage Stats

Via `Makefile` (recommended):
```bash
make test-cover      # Delegates to build_go.sh --testsuite (go test -v -cover ./...)
make test-coverage   # Generates coverage.out summary and coverage.html report
```

Direct `go test` equivalents:
```bash
go test -coverprofile=coverage.out ./...
go test -cover ./...
go tool cover -html=coverage.out -o coverage.html
```

---

## 6. Realistic Data Simulation & Integration Testing

Integration tests simulate real-world production network traffic using live local listeners:
- **Full Fleet Probing**: Runs concurrent multi-target sweeps across mixed protocols (HTTP, TLS, DNS, TCP) in parallel.
- **Dynamic Triggering Under Load**: Spawns concurrent HTTP client workers posting continuous probe triggers to `POST /api/v1/trigger`.
- **Wire-Level Malformed Data Ingestion**: Feeds truncated byte sequences, malformed headers, and unsolicited connection resets to ensure robust error handling.

---

## 7. How to Run the Tests

### 7.1. Via `Makefile` (Windows & Linux/WSL)
```bash
make test            # Alias for test-unit (all unit + offline E2E suites with -race)
make test-short      # Fast unit tests with -short (CGO_ENABLED=0)
make test-cover      # Coverage run via build_go.sh --testsuite (go test -v -cover ./...)
make test-coverage   # Generate coverage.out and coverage.html
make test-bench      # Run Go benchmarks with -benchmem
make test-e2e        # Live endpoint & Docker integration tests (-tags=integration -race)
make test-ui         # Playwright Web UI E2E suite (9 Chromium specs)
make test-all        # Run lint, test-unit, test-ui, and test-e2e

# Target / filter overrides:
make test-unit TEST_PKGS="./pkg/auth ./pkg/web" TEST_FLAGS=-v
make test-e2e TEST_RUN="TestLive_Kerberos" TEST_FLAGS=-v
```

### 7.2. Direct Go Commands (PowerShell / Bash)
```bash
# Run all unit tests with race detector
CGO_ENABLED=1 go test -count=1 -race ./...

# Run integration test suite
CGO_ENABLED=1 go test -tags=integration -v -count=1 -race ./tests/integration/...

# Run package-specific tests with verbose output
CGO_ENABLED=1 go test -v -race ./pkg/auth ./pkg/engine ./pkg/web
```

---

## 8. Maintenance and Troubleshooting

### 8.1. Resolving Data Race Failures
If `go test -race` detects an unsynchronized memory access:
1. Identify the shared state pointer (e.g. `Statistics`, `Broadcaster`, `SessionStore`).
2. Verify that all mutation sites acquire `.Lock()` and read paths acquire `.RLock()`.
3. Use immutable snapshot value copies (`stats.Snapshot`) when transmitting data across goroutine boundaries.

### 8.2. Diagnosing Port Conflicts in Tests
If a test listener reports `bind: address already in use`:
- Ensure listeners bind to port `0` (e.g. `net.Listen("tcp", "127.0.0.1:0")`) to allow the OS kernel to assign an ephemeral port dynamically.
- Always release sockets in a `defer ln.Close()` block.

### 8.3. Keeping `TESTING.md` Synchronized
Whenever new features, protocols, or endpoints are added to `netping`:
1. Add corresponding test fixtures in the appropriate `*_test.go` file.
2. Re-run `go test -cover ./...` to verify the coverage meets or exceeds **80%**.
3. Update the test registry and coverage table in this document.
