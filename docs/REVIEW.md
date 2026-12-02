# `netping` Comprehensive Code Review & Remediation Plan

**Review Date:** 2026-11-13  
**Scope:** Entire repository (`cmd/`, `internal/`, `pkg/`, `pkg/web/dashboard.html`, `go.mod`, `Makefile`, `build.json`, `docs/`, `tests/`)  
**Toolchain Checked:** Go `go1.27.4 windows/amd64` (`go.mod` targets `1.26.3`)

---

## 1. Baseline Verification & Static Analysis

| Check | Command | Outcome | Notes |
| :--- | :--- | :--- | :--- |
| Go Vet | `go vet ./...` | Exit `0` | Clean |
| Unit Tests (Race, Windows) | `go test -race ./...` | Exit `0` (14 packages) | Passes on `windows/amd64` without `-tags=integration`; lacks coverage for concurrent Web/SSE + Prober races, unauthenticated export/history paths, and malformed wire frames |
| Vet & Race Tests (WSL Linux) | `wsl -- bash -lc 'export CGO_ENABLED=1; go vet ./... && go test -race ./...'` | Exit `0` (14 packages) | Passes on `linux/amd64` (AlmaLinux 9.8, kernel `6.18.58.1-microsoft-standard-WSL2`, `go1.27.4`); requires login shell for `gcc-toolset-14`; `net.ipv4.ping_group_range = 1	0` |
| Integration / E2E (Windows) | `go test -tags=integration -count=1 -race -v ./tests/integration` | Exit `0` (`44` pass, `3` skip, `0` fail) | Exercises live internet & local Docker/REST E2E using prebuilt `bin/netping.exe`; `MSSQL`, `SAPHANA` (both passed later in `DB_All5Protocols`), and `HashiCorpVault` skipped |
| Integration / E2E (WSL Linux) | `wsl -- bash -lc 'go build -o bin/netping ./cmd && export CGO_ENABLED=1 && go test -tags=integration -count=1 -race -v ./tests/integration'` | Exit `1` (`41` pass, `1` skip, `5` fail) | Without prebuilding `bin/netping` (`12` fail), `7` CLI/DB tests failed or couldn't exec; once `bin/netping` was built and containers started, `41` passed, `Vault` skipped, and **all `5` failures** were Linux CLI `Reply from ...` assertions broken by `vt_other.go` ANSI color codes on piped stdout |
| Linter (Default) | `golangci-lint run ./...` | Exit `0` (`0 issues`) | Permissive default ruleset |
| Linter (Strict) | `golangci-lint run --no-config --enable-only=unused,unparam,bodyclose,nilerr,errcheck,gosec ./...` | Exit `1` (`38 issues`) | `bodyclose`: 3, `gosec`: 29, `nilerr`: 2, `unparam`: 4 |
| Security Scan | `gosec -quiet ./...` | Exit `1` (`4 issues`, `61` `#nosec`) | 4× `G302` (`0644` > `0600`) in `internal/printers/csv.go`; `61` `#nosec` suppressions mask `G402` (`InsecureSkipVerify`), `G304`, `G115`, etc. |
| Vulnerability Scan | `govulncheck -show verbose ./...` | Exit `0` (`0` called, `1` module vuln) | `GO-2026-5932` in `golang.org/x/crypto@v0.58.0` (`golang.org/x/crypto/openpgp`; fixed in `v0.58.1-0.20261009181718-2f1f834330b2` / `v0.59.0` available) |

---

## 2. Detailed Findings

### 2.1 Security

1. **Missing Auth on Export/History Endpoints & Unsafe `Reset` Method ([`pkg/web/server.go`](../pkg/web/server.go#L611-L835))**
   - `handleExport` (`L682-L835`) has **no** `s.authenticate(w, r)` check and no `http.MaxBytesReader`. On `POST /api/v1/export` (`L752-L782`), it writes JSON, CSV, TSV, TXT, or SQLite `.db` directly to any client-supplied `req.Path`, allowing arbitrary host file overwrite even when API-key authentication is configured.
   - `handleHistoryConfig` (`L635-L680`) also lacks `s.authenticate(w, r)`, enabling unauthenticated callers to set `limit=100` (deleting up to 5,000,000 buffered telemetry events) or `limit=5000000` (forcing unbounded memory retention).
   - `handleReset` (`L611-L633`) calls `s.authenticate`, but does not enforce an HTTP method check (`POST`/`DELETE`), allowing state resets via `GET` (CSRF / pre-fetch risk once cookie sessions are added).

2. **Open SSRF / Network Scan Proxy, All-Interfaces Trigger Default, Permissive CORS & Plaintext Transport**
   - `Server.authenticate` ([`pkg/web/server.go`](../pkg/web/server.go#L497-L532)) returns `true` when `s.validator == nil`. Meanwhile, [`internal/config/config.go`](../internal/config/config.go#L689-L691) and [`cmd/netping.go`](../cmd/netping.go#L173) default `--trigger-mode` to `":3000"` (`0.0.0.0:3000`, all interfaces) rather than `"127.0.0.1:3000"` (contradicting `--help`), exposing an unauthenticated `/api/v1/trigger` SSRF / port-scanning proxy on the LAN whenever `--listen` and auth flags are omitted.
   - `SSOing.inspectJWKS` ([`pkg/probers/sso.go`](../pkg/probers/sso.go#L421-L433)) fetches `doc.JwksURI` returned by the probed target without scheme, host, or private-IP validation (second-order SSRF via malicious OIDC discovery JSON).
   - `Access-Control-Allow-Origin: *` is hardcoded across all JSON, auth, and SSE responses ([`pkg/web/server.go`](../pkg/web/server.go#L452), `L498`, `L536`, `L838`; [`pkg/auth/middleware.go`](../pkg/auth/middleware.go#L38), `L71`).
   - Both `pkg/web` and `pkg/metrics` only listen over plaintext HTTP (no TLS/HTTPS configuration), exposing `X-API-Key` and `Authorization: Bearer` headers in transit.
   - `handleAPIDocs` ([`pkg/web/server.go`](../pkg/web/server.go#L859-L869)) loads `swagger-ui-dist@5.11.0` from `https://unpkg.com` without Subresource Integrity (SRI) hashes and breaks in air-gapped environments.

3. **Stored / Reflected DOM XSS in Web Dashboard ([`pkg/web/dashboard.html`](../pkg/web/dashboard.html))**
   - `evtSource.onmessage` (`L3108-L3122`), `updateFleetTable` (`L1319-L1336`), `drawChart` legend (`L1675-L1679`), and `tooltipEl.innerHTML` (`L2026`) interpolate `tgtName`, `data.diagnostics`, `data.error`, `data.ip`, and `t.protocol` directly into `.innerHTML` without HTML escaping. Any malicious remote server banner/error or untrusted `/api/v1/trigger` target can execute JavaScript in the operator's browser.

4. **Over-Engineered Auth with DoS, Race & Transport Blind Spots ([`pkg/auth`](../pkg/auth), [`pkg/web/server.go`](../pkg/web/server.go#L497-L532))**
   - **KDF mismatch & DoS:** [`pkg/auth/keygen.go`](../pkg/auth/keygen.go#L31-L65) generates 256-bit CSPRNG keys (`np_live_...`) and hashes them with **Argon2id (`64 MB`)**. Slow password KDFs do not add meaningful security to 256-bit random tokens, while [`VerifyKey`](../pkg/auth/verifier.go#L33-L114) runs uncapped concurrent `64 MB` derivations on unauthenticated requests, parses `m`/`t`/`p` via `fmt.Sscanf` without upper bounds, and caches invalid keys inside `verifyCache` (`maxCacheEntries = 10000`) where `pruneExpiredVerifyCache(now)` allows OOM on floods within the 30s TTL.
   - **Lock & atomicity bugs:** `Keystore.ValidateKey` ([`pkg/auth/keystore.go`](../pkg/auth/keystore.go#L140)) stats disk and reads `ks.lastModTime` without `ks.mu`, and `saveLocked` (`L197-L203`) uses a non-atomic `os.Remove` + `os.WriteFile` fallback on Windows.
   - **Unused code & unnecessary crypto dependency:** [`pkg/auth/middleware.go`](../pkg/auth/middleware.go#L35-L69) (`RequireAuth`, `CORSMiddleware`) is dead code, and Argon2id is the sole consumer of `golang.org/x/crypto` in the repository (triggering `GO-2026-5932`).
   - **Missing practical web UI/API controls (unlike [`ctop`](../../ctop/pkg/web/server.go)):**
     - **Inconsistent per-handler auth & broken UI flow:** `s.authenticate` is only checked in 3 handlers (`handleTrigger`, `handleTriggerStatus`, `handleReset`), leaving `/api/v1/health`, `/metrics`, `/targets`, `/probes`, `/stream`, `/export`, `/config/history`, `/stats`, `/api/docs`, and `/api/openapi.json` exposed even with auth configured. Meanwhile [`dashboard.html`](../pkg/web/dashboard.html) has **no login/unlock modal** and immediately connects `EventSource` (`L3049`) and `fetch()` (`L2241`, `L2310`, `L3023`) with no cookies/headers (so browser `Reset` gets `401` and `EventSource` cannot send `X-API-Key`/`Authorization` headers).
     - **Missing guardrails:** No TLS/loopback binding enforcement (permits `--api-key-*` over plain HTTP on `0.0.0.0`), no browser session cookies (`HttpOnly; SameSite=Strict`) for UI + SSE, no login rate limiter, and no `?token=` query-leak rejection. *(Note: unlike read-only `ctop`, `netping` exposes active probing/mutating endpoints like `/api/v1/trigger`, so direct-loopback convenience must **not** bypass auth on trigger/export/history/reset routes.)*

5. **Inconsistent & Hardcoded TLS Verification (`InsecureSkipVerify: true`)**
   - Hardcoded `InsecureSkipVerify: true` across:
     - [`pkg/probers/db.go`](../pkg/probers/db.go#L101) (`L101`, `L200`)
     - [`pkg/probers/dns_query.go`](../pkg/probers/dns_query.go#L86) (`L86` DoH, `L408` DoT)
     - [`pkg/probers/ftp.go`](../pkg/probers/ftp.go#L107) (`L107`, `L186`)
     - [`pkg/probers/mail.go`](../pkg/probers/mail.go#L129) (`L129`, `L253`)
     - [`pkg/probers/memcached.go`](../pkg/probers/memcached.go#L89)
     - [`pkg/probers/redis.go`](../pkg/probers/redis.go#L118)
   - Meanwhile, `http.go` (`L92`), `grpc.go` (`L62`), `ws.go` (`L78-L81`), `ldap.go` (`L74-L77`), `entra.go` (`L99`), `kms.go` (`L94`), `sso.go` (`L71`), and `winrm.go` (`L81`) enforce verification with no user toggle, and `factory.go` never populates `SkipVerify` on `raw_tls.go` or `queue.go`.

6. **Memory Exhaustion, Header/CRLF, ANSI, CSV Formula Injection & Weak Masking Key**
   - **Redis OOM Panic:** `readRESPBulkString` ([`pkg/probers/redis.go`](../pkg/probers/redis.go#L65-L80)) allocates `make([]byte, length+2)` with no upper bound on `length` (e.g., `$2147483647\r\n` triggers an immediate OOM panic).
   - **Unbounded Peer Reads:** `ssh.go` (`L105-L120`), `rsync.go` (`L142-L167`), `redis.go` (`L83`), and `memcached.go` (`L154`) read unlimited banner/stat/module lines or populate unbounded maps from untrusted servers.
   - **WebSocket Header Injection & Static Masking Key:** [`pkg/probers/ws.go`](../pkg/probers/ws.go#L107-L115) writes `addr` into raw HTTP headers without CRLF validation and uses a static masking key (`0x1a, 0x2b, 0x3c, 0x4d`) instead of `crypto/rand`.
   - **ANSI Escape Injection:** `SanitizeSingleLine` ([`pkg/utils/utils.go`](../pkg/utils/utils.go#L238)) explicitly allows `\x1b` (`ESC`), letting malicious remote banners inject terminal control sequences into logs, TUI, and SSE.
   - **CSV Formula Injection & Permissions:** [`internal/printers/csv.go`](../internal/printers/csv.go#L30) uses `0o644` file mode (`gosec G302` at `L49`, `L57`, `L78`, `L86`), and neither `csv.go` nor `export.go` neutralizes spreadsheet formulas (`=`, `+`, `-`, `@`, `\t`, `\r`).

---

### 2.2 Data Loss, Memory Leaks & Resource Utilization

1. **`os.Exit` Bypasses `defer` Cleanup ([`cmd/netping.go`](../cmd/netping.go))**
   - `defer printer.Done()` (`L220-L224`), `defer multiDash.Close()` (`L369`), and `defer dashPrinter.Close()` (`L522`) are skipped whenever `os.Exit(...)` executes at `L483`, `L493`, `L495`, `L638`, `L640`, and `L642`. Single-target `Shutdown` also omits calling `printer.Done()` for CSV/SQLite/JSON printers, risking unflushed buffers and corrupt/incomplete output files.
2. **Zombie Process Leak & Silent Export Failures ([`internal/printers/export.go`](../internal/printers/export.go), [`cmd/netping.go`](../cmd/netping.go#L112-L128), [`pkg/web/server.go`](../pkg/web/server.go#L752-L782))**
   - `SaveFileAsync` (`export.go` `L161-L178`) spawns self-binary `--internal-async-save` via `cmd.Start()` and **never calls `cmd.Wait()`**, leaking zombie processes on POSIX/Linux and returning before data hits disk; `--internal-async-save` ignores `os.MkdirAll` errors.
   - `exportSingleTargetSQLite` (`L218`) and `exportMultiTargetSQLite` (`L479`) call `os.Remove(filePath)` *before* opening the new DB (wiping previous data if opening/writing fails) and discard SQL `Exec` errors (`_, _ = ...`).
   - `POST /api/v1/export` returns `"Successfully exported"` before the background export goroutine finishes and discards its error.
3. **Unbounded Memory Growth**
   - `singleDashboardModel.probeHistory` ([`internal/printers/dashboard.go`](../internal/printers/dashboard.go#L365)) and `multiDashboardModel.probeHistory` (`L880`) append indefinitely with no cap, contradicting [`ARCHITECTURE.md`](../ARCHITECTURE.md#L143) (which claims a 106-sample bound in terminal).
   - `DynamicTargetRegistry.stats` ([`pkg/engine/registry.go`](../pkg/engine/registry.go#L46-L63)) caches every dynamically triggered target's `Statistics` and RTT history forever with no TTL or LRU eviction.
   - `Broadcaster` ([`pkg/web/broadcaster.go`](../pkg/web/broadcaster.go#L70), `L178`) reslices `b.history` without zeroing evicted elements or shrinking backing arrays, pinning peak memory allocation.
4. **Per-Probe Client Churn & Unclosed Bodies**
   - `SSOing.Ping` ([`pkg/probers/sso.go`](../pkg/probers/sso.go#L170-L183)) and `WinRMing.Ping` ([`pkg/probers/winrm.go`](../pkg/probers/winrm.go#L169-L181)) allocate a new `http.Transport` and `http.Client` on every probe; `ws.go` omits `resp.Body.Close()`.

---

### 2.3 Concurrency, Atomicity & Logic Bugs

1. **Data Races on `stats.Statistics`**
   - Unlocked getters in [`pkg/stats/stats.go`](../pkg/stats/stats.go#L123-L125) (`IPStr`, `StartTimeFormatted`, `EndTimeFormatted`, `ProtocolStr`) read fields without `Mu.RLock()`.
   - `RetryResolveHostname` ([`internal/dns/dns.go`](../internal/dns/dns.go#L107-L115)) mutates `s.IP` and `s.HostnameChanges` without locking `s.Mu`.
   - [`pkg/probers/probers.go`](../pkg/probers/probers.go#L141) (`L141`, `L211-L223`) and [`pkg/probers/multi_prober.go`](../pkg/probers/multi_prober.go#L289) read/mutate `Statistics` fields unlocked; printers (`plain.go`, `color.go`, `csv.go`, `json.go`, `sqlite3.go`) read `*stats.Statistics` directly instead of taking a `Snapshot()`.
   - `handleTargetDetail` ([`pkg/web/server.go`](../pkg/web/server.go#L388), `L397`) reads `IP.String()` unlocked, and `handleStats` (`L434-L436`) holds `s.stats.Mu.RLock()` across JSON encoding of a struct embedding `sync.RWMutex` directly to the HTTP writer.
   - `DynamicEngine.Execute` ([`pkg/engine/dynamic.go`](../pkg/engine/dynamic.go#L225-L235)) updates `Statistics` and diagnostics across two separate lock acquisitions (non-atomic).
2. **`httptrace` Closure Races**
   - `http.go`, `entra.go`, `kms.go`, `o365.go`, `storage.go`, `sso.go`, and `winrm.go` mutate local variables inside `httptrace.ClientTrace` callbacks from transport/dial goroutines without synchronization, racing if `client.Do` returns early on timeout/cancellation.
3. **Broken Loop Cancellation ([`pkg/engine/dynamic.go`](../pkg/engine/dynamic.go#L157-L161))**
   - `case <-ctx.Done(): break` inside `select` only breaks out of the `select`, **not** the enclosing `for` loop.
4. **Protocol & Network Driver Bugs**
   - **Traceroute ([`pkg/probers/traceroute.go`](../pkg/probers/traceroute.go)):** Only performs IPv4 TCP `IP_TTL` dials (`ttl_posix.go` / `ttl_windows.go` fail for IPv6), opens **no ICMP listener** (intermediate `responderAddr` is always `nil`), treats any non-timeout error (such as `ECONNREFUSED` or `ENETUNREACH`) as `reached = true`, and runs `net.LookupAddr` with no timeout.
   - **ICMP ([`pkg/probers/icmp.go`](../pkg/probers/icmp.go)):** Unprivileged `udp4`/`udp6` fallback dials `"udp4"` with no port (wrong socket semantics—cannot receive ICMP Echo Replies); `conn.Read` does not validate Echo Reply type, PID identifier, or sequence number.
   - **gRPC ([`pkg/probers/grpc.go`](../pkg/probers/grpc.go)):** Sends an empty body rather than a 5-byte gRPC frame header, reads `resp.Trailer.Get("grpc-status")` without draining `resp.Body` to EOF (trailers remain empty in Go until EOF), forces TLS on port `443`, ignores `opts.IP`, and breaks IPv6 URLs without brackets.
   - **Unbracketed IPv6 URL Construction:** `http.go`, `dns_query.go` (DoH), `ws.go`, `grpc.go`, `o365.go`, `storage.go`, `sso.go`, and `winrm.go` interpolate raw `target` strings into `https://%s:...` or check `strings.Contains(host, ":")`, breaking IPv6 literals.
   - **DNS IPv6 Branch Bug ([`internal/dns/dns.go`](../internal/dns/dns.go#L215-L220)):** `HasGlobalIPv6()` enumerates `net.InterfaceAddrs()` on every lookup, then assigns `filteredIPs = v4s` in *both* branches. `selectRandomIP` (`L125-L127`) returns `ipAddrs[0], nil` on `crand.Int` error (`nilerr`). `dns_query.go` (`L302`) similarly returns `nil` when `parseDNSName` fails (`nilerr`). `NewResolver` ignores its `timeout` parameter.
   - **NIC Binding ([`internal/nic/nic.go`](../internal/nic/nic.go)):** `timeout` parameter is unused; `LocalAddr` is always `*net.TCPAddr` (fails for UDP/ICMP dialers); `RemoteAddr` calls `target.AsSlice()` without checking `primaryTarget.IP.IsValid()`.
   - **MultiProber ([`pkg/probers/multi_prober.go`](../pkg/probers/multi_prober.go)):** Never updates `DestWasDown`, `TotalUptime`, `TotalDowntime`, `LongestUp`, `LongestDown`, or `EndTime`; lacks per-probe `context.WithTimeout`; blocks on `sem <- struct{}{}` without selecting on `ctx.Done()`; lacks `--resolve-every-probe`.
   - **TUI Metrics & Shutdown ([`internal/printers/dashboard.go`](../internal/printers/dashboard.go#L174-L206)):** `cloneStats` drops `LatestDNSTime`, `LatestTCPTime`, `LatestTLSTime`, `LatestTTFB`, `LatestHTTPStatus`, `LatestCertExpiry`, uptime/downtime totals/streaks, `HostnameChanges`, `RetriedHostnameLookups`, and `DestIsIP`; `Shutdown` waits with `time.Sleep(50ms)` instead of synchronization.
   - **Prometheus Exporter ([`pkg/metrics/prometheus.go`](../pkg/metrics/prometheus.go)):** Single-target uses `tcping_*` names and reads stale `s.RTTResults.Jitter` instead of `s.Jitter`; multi-target uses `netping_*` and omits uptime/downtime/jitter; both ignore `ListenAndServe()` errors.
   - **Precision Loss ([`pkg/utils/utils.go`](../pkg/utils/utils.go)):** `SecondsToDuration` truncates sub-millisecond intervals (`time.Duration(1000*seconds)*time.Millisecond`).

---

### 2.4 Performance, Scalability & Cross-Platform Support (Windows & Linux)

1. **OS Thread Pinning (`runtime.LockOSThread`)**: [`pkg/probers/probers.go`](../pkg/probers/probers.go#L125-L126) and [`pkg/probers/multi_prober.go`](../pkg/probers/multi_prober.go#L166-L167) lock every worker goroutine to a dedicated OS thread without executing thread-local syscalls, severely hurting fleet scalability.
2. **Dual SQLite Engines Linked**: [`internal/printers/sqlite3.go`](../internal/printers/sqlite3.go#L14-L15) imports `zombiezen.com/go/sqlite`, while [`internal/printers/export.go`](../internal/printers/export.go#L20) imports `modernc.org/sqlite`, linking two separate SQLite drivers into one binary.
3. **Platform-Specific Gaps**:
   - `ClassifyError` ([`pkg/utils/utils.go`](../pkg/utils/utils.go)) hardcodes Linux/Windows `errno` integer literals rather than typed `errors.Is`/`errors.As` checks in `_unix.go` / `_windows.go` files.
   - [`internal/printers/vt_other.go`](../internal/printers/vt_other.go) unconditionally returns `true`, emitting raw ANSI sequences into piped/redirected output on Linux/POSIX (unlike `vt_windows.go`). Live WSL E2E runs confirmed this directly breaks **5 CLI E2E tests** on Linux (`TestLive_SSO_CLI_Diags_E2E`, `TestLive_Entra_CLI_Diags_E2E`, `TestLive_KMS_CLI_Diags_E2E`, `TestLive_WAF_CLI_Diags_E2E`, and `TestLive_HTTP_Method_UA_CLI_E2E`), where ANSI codes split `"Reply from "` from `<hostname>`.
   - [`tests/integration/integration_test.go`](../tests/integration/integration_test.go#L1878-L2126) hardcodes prebuilt `../../bin/netping` (`netping.exe` on Windows) without auto-building it if absent, and `TestLive_MongoDB_SRV_Atlas_E2E` (`L2123`) discards `cmd.CombinedOutput()`'s error.
   - `HasGlobalIPv6()` performs uncached OS interface enumeration (`net.InterfaceAddrs()`) on every DNS resolution call.
4. **Frontend Gaps ([`pkg/web/dashboard.html`](../pkg/web/dashboard.html))**:
   - Duplicates ~300 lines of chart canvas rendering between `drawChart()` (`L1568-L1962`) and `renderChartOnContext()` (`L2327-L2627`).
   - Does not handle `evtSource.onerror` (status indicator stays green when SSE drops) and lacks a login/unlock modal + cookie-session flow (`POST /auth/login`) for authenticated dashboards and `EventSource` SSE streams.

---

### 2.5 Modularity, Code Hygiene & DRY Violations

- **Duplicate `httptrace` Instrumentation:** Identical trace setup and phase duration logic copied across `http.go`, `entra.go`, `kms.go`, `o365.go`, `storage.go`, `sso.go`, and `winrm.go`.
- **Duplicate Formatting & Inconsistent Separators:** `multi_prober.go` duplicates Color/NoColor summary blocks (and still prints legacy `TCPing started at:` / `TCPing ended at:` branding and duplicate `Statistics have been saved to:` lines, observed in `TestLive_MultiTarget_Outputs_AllFormats_E2E`); `plain.go`, `color.go`, and `export.go` duplicate summary/file serialization boilerplate; probers mix `, ` vs `|` vs `│` diagnostic separators (`o365.go`/`memcached.go` vs `storage.go`/`sso.go`/`winrm.go`).
- **Unused Exported Symbols & Parameters:**
  - `auth.RequireAuth` & `auth.CORSMiddleware` ([`pkg/auth/middleware.go`](../pkg/auth/middleware.go#L35-L69)) are unused because `pkg/web/server.go` (`L511-L521`) reimplements key extraction.
  - `DynamicTargetRegistry.TargetCount` ([`pkg/engine/registry.go`](../pkg/engine/registry.go#L134)), `BuildMultiProtocolNegotiatePacket` ([`pkg/probers/smb.go`](../pkg/probers/smb.go#L136)), `ParseHostPortArgs` ([`internal/config/helpers.go`](../internal/config/helpers.go#L53)), and boilerplate `Get*` methods on `Config` (`internal/config/config.go` `L217-L273`) and `PrinterConfig` (`internal/printers/printer.go` `L50-L58`) are unused in production code (only exercised in tests or unused altogether); `calcMinAvgMaxRttTime` ([`internal/printers/printer.go`](../internal/printers/printer.go#L151)) is a redundant 1-line unexported wrapper around `CalcMinAvgMaxRttTime`.
  - `SSOing.parseDiagnostics` ([`pkg/probers/sso.go`](../pkg/probers/sso.go#L337)) has unused `reqURL` and non-idiomatic trailing `ctx`. `SSOOptions` and `WinRMOptions` define `UseIPv4` and `UseIPv6` fields that are never wired up.
- **Hardcoded User-Agent Versions & Protocol Count Drift:** `sso.go` (`L167`, `3.7.0`) and `winrm.go` (`L167`, `0.6.2`) hardcode stale versions; protocol counts vary across comments/docs (`60` constants in `protocols.go` vs `55` in `consts.go`, `51` in `factory.go`, `49` in `probers.go`, `58` in `ARCHITECTURE.md`).
- **Monolithic Files:** `internal/config/config.go` (772 lines) and `internal/printers/dashboard.go` (1,621 lines) tightly couple flag parsing, validation, state updates, and OS exit calls.
- **Outdated / Removable Modules:** `golang.org/x/crypto` (`v0.58.0`, `GO-2026-5932` — **removable entirely** by replacing Argon2id in `pkg/auth` with Go stdlib `crypto/subtle`), `golang.org/x/net` (`v0.60.0` -> `v0.62.0`), `golang.org/x/sys` (`v0.49.0` -> `v0.50.0`), `golang.org/x/term` (`v0.47.0` -> `v0.48.0`), `golang.org/x/text` (`v0.43.0` -> `v0.44.0`), `modernc.org/sqlite` (`v1.61.0` -> `v1.62.0`).

---

### 2.6 Exit Codes & Diagnostics

Defined in [`pkg/consts/consts.go`](../pkg/consts/consts.go#L84-L92): `ExitSuccess (0)`, `ExitGeneralError (1)`, `ExitUsageError (2)`, `ExitDNSResolutionFailed (3)`, `ExitNetworkInterfaceError (4)`, `ExitTargetUnreachable (5)`, `ExitPartialPacketLoss (6)`, `ExitStorageError (7)`, `ExitInterrupted (130)`.

- **Unwired Codes:** `ExitDNSResolutionFailed (3)` and `ExitNetworkInterfaceError (4)` are **never returned** in production code (`ProcessUserInput` returns `ExitUsageError (2)` for NIC errors and ignores initial DNS resolution failures).
- **Inaccurate `--traceroute` Exit:** [`cmd/netping.go`](../cmd/netping.go#L266) returns `0` (`ExitSuccess`) even when traceroute fails or the destination is unreachable.
- **Missing Granular Codes:** No distinct exit codes for Authentication/TLS configuration errors (invalid token file permissions/TLS cert load in `--web` / `--trigger-mode`) or Local Bind/Permission errors (unprivileged ICMP `EPERM`/`WSAEACCES` or port-in-use on `--web`/`--prometheus`).
- **Live WSL Linux Runtime Verification (`AlmaLinux 9.8`, `net.ipv4.ping_group_range = 1	0`):**
  - `--host 127.0.0.1 --protocol icmp --count 1` -> exited `5` (`ExitTargetUnreachable`) with misleading TCP output (`on port 443: TCP_conn=1`, `TCPing statistics`) instead of surfacing the ICMP permission/`ping_group_range` restriction.
  - `--host 127.0.0.1 --port 65534 --count 1 | cat -v` -> leaked raw ANSI escape codes into piped stdout because `vt_other.go` always returns `true`.
  - `--host 127.0.0.1 --port 65534 --traceroute` -> printed `1  *  0.22 ms  0.07 ms  0.06 ms` (no hop IP) and exited `0`.
  - `--host nonexistent.invalid --port 80 --count 1` -> exited `5` instead of `3` (`ExitDNSResolutionFailed`).
  - `--host 127.0.0.1 --port 80 --interface nonexistent0 --count 1` -> exited `2` (`ExitUsageError`) instead of `4` (`ExitNetworkInterfaceError`).

---

## 3. Prioritized Implementation Plan

> Each phase ends with a mandatory **Exit Gate** verified on **both Windows and WSL Linux** (`export CGO_ENABLED=1` in a login shell) before advancing to the next phase.

### Phase 0 — Critical Security, Auth Simplification & Data-Loss Fixes (P0)
1. **Web API Auth, Bind Defaults, Export Sandbox & TLS (`pkg/web/server.go`, `pkg/metrics/prometheus.go`, `internal/config/config.go`, `cmd/netping.go`, `pkg/probers/sso.go`)**
   - Change `--trigger-mode` default bind address in `config.go` (`L689-691`) and `cmd/netping.go` (`L173`) from `":3000"` (`0.0.0.0`) to `"127.0.0.1:3000"` to match CLI `--help` and all other web modes.
   - Replace per-handler opt-in `s.authenticate` checks with a **single central auth middleware** (`ServeHTTP` wrapper) protecting all `/api/v1/*` and `/api/*` endpoints uniformly (exempting only `/`, `/api/v1/auth/status`, `/api/v1/auth/login`, `/api/v1/auth/logout`); enforce `http.MaxBytesReader` on request bodies and restrict `handleReset` to `POST`/`DELETE`.
   - Sandbox host-side exports under an explicit `--web-export-dir` allowlist using `filepath.Clean` + symlink resolution check (or disable host writes when unset).
   - Enforce authentication whenever `/api/v1/trigger` is enabled (including on loopback whenever auth is configured; refuse non-loopback `--trigger-mode` without auth unless explicitly opted in), and validate `JwksURI` scheme/host/IP in `sso.go` before fetching.
   - Replace wildcard CORS `*` with strict same-origin / configurable origin allowlist; bundle Swagger UI locally or pin SRI hashes; default `--prometheus` (`pkg/metrics`) to loopback (`127.0.0.1`) or honor optional TLS certificates.
2. **Fix Dashboard DOM XSS & `ctop`-Style Auth Unlock UI (`pkg/web/dashboard.html`)**
   - Replace untrusted `.innerHTML` template interpolation with safe DOM construction (`createElement` + `textContent`).
   - Implement `ctop`'s exact browser logon flow: gate startup on `GET /api/v1/auth/status` *before* connecting `EventSource('/api/v1/stream')` or polling APIs; render a blurred `#authModal` unlock overlay (password input + visibility toggle -> `POST /api/v1/auth/login` with `{ "token": ... }`); start an idle-timeout auto-lock checker and show a Logout button calling `POST /api/v1/auth/logout` (closing SSE and returning to `#authModal`).
3. **Adopt `ctop`-Style Token & Session Auth (Replacing Argon2id + JSON Keystore in `pkg/auth`, `pkg/web`, `cmd/netping.go`)**
   - Replace Argon2id, `verifyCache`, hot-reloading JSON keystore, and unused `pkg/auth/middleware.go` with Go stdlib `crypto/rand` token generation + `crypto/subtle.ConstantTimeCompare` (`>= 64`-char base62 or `np_live_...` token).
   - Add CLI flags aligned with `ctop`: `--web-auth-token` (ephemeral `0o400` token file removed on exit), `--persistent-token` (persist `0o400` token under user config dir, or accept explicit pre-shared token via env/flag for CI), `--web-tls-cert` / `--web-tls-key`, and `--session-timeout`.
   - Enforce `ctop` transport guardrails: automatically restrict `--listen` to loopback (`127.0.0.1`) when auth is enabled without TLS certificates, and reject unencrypted remote requests (`403`) unless direct TLS or trusted `X-Forwarded-Proto: https`.
   - Add `POST /api/v1/auth/login` -> `HttpOnly; SameSite=Strict` (dynamic `Secure`) LRU `SessionStore` cookie, `POST /api/v1/auth/logout`, `GET /api/v1/auth/status`, per-IP `LoginRateLimiter` (e.g., 5 failures/min), and explicit `401` rejection of `?token=` / `?auth=` query strings. Accept `Authorization: Bearer <token>` (plus `X-API-Key` header compatibility) for stateless CLI/CI clients, and keep all protected/mutating routes (`/api/v1/trigger`, `/export`, `/config/history`, `/reset`) strictly authenticated even on loopback when auth is enabled.
4. **Close Protocol DoS & Injection Vectors (`redis.go`, `ws.go`, `ssh.go`, `memcached.go`, `rsync.go`, `utils.go`, `csv.go`, `export.go`)**
   - Cap bulk string length (`1 MiB`) in `readRESPBulkString` and line/map limits across banner-reading probers.
   - Validate CRLF in `ws.go` and generate per-frame masking keys via `crypto/rand`.
   - Strip `\x1b` and control characters in `SanitizeSingleLine`, escape CSV formula prefixes (`=`, `+`, `-`, `@`, `\t`, `\r`), and tighten CSV output permissions to `0o600` (eliminating all 4 `gosec G302` findings).
5. **Prevent Exit & Export Data Loss (`cmd/netping.go`, `internal/printers/export.go`)**
   - Refactor `main()` into `run() int` so `defer printer.Done()` and `Close()` always run prior to `os.Exit(code)`; flush non-TUI printers in `Shutdown`.
   - Replace `SaveFileAsync` fire-and-forget subprocess spawning (zombie leak) with tracked background export workers or atomic temp-file writes (`write temp -> verify -> rename`), removing premature `os.Remove` and checking all SQLite `Exec` errors.
6. **Remove `golang.org/x/crypto` & Upgrade Dependencies (`go.mod`, `go.sum`)**
   - Remove `golang.org/x/crypto` from `go.mod`/`go.sum` once Argon2id is replaced by Go stdlib `crypto/subtle` (eliminating `GO-2026-5932` by removal) and run `go mod tidy`; update remaining `golang.org/x/*` minor releases.
7. **Phase 0 Tests & Playwright Bootstrap:**
   - Unit tests for constant-time token comparison, `SessionStore` LRU/TTL, `LoginRateLimiter` `429`, `?token=` rejection, TLS/loopback enforcement, export sandbox traversal/symlink block, `JwksURI` SSRF guard, Redis `>1 MiB` cap, WS CRLF/random mask, CSV formula sanitization & `0o600`, `SanitizeSingleLine` `\x1b` strip, and `run()` `defer Done()` flush.
   - Update `cmd/netping_test.go` + `TestLive_Web_REST_API_Full_E2E` (`--web-export-dir`, `POST`-only reset, auth flows).
   - Scaffold **`tests/e2e/playwright/`** (`package.json`, `playwright.config.ts`) and run initial `auth.spec.ts` and `xss-security.spec.ts` against the live web server.
   - **Exit Gate:** `go test -race ./...`, `gosec ./...`, `govulncheck ./...`, and Playwright Phase 0 specs pass on Windows & WSL Linux.

### Phase 1 — Concurrency, Correctness & Stability (P1)
1. **Eliminate Data Races & Non-Atomic Updates (`pkg/stats`, `internal/dns`, `pkg/probers`, `internal/printers`, `pkg/web`, `pkg/engine`)**
   - Lock `IPStr`, `StartTimeFormatted`, `EndTimeFormatted`, and `ProtocolStr`; expose atomic `Statistics` methods for DNS changes, ongoing failures, `DestIsIP`, and diagnostics updates.
   - Update `handleStats` and printers to use `stats.Snapshot()` rather than holding locks during I/O or reading unlocked fields; synchronize `httptrace` callback state.
   - Fix `for { select { case <-ctx.Done(): return ... } }` in `pkg/engine/dynamic.go`.
2. **Bound Unbounded Buffers (`dashboard.go`, `registry.go`, `broadcaster.go`)**
   - Cap TUI `probeHistory` via ring buffer; add TTL/LRU eviction in `DynamicTargetRegistry`; compact/zero evicted elements in `Broadcaster` (including `SetMaxHistory`, `Broadcast`, and `ClearHistory` slice backing reclamation).
3. **Fix Broken Protocol & Network Drivers**
   - Fix `grpc.go` (5-byte frame prefix, drain `resp.Body` before trailers, honor `UseTLS` and `opts.IP`, bracket IPv6).
   - Fix `icmp.go` (correct unprivileged datagram socket usage + verify Echo Reply type, PID, and Seq) and `traceroute.go` (ICMP `TimeExceeded`/`DestinationUnreachable` listener, IPv6 hop-limit support, `ECONNREFUSED` vs drop distinction, bounded reverse DNS timeout).
   - Fix IPv6 URL bracketing via `net.JoinHostPort` across HTTP/DoH/WS/gRPC/O365/Storage/SSO/WinRM; close `resp.Body` in `ws.go`; wire configurable TLS `SkipVerify` / custom CA uniformly.
   - Fix `HasGlobalIPv6()` branch bug and honor `timeout` in `dns.go`/`nic.go`; support UDP local binding and guard invalid IP in `nic.go`.
   - Fix `MultiProber` uptime/downtime tracking, per-probe timeouts, cancelable semaphore send, and `--resolve-every-probe`.
   - Fix `SecondsToDuration` precision, `cloneStats` omitted fields, dashboard `Shutdown` synchronization, Prometheus metric consistency, and `ListenAndServe` error reporting.
4. **Phase 1 Tests:**
   - Concurrent `-race` tests for `Statistics.Snapshot()` vs `/api/v1/stats` & printers, `httptrace` early-cancel race, bounded `Broadcaster`/`DynamicTargetRegistry` eviction, `grpc` framing/trailers, `icmp`/`traceroute` reply validation, `DNS` IPv6 selection, `NIC` UDP bind, `MultiProber` cancel/uptime, and `SecondsToDuration` sub-ms precision.
   - **Exit Gate:** `go test -race ./...` and strict `golangci-lint` (`bodyclose`, `nilerr`, `errcheck`) pass cleanly on Windows & WSL Linux.

### Phase 2 — Performance, Cross-Platform & Exit Codes (P2)
1. **Scheduler & HTTP Client Efficiency**
   - Remove `runtime.LockOSThread()` from `probers.go` and `multi_prober.go`.
   - Reuse per-prober `http.Transport`/`http.Client` in `SSOing` and `WinRMing`; add short-TTL caching for `HasGlobalIPv6()`.
2. **Windows & Linux Platform Optimizations**
   - Replace hardcoded `errno` numbers in `ClassifyError` with `errors_unix.go` / `errors_windows.go`.
   - Fix `vt_other.go` to verify `term.IsTerminal(int(os.Stdout.Fd()))` (restoring all 5 failing Linux CLI E2E tests).
   - Standardize platform socket tuning helpers (`sockopt_linux.go`, `sockopt_windows.go`).
3. **Granular Exit Codes & Diagnostics (`pkg/consts`, `internal/config`, `cmd`)**
   - Introduce typed errors in `config`, `dns`, `nic`, `auth/web`, and `probers` so `cmd/netping.go` returns `ExitDNSResolutionFailed (3)`, `ExitNetworkInterfaceError (4)`, `ExitStorageError (7)`, and non-zero traceroute failures accurately.
   - Add dedicated exit codes for Auth/TLS configuration failures (`ExitAuthError`) and Local Bind/Permission errors (`ExitPermissionError`).
4. **Phase 2 Tests:**
   - Subprocess CLI E2E tests verifying every exit code (`0, 1, 2, 3, 4, 5, 6, 7, 130`, `ExitAuthError`, `ExitPermissionError`), piped non-TTY ANSI suppression (`vt_other`), and `ClassifyError` OS error mapping on both Windows & WSL Linux.
   - **Exit Gate:** `go test -race ./...` + Linux/Windows CLI E2E pass (zero `vt_other` failures).

### Phase 3 — Modularity, DRY Cleanup & Full Cross-Platform Verification (P3)
1. **Consolidate SQLite Drivers:** Unify `sqlite3.go` and `export.go` on a single SQLite library and drop the redundant driver from `go.mod`.
2. **Deduplicate & Decompose:**
   - Extract shared `httptrace` helper, unified HTTP auth/CORS middleware, shared printer/exporter summary & serialization helpers (eliminating `TCPing` branding drift and duplicate `"Statistics have been saved to:"` output), uniform diagnostic formatting, shared `dashboard.html` canvas renderer + `evtSource.onerror` reconnect indicator, and build-injected User-Agents.
   - Remove unused exported helpers/parameters (`Config.Get*`, `PrinterConfig.Get*`, `BuildMultiProtocolNegotiatePacket`, `ParseHostPortArgs`, redundant `calcMinAvgMaxRttTime`, unused `reqURL` in `sso.go`), synchronize protocol count docs, and split `config.go` and `dashboard.go` into focused units.
3. **Harness Hardening, CI Targets & Full E2E + Playwright Sign-Off:**
   - Auto-build CLI test binary in `t.TempDir()` and check `exec.Command` errors in [`integration_test.go`](../tests/integration/integration_test.go#L2123); split offline mock E2E vs live external internet tests.
   - Complete full Playwright Web UI E2E suite (`dashboard.spec.ts`, `auth.spec.ts`, `xss-security.spec.ts`) and add `Makefile` targets (`test-unit`, `test-e2e`, `test-ui`, `test-all`).
   - **Exit Gate:** Full `go vet`, `go test -race ./...`, offline & integration E2E, Playwright UI suite, strict `golangci-lint`, `gosec`, and `govulncheck` green on both Windows and WSL Linux.

---

## 4. Expanded Test & Playwright Web UI E2E Strategy

### 4.1 Unit Tests (`go test -race ./...`)
* **Auth & Web (`pkg/web`, `pkg/auth`):** Constant-time token checks, `SessionStore` eviction (`100` LRU cap) + `24h` abs / idle TTL, `LoginRateLimiter` (`429` threshold & IP reset), `tls-without-loopback` startup rule, remote non-TLS `403`, `?token=`/`?auth=` `401` Zero-Leak check, export sandbox (`..` traversal & symlink escape), `POST`-only `/reset`, `MaxBytesReader`, self-contained `/docs` CSP (zero external CDN), strict CORS, and `NormalizeMetricsAddr` loopback binding (`pkg/metrics`).
* **Probers & Utils (`pkg/probers`, `pkg/utils`, `internal/printers`, `internal/dns`, `internal/nic`):** `JwksURI` SSRF private-IP block, Redis `>1 MiB` frame rejection, WS CRLF rejection & CSPRNG mask entropy, CSV formula escaping (`=,+,-,@,\t,\r`) & `0o600` file mode, `SanitizeSingleLine` `\x1b` stripping, `httptrace` early-cancel race, `DNS` IPv6 filter, `NIC` UDP bind, `ICMP`/`Traceroute` reply matching, and `SecondsToDuration` ns precision.

### 4.2 Go CLI, Process & REST/SSE E2E Tests (`cmd/`, `tests/integration/`)
* **Zero-external-dependency offline E2E (`go test -race ./...`):** Self-builds `netping` into `t.TempDir()` and exercises localhost mock TCP/HTTP/TLS/WS/gRPC/DNS servers + CLI subprocesses for: exit codes (`0–9`, `130`, `ExitAuthError`, `ExitPermissionError`), `SIGINT` + `printer.Done()` CSV/stats flush integrity (`signal_unix_test.go`), piped non-TTY `vt_other` ANSI suppression (asserting zero `\x1b[` codes), synchronous atomic export, and `--trigger-mode` authenticated REST/SSE flows.
* **External live integration (`-tags=integration`):** Keep existing `TestLive_*` checks wired to `ensureTestBinary(t)` (`t.TempDir()`) and updated for Phase 0 auth/`--web-export-dir` behavior.

### 4.3 Playwright Web UI E2E Suite (`tests/e2e/playwright/`, Chromium Headless)
Uses existing Node/`npx` tooling on both Windows and WSL Linux to spawn a freshly built `netping` binary against local loopback mock targets (covering plain, `--web-auth-token`, HTTPS TLS, `--trigger-mode`, and `--url-prefix /probe` modes):
* **`auth.spec.ts` (`ctop` UI + Cookie Workflow):**
  * With `--web-auth-token` active, loading `/` renders blurred `#authModal` and asserts zero unauthenticated `/api/v1/stream` SSE connections or metrics leak.
  * Tests empty/wrong token error states, `429` rate-limit UI message after repeated failures, successful `POST /api/v1/auth/login` unlock, reload persistence via `HttpOnly; SameSite=Strict` cookie, URL `?token=` rejection, manual **Logout** (`POST /api/v1/auth/logout` closing SSE and re-locking UI), and accelerated `--session-timeout` auto-lock.
* **`xss-security.spec.ts` (Browser Security Invariants):**
  * Injects HTML/JS payloads (`<img src=x onerror=window.__xss=1>`, `<script>`) in `target`, `diagnostics`, `error`, and `protocol` via mock triggers; verifies `window.__xss === undefined` and literal escaped rendering across Fleet table, Live Stream table, Chart legend, and Canvas hover tooltip.
  * Verifies host export path-traversal rejection error toast inside `#exportModal` and `POST`-only Reset confirmation.
* **`dashboard.spec.ts` (Core Dashboard UX & Reverse Proxy):**
  * Verifies KPI cards, single-target vs multi-target fleet transitions, live stream filtering, latency breakdown modes (`Curves`, `Bars`, `Stacked %`), chart drag zoom + Reset Zoom, client export download (`GET /api/v1/export`) & PNG graph export, API Specs modal + OpenAPI `/probe/api/openapi.json`, `evtSource.onerror` connection badge drop when server stops, and full functionality under `--url-prefix /probe`.

### 4.4 Cross-Platform Execution Matrix
| Suite | Windows (`windows/amd64`) | WSL Linux (`linux/amd64`, login shell) |
| :--- | :--- | :--- |
| Static & Vuln | `go vet ./...`, strict `golangci-lint`, `gosec ./...`, `govulncheck ./...` | Same under `wsl -- bash -lc` |
| Unit + Offline E2E | `go test -race -count=1 ./...` | `wsl -- bash -lc 'export CGO_ENABLED=1; go test -race -count=1 ./...'` |
| Playwright Web UI E2E | `npx playwright test` (or `node ./node_modules/@playwright/test/cli.js test` inside `tests/e2e/playwright`) | `wsl -- bash -lc 'cd tests/e2e/playwright && node ./node_modules/@playwright/test/cli.js test'` |
| Live Protocol Integration | `go test -tags=integration -count=1 -race ./tests/integration` | Same under `wsl -- bash -lc` with `CGO_ENABLED=1` |
