# Netping: Trigger Mode API Architecture & Specification

This document specifies the architecture, CLI commands, security model, and REST API specification for Netping's **TRIGGER Mode**.

---

## 1. Executive Summary & Operating Modes

Netping operates in two distinct modes:

```
                      +-------------------------------------------------------------+
                      |                   NETPING HTTP SERVER                       |
                      |                                                             |
                      |  [ Telemetry & UI Routes ]       [ Trigger & Mutating API ] |
                      |  - GET /api/v1/stream (SSE)      - POST /api/v1/trigger     |
                      |  - GET /api/v1/metrics           - GET  /api/v1/trigger/status|
                      |  - GET /api/v1/targets           - POST /api/v1/export      |
                      |  - GET /api/v1/probes            - POST /api/v1/config/history|
                      |  - Web UI / Docs                 - POST|DELETE /api/v1/reset|
                      +------------------+-----------------------------+------------+
                                         |                             |
                                         +--------------+--------------+
                                                        | (Auth Middleware when --web-auth-token set)
                                                        v
                                          +-----------------------------+
                                          |    Bearer & Session Auth    |
                                          | - SHA-256 ConstantTimeCompare|
                                          | - HttpOnly LRU Cookie Session|
                                          | - Per-IP LoginRateLimiter   |
                                          +-------------+---------------+
                                                        | (Authorized)
                                                        v
                      +----------------------------+     +-----------------------------+
                      |     Event Broadcaster      |<----+   Dynamic Probing Engine    |
                      | (SSE Channels & History)   |     | - On-demand Single/Batch    |
                      +----------------------------+     | - DynamicTargetRegistry     |
                                                         +-----------------------------+
```

| Dimension | Subscriber Mode (CLI-driven) | Trigger Mode (API-driven) |
| :--- | :--- | :--- |
| **Startup Command** | `netping --host <target> --port <port> [flags] --web` | `netping --trigger-mode [--web-auth-token]` |
| **CLI Target Args** | **Required** (`--host`, `--port`, or `--uri`) | **None** (Starts idle listener daemon) |
| **Probe Execution** | Fixed targets probed continuously from CLI | Dynamic on-demand or batch probes via `POST /api/v1/trigger` |
| **Telemetry / Web UI**| Loopback public by default; gated via `--web-auth-token` when enabled | Loopback dev public if unauthenticated; gated across all API/UI routes when auth is enabled |
| **Trigger Endpoints** | Registered when `--web` server initializes dynamic executor | Enabled (`POST /api/v1/trigger`, `GET /api/v1/trigger/status`); fails closed off-loopback without auth |
| **Token Storage** | Optional (`--web-auth-token`, `--token-file`, or `NETPING_WEB_AUTH_TOKEN`) | `0o400` file (`~/.config/netping/token` or `--token-file`), ephemeral unless `--persistent-token` |

---

## 2. Bearer Token Management & Session Authentication

### 2.1 Generating & Configuring Bearer Tokens
When `--web-auth-token` is supplied (without `NETPING_WEB_AUTH_TOKEN`), `netping` generates a 64-character base62 token via `crypto/rand` and persists it with owner-only `0o400` permissions inside a `0o700` directory:

**Linux / macOS**:
```bash
netping --trigger-mode --web-auth-token --persistent-token --token-file ~/.config/netping/token
```

**Windows (Supports drive letters, forward slashes, and backslashes)**:
```powershell
netping.exe --trigger-mode --web-auth-token --persistent-token --token-file C:\Users\app\AppData\Roaming\netping\token
```

Or inject a static `>=64`-character token directly via environment variable:
```bash
export NETPING_WEB_AUTH_TOKEN="<64+ char secret token>"
netping --trigger-mode --listen 127.0.0.1:3000
```

---

### 2.2 Secure Token Storage & Lifecycle
- **Ephemeral vs Persistent**: With `--web-auth-token` alone, the generated token file is automatically deleted on graceful exit. Passing `--persistent-token` preserves and reloads the token across restarts (`Auth` mode: `Token Required (Persistent)`).
- **Default Path**: `os.UserConfigDir()/netping/token` (typically `~/.config/netping/token` on Linux or `%AppData%\netping\token` on Windows), overridable via `--token-file`.
- **Permissions**: Enforces `0o700` directory creation and `0o400` file writes (`WriteSecureTokenFile`), rejecting any stored token shorter than `MinAuthTokenLength` (`64` characters).

---

### 2.3 Verification, Session Cookies & Rate Limiting

```
[ Incoming HTTP Request ]  --->  Header ("Authorization: Bearer ..." / "X-API-Key") or Cookie ("netping_session")
                                                      |
                                                      v
                                        +---------------------------+
                                        | SHA-256 Digest +          |
                                        | subtle.ConstantTimeCompare|
                                        +-------------+-------------+
                                                      |
                                             +--------+--------+
                                             |                 |
                                      (Valid / Match)  (Invalid / Missing)
                                             |                 |
                                        [ Execute ]      [ 401 Reject ]
```

- **Constant-Time Verification**: Both strings are hashed with SHA-256 and compared via `crypto/subtle.ConstantTimeCompare` (`auth.ConstantTimeCompare`) to eliminate timing and length side-channels.
- **Browser Cookie Sessions**: Interactive UI logins (`POST /api/v1/auth/login`) issue an `HttpOnly`, `SameSite=Strict` (`Secure` over HTTPS) cookie backed by `auth.SessionStore` (100-entry LRU eviction, 24h absolute TTL, configurable idle TTL via `--session-timeout`, default `1800`s).
- **Login Brute-Force Protection**: `auth.LoginRateLimiter` tracks per-IP failures in a sliding window (default `5` failures/minute -> `429 Too Many Requests`).
- **Zero-Leak Query Policy**: Supplying `?token=` or `?auth=` query parameters is explicitly rejected with `401 Unauthorized`.

---

## 3. Starting the Netping Trigger Listener

### 3.1 CLI Startup Command
To start the daemon in authenticated Trigger Mode:

**Linux / macOS**:
```bash
netping --trigger-mode --web-auth-token --persistent-token --listen 127.0.0.1:3000
```

**Windows (PowerShell / Command Prompt)**:
```powershell
netping.exe --trigger-mode --web-auth-token --persistent-token --listen 127.0.0.1:3000
```

> [!IMPORTANT]
> **Fail-Closed Network Guardrails**:
> - Binding authenticated servers without `--web-tls-cert`/`--web-tls-key` restricts `--listen` to loopback (`127.0.0.1`) automatically (`ctop` transport invariant).
> - Binding an unauthenticated `--trigger-mode` listener to a non-loopback address fails closed (`ExitAuthError`, exit code `8`) unless `--web-auth-token` / `NETPING_WEB_AUTH_TOKEN` is set or `--allow-insecure-trigger` is explicitly passed.

### 3.2 Environment Variable Support
Ideal for Docker / Kubernetes container environments:
```bash
export NETPING_WEB_AUTH_TOKEN="<64+ char CSPRNG secret>"

netping --trigger-mode --listen 0.0.0.0:3000 --web-tls-cert /etc/netping/cert.pem --web-tls-key /etc/netping/key.pem
```

### 3.3 Startup Output
When `--web-auth-token` is enabled, `cmd/netping.go` prints the token location (`~/.config/netping/token`), auth mode, bound URL (`http://` or `https://`), and starts the REST trigger + SSE listener cleanly.

---

## 4. Trigger Mode API Specification

### 4.1 Authentication Headers & Cookies
Requests to protected endpoints supply credentials via one of:
- `Authorization: Bearer <token>`
- `X-API-Key: <token>`
- `Cookie: netping_session=<session_id>` (issued by `POST /api/v1/auth/login` for Web UI + `EventSource` SSE)

### 4.2 API Endpoints Matrix

| Endpoint | Method | Authentication (when auth enabled) | Description |
| :--- | :--- | :--- | :--- |
| `/api/v1/auth/login` | `POST` | Public (Rate-limited) | Validates `{ "token": "..." }` and issues `HttpOnly`, `SameSite=Strict` session cookie. |
| `/api/v1/auth/logout` | `POST` | Public / Session | Revokes the active session and clears the session cookie. |
| `/api/v1/auth/status` | `GET` | Public | Reports `auth_enabled`, `authenticated`, `direct_local`, and `session_timeout`. |
| `/api/v1/trigger` | `POST` | **Bearer / Session Protected** | Executes an on-demand synchronous probe (single or multi-count, `1 MB` body limit). |
| `/api/v1/trigger/status` | `GET` | **Bearer / Session Protected** | Returns trigger readiness, active target count, and history buffer stats. |
| `/api/v1/targets` | `GET` | **Bearer / Session Protected** | Lists all active CLI/dynamic monitored targets and snapshots. |
| `/api/v1/targets/{id}` | `GET` | **Bearer / Session Protected** | Retrieves the latest telemetry snapshot for a target by name, host, or IP. |
| `/api/v1/reset` | `POST` / `DELETE` | **Bearer / Session Protected** | Resets telemetry metrics, history ring buffer, and counters. |
| `/api/v1/export` | `GET` / `POST` | **Bearer / Session Protected** | Streams download (`GET ?format=...`) or writes inside `--web-export-dir` sandbox (`POST`). |
| `/api/v1/config/history` | `GET` / `POST` / `PUT` | **Bearer / Session Protected** | Gets or sets event broadcaster history capacity (`100`–`5,000,000`). |
| `/api/v1/stream` | `GET` | **Bearer / Session Protected** | Real-time Server-Sent Events (SSE) telemetry stream. |
| `/api/v1/metrics` | `GET` | **Bearer / Session Protected** | Aggregate fleet and per-target metrics. |
| `/api/v1/probes` | `GET` | **Bearer / Session Protected** | Paginated historical probe events query. |
| `/api/v1/health` | `GET` | **Bearer / Session Protected** | Server health, uptime, and broadcaster status. |
| `/docs` | `GET` | **Bearer / Session Protected** | Self-contained OpenAPI 3.0 interactive documentation UI. |
| `/api/v1/openapi.json` | `GET` | **Public** | OpenAPI 3.0 JSON specification (`/api/openapi.json`, `/swagger.json`). |

---

### 4.3 Probe Execution Schema (`POST /api/v1/trigger`)

All CLI probe execution controls are mapped 1-to-1 to the JSON request payload:

**Request Body (`application/json`)**:
```json
{
  "target": "db.corp.internal",
  "port": 5432,
  "protocol": "postgres",
  "timeout": "2.5s",
  "count": 1,
  "interval": "1s",
  "retries": 2,
  "retry_backoff": "50ms",
  "max_latency_ms": 150.0,
  "use_ipv4": true,
  "send_data": "",
  "expect_data": "",
  "service_name": "",
  "traceroute": false,
  "show_diags": true,
  "broadcast": true
}
```

**Success Response (`200 OK`)**:
```json
{
  "success": true,
  "target": "db.corp.internal:5432",
  "protocol": "POSTGRES",
  "ip": "10.0.4.12",
  "port": 5432,
  "rtt_ms": 12.45,
  "dns_time_ms": 1.20,
  "tcp_time_ms": 3.80,
  "tls_time_ms": 7.45,
  "ttfb_ms": 11.90,
  "diagnostics": "TLS 1.3 / TLS_AES_128_GCM_SHA256",
  "timestamp": "2026-08-24T15:30:00.123Z"
}
```

**Failure Response (`200 OK` with failure details)**:
```json
{
  "success": false,
  "target": "db.corp.internal:5432",
  "protocol": "POSTGRES",
  "ip": "10.0.4.12",
  "port": 5432,
  "rtt_ms": 0,
  "error": "dial tcp 10.0.4.12:5432: connect: connection refused",
  "error_code": "CONNECTION_REFUSED",
  "timestamp": "2026-08-24T15:30:00.123Z"
}
```

*(When `broadcast: true` (default), the event is dispatched in real time to SSE subscribers on `/api/v1/stream` and added to queryable history).*

---

### 4.4 CORS & Preflight Handling
The centralized `securityMiddleware` enforces strict same-origin CORS by default:
- Same-origin requests and explicitly allowlisted origins (`--web-cors-origin`, comma-separated; `"*"` is rejected) receive:
  - `Access-Control-Allow-Origin: <matching origin>` (`Vary: Origin`)
  - `Access-Control-Allow-Methods: GET, POST, PUT, DELETE, OPTIONS`
  - `Access-Control-Allow-Headers: Authorization, X-API-Key, Content-Type, Accept`
  - `Access-Control-Allow-Credentials: true`
- Unlisted cross-origin HTTP `OPTIONS` preflight requests return `403 Forbidden`; allowed preflights return `204 No Content`.

---

## 5. REST Client Invocations & Workflow Models

### Workflow 1: Direct Synchronous Trigger (No Subscription Needed)
**Target**: CI/CD pipelines, automations, ad-hoc probe scripts.

```
REST Client                                          Netping Listener (Trigger Mode)
    |                                                               |
    |  POST /api/v1/trigger                                         |
    |  Header: X-API-Key: np_live_...                               |
    |  Body: {"target": "db.corp:5432", "protocol": "postgres"}     |
    |-------------------------------------------------------------->|
    |                                                               |  [Executes Probe]
    |  HTTP 200 OK (JSON with RTT, TLS, Diags, Success/Fail)        |
    |<--------------------------------------------------------------|
```

```bash
curl -s -X POST http://127.0.0.1:3000/api/v1/trigger \
  -H "X-API-Key: np_live_4f9a8b1c7d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a" \
  -H "Content-Type: application/json" \
  -d '{"target": "db.corp.internal", "port": 5432, "protocol": "postgres", "timeout": "2s"}'
```

---

### Workflow 2: Interactive Browser UI (`#authModal` + Session Cookie + SSE)
**Target**: Web UIs and interactive monitoring sessions (`--web-auth-token`).

1. Browser loads `/` -> polls `GET /api/v1/auth/status` -> opens `#authModal` if unauthenticated.
2. Operator submits bearer token -> `POST /api/v1/auth/login` sets `HttpOnly; SameSite=Strict` `netping_session` cookie.
3. Dashboard opens `new EventSource(api('/api/v1/stream'))` (authenticated automatically via session cookie) and displays triggered probes in real time.
4. Controller calls `POST /api/v1/trigger` with `Authorization: Bearer <token>` or session cookie; broadcaster fans events to connected SSE streams.

---

## 6. Architecture & Implementation Blueprint

```
[ CLI Flags / Env ] ---> [ ProcessUserInput ]
                                 |
              +------------------+------------------+
              |                                     |
    (Subscriber Mode)                         (Trigger Mode)
              |                                     |
[ Resolve CLI Targets ]                    [ Load Keystore Hashes ]
              |                                     |
[ Start Web Server ]                       [ Start Listener Server ]
              |                                     |
[ Run CLI Probers Loop ]                   [ Await HTTP Triggers ]
```

### Module Structure:
1. **`pkg/auth` (Bearer Tokens, Sessions & Rate Limiting — Stdlib only)**:
   - `token.go`: CSPRNG `>=64`-char base62 bearer token & session ID generation, `0o400` file persistence, and SHA-256 `ConstantTimeCompare`.
   - `session.go`: Bounded 100-entry LRU session store with idle (`--session-timeout`) and 24h absolute TTLs.
   - `ratelimit.go`: Sliding-window per-IP login rate limiter (`LoginRateLimiter`) with bounded map pruning.
2. **`pkg/engine` (Dynamic Prober & Registry)**:
   - `dynamic.go`: Synchronous & multi-count on-demand execution using `probers.BuildPinger` across all `60` protocol identifiers and buffered semaphore concurrency.
   - `registry.go`: Thread-safe bounded `DynamicTargetRegistry` managing active trigger target statistics.
3. **`pkg/web` (HTTP/HTTPS Server, Security Middleware & OpenAPI)**:
   - `server.go` / `auth_handlers.go`: Central `securityMiddleware` protecting `/api/v1/*` and `/docs` when auth is enabled, `POST /api/v1/auth/login|logout`, sandboxed `--web-export-dir`, and `/api/v1/openapi.json`.
4. **`internal/config` & `cmd/netping.go`**:
   - Flags: `--trigger-mode`, `--listen`, `--web-auth-token`, `--persistent-token`, `--token-file`, `--session-timeout`, `--web-tls-cert`, `--web-tls-key`, `--web-export-dir`, `--web-cors-origin`, `--allow-insecure-trigger`.

---

## 7. Implementation Status (Completed)

- [x] Standard-library-only `pkg/auth` (`token.go`, `session.go`, `ratelimit.go`) with zero `golang.org/x/crypto` dependencies.
- [x] `pkg/engine` (`DynamicEngine`, bounded `DynamicTargetRegistry`) and `pkg/web` centralized `securityMiddleware` + session/login flow.
- [x] Self-contained `/docs` UI and Playwright Web UI E2E tests (`auth.spec.ts`, `dashboard.spec.ts`, `xss-security.spec.ts`).

---

## 8. Operational, Performance & Security Considerations

### 8.1 Authentication DoS & Brute-Force Protection
- **Constant-Time Verification**: `SHA-256` digest + `subtle.ConstantTimeCompare` avoids expensive per-request KDF allocations under floods.
- **Per-IP Rate Limiting**: `POST /api/v1/auth/login` enforces `LoginRateLimiter` (`5` attempts/minute by default -> `429 Too Many Requests`).

### 8.2 In-Transit Security & Fail-Closed Binding
- **Transport Enforcement**: When `--web-auth-token` is enabled without `--web-tls-cert`/`--web-tls-key`, listeners restrict to `127.0.0.1`; authenticated remote requests without TLS or trusted proxy HTTPS headers return `403 Forbidden`.
- **Non-Loopback Trigger Guard**: `--trigger-mode` refuses startup (`ExitAuthError`, exit code `8`) on non-loopback addresses without `--web-auth-token` (or explicit `--allow-insecure-trigger`).

### 8.3 Socket & Concurrency Resource Management
- **High-Throughput Triggering**: Rapid ad-hoc trigger execution can generate thousands of short-lived TCP sockets.
- **TIME_WAIT Mitigation**: Enable `"fast_close": true` (sets `SO_LINGER=0`) in high-frequency trigger payloads to force immediate TCP RST on close and prevent ephemeral socket exhaustion.
- **Worker Pool Limits**: Dynamic probe executions are bounded by `--trigger-concurrency` (default `100`) semaphore slots respecting `context.Context` cancellation.

### 8.4 Network Perimeter & SSRF Isolation
- Because the Trigger API probes specified network destinations, deploy `netping` behind authentication within an appropriate monitoring boundary or egress policy.

### 8.5 Export Sandboxing & Token Rotation
- **Host Export Allowlist**: `POST /api/v1/export` rejects all host-side writes unless `--web-export-dir` is configured, and validates canonicalized symlink-free paths inside that directory (`403` on traversal/escape).
- **Token Rotation**: Restarting with a new token file or `NETPING_WEB_AUTH_TOKEN` immediately invalidates prior bearer tokens and ephemeral sessions.

### 8.6 Telemetry Retention & Slow Client Isolation
- **Ring Buffer Capping**: Triggered probe events with `"broadcast": true` enter the bounded history buffer (`--history-limit`, default `1,000,000`, max `5,000,000`), zeroing evicted elements cleanly.
- **Non-Blocking SSE**: The broadcaster uses non-blocking channel select (`select { case ch <- ev: default: }`) to guarantee that slow browser clients never block trigger execution.
