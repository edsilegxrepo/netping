// Test Strategy (cmd/netping - End-to-End & Integration):
//  1. Full Lifecycle Integration: Validate key generation, idle daemon initialization, authenticated REST triggering,
//     real-time SSE streaming, standing metrics computation, and Web UI target inventory registration via httptest.Server
//     and an ephemeral local TCP echo listener (startTestTCPTarget).
//  2. Protocol Factory Coverage: Validate buildPingerForTarget construction across all 48 listed L3-L7 protocol identifiers.
//  3. Security & Boundary Hardening: Test CORS origin allowlisting, oversized HTTP body rejection (MaxBytesReader),
//     malformed JSON payloads, export path traversal rejection, invalid auth headers, and concurrent trigger bursts.
//  4. Diagnostic Exit Codes & CLI E2E: Compile the CLI binary (buildTestCLI) into t.TempDir() and verify deterministic
//     process exit codes (0..9) and non-TTY ANSI escape suppression via runCLIExitCode.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/edsilegx/netping/internal/config"
	"github.com/edsilegx/netping/pkg/auth"
	"github.com/edsilegx/netping/pkg/consts"
	"github.com/edsilegx/netping/pkg/engine"
	"github.com/edsilegx/netping/pkg/utils"
	"github.com/edsilegx/netping/pkg/web"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ==================================================
// Protocol Factory Tests
// ==================================================

func TestBuildPinger_AllProtocols(t *testing.T) {
	protocols := []consts.Protocol{
		consts.HTTP,
		consts.HTTPS,
		consts.UDP,
		consts.ICMP,
		consts.GRPC,
		consts.GRPCS,
		consts.WS,
		consts.WSS,
		consts.DNS,
		consts.DOH,
		consts.DOT,
		consts.REDIS,
		consts.REDISS,
		consts.SSH,
		consts.POSTGRES,
		consts.MYSQL,
		consts.MSSQL,
		consts.ORACLE,
		consts.MONGODB,
		consts.MONGODBS,
		consts.CASSANDRA,
		consts.CASSANDRAS,
		consts.SAPHANA,
		consts.MEMCACHED,
		consts.MEMCACHEDS,
		consts.SMTP,
		consts.SMTPS,
		consts.IMAP,
		consts.IMAPS,
		consts.POP3,
		consts.POP3S,
		consts.TLS,
		consts.LDAP,
		consts.LDAPS,
		consts.O365,
		consts.S3,
		consts.AZUREBLOB,
		consts.GCS,
		consts.KAFKA,
		consts.KAFKAS,
		consts.RABBITMQ,
		consts.AMQP,
		consts.AMQPS,
		consts.SMB,
		consts.RSYNC,
		consts.FTP,
		consts.FTPS,
		consts.TCP,
	}

	for _, proto := range protocols {
		t.Run(string(proto), func(t *testing.T) {
			tCfg := config.TargetConfig{
				Protocol: proto,
				Host:     "127.0.0.1",
				IP:       netip.MustParseAddr("127.0.0.1"),
				Port:     8080,
			}
			cfg := &config.Config{
				Protocol: proto,
				Hostname: "127.0.0.1",
				IP:       netip.MustParseAddr("127.0.0.1"),
				Port:     8080,
				Timeout:  1 * time.Second,
			}
			p := buildPingerForTarget(tCfg, *cfg, nil)
			assert.NotNil(t, p, "Pinger for protocol %s should not be nil", proto)
		})
	}
}

// ==================================================
// Test Fixtures & Trigger Server Helpers
// ==================================================

// startTestTCPTarget launches an ephemeral localhost TCP echo listener for deterministic probe tests.
func startTestTCPTarget(t *testing.T) (net.Listener, uint16) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			// Echo server for send/expect data testing
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				buf := make([]byte, 1024)
				n, _ := c.Read(buf)
				if n > 0 {
					_, _ = c.Write(buf[:n])
				}
			}(conn)
		}
	}()

	port := uint16(ln.Addr().(*net.TCPAddr).Port)
	return ln, port
}

// setupTriggerEnvironment provisions an authenticated httptest.Server backed by a
// DynamicTargetRegistry, DynamicEngine, and isolated temp export/token directories.
func setupTriggerEnvironment(t *testing.T) (*httptest.Server, string, *engine.DynamicTargetRegistry) {
	tmpDir := t.TempDir()
	tokenPath := filepath.Join(tmpDir, "keys", "web_auth_token")

	rawToken, err := auth.GenerateAuthToken()
	require.NoError(t, err)

	_, err = auth.WriteSecureTokenFile(tokenPath, rawToken)
	require.NoError(t, err)

	broadcaster := web.NewBroadcaster()
	registry := engine.NewDynamicTargetRegistry()
	dynamicEng := engine.NewDynamicEngine(broadcaster, registry, 50)

	server := web.NewServer("127.0.0.1:0", nil, broadcaster)
	server.SetTargetsSupplier(registry.GetFleetTargets)
	require.NoError(t, server.EnableAuthWithToken(rawToken))
	server.SetAllowedCORSOrigins("https://dash.example.com")
	server.SetExportDir(tmpDir)
	server.SetDynamicExecutor(dynamicEng)
	server.SetDynamicFleetManager(registry)

	ts := httptest.NewServer(server.Handler())
	return ts, rawToken, registry
}

// ==================================================
// Token Lifecycle & Trigger API Integration Tests
// ==================================================

func TestEndToEnd_TokenFileLifecycleAndConstantTimeAuth(t *testing.T) {
	tmpDir := t.TempDir()
	tokenPath := filepath.Join(tmpDir, "web_auth_token")

	token1, err := auth.GenerateAuthToken()
	require.NoError(t, err)
	assert.GreaterOrEqual(t, len(token1), auth.MinAuthTokenLength)

	written, err := auth.WriteSecureTokenFile(tokenPath, token1)
	require.NoError(t, err)
	assert.Equal(t, tokenPath, written)

	readBack, err := auth.ReadSecureTokenFile(tokenPath)
	require.NoError(t, err)
	assert.Equal(t, token1, readBack)
	assert.True(t, auth.ConstantTimeCompare(token1, readBack))
	assert.False(t, auth.ConstantTimeCompare(token1, "np_live_nonexistent"))

	auth.RemoveSecureTokenFile(tokenPath)
	_, err = auth.ReadSecureTokenFile(tokenPath)
	assert.Error(t, err)
}

func TestEndToEnd_TriggerMode_CORS_And_Auth(t *testing.T) {
	ts, rawKey, _ := setupTriggerEnvironment(t)
	defer ts.Close()

	// 1. CORS preflight OPTIONS request echoes allowlisted origin only (never wildcard '*')
	optReq, err := http.NewRequest(http.MethodOptions, ts.URL+"/api/v1/trigger", nil)
	require.NoError(t, err)
	optReq.Header.Set("Origin", "https://dash.example.com")
	resp, err := http.DefaultClient.Do(optReq)
	require.NoError(t, err)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusNoContent, resp.StatusCode)
	assert.Equal(t, "https://dash.example.com", resp.Header.Get("Access-Control-Allow-Origin"))
	assert.Contains(t, resp.Header.Get("Access-Control-Allow-Methods"), "POST")
	assert.Contains(t, resp.Header.Get("Access-Control-Allow-Headers"), "X-API-Key")

	// Disallowed Origin receives no Access-Control-Allow-Origin header
	badOptReq, err := http.NewRequest(http.MethodOptions, ts.URL+"/api/v1/trigger", nil)
	require.NoError(t, err)
	badOptReq.Header.Set("Origin", "https://evil.example.org")
	badOptResp, err := http.DefaultClient.Do(badOptReq)
	require.NoError(t, err)
	_ = badOptResp.Body.Close()
	assert.Empty(t, badOptResp.Header.Get("Access-Control-Allow-Origin"))

	// 2. Unauthenticated POST -> 401
	payload := `{"target":"127.0.0.1:80","protocol":"tcp"}`
	unauthReq, err := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/trigger", strings.NewReader(payload))
	require.NoError(t, err)
	respUnauth, err := http.DefaultClient.Do(unauthReq)
	require.NoError(t, err)
	defer func() { _ = respUnauth.Body.Close() }()
	assert.Equal(t, http.StatusUnauthorized, respUnauth.StatusCode)

	var errResp map[string]interface{}
	_ = json.NewDecoder(respUnauth.Body).Decode(&errResp)
	assert.Equal(t, "unauthorized", errResp["error"])

	// 3. Invalid API Key -> 401
	badKeyReq, err := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/trigger", strings.NewReader(payload))
	require.NoError(t, err)
	badKeyReq.Header.Set("X-API-Key", "np_live_wrongkey99999")
	respBadKey, err := http.DefaultClient.Do(badKeyReq)
	require.NoError(t, err)
	_ = respBadKey.Body.Close()
	assert.Equal(t, http.StatusUnauthorized, respBadKey.StatusCode)

	// 4. Valid Authorization: Bearer Header -> 200
	bearerReq, err := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/trigger", strings.NewReader(payload))
	require.NoError(t, err)
	bearerReq.Header.Set("Authorization", "Bearer "+rawKey)
	respBearer, err := http.DefaultClient.Do(bearerReq)
	require.NoError(t, err)
	_ = respBearer.Body.Close()
	assert.Equal(t, http.StatusOK, respBearer.StatusCode)
}

func TestEndToEnd_TriggerMode_AllPayloadsAndFeatures(t *testing.T) {
	ts, rawKey, registry := setupTriggerEnvironment(t)
	defer ts.Close()

	targetLn, targetPort := startTestTCPTarget(t)
	defer func() { _ = targetLn.Close() }()

	sendTrigger := func(req web.TriggerRequest) (*web.TriggerResponse, int, error) {
		body, _ := json.Marshal(req)
		httpReq, err := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/trigger", bytes.NewReader(body))
		if err != nil {
			return nil, 0, err
		}
		httpReq.Header.Set("X-API-Key", rawKey)
		httpReq.Header.Set("Content-Type", "application/json")

		resp, err := http.DefaultClient.Do(httpReq)
		if err != nil {
			return nil, 0, err
		}
		defer func() { _ = resp.Body.Close() }()

		var result web.TriggerResponse
		err = json.NewDecoder(resp.Body).Decode(&result)
		return &result, resp.StatusCode, err
	}

	// 1. Single Probe Execution (Default)
	res1, code, err := sendTrigger(web.TriggerRequest{
		Host:      "127.0.0.1",
		Port:      targetPort,
		Protocol:  "tcp",
		Timeout:   "1s",
		ShowDiags: true,
	})
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, code)
	assert.True(t, res1.Success)
	assert.Equal(t, "TCP", res1.Protocol)
	assert.Equal(t, targetPort, res1.Port)
	assert.Equal(t, "127.0.0.1", res1.IP)
	assert.GreaterOrEqual(t, res1.RTTMs, float64(0))
	assert.NotEmpty(t, res1.Diagnostics)
	assert.NotEmpty(t, res1.Timestamp)

	// 2. Multi-Count Probe Execution
	resMulti, code, err := sendTrigger(web.TriggerRequest{
		Host:     "127.0.0.1",
		Port:     targetPort,
		Protocol: "tcp",
		Count:    3,
		Interval: "10ms",
	})
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, code)
	assert.True(t, resMulti.Success)
	assert.Len(t, resMulti.Probes, 3)
	assert.Equal(t, uint(1), resMulti.Probes[0].Sequence)
	assert.Equal(t, uint(3), resMulti.Probes[2].Sequence)

	// 3. Custom Payload (Send & Expect) & FastClose
	resPayload, code, err := sendTrigger(web.TriggerRequest{
		Host:       "127.0.0.1",
		Port:       targetPort,
		Protocol:   "tcp",
		SendData:   "PING_ECHO_TEST",
		ExpectData: "PING_ECHO_TEST",
		FastClose:  true,
		ShowDiags:  true,
	})
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, code)
	assert.True(t, resPayload.Success)
	assert.Contains(t, resPayload.Diagnostics, "Payload Matched")

	// 4. Max Latency SLA Threshold Breach (using delayed HTTP target to guarantee deterministic SLA breach)
	httpTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(5 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer httpTarget.Close()
	u, _ := url.Parse(httpTarget.URL)
	h, p, _ := net.SplitHostPort(u.Host)
	portVal, _ := strconv.Atoi(p)

	resSLA, code, err := sendTrigger(web.TriggerRequest{
		Host:         h,
		Port:         uint16(portVal),
		Protocol:     "http",
		MaxLatencyMS: 1.0, // 1ms SLA threshold breached by 5ms delay
	})
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, code)
	assert.False(t, resSLA.Success)
	assert.Contains(t, resSLA.Error, "latency breached SLA threshold")

	// 5. Retries with Backoff
	resRetry, code, err := sendTrigger(web.TriggerRequest{
		Host:         "127.0.0.1",
		Port:         targetPort,
		Protocol:     "tcp",
		Retries:      2,
		RetryBackoff: "5ms",
	})
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, code)
	assert.True(t, resRetry.Success)

	// 6. Unreachable Target Failure Handling
	resFail, code, err := sendTrigger(web.TriggerRequest{
		Host:     "127.0.0.1",
		Port:     1, // Unused/closed port
		Protocol: "tcp",
		Timeout:  "500ms",
	})
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, code)
	assert.False(t, resFail.Success)
	assert.NotEmpty(t, resFail.Error)
	assert.NotEmpty(t, resFail.ErrorCode)

	// 7. Layer-4 Traceroute Mode
	resTrace, code, err := sendTrigger(web.TriggerRequest{
		Host:       "127.0.0.1",
		Port:       targetPort,
		Protocol:   "tcp",
		Traceroute: true,
	})
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, code)
	assert.NotNil(t, resTrace.Hops)

	// 8. HTTP Probe Method Dispatching (HEAD default, POST with send_data, GET with expect_data)
	httpBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost:
			b, _ := io.ReadAll(r.Body)
			if string(b) == `{"action":"ping"}` {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"status":"pong","code":200}`))
				return
			}
			w.WriteHeader(http.StatusBadRequest)
		case http.MethodGet:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok-service-ready"))
		case http.MethodHead:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer httpBackend.Close()
	httpU, _ := url.Parse(httpBackend.URL)
	httpH, httpPStr, _ := net.SplitHostPort(httpU.Host)
	httpPortNum, _ := strconv.Atoi(httpPStr)

	// 8a. Default HEAD probe
	resHTTPHead, code, err := sendTrigger(web.TriggerRequest{
		Host:      httpH,
		Port:      uint16(httpPortNum),
		Protocol:  "http",
		ShowDiags: true,
	})
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, code)
	assert.True(t, resHTTPHead.Success)
	assert.Equal(t, 200, resHTTPHead.HTTPStatus)

	// 8b. POST probe with send_data and expect_data
	resHTTPPost, code, err := sendTrigger(web.TriggerRequest{
		Host:       httpH,
		Port:       uint16(httpPortNum),
		Protocol:   "http",
		SendData:   `{"action":"ping"}`,
		ExpectData: `"status":"pong"`,
		ShowDiags:  true,
	})
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, code)
	assert.True(t, resHTTPPost.Success)
	assert.Contains(t, resHTTPPost.Diagnostics, "Sent: 17B")
	assert.Contains(t, resHTTPPost.Diagnostics, `Matched: "\"status\":\"pong\""`)

	// 8c. GET probe with expect_data
	resHTTPGet, code, err := sendTrigger(web.TriggerRequest{
		Host:       httpH,
		Port:       uint16(httpPortNum),
		Protocol:   "http",
		ExpectData: "service-ready",
		ShowDiags:  true,
	})
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, code)
	assert.True(t, resHTTPGet.Success)
	assert.Contains(t, resHTTPGet.Diagnostics, `Matched: "service-ready"`)

	// 9. Kerberos Protocol Probe via Trigger API
	resKrb, code, err := sendTrigger(web.TriggerRequest{
		Host:      "127.0.0.1",
		Port:      targetPort,
		Protocol:  "kerberos",
		ShowDiags: true,
	})
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, code)
	assert.Equal(t, "KERBEROS", resKrb.Protocol)

	// 10. Single Sign-On (SSO) Protocols (OIDC, SAML 2.0, OAuth 2.0)
	ssoServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "openid-configuration"):
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"issuer":"https://sso.example.com","token_endpoint":"https://sso.example.com/token","id_token_signing_alg_values_supported":["RS256"],"scopes_supported":["openid"]}`))
		case strings.Contains(r.URL.Path, "FederationMetadata.xml") || strings.Contains(r.URL.Path, "saml"):
			w.Header().Set("Content-Type", "application/xml")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<?xml version="1.0"?><EntityDescriptor entityID="https://saml.example.com/" xmlns="urn:oasis:names:tc:SAML:2.0:metadata"><IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://saml.example.com/sso"/></IDPSSODescriptor></EntityDescriptor>`))
		case strings.Contains(r.URL.Path, "oauth-authorization-server") || strings.Contains(r.URL.Path, "oauth"):
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"issuer":"https://oauth.example.com","token_endpoint":"https://oauth.example.com/token","code_challenge_methods_supported":["S256"]}`))
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer ssoServer.Close()

	ssoU, _ := url.Parse(ssoServer.URL)
	ssoH, ssoPStr, _ := net.SplitHostPort(ssoU.Host)
	ssoPortNum, _ := strconv.Atoi(ssoPStr)

	// 10a. OIDC Trigger
	resOIDC, code, err := sendTrigger(web.TriggerRequest{
		Host:      ssoH,
		Port:      uint16(ssoPortNum),
		URI:       ssoServer.URL + "/.well-known/openid-configuration",
		Protocol:  "oidc",
		ShowDiags: true,
	})
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, code)
	assert.True(t, resOIDC.Success)
	assert.Equal(t, "OIDC", resOIDC.Protocol)
	assert.Contains(t, resOIDC.Diagnostics, "Protocol: OIDC")
	assert.Contains(t, resOIDC.Diagnostics, "Issuer: https://sso.example.com")

	// 10b. SAML 2.0 Trigger
	resSAML, code, err := sendTrigger(web.TriggerRequest{
		Host:      ssoH,
		Port:      uint16(ssoPortNum),
		URI:       ssoServer.URL + "/FederationMetadata/2007-06/FederationMetadata.xml",
		Protocol:  "saml",
		ShowDiags: true,
	})
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, code)
	assert.True(t, resSAML.Success)
	assert.Equal(t, "SAML", resSAML.Protocol)
	assert.Contains(t, resSAML.Diagnostics, "Protocol: SAML 2.0 Metadata")
	assert.Contains(t, resSAML.Diagnostics, "EntityID: https://saml.example.com/")

	// 10c. OAuth 2.0 Trigger
	resOAuth, code, err := sendTrigger(web.TriggerRequest{
		Host:      ssoH,
		Port:      uint16(ssoPortNum),
		URI:       ssoServer.URL + "/.well-known/oauth-authorization-server",
		Protocol:  "oauth2",
		ShowDiags: true,
	})
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, code)
	assert.True(t, resOAuth.Success)
	assert.Equal(t, "OAUTH2", resOAuth.Protocol)
	assert.Contains(t, resOAuth.Diagnostics, "Protocol: OAuth 2.0 (RFC 8414)")
	assert.Contains(t, resOAuth.Diagnostics, "Issuer: https://oauth.example.com")
	assert.Contains(t, resOAuth.Diagnostics, "PKCE: [S256]")

	// Verify target registry tracked active targets
	fleet := registry.GetFleetTargets()
	assert.GreaterOrEqual(t, len(fleet), 1)
}

func TestEndToEnd_TriggerMode_StatusAndReset(t *testing.T) {
	ts, rawKey, _ := setupTriggerEnvironment(t)
	defer ts.Close()

	// 1. GET /api/v1/trigger/status with API key
	statusReq, err := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/trigger/status", nil)
	require.NoError(t, err)
	statusReq.Header.Set("X-API-Key", rawKey)

	statusResp, err := http.DefaultClient.Do(statusReq)
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, statusResp.StatusCode)

	var statusData map[string]interface{}
	_ = json.NewDecoder(statusResp.Body).Decode(&statusData)
	_ = statusResp.Body.Close()
	assert.Equal(t, "ready", statusData["status"])
	assert.Equal(t, "trigger", statusData["mode"])
	assert.Equal(t, true, statusData["auth_enabled"])
	assert.NotEmpty(t, statusData["uptime"])

	// 2. POST /api/v1/reset with API key
	resetReq, err := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/reset", nil)
	require.NoError(t, err)
	resetReq.Header.Set("X-API-Key", rawKey)

	resetResp, err := http.DefaultClient.Do(resetReq)
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, resetResp.StatusCode)

	var resetData map[string]interface{}
	_ = json.NewDecoder(resetResp.Body).Decode(&resetData)
	_ = resetResp.Body.Close()
	assert.Equal(t, "reset", resetData["status"])
}

func TestEndToEnd_TriggerMode_RealTime_SSE_Subscription(t *testing.T) {
	ts, rawKey, _ := setupTriggerEnvironment(t)
	defer ts.Close()

	targetLn, targetPort := startTestTCPTarget(t)
	defer func() { _ = targetLn.Close() }()

	// 1. Authenticated client connects to SSE telemetry stream
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	sseReq, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/stream", nil)
	require.NoError(t, err)
	sseReq.Header.Set("Authorization", "Bearer "+rawKey)

	sseResp, err := http.DefaultClient.Do(sseReq)
	require.NoError(t, err)
	defer func() { _ = sseResp.Body.Close() }()
	assert.Equal(t, http.StatusOK, sseResp.StatusCode)
	assert.Contains(t, sseResp.Header.Get("Content-Type"), "text/event-stream")

	eventsChan := make(chan string, 10)
	go func() {
		scanner := bufio.NewScanner(sseResp.Body)
		for scanner.Scan() {
			line := scanner.Text()
			if strings.HasPrefix(line, "data: ") {
				eventsChan <- strings.TrimPrefix(line, "data: ")
			}
		}
	}()

	// Allow SSE subscription loop to register
	time.Sleep(50 * time.Millisecond)

	// 2. Trigger probe with broadcast: true
	triggerReq := web.TriggerRequest{
		Host:      "127.0.0.1",
		Port:      targetPort,
		Protocol:  "tcp",
		Timeout:   "1s",
		ShowDiags: true,
	}
	body, _ := json.Marshal(triggerReq)
	postReq, err := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/trigger", bytes.NewReader(body))
	require.NoError(t, err)
	postReq.Header.Set("X-API-Key", rawKey)
	postReq.Header.Set("Content-Type", "application/json")

	postResp, err := http.DefaultClient.Do(postReq)
	require.NoError(t, err)
	_ = postResp.Body.Close()
	assert.Equal(t, http.StatusOK, postResp.StatusCode)

	// 3. Verify event is delivered in real time over SSE connection
	select {
	case eventJSON := <-eventsChan:
		var ev web.ProbeEvent
		err := json.Unmarshal([]byte(eventJSON), &ev)
		require.NoError(t, err)
		assert.Equal(t, fmt.Sprintf("127.0.0.1:%d", targetPort), ev.Target)
		assert.Equal(t, "TCP", ev.Protocol)
		assert.True(t, ev.Success)
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("timed out waiting for real-time SSE probe event")
	}

	// 4. Verify authenticated /api/v1/metrics dynamically lists triggered target
	metricsReq, err := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/metrics", nil)
	require.NoError(t, err)
	metricsReq.Header.Set("Authorization", "Bearer "+rawKey)
	metricsResp, err := http.DefaultClient.Do(metricsReq)
	require.NoError(t, err)
	defer func() { _ = metricsResp.Body.Close() }()
	assert.Equal(t, http.StatusOK, metricsResp.StatusCode)

	var metricsData map[string]interface{}
	_ = json.NewDecoder(metricsResp.Body).Decode(&metricsData)
	assert.GreaterOrEqual(t, metricsData["target_count"], float64(1))
}

func TestEndToEnd_CompleteTriggerLifecycle(t *testing.T) {
	// =========================================================================
	// STAGE 1: CTOP-STYLE EPHEMERAL TOKEN GENERATION & SECURE STORAGE
	// =========================================================================
	tmpDir := t.TempDir()
	tokenPath := filepath.Join(tmpDir, "web_auth_token")

	rawAPIKey, err := auth.GenerateAuthToken()
	require.NoError(t, err)
	require.GreaterOrEqual(t, len(rawAPIKey), auth.MinAuthTokenLength)

	_, err = auth.WriteSecureTokenFile(tokenPath, rawAPIKey)
	require.NoError(t, err)

	// =========================================================================
	// STAGE 2: LISTENER STARTING IN TRIGGER MODE (ZERO INITIAL TARGETS)
	// =========================================================================
	broadcaster := web.NewBroadcaster()
	registry := engine.NewDynamicTargetRegistry()
	dynamicEng := engine.NewDynamicEngine(broadcaster, registry, 100)

	server := web.NewServer("127.0.0.1:0", nil, broadcaster)
	server.SetTargetsSupplier(registry.GetFleetTargets)
	require.NoError(t, server.EnableAuthWithToken(rawAPIKey))
	server.SetDynamicExecutor(dynamicEng)
	server.SetDynamicFleetManager(registry)

	ts := httptest.NewServer(server.Handler())
	defer ts.Close()

	// =========================================================================
	// STAGE 3: DASHBOARD SPA & CTOP SESSION LOGIN VIA HTTPONLY COOKIE
	// =========================================================================
	jar, err := cookiejar.New(nil)
	require.NoError(t, err)
	uiClient := &http.Client{Jar: jar}

	dashResp, err := uiClient.Get(ts.URL + "/")
	require.NoError(t, err)
	defer func() { _ = dashResp.Body.Close() }()
	assert.Equal(t, http.StatusOK, dashResp.StatusCode)
	assert.Contains(t, dashResp.Header.Get("Content-Type"), "text/html")

	loginResp, err := uiClient.Post(ts.URL+"/api/v1/auth/login", "application/json", strings.NewReader(fmt.Sprintf(`{"token":%q}`, rawAPIKey)))
	require.NoError(t, err)
	_ = loginResp.Body.Close()
	assert.Equal(t, http.StatusOK, loginResp.StatusCode)

	// =========================================================================
	// STAGE 4: AUTHENTICATED CLIENT SUBSCRIBES TO REAL-TIME SSE TELEMETRY STREAM
	// =========================================================================
	sseCtx, sseCancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer sseCancel()

	sseReq, err := http.NewRequestWithContext(sseCtx, http.MethodGet, ts.URL+"/api/v1/stream", nil)
	require.NoError(t, err)

	sseResp, err := uiClient.Do(sseReq)
	require.NoError(t, err)
	defer func() { _ = sseResp.Body.Close() }()
	assert.Equal(t, http.StatusOK, sseResp.StatusCode)
	assert.Contains(t, sseResp.Header.Get("Content-Type"), "text/event-stream")

	liveEvents := make(chan web.ProbeEvent, 5)
	go func() {
		scanner := bufio.NewScanner(sseResp.Body)
		for scanner.Scan() {
			line := scanner.Text()
			if strings.HasPrefix(line, "data: ") {
				var ev web.ProbeEvent
				if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &ev); err == nil {
					liveEvents <- ev
				}
			}
		}
	}()

	time.Sleep(50 * time.Millisecond) // Allow SSE subscription loop to register

	// =========================================================================
	// STAGE 5: REST CLIENT AUTH & PROBE TRIGGERING (TCP ECHO SERVICE)
	// =========================================================================
	targetLn, targetPort := startTestTCPTarget(t)
	defer func() { _ = targetLn.Close() }()

	triggerPayload := web.TriggerRequest{
		Host:      "127.0.0.1",
		Port:      targetPort,
		Protocol:  "tcp",
		Timeout:   "1s",
		ShowDiags: true,
		Broadcast: func(b bool) *bool { return &b }(true),
	}
	bodyBytes, err := json.Marshal(triggerPayload)
	require.NoError(t, err)

	triggerReq, err := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/trigger", bytes.NewReader(bodyBytes))
	require.NoError(t, err)
	triggerReq.Header.Set("X-API-Key", rawAPIKey)
	triggerReq.Header.Set("Content-Type", "application/json")

	triggerResp, err := http.DefaultClient.Do(triggerReq)
	require.NoError(t, err)
	defer func() { _ = triggerResp.Body.Close() }()

	// =========================================================================
	// STAGE 6: SYNCHRONOUS PROBE RESPONSE VERIFICATION
	// =========================================================================
	assert.Equal(t, http.StatusOK, triggerResp.StatusCode)
	var trigResult web.TriggerResponse
	err = json.NewDecoder(triggerResp.Body).Decode(&trigResult)
	require.NoError(t, err)

	assert.True(t, trigResult.Success)
	assert.Equal(t, "TCP", trigResult.Protocol)
	assert.Equal(t, targetPort, trigResult.Port)
	assert.GreaterOrEqual(t, trigResult.RTTMs, float64(0))
	assert.NotEmpty(t, trigResult.Diagnostics)
	assert.NotEmpty(t, trigResult.Timestamp)

	// =========================================================================
	// STAGE 7: REAL-TIME SSE SUBSCRIBER DATA RECEIPT
	// =========================================================================
	select {
	case receivedEvent := <-liveEvents:
		assert.Equal(t, fmt.Sprintf("127.0.0.1:%d", targetPort), receivedEvent.Target)
		assert.Equal(t, "TCP", receivedEvent.Protocol)
		assert.True(t, receivedEvent.Success)
		assert.GreaterOrEqual(t, receivedEvent.RTT, float64(0))
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for live SSE event in full lifecycle test")
	}

	// =========================================================================
	// STAGE 8: AUTHENTICATED WEB DASHBOARD TELEMETRY VERIFICATION
	// =========================================================================
	// 1. Check /api/v1/targets
	targetsResp, err := uiClient.Get(ts.URL + "/api/v1/targets")
	require.NoError(t, err)
	defer func() { _ = targetsResp.Body.Close() }()
	assert.Equal(t, http.StatusOK, targetsResp.StatusCode)
	var targetsData map[string]interface{}
	_ = json.NewDecoder(targetsResp.Body).Decode(&targetsData)
	assert.GreaterOrEqual(t, targetsData["total"], float64(1))

	// 2. Check /api/v1/metrics
	metricsResp, err := uiClient.Get(ts.URL + "/api/v1/metrics")
	require.NoError(t, err)
	defer func() { _ = metricsResp.Body.Close() }()
	assert.Equal(t, http.StatusOK, metricsResp.StatusCode)
	var metricsData map[string]interface{}
	_ = json.NewDecoder(metricsResp.Body).Decode(&metricsData)
	assert.GreaterOrEqual(t, metricsData["target_count"], float64(1))
	assert.GreaterOrEqual(t, metricsData["total_sent"], float64(1))

	// 3. Check /api/v1/probes history queryable by Web UI
	probesResp, err := uiClient.Get(ts.URL + "/api/v1/probes?limit=10")
	require.NoError(t, err)
	defer func() { _ = probesResp.Body.Close() }()
	assert.Equal(t, http.StatusOK, probesResp.StatusCode)
	var probesData map[string]interface{}
	_ = json.NewDecoder(probesResp.Body).Decode(&probesData)
	assert.GreaterOrEqual(t, probesData["total"], float64(1))
}

func TestEndToEnd_TriggerMode_EdgeCases_And_SecurityBoundaries(t *testing.T) {
	ts, rawKey, _ := setupTriggerEnvironment(t)
	defer ts.Close()

	targetLn, targetPort := startTestTCPTarget(t)
	defer func() { _ = targetLn.Close() }()

	// 1. Malformed JSON payload -> 400 Bad Request
	malformedReq, err := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/trigger", strings.NewReader(`{malformed_json:`))
	require.NoError(t, err)
	malformedReq.Header.Set("X-API-Key", rawKey)
	resp, err := http.DefaultClient.Do(malformedReq)
	require.NoError(t, err)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)

	// 2. Missing target/host/uri -> 400 Bad Request
	emptyTargetReq, err := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/trigger", strings.NewReader(`{"timeout":"1s"}`))
	require.NoError(t, err)
	emptyTargetReq.Header.Set("X-API-Key", rawKey)
	respEmpty, err := http.DefaultClient.Do(emptyTargetReq)
	require.NoError(t, err)
	_ = respEmpty.Body.Close()
	assert.Equal(t, http.StatusBadRequest, respEmpty.StatusCode)

	// 3. URI scheme parsing in payload (e.g. postgres://db.corp:5432)
	uriPayload := fmt.Sprintf(`{"uri":"tcp://127.0.0.1:%d","timeout":"1s"}`, targetPort)
	uriReq, err := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/trigger", strings.NewReader(uriPayload))
	require.NoError(t, err)
	uriReq.Header.Set("X-API-Key", rawKey)
	respURI, err := http.DefaultClient.Do(uriReq)
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, respURI.StatusCode)
	var uriResult web.TriggerResponse
	_ = json.NewDecoder(respURI.Body).Decode(&uriResult)
	_ = respURI.Body.Close()
	assert.True(t, uriResult.Success)

	// 4. Selective broadcasting (broadcast: false)
	sseCtx, sseCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer sseCancel()

	sseReq, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, ts.URL+"/api/v1/stream", nil)
	sseReq.Header.Set("Authorization", "Bearer "+rawKey)
	sseResp, err := http.DefaultClient.Do(sseReq)
	require.NoError(t, err)
	defer func() { _ = sseResp.Body.Close() }()

	noBroadcastReceived := make(chan struct{}, 1)
	go func() {
		scanner := bufio.NewScanner(sseResp.Body)
		for scanner.Scan() {
			line := scanner.Text()
			if strings.HasPrefix(line, "data: ") && strings.Contains(line, "SECRET_NO_BROADCAST") {
				noBroadcastReceived <- struct{}{}
			}
		}
	}()

	time.Sleep(50 * time.Millisecond)

	noBcastPayload := fmt.Sprintf(`{"target":"127.0.0.1:%d","protocol":"tcp","broadcast":false,"send_data":"SECRET_NO_BROADCAST"}`, targetPort)
	noBcastReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/trigger", strings.NewReader(noBcastPayload))
	noBcastReq.Header.Set("X-API-Key", rawKey)
	respNoBcast, err := http.DefaultClient.Do(noBcastReq)
	require.NoError(t, err)
	_ = respNoBcast.Body.Close()
	assert.Equal(t, http.StatusOK, respNoBcast.StatusCode)

	select {
	case <-noBroadcastReceived:
		t.Fatal("event with broadcast: false should not be received over SSE stream")
	case <-time.After(300 * time.Millisecond):
		// Expected: event was not broadcast
	}

	// 5. Alternate header formats: lower-case x-api-key, Authorization: apikey <key>
	caseReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/trigger", strings.NewReader(fmt.Sprintf(`{"target":"127.0.0.1:%d"}`, targetPort)))
	caseReq.Header.Set("x-api-key", rawKey)
	respCase, err := http.DefaultClient.Do(caseReq)
	require.NoError(t, err)
	_ = respCase.Body.Close()
	assert.Equal(t, http.StatusOK, respCase.StatusCode)

	apikeyPrefixReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/trigger", strings.NewReader(fmt.Sprintf(`{"target":"127.0.0.1:%d"}`, targetPort)))
	apikeyPrefixReq.Header.Set("Authorization", "apikey "+rawKey)
	respApikey, err := http.DefaultClient.Do(apikeyPrefixReq)
	require.NoError(t, err)
	_ = respApikey.Body.Close()
	assert.Equal(t, http.StatusOK, respApikey.StatusCode)

	// 6. Constant-time Token Validation & Export Path Traversal Rejection
	assert.False(t, auth.ConstantTimeCompare(rawKey, "np_live_tampered"))
	assert.False(t, auth.ConstantTimeCompare(rawKey, ""))

	traversalReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/export", strings.NewReader(`{"format":"json","path":"../../outside.json"}`))
	traversalReq.Header.Set("Authorization", "Bearer "+rawKey)
	traversalReq.Header.Set("Content-Type", "application/json")
	travResp, err := http.DefaultClient.Do(traversalReq)
	require.NoError(t, err)
	_ = travResp.Body.Close()
	assert.Equal(t, http.StatusForbidden, travResp.StatusCode)

	// 7. Concurrent Trigger Bursts (Stress Test)
	concurrencyCount := 10
	errChan := make(chan error, concurrencyCount)
	for i := 0; i < concurrencyCount; i++ {
		go func() {
			p := fmt.Sprintf(`{"target":"127.0.0.1:%d","protocol":"tcp","timeout":"1s"}`, targetPort)
			cReq, err := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/trigger", strings.NewReader(p))
			if err != nil {
				errChan <- err
				return
			}
			cReq.Header.Set("X-API-Key", rawKey)
			cResp, err := http.DefaultClient.Do(cReq)
			if err != nil {
				errChan <- err
				return
			}
			defer func() { _ = cResp.Body.Close() }()
			if cResp.StatusCode != http.StatusOK {
				errChan <- fmt.Errorf("expected 200 OK, got %d", cResp.StatusCode)
				return
			}
			errChan <- nil
		}()
	}

	for i := 0; i < concurrencyCount; i++ {
		assert.NoError(t, <-errChan)
	}

	// 8. Security Test: Oversized Payload Protection (MaxBytesReader)
	oversizedBody := strings.Repeat("a", 2<<20) // 2MB payload (exceeds 1MB limit)
	overReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/trigger", strings.NewReader(oversizedBody))
	overReq.Header.Set("X-API-Key", rawKey)
	overReq.Header.Set("Content-Type", "application/json")
	overResp, err := http.DefaultClient.Do(overReq)
	require.NoError(t, err)
	defer func() { _ = overResp.Body.Close() }()
	assert.Equal(t, http.StatusBadRequest, overResp.StatusCode, "oversized payload should be rejected with 400 Bad Request")
}

// ==================================================
// Diagnostic Exit Code & CLI Binary E2E Tests
// ==================================================

func TestDiagnosticExitCodes(t *testing.T) {
	assert.Equal(t, 0, consts.ExitSuccess)
	assert.Equal(t, 1, consts.ExitGeneralError)
	assert.Equal(t, 2, consts.ExitUsageError)
	assert.Equal(t, 3, consts.ExitDNSResolutionFailed)
	assert.Equal(t, 4, consts.ExitNetworkInterfaceError)
	assert.Equal(t, 5, consts.ExitTargetUnreachable)
	assert.Equal(t, 6, consts.ExitPartialPacketLoss)
	assert.Equal(t, 7, consts.ExitStorageError)
	assert.Equal(t, 8, consts.ExitAuthError)
	assert.Equal(t, 9, consts.ExitPermissionError)
	assert.Equal(t, 130, consts.ExitInterrupted)
}

// buildTestCLI compiles the cmd package binary into a per-test temporary directory.
func buildTestCLI(t *testing.T) string {
	t.Helper()
	binName := "netping_test_bin"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	binPath := filepath.Join(t.TempDir(), binName)
	buildCmd := exec.Command("go", "build", "-o", binPath, ".")
	out, err := buildCmd.CombinedOutput()
	require.NoError(t, err, "failed building test binary: %s", string(out))
	return binPath
}

// runCLIExitCode executes the compiled test binary with a bounded context timeout and returns its exit code and output.
func runCLIExitCode(t *testing.T, binPath string, args ...string) (int, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binPath, args...)
	outBytes, err := cmd.CombinedOutput()
	if err == nil {
		return 0, string(outBytes)
	}
	var exitErr *exec.ExitError
	if assert.ErrorAs(t, err, &exitErr) {
		return exitErr.ExitCode(), string(outBytes)
	}
	t.Fatalf("unexpected non-ExitError running %v: %v (%s)", args, err, string(outBytes))
	return -1, string(outBytes)
}

func TestCLI_ExitCodes_And_NonTTY_E2E(t *testing.T) {
	binPath := buildTestCLI(t)

	// 1. ExitSuccess (0) and Piped Non-TTY ANSI Suppression
	ln, port := startTestTCPTarget(t)
	defer func() { _ = ln.Close() }()

	code0, out0 := runCLIExitCode(t, binPath, "--host", "127.0.0.1", "--port", strconv.Itoa(int(port)), "--count", "1")
	assert.Equal(t, consts.ExitSuccess, code0, "expected ExitSuccess: %s", out0)
	assert.False(t, strings.Contains(out0, "\x1b["), "piped non-TTY stdout must suppress ANSI escape sequences: %q", out0)

	// 2. ExitGeneralError (1): trigger listener bind failure on already-occupied loopback port
	occLn, occPort := startTestTCPTarget(t)
	defer func() { _ = occLn.Close() }()
	code1, out1 := runCLIExitCode(t, binPath, "--trigger-mode", "--listen", fmt.Sprintf("127.0.0.1:%d", occPort))
	assert.Equal(t, consts.ExitGeneralError, code1, "expected ExitGeneralError on occupied port: %s", out1)

	// 3. ExitUsageError (2): conflicting flags
	code2, _ := runCLIExitCode(t, binPath, "--ipv4", "--ipv6", "--host", "127.0.0.1", "--port", "80")
	assert.Equal(t, consts.ExitUsageError, code2)

	// 4. ExitDNSResolutionFailed (3): unresolvable host (normal + --traceroute)
	code3, out3 := runCLIExitCode(t, binPath, "--host", "nonexistent-phase2-check.invalid", "--port", "80", "--count", "1")
	assert.Equal(t, consts.ExitDNSResolutionFailed, code3, "expected ExitDNSResolutionFailed: %s", out3)

	codeTraceDNS, outTraceDNS := runCLIExitCode(t, binPath, "--traceroute", "--host", "nonexistent-phase2-trace.invalid", "--port", "80")
	assert.Equal(t, consts.ExitDNSResolutionFailed, codeTraceDNS, "expected non-zero traceroute DNS failure: %s", outTraceDNS)

	// 5. ExitNetworkInterfaceError (4): unknown interface
	code4, out4 := runCLIExitCode(t, binPath, "--host", "127.0.0.1", "--port", strconv.Itoa(int(port)), "--interface", "nonexistent_nic_phase2_999", "--count", "1")
	assert.Equal(t, consts.ExitNetworkInterfaceError, code4, "expected ExitNetworkInterfaceError: %s", out4)

	// 6. ExitTargetUnreachable (5): closed loopback port
	closedLn, closedPort := startTestTCPTarget(t)
	_ = closedLn.Close()
	code5, out5 := runCLIExitCode(t, binPath, "--host", "127.0.0.1", "--port", strconv.Itoa(int(closedPort)), "--count", "1", "--timeout", "0.2")
	assert.Equal(t, consts.ExitTargetUnreachable, code5, "expected ExitTargetUnreachable: %s", out5)

	// 7. ExitPartialPacketLoss (6): 1st probe succeeds and triggers listener shutdown before 2nd probe
	flakyRawLn, lnErr := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, lnErr)
	flakyPort := uint16(flakyRawLn.Addr().(*net.TCPAddr).Port)
	go func() {
		if c, aErr := flakyRawLn.Accept(); aErr == nil {
			_ = c.Close()
		}
		_ = flakyRawLn.Close()
	}()
	code6, out6 := runCLIExitCode(t, binPath, "--host", "127.0.0.1", "--port", strconv.Itoa(int(flakyPort)), "--count", "2", "--interval", "0.2", "--timeout", "0.2")
	assert.Equal(t, consts.ExitPartialPacketLoss, code6, "expected ExitPartialPacketLoss: %s", out6)

	// 8. ExitStorageError (7): unwritable parent directory for CSV export
	badCSV := filepath.Join(t.TempDir(), "no_such_dir", "probes.csv")
	code7, out7 := runCLIExitCode(t, binPath, "--host", "127.0.0.1", "--port", strconv.Itoa(int(port)), "--output-format", "csv", "--output-file", badCSV, "--count", "1")
	assert.Equal(t, consts.ExitStorageError, code7, "expected ExitStorageError: %s", out7)

	// 9. ExitAuthError (8): invalid --tls-ca path and unauthenticated remote --trigger-mode
	badCA := filepath.Join(t.TempDir(), "missing_ca.pem")
	code8a, out8a := runCLIExitCode(t, binPath, "--host", "127.0.0.1", "--port", "443", "--protocol", "https", "--tls-ca", badCA, "--count", "1")
	assert.Equal(t, consts.ExitAuthError, code8a, "expected ExitAuthError for --tls-ca: %s", out8a)

	code8b, out8b := runCLIExitCode(t, binPath, "--trigger-mode", "--listen", "0.0.0.0:39991")
	assert.Equal(t, consts.ExitAuthError, code8b, "expected ExitAuthError for unauth non-loopback trigger: %s", out8b)

	// 10. Traceroute loopback success and Permission error mapping
	codeTrace, outTrace := runCLIExitCode(t, binPath, "--traceroute", "--host", "127.0.0.1", "--port", strconv.Itoa(int(port)), "--timeout", "0.2")
	assert.Equal(t, consts.ExitSuccess, codeTrace, "loopback traceroute should succeed: %s", outTrace)

	assert.Equal(t, consts.ExitPermissionError, exitCodeFromError(consts.WithExitCode(consts.ExitPermissionError, os.ErrPermission), consts.ExitGeneralError))
	assert.Equal(t, consts.ExitPermissionError, exitCodeFromError(os.ErrPermission, consts.ExitGeneralError))
	_ = utils.IsPermissionError(os.ErrPermission)
}
