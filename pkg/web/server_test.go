// Test Strategy (pkg/web):
//  1. Dashboard & Static Content: Verify embedded HTML/JS delivery, valid HTTP headers (200 OK, text/html), and Latency Comparison UI/JS hooks.
//  2. SSE Streaming & Broadcaster: Validate real-time event delivery, context cancellation, non-blocking subscriber disconnection, and concurrent clients.
//  3. REST Endpoints & Subpath Routing: Test /api/v1/metrics, /api/v1/targets, /api/v1/probes, /api/v1/openapi.json, air-gapped /api/docs, and reverse-proxy URL prefix routing/redirects.
//  4. History Retention & Reset: Validate limit configuration bounds (100-5,000,000), ring-buffer capacity pruning/eviction, and reset endpoints (POST/405).
//  5. Data Exporting & Sandboxing: Test streaming GET and host-side POST exports (JSON, Pretty JSON, CSV, TSV, SQLite) plus --web-export-dir path-traversal rejection.
//  6. Trigger API & CORS: Verify authenticated dynamic probe execution (X-API-Key, Bearer), /api/v1/trigger/status, and strict CORS preflight allowlist enforcement.
//  7. Security & Session Flow: Validate root SPA pre-login access, Zero-Leak query-token rejection, remote TLS gate, login rate limiting (429), HttpOnly/SameSite=Strict cookies, logout revocation, and Start() loopback guardrails.
//  8. Concurrency & Race Safety: Exercise concurrent stats recording vs /api/v1/stats reads and concurrent SSE fan-out.
//
// Isolation & Mocks:
//
//	Uses ephemeral loopback binds (127.0.0.1:0), httptest.NewRecorder, t.TempDir(), mockResponseWriter, and mockExecutor without external network I/O.
package web

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/edsilegx/netping/internal/printers"
	"github.com/edsilegx/netping/pkg/stats"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ==================================================
// Server Startup & Legacy Endpoint Tests
// ==================================================

func TestWebServer(t *testing.T) {
	st := stats.NewStatistics(stats.Options{
		Hostname: "example.com",
		IP:       netip.MustParseAddr("93.184.216.34"),
		Port:     443,
	})

	broadcaster := NewBroadcaster()
	server := NewServer("127.0.0.1:0", st, broadcaster)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	err := server.Start(ctx)
	assert.NoError(t, err)

	// Test GET /
	req, _ := http.NewRequest(http.MethodGet, "http://"+server.httpServer.Addr+"/", nil)
	w := &mockResponseWriter{header: make(http.Header)}
	server.handleIndex(w, req)
	assert.Equal(t, http.StatusOK, w.statusCode)
	assert.Contains(t, string(w.body), "netping Enterprise Dashboard")

	// Test GET /api/stats
	wStats := &mockResponseWriter{header: make(http.Header)}
	server.handleStats(wStats, req)
	assert.Equal(t, http.StatusOK, wStats.statusCode)

	// Test Default Address
	sDefault := NewServer("", st, broadcaster)
	assert.Equal(t, "127.0.0.1:3000", sDefault.addr)
}

// ==================================================
// Broadcaster & SSE Streaming Tests
// ==================================================

func TestBroadcaster_SubscribeBroadcastUnsubscribe(t *testing.T) {
	broadcaster := NewBroadcaster()
	ch1 := broadcaster.Subscribe()
	ch2 := broadcaster.Subscribe()

	event := ProbeEvent{
		Sequence: 1,
		Success:  true,
		RTT:      12.34,
	}

	broadcaster.Broadcast(event)

	select {
	case e1 := <-ch1:
		assert.Equal(t, uint(1), e1.Sequence)
		assert.NotEmpty(t, e1.Timestamp)
	case <-time.After(time.Second):
		t.Fatal("ch1 timed out")
	}

	select {
	case e2 := <-ch2:
		assert.Equal(t, uint(1), e2.Sequence)
	case <-time.After(time.Second):
		t.Fatal("ch2 timed out")
	}

	broadcaster.Unsubscribe(ch1)
	broadcaster.Unsubscribe(ch2)

	// Verify channels are closed
	_, ok1 := <-ch1
	assert.False(t, ok1)
	_, ok2 := <-ch2
	assert.False(t, ok2)
}

func TestBroadcaster_Concurrent(t *testing.T) {
	b := NewBroadcaster()
	var wg sync.WaitGroup

	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			ch := b.Subscribe()
			defer b.Unsubscribe(ch)

			b.Broadcast(ProbeEvent{
				Sequence: uint(idx),
				Success:  true,
				RTT:      float64(idx),
			})
		}(i)
	}

	wg.Wait()
}

func TestHandleStream_ContextCancel(t *testing.T) {
	st := stats.NewStatistics(stats.Options{
		Hostname: "example.com",
		IP:       netip.MustParseAddr("93.184.216.34"),
		Port:     443,
	})
	broadcaster := NewBroadcaster()
	server := NewServer("127.0.0.1:0", st, broadcaster)

	ctx, cancel := context.WithCancel(context.Background())
	req := httptest.NewRequest(http.MethodGet, "/api/stream", nil).WithContext(ctx)
	w := httptest.NewRecorder()

	go func() {
		time.Sleep(50 * time.Millisecond)
		broadcaster.Broadcast(ProbeEvent{
			Sequence: 42,
			Success:  true,
			RTT:      5.5,
		})
		time.Sleep(50 * time.Millisecond)
		cancel()
	}()

	server.handleStream(w, req)
	assert.Contains(t, w.Header().Get("Content-Type"), "text/event-stream")
}

// ==================================================
// Test Mocks & Helpers
// ==================================================

// mockResponseWriter captures HTTP headers, status code, and body bytes for unit tests.
type mockResponseWriter struct {
	header     http.Header
	statusCode int
	body       []byte
}

func (m *mockResponseWriter) Header() http.Header {
	return m.header
}

func (m *mockResponseWriter) Write(b []byte) (int, error) {
	m.body = append(m.body, b...)
	return len(b), nil
}

func (m *mockResponseWriter) WriteHeader(statusCode int) {
	m.statusCode = statusCode
}

// ==================================================
// REST Telemetry, History & Export Tests
// ==================================================

func TestWebServer_REST_Endpoints(t *testing.T) {
	st := stats.NewStatistics(stats.Options{
		Hostname: "example.com",
		IP:       netip.MustParseAddr("93.184.216.34"),
		Port:     443,
	})
	st.RecordSuccess(15.5, time.Now())
	st.RecordSuccess(25.5, time.Now())

	broadcaster := NewBroadcaster()
	broadcaster.Broadcast(ProbeEvent{
		Sequence: 1,
		Success:  true,
		RTT:      15.5,
		Target:   "example.com:443",
	})
	broadcaster.Broadcast(ProbeEvent{
		Sequence: 2,
		Success:  true,
		RTT:      25.5,
		Target:   "example.com:443",
	})

	server := NewServer("127.0.0.1:0", st, broadcaster)

	// Test GET /api/v1/health
	reqHealth := httptest.NewRequest(http.MethodGet, "/api/v1/health", nil)
	wHealth := httptest.NewRecorder()
	server.handleHealth(wHealth, reqHealth)
	assert.Equal(t, http.StatusOK, wHealth.Code)
	assert.Contains(t, wHealth.Body.String(), "healthy")

	// Test GET /api/v1/metrics
	reqMetrics := httptest.NewRequest(http.MethodGet, "/api/v1/metrics", nil)
	wMetrics := httptest.NewRecorder()
	server.handleMetrics(wMetrics, reqMetrics)
	assert.Equal(t, http.StatusOK, wMetrics.Code)
	assert.Contains(t, wMetrics.Body.String(), "example.com")

	// Test GET /api/v1/targets
	reqTargets := httptest.NewRequest(http.MethodGet, "/api/v1/targets", nil)
	wTargets := httptest.NewRecorder()
	server.handleTargets(wTargets, reqTargets)
	assert.Equal(t, http.StatusOK, wTargets.Code)
	assert.Contains(t, wTargets.Body.String(), "example.com")

	// Test GET /api/v1/probes
	reqProbes := httptest.NewRequest(http.MethodGet, "/api/v1/probes?limit=10", nil)
	wProbes := httptest.NewRecorder()
	server.handleProbes(wProbes, reqProbes)
	assert.Equal(t, http.StatusOK, wProbes.Code)
	assert.Contains(t, wProbes.Body.String(), `"total":2`)

	// Test GET /api/v1/export (JSON format streaming)
	reqExport := httptest.NewRequest(http.MethodGet, "/api/v1/export?format=json", nil)
	wExport := httptest.NewRecorder()
	server.handleExport(wExport, reqExport)
	assert.Equal(t, http.StatusOK, wExport.Code)
	assert.Equal(t, "application/json", wExport.Header().Get("Content-Type"))
	assert.Contains(t, wExport.Body.String(), `"target":"example.com:443"`)

	// Test GET /api (Self-contained OpenAPI Docs HTML)
	reqDocs := httptest.NewRequest(http.MethodGet, "/api", nil)
	wDocs := httptest.NewRecorder()
	server.handleAPIDocs(wDocs, reqDocs)
	assert.Equal(t, http.StatusOK, wDocs.Code)
	assert.Contains(t, wDocs.Body.String(), "Netping REST API (OpenAPI 3.0.3)")
	assert.NotContains(t, wDocs.Body.String(), "unpkg.com")

	// Test GET /api/ (OpenAPI Docs HTML with trailing slash)
	reqDocsSlash := httptest.NewRequest(http.MethodGet, "/api/", nil)
	wDocsSlash := httptest.NewRecorder()
	server.handleAPIDocs(wDocsSlash, reqDocsSlash)
	assert.Equal(t, http.StatusOK, wDocsSlash.Code)
	assert.Contains(t, wDocsSlash.Body.String(), "Netping REST API (OpenAPI 3.0.3)")

	// Test GET /api/openapi.json (OpenAPI 3.0 JSON spec)
	reqSpec := httptest.NewRequest(http.MethodGet, "/api/openapi.json", nil)
	wSpec := httptest.NewRecorder()
	server.handleOpenAPISpec(wSpec, reqSpec)
	assert.Equal(t, http.StatusOK, wSpec.Code)
	assert.Contains(t, wSpec.Body.String(), `"openapi":"3.0.3"`)
	assert.Contains(t, wSpec.Body.String(), `"/api/v1/metrics"`)

	// Test GET /api/v1/config/history
	reqHistGet := httptest.NewRequest(http.MethodGet, "/api/v1/config/history", nil)
	wHistGet := httptest.NewRecorder()
	server.handleHistoryConfig(wHistGet, reqHistGet)
	assert.Equal(t, http.StatusOK, wHistGet.Code)
	assert.Contains(t, wHistGet.Body.String(), `"history_limit"`)

	// Test POST /api/v1/config/history
	reqHistPost := httptest.NewRequest(http.MethodPost, "/api/v1/config/history", strings.NewReader(`{"limit": 5000}`))
	wHistPost := httptest.NewRecorder()
	server.handleHistoryConfig(wHistPost, reqHistPost)
	assert.Equal(t, http.StatusOK, wHistPost.Code)
	assert.Contains(t, wHistPost.Body.String(), `"history_limit":5000`)
	assert.Equal(t, 5000, broadcaster.GetMaxHistory())

	// Test POST /api/v1/config/history validation bounds (min 100, max 5,000,000)
	reqHistClampLow := httptest.NewRequest(http.MethodPost, "/api/v1/config/history", strings.NewReader(`{"limit": 10}`))
	wHistClampLow := httptest.NewRecorder()
	server.handleHistoryConfig(wHistClampLow, reqHistClampLow)
	assert.Equal(t, http.StatusBadRequest, wHistClampLow.Code)
	assert.Contains(t, wHistClampLow.Body.String(), "at least 100")

	reqHistClampHigh := httptest.NewRequest(http.MethodPost, "/api/v1/config/history", strings.NewReader(`{"limit": 99999999}`))
	wHistClampHigh := httptest.NewRecorder()
	server.handleHistoryConfig(wHistClampHigh, reqHistClampHigh)
	assert.Equal(t, http.StatusBadRequest, wHistClampHigh.Code)
	assert.Contains(t, wHistClampHigh.Body.String(), "cannot exceed 5,000,000")

	// Test GET /docs and /docs/
	reqDocsAlias := httptest.NewRequest(http.MethodGet, "/docs", nil)
	wDocsAlias := httptest.NewRecorder()
	server.handleAPIDocs(wDocsAlias, reqDocsAlias)
	assert.Equal(t, http.StatusOK, wDocsAlias.Code)
	assert.Contains(t, wDocsAlias.Body.String(), "Netping REST API (OpenAPI 3.0.3)")
	assert.NotContains(t, wDocsAlias.Body.String(), "unpkg.com")
}

func TestBroadcaster_SetMaxHistory_Trimming(t *testing.T) {
	b := NewBroadcaster()
	b.SetMaxHistory(5)

	for i := 1; i <= 10; i++ {
		b.Broadcast(ProbeEvent{
			Sequence: uint(i),
			Success:  true,
			RTT:      float64(i),
		})
	}

	hist := b.GetHistory()
	assert.Equal(t, 5, len(hist))
	assert.Equal(t, uint(6), hist[0].Sequence)
	assert.Equal(t, uint(10), hist[4].Sequence)

	// Dynamically shrink buffer to 2 and verify automatic head trimming
	b.SetMaxHistory(2)
	histShrunk := b.GetHistory()
	assert.Equal(t, 2, len(histShrunk))
	assert.Equal(t, uint(9), histShrunk[0].Sequence)
	assert.Equal(t, uint(10), histShrunk[1].Sequence)
}

func TestWebServer_Export_HostSave_AllFormats(t *testing.T) {
	st := stats.NewStatistics(stats.Options{
		Hostname: "test-export.com",
		IP:       netip.MustParseAddr("1.1.1.1"),
		Port:     443,
	})
	st.RecordSuccess(12.5, time.Now())
	st.RecordSuccess(18.5, time.Now())

	broadcaster := NewBroadcaster()
	broadcaster.Broadcast(ProbeEvent{
		Sequence:   1,
		Success:    true,
		RTT:        12.5,
		DNSTime:    1.5,
		TCPTime:    2.0,
		TLSTime:    4.5,
		TTFB:       4.5,
		HTTPStatus: 200,
		Target:     "test-export.com:443",
	})
	broadcaster.Broadcast(ProbeEvent{
		Sequence:   2,
		Success:    true,
		RTT:        18.5,
		DNSTime:    1.2,
		TCPTime:    2.1,
		TLSTime:    5.0,
		TTFB:       5.0,
		HTTPStatus: 200,
		Target:     "test-export.com:443",
	})

	server := NewServer("127.0.0.1:0", st, broadcaster)
	tmpDir := t.TempDir()
	server.SetExportDir(tmpDir)

	// Verify streaming GET export delivers TTFB fields
	t.Run("streaming_export_csv_json", func(t *testing.T) {
		reqCSV := httptest.NewRequest(http.MethodGet, "/api/v1/export?format=csv", nil)
		wCSV := httptest.NewRecorder()
		server.handleExport(wCSV, reqCSV)
		assert.Equal(t, http.StatusOK, wCSV.Code)
		assert.Contains(t, wCSV.Body.String(), "TTFB_ms")
		assert.Contains(t, wCSV.Body.String(), "4.50")

		reqJSON := httptest.NewRequest(http.MethodGet, "/api/v1/export?format=json", nil)
		wJSON := httptest.NewRecorder()
		server.handleExport(wJSON, reqJSON)
		assert.Equal(t, http.StatusOK, wJSON.Code)
		assert.Contains(t, wJSON.Body.String(), `"ttfbMs":4.5`)
	})

	formats := []string{"json", "pretty_json", "csv", "tsv", "sqlite"}
	for _, fmtKey := range formats {
		t.Run(fmtKey, func(t *testing.T) {
			ext := "." + fmtKey
			if fmtKey == "pretty_json" {
				ext = ".json"
			}
			outPath := filepath.Join(tmpDir, fmt.Sprintf("export_%s%s", fmtKey, ext))

			reqBody := fmt.Sprintf(`{"format":"%s","path":%q}`, fmtKey, outPath)
			req := httptest.NewRequest(http.MethodPost, "/api/v1/export", strings.NewReader(reqBody))
			w := httptest.NewRecorder()

			server.handleExport(w, req)
			assert.Equal(t, http.StatusOK, w.Code)

			var res struct {
				Success bool   `json:"success"`
				Path    string `json:"path"`
			}
			err := json.Unmarshal(w.Body.Bytes(), &res)
			require.NoError(t, err)
			assert.True(t, res.Success)
			assert.Equal(t, filepath.Base(outPath), filepath.Base(res.Path))
			assert.True(t, strings.EqualFold(outPath, res.Path), "expected %s (case-insensitive), got %s", outPath, res.Path)

			info, statErr := os.Stat(res.Path)
			require.NoError(t, statErr)
			assert.True(t, info.Size() > 0, "expected synchronous export file %s to exist with data", res.Path)
		})
	}
}

func TestWebServer_Reset_Endpoint(t *testing.T) {
	st := stats.NewStatistics(stats.Options{
		Hostname: "reset-target.com",
		IP:       netip.MustParseAddr("8.8.8.8"),
		Port:     53,
	})
	st.RecordSuccess(10.0, time.Now())

	broadcaster := NewBroadcaster()
	broadcaster.Broadcast(ProbeEvent{
		Sequence: 1,
		Success:  true,
		RTT:      10.0,
		Target:   "reset-target.com:53",
	})
	assert.Equal(t, 1, broadcaster.GetHistoryCount())

	server := NewServer("127.0.0.1:0", st, broadcaster)

	// POST /api/v1/reset
	reqReset := httptest.NewRequest(http.MethodPost, "/api/v1/reset", nil)
	wReset := httptest.NewRecorder()
	server.handleReset(wReset, reqReset)

	assert.Equal(t, http.StatusOK, wReset.Code)
	assert.Contains(t, wReset.Body.String(), `"status":"reset"`)
	assert.Equal(t, 0, broadcaster.GetHistoryCount())
	assert.Equal(t, uint(0), st.Snapshot().TotalSent)
}

func TestWebServer_FleetTargets_DetailedAPI(t *testing.T) {
	st1 := stats.NewStatistics(stats.Options{Hostname: "target1.com", Port: 80})
	st1.RecordSuccess(15.0, time.Now())
	st2 := stats.NewStatistics(stats.Options{Hostname: "target2.com", Port: 443})
	st2.RecordSuccess(25.0, time.Now())

	server := NewServer("127.0.0.1:0", st1, NewBroadcaster())
	server.SetTargetsSupplier(func() []printers.FleetTarget {
		return []printers.FleetTarget{
			{Target: "target1.com:80", Host: "target1.com", Port: 80, Protocol: "HTTP", Stats: st1},
			{Target: "target2.com:443", Host: "target2.com", Port: 443, Protocol: "HTTPS", Stats: st2},
		}
	})

	// GET /api/v1/targets
	reqTargets := httptest.NewRequest(http.MethodGet, "/api/v1/targets", nil)
	wTargets := httptest.NewRecorder()
	server.handleTargets(wTargets, reqTargets)

	assert.Equal(t, http.StatusOK, wTargets.Code)
	assert.Contains(t, wTargets.Body.String(), "target1.com")
	assert.Contains(t, wTargets.Body.String(), "target2.com")

	// GET /api/v1/targets/target1.com:80
	reqTarget1 := httptest.NewRequest(http.MethodGet, "/api/v1/targets/target1.com:80", nil)
	wTarget1 := httptest.NewRecorder()
	server.handleTargetDetail(wTarget1, reqTarget1)
	assert.Equal(t, http.StatusOK, wTarget1.Code)
	assert.Contains(t, wTarget1.Body.String(), "target1.com")
}

func TestWebServer_Concurrent_SSE_Clients(t *testing.T) {
	broadcaster := NewBroadcaster()
	st := stats.NewStatistics(stats.Options{Hostname: "stream.com", Port: 443})
	server := NewServer("127.0.0.1:0", st, broadcaster)

	const clientCount = 20
	var wg sync.WaitGroup

	for i := 0; i < clientCount; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			defer cancel()

			req := httptest.NewRequest(http.MethodGet, "/api/v1/stream", nil).WithContext(ctx)
			w := httptest.NewRecorder()
			server.handleStream(w, req)
		}()
	}

	// Broadcast bursts of events during active connections
	for seq := 1; seq <= 10; seq++ {
		time.Sleep(10 * time.Millisecond)
		broadcaster.Broadcast(ProbeEvent{
			Sequence: uint(seq),
			Success:  true,
			RTT:      float64(seq) * 2.5,
			Target:   "stream.com:443",
		})
	}

	wg.Wait()
}

// mockExecutor simulates a DynamicExecutor returning a deterministic TCP probe response.
type mockExecutor struct{}

// Execute returns a synthetic successful TCP TriggerResponse for the requested target.
func (m *mockExecutor) Execute(ctx context.Context, req TriggerRequest) (*TriggerResponse, error) {
	return &TriggerResponse{
		Success:   true,
		Target:    req.Target,
		Protocol:  "TCP",
		RTTMs:     12.34,
		Timestamp: time.Now().UTC().Format(time.RFC3339),
	}, nil
}

// ==================================================
// Trigger API, Subpath Routing & Breakdown Tests
// ==================================================

func TestWebServer_TriggerAPI(t *testing.T) {
	broadcaster := NewBroadcaster()
	server := NewServer("127.0.0.1:0", nil, broadcaster)
	token := strings.Repeat("a", 64)
	require.NoError(t, server.EnableAuthWithToken(token))
	server.SetDynamicExecutor(&mockExecutor{})

	newLocalReq := func(method, target, body string) *http.Request {
		var r *http.Request
		if body != "" {
			r = httptest.NewRequest(method, target, strings.NewReader(body))
		} else {
			r = httptest.NewRequest(method, target, nil)
		}
		r.RemoteAddr = "127.0.0.1:54321"
		r.Host = "127.0.0.1:3000"
		return r
	}

	// 1. Unauthenticated -> 401
	req := newLocalReq(http.MethodPost, "/api/v1/trigger", `{"target":"example.com:80"}`)
	w := httptest.NewRecorder()
	server.ServeHTTP(w, req)
	assert.Equal(t, http.StatusUnauthorized, w.Code)
	assert.Contains(t, w.Body.String(), `"unauthorized"`)

	// 2. Preflight OPTIONS from allowed origin -> 204 (never wildcard *)
	server.SetAllowedCORSOrigins("https://dash.example.com")
	reqOpt := newLocalReq(http.MethodOptions, "/api/v1/trigger", "")
	reqOpt.Header.Set("Origin", "https://dash.example.com")
	wOpt := httptest.NewRecorder()
	server.ServeHTTP(wOpt, reqOpt)
	assert.Equal(t, http.StatusNoContent, wOpt.Code)
	assert.Equal(t, "https://dash.example.com", wOpt.Header().Get("Access-Control-Allow-Origin"))

	// Disallowed CORS preflight -> 403
	reqBadCORS := newLocalReq(http.MethodOptions, "/api/v1/trigger", "")
	reqBadCORS.Header.Set("Origin", "https://evil.example.com")
	wBadCORS := httptest.NewRecorder()
	server.ServeHTTP(wBadCORS, reqBadCORS)
	assert.Equal(t, http.StatusForbidden, wBadCORS.Code)
	assert.Empty(t, wBadCORS.Header().Get("Access-Control-Allow-Origin"))

	// 3. Authenticated X-API-Key -> 200
	reqAuth := newLocalReq(http.MethodPost, "/api/v1/trigger", `{"target":"example.com:80"}`)
	reqAuth.Header.Set("X-API-Key", token)
	wAuth := httptest.NewRecorder()
	server.ServeHTTP(wAuth, reqAuth)
	assert.Equal(t, http.StatusOK, wAuth.Code)
	assert.Contains(t, wAuth.Body.String(), `"example.com:80"`)

	// 4. Trigger Status -> 200
	reqStatus := newLocalReq(http.MethodGet, "/api/v1/trigger/status", "")
	reqStatus.Header.Set("Authorization", "Bearer "+token)
	wStatus := httptest.NewRecorder()
	server.ServeHTTP(wStatus, reqStatus)
	assert.Equal(t, http.StatusOK, wStatus.Code)
	assert.Contains(t, wStatus.Body.String(), `"mode":"trigger"`)
	assert.Contains(t, wStatus.Body.String(), `"auth_enabled":true`)
}

func TestWebServer_URLPrefixAndSubpathRouting(t *testing.T) {
	// 1. NormalizeURLPrefix tests
	assert.Equal(t, "", NormalizeURLPrefix(""))
	assert.Equal(t, "", NormalizeURLPrefix("/"))
	assert.Equal(t, "/probe", NormalizeURLPrefix("probe"))
	assert.Equal(t, "/probe", NormalizeURLPrefix("/probe"))
	assert.Equal(t, "/probe", NormalizeURLPrefix("/probe/"))
	assert.Equal(t, "/tools/netping", NormalizeURLPrefix("tools/netping/"))

	// 2. Server with URL prefix
	broadcaster := NewBroadcaster()
	server := NewServer("127.0.0.1:0", nil, broadcaster)
	server.SetURLPrefix("/probe")
	assert.Equal(t, "/probe", server.URLPrefix())

	// 2a. Request to exact prefix without slash -> 301 Redirect to /probe/
	reqRedirect := httptest.NewRequest(http.MethodGet, "/probe", nil)
	wRedirect := httptest.NewRecorder()
	server.ServeHTTP(wRedirect, reqRedirect)
	assert.Equal(t, http.StatusMovedPermanently, wRedirect.Code)
	assert.Equal(t, "/probe/", wRedirect.Header().Get("Location"))

	// 2b. Request to /probe/ -> 200 OK dashboard
	reqIndex := httptest.NewRequest(http.MethodGet, "/probe/", nil)
	wIndex := httptest.NewRecorder()
	server.ServeHTTP(wIndex, reqIndex)
	assert.Equal(t, http.StatusOK, wIndex.Code)
	assert.Contains(t, wIndex.Header().Get("Content-Type"), "text/html")

	// 2c. Request to /probe/api/v1/health -> 200 OK health JSON
	reqHealth := httptest.NewRequest(http.MethodGet, "/probe/api/v1/health", nil)
	wHealth := httptest.NewRecorder()
	server.ServeHTTP(wHealth, reqHealth)
	assert.Equal(t, http.StatusOK, wHealth.Code)
	assert.Contains(t, wHealth.Body.String(), `"status":"healthy"`)

	// 2d. Request to unmapped path -> 404
	req404 := httptest.NewRequest(http.MethodGet, "/other/path", nil)
	w404 := httptest.NewRecorder()
	server.ServeHTTP(w404, req404)
	assert.Equal(t, http.StatusNotFound, w404.Code)
}

func TestLatencyComparison_BreakdownDeliveryAndDashboard(t *testing.T) {
	// 1. Verify ProbeEvent JSON serialization contains all latency breakdown keys
	event := ProbeEvent{
		RawTime:      time.Now(),
		Sequence:     42,
		Success:      true,
		RTT:          156.78,
		Target:       "example.com:443",
		Protocol:     "HTTPS",
		DNSTime:      2.34,
		TCPTime:      14.56,
		TLSTime:      35.89,
		TTFB:         150.12,
		HTTPStatus:   200,
		TotalSent:    42,
		TotalSuccess: 42,
	}

	data, err := json.Marshal(event)
	require.NoError(t, err)
	jsonStr := string(data)
	assert.Contains(t, jsonStr, `"dns_time":2.34`)
	assert.Contains(t, jsonStr, `"tcp_time":14.56`)
	assert.Contains(t, jsonStr, `"tls_time":35.89`)
	assert.Contains(t, jsonStr, `"ttfb":150.12`)
	assert.Contains(t, jsonStr, `"http_status":200`)

	// 2. Verify Broadcaster delivers the breakdown to subscribers and saves history
	broadcaster := NewBroadcaster()
	ch := broadcaster.Subscribe()
	defer broadcaster.Unsubscribe(ch)

	broadcaster.Broadcast(event)

	select {
	case received := <-ch:
		assert.Equal(t, 2.34, received.DNSTime)
		assert.Equal(t, 14.56, received.TCPTime)
		assert.Equal(t, 35.89, received.TLSTime)
		assert.Equal(t, 150.12, received.TTFB)
		assert.Equal(t, 200, received.HTTPStatus)
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for broadcast event")
	}

	// 3. Verify /api/v1/probes returns history containing breakdown fields
	server := NewServer("127.0.0.1:0", nil, broadcaster)
	reqProbes := httptest.NewRequest(http.MethodGet, "/api/v1/probes", nil)
	wProbes := httptest.NewRecorder()
	server.handleProbes(wProbes, reqProbes)
	assert.Equal(t, http.StatusOK, wProbes.Code)
	assert.Contains(t, wProbes.Body.String(), `"dns_time":2.34`)
	assert.Contains(t, wProbes.Body.String(), `"tcp_time":14.56`)
	assert.Contains(t, wProbes.Body.String(), `"tls_time":35.89`)
	assert.Contains(t, wProbes.Body.String(), `"ttfb":150.12`)

	// 4. Verify Dashboard HTML contains Latency Comparison components & modes
	reqIndex := httptest.NewRequest(http.MethodGet, "/", nil)
	wIndex := httptest.NewRecorder()
	server.handleIndex(wIndex, reqIndex)
	assert.Equal(t, http.StatusOK, wIndex.Code)
	html := wIndex.Body.String()

	// UI Controls & Toggles
	assert.Contains(t, html, "btnToggleLatencyComp")
	assert.Contains(t, html, "latencyModeSelector")
	assert.Contains(t, html, "btnLatModeCurves")
	assert.Contains(t, html, "btnLatModeBars")
	assert.Contains(t, html, "btnLatModeStacked")
	assert.Contains(t, html, "menuItemLatencyComp")

	// Chart Engine Functions & Logic
	assert.Contains(t, html, "toggleLatencyComparison")
	assert.Contains(t, html, "setLatencyCompMode")
	assert.Contains(t, html, "getPhaseBreakdown")
	assert.Contains(t, html, "formatTooltipDiags")
	assert.Contains(t, html, "phaseColors")

	// 5. Verify fleet mode restrictions in HTML script
	assert.Contains(t, html, "if (isFleetMode) return;")
	assert.Contains(t, html, "itemLatencyComp.disabled = isChartHidden || isFleetMode;")
}

// ==================================================
// Security, Sandboxing, Guardrails & Race Tests
// ==================================================

func TestWebServer_Phase0SecurityAndSessionFlow(t *testing.T) {
	broadcaster := NewBroadcaster()
	server := NewServer("127.0.0.1:0", nil, broadcaster)
	token, err := server.EnableAuth()
	require.NoError(t, err)
	server.SetDynamicExecutor(&mockExecutor{})
	server.SetSessionIdleTimeout(15 * time.Minute)

	// 1. Root SPA `/` stays accessible pre-login so `#authModal` can render, while API routes require auth.
	reqRoot := httptest.NewRequest(http.MethodGet, "/", nil)
	reqRoot.RemoteAddr = "127.0.0.1:50000"
	reqRoot.Host = "127.0.0.1:3000"
	wRoot := httptest.NewRecorder()
	server.ServeHTTP(wRoot, reqRoot)
	assert.Equal(t, http.StatusOK, wRoot.Code)

	for _, route := range []string{"/api/v1/health", "/api/v1/metrics", "/api/v1/targets", "/api/v1/probes", "/api/v1/config/history", "/api/v1/export?format=json", "/api/openapi.json", "/docs"} {
		r := httptest.NewRequest(http.MethodGet, route, nil)
		r.RemoteAddr = "127.0.0.1:50000"
		r.Host = "127.0.0.1:3000"
		w := httptest.NewRecorder()
		server.ServeHTTP(w, r)
		assert.Equal(t, http.StatusUnauthorized, w.Code, "expected 401 on %s without credentials", route)
	}

	// 2. Zero-Leak Policy: ?token= / ?auth= query params must be rejected (401).
	for _, qp := range []string{"/?token=" + token, "/api/v1/health?auth=" + token} {
		r := httptest.NewRequest(http.MethodGet, qp, nil)
		r.RemoteAddr = "127.0.0.1:50000"
		r.Host = "127.0.0.1:3000"
		w := httptest.NewRecorder()
		server.ServeHTTP(w, r)
		assert.Equal(t, http.StatusUnauthorized, w.Code)
	}

	// 3. Remote / proxied plaintext HTTP must be rejected with 403 Forbidden.
	reqRemoteHTTP := httptest.NewRequest(http.MethodGet, "/api/v1/auth/status", nil)
	reqRemoteHTTP.RemoteAddr = "198.51.100.25:43210"
	reqRemoteHTTP.Host = "netping.internal"
	wRemoteHTTP := httptest.NewRecorder()
	server.ServeHTTP(wRemoteHTTP, reqRemoteHTTP)
	assert.Equal(t, http.StatusForbidden, wRemoteHTTP.Code)

	// Proxied HTTPS passes TLS gate.
	reqRemoteHTTPS := httptest.NewRequest(http.MethodGet, "/api/v1/auth/status", nil)
	reqRemoteHTTPS.RemoteAddr = "198.51.100.25:43210"
	reqRemoteHTTPS.Host = "netping.internal"
	reqRemoteHTTPS.Header.Set("X-Forwarded-Proto", "https")
	wRemoteHTTPS := httptest.NewRecorder()
	server.ServeHTTP(wRemoteHTTPS, reqRemoteHTTPS)
	assert.Equal(t, http.StatusOK, wRemoteHTTPS.Code)
	assert.Contains(t, wRemoteHTTPS.Body.String(), `"authenticated":false`)

	// 4. Rate limiter blocks 6th failed login within 1 minute -> 429 Too Many Requests.
	for i := 0; i < 5; i++ {
		rBad := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"token":"wrong"}`))
		rBad.RemoteAddr = "127.0.0.1:50001"
		rBad.Host = "127.0.0.1:3000"
		wBad := httptest.NewRecorder()
		server.ServeHTTP(wBad, rBad)
		assert.Equal(t, http.StatusUnauthorized, wBad.Code)
	}
	r429 := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"token":"wrong"}`))
	r429.RemoteAddr = "127.0.0.1:50001"
	r429.Host = "127.0.0.1:3000"
	w429 := httptest.NewRecorder()
	server.ServeHTTP(w429, r429)
	assert.Equal(t, http.StatusTooManyRequests, w429.Code)

	// 5. Valid login from fresh IP sets HttpOnly + SameSite=Strict cookie & unlocks routes.
	loginBody := fmt.Sprintf(`{"token":%q}`, token)
	rGood := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(loginBody))
	rGood.RemoteAddr = "127.0.0.2:50002"
	rGood.Host = "127.0.0.1:3000"
	wGood := httptest.NewRecorder()
	server.ServeHTTP(wGood, rGood)
	assert.Equal(t, http.StatusOK, wGood.Code)
	cookies := wGood.Result().Cookies()
	require.Len(t, cookies, 1)
	assert.Equal(t, sessionCookieName, cookies[0].Name)
	assert.True(t, cookies[0].HttpOnly)
	assert.Equal(t, http.SameSiteStrictMode, cookies[0].SameSite)

	rWithCookie := httptest.NewRequest(http.MethodPost, "/api/v1/trigger", strings.NewReader(`{"target":"example.com:80"}`))
	rWithCookie.RemoteAddr = "127.0.0.2:50002"
	rWithCookie.Host = "127.0.0.1:3000"
	rWithCookie.AddCookie(cookies[0])
	wWithCookie := httptest.NewRecorder()
	server.ServeHTTP(wWithCookie, rWithCookie)
	assert.Equal(t, http.StatusOK, wWithCookie.Code)

	// 6. Logout revokes session cookie cleanly.
	rLogout := httptest.NewRequest(http.MethodPost, "/api/v1/auth/logout", nil)
	rLogout.RemoteAddr = "127.0.0.2:50002"
	rLogout.Host = "127.0.0.1:3000"
	rLogout.AddCookie(cookies[0])
	wLogout := httptest.NewRecorder()
	server.ServeHTTP(wLogout, rLogout)
	assert.Equal(t, http.StatusOK, wLogout.Code)

	rAfterLogout := httptest.NewRequest(http.MethodGet, "/api/v1/metrics", nil)
	rAfterLogout.RemoteAddr = "127.0.0.2:50002"
	rAfterLogout.Host = "127.0.0.1:3000"
	rAfterLogout.AddCookie(cookies[0])
	wAfterLogout := httptest.NewRecorder()
	server.ServeHTTP(wAfterLogout, rAfterLogout)
	assert.Equal(t, http.StatusUnauthorized, wAfterLogout.Code)

	// 7. Air-gap /api/docs must not reference unpkg.com external CDN scripts.
	rDocs := httptest.NewRequest(http.MethodGet, "/api/docs", nil)
	rDocs.RemoteAddr = "127.0.0.2:50002"
	rDocs.Host = "127.0.0.1:3000"
	rDocs.Header.Set("Authorization", "Bearer "+token)
	wDocs := httptest.NewRecorder()
	server.ServeHTTP(wDocs, rDocs)
	assert.Equal(t, http.StatusOK, wDocs.Code)
	assert.NotContains(t, wDocs.Body.String(), "unpkg.com")
}

func TestWebServer_ExportSandboxAndResetMethods(t *testing.T) {
	broadcaster := NewBroadcaster()
	server := NewServer("127.0.0.1:0", nil, broadcaster)

	// GET /api/v1/reset rejected with 405 Method Not Allowed.
	rGetReset := httptest.NewRequest(http.MethodGet, "/api/v1/reset", nil)
	wGetReset := httptest.NewRecorder()
	server.ServeHTTP(wGetReset, rGetReset)
	assert.Equal(t, http.StatusMethodNotAllowed, wGetReset.Code)

	// Host-side POST /api/v1/export denied (403) when --web-export-dir is unset.
	rNoDir := httptest.NewRequest(http.MethodPost, "/api/v1/export", strings.NewReader(`{"format":"json","path":"/tmp/pwn.json"}`))
	wNoDir := httptest.NewRecorder()
	server.ServeHTTP(wNoDir, rNoDir)
	assert.Equal(t, http.StatusForbidden, wNoDir.Code)

	// Path traversal escaping --web-export-dir rejected (403).
	allowDir := t.TempDir()
	outsideDir := t.TempDir()
	server.SetExportDir(allowDir)

	rEscape := httptest.NewRequest(http.MethodPost, "/api/v1/export", strings.NewReader(`{"format":"json","path":"../escape.json"}`))
	wEscape := httptest.NewRecorder()
	server.ServeHTTP(wEscape, rEscape)
	assert.Equal(t, http.StatusForbidden, wEscape.Code)

	rAbsEscape := httptest.NewRequest(http.MethodPost, "/api/v1/export", strings.NewReader(fmt.Sprintf(`{"format":"json","path":%q}`, filepath.Join(outsideDir, "bad.json"))))
	wAbsEscape := httptest.NewRecorder()
	server.ServeHTTP(wAbsEscape, rAbsEscape)
	assert.Equal(t, http.StatusForbidden, wAbsEscape.Code)

	// Valid relative export inside allowDir succeeds cleanly.
	rInside := httptest.NewRequest(http.MethodPost, "/api/v1/export", strings.NewReader(`{"format":"json","path":"nested/report.json"}`))
	wInside := httptest.NewRecorder()
	server.ServeHTTP(wInside, rInside)
	assert.Equal(t, http.StatusOK, wInside.Code)
	_, err := os.Stat(filepath.Join(allowDir, "nested", "report.json"))
	assert.NoError(t, err)
}

func TestWebServer_StartLoopbackAndTriggerGuardrails(t *testing.T) {
	// 1. Trigger mode bound to non-loopback without auth or explicit opt-in is refused.
	srvUnauth := NewServer("0.0.0.0:0", nil, NewBroadcaster())
	srvUnauth.SetDynamicExecutor(&mockExecutor{})
	err := srvUnauth.Start(context.Background())
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "refusing to bind unauthenticated trigger API")

	// 2. Auth enabled without TLS automatically restricts bind address to 127.0.0.1.
	srvAuth := NewServer("0.0.0.0:0", nil, NewBroadcaster())
	_, err = srvAuth.EnableAuth()
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	require.NoError(t, srvAuth.Start(ctx))
	assert.True(t, strings.HasPrefix(srvAuth.Addr(), "127.0.0.1:"), "expected loopback restriction, got %s", srvAuth.Addr())
}

func TestBroadcaster_BoundedHistoryAndEviction(t *testing.T) {
	b := NewBroadcaster()
	for i := 1; i <= 25; i++ {
		b.Broadcast(ProbeEvent{Sequence: uint(i), Target: "bounded.local:443", Success: true})
	}
	assert.Equal(t, 25, b.GetHistoryCount())

	b.SetMaxHistory(5)
	assert.Equal(t, 5, b.GetHistoryCount())
	hist := b.GetHistory()
	require.Len(t, hist, 5)
	assert.Equal(t, uint(21), hist[0].Sequence)
	assert.Equal(t, uint(25), hist[4].Sequence)

	b.Broadcast(ProbeEvent{Sequence: 26, Target: "bounded.local:443", Success: true})
	hist = b.GetHistory()
	require.Len(t, hist, 5)
	assert.Equal(t, uint(22), hist[0].Sequence)
	assert.Equal(t, uint(26), hist[4].Sequence)

	b.ClearHistory()
	assert.Equal(t, 0, b.GetHistoryCount())
}

func TestWebServer_ConcurrentStatsAndHandleStatsRace(t *testing.T) {
	st := stats.NewStatistics(stats.Options{
		Hostname: "concurrent.local",
		IP:       netip.MustParseAddr("127.0.0.1"),
		Port:     443,
	})
	broadcaster := NewBroadcaster()
	server := NewServer("127.0.0.1:0", st, broadcaster)

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; ctx.Err() == nil; i++ {
			st.RecordSuccessWithDetails(float32(i%50)+1, time.Now(), nil, "ok", time.Millisecond, time.Millisecond, time.Millisecond, time.Millisecond, 200, time.Time{})
			if i%3 == 0 {
				st.RecordFailureWithDowntime("timeout", time.Now())
			}
			_ = st.IPStr()
			_ = st.PortStr()
			_ = st.ProtocolStr()
		}
	}()
	go func() {
		defer wg.Done()
		for ctx.Err() == nil {
			req := httptest.NewRequest(http.MethodGet, "/api/v1/stats", nil)
			w := httptest.NewRecorder()
			server.handleStats(w, req)
			assert.Equal(t, http.StatusOK, w.Code)
		}
	}()
	wg.Wait()
}
