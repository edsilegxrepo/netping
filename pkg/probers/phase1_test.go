// File: pkg/probers/phase1_test.go
//
// Objectives:
//   Verify Phase 1 correctness fixes covering HTTP trace race safety, gRPC
//   HTTP/2 trailer handling, IPv6 URL formatting, TLS config construction,
//   ICMP/traceroute packet & error helpers, and MultiProber cancellation.
//
// Test Strategy:
//   - What is tested: HTTPTraceCollector concurrency, GRPCing HTTP/2 TLS and
//     trailer parsing, IPv6 bracketed URL helpers, buildProberTLSConfig cloning,
//     parseICMPEchoReply, traceroute reply/dial-error/lookup helpers, and
//     MultiProber semaphore cancellation and statistics finalization.
//   - Isolation & Fixtures: Uses `httptest` HTTP/2 TLS servers with self-signed
//     certs, synthetic byte-level ICMPv4/ICMPv6 packet buffers, ephemeral TCP
//     listeners (and closed ports for ECONNREFUSED), and a mock `blockingPinger`.
//   - Key Assertions & Edge Cases: Asserts strict TLS rejects untrusted certs
//     while custom RootCAs succeed, IPv6 addresses are bracketed with default
//     ports omitted, privileged vs. unprivileged ICMP PID rules hold, and
//     MultiProber exits promptly under context cancellation with Concurrency=1.

package probers

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/netip"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/edsilegx/netping/internal/dns"
	"github.com/edsilegx/netping/pkg/stats"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ==================================================
// HTTP Trace Concurrency & gRPC HTTP/2 Framing
// ==================================================

// TestHTTPTraceCollector_ConcurrentEarlyCancelRace exercises concurrent httptrace
// callbacks against Snapshot() to catch synchronization races.
func TestHTTPTraceCollector_ConcurrentEarlyCancelRace(t *testing.T) {
	for iter := 0; iter < 20; iter++ {
		tc := NewHTTPTraceCollector(time.Now())
		trace := tc.ClientTrace()

		var wg sync.WaitGroup
		wg.Add(4)
		go func() {
			defer wg.Done()
			trace.DNSStart(httptrace.DNSStartInfo{Host: "example.com"})
			trace.DNSDone(httptrace.DNSDoneInfo{})
		}()
		go func() {
			defer wg.Done()
			trace.ConnectStart("tcp", "127.0.0.1:443")
			trace.ConnectDone("tcp", "127.0.0.1:443", nil)
		}()
		go func() {
			defer wg.Done()
			trace.TLSHandshakeStart()
			trace.TLSHandshakeDone(tls.ConnectionState{Version: tls.VersionTLS13}, nil)
		}()
		go func() {
			defer wg.Done()
			trace.GotFirstResponseByte()
			snap := tc.Snapshot()
			_ = snap.DNSTime
			_ = snap.TLSTime
			_ = snap.HasTLSState
		}()
		wg.Wait()
	}
}

// TestGRPCing_HTTP2TrailersAndFrame verifies strict vs. custom-CA TLS handling
// and HTTP/2 trailer extraction for gRPC health checks.
func TestGRPCing_HTTP2TrailersAndFrame(t *testing.T) {
	var gotBody []byte
	var mu sync.Mutex

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_ = r.Body.Close()
		mu.Lock()
		gotBody = body
		mu.Unlock()

		w.Header().Set("Content-Type", "application/grpc")
		w.Header().Add("Trailer", "Grpc-Status")
		w.Header().Add("Trailer", "Grpc-Message")
		w.WriteHeader(http.StatusOK)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		w.Header().Set("Grpc-Status", "0")
		w.Header().Set("Grpc-Message", "healthy")
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	tcpAddr := srv.Listener.Addr().(*net.TCPAddr)
	port := uint16(tcpAddr.Port)

	// 1. Strict TLS verification rejects self-signed server when SkipVerify is false and no RootCAs
	strictProber := NewGRPCing(GRPCOptions{
		Hostname: "127.0.0.1",
		IP:       netip.MustParseAddr("127.0.0.1"),
		Port:     port,
		UseTLS:   true,
		Timeout:  2 * time.Second,
	})
	strictRes := strictProber.Ping(context.Background())
	require.Error(t, strictRes.Err)

	// 2. SkipVerify succeeds and parses HTTP/2 trailers after draining body + sending 5-byte frame
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	verifiedProber := NewGRPCing(GRPCOptions{
		Hostname:  "127.0.0.1",
		Port:      port,
		UseTLS:    true,
		TLSConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
		Timeout:   2 * time.Second,
	})
	res := verifiedProber.Ping(context.Background())
	require.NoError(t, res.Err)
	assert.Contains(t, res.Diagnostics, "gRPC: 0 (OK)")
	assert.Contains(t, res.Diagnostics, `"healthy"`)

	mu.Lock()
	assert.Equal(t, []byte{0, 0, 0, 0, 0}, gotBody)
	mu.Unlock()
}

// ==================================================
// IPv6 URL & TLS Configuration Helpers
// ==================================================

// TestIPv6URLHelpers_AllProbers ensures IPv6 literals are bracketed properly and
// standard default ports are omitted across HTTP/gRPC/O365 URL builders.
func TestIPv6URLHelpers_AllProbers(t *testing.T) {
	u := buildHTTPTargetURL("https", "::1", 8443, true, "/dns-query")
	assert.Equal(t, "https://[::1]:8443/dns-query", u)

	uNoPort := buildHTTPTargetURL("https", "2001:db8::1", 443, false, "/v1/sys/health")
	assert.Equal(t, "https://[2001:db8::1]/v1/sys/health", uNoPort)

	parsed, err := parseOrBuildHTTPURL("", "", netip.MustParseAddr("::1"), 5986, false, 80, 443)
	require.NoError(t, err)
	assert.Equal(t, "https://[::1]:5986", parsed.String())

	parsedOmit, err := parseOrBuildHTTPURL("", "2001:db8::2", netip.Addr{}, 443, false, 80, 443)
	require.NoError(t, err)
	assert.Equal(t, "https://[2001:db8::2]", parsedOmit.String())

	g := NewGRPCing(GRPCOptions{Hostname: "::1", Port: 50051, UseTLS: true})
	assert.Equal(t, "https://[::1]:50051/grpc.health.v1.Health/Check", g.url)

	o := NewO365ing(O365Options{IP: netip.MustParseAddr("::1"), Port: 443})
	assert.Contains(t, o.url, "https://[::1]:443/")
}

// TestBuildProberTLSConfig_VerifyAndCustomCA verifies TLS config defaults,
// SkipVerify toggling, ServerName override, and non-mutating base config cloning.
func TestBuildProberTLSConfig_VerifyAndCustomCA(t *testing.T) {
	cfgDefault := buildProberTLSConfig("api.internal", false, nil)
	assert.Equal(t, "api.internal", cfgDefault.ServerName)
	assert.False(t, cfgDefault.InsecureSkipVerify)
	assert.Equal(t, uint16(tls.VersionTLS12), cfgDefault.MinVersion)

	cfgSkip := buildProberTLSConfig("api.internal", true, nil)
	assert.True(t, cfgSkip.InsecureSkipVerify)

	pool := x509.NewCertPool()
	base := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}
	cfgCloned := buildProberTLSConfig("override.internal", false, base)
	assert.Equal(t, pool, cfgCloned.RootCAs)
	assert.Equal(t, uint16(tls.VersionTLS13), cfgCloned.MinVersion)
	assert.Equal(t, "override.internal", cfgCloned.ServerName)
	assert.NotSame(t, base, cfgCloned)
}

// ==================================================
// ICMP & Traceroute Packet/Error Helpers
// ==================================================

// TestICMP_ParseEchoReply validates IPv4/IPv6 echo reply decoding, TTL extraction,
// privileged PID checks, unprivileged datagram mode, and sequence filtering.
func TestICMP_ParseEchoReply(t *testing.T) {
	// IPv4 reply wrapped in 20-byte IP header with TTL=64
	ipv4Pkt := make([]byte, 28)
	ipv4Pkt[0] = 0x45 // v4, IHL=5 (20 bytes)
	ipv4Pkt[8] = 64   // TTL
	ipv4Pkt[20] = 0   // Echo Reply
	ipv4Pkt[21] = 0
	binary.BigEndian.PutUint16(ipv4Pkt[24:26], 1234)
	binary.BigEndian.PutUint16(ipv4Pkt[26:28], 7)

	ttl, ok := parseICMPEchoReply(ipv4Pkt, false, 1234, 7, false)
	assert.True(t, ok)
	assert.Equal(t, 64, ttl)

	// Mismatched PID on privileged raw socket rejected
	_, ok = parseICMPEchoReply(ipv4Pkt, false, 9999, 7, false)
	assert.False(t, ok)

	// Unprivileged datagram ICMP socket ignores PID (kernel assigns local port)
	_, ok = parseICMPEchoReply(ipv4Pkt[20:], false, 9999, 7, true)
	assert.True(t, ok)

	// IPv6 Echo Reply (type 129)
	ipv6Pkt := make([]byte, 8)
	ipv6Pkt[0] = 129
	binary.BigEndian.PutUint16(ipv6Pkt[4:6], 42)
	binary.BigEndian.PutUint16(ipv6Pkt[6:8], 9)
	_, ok = parseICMPEchoReply(ipv6Pkt, true, 42, 9, false)
	assert.True(t, ok)

	// Wrong sequence rejected
	_, ok = parseICMPEchoReply(ipv6Pkt, true, 42, 10, false)
	assert.False(t, ok)
}

// TestTraceroute_Helpers verifies embedded ICMPv4/ICMPv6 packet matching, TCP dial
// error classification, and cancellation-aware reverse DNS lookups.
func TestTraceroute_Helpers(t *testing.T) {
	// IPv4 Time Exceeded (type 11) with embedded IPv4 + dstPort 443
	buf4 := make([]byte, 20+8+20+8)
	buf4[0] = 0x45
	buf4[20] = 11 // TimeExceeded
	emb4 := buf4[28:]
	emb4[0] = 0x45
	binary.BigEndian.PutUint16(emb4[22:24], 443)
	assert.True(t, parseTracerouteICMPReply(buf4, false, 443))
	assert.False(t, parseTracerouteICMPReply(buf4, false, 80))

	// IPv6 DestUnreachable (type 1) with embedded IPv6 + dstPort 8443
	buf6 := make([]byte, 8+40+8)
	buf6[0] = 1
	emb6 := buf6[8:]
	emb6[0] = 0x60
	binary.BigEndian.PutUint16(emb6[42:44], 8443)
	assert.True(t, parseTracerouteICMPReply(buf6, true, 8443))
	assert.False(t, parseTracerouteICMPReply(buf6, true, 443))

	// Error classification: real ECONNREFUSED => reached=true, deadline => timedOut=true, unreachable => false,false
	refusedLn, lnErr := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, lnErr)
	closedAddr := refusedLn.Addr().String()
	_ = refusedLn.Close()
	_, dialErr := (&net.Dialer{Timeout: 500 * time.Millisecond}).Dial("tcp", closedAddr)
	reached, timedOut := classifyTracerouteDialError(dialErr)
	assert.True(t, reached)
	assert.False(t, timedOut)

	reached, timedOut = classifyTracerouteDialError(context.DeadlineExceeded)
	assert.False(t, reached)
	assert.True(t, timedOut)

	reached, timedOut = classifyTracerouteDialError(errors.New("network is unreachable"))
	assert.False(t, reached)
	assert.False(t, timedOut)

	// Bounded lookup respects already-canceled context immediately
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	_ = lookupAddrBounded(canceledCtx, "127.0.0.1", 250*time.Millisecond)
	assert.Less(t, time.Since(start), 200*time.Millisecond)
}

// ==================================================
// MultiProber Scheduling, Cancellation & Finalization
// ==================================================

// blockingPinger is a test Pinger fixture that optionally blocks until ctx is canceled.
type blockingPinger struct {
	blockUntilCancel bool
}

// Ping either blocks until context cancellation or returns an immediate 1ms ProbeResult.
func (b *blockingPinger) Ping(ctx context.Context) ProbeResult {
	if b.blockUntilCancel {
		<-ctx.Done()
		return ProbeResult{Err: ctx.Err()}
	}
	return ProbeResult{RTT: time.Millisecond}
}

// TestMultiProber_CancelFullSemaphoreAndFinalize verifies fast exit on context
// cancellation when semaphore slots are full and proper uptime streak finalization.
func TestMultiProber_CancelFullSemaphoreAndFinalize(t *testing.T) {
	// 1. Blocked worker holding Concurrency=1 semaphore does not hang 2nd worker when canceled
	workers := []TargetWorker{
		{Target: "t1:80", Pinger: &blockingPinger{blockUntilCancel: true}, Stats: &stats.Statistics{}},
		{Target: "t2:80", Pinger: &blockingPinger{blockUntilCancel: true}, Stats: &stats.Statistics{}},
	}
	multiBlocked := NewMultiProber(workers, MultiProberOptions{
		ProbeCount:   5,
		Interval:     5 * time.Millisecond,
		Timeout:      2 * time.Second,
		Concurrency:  1,
		NoColor:      true,
		HideLiveLogs: true,
	})

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(40 * time.Millisecond)
		cancel()
	}()
	start := time.Now()
	multiBlocked.Run(ctx)
	assert.Less(t, time.Since(start), 1*time.Second)

	// 2. Uptime/downtime streaks finalized + ResolveEveryProbe re-resolves hostname
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	portNum, _ := strconv.Atoi(portStr)

	st := stats.NewStatistics(stats.Options{
		Hostname: "127.0.0.1",
		IP:       netip.MustParseAddr("127.0.0.1"),
		Port:     uint16(portNum),
	})
	p := NewTcping(TCPOptions{
		IP:      netip.MustParseAddr("127.0.0.1"),
		Port:    uint16(portNum),
		Timeout: time.Second,
	})
	w := []TargetWorker{{
		Target: fmt.Sprintf("127.0.0.1:%d", portNum),
		Host:   "127.0.0.1",
		IP:     netip.MustParseAddr("127.0.0.1"),
		Port:   uint16(portNum),
		Pinger: p,
		Stats:  st,
	}}
	multi := NewMultiProber(w, MultiProberOptions{
		ProbeCount:        2,
		Interval:          20 * time.Millisecond,
		Timeout:           time.Second,
		ResolveEveryProbe: true,
		Resolver:          dns.NewResolver("", time.Second, false, false),
		NoColor:           true,
		HideLiveLogs:      true,
	})
	multi.Run(context.Background())

	snap := st.View()
	assert.Equal(t, uint(2), snap.TotalSuccessfulProbes)
	assert.Greater(t, snap.TotalUptime, time.Duration(0))
	assert.Greater(t, snap.LongestUp.Duration, time.Duration(0))
}
