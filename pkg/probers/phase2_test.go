// File: pkg/probers/phase2_test.go
//
// Objectives:
//   Verify Phase 2 connection-pooling and socket-tuning enhancements across
//   SSOing, WinRMing, and low-level TCP socket/TTL helpers.
//
// Test Strategy:
//   - What is tested: Persistent `http.Client` and `http.Transport` instance
//     reuse across multiple Ping calls in SSOing and WinRMing, plus `tuneTCPSocket`
//     and `setSocketTTL` execution on a live TCP socket descriptor.
//   - Isolation & Fixtures: Uses `httptest.NewServer` mocks returning OIDC
//     discovery JSON and `mockWSManIdentifyResponse` XML, and a local loopback
//     `127.0.0.1:0` TCP listener for socket FD testing.
//   - Key Assertions & Edge Cases: Uses `assert.Same` pointer equality to prove
//     clients/transports are not recreated per probe, and checks zero errors from
//     platform `SyscallConn().Control` TTL configuration.

package probers

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ==================================================
// HTTP Client & Transport Reuse Tests
// ==================================================

// TestSSO_ReusesHTTPClientAndTransport ensures SSOing reuses its initialized
// httpClient and transport pointers across consecutive Ping invocations.
func TestSSO_ReusesHTTPClientAndTransport(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"issuer":"https://example.com","authorization_endpoint":"https://example.com/auth","token_endpoint":"https://example.com/token"}`))
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	require.NoError(t, err)
	portNum, _ := strconv.Atoi(u.Port())

	sso := NewSSOing(SSOOptions{
		Type:     SSOTypeOIDC,
		Hostname: u.Hostname(),
		Port:     uint16(portNum),
		URI:      srv.URL + "/.well-known/openid-configuration",
		Timeout:  2 * time.Second,
	})
	require.NotNil(t, sso.httpClient)
	require.NotNil(t, sso.transport)
	initialClient := sso.httpClient
	initialTransport := sso.transport

	for i := 0; i < 3; i++ {
		res := sso.Ping(context.Background())
		assert.NoError(t, res.Err)
	}
	assert.Same(t, initialClient, sso.httpClient)
	assert.Same(t, initialTransport, sso.transport)
}

// TestWinRM_ReusesHTTPClientAndTransport ensures WinRMing reuses its initialized
// httpClient and transport pointers across consecutive Ping invocations.
func TestWinRM_ReusesHTTPClientAndTransport(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(mockWSManIdentifyResponse))
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	require.NoError(t, err)
	portNum, _ := strconv.Atoi(u.Port())

	winrm := NewWinRMing(WinRMOptions{
		Hostname: u.Hostname(),
		Port:     uint16(portNum),
		URI:      srv.URL + "/wsman",
		Timeout:  2 * time.Second,
	})
	require.NotNil(t, winrm.httpClient)
	require.NotNil(t, winrm.transport)
	initialClient := winrm.httpClient
	initialTransport := winrm.transport

	for i := 0; i < 3; i++ {
		res := winrm.Ping(context.Background())
		assert.NoError(t, res.Err)
	}
	assert.Same(t, initialClient, winrm.httpClient)
	assert.Same(t, initialTransport, winrm.transport)
}

// ==================================================
// Low-Level Socket Tuning & TTL Tests
// ==================================================

// TestSocketTuning_TCPSocketAndTTL verifies tuneTCPSocket and setSocketTTL
// succeed on an active IPv4 TCP connection's underlying file descriptor.
func TestSocketTuning_TCPSocketAndTTL(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()

	done := make(chan struct{})
	go func() {
		defer close(done)
		if c, aErr := ln.Accept(); aErr == nil {
			_ = c.Close()
		}
	}()

	conn, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()

	tuneTCPSocket(conn, true)

	tcpConn, ok := conn.(*net.TCPConn)
	require.True(t, ok)
	rawConn, err := tcpConn.SyscallConn()
	require.NoError(t, err)
	var ttlErr error
	require.NoError(t, rawConn.Control(func(fd uintptr) {
		ttlErr = setSocketTTL(fd, false, 12)
	}))
	assert.NoError(t, ttlErr)
	<-done
}
