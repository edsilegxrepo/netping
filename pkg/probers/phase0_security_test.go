// File: pkg/probers/phase0_security_test.go
//
// Objectives:
//   Verify security hardening and resource-exhaustion bounds introduced in
//   Phase 0 across WebSocket, Redis, SSH, Memcached, and Rsync probers.
//
// Test Strategy:
//   - What is tested: CRLF header injection prevention and random per-frame
//     masking in WSing; oversized RESP bulk string rejection in Redising;
//     pre-banner comment line capping in SSHing; bounded STAT line ingestion in
//     Memcacheding; and bounded `#list` line/module parsing in Rsyncing.
//   - Isolation & Fixtures: Each test spins up an ephemeral `127.0.0.1:0` TCP
//     listener acting as a malicious or noisy server fixture with strict
//     deadlines so tests remain self-contained and deterministic.
//   - Key Assertions & Edge Cases: Confirms zero bytes are transmitted on
//     CRLF-tainted hostnames, distinct 4-byte WebSocket masks across pings,
//     no OOM/hang on 10 MiB RESP bulk lengths or 3000+ line floods, and clean
//     errors when SSH pre-banner noise exceeds 64 lines.

package probers

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ==================================================
// WebSocket Header Injection & Frame Masking Security
// ==================================================

// TestWSing_CRLFInjectionAndRandomMask verifies that CRLF-tainted hostnames fail
// before writing to the socket and that consecutive ping frames use fresh random masks.
func TestWSing_CRLFInjectionAndRandomMask(t *testing.T) {
	// 1. CRLF injection in hostname rejected before sending upgrade headers.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()

	receivedCh := make(chan bool, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		_ = c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		buf := make([]byte, 16)
		n, _ := c.Read(buf)
		receivedCh <- (n > 0)
	}()

	port := uint16(ln.Addr().(*net.TCPAddr).Port)
	wsInj := NewWSing(WSOptions{
		Hostname: "evil.com\r\nX-Injected: true",
		IP:       netip.MustParseAddr("127.0.0.1"),
		Port:     port,
		Timeout:  time.Second,
	})
	resInj := wsInj.Ping(context.Background())
	require.Error(t, resInj.Err)
	assert.Contains(t, resInj.Err.Error(), "invalid characters")
	select {
	case wrote := <-receivedCh:
		assert.False(t, wrote, "nothing should be written over TCP for CRLF-tainted host")
	case <-time.After(300 * time.Millisecond):
	}

	// 2. Randomized per-frame mask key across two pings.
	maskCh := make(chan [4]byte, 2)
	lnMask, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = lnMask.Close() }()

	go func() {
		for i := 0; i < 2; i++ {
			c, err := lnMask.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				r := bufio.NewReader(conn)
				for {
					line, err := r.ReadString('\n')
					if err != nil || strings.TrimSpace(line) == "" {
						break
					}
				}
				_, _ = conn.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n"))
				buf := make([]byte, 10)
				if _, err := io.ReadFull(conn, buf); err == nil {
					var mk [4]byte
					copy(mk[:], buf[2:6])
					maskCh <- mk
					_, _ = conn.Write([]byte{0x8a, 0x04, 'P', 'O', 'N', 'G'})
				}
			}(c)
		}
	}()

	maskPort := uint16(lnMask.Addr().(*net.TCPAddr).Port)
	ws := NewWSing(WSOptions{
		Hostname: "127.0.0.1",
		IP:       netip.MustParseAddr("127.0.0.1"),
		Port:     maskPort,
		Timeout:  2 * time.Second,
	})
	require.NoError(t, ws.Ping(context.Background()).Err)
	require.NoError(t, ws.Ping(context.Background()).Err)

	mk1 := <-maskCh
	mk2 := <-maskCh
	assert.NotEqual(t, mk1, mk2, "websocket masking key must be randomly generated per ping frame")
}

// ==================================================
// Bounded Response & Resource-Exhaustion Guards
// ==================================================

// TestRedising_OversizedBulkStringRejected verifies that an oversized RESP INFO
// bulk length is safely capped without OOM or blocking after a successful PING.
func TestRedising_OversizedBulkStringRejected(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()

	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		r := bufio.NewReader(c)
		// Read PING command
		for i := 0; i < 3; i++ {
			_, _ = r.ReadString('\n')
		}
		_, _ = c.Write([]byte("+PONG\r\n"))
		// Read INFO command
		for i := 0; i < 3; i++ {
			_, _ = r.ReadString('\n')
		}
		// Malicious 10 MiB bulk length declaration
		_, _ = c.Write([]byte("$10485760\r\n"))
	}()

	r := NewRedising(RedisOptions{
		Hostname: "127.0.0.1",
		IP:       netip.MustParseAddr("127.0.0.1"),
		Port:     uint16(ln.Addr().(*net.TCPAddr).Port),
		Timeout:  2 * time.Second,
	})
	res := r.Ping(context.Background())
	// PING succeeded cleanly, INFO oversized bulk should be safely bounded without OOM/hang
	assert.NoError(t, res.Err)
	assert.Contains(t, res.Diagnostics, "+PONG")
}

// TestSSHint_CommentLinesBounded verifies that SSH banner reading aborts after
// 64 pre-banner noise lines instead of reading unboundedly.
func TestSSHint_CommentLinesBounded(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()

	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		for i := 0; i < 128; i++ {
			if _, err := fmt.Fprintf(c, "welcome noise line %d\r\n", i); err != nil {
				return
			}
		}
		_, _ = c.Write([]byte("SSH-2.0-OpenSSH_9.6\r\n"))
	}()

	ssh := NewSSHing(SSHOptions{
		Hostname: "127.0.0.1",
		IP:       netip.MustParseAddr("127.0.0.1"),
		Port:     uint16(ln.Addr().(*net.TCPAddr).Port),
		Timeout:  time.Second,
	})
	res := ssh.Ping(context.Background())
	require.Error(t, res.Err)
	assert.Contains(t, res.Err.Error(), "within 64 lines")
}

// TestMemcached_StatLinesBounded verifies that Memcached STATS parsing handles
// servers emitting more lines than the internal cap cleanly.
func TestMemcached_StatLinesBounded(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()

	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		r := bufio.NewReader(c)
		_, _ = r.ReadString('\n') // version\r\n
		_, _ = c.Write([]byte("VERSION 1.6.22\r\n"))
		_, _ = r.ReadString('\n') // stats\r\n
		for i := 0; i < 3000; i++ {
			if _, err := fmt.Fprintf(c, "STAT key_%d val_%d\r\n", i, i); err != nil {
				return
			}
		}
		_, _ = c.Write([]byte("END\r\n"))
	}()

	mc := NewMemcacheding(MemcachedOptions{
		Hostname: "127.0.0.1",
		IP:       netip.MustParseAddr("127.0.0.1"),
		Port:     uint16(ln.Addr().(*net.TCPAddr).Port),
		Timeout:  2 * time.Second,
	})
	res := mc.Ping(context.Background())
	assert.NoError(t, res.Err)
	assert.Contains(t, res.Diagnostics, "Version: 1.6.22")
}

// TestRsync_LinesAndModulesBounded verifies that Rsync module enumeration stops
// safely when a daemon returns more lines/modules than configured caps allow.
func TestRsync_LinesAndModulesBounded(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()

	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		_, _ = c.Write([]byte("@RSYNCD: 31.0\n"))
		r := bufio.NewReader(c)
		_, _ = r.ReadString('\n') // client @RSYNCD greeting
		_, _ = r.ReadString('\n') // #list
		var buf bytes.Buffer
		for i := 0; i < 1500; i++ {
			fmt.Fprintf(&buf, "mod_%d\tdesc_%d\n", i, i)
		}
		buf.WriteString("@RSYNCD: EXIT\n")
		_, _ = c.Write(buf.Bytes())
	}()

	rs := NewRsyncing(RsyncOptions{
		Hostname: "127.0.0.1",
		IP:       netip.MustParseAddr("127.0.0.1"),
		Port:     uint16(ln.Addr().(*net.TCPAddr).Port),
		Timeout:  2 * time.Second,
	})
	res := rs.Ping(context.Background())
	assert.NoError(t, res.Err)
	assert.Contains(t, res.Diagnostics, "31.0")
}
