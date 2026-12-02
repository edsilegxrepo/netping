// File: pkg/probers/multi_prober_test.go
//
// Test Strategy (pkg/probers - MultiProber):
//  1. Parallel Execution: Spin up ephemeral loopback TCP listeners and verify each TargetWorker completes its full ProbeCount.
//  2. Cancellation Responsiveness: Cancel the parent context mid-run and assert MultiProber exits well before finishing 1000 probes.
//  3. Concurrency Throttling: Exercise bounded semaphore concurrency (Concurrency: 2 across 4 workers) and confirm all probes succeed.

package probers

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/edsilegx/netping/pkg/stats"
	"github.com/stretchr/testify/assert"
)

// ==================================================
// Multi-Target Execution & Throttling Tests
// ==================================================

// TestMultiProber_Execution verifies parallel probing completes the configured probe count for all workers.
func TestMultiProber_Execution(t *testing.T) {
	ln1, err := net.Listen("tcp", "127.0.0.1:0")
	assert.NoError(t, err)
	defer func() { _ = ln1.Close() }()

	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	assert.NoError(t, err)
	defer func() { _ = ln2.Close() }()

	parts1 := strings.Split(ln1.Addr().String(), ":")
	port1, _ := strconv.Atoi(parts1[len(parts1)-1])

	parts2 := strings.Split(ln2.Addr().String(), ":")
	port2, _ := strconv.Atoi(parts2[len(parts2)-1])

	pinger1 := NewTcping(TCPOptions{
		IP:      netip.MustParseAddr("127.0.0.1"),
		Port:    uint16(port1),
		Timeout: 1 * time.Second,
	})
	pinger2 := NewTcping(TCPOptions{
		IP:      netip.MustParseAddr("127.0.0.1"),
		Port:    uint16(port2),
		Timeout: 1 * time.Second,
	})

	workers := []TargetWorker{
		{
			Target: ln1.Addr().String(),
			Pinger: pinger1,
			Stats:  &stats.Statistics{},
		},
		{
			Target: ln2.Addr().String(),
			Pinger: pinger2,
			Stats:  &stats.Statistics{},
		},
	}

	multi := NewMultiProber(workers, MultiProberOptions{
		ProbeCount: 2,
		Interval:   5 * time.Millisecond,
		Timeout:    1 * time.Second,
		NoColor:    true,
	})
	multi.Run(context.Background())

	assert.Equal(t, uint(2), workers[0].Stats.TotalSuccessfulProbes)
	assert.Equal(t, uint(2), workers[1].Stats.TotalSuccessfulProbes)
}

// TestMultiProber_ContextCancellation verifies that cancelling the context aborts probing promptly.
func TestMultiProber_ContextCancellation(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	assert.NoError(t, err)
	defer func() { _ = ln.Close() }()

	parts := strings.Split(ln.Addr().String(), ":")
	port, _ := strconv.Atoi(parts[len(parts)-1])

	pinger := NewTcping(TCPOptions{
		IP:      netip.MustParseAddr("127.0.0.1"),
		Port:    uint16(port),
		Timeout: 1 * time.Second,
	})

	workers := []TargetWorker{
		{
			Target: ln.Addr().String(),
			Pinger: pinger,
			Stats:  &stats.Statistics{},
		},
	}

	multi := NewMultiProber(workers, MultiProberOptions{
		ProbeCount: 1000,
		Interval:   50 * time.Millisecond,
		Timeout:    1 * time.Second,
		NoColor:    true,
	})

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(30 * time.Millisecond)
		cancel()
	}()

	start := time.Now()
	multi.Run(ctx)
	elapsed := time.Since(start)

	// Verify prober exited promptly upon cancellation without waiting for all 1000 probes
	assert.Less(t, elapsed, 2*time.Second)
	assert.Less(t, workers[0].Stats.TotalSuccessfulProbes, uint(10))
}

// TestMultiProber_Concurrency_Throttling verifies that all workers finish when concurrency is capped below worker count.
func TestMultiProber_Concurrency_Throttling(t *testing.T) {
	var workers []TargetWorker

	for i := 0; i < 4; i++ {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		assert.NoError(t, err)
		defer func() { _ = ln.Close() }()

		parts := strings.Split(ln.Addr().String(), ":")
		port, _ := strconv.Atoi(parts[len(parts)-1])

		pinger := NewTcping(TCPOptions{
			IP:      netip.MustParseAddr("127.0.0.1"),
			Port:    uint16(port),
			Timeout: 1 * time.Second,
		})

		workers = append(workers, TargetWorker{
			Target: ln.Addr().String(),
			Pinger: pinger,
			Stats:  &stats.Statistics{},
		})
	}

	multi := NewMultiProber(workers, MultiProberOptions{
		ProbeCount:  2,
		Interval:    5 * time.Millisecond,
		Timeout:     1 * time.Second,
		Concurrency: 2, // Constrain to 2 workers in parallel
		NoColor:     true,
	})

	multi.Run(context.Background())

	for i := 0; i < 4; i++ {
		assert.Equal(t, uint(2), workers[i].Stats.TotalSuccessfulProbes)
	}
}
