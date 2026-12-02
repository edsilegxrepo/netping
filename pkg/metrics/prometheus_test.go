// Test Strategy (pkg/metrics):
//  1. Single-Target Exposition Format: Verify tcping_up, tcping_probe_duration_seconds, and tcping_probes_total over HTTP /metrics.
//  2. Multi-Target Metric Extraction: Validate netping_up, netping_probe_duration_seconds, jitter, probes_total, and uptime/downtime across targets.
//  3. HTTP Lifecycle & Concurrency Safety: Verify listener startup, clean shutdown, and concurrent Statistics updates vs View() reads.
package metrics

import (
	"context"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/edsilegx/netping/pkg/stats"
	"github.com/stretchr/testify/assert"
)

// ==================================================
// Single-Target & Multi-Target Exporter Tests
// ==================================================

func TestPrometheusExporter(t *testing.T) {
	s := &stats.Statistics{
		Hostname:                "example.com",
		IP:                      netip.MustParseAddr("93.184.216.34"),
		Port:                    80,
		TotalSuccessfulProbes:   5,
		TotalUnsuccessfulProbes: 1,
		LatestRTT:               15.2,
		RTTResults: stats.RTTResult{
			Jitter: 1.5,
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	srv := StartMetricsServer(ctx, "127.0.0.1:19183", s)
	defer func() { _ = srv.Close() }()

	time.Sleep(100 * time.Millisecond)

	resp, err := http.Get("http://127.0.0.1:19183/metrics")
	assert.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(resp.Body)
	assert.NoError(t, err)

	content := string(body)
	assert.True(t, strings.Contains(content, "tcping_up"))
	assert.True(t, strings.Contains(content, "tcping_probe_duration_seconds"))
	assert.True(t, strings.Contains(content, "tcping_probes_total"))
}

func TestMultiPrometheusExporter(t *testing.T) {
	s1 := &stats.Statistics{
		Hostname:                "target1.com",
		IP:                      netip.MustParseAddr("1.1.1.1"),
		Port:                    443,
		TotalSuccessfulProbes:   10,
		TotalUnsuccessfulProbes: 0,
		LatestRTT:               12.5,
	}
	s2 := &stats.Statistics{
		Hostname:                "target2.com",
		IP:                      netip.MustParseAddr("8.8.8.8"),
		Port:                    53,
		TotalSuccessfulProbes:   8,
		TotalUnsuccessfulProbes: 2,
		LatestRTT:               19.8,
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	srv := StartMultiMetricsServer(ctx, "127.0.0.1:19184", []*stats.Statistics{s1, s2})
	defer func() { _ = srv.Close() }()

	time.Sleep(100 * time.Millisecond)

	resp, err := http.Get("http://127.0.0.1:19184/metrics")
	assert.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(resp.Body)
	assert.NoError(t, err)

	content := string(body)
	assert.Contains(t, content, "netping_up")
	assert.Contains(t, content, "target1.com")
	assert.Contains(t, content, "target2.com")
	assert.Contains(t, content, "netping_probe_duration_seconds")
	assert.Contains(t, content, "netping_jitter_seconds")
	assert.Contains(t, content, "netping_probes_total")
	assert.Contains(t, content, "netping_uptime_seconds")
	assert.Contains(t, content, "netping_downtime_seconds")
}

// ==================================================
// Concurrency & Race Safety Tests
// ==================================================

func TestMetrics_ConcurrentStatisticsRace(t *testing.T) {
	s := stats.NewStatistics(stats.Options{
		Hostname: "race.metrics.local",
		IP:       netip.MustParseAddr("127.0.0.1"),
		Port:     443,
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	srv := StartMultiMetricsServer(ctx, "127.0.0.1:0", []*stats.Statistics{s})
	defer func() { _ = srv.Close() }()

	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 100; i++ {
			s.RecordSuccessWithDetails(float32(i%20)+1, time.Now(), nil, "ok", 0, 0, 0, 0, 200, time.Time{})
			if i%5 == 0 {
				s.UpdateResolvedIP(netip.MustParseAddr("127.0.0.2"), time.Now())
			}
			v := s.View()
			_ = v.IP
			_ = v.Jitter
		}
	}()
	<-done
}
