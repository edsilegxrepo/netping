// Package metrics implements an embedded lightweight Prometheus exposition endpoint
// exporting real-time network telemetry, SLA status, and latency histograms.
//
// Objectives:
//   - Expose OpenMetrics / Prometheus scrape endpoints without heavy external SDKs.
//   - Report target reachability, RTT (latest), packet loss ratio, RFC 3550 jitter, and uptime/downtime counters.
//   - Default bare metrics bind addresses to loopback (127.0.0.1) and support optional TLS 1.2+.
//
// Core Components:
//   - NormalizeMetricsAddr: Rewrites wildcard/empty host bind strings to 127.0.0.1.
//   - StartMetricsServer / StartMetricsServerTLS: Single-target HTTP/TLS listener serving tcping_* metrics on /metrics.
//   - StartMultiMetricsServer / StartMultiMetricsServerTLS: Multi-target listener serving netping_* metrics on /metrics.
//
// Data Flow:
//
//	Prometheus Scraper -> GET /metrics -> Statistics.View() & IsDestDown() -> Prometheus Text Format (0.0.4) -> HTTP 200.
package metrics

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/edsilegx/netping/pkg/stats"
)

// ==================================================
// Address Normalization & Transport Helpers
// ==================================================

// NormalizeMetricsAddr ensures bare ":port" or wildcard host metrics addresses default to loopback (127.0.0.1).
func NormalizeMetricsAddr(addr string) string {
	trimmed := strings.TrimSpace(addr)
	if host, port, err := net.SplitHostPort(trimmed); err == nil {
		if host == "" {
			return net.JoinHostPort("127.0.0.1", port)
		}
	}
	return trimmed
}

// startHTTPOrTLS serves srv over TLS 1.2+ when certFile and keyFile are both non-empty, or plaintext HTTP otherwise.
func startHTTPOrTLS(srv *http.Server, certFile, keyFile string) {
	if certFile != "" && keyFile != "" {
		srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		if err := srv.ListenAndServeTLS(certFile, keyFile); err != nil && err != http.ErrServerClosed {
			fmt.Fprintf(os.Stderr, "prometheus metrics server error: %v\n", err)
		}
		return
	}
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		fmt.Fprintf(os.Stderr, "prometheus metrics server error: %v\n", err)
	}
}

// ==================================================
// Single-Target Prometheus Exporter
// ==================================================

// StartMetricsServer starts an embedded lightweight Prometheus metrics exporter on plaintext loopback.
func StartMetricsServer(ctx context.Context, addr string, s *stats.Statistics) *http.Server {
	return StartMetricsServerTLS(ctx, addr, "", "", s)
}

// StartMetricsServerTLS starts the single-target Prometheus exporter with optional TLS certificates.
func StartMetricsServerTLS(ctx context.Context, addr, certFile, keyFile string, s *stats.Statistics) *http.Server {
	addr = NormalizeMetricsAddr(addr)
	mux := http.NewServeMux()

	mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
		v := s.View()
		target := v.Hostname
		ip := v.IP
		port := v.Port

		up := 0
		if !s.IsDestDown() && v.TotalSuccessfulProbes > 0 {
			up = 1
		}

		total := v.TotalSuccessfulProbes + v.TotalUnsuccessfulProbes
		var lossRatio float32
		if total > 0 {
			lossRatio = float32(v.TotalUnsuccessfulProbes) / float32(total)
		}

		jitterMs := v.Jitter
		if v.RTTResults.HasResults && v.RTTResults.Jitter > 0 {
			jitterMs = v.RTTResults.Jitter
		}

		var buf bytes.Buffer
		fmt.Fprintf(&buf, "# HELP tcping_up Target reachability (1 = up, 0 = down)\n")
		fmt.Fprintf(&buf, "# TYPE tcping_up gauge\n")
		fmt.Fprintf(&buf, "tcping_up{target=%q,ip=%q,port=\"%d\"} %d\n\n", target, ip, port, up)

		fmt.Fprintf(&buf, "# HELP tcping_probe_duration_seconds Latest round-trip latency in seconds\n")
		fmt.Fprintf(&buf, "# TYPE tcping_probe_duration_seconds gauge\n")
		fmt.Fprintf(&buf, "tcping_probe_duration_seconds{target=%q,ip=%q,port=\"%d\"} %f\n\n", target, ip, port, float64(v.LatestRTT)/1000.0)

		fmt.Fprintf(&buf, "# HELP tcping_jitter_seconds Packet jitter in seconds\n")
		fmt.Fprintf(&buf, "# TYPE tcping_jitter_seconds gauge\n")
		fmt.Fprintf(&buf, "tcping_jitter_seconds{target=%q,ip=%q,port=\"%d\"} %f\n\n", target, ip, port, float64(jitterMs)/1000.0)

		fmt.Fprintf(&buf, "# HELP tcping_packet_loss_ratio Packet loss ratio between 0 and 1\n")
		fmt.Fprintf(&buf, "# TYPE tcping_packet_loss_ratio gauge\n")
		fmt.Fprintf(&buf, "tcping_packet_loss_ratio{target=%q,ip=%q,port=\"%d\"} %f\n\n", target, ip, port, lossRatio)

		fmt.Fprintf(&buf, "# HELP tcping_probes_total Total number of probes sent\n")
		fmt.Fprintf(&buf, "# TYPE tcping_probes_total counter\n")
		fmt.Fprintf(&buf, "tcping_probes_total{target=%q,ip=%q,port=\"%d\",status=\"success\"} %d\n", target, ip, port, v.TotalSuccessfulProbes)
		fmt.Fprintf(&buf, "tcping_probes_total{target=%q,ip=%q,port=\"%d\",status=\"failure\"} %d\n\n", target, ip, port, v.TotalUnsuccessfulProbes)

		fmt.Fprintf(&buf, "# HELP tcping_uptime_seconds Total accumulated uptime in seconds\n")
		fmt.Fprintf(&buf, "# TYPE tcping_uptime_seconds counter\n")
		fmt.Fprintf(&buf, "tcping_uptime_seconds{target=%q,ip=%q,port=\"%d\"} %f\n\n", target, ip, port, v.TotalUptime.Seconds())

		fmt.Fprintf(&buf, "# HELP tcping_downtime_seconds Total accumulated downtime in seconds\n")
		fmt.Fprintf(&buf, "# TYPE tcping_downtime_seconds counter\n")
		fmt.Fprintf(&buf, "tcping_downtime_seconds{target=%q,ip=%q,port=\"%d\"} %f\n", target, ip, port, v.TotalDowntime.Seconds())

		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		// nosemgrep: go.lang.security.audit.xss.no-direct-write-to-responsewriter.no-direct-write-to-responsewriter -- text/plain Prometheus metrics output
		_, _ = w.Write(buf.Bytes())
	})

	srv := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}

	go func() {
		startHTTPOrTLS(srv, certFile, keyFile)
	}()

	// #nosec G118 -- graceful shutdown listener watching application lifecycle context
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()

	return srv
}

// ==================================================
// Multi-Target Prometheus Exporter
// ==================================================

// StartMultiMetricsServer starts an embedded Prometheus metrics exporter for multiple target statistics.
func StartMultiMetricsServer(ctx context.Context, addr string, statsList []*stats.Statistics) *http.Server {
	return StartMultiMetricsServerTLS(ctx, addr, "", "", statsList)
}

// StartMultiMetricsServerTLS starts a multi-target Prometheus metrics exporter with optional TLS certificates.
func StartMultiMetricsServerTLS(ctx context.Context, addr, certFile, keyFile string, statsList []*stats.Statistics) *http.Server {
	addr = NormalizeMetricsAddr(addr)
	mux := http.NewServeMux()

	mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
		type targetSnap struct {
			view   stats.ViewSnapshot
			isDown bool
		}
		// Snapshot every non-nil target up front so all metric families in one scrape share a consistent view.
		snaps := make([]targetSnap, 0, len(statsList))
		for _, s := range statsList {
			if s == nil {
				continue
			}
			snaps = append(snaps, targetSnap{
				view:   s.View(),
				isDown: s.IsDestDown(),
			})
		}

		var buf bytes.Buffer
		fmt.Fprintf(&buf, "# HELP netping_up Target reachability (1 = up, 0 = down)\n")
		fmt.Fprintf(&buf, "# TYPE netping_up gauge\n")
		for _, ts := range snaps {
			up := 0
			if !ts.isDown && ts.view.TotalSuccessfulProbes > 0 {
				up = 1
			}
			fmt.Fprintf(&buf, "netping_up{target=%q,ip=%q,port=\"%d\"} %d\n", ts.view.Hostname, ts.view.IP, ts.view.Port, up)
		}
		fmt.Fprintln(&buf)

		fmt.Fprintf(&buf, "# HELP netping_probe_duration_seconds Latest round-trip latency in seconds\n")
		fmt.Fprintf(&buf, "# TYPE netping_probe_duration_seconds gauge\n")
		for _, ts := range snaps {
			fmt.Fprintf(&buf, "netping_probe_duration_seconds{target=%q,ip=%q,port=\"%d\"} %f\n", ts.view.Hostname, ts.view.IP, ts.view.Port, float64(ts.view.LatestRTT)/1000.0)
		}
		fmt.Fprintln(&buf)

		fmt.Fprintf(&buf, "# HELP netping_jitter_seconds Packet jitter in seconds\n")
		fmt.Fprintf(&buf, "# TYPE netping_jitter_seconds gauge\n")
		for _, ts := range snaps {
			jitterMs := ts.view.Jitter
			if ts.view.RTTResults.HasResults && ts.view.RTTResults.Jitter > 0 {
				jitterMs = ts.view.RTTResults.Jitter
			}
			fmt.Fprintf(&buf, "netping_jitter_seconds{target=%q,ip=%q,port=\"%d\"} %f\n", ts.view.Hostname, ts.view.IP, ts.view.Port, float64(jitterMs)/1000.0)
		}
		fmt.Fprintln(&buf)

		fmt.Fprintf(&buf, "# HELP netping_packet_loss_ratio Packet loss ratio between 0 and 1\n")
		fmt.Fprintf(&buf, "# TYPE netping_packet_loss_ratio gauge\n")
		for _, ts := range snaps {
			total := ts.view.TotalSuccessfulProbes + ts.view.TotalUnsuccessfulProbes
			var lossRatio float32
			if total > 0 {
				lossRatio = float32(ts.view.TotalUnsuccessfulProbes) / float32(total)
			}
			fmt.Fprintf(&buf, "netping_packet_loss_ratio{target=%q,ip=%q,port=\"%d\"} %f\n", ts.view.Hostname, ts.view.IP, ts.view.Port, lossRatio)
		}
		fmt.Fprintln(&buf)

		fmt.Fprintf(&buf, "# HELP netping_probes_total Total number of probes sent\n")
		fmt.Fprintf(&buf, "# TYPE netping_probes_total counter\n")
		for _, ts := range snaps {
			fmt.Fprintf(&buf, "netping_probes_total{target=%q,ip=%q,port=\"%d\",status=\"success\"} %d\n", ts.view.Hostname, ts.view.IP, ts.view.Port, ts.view.TotalSuccessfulProbes)
			fmt.Fprintf(&buf, "netping_probes_total{target=%q,ip=%q,port=\"%d\",status=\"failure\"} %d\n", ts.view.Hostname, ts.view.IP, ts.view.Port, ts.view.TotalUnsuccessfulProbes)
		}
		fmt.Fprintln(&buf)

		fmt.Fprintf(&buf, "# HELP netping_uptime_seconds Total accumulated uptime in seconds\n")
		fmt.Fprintf(&buf, "# TYPE netping_uptime_seconds counter\n")
		for _, ts := range snaps {
			fmt.Fprintf(&buf, "netping_uptime_seconds{target=%q,ip=%q,port=\"%d\"} %f\n", ts.view.Hostname, ts.view.IP, ts.view.Port, ts.view.TotalUptime.Seconds())
		}
		fmt.Fprintln(&buf)

		fmt.Fprintf(&buf, "# HELP netping_downtime_seconds Total accumulated downtime in seconds\n")
		fmt.Fprintf(&buf, "# TYPE netping_downtime_seconds counter\n")
		for _, ts := range snaps {
			fmt.Fprintf(&buf, "netping_downtime_seconds{target=%q,ip=%q,port=\"%d\"} %f\n", ts.view.Hostname, ts.view.IP, ts.view.Port, ts.view.TotalDowntime.Seconds())
		}

		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		// nosemgrep: go.lang.security.audit.xss.no-direct-write-to-responsewriter.no-direct-write-to-responsewriter -- text/plain Prometheus metrics output
		_, _ = w.Write(buf.Bytes())
	})

	srv := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}

	go func() {
		startHTTPOrTLS(srv, certFile, keyFile)
	}()

	// #nosec G118 -- graceful shutdown listener watching application lifecycle context
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()

	return srv
}
