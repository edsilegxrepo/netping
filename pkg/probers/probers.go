// Package probers implements high-precision Layer 3 to Layer 7 network diagnostic probers,
// protocol handshakes, and wire-level timing measurements across 60 supported protocol identifiers.
//
// Objectives:
//   - Execute latency and connectivity checks with nanosecond clock precision.
//   - Extract detailed protocol-level metadata (TLS ciphers, cert expiry, HTTP TTFB, DB banners, DNS RCODEs).
//   - Provide a unified Pinger interface across all protocols and operational modes.
//
// Core Components:
//   - Pinger: Core interface defining Ping(context.Context) ProbeResult.
//   - ProbeResult: Standardized telemetry struct carrying latency breakdowns, status codes, and diagnostics.
//   - BuildPinger: Factory function constructing protocol-specific pingers from unified configuration options.
//
// Data Flow:
//
//	Context & Target -> probers.BuildPinger -> Pinger.Ping(ctx) -> Socket Dial / Protocol Handshake
//	-> Latency Breakdown (DNS, TCP, TLS, TTFB) -> Protocol Diagnostics -> ProbeResult.
package probers

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/edsilegx/netping/pkg/stats"
	"github.com/edsilegx/netping/pkg/utils"
)

var (
	// ErrTimeout indicates a probe exceeded its allotted deadline before completing.
	ErrTimeout = errors.New("timed out waiting for ping")
	// ErrPingCompleted signals that a finite probing loop has finished all requested probes.
	ErrPingCompleted = errors.New("ping completed")
)

// ==================================================
// Core Types & Interfaces
// ==================================================

// ProbeResult contains the outcome and network details of a single probe.
type ProbeResult struct {
	LocalAddr     net.Addr
	RTT           time.Duration
	DNSTime       time.Duration
	TCPTime       time.Duration
	TLSTime       time.Duration
	TTFB          time.Duration
	HTTPStatus    int
	CertExpiry    time.Time
	Diagnostics   string
	FailureReason string
	Err           error
}

// Pinger defines the interface for all protocol probing engines.
type Pinger interface {
	Ping(ctx context.Context) ProbeResult
}

// Printer defines the output interface required by Prober.
type Printer interface {
	PrintProbeSuccess(s *stats.Statistics)
	PrintProbeFailure(s *stats.Statistics)
	PrintTotalDownTime(s *stats.Statistics)
	PrintRetryingToResolve(hostname string)
	PrintError(format string, args ...any)
}

// Resolver defines the hostname re-resolution interface.
type Resolver interface {
	RetryResolveHostname(s *stats.Statistics) error
}

// Options holds runtime parameters for the probing loop.
type Options struct {
	Timeout                    time.Duration
	IntervalBetweenProbes      time.Duration
	ProbesBeforeQuit           uint
	ShouldRetryResolve         bool
	RetryResolveAfterNFailures uint
	ResolveEveryProbe          bool
	MaxConsecutiveFails        uint
	MaxLatency                 float64
	QuietMode                  bool
	Retries                    uint
	InitialRetryBackoff        time.Duration
	MaxRetryBackoff            time.Duration
	RetryJitter                bool
	OnProbeResult              func(res ProbeResult, s *stats.Statistics)
	Resolver                   Resolver
}

// ==================================================
// Prober Lifecycle & Execution Loop
// ==================================================

// Prober coordinates scheduled probe execution and state updates.
type Prober struct {
	pinger     Pinger
	printer    Printer
	opts       Options
	Ticker     *time.Ticker
	Timeout    time.Duration
	Statistics *stats.Statistics
}

// NewProber constructs a new Prober.
func NewProber(pinger Pinger, printer Printer, stat *stats.Statistics, opts Options) *Prober {
	interval := opts.IntervalBetweenProbes
	if interval <= 0 {
		interval = time.Second
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = time.Second
	}

	return &Prober{
		pinger:     pinger,
		printer:    printer,
		opts:       opts,
		Ticker:     time.NewTicker(interval),
		Timeout:    timeout,
		Statistics: stat,
	}
}

// Probe runs the continuous or count-limited probing loop.
func (p *Prober) Probe(ctx context.Context) (*stats.Statistics, error) {
	var probeCount uint

	defer p.Ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			p.finalizeStatistics()
			return p.Statistics, nil

		case <-p.Ticker.C:
			pingTime := time.Now()

			// Re-resolve the target hostname on every tick when enabled (useful for dynamic DNS / round-robin targets).
			if p.opts.ResolveEveryProbe && !p.Statistics.IsDestIP() && p.opts.Resolver != nil {
				_ = p.opts.Resolver.RetryResolveHostname(p.Statistics)
			}

			probeCtx, cancel := context.WithTimeout(ctx, p.Timeout)
			res := p.pinger.Ping(probeCtx)
			cancel()

			rttMs := utils.NanoToMillisecond(res.RTT.Nanoseconds())
			isFailure := res.Err != nil
			// Treat probes exceeding MaxLatency as SLA failures even if the underlying handshake succeeded.
			if !isFailure && p.opts.MaxLatency > 0 && float64(rttMs) > p.opts.MaxLatency {
				isFailure = true
				res.Err = fmt.Errorf("latency SLA breached: %.2fms > %.2fms", rttMs, p.opts.MaxLatency)
			}

			// If initial probe failed and retries are configured, perform exponential backoff retries
			if isFailure && p.opts.Retries > 0 {
				for attempt := 1; attempt <= int(p.opts.Retries); attempt++ {
					delay := utils.CalculateBackoff(attempt-1, utils.BackoffConfig{
						InitialDelay: p.opts.InitialRetryBackoff,
						MaxDelay:     p.opts.MaxRetryBackoff,
						Multiplier:   2.0,
						Jitter:       p.opts.RetryJitter,
					})

					if err := utils.SleepWithContext(ctx, delay); err != nil {
						break
					}

					retryCtx, retryCancel := context.WithTimeout(ctx, p.Timeout)
					retryRes := p.pinger.Ping(retryCtx)
					retryCancel()

					retryRttMs := utils.NanoToMillisecond(retryRes.RTT.Nanoseconds())
					retryFailure := retryRes.Err != nil
					if !retryFailure && p.opts.MaxLatency > 0 && float64(retryRttMs) > p.opts.MaxLatency {
						retryFailure = true
						retryRes.Err = fmt.Errorf("latency SLA breached: %.2fms > %.2fms", retryRttMs, p.opts.MaxLatency)
					}

					if !retryFailure {
						res = retryRes
						rttMs = retryRttMs
						isFailure = false
						break
					}
					res = retryRes
					rttMs = retryRttMs
				}
			}

			if isFailure {
				ongoingFail := p.Statistics.RecordFailureWithDowntime(utils.ClassifyError(res.Err), pingTime)

				if p.printer != nil && !p.opts.QuietMode {
					p.printer.PrintProbeFailure(p.Statistics)
				}

				// Trigger DNS re-resolution once consecutive failures reach the configured threshold.
				if p.opts.ShouldRetryResolve && ongoingFail >= p.opts.RetryResolveAfterNFailures && p.opts.Resolver != nil {
					p.Statistics.IncrementRetriedHostnameLookups()
					if p.printer != nil && !p.opts.QuietMode {
						p.printer.PrintRetryingToResolve(p.Statistics.HostnameCopy())
					}
					if err := p.opts.Resolver.RetryResolveHostname(p.Statistics); err != nil {
						if p.printer != nil {
							p.printer.PrintError("%s", err.Error())
						}
					}
				}

				if p.opts.MaxConsecutiveFails > 0 && ongoingFail >= p.opts.MaxConsecutiveFails {
					p.finalizeStatistics()
					return p.Statistics, nil
				}
			} else {
				wasDown, _ := p.Statistics.RecordSuccessWithDetails(
					rttMs,
					pingTime,
					res.LocalAddr,
					res.Diagnostics,
					res.DNSTime,
					res.TCPTime,
					res.TLSTime,
					res.TTFB,
					res.HTTPStatus,
					res.CertExpiry,
				)
				if wasDown && p.printer != nil && !p.opts.QuietMode {
					p.printer.PrintTotalDownTime(p.Statistics)
				}

				if p.printer != nil && !p.opts.QuietMode {
					p.printer.PrintProbeSuccess(p.Statistics)
				}
			}

			if p.opts.OnProbeResult != nil {
				p.opts.OnProbeResult(res, p.Statistics)
			}

			if p.opts.ProbesBeforeQuit > 0 {
				probeCount++
				if probeCount >= p.opts.ProbesBeforeQuit {
					p.finalizeStatistics()
					return p.Statistics, nil
				}
			}
		}
	}
}

// ==================================================
// Diagnostics & Statistics Helpers
// ==================================================

// finalizeStatistics closes out uptime/downtime accounting at the end of the probe session.
func (p *Prober) finalizeStatistics() {
	p.Statistics.Finalize(time.Now())
}

// appendTLSKVDiags appends TLS version, cipher suite, and certificate expiry diagnostics.
func appendTLSKVDiags(parts []string, tlsState *tls.ConnectionState) []string {
	if tlsState == nil {
		return parts
	}
	parts = append(parts, fmt.Sprintf("TLSVersion: %s", tls.VersionName(tlsState.Version)))
	parts = append(parts, fmt.Sprintf("CipherSuite: %s", tls.CipherSuiteName(tlsState.CipherSuite)))
	if len(tlsState.PeerCertificates) > 0 {
		cert := tlsState.PeerCertificates[0]
		daysRemaining := int(time.Until(cert.NotAfter).Hours() / 24)
		parts = append(parts, fmt.Sprintf("CertExpiry: %s (%dd remaining)", cert.NotAfter.Format("2006-01-02"), daysRemaining))
	}
	return parts
}
