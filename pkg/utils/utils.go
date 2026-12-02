// Package utils provides mathematical helpers, network error taxonomy classifiers,
// percentile rank interpolators, duration formatters, output sanitizers, and terminal sparkline generators.
//
// Objectives:
//   - Classify low-level socket and OS errors into actionable network diagnostic categories.
//   - Compute percentile ranks (p50, p75, p90, p95, p99) via linear interpolation and RFC 3550 jitter.
//   - Generate UTF-8 sparklines for compact terminal telemetry visualization and sanitize untrusted outputs.
//
// Core Components:
//   - NanoToMillisecond / SecondsToDuration / MaxDuration / DurationToString: Unit conversion and human-friendly duration formatting.
//   - SetLongestDuration: Tracks longest uptime/downtime streak intervals.
//   - CalculatePercentile / CalculatePercentileSorted / CalculatePercentilesSorted / CalculateJitter: Latency distribution and jitter calculations.
//   - ClassifyError: Identifies DNS, timeout, connection refused, permission denied, and host unreachable errors.
//   - GenerateSparkline: Renders Unicode sparkline characters ( ▂▃▄▅▆▇█) from numeric slices.
//   - SanitizeSingleLine / SanitizeCSVField: Control-character stripping and CSV formula-injection neutralization (CWE-1236).
//
// Functionality & Data Flow:
//
//	Raw Probe Timings / Errors -> utils Helpers (Convert, Percentile/Jitter, ClassifyError, Sparkline/Sanitize) -> TUI / Exporters / API.
package utils

import (
	"errors"
	"fmt"
	"math"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/edsilegx/netping/pkg/stats"
)

// ==================================================
// Time & Duration Helpers
// ==================================================

// NanoToMillisecond returns an amount of milliseconds from nanoseconds.
func NanoToMillisecond(nano int64) float32 {
	return float32(nano) / float32(time.Millisecond)
}

// SecondsToDuration returns the corresponding duration from seconds expressed with a float.
func SecondsToDuration(seconds float64) time.Duration {
	// Guard against non-positive, NaN, or infinite inputs that would overflow or produce negative durations.
	if seconds <= 0 || math.IsNaN(seconds) || math.IsInf(seconds, 0) {
		return 0
	}
	return time.Duration(math.Round(seconds * float64(time.Second)))
}

// MaxDuration returns the longest duration of x or y.
func MaxDuration(x, y time.Duration) time.Duration {
	if x > y {
		return x
	}
	return y
}

// DurationToString creates a human-readable string for a given duration
func DurationToString(duration time.Duration) string {
	hours := math.Floor(duration.Hours())
	if hours > 0 {
		duration -= time.Duration(hours * float64(time.Hour))
	}

	minutes := math.Floor(duration.Minutes())
	if minutes > 0 {
		duration -= time.Duration(minutes * float64(time.Minute))
	}

	seconds := duration.Seconds()

	switch {
	case hours >= 2:
		return fmt.Sprintf("%.0f hours %.0f minutes %.0f seconds", hours, minutes, seconds)
	case hours == 1 && minutes == 0 && seconds == 0:
		return fmt.Sprintf("%.0f hour", hours)
	case hours == 1:
		return fmt.Sprintf("%.0f hour %.0f minutes %.0f seconds", hours, minutes, seconds)
	case minutes >= 2:
		return fmt.Sprintf("%.0f minutes %.0f seconds", minutes, seconds)
	case minutes == 1 && seconds == 0:
		return fmt.Sprintf("%.0f minute", minutes)
	case minutes == 1:
		return fmt.Sprintf("%.0f minute %.0f seconds", minutes, seconds)
	case seconds == 0 || seconds == 1 || seconds >= 1 && seconds < 1.1:
		return fmt.Sprintf("%.0f second", seconds)
	case seconds < 1:
		return fmt.Sprintf("%.1f seconds", seconds)
	default:
		return fmt.Sprintf("%.0f seconds", seconds)
	}
}

// SetLongestDuration updates the longest uptime or downtime based on the given type.
func SetLongestDuration(start time.Time, duration time.Duration, longest *stats.LongestTime) {
	if start.IsZero() || duration == 0 {
		return
	}

	newLongest := stats.NewLongestTime(start, duration)

	if longest.End.IsZero() || newLongest.Duration >= longest.Duration {
		*longest = newLongest
	}
}

// ==================================================
// Statistical Calculations (Percentiles & Jitter)
// ==================================================

// CalculatePercentile computes the p-th percentile (0 <= p <= 100) of the samples.
func CalculatePercentile(samples []float32, percentile float64) float32 {
	if len(samples) == 0 {
		return 0
	}
	// Clone before sorting so callers retain their original chronological sample ordering.
	sorted := slices.Clone(samples)
	slices.Sort(sorted)
	return CalculatePercentileSorted(sorted, percentile)
}

// CalculatePercentileSorted computes the p-th percentile (0 <= p <= 100) from an already sorted slice.
func CalculatePercentileSorted(sorted []float32, percentile float64) float32 {
	if len(sorted) == 0 {
		return 0
	}
	if percentile <= 0 {
		return sorted[0]
	}
	if percentile >= 100 {
		return sorted[len(sorted)-1]
	}

	// Linearly interpolate between adjacent ranks when the fractional index falls between samples.
	rank := (percentile / 100.0) * float64(len(sorted)-1)
	lowerIndex := int(math.Floor(rank))
	upperIndex := int(math.Ceil(rank))
	weight := float32(rank - float64(lowerIndex))

	if lowerIndex == upperIndex {
		return sorted[lowerIndex]
	}

	return sorted[lowerIndex]*(1.0-weight) + sorted[upperIndex]*weight
}

// CalculatePercentilesSorted computes multiple percentiles in a single call from an already sorted slice without re-cloning or re-sorting.
func CalculatePercentilesSorted(sorted []float32, percentiles ...float64) []float32 {
	res := make([]float32, len(percentiles))
	for i, p := range percentiles {
		res[i] = CalculatePercentileSorted(sorted, p)
	}
	return res
}

// CalculateJitter computes the average packet jitter (RFC 3550 statistical variance).
func CalculateJitter(samples []float32) float32 {
	if len(samples) < 2 {
		return 0
	}
	var jitter float64
	for i := 1; i < len(samples); i++ {
		d := math.Abs(float64(samples[i] - samples[i-1]))
		jitter += (d - jitter) / 16.0
	}
	return float32(jitter)
}

// ==================================================
// Error Classification
// ==================================================

// ClassifyError returns a standardized, user-friendly taxonomy classification for connection errors.
func ClassifyError(err error) string {
	if err == nil {
		return ""
	}

	// Prefer deterministic OS-level errno inspection before falling back to net.Error or string matching.
	if label, ok := classifyPlatformErrno(err); ok {
		return label
	}

	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "Timeout"
	}

	errStr := strings.ToLower(err.Error())
	switch {
	case strings.Contains(errStr, "refused"):
		return "Connection Refused"
	case strings.Contains(errStr, "unreachable"):
		return "Host Unreachable"
	case strings.Contains(errStr, "timeout") || strings.Contains(errStr, "deadline exceeded"):
		return "Timeout"
	case strings.Contains(errStr, "no such host") || strings.Contains(errStr, "dns"):
		return "DNS Resolution Failed"
	case strings.Contains(errStr, "permission denied") || strings.Contains(errStr, "access is denied") || strings.Contains(errStr, "operation not permitted"):
		return "Permission Denied"
	default:
		return "Probe Failed"
	}
}

// ==================================================
// Visualization & Output Sanitization
// ==================================================

// GenerateSparkline creates a Unicode sparkline string for a slice of RTT samples.
func GenerateSparkline(samples []float32, maxBlocks int) string {
	if len(samples) == 0 {
		return ""
	}
	// Keep only the trailing maxBlocks samples so the sparkline fits fixed-width terminal columns.
	if maxBlocks > 0 && len(samples) > maxBlocks {
		samples = samples[len(samples)-maxBlocks:]
	}

	blocks := []rune{' ', '▂', '▃', '▄', '▅', '▆', '▇', '█'}
	minVal := slices.Min(samples)
	maxVal := slices.Max(samples)

	// Avoid division by zero on constant series by rendering uniform mid-height blocks.
	if minVal == maxVal {
		return strings.Repeat("▄", len(samples))
	}

	var sb strings.Builder
	for _, v := range samples {
		normalized := (v - minVal) / (maxVal - minVal)
		index := int(normalized * float32(len(blocks)-1))
		if index < 0 {
			index = 0
		}
		if index >= len(blocks) {
			index = len(blocks) - 1
		}
		sb.WriteRune(blocks[index])
	}
	return sb.String()
}

// SanitizeSingleLine strips newlines, tabs, ESC/ANSI control bytes, and unprintable control characters,
// collapsing whitespace runs into single spaces for clean TUI, REST, SSE, and HTML representation.
func SanitizeSingleLine(s string) string {
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	lastWasSpace := false
	for _, r := range s {
		if r == '\n' || r == '\r' || r == '\t' || r == '\v' || r == '\f' || r < 32 || r == 127 {
			if !lastWasSpace {
				b.WriteByte(' ')
				lastWasSpace = true
			}
		} else if r == ' ' {
			if !lastWasSpace {
				b.WriteByte(' ')
				lastWasSpace = true
			}
		} else {
			b.WriteRune(r)
			lastWasSpace = false
		}
	}
	return strings.TrimSpace(b.String())
}

// SanitizeCSVField neutralizes spreadsheet formula injection (CWE-1236) in untrusted CSV/TSV cells
// by prefixing a single quote when a cell starts with '=', '+', '-', '@', tab, or carriage return.
func SanitizeCSVField(s string) string {
	if s == "" {
		return ""
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + s
	}
	return s
}
