// Test Strategy (pkg/utils):
//  1. Conversions, Formatting & Streaks: Validate nanosecond/second conversions, MaxDuration, human-friendly DurationToString grammar, and SetLongestDuration replacement rules.
//  2. Statistical Percentiles & Jitter: Test linear-interpolated percentile ranks (including empty/0/100 bounds) and RFC 3550 jitter edge cases.
//  3. Error Taxonomy: Validate deterministic categorization of nil, refused, unreachable, timeout, and DNS resolution errors.
//  4. Sparkline & Output Sanitization: Validate UTF-8 sparkline scaling, single-line control/ANSI/DEL stripping, and CWE-1236 CSV formula neutralization.
//  5. Isolation: Uses pure table-driven inputs and in-memory structs with no network, filesystem, or clock dependencies.
package utils

import (
	"errors"
	"testing"
	"time"

	"github.com/edsilegx/netping/pkg/stats"
	"github.com/stretchr/testify/assert"
)

// ==================================================
// Time, Duration & Streak Helpers
// ==================================================

func TestNanoToMillisecond(t *testing.T) {
	tests := []struct {
		d    time.Duration
		want float32
	}{
		{d: time.Millisecond, want: 1},
		{d: 100 * time.Millisecond, want: 100},
		{d: time.Second, want: 1000},
	}
	for _, tt := range tests {
		got := NanoToMillisecond(tt.d.Nanoseconds())
		assert.Equal(t, tt.want, got)
	}
}

func TestSecondsToDuration(t *testing.T) {
	assert.Equal(t, time.Second, SecondsToDuration(1.0))
	assert.Equal(t, 500*time.Millisecond, SecondsToDuration(0.5))
	assert.Equal(t, 2*time.Millisecond, SecondsToDuration(0.002))
	assert.Equal(t, 500*time.Microsecond, SecondsToDuration(0.0005))
	assert.Equal(t, 1500*time.Nanosecond, SecondsToDuration(0.0000015))
}

func TestMaxDuration(t *testing.T) {
	assert.Equal(t, 2*time.Second, MaxDuration(2*time.Second, 1*time.Second))
	assert.Equal(t, 2*time.Second, MaxDuration(1*time.Second, 2*time.Second))
	assert.Equal(t, time.Second, MaxDuration(time.Second, time.Second))
}

func TestDurationToString(t *testing.T) {
	tests := []struct {
		name     string
		duration time.Duration
		want     string
	}{
		{"1 second", time.Second, "1 second"},
		{"59 seconds", 59 * time.Second, "59 seconds"},
		{"1 minute", time.Minute, "1 minute"},
		{"1 minute 5 seconds", time.Minute + 5*time.Second, "1 minute 5 seconds"},
		{"59 minutes 5 seconds", 59*time.Minute + 5*time.Second, "59 minutes 5 seconds"},
		{"1 hour", time.Hour, "1 hour"},
		{"1 hour 10 minutes 5 seconds", time.Hour + 10*time.Minute + 5*time.Second, "1 hour 10 minutes 5 seconds"},
		{"2 hours 10 minutes 5 seconds", 2*time.Hour + 10*time.Minute + 5*time.Second, "2 hours 10 minutes 5 seconds"},
		{"0.5 seconds", 500 * time.Millisecond, "0.5 seconds"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := DurationToString(tt.duration)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestSetLongestDuration(t *testing.T) {
	var longest stats.LongestTime
	start := time.Now()

	// Initial set
	SetLongestDuration(start, 5*time.Second, &longest)
	assert.Equal(t, 5*time.Second, longest.Duration)

	// Shorter duration does not overwrite
	SetLongestDuration(start, 3*time.Second, &longest)
	assert.Equal(t, 5*time.Second, longest.Duration)

	// Longer duration overwrites
	SetLongestDuration(start, 10*time.Second, &longest)
	assert.Equal(t, 10*time.Second, longest.Duration)
}

// ==================================================
// Percentiles & Jitter
// ==================================================

func TestCalculatePercentile(t *testing.T) {
	samples := []float32{10, 20, 30, 40, 50, 60, 70, 80, 90, 100}

	p50 := CalculatePercentile(samples, 50)
	assert.Equal(t, float32(55), p50)

	p0 := CalculatePercentile(samples, 0)
	assert.Equal(t, float32(10), p0)

	p100 := CalculatePercentile(samples, 100)
	assert.Equal(t, float32(100), p100)

	empty := CalculatePercentile(nil, 50)
	assert.Equal(t, float32(0), empty)
}

func TestCalculateJitter(t *testing.T) {
	samples := []float32{10, 12, 11, 13, 10, 14}
	jitter := CalculateJitter(samples)
	assert.True(t, jitter > 0)

	assert.Equal(t, float32(0), CalculateJitter([]float32{10}))
	assert.Equal(t, float32(0), CalculateJitter(nil))
}

// ==================================================
// Error Classification
// ==================================================

func TestClassifyError(t *testing.T) {
	assert.Equal(t, "Connection Refused", ClassifyError(errors.New("dial tcp 127.0.0.1:80: connectex: No connection could be made because the target machine actively refused it.")))
	assert.Equal(t, "Host Unreachable", ClassifyError(errors.New("dial tcp: host unreachable")))
	assert.Equal(t, "Timeout", ClassifyError(errors.New("context deadline exceeded")))
	assert.Equal(t, "DNS Resolution Failed", ClassifyError(errors.New("lookup example.com: no such host")))
	assert.Equal(t, "", ClassifyError(nil))
}

// ==================================================
// Sparklines & Output Sanitization
// ==================================================

func TestGenerateSparkline(t *testing.T) {
	samples := []float32{10, 20, 50, 80, 100}
	sl := GenerateSparkline(samples, 10)
	assert.Equal(t, 5, len([]rune(sl)))

	assert.Equal(t, "", GenerateSparkline(nil, 10))
	assert.Equal(t, "▄", GenerateSparkline([]float32{10}, 10))
}

func TestSanitizeSingleLine(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"", ""},
		{"clean text", "clean text"},
		{"line1\nline2\r\nline3", "line1 line2 line3"},
		{"tab1\ttab2\t\ttab3", "tab1 tab2 tab3"},
		{"  lots   of   spaces  ", "lots of spaces"},
		{"mixed\r\n\t  control\x00\x07characters\v\fhere", "mixed control characters here"},
	}

	for _, tc := range tests {
		got := SanitizeSingleLine(tc.input)
		assert.Equal(t, tc.expected, got)
	}
}

func TestSanitizeSingleLine_ANSIEscapeAndDEL(t *testing.T) {
	got := SanitizeSingleLine("\x1b[31mred\x1b[0m \x7falert")
	assert.NotContains(t, got, "\x1b")
	assert.NotContains(t, got, "\x7f")
	assert.Contains(t, got, "red")
	assert.Contains(t, got, "alert")
}

func TestSanitizeCSVField(t *testing.T) {
	assert.Equal(t, "", SanitizeCSVField(""))
	assert.Equal(t, "200 OK", SanitizeCSVField("200 OK"))
	assert.Equal(t, "'=cmd|'/C calc'!A0", SanitizeCSVField("=cmd|'/C calc'!A0"))
	assert.Equal(t, "'+1+1", SanitizeCSVField("+1+1"))
	assert.Equal(t, "'-2+3", SanitizeCSVField("-2+3"))
	assert.Equal(t, "'@SUM(1,1)", SanitizeCSVField("@SUM(1,1)"))
	assert.Equal(t, "'\t=1", SanitizeCSVField("\t=1"))
	assert.Equal(t, "'\r=1", SanitizeCSVField("\r=1"))
}
