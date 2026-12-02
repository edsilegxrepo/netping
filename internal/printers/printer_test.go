// File: internal/printers/printer_test.go
//
// Test Strategy:
//   - Verifies printer factory selection and invalid flag rejection (--pretty without -j).
//   - Validates RTT aggregation (min, avg, max, empty/single/multi-sample edge cases).
//   - Asserts JSONPrinter emits valid line-delimited JSON across all lifecycle events.
//   - Confirms PlainPrinter and ColorPrinter execute all hooks without panicking.
//   - Exercises concurrent stats updates alongside JSONPrinter reads to detect data races.

package printers

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/edsilegx/netping/pkg/stats"
	"github.com/stretchr/testify/assert"
)

// ==================================================
// Factory & Configuration Tests
// ==================================================

func TestNewPrinter(t *testing.T) {
	tempCSV := filepath.Join(t.TempDir(), "test_new_printer.csv")

	tests := []struct {
		name        string
		cfg         PrinterConfig
		wantErr     bool
		expectedTyp string
	}{
		{
			name:        "JSON Printer",
			cfg:         PrinterConfig{OutputJSON: true},
			wantErr:     false,
			expectedTyp: "*printers.JSONPrinter",
		},
		{
			name:        "Pretty without JSON errors",
			cfg:         PrinterConfig{PrettyJSON: true, OutputJSON: false},
			wantErr:     true,
			expectedTyp: "",
		},
		{
			name:        "Plain Printer",
			cfg:         PrinterConfig{NoColor: true},
			wantErr:     false,
			expectedTyp: "*printers.PlainPrinter",
		},
		{
			name:        "Color Printer (Default)",
			cfg:         PrinterConfig{},
			wantErr:     false,
			expectedTyp: "*printers.ColorPrinter",
		},
		{
			name:        "CSV Printer",
			cfg:         PrinterConfig{OutputCSVPath: tempCSV},
			wantErr:     false,
			expectedTyp: "*printers.CSVPrinter",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, err := NewPrinter(tt.cfg)
			if tt.wantErr {
				assert.Error(t, err)
				assert.Nil(t, p)
			} else {
				assert.NoError(t, err)
				assert.NotNil(t, p)
			}
			if cp, ok := p.(*CSVPrinter); ok {
				cp.Done()
			}
		})
	}
}

// ==================================================
// RTT Aggregation & Export Path Tests
// ==================================================

func TestCalcMinAvgMaxRttTime(t *testing.T) {
	t.Run("empty array", func(t *testing.T) {
		res := CalcMinAvgMaxRttTime(nil)
		assert.False(t, res.HasResults)
		assert.Equal(t, float32(0), res.Min)
		assert.Equal(t, float32(0), res.Average)
		assert.Equal(t, float32(0), res.Max)
	})

	t.Run("single element", func(t *testing.T) {
		res := CalcMinAvgMaxRttTime([]float32{12.345})
		assert.True(t, res.HasResults)
		assert.Equal(t, float32(12.345), res.Min)
		assert.Equal(t, float32(12.345), res.Average)
		assert.Equal(t, float32(12.345), res.Max)
	})

	t.Run("multiple elements", func(t *testing.T) {
		res := CalcMinAvgMaxRttTime([]float32{10.0, 20.0, 30.0})
		assert.True(t, res.HasResults)
		assert.Equal(t, float32(10.0), res.Min)
		assert.Equal(t, float32(20.0), res.Average)
		assert.Equal(t, float32(30.0), res.Max)
	})
}

// ==================================================
// Formatter Output & Safety Tests
// ==================================================

func TestJSONPrinterOutput(t *testing.T) {
	var buf bytes.Buffer
	encoder := json.NewEncoder(&buf)
	jp := &JSONPrinter{encoder: encoder}

	s := &stats.Statistics{
		Hostname:                "example.com",
		IP:                      netip.MustParseAddr("93.184.216.34"),
		Port:                    443,
		StartTime:               time.Now(),
		OngoingSuccessfulProbes: 1,
		LatestRTT:               15.2,
		RTT:                     []float32{15.2},
	}

	jp.PrintStart(s)
	jp.PrintProbeSuccess(s)
	jp.PrintProbeFailure(s)
	jp.PrintRetryingToResolve("example.com")
	jp.PrintTotalDownTime(s)
	jp.PrintStatistics(s)

	output := buf.String()
	assert.NotEmpty(t, output)

	// Verify it contains valid JSON objects line by line
	lines := bytes.Split(bytes.TrimSpace(buf.Bytes()), []byte("\n"))
	for _, line := range lines {
		var data map[string]any
		err := json.Unmarshal(line, &data)
		assert.NoError(t, err, "JSON line must be valid JSON: %s", string(line))
	}
}

func TestPlainAndColorPrinterMethods(t *testing.T) {
	plain := NewPlainPrinter()
	colorP := NewColorPrinter()

	s := &stats.Statistics{
		Hostname:                "example.com",
		IP:                      netip.MustParseAddr("93.184.216.34"),
		Port:                    443,
		StartTime:               time.Now(),
		OngoingSuccessfulProbes: 1,
		LatestRTT:               12.345,
		RTT:                     []float32{12.345, 15.678, 10.111},
		WithTimestamp:           true,
		WithSourceAddress:       true,
		WithDiags:               true,
		LatestDiagnostics:       "Upgrade: 101 Switching Protocols",
	}

	// Ensure calling methods does not panic
	assert.NotPanics(t, func() {
		plain.PrintStart(s)
		plain.PrintProbeSuccess(s)
		plain.PrintProbeFailure(s)
		plain.PrintRetryingToResolve("example.com")
		plain.PrintTotalDownTime(s)
		plain.PrintStatistics(s)

		colorP.PrintStart(s)
		colorP.PrintProbeSuccess(s)
		colorP.PrintProbeFailure(s)
		colorP.PrintRetryingToResolve("example.com")
		colorP.PrintTotalDownTime(s)
		colorP.PrintStatistics(s)
		colorP.PrintError("test error")
		colorP.Shutdown(s)

		plain.PrintError("test error")
		plain.Shutdown(s)
	})
}

func TestPrinterConfig_Fields(t *testing.T) {
	cfg := PrinterConfig{
		WithTimestamp:     true,
		WithSourceAddress: true,
		WithDiags:         true,
	}
	assert.True(t, cfg.WithTimestamp)
	assert.True(t, cfg.WithSourceAddress)
	assert.True(t, cfg.WithDiags)
}

func TestGenerateDefaultExportPath(t *testing.T) {
	p1 := GenerateDefaultExportPath(false, FormatCSV)
	assert.Contains(t, p1, ".csv")

	p2 := GenerateDefaultExportPath(true, FormatJSON)
	assert.Contains(t, p2, "fleet")
	assert.Contains(t, p2, ".json")
}

// ==================================================
// Concurrency & Race Safety Tests
// ==================================================

func TestPrinters_ConcurrentStatsRace(t *testing.T) {
	s := stats.NewStatistics(stats.Options{
		Hostname: "race.printer.local",
		IP:       netip.MustParseAddr("127.0.0.1"),
		Port:     443,
		Protocol: "HTTPS",
	})
	var buf bytes.Buffer
	jp := &JSONPrinter{encoder: json.NewEncoder(&buf)}
	var mu sync.Mutex

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 60; i++ {
			s.RecordSuccessWithDetails(float32(i%10)+1, time.Now(), nil, "HTTP/2 200", time.Millisecond, time.Millisecond, time.Millisecond, time.Millisecond, 200, time.Time{})
			if i%4 == 0 {
				s.RecordFailureWithDowntime("timeout", time.Now())
			}
			if i%7 == 0 {
				s.UpdateResolvedIP(netip.MustParseAddr("127.0.0.2"), time.Now())
			}
		}
		s.Finalize(time.Now())
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 60; i++ {
			mu.Lock()
			jp.PrintProbeSuccess(s)
			jp.PrintProbeFailure(s)
			jp.PrintStatistics(s)
			mu.Unlock()
		}
	}()
	wg.Wait()
}
