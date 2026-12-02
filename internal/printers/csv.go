// File: internal/printers/csv.go
//
// Objectives:
//   - Stream RFC 4180 CSV and tab-delimited TSV probe records and summary statistics to disk.
//
// Core Components:
//   - CSVPrinter: Thread-safe dual-file writer managing separate probe-event and stats CSV/TSV files.
//   - NewCSVPrinter / NewTSVPrinter: Constructors configuring comma or tab delimiters and 0600 file permissions.
//
// Functionality & Data Flow:
//   - PrintStart writes column headers once; PrintProbeSuccess/Failure append sanitized, flushed rows
//     to ProbeWriter; PrintStatistics writes normalized summary rows to StatsWriter; Done flushes and closes both.
//
// csv.go outputs data in CSV format
package printers

import (
	"encoding/csv"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/edsilegx/netping/pkg/consts"
	"github.com/edsilegx/netping/pkg/stats"
	"github.com/edsilegx/netping/pkg/utils"
)

// ==================================================
// CSV Schema & File Constants
// ==================================================

const (
	colTimestamp     string = "Timestamp"
	colStatus        string = "Status"
	colHostname      string = "Hostname"
	colIP            string = "IP"
	colPort          string = "Port"
	colConnection    string = "Connection"
	colLatency       string = "Latency(ms)"
	colSourceAddress string = "Source Address"
)

const (
	filePermission os.FileMode = 0o600
	fileFlag       int         = os.O_CREATE | os.O_WRONLY | os.O_TRUNC
)

// ==================================================
// CSV Printer & Error Tracking
// ==================================================

// CSVPrinter is responsible for writing probe results and statistics to CSV files.
type CSVPrinter struct {
	mu                 sync.Mutex
	headerWritten      bool
	statsWritten       bool
	statsNoticePrinted bool
	lastErr            error
	ProbeWriter        *csv.Writer
	StatsWriter        *csv.Writer
	ProbeFile          *os.File
	StatsFile          *os.File
}

// Err returns the first storage write, flush, or close error encountered, if any.
func (p *CSVPrinter) Err() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return consts.WithExitCode(consts.ExitStorageError, p.lastErr)
}

// recordErrLocked latches the first non-nil storage error while p.mu is held.
func (p *CSVPrinter) recordErrLocked(err error) {
	if err != nil && p.lastErr == nil {
		p.lastErr = err
	}
}

// ==================================================
// Constructors & Path Helpers
// ==================================================

// NewCSVPrinter initializes a CSVPrinter instance with the given filename and settings.
func NewCSVPrinter(filePath string) (*CSVPrinter, error) {
	probeFilename := filepath.Clean(addExtension(filePath, ".csv", false))

	// #nosec G304 -- creates user-specified CSV export file
	probeFile, err := os.OpenFile(probeFilename, fileFlag, filePermission)
	if err != nil {
		return nil, fmt.Errorf("error creating the probe CSV file %s: %w", probeFilename, err)
	}

	statsFilename := filepath.Clean(addExtension(filePath, ".csv", true))

	// #nosec G304 -- creates user-specified CSV stats file
	statsFile, err := os.OpenFile(statsFilename, fileFlag, filePermission)
	if err != nil {
		_ = probeFile.Close()
		return nil, fmt.Errorf("error creating the stats CSV file %s: %w", statsFilename, err)
	}

	p := &CSVPrinter{
		ProbeWriter: csv.NewWriter(probeFile),
		StatsWriter: csv.NewWriter(statsFile),
		ProbeFile:   probeFile,
		StatsFile:   statsFile,
	}

	return p, nil
}

// NewTSVPrinter initializes a TSV (Tab-Separated Values) printer instance.
func NewTSVPrinter(filePath string) (*CSVPrinter, error) {
	probeFilename := filepath.Clean(addExtension(filePath, ".tsv", false))

	// #nosec G304 -- creates user-specified TSV export file
	probeFile, err := os.OpenFile(probeFilename, fileFlag, filePermission)
	if err != nil {
		return nil, fmt.Errorf("error creating the probe TSV file %s: %w", probeFilename, err)
	}

	statsFilename := filepath.Clean(addExtension(filePath, ".tsv", true))

	// #nosec G304 -- creates user-specified TSV stats file
	statsFile, err := os.OpenFile(statsFilename, fileFlag, filePermission)
	if err != nil {
		_ = probeFile.Close()
		return nil, fmt.Errorf("error creating the stats TSV file %s: %w", statsFilename, err)
	}

	pw := csv.NewWriter(probeFile)
	pw.Comma = '\t'
	sw := csv.NewWriter(statsFile)
	sw.Comma = '\t'

	p := &CSVPrinter{
		ProbeWriter: pw,
		StatsWriter: sw,
		ProbeFile:   probeFile,
		StatsFile:   statsFile,
	}

	return p, nil
}

// addExtension normalizes filename to use ext (or _stats + ext when withStatsExt is true),
// stripping any existing .csv or .tsv suffix first to avoid double extensions.
func addExtension(filename, ext string, withStatsExt bool) string {
	base := filename
	lower := strings.ToLower(base)
	if strings.HasSuffix(lower, ext) {
		base = base[:len(base)-len(ext)]
	} else if strings.HasSuffix(lower, ".csv") || strings.HasSuffix(lower, ".tsv") {
		idx := strings.LastIndex(lower, ".")
		if idx != -1 {
			base = base[:idx]
		}
	}

	if withStatsExt {
		return base + "_stats" + ext
	}

	return base + ext
}

// ==================================================
// Lifecycle & Header Writers
// ==================================================

// Done flushes the buffer of writers and closes the probe and stats file
func (p *CSVPrinter) Done() {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.ProbeWriter != nil {
		p.ProbeWriter.Flush()
		p.recordErrLocked(p.ProbeWriter.Error())
	}

	if p.ProbeFile != nil {
		p.recordErrLocked(p.ProbeFile.Close())
		p.ProbeFile = nil
	}

	if p.StatsWriter != nil {
		p.StatsWriter.Flush()
		p.recordErrLocked(p.StatsWriter.Error())
	}

	if p.StatsFile != nil {
		if p.statsWritten && !p.statsNoticePrinted {
			fmt.Printf("\nStatistics have been saved to: %s\n", p.StatsFile.Name())
			p.statsNoticePrinted = true
		}
		p.recordErrLocked(p.StatsFile.Close())
		p.StatsFile = nil
	}
}

// Shutdown sets the end time, prints statistics, and calls Done().
func (p *CSVPrinter) Shutdown(s *stats.Statistics) {
	s.SetEndTime(time.Now())
	PrintStats(p, s)
	p.Done()
}

// writeProbeHeader writes the column header row for the probe CSV/TSV file and flushes it.
func (p *CSVPrinter) writeProbeHeader(v stats.ViewSnapshot) error {
	headers := []string{}

	if v.WithTimestamp {
		headers = append(headers, colTimestamp)
	}

	headers = append(headers, colStatus, colHostname, colIP, colPort)

	if v.WithSourceAddress {
		headers = append(headers, colSourceAddress)
	}

	headers = append(headers, colConnection, colLatency)

	if err := p.ProbeWriter.Write(headers); err != nil {
		return fmt.Errorf("failed to write headers: %w", err)
	}

	p.ProbeWriter.Flush()

	return p.ProbeWriter.Error()
}

// writeStatsHeader writes the Metric/Value header row for the statistics CSV/TSV file and flushes it.
func (p *CSVPrinter) writeStatsHeader() error {
	headers := []string{
		"Metric",
		"Value",
	}

	if err := p.StatsWriter.Write(headers); err != nil {
		return fmt.Errorf("failed to write statistics headers: %w", err)
	}

	p.StatsWriter.Flush()

	return p.StatsWriter.Error()
}

// ==================================================
// Probe & Statistics Output
// ==================================================

// PrintStart logs the beginning of a netping session.
func (p *CSVPrinter) PrintStart(s *stats.Statistics) {
	v := s.View()
	p.mu.Lock()
	defer p.mu.Unlock()

	if !p.headerWritten {
		_ = p.writeProbeHeader(v)
		_ = p.writeStatsHeader()
		p.headerWritten = true
		fmt.Printf("Probing %s on port %d - saving the results to: %s\n", v.Hostname, v.Port, p.ProbeFile.Name())
	}
}

// PrintProbeSuccess logs a successful probe to the CSV file.
func (p *CSVPrinter) PrintProbeSuccess(s *stats.Statistics) {
	v := s.View()
	p.mu.Lock()
	defer p.mu.Unlock()

	record := []string{}

	if v.WithTimestamp {
		record = append(record, time.Now().Format(time.DateTime))
	}

	record = append(
		record,
		"Reply",
		utils.SanitizeCSVField(v.Hostname),
		utils.SanitizeCSVField(v.IP),
		fmt.Sprint(v.Port),
	)

	if v.WithSourceAddress {
		record = append(record, utils.SanitizeCSVField(v.SourceAddr))
	}

	record = append(record, fmt.Sprint(v.OngoingSuccessfulProbes), fmt.Sprintf("%.3f", v.LatestRTT))

	if err := p.ProbeWriter.Write(record); err != nil {
		p.PrintError("Failed to write success record: %v", err)
	}

	p.ProbeWriter.Flush()
}

// PrintProbeFailure logs a failed probe attempt to the CSV file.
func (p *CSVPrinter) PrintProbeFailure(s *stats.Statistics) {
	v := s.View()
	p.mu.Lock()
	defer p.mu.Unlock()

	record := []string{}

	if v.WithTimestamp {
		record = append(record, time.Now().Format(time.DateTime))
	}

	record = append(
		record,
		"No Reply",
		utils.SanitizeCSVField(v.Hostname),
		utils.SanitizeCSVField(v.IP),
		fmt.Sprint(v.Port),
	)

	if v.WithSourceAddress {
		record = append(record, utils.SanitizeCSVField(v.SourceAddr))
	}

	record = append(record, fmt.Sprint(v.OngoingUnsuccessfulProbes), "0")

	if err := p.ProbeWriter.Write(record); err != nil {
		p.PrintError("Failed to write failure record: %v", err)
	}

	p.ProbeWriter.Flush()
}

// PrintError logs an error message to stderr.
func (p *CSVPrinter) PrintError(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "CSV Error: "+format+"\n", args...)
}

// PrintRetryingToResolve logs an attempt to resolve a hostname.
func (p *CSVPrinter) PrintRetryingToResolve(hostname string) {
	fmt.Printf("Retrying to resolve %s\n", hostname)
}

// PrintStatistics logs netping statistics to a CSV file.
func (p *CSVPrinter) PrintStatistics(s *stats.Statistics) {
	v := s.View()
	p.mu.Lock()
	defer p.mu.Unlock()

	sf := buildSummaryFields(v)
	timestamp := time.Now().Format(time.DateTime)

	statistics := [][]string{
		{"Timestamp", timestamp},
		{"IP Address", v.IP},
	}

	if v.IP != v.Hostname {
		statistics = append(statistics, []string{"Hostname", v.Hostname})
	}

	statistics = append(statistics,
		[]string{"Port", fmt.Sprintf("%d", v.Port)},
		[]string{"Total Duration", sf.totalDurationSec},
		[]string{"Total Uptime", sf.totalUptime},
		[]string{"Total Downtime", sf.totalDowntime},
		[]string{"Total Packets", fmt.Sprintf("%d", sf.totalPackets)},
		[]string{"Total Successful Packets", fmt.Sprintf("%d", v.TotalSuccessfulProbes)},
		[]string{"Total Unsuccessful Packets", fmt.Sprintf("%d", v.TotalUnsuccessfulProbes)},
		[]string{"Total Packet Loss Percentage", fmt.Sprintf("%.2f", sf.packetLoss)},
		[]string{"Longest Uptime", sf.longestUp},
		[]string{"Longest Consecutive Uptime Start", sf.longestUpStart},
		[]string{"Longest Consecutive Uptime End", sf.longestUpEnd},
		[]string{"Longest Downtime", sf.longestDown},
		[]string{"Longest Consecutive Downtime Start", sf.longestDownStart},
		[]string{"Longest Consecutive Downtime End", sf.longestDownEnd},
	)

	if v.RetriedHostnameLookups > 0 {
		statistics = append(statistics, []string{"Hostname Resolve Retries", fmt.Sprintf("%d", v.RetriedHostnameLookups)})
	}

	statistics = append(statistics,
		[]string{"Hostname Changes", sf.hostnameChanges},
		[]string{"Last Successful Probe", sf.lastSuccessfulProbe},
		[]string{"Last Unsuccessful Probe", sf.lastUnsuccessfulProbe},
		[]string{"Latency Min", sf.latencyMin},
		[]string{"Latency Avg", sf.latencyAvg},
		[]string{"Latency Max", sf.latencyMax},
		[]string{"Start Timestamp", sf.startTimestamp},
		[]string{"End Timestamp", sf.endTimestamp},
	)

	for _, record := range statistics {
		safeRecord := make([]string, len(record))
		for i, cell := range record {
			safeRecord[i] = utils.SanitizeCSVField(cell)
		}
		if err := p.StatsWriter.Write(safeRecord); err != nil {
			p.recordErrLocked(err)
			p.PrintError("Failed to write statistics record: %v", err)
			return
		}
	}

	p.statsWritten = true
}

// PrintTotalDownTime is a no-op implementation to satisfy the Printer interface.
func (p *CSVPrinter) PrintTotalDownTime(_ *stats.Statistics) {}
