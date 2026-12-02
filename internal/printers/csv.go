// csv.go outputs data in CSV format
package printers

import (
	"encoding/csv"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/edsilegx/netping/pkg/consts"
	"github.com/edsilegx/netping/pkg/stats"
	"github.com/edsilegx/netping/pkg/utils"
)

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

// CSVPrinter is responsible for writing probe results and statistics to CSV files.
type CSVPrinter struct {
	mu            sync.Mutex
	headerWritten bool
	lastErr       error
	ProbeWriter   *csv.Writer
	StatsWriter   *csv.Writer
	ProbeFile     *os.File
	StatsFile     *os.File
}

// Err returns the first storage write, flush, or close error encountered, if any.
func (p *CSVPrinter) Err() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return consts.WithExitCode(consts.ExitStorageError, p.lastErr)
}

func (p *CSVPrinter) recordErrLocked(err error) {
	if err != nil && p.lastErr == nil {
		p.lastErr = err
	}
}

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

// PrintStart logs the beginning of a TCPing session.
func (p *CSVPrinter) PrintStart(s *stats.Statistics) {
	v := s.View()
	p.mu.Lock()
	defer p.mu.Unlock()

	if !p.headerWritten {
		_ = p.writeProbeHeader(v)
		_ = p.writeStatsHeader()
		p.headerWritten = true
		fmt.Printf("TCPinging %s on port %d - saving the results to: %s\n", v.Hostname, v.Port, p.ProbeFile.Name())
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

// PrintStatistics logs TCPing statistics to a CSV file.
func (p *CSVPrinter) PrintStatistics(s *stats.Statistics) {
	v := s.View()
	p.mu.Lock()
	defer p.mu.Unlock()

	timestamp := time.Now().Format(time.DateTime)

	statistics := [][]string{
		{"Timestamp", timestamp},
		{"IP Address", v.IP},
	}

	if v.IP != v.Hostname {
		statistics = append(statistics, []string{"Hostname", v.Hostname})
	}

	statistics = append(statistics, []string{"Port", fmt.Sprintf("%d", v.Port)})

	totalDuration := v.TotalDowntime + v.TotalUptime
	statistics = append(statistics, []string{
		"Total Duration",
		fmt.Sprintf("%.0f", totalDuration.Seconds()),
	},
	)

	statistics = append(statistics, []string{
		"Total Uptime",
		utils.DurationToString(v.TotalUptime),
	},
	)
	statistics = append(statistics, []string{
		"Total Downtime",
		utils.DurationToString(v.TotalDowntime),
	},
	)

	totalPackets := v.TotalSuccessfulProbes + v.TotalUnsuccessfulProbes
	packetLoss := (float32(v.TotalUnsuccessfulProbes) / float32(totalPackets)) * 100

	if math.IsNaN(float64(packetLoss)) {
		packetLoss = 0
	}

	statistics = append(statistics, []string{"Total Packets", fmt.Sprintf("%d", totalPackets)})
	statistics = append(statistics, []string{"Total Successful Packets", fmt.Sprintf("%d", v.TotalSuccessfulProbes)})
	statistics = append(statistics, []string{"Total Unsuccessful Packets", fmt.Sprintf("%d", v.TotalUnsuccessfulProbes)})
	statistics = append(statistics, []string{"Total Packet Loss Percentage", fmt.Sprintf("%.2f", packetLoss)})

	if v.LongestUp.Duration != 0 {
		longestUptime := fmt.Sprintf("%.0f", v.LongestUp.Duration.Seconds())
		longestConsecutiveUptimeStart := v.LongestUp.Start.Format(time.DateTime)
		longestConsecutiveUptimeEnd := v.LongestUp.End.Format(time.DateTime)

		statistics = append(statistics, []string{"Longest Uptime", longestUptime})
		statistics = append(statistics, []string{"Longest Consecutive Uptime Start", longestConsecutiveUptimeStart})
		statistics = append(statistics, []string{"Longest Consecutive Uptime End", longestConsecutiveUptimeEnd})
	} else {
		statistics = append(statistics, []string{"Longest Uptime", "Never"})
		statistics = append(statistics, []string{"Longest Consecutive Uptime Start", "Never"})
		statistics = append(statistics, []string{"Longest Consecutive Uptime End", "Never"})
	}

	if v.LongestDown.Duration != 0 {
		longestDowntime := fmt.Sprintf("%.0f", v.LongestDown.Duration.Seconds())
		longestConsecutiveDowntimeStart := v.LongestDown.Start.Format(time.DateTime)
		longestConsecutiveDowntimeEnd := v.LongestDown.End.Format(time.DateTime)

		statistics = append(statistics, []string{"Longest Downtime", longestDowntime})
		statistics = append(statistics, []string{"Longest Consecutive Downtime Start", longestConsecutiveDowntimeStart})
		statistics = append(statistics, []string{"Longest Consecutive Downtime End", longestConsecutiveDowntimeEnd})
	} else {
		statistics = append(statistics, []string{"Longest Downtime", "Never"})
		statistics = append(statistics, []string{"Longest Consecutive Downtime Start", "Never"})
		statistics = append(statistics, []string{"Longest Consecutive Downtime End", "Never"})
	}

	if v.RetriedHostnameLookups > 0 {
		statistics = append(statistics, []string{"Hostname Resolve Retries", fmt.Sprintf("%d", v.RetriedHostnameLookups)})
	}

	if len(v.HostnameChanges) > 1 {
		var changes []string
		for i := 0; i < len(v.HostnameChanges)-1; i++ {
			if v.HostnameChanges[i].Addr.String() == "" {
				continue
			}

			changes = append(changes, fmt.Sprintf("from %s to %s at %v",
				v.HostnameChanges[i].Addr.String(),
				v.HostnameChanges[i+1].Addr.String(),
				v.HostnameChanges[i+1].When.Format(time.DateTime),
			))
		}
		statistics = append(statistics, []string{"Hostname Changes", strings.Join(changes, " | ")})
	} else {
		statistics = append(statistics, []string{"Hostname Changes", "Never changed"})
	}

	if v.LastSuccessfulProbe.IsZero() {
		statistics = append(statistics, []string{"Last Successful Probe", "Never succeeded"})
	} else {
		statistics = append(statistics, []string{"Last Successful Probe", v.LastSuccessfulProbe.Format(time.DateTime)})
	}

	if v.LastUnsuccessfulProbe.IsZero() {
		statistics = append(statistics, []string{"Last Unsuccessful Probe", "Never failed"})
	} else {
		statistics = append(statistics, []string{"Last Unsuccessful Probe", v.LastUnsuccessfulProbe.Format(time.DateTime)})
	}

	if v.RTTResults.HasResults {
		statistics = append(statistics, []string{"Latency Min", fmt.Sprintf("%.3f", v.RTTResults.Min)})
		statistics = append(statistics, []string{"Latency Avg", fmt.Sprintf("%.3f", v.RTTResults.Average)})
		statistics = append(statistics, []string{"Latency Max", fmt.Sprintf("%.3f", v.RTTResults.Max)})
	} else {
		statistics = append(statistics, []string{"Latency Min", "N/A"})
		statistics = append(statistics, []string{"Latency Avg", "N/A"})
		statistics = append(statistics, []string{"Latency Max", "N/A"})
	}

	statistics = append(statistics, []string{"Start Timestamp", v.StartTime.Format(time.DateTime)})

	if !v.EndTime.IsZero() {
		statistics = append(statistics, []string{"End Timestamp", v.EndTime.Format(time.DateTime)})
	} else {
		statistics = append(statistics, []string{"End Timestamp", "In progress"})
	}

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

	fmt.Printf("\nStatistics have been saved to: %s\n", p.StatsFile.Name())
}

// PrintTotalDownTime is a no-op implementation to satisfy the Printer interface.
func (p *CSVPrinter) PrintTotalDownTime(_ *stats.Statistics) {}
