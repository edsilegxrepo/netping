// File: internal/printers/export.go
//
// Objectives:
//   - Export single-target and multi-target fleet probe runs atomically to JSON, Pretty JSON,
//     CSV, TSV, SQLite3, or plain-text report formats.
//
// Core Components:
//   - sanitizeExportField / safeCSVCell / safeCSVRow: Strip ANSI/box-drawing glyphs and neutralize CSV formulas.
//   - ExportFormat / SingleTargetExportData / FleetExportData: Format enum and structured export schemas.
//   - SaveFileAsync / writeSQLiteAtomically: Temp-file + fsync + chmod(0600) + rename atomic persistence.
//   - ExportSingleTarget / ExportMultiTarget (+ ToWriter variants): End-to-end report serializers.
//
// Functionality & Data Flow:
//   - Reads stats.Statistics snapshots and []SingleProbeExportRecord history, strips terminal escape
//     sequences, and either streams to an io.Writer or writes atomically to disk.

package printers

import (
	"bufio"
	"bytes"
	"database/sql"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/charmbracelet/x/ansi"
	"github.com/edsilegx/netping/pkg/stats"
	"github.com/edsilegx/netping/pkg/utils"
	_ "modernc.org/sqlite"
)

// ==================================================
// Field Sanitization
// ==================================================

var (
	ansiRegex      = regexp.MustCompile(`[\x1b\x9b][[()#;?]*(?:[0-9]{1,4}(?:;[0-9]{0,4})*)?[0-9A-ORZcf-nqry=><~]`)
	escapeReplacer = strings.NewReplacer(
		"│", " | ",
		"─", "-",
		"┌", "+",
		"┐", "+",
		"└", "+",
		"┘", "+",
		"├", "+",
		"┤", "+",
		"┬", "+",
		"┴", "+",
		"┼", "+",
		"●", "*",
		"×", "x",
		"▶", ">",
		"…", "...",
		"\t", " ",
		"\r", " ",
		"\n", " ",
	)
)

// sanitizeExportField strips ANSI escape sequences, normalizes box-drawing/status glyphs to ASCII,
// and trims surrounding whitespace before writing fields to structured exports.
func sanitizeExportField(str string) string {
	if str == "" {
		return ""
	}
	// Fast-path bypass for clean strings (avoids regex and replacer allocations)
	if !strings.ContainsAny(str, "\x1b\u009b│─┌┐└┘├┤┬┴┼●×▶…\t\r\n") {
		return str
	}
	cleaned := ansi.Strip(str)
	cleaned = ansiRegex.ReplaceAllString(cleaned, "")
	cleaned = escapeReplacer.Replace(cleaned)
	return strings.TrimSpace(cleaned)
}

// ==================================================
// Export Formats & Data Models
// ==================================================

// ExportFormat identifies the serialization format produced by single-target and fleet exporters.
type ExportFormat int

const (
	FormatJSON ExportFormat = iota
	FormatPrettyJSON
	FormatCSV
	FormatTSV
	FormatSQLite3
	FormatPlainText
)

// FormatNames maps each ExportFormat index to its human-readable UI label.
var FormatNames = []string{
	"JSON (.json)",
	"Pretty JSON (.json)",
	"CSV (.csv)",
	"TSV (.tsv)",
	"SQLite3 Database (.db)",
	"Plain Text Report (.txt)",
}

// FormatExtensions maps each ExportFormat index to its default file extension.
var FormatExtensions = []string{
	".json",
	".json",
	".csv",
	".tsv",
	".db",
	".txt",
}

// SingleProbeExportRecord captures an individual probe event as a clean, structured object.
type SingleProbeExportRecord struct {
	Timestamp   time.Time `json:"timestamp"`
	Seq         uint      `json:"seq"`
	Target      string    `json:"target"`
	Port        uint16    `json:"port,omitempty"`
	Protocol    string    `json:"protocol"`
	IP          string    `json:"ip"`
	IsSuccess   bool      `json:"isSuccess"`
	RTTMs       float64   `json:"rttMs"`
	DNSTimeMs   float64   `json:"dnsTimeMs"`
	TCPTimeMs   float64   `json:"tcpTimeMs"`
	TLSTimeMs   float64   `json:"tlsTimeMs"`
	TTFBMs      float64   `json:"ttfbMs"`
	HTTPStatus  int       `json:"httpStatus,omitempty"`
	Diagnostics string    `json:"diagnostics,omitempty"`
	Error       string    `json:"error,omitempty"`
}

// SingleTargetExportData captures the complete state of a single-target probe run.
type SingleTargetExportData struct {
	ExportTimestamp time.Time                 `json:"exportTimestamp"`
	Target          string                    `json:"target"`
	Port            uint16                    `json:"port"`
	Protocol        string                    `json:"protocol"`
	IP              string                    `json:"ip"`
	Duration        string                    `json:"duration"`
	TotalProbes     uint                      `json:"totalProbes"`
	Successful      uint                      `json:"successfulProbes"`
	Failed          uint                      `json:"failedProbes"`
	LossPercent     float64                   `json:"lossPercent"`
	MinRTTMs        float32                   `json:"minRttMs"`
	AvgRTTMs        float32                   `json:"avgRttMs"`
	MaxRTTMs        float32                   `json:"maxRttMs"`
	Probes          []SingleProbeExportRecord `json:"probes"`
}

// FleetTargetExportSummary captures summary metrics for one fleet target.
type FleetTargetExportSummary struct {
	Target      string  `json:"target"`
	Protocol    string  `json:"protocol"`
	IP          string  `json:"ip"`
	Sent        uint    `json:"sent"`
	Recv        uint    `json:"recv"`
	LossPercent float64 `json:"lossPercent"`
	LastRTTMs   float64 `json:"lastRttMs"`
	AvgRTTMs    float32 `json:"avgRttMs"`
	MaxRTTMs    float32 `json:"maxRttMs"`
}

// FleetExportData captures the complete state of a multi-target probe run with decomposed probe objects.
type FleetExportData struct {
	ExportTimestamp time.Time                  `json:"exportTimestamp"`
	Duration        string                     `json:"duration"`
	TargetCount     int                        `json:"targetCount"`
	Targets         []FleetTargetExportSummary `json:"targets"`
	Probes          []SingleProbeExportRecord  `json:"probes"`
}

// ==================================================
// Export Path & CSV Cell Helpers
// ==================================================

// GenerateDefaultExportPath produces a timestamped file path for a selected format.
func GenerateDefaultExportPath(isFleet bool, format ExportFormat) string {
	ts := time.Now().Format("20060102_150405")
	ext := FormatExtensions[format]
	prefix := "netping_single_"
	if isFleet {
		prefix = "netping_fleet_"
	}
	return fmt.Sprintf("./%s%s%s", prefix, ts, ext)
}

// safeCSVCell strips ANSI/box-drawing characters and escapes spreadsheet formula prefixes.
func safeCSVCell(s string) string {
	return utils.SanitizeCSVField(sanitizeExportField(s))
}

// safeCSVRow returns a copy of row with every cell protected against CSV formula injection.
func safeCSVRow(row []string) []string {
	out := make([]string, len(row))
	for i, cell := range row {
		out[i] = utils.SanitizeCSVField(cell)
	}
	return out
}

// ==================================================
// Atomic File & SQLite Persistence
// ==================================================

// SaveFileAsync atomically persists data to disk using temp-file sync and rename (preventing truncation or POSIX zombie processes).
func SaveFileAsync(filePath string, data []byte) error {
	cleanPath := filepath.Clean(filePath)
	dir := filepath.Dir(cleanPath)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return fmt.Errorf("creating export directory %s: %w", dir, err)
		}
	} else {
		dir = "."
	}

	tmp, err := os.CreateTemp(dir, ".netping_export_*.tmp")
	if err != nil {
		return fmt.Errorf("creating temp export file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("writing export data: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("syncing export file: %w", err)
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("setting export permissions: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("closing temp export file: %w", err)
	}
	if err := os.Rename(tmpName, cleanPath); err != nil {
		return fmt.Errorf("finalizing export file %s: %w", cleanPath, err)
	}
	cleanup = false
	return nil
}

// writeSQLiteAtomically creates a temporary SQLite database in the target directory, invokes
// populate to create tables and insert rows, sets 0600 permissions, and renames it into place.
func writeSQLiteAtomically(filePath string, populate func(db *sql.DB) error) error {
	cleanPath := filepath.Clean(filePath)
	dir := filepath.Dir(cleanPath)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return fmt.Errorf("creating sqlite directory %s: %w", dir, err)
		}
	} else {
		dir = "."
	}

	tmp, err := os.CreateTemp(dir, ".netping_sqlite_*.db")
	if err != nil {
		return fmt.Errorf("creating temp sqlite database: %w", err)
	}
	tmpName := tmp.Name()
	_ = tmp.Close()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	db, err := sql.Open("sqlite", tmpName)
	if err != nil {
		return err
	}
	if err := populate(db); err != nil {
		_ = db.Close()
		return err
	}
	if err := db.Close(); err != nil {
		return fmt.Errorf("closing sqlite export: %w", err)
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		return fmt.Errorf("setting sqlite file permissions: %w", err)
	}
	if err := os.Rename(tmpName, cleanPath); err != nil {
		return fmt.Errorf("finalizing sqlite database %s: %w", cleanPath, err)
	}
	cleanup = false
	return nil
}

// ==================================================
// Single-Target Export
// ==================================================

// ExportSingleTarget exports single-target probe metrics and history to file, sanitizing all ANSI and box-drawing characters.
func ExportSingleTarget(target string, port uint16, protocol string, st *stats.Statistics, history []SingleProbeExportRecord, format ExportFormat, filePath string) error {
	if format == FormatSQLite3 {
		return exportSingleTargetSQLite(target, port, protocol, st, history, filePath)
	}

	var buf bytes.Buffer
	if err := ExportSingleTargetToWriter(&buf, target, port, protocol, st, history, format); err != nil {
		return err
	}
	return SaveFileAsync(filePath, buf.Bytes())
}

// exportSingleTargetSQLite builds a SQLite database containing summary and probes tables for one target.
func exportSingleTargetSQLite(target string, port uint16, protocol string, st *stats.Statistics, history []SingleProbeExportRecord, filePath string) error {
	cleanTarget := sanitizeExportField(target)
	cleanProtocol := sanitizeExportField(protocol)

	var total, succ, fail uint
	var loss float64
	var rttRes stats.RTTResult
	var duration, ipStr string

	if st != nil {
		snap := st.Snapshot()
		total = snap.TotalSent
		succ = snap.TotalSuccess
		fail = snap.TotalFailed
		loss = snap.PacketLoss
		rttRes = stats.RTTResult{
			Min:     snap.MinRTT,
			Average: snap.AvgRTT,
			Max:     snap.MaxRTT,
			Jitter:  snap.Jitter,
		}
		duration = snap.UptimeDuration
		ipStr = sanitizeExportField(snap.IP)
	}

	return writeSQLiteAtomically(filePath, func(db *sql.DB) error {
		if _, err := db.Exec("PRAGMA synchronous = NORMAL;"); err != nil {
			return err
		}

		createTable := `
		CREATE TABLE summary (
			target TEXT,
			port INTEGER,
			protocol TEXT,
			ip TEXT,
			total_probes INTEGER,
			successful_probes INTEGER,
			failed_probes INTEGER,
			loss_percent REAL,
			min_rtt_ms REAL,
			avg_rtt_ms REAL,
			max_rtt_ms REAL,
			duration TEXT,
			exported_at TEXT
		);
		CREATE TABLE probes (
			timestamp TEXT,
			seq INTEGER,
			target TEXT,
			port INTEGER,
			protocol TEXT,
			ip TEXT,
			is_success INTEGER,
			rtt_ms REAL,
			dns_ms REAL,
			tcp_ms REAL,
			tls_ms REAL,
			ttfb_ms REAL,
			http_status INTEGER,
			diagnostics TEXT,
			error TEXT
		);`
		if _, err := db.Exec(createTable); err != nil {
			return err
		}

		if _, err := db.Exec(`INSERT INTO summary VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			cleanTarget, port, cleanProtocol, ipStr, total, succ, fail, loss, rttRes.Min, rttRes.Average, rttRes.Max, duration, time.Now().Format(time.RFC3339)); err != nil {
			return err
		}

		tx, err := db.Begin()
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback() }()
		stmt, err := tx.Prepare(`INSERT INTO probes VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
		if err != nil {
			return err
		}
		defer func() { _ = stmt.Close() }()

		for _, p := range history {
			isSucc := 0
			if p.IsSuccess {
				isSucc = 1
			}
			if _, err := stmt.Exec(p.Timestamp.Format(time.RFC3339), p.Seq, cleanTarget, port, cleanProtocol, p.IP, isSucc, p.RTTMs, p.DNSTimeMs, p.TCPTimeMs, p.TLSTimeMs, p.TTFBMs, p.HTTPStatus, sanitizeExportField(p.Diagnostics), sanitizeExportField(p.Error)); err != nil {
				return err
			}
		}
		return tx.Commit()
	})
}

// ExportSingleTargetToWriter streams single-target probe metrics and history directly to an io.Writer.
func ExportSingleTargetToWriter(w io.Writer, target string, port uint16, protocol string, st *stats.Statistics, history []SingleProbeExportRecord, format ExportFormat) error {
	cleanTarget := sanitizeExportField(target)
	cleanProtocol := sanitizeExportField(protocol)

	var total, succ, fail uint
	var loss float64
	var rttRes stats.RTTResult
	var duration, ipStr string

	if st != nil {
		snap := st.Snapshot()
		total = snap.TotalSent
		succ = snap.TotalSuccess
		fail = snap.TotalFailed
		loss = snap.PacketLoss
		rttRes = stats.RTTResult{
			Min:     snap.MinRTT,
			Average: snap.AvgRTT,
			Max:     snap.MaxRTT,
			Jitter:  snap.Jitter,
		}
		duration = snap.UptimeDuration
		ipStr = sanitizeExportField(snap.IP)
	}

	data := SingleTargetExportData{
		ExportTimestamp: time.Now(),
		Target:          cleanTarget,
		Port:            port,
		Protocol:        cleanProtocol,
		IP:              ipStr,
		Duration:        duration,
		TotalProbes:     total,
		Successful:      succ,
		Failed:          fail,
		LossPercent:     loss,
		MinRTTMs:        rttRes.Min,
		AvgRTTMs:        rttRes.Average,
		MaxRTTMs:        rttRes.Max,
		Probes:          history,
	}

	switch format {
	case FormatJSON:
		return json.NewEncoder(w).Encode(data)

	case FormatPrettyJSON:
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(data)

	case FormatCSV, FormatTSV:
		delimiter := ','
		if format == FormatTSV {
			delimiter = '\t'
		}
		cw := csv.NewWriter(w)
		cw.Comma = delimiter
		defer cw.Flush()

		_ = cw.Write([]string{"Timestamp", "Seq", "Target", "Port", "Protocol", "IP", "Status", "RTT_ms", "DNS_ms", "TCP_ms", "TLS_ms", "TTFB_ms", "HTTP_Status", "Diagnostics", "Error"})
		for _, p := range history {
			status := "SUCCESS"
			if !p.IsSuccess {
				status = "FAILED"
			}
			if err := cw.Write(safeCSVRow([]string{
				p.Timestamp.Format(time.RFC3339),
				fmt.Sprintf("%d", p.Seq),
				cleanTarget,
				fmt.Sprintf("%d", port),
				cleanProtocol,
				p.IP,
				status,
				fmt.Sprintf("%.2f", p.RTTMs),
				fmt.Sprintf("%.2f", p.DNSTimeMs),
				fmt.Sprintf("%.2f", p.TCPTimeMs),
				fmt.Sprintf("%.2f", p.TLSTimeMs),
				fmt.Sprintf("%.2f", p.TTFBMs),
				fmt.Sprintf("%d", p.HTTPStatus),
				safeCSVCell(p.Diagnostics),
				safeCSVCell(p.Error),
			})); err != nil {
				return err
			}
		}
		cw.Flush()
		return cw.Error()

	case FormatPlainText:
		bw := bufio.NewWriter(w)
		defer func() { _ = bw.Flush() }()
		_, _ = bw.WriteString("================================================================================\n")
		_, _ = bw.WriteString("                           NETPING PROBE REPORT                                 \n")
		_, _ = bw.WriteString("================================================================================\n\n")
		_, _ = fmt.Fprintf(bw, "Target:         %s:%d\n", cleanTarget, port)
		_, _ = fmt.Fprintf(bw, "Protocol:       %s\n", cleanProtocol)
		_, _ = fmt.Fprintf(bw, "IP:             %s\n", ipStr)
		_, _ = fmt.Fprintf(bw, "Exported At:    %s\n", time.Now().Format(time.RFC1123))
		_, _ = fmt.Fprintf(bw, "Total Duration: %s\n\n", duration)

		_, _ = bw.WriteString("SUMMARY STATISTICS:\n")
		_, _ = fmt.Fprintf(bw, "  Probes Sent:     %d\n", total)
		_, _ = fmt.Fprintf(bw, "  Probes Recv:     %d\n", succ)
		_, _ = fmt.Fprintf(bw, "  Probes Failed:   %d\n", fail)
		_, _ = fmt.Fprintf(bw, "  Packet Loss:     %.1f%%\n", loss)
		_, _ = fmt.Fprintf(bw, "  Min Latency:     %.2f ms\n", rttRes.Min)
		_, _ = fmt.Fprintf(bw, "  Avg Latency:     %.2f ms\n", rttRes.Average)
		_, _ = fmt.Fprintf(bw, "  Max Latency:     %.2f ms\n\n", rttRes.Max)

		_, _ = bw.WriteString("PROBE EVENT HISTORY:\n")
		_, _ = fmt.Fprintf(bw, "%-20s %-6s %-10s %-10s %-10s %-16s %s\n", "TIMESTAMP", "SEQ", "STATUS", "RTT(ms)", "TTFB(ms)", "IP", "DETAILS")
		_, _ = bw.WriteString(strings.Repeat("-", 95) + "\n")
		for _, p := range history {
			status := "SUCCESS"
			if !p.IsSuccess {
				status = "FAILED"
			}
			details := p.Diagnostics
			if p.Error != "" {
				details = "Error: " + p.Error
			}
			_, _ = fmt.Fprintf(bw, "%-20s %-6d %-10s %-10.2f %-10.2f %-16s %s\n",
				p.Timestamp.Format("2006-01-02 15:04:05"),
				p.Seq,
				status,
				p.RTTMs,
				p.TTFBMs,
				p.IP,
				details,
			)
		}
		return bw.Flush()
	}
	return nil
}

// ==================================================
// Multi-Target Fleet Export
// ==================================================

// ExportMultiTarget exports multi-target fleet metrics and structured probe events to file, sanitizing all ANSI and box-drawing characters.
func ExportMultiTarget(targets []FleetTarget, startTime time.Time, history []SingleProbeExportRecord, format ExportFormat, filePath string) error {
	if format == FormatSQLite3 {
		return exportMultiTargetSQLite(targets, startTime, history, filePath)
	}

	var buf bytes.Buffer
	if err := ExportMultiTargetToWriter(&buf, targets, startTime, history, format); err != nil {
		return err
	}
	return SaveFileAsync(filePath, buf.Bytes())
}

// exportMultiTargetSQLite builds a SQLite database containing fleet_summary and probes tables.
func exportMultiTargetSQLite(targets []FleetTarget, startTime time.Time, history []SingleProbeExportRecord, filePath string) error {
	var summaries []FleetTargetExportSummary
	for _, t := range targets {
		var total, succ uint
		var loss float64
		var latest float32
		var rttRes stats.RTTResult
		var ipStr string

		if t.Stats != nil {
			snap := t.Stats.Snapshot()
			total = snap.TotalSent
			succ = snap.TotalSuccess
			loss = snap.PacketLoss
			latest = snap.LatestRTT
			rttRes = stats.RTTResult{
				Min:     snap.MinRTT,
				Average: snap.AvgRTT,
				Max:     snap.MaxRTT,
				Jitter:  snap.Jitter,
			}
			ipStr = sanitizeExportField(snap.IP)
		}

		protoDisplay := strings.ToUpper(t.Protocol)
		if protoDisplay == "" {
			protoDisplay = "TCP"
		}

		summaries = append(summaries, FleetTargetExportSummary{
			Target:      sanitizeExportField(t.Target),
			Protocol:    sanitizeExportField(protoDisplay),
			IP:          ipStr,
			Sent:        total,
			Recv:        succ,
			LossPercent: loss,
			LastRTTMs:   float64(latest),
			AvgRTTMs:    rttRes.Average,
			MaxRTTMs:    rttRes.Max,
		})
	}

	return writeSQLiteAtomically(filePath, func(db *sql.DB) error {
		createTable := `
	CREATE TABLE fleet_summary (
		target TEXT,
		protocol TEXT,
		ip TEXT,
		sent INTEGER,
		recv INTEGER,
		loss_percent REAL,
		last_rtt_ms REAL,
		avg_rtt_ms REAL,
		max_rtt_ms REAL,
		duration TEXT,
		exported_at TEXT
	);
	CREATE TABLE probes (
		timestamp TEXT,
		seq INTEGER,
		target TEXT,
		protocol TEXT,
		ip TEXT,
		is_success INTEGER,
		rtt_ms REAL,
		dns_ms REAL,
		tcp_ms REAL,
		tls_ms REAL,
		ttfb_ms REAL,
		http_status INTEGER,
		diagnostics TEXT,
		error TEXT
	);`
		if _, err := db.Exec(createTable); err != nil {
			return err
		}

		tx, err := db.Begin()
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback() }()
		stmt, err := tx.Prepare(`INSERT INTO fleet_summary VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
		if err != nil {
			return err
		}
		defer func() { _ = stmt.Close() }()

		elapsed := time.Since(startTime).Round(time.Second).String()
		for _, s := range summaries {
			if _, err := stmt.Exec(s.Target, s.Protocol, s.IP, s.Sent, s.Recv, s.LossPercent, s.LastRTTMs, s.AvgRTTMs, s.MaxRTTMs, elapsed, time.Now().Format(time.RFC3339)); err != nil {
				return err
			}
		}

		probeStmt, err := tx.Prepare(`INSERT INTO probes VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
		if err != nil {
			return err
		}
		defer func() { _ = probeStmt.Close() }()
		for _, p := range history {
			isSucc := 0
			if p.IsSuccess {
				isSucc = 1
			}
			if _, err := probeStmt.Exec(p.Timestamp.Format(time.RFC3339), p.Seq, sanitizeExportField(p.Target), sanitizeExportField(p.Protocol), sanitizeExportField(p.IP), isSucc, p.RTTMs, p.DNSTimeMs, p.TCPTimeMs, p.TLSTimeMs, p.TTFBMs, p.HTTPStatus, sanitizeExportField(p.Diagnostics), sanitizeExportField(p.Error)); err != nil {
				return err
			}
		}
		return tx.Commit()
	})
}

// ExportMultiTargetToWriter streams multi-target fleet metrics and structured probe events directly to an io.Writer.
func ExportMultiTargetToWriter(w io.Writer, targets []FleetTarget, startTime time.Time, history []SingleProbeExportRecord, format ExportFormat) error {
	var summaries []FleetTargetExportSummary
	for _, t := range targets {
		var total, succ uint
		var loss float64
		var latest float32
		var rttRes stats.RTTResult
		var ipStr string

		if t.Stats != nil {
			snap := t.Stats.Snapshot()
			total = snap.TotalSent
			succ = snap.TotalSuccess
			loss = snap.PacketLoss
			latest = snap.LatestRTT
			rttRes = stats.RTTResult{
				Min:     snap.MinRTT,
				Average: snap.AvgRTT,
				Max:     snap.MaxRTT,
				Jitter:  snap.Jitter,
			}
			ipStr = sanitizeExportField(snap.IP)
		}

		protoDisplay := strings.ToUpper(t.Protocol)
		if protoDisplay == "" {
			protoDisplay = "TCP"
		}

		summaries = append(summaries, FleetTargetExportSummary{
			Target:      sanitizeExportField(t.Target),
			Protocol:    sanitizeExportField(protoDisplay),
			IP:          ipStr,
			Sent:        total,
			Recv:        succ,
			LossPercent: loss,
			LastRTTMs:   float64(latest),
			AvgRTTMs:    rttRes.Average,
			MaxRTTMs:    rttRes.Max,
		})
	}

	elapsed := time.Since(startTime).Round(time.Second).String()
	data := FleetExportData{
		ExportTimestamp: time.Now(),
		Duration:        elapsed,
		TargetCount:     len(targets),
		Targets:         summaries,
		Probes:          history,
	}

	switch format {
	case FormatJSON:
		return json.NewEncoder(w).Encode(data)

	case FormatPrettyJSON:
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(data)

	case FormatCSV, FormatTSV:
		delimiter := ','
		if format == FormatTSV {
			delimiter = '\t'
		}
		cw := csv.NewWriter(w)
		cw.Comma = delimiter
		defer cw.Flush()

		if err := cw.Write([]string{"# FLEET TARGET SUMMARY"}); err != nil {
			return err
		}
		if err := cw.Write([]string{"Target", "Protocol", "IP", "Sent", "Recv", "LossPercent", "LastRTTMs", "AvgRTTMs", "MaxRTTMs"}); err != nil {
			return err
		}
		for _, s := range summaries {
			if err := cw.Write(safeCSVRow([]string{
				safeCSVCell(s.Target),
				safeCSVCell(s.Protocol),
				safeCSVCell(s.IP),
				fmt.Sprintf("%d", s.Sent),
				fmt.Sprintf("%d", s.Recv),
				fmt.Sprintf("%.1f", s.LossPercent),
				fmt.Sprintf("%.2f", s.LastRTTMs),
				fmt.Sprintf("%.2f", s.AvgRTTMs),
				fmt.Sprintf("%.2f", s.MaxRTTMs),
			})); err != nil {
				return err
			}
		}

		if len(history) > 0 {
			if err := cw.Write([]string{}); err != nil {
				return err
			}
			if err := cw.Write([]string{"# PROBE EVENTS"}); err != nil {
				return err
			}
			if err := cw.Write([]string{"Timestamp", "Seq", "Target", "Protocol", "IP", "Status", "RTT_ms", "DNS_ms", "TCP_ms", "TLS_ms", "TTFB_ms", "HTTP_Status", "Diagnostics", "Error"}); err != nil {
				return err
			}
			for _, p := range history {
				status := "SUCCESS"
				if !p.IsSuccess {
					status = "FAILED"
				}
				if err := cw.Write(safeCSVRow([]string{
					p.Timestamp.Format(time.RFC3339),
					fmt.Sprintf("%d", p.Seq),
					safeCSVCell(p.Target),
					safeCSVCell(p.Protocol),
					safeCSVCell(p.IP),
					status,
					fmt.Sprintf("%.2f", p.RTTMs),
					fmt.Sprintf("%.2f", p.DNSTimeMs),
					fmt.Sprintf("%.2f", p.TCPTimeMs),
					fmt.Sprintf("%.2f", p.TLSTimeMs),
					fmt.Sprintf("%.2f", p.TTFBMs),
					fmt.Sprintf("%d", p.HTTPStatus),
					safeCSVCell(p.Diagnostics),
					safeCSVCell(p.Error),
				})); err != nil {
					return err
				}
			}
		}
		cw.Flush()
		return cw.Error()

	case FormatPlainText:
		bw := bufio.NewWriter(w)
		defer func() { _ = bw.Flush() }()
		_, _ = bw.WriteString("================================================================================\n")
		_, _ = bw.WriteString("                        NETPING FLEET PROBE REPORT                              \n")
		_, _ = bw.WriteString("================================================================================\n\n")
		_, _ = fmt.Fprintf(bw, "Exported At:    %s\n", time.Now().Format(time.RFC1123))
		_, _ = fmt.Fprintf(bw, "Total Duration: %s\n", elapsed)
		_, _ = fmt.Fprintf(bw, "Total Targets:  %d\n\n", len(targets))

		_, _ = bw.WriteString("FLEET TARGET SUMMARY:\n")
		_, _ = fmt.Fprintf(bw, "%-28s %-10s %-16s %-6s %-6s %-8s %-10s %-10s %-10s\n",
			"TARGET", "PROTOCOL", "IP", "SENT", "RECV", "LOSS%", "LAST(ms)", "AVG(ms)", "MAX(ms)")
		_, _ = bw.WriteString(strings.Repeat("-", 110) + "\n")
		for _, s := range summaries {
			_, _ = fmt.Fprintf(bw, "%-28s %-10s %-16s %-6d %-6d %-8s %-10.2f %-10.2f %-10.2f\n",
				s.Target, s.Protocol, s.IP, s.Sent, s.Recv, fmt.Sprintf("%.1f%%", s.LossPercent), s.LastRTTMs, s.AvgRTTMs, s.MaxRTTMs)
		}

		if len(history) > 0 {
			_, _ = bw.WriteString("\nPROBE EVENT HISTORY:\n")
			_, _ = fmt.Fprintf(bw, "%-20s %-6s %-24s %-8s %-16s %-10s %-10s %-10s %s\n",
				"TIMESTAMP", "SEQ", "TARGET", "PROTO", "IP", "STATUS", "RTT(ms)", "TTFB(ms)", "DETAILS")
			_, _ = bw.WriteString(strings.Repeat("-", 125) + "\n")
			for _, p := range history {
				status := "SUCCESS"
				if !p.IsSuccess {
					status = "FAILED"
				}
				details := p.Diagnostics
				if p.Error != "" {
					details = "Error: " + p.Error
				}
				_, _ = fmt.Fprintf(bw, "%-20s %-6d %-24s %-8s %-16s %-10s %-10.2f %-10.2f %s\n",
					p.Timestamp.Format("2006-01-02 15:04:05"),
					p.Seq,
					p.Target,
					p.Protocol,
					p.IP,
					status,
					p.RTTMs,
					p.TTFBMs,
					details,
				)
			}
		}
		return bw.Flush()
	}
	return nil
}
