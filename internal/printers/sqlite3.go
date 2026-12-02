// File: internal/printers/sqlite3.go
//
// Objectives:
//   - Persist real-time probe events and session summary statistics into a SQLite3 database
//     without requiring CGo (via modernc.org/sqlite).
//
// Core Components:
//   - EventType: Discriminator tags ("probe", "statistics", "hostname change") for stored rows.
//   - probeData / statsData: Row-binding structs mapping probe and summary snapshots to SQL arguments.
//   - DatabasePrinter: Mutex-serialized SQLite printer managing probe and statistics tables.
//
// Functionality & Data Flow:
//   - NewDatabasePrinter opens the DB (single connection), creates timestamped target/port tables,
//     and sets 0600 permissions; PrintProbeSuccess/Failure and PrintStatistics insert parameterized rows;
//     Done closes the DB connection and latches any storage error for Err().

package printers

import (
	"database/sql"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/edsilegx/netping/pkg/consts"
	"github.com/edsilegx/netping/pkg/stats"
	_ "modernc.org/sqlite"
)

// ==================================================
// Event Types & SQLite Schemas
// ==================================================

// EventType is a special type for each method
// in the printer interface so that automatic tools
// can understand what kind of an event they've received.
type EventType string

const (
	ProbeEvent          EventType = "probe"
	StatisticsEvent     EventType = "statistics"
	HostnameChangeEvent EventType = "hostname change"
)

const (
	dataTableSchema = `CREATE TABLE IF NOT EXISTS %s (
		type TEXT NOT NULL,
		success TEXT,
		timestamp DATETIME,
		ip_address TEXT,
		hostname TEXT,
		port INTEGER,
		source_address TEXT,
		destination_is_ip TEXT,
		time TEXT,
		ongoing_successful_probes INTEGER,
		ongoing_unsuccessful_probes INTEGER
	);`

	dataTableInsertSchema = `INSERT INTO %s (
		type,
		success,
		timestamp,
		ip_address,
		hostname,
		port,
		source_address,
		destination_is_ip,
		time,
		ongoing_successful_probes,
		ongoing_unsuccessful_probes
		)
		VALUES (?,?,?,?,?,?,?,?,?,?,?);`
)

const (
	statsTableSchema = `CREATE TABLE IF NOT EXISTS %s (
		type TEXT NOT NULL,
		timestamp DATETIME,
		ip_address TEXT,
		hostname TEXT,
		port INTEGER,
		total_duration TEXT,
		total_uptime TEXT,
		total_downtime TEXT,
		total_packets INTEGER,
		total_successful_packets INTEGER,
		total_unsuccessful_packets INTEGER,
		total_packet_loss_percent TEXT,
		longest_uptime TEXT,
		longest_downtime TEXT,
		hostname_resolve_retries INTEGER,
		hostname_changes BLOB,
		last_successful_probe TEXT,
		last_unsuccessful_probe TEXT,
		longest_consecutive_uptime_start TEXT,
		longest_consecutive_uptime_end TEXT,
		longest_consecutive_downtime_start TEXT,
		longest_consecutive_downtime_end TEXT,
		latency_min TEXT,
		latency_avg TEXT,
		latency_max TEXT,
		start_time TEXT,
		end_time TEXT
	);`

	statsTableInsertSchema = `INSERT INTO %s (
		type,
		timestamp,
		ip_address,
		hostname,
		port,
		total_duration,
		total_uptime,
		total_downtime,
		total_packets,
		total_successful_packets,
		total_unsuccessful_packets,
		total_packet_loss_percent,
		longest_uptime,
		longest_downtime,
		hostname_resolve_retries,
		hostname_changes,
		last_successful_probe,
		last_unsuccessful_probe,
		longest_consecutive_uptime_start,
		longest_consecutive_uptime_end,
		longest_consecutive_downtime_start,
		longest_consecutive_downtime_end,
		latency_min,
		latency_avg,
		latency_max,
		start_time,
		end_time
		)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?);`
)

// ==================================================
// Row Models & Argument Binding
// ==================================================

// probeData holds the column values for a single row in the SQLite probe table.
type probeData struct {
	kind                      EventType
	success                   string
	timestamp                 string
	ip                        string
	hostname                  string
	port                      uint16
	sourceAddress             string
	destIsIP                  string
	time                      string
	ongoingSuccessfulProbes   uint
	ongoingUnsuccessfulProbes uint
}

// toArgs serializes probeData into positional SQL parameters matching dataTableInsertSchema.
func (d *probeData) toArgs() []interface{} {
	return []interface{}{
		string(d.kind),
		d.success,
		d.timestamp,
		d.ip,
		d.hostname,
		int64(d.port),
		d.sourceAddress,
		d.destIsIP,
		d.time,
		// #nosec G115 -- probe counts safely converted for SQLite int64 column
		int64(d.ongoingSuccessfulProbes),
		// #nosec G115 -- probe counts safely converted for SQLite int64 column
		int64(d.ongoingUnsuccessfulProbes),
	}
}

// statsData holds the column values for a session summary row in the SQLite statistics table.
type statsData struct {
	kind                            EventType
	timestamp                       string
	ip                              string
	hostname                        string
	port                            uint16
	totalDuration                   string
	totalUptime                     string
	totalDowntime                   string
	totalPackets                    uint
	totalSuccessfulPackets          uint
	totalUnsuccessfulPackets        uint
	totalPacketLossPercent          string
	longestUptime                   string
	longestDowntime                 string
	hostnameResolveRetries          uint
	hostnameChanges                 string
	lastSuccessfulProbe             string
	lastUnsuccessfulProbe           string
	longestConsecutiveUptimeStart   string
	longestConsecutiveUptimeEnd     string
	longestConsecutiveDowntimeStart string
	longestConsecutiveDowntimeEnd   string
	latencyMin                      string
	latencyAvg                      string
	latencyMax                      string
	startTimestamp                  string
	endTimestamp                    string
}

// toArgs serializes statsData into positional SQL parameters matching statsTableInsertSchema.
func (d *statsData) toArgs() []interface{} {
	return []interface{}{
		string(d.kind),
		d.timestamp,
		d.ip,
		d.hostname,
		int64(d.port),
		d.totalDuration,
		d.totalUptime,
		d.totalDowntime,
		// #nosec G115 -- probe counts safely converted for SQLite int64 column
		int64(d.totalPackets),
		// #nosec G115 -- probe counts safely converted for SQLite int64 column
		int64(d.totalSuccessfulPackets),
		// #nosec G115 -- probe counts safely converted for SQLite int64 column
		int64(d.totalUnsuccessfulPackets),
		d.totalPacketLossPercent,
		d.longestUptime,
		d.longestDowntime,
		// #nosec G115 -- retry count safely converted for SQLite int64 column
		int64(d.hostnameResolveRetries),
		d.hostnameChanges,
		d.lastSuccessfulProbe,
		d.lastUnsuccessfulProbe,
		d.longestConsecutiveUptimeStart,
		d.longestConsecutiveUptimeEnd,
		d.longestConsecutiveDowntimeStart,
		d.longestConsecutiveDowntimeEnd,
		d.latencyMin,
		d.latencyAvg,
		d.latencyMax,
		d.startTimestamp,
		d.endTimestamp,
	}
}

// ==================================================
// Database Printer & Lifecycle
// ==================================================

// DatabasePrinter represents a SQLite database connection for storing netping results.
type DatabasePrinter struct {
	mu             sync.Mutex
	lastErr        error
	Conn           *sql.DB
	probeTableName string
	statsTableName string
	FilePath       string
}

// Err returns the first storage write or close error encountered, if any.
func (p *DatabasePrinter) Err() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return consts.WithExitCode(consts.ExitStorageError, p.lastErr)
}

// recordErrLocked latches the first non-nil SQLite error while p.mu is held.
func (p *DatabasePrinter) recordErrLocked(err error) {
	if err != nil && p.lastErr == nil {
		p.lastErr = err
	}
}

// NewDatabasePrinter initializes a new sqlite3 Database instance, creates the data table, and returns a pointer to it.
func NewDatabasePrinter(target, port, filePath string) (*DatabasePrinter, error) {
	probeTableName := sanitizeTableName(target, port)
	statsTableName := probeTableName + "_stats"

	filePath = addDbExtension(filePath)

	conn, err := sql.Open("sqlite", filePath)
	if err != nil {
		return nil, fmt.Errorf("error creating the database %q: %w", filePath, err)
	}
	// SQLite serializes writes; restrict the pool to one connection to prevent SQLITE_BUSY contention.
	conn.SetMaxOpenConns(1)

	tableSchema := fmt.Sprintf(dataTableSchema, probeTableName)
	if _, err = conn.Exec(tableSchema); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("error creating the data table: %w", err)
	}

	statsTableSchema := fmt.Sprintf(statsTableSchema, statsTableName)
	if _, err = conn.Exec(statsTableSchema); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("error creating the statistics table: %w", err)
	}
	if filePath != ":memory:" {
		_ = os.Chmod(filePath, 0o600)
	}

	return &DatabasePrinter{
		Conn:           conn,
		probeTableName: probeTableName,
		statsTableName: statsTableName,
		FilePath:       filePath,
	}, nil
}

// addDbExtension appends .db unless filename is an in-memory database or already ends with .db.
func addDbExtension(filename string) string {
	if filename == ":memory:" || strings.HasSuffix(filename, ".db") {
		return filename
	}

	return filename + ".db"
}

// sanitizeTableName converts hostname, port, and current timestamp into a safe unquoted SQLite identifier.
func sanitizeTableName(hostname, port string) string {
	var sb strings.Builder
	for _, r := range hostname {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			sb.WriteRune(r)
		} else {
			sb.WriteRune('_')
		}
	}
	sanitizedHost := sb.String()

	var sbPort strings.Builder
	for _, r := range port {
		if r >= '0' && r <= '9' {
			sbPort.WriteRune(r)
		}
	}
	sanitizedPort := sbPort.String()

	sanitizedTime := strings.ReplaceAll(time.Now().Format(time.DateTime), "-", "_")
	sanitizedTime = strings.ReplaceAll(sanitizedTime, ":", "_")
	sanitizedTime = strings.ReplaceAll(sanitizedTime, " ", "_")

	tableName := fmt.Sprintf("%s_%s__%s",
		sanitizedHost,
		sanitizedPort,
		sanitizedTime,
	)

	if len(tableName) > 0 && unicode.IsNumber(rune(tableName[0])) {
		tableName = "_" + tableName
	}

	return tableName
}

// Done closes the connection to the database
func (p *DatabasePrinter) Done() {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.Conn != nil {
		p.recordErrLocked(p.Conn.Close())
		p.Conn = nil
	}
}

// Shutdown sets the end time, prints statistics, and calls Done().
func (p *DatabasePrinter) Shutdown(s *stats.Statistics) {
	s.SetEndTime(time.Now())
	PrintStats(p, s)
	p.Done()
}

// ==================================================
// Probe & Statistics Persistence
// ==================================================

// PrintStart prints a message indicating that netping has started for the given hostname and port.
func (p *DatabasePrinter) PrintStart(s *stats.Statistics) {
	v := s.View()
	fmt.Printf("Probing %s on port %d - saving the results to: %s\n", v.Hostname, v.Port, p.FilePath)
}

// PrintProbeSuccess logs a successful probe to the SQLite database.
func (p *DatabasePrinter) PrintProbeSuccess(s *stats.Statistics) {
	v := s.View()
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.Conn == nil {
		return
	}

	timestamp := ""
	if v.WithTimestamp {
		timestamp = time.Now().Format(time.DateTime)
	}

	sourceAddress := ""
	if v.WithSourceAddress {
		sourceAddress = v.SourceAddr
	}

	destIsIP := "true"
	if !v.DestIsIP {
		destIsIP = "false"
	}

	data := probeData{
		kind:                    ProbeEvent,
		success:                 "true",
		timestamp:               timestamp,
		ip:                      v.IP,
		hostname:                v.Hostname,
		port:                    v.Port,
		sourceAddress:           sourceAddress,
		destIsIP:                destIsIP,
		time:                    fmt.Sprintf("%.3f", v.LatestRTT),
		ongoingSuccessfulProbes: v.OngoingSuccessfulProbes,
	}

	if _, err := p.Conn.Exec(
		fmt.Sprintf(dataTableInsertSchema, p.probeTableName),
		data.toArgs()...,
	); err != nil {
		p.recordErrLocked(err)
		p.PrintError("Failed writing probe data to database: %s\n", err)
	}
}

// PrintProbeFailure logs a failed probe attempt to the SQLite database.
func (p *DatabasePrinter) PrintProbeFailure(s *stats.Statistics) {
	v := s.View()
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.Conn == nil {
		return
	}

	timestamp := ""
	if v.WithTimestamp {
		timestamp = time.Now().Format(time.DateTime)
	}

	sourceAddress := ""
	if v.WithSourceAddress {
		sourceAddress = v.SourceAddr
	}

	destIsIP := "true"
	if !v.DestIsIP {
		destIsIP = "false"
	}

	data := probeData{
		kind:                      ProbeEvent,
		success:                   "false",
		timestamp:                 timestamp,
		ip:                        v.IP,
		hostname:                  v.Hostname,
		port:                      v.Port,
		sourceAddress:             sourceAddress,
		destIsIP:                  destIsIP,
		time:                      "0",
		ongoingUnsuccessfulProbes: v.OngoingUnsuccessfulProbes,
	}

	if _, err := p.Conn.Exec(
		fmt.Sprintf(dataTableInsertSchema, p.probeTableName),
		data.toArgs()...,
	); err != nil {
		p.recordErrLocked(err)
		p.PrintError("Failed writing probe data to database: %s\n", err)
	}
}

// PrintError prints error messages to stderr.
func (p *DatabasePrinter) PrintError(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "Database Error: "+format+"\n", args...)
}

// PrintRetryingToResolve prints a message indicating that the program is retrying to resolve a hostname.
func (p *DatabasePrinter) PrintRetryingToResolve(hostname string) {
	fmt.Printf("Retrying to resolve %s\n", hostname)
}

// PrintStatistics logs netping statistics to the SQLite database.
func (p *DatabasePrinter) PrintStatistics(s *stats.Statistics) {
	v := s.View()
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.Conn == nil {
		return
	}

	sf := buildSummaryFields(v)
	data := statsData{
		kind:                            StatisticsEvent,
		timestamp:                       time.Now().Format(time.DateTime),
		ip:                              v.IP,
		hostname:                        v.Hostname,
		port:                            v.Port,
		totalPackets:                    sf.totalPackets,
		totalSuccessfulPackets:          v.TotalSuccessfulProbes,
		totalUnsuccessfulPackets:        v.TotalUnsuccessfulProbes,
		totalPacketLossPercent:          fmt.Sprintf("%.2f", sf.packetLoss),
		lastSuccessfulProbe:             sf.lastSuccessfulProbe,
		lastUnsuccessfulProbe:           sf.lastUnsuccessfulProbe,
		longestUptime:                   sf.longestUp,
		longestDowntime:                 sf.longestDown,
		longestConsecutiveUptimeStart:   sf.longestUpStart,
		longestConsecutiveUptimeEnd:     sf.longestUpEnd,
		longestConsecutiveDowntimeStart: sf.longestDownStart,
		longestConsecutiveDowntimeEnd:   sf.longestDownEnd,
		latencyMin:                      sf.latencyMin,
		latencyAvg:                      sf.latencyAvg,
		latencyMax:                      sf.latencyMax,
		startTimestamp:                  sf.startTimestamp,
		endTimestamp:                    sf.endTimestamp,
		totalDuration:                   sf.totalDurationSec,
		totalUptime:                     sf.totalUptime,
		totalDowntime:                   sf.totalDowntime,
	}

	if !v.DestIsIP {
		data.hostnameResolveRetries = v.RetriedHostnameLookups
	}

	if _, err := p.Conn.Exec(
		fmt.Sprintf(statsTableInsertSchema, p.statsTableName),
		data.toArgs()...,
	); err != nil {
		p.recordErrLocked(err)
		p.PrintError("Failed writing statistics to database: %s", err)
	}

	fmt.Printf("\nProbe and statistics data for %q have been saved to the table %q and %q, respectively\n",
		v.Hostname,
		p.probeTableName,
		p.statsTableName,
	)
}

// PrintTotalDownTime satisfies the "printer" interface but does nothing in this implementation
func (p *DatabasePrinter) PrintTotalDownTime(_ *stats.Statistics) {}
