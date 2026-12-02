// File: internal/printers/sqlite3_test.go
//
// Test Strategy:
//   - Uses :memory: and t.TempDir() SQLite databases via modernc.org/sqlite for full isolation.
//   - Verifies probe and stats table creation via sqlite_master metadata queries.
//   - Confirms PrintProbeSuccess, PrintProbeFailure, and PrintStatistics persist expected columns.
//   - Tests sanitizeTableName across hostnames, hyphens, IPv4 addresses, and leading-digit names.

package printers

import (
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/edsilegx/netping/pkg/stats"
	"github.com/stretchr/testify/assert"
)

// ==================================================
// Test Queries & Fixtures
// ==================================================

const (
	probeDataQuery = `SELECT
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
		FROM %s WHERE type = ?`

	statsDataQuery = `SELECT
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
		FROM %s WHERE type = ?`
)

// ==================================================
// Database Initialization & Schema Tests
// ==================================================

func TestNewDatabasePrinter(t *testing.T) {
	tempDB := filepath.Join(t.TempDir(), "test_db")

	tests := []struct {
		name    string
		target  string
		port    string
		dbPath  string
		wantErr bool
	}{
		{
			name:    "memory database",
			target:  "localhost",
			port:    "8001",
			dbPath:  ":memory:",
			wantErr: false,
		},
		{
			name:    "file database",
			target:  "example.com",
			port:    "80",
			dbPath:  tempDB,
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			db, err := NewDatabasePrinter(tt.target, tt.port, tt.dbPath)
			if tt.wantErr {
				assert.Error(t, err)
				return
			}
			assert.NoError(t, err)
			assert.NotNil(t, db)
			defer db.Done()

			// Verify tables were created
			query := "SELECT name FROM sqlite_master WHERE type='table';"
			var foundProbe, foundStats bool
			rows, err := db.Conn.Query(query)
			assert.NoError(t, err)
			if rows != nil {
				defer func() { _ = rows.Close() }()
				for rows.Next() {
					var tableName string
					assert.NoError(t, rows.Scan(&tableName))
					if tableName == db.probeTableName {
						foundProbe = true
					}
					if tableName == db.statsTableName {
						foundStats = true
					}
				}
				assert.NoError(t, rows.Err())
			}
			assert.True(t, foundProbe, "probe table not created")
			assert.True(t, foundStats, "stats table not created")
		})
	}
}

// ==================================================
// Probe & Statistics Persistence Tests
// ==================================================

func TestDatabasePrinter_PrintProbeSuccess(t *testing.T) {
	db, err := NewDatabasePrinter("example.com", "443", ":memory:")
	assert.NoError(t, err)
	defer db.Done()

	s := &stats.Statistics{
		Hostname:                "example.com",
		IP:                      netip.MustParseAddr("93.184.216.34"),
		Port:                    443,
		StartTime:               time.Now(),
		OngoingSuccessfulProbes: 1,
		LatestRTT:               15.5,
	}

	db.PrintProbeSuccess(s)

	query := fmt.Sprintf(probeDataQuery, db.probeTableName)
	var records int
	rows, err := db.Conn.Query(query, string(ProbeEvent))
	assert.NoError(t, err)
	if rows != nil {
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var kind, success, ts, ipAddr, host, srcAddr, destIsIP, tVal string
			var portNum, ongoingSucc, ongoingFail int64
			assert.NoError(t, rows.Scan(&kind, &success, &ts, &ipAddr, &host, &portNum, &srcAddr, &destIsIP, &tVal, &ongoingSucc, &ongoingFail))
			assert.Equal(t, "true", success)
			assert.Equal(t, "93.184.216.34", ipAddr)
			assert.Equal(t, int64(443), portNum)
			assert.Equal(t, int64(1), ongoingSucc)
			records++
		}
		assert.NoError(t, rows.Err())
	}
	assert.Equal(t, 1, records)
}

func TestDatabasePrinter_PrintProbeFailure(t *testing.T) {
	db, err := NewDatabasePrinter("example.com", "443", ":memory:")
	assert.NoError(t, err)
	defer db.Done()

	s := &stats.Statistics{
		Hostname:                  "example.com",
		IP:                        netip.MustParseAddr("93.184.216.34"),
		Port:                      443,
		StartTime:                 time.Now(),
		OngoingUnsuccessfulProbes: 3,
	}

	db.PrintProbeFailure(s)

	query := fmt.Sprintf(probeDataQuery, db.probeTableName)
	var records int
	rows, err := db.Conn.Query(query, string(ProbeEvent))
	assert.NoError(t, err)
	if rows != nil {
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var kind, success, ts, ipAddr, host, srcAddr, destIsIP, tVal string
			var portNum, ongoingSucc, ongoingFail int64
			assert.NoError(t, rows.Scan(&kind, &success, &ts, &ipAddr, &host, &portNum, &srcAddr, &destIsIP, &tVal, &ongoingSucc, &ongoingFail))
			assert.Equal(t, "false", success)
			assert.Equal(t, "93.184.216.34", ipAddr)
			assert.Equal(t, int64(443), portNum)
			assert.Equal(t, int64(3), ongoingFail)
			records++
		}
		assert.NoError(t, rows.Err())
	}
	assert.Equal(t, 1, records)
}

func TestDatabasePrinter_PrintStatistics(t *testing.T) {
	db, err := NewDatabasePrinter("example.com", "443", ":memory:")
	assert.NoError(t, err)
	defer db.Done()

	s := &stats.Statistics{
		Hostname:                "example.com",
		IP:                      netip.MustParseAddr("93.184.216.34"),
		Port:                    443,
		StartTime:               time.Now(),
		EndTime:                 time.Now().Add(10 * time.Second),
		TotalSuccessfulProbes:   10,
		TotalUnsuccessfulProbes: 2,
		RTTResults: stats.RTTResult{
			Min:        10.0,
			Average:    15.0,
			Max:        20.0,
			HasResults: true,
		},
	}

	db.PrintStatistics(s)

	query := fmt.Sprintf(statsDataQuery, db.statsTableName)
	var records int
	rows, err := db.Conn.Query(query, string(StatisticsEvent))
	assert.NoError(t, err)
	if rows != nil {
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var kind, ts, ipAddr, host, totDur, totUp, totDown, lossPct, longUp, longDown, changes, lastSucc, lastFail, upS, upE, downS, downE, latMin, latAvg, latMax, startT, endT string
			var portNum, totPkt, totSucc, totFail, retried int64
			assert.NoError(t, rows.Scan(&kind, &ts, &ipAddr, &host, &portNum, &totDur, &totUp, &totDown, &totPkt, &totSucc, &totFail, &lossPct, &longUp, &longDown, &retried, &changes, &lastSucc, &lastFail, &upS, &upE, &downS, &downE, &latMin, &latAvg, &latMax, &startT, &endT))
			assert.Equal(t, "93.184.216.34", ipAddr)
			assert.Equal(t, "example.com", host)
			assert.Equal(t, int64(443), portNum)
			assert.Equal(t, int64(10), totSucc)
			assert.Equal(t, int64(2), totFail)
			records++
		}
		assert.NoError(t, rows.Err())
	}
	assert.Equal(t, 1, records)
}

// ==================================================
// Table Name Sanitization Tests
// ==================================================

func TestSanitizeTableName(t *testing.T) {
	now := time.Now().Format(time.DateTime)
	now = strings.ReplaceAll(now, " ", "_")
	now = strings.ReplaceAll(now, "-", "_")
	now = strings.ReplaceAll(now, ":", "_")

	tests := []struct {
		name     string
		hostname string
		port     string
		want     string
	}{
		{
			name:     "basic hostname",
			hostname: "example.com",
			port:     "80",
			want:     fmt.Sprintf("example_com_80__%s", now),
		},
		{
			name:     "IP address",
			hostname: "192.168.1.1",
			port:     "443",
			want:     fmt.Sprintf("_192_168_1_1_443__%s", now),
		},
		{
			name:     "hostname with hyphens",
			hostname: "test-server-1",
			port:     "8080",
			want:     fmt.Sprintf("test_server_1_8080__%s", now),
		},
		{
			name:     "numeric hostname",
			hostname: "123server",
			port:     "22",
			want:     fmt.Sprintf("_123server_22__%s", now),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := sanitizeTableName(tt.hostname, tt.port)
			if !strings.HasPrefix(got, tt.want[:len(tt.want)-4]) {
				t.Errorf("sanitizeTableName() = %v, want prefix %v", got, tt.want)
			}
		})
	}
}
