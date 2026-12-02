// File: internal/printers/summary.go
//
// Objectives:
//   - Normalize session statistics into consistent human-readable strings shared across
//     CSV/TSV and SQLite3 printers.
//
// Core Components:
//   - calcPacketLossPercent: Safe packet-loss percentage calculation guarding against zero-packet division.
//   - summaryFields: Normalized string representation of session summary metrics.
//   - buildSummaryFields: Extracts and formats metrics from a stats.ViewSnapshot.
//
// Functionality & Data Flow:
//   - stats.ViewSnapshot -> buildSummaryFields() -> summaryFields -> CSVPrinter / DatabasePrinter.

package printers

import (
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/edsilegx/netping/pkg/stats"
	"github.com/edsilegx/netping/pkg/utils"
)

// ==================================================
// Packet Loss Calculation
// ==================================================

// calcPacketLossPercent returns packet loss percentage in [0, 100], returning 0 when no packets were sent.
func calcPacketLossPercent(successful, unsuccessful uint) float32 {
	total := successful + unsuccessful
	if total == 0 {
		return 0
	}
	loss := (float32(unsuccessful) / float32(total)) * 100
	if math.IsNaN(float64(loss)) {
		return 0
	}
	return loss
}

// ==================================================
// Summary Field Extraction
// ==================================================

// summaryFields holds pre-formatted summary metric strings shared by structured file printers.
type summaryFields struct {
	totalPackets          uint
	packetLoss            float32
	totalDurationSec      string
	totalUptime           string
	totalDowntime         string
	longestUp             string
	longestUpStart        string
	longestUpEnd          string
	longestDown           string
	longestDownStart      string
	longestDownEnd        string
	lastSuccessfulProbe   string
	lastUnsuccessfulProbe string
	latencyMin            string
	latencyAvg            string
	latencyMax            string
	startTimestamp        string
	endTimestamp          string
	hostnameChanges       string
}

// buildSummaryFields converts a stats.ViewSnapshot into normalized strings with explicit sentinel
// values (e.g., "Never", "N/A", "In progress") when optional session metrics have not yet occurred.
func buildSummaryFields(v stats.ViewSnapshot) summaryFields {
	totalPackets := v.TotalSuccessfulProbes + v.TotalUnsuccessfulProbes
	totalDuration := v.TotalDowntime + v.TotalUptime

	sf := summaryFields{
		totalPackets:          totalPackets,
		packetLoss:            calcPacketLossPercent(v.TotalSuccessfulProbes, v.TotalUnsuccessfulProbes),
		totalDurationSec:      fmt.Sprintf("%.0f", totalDuration.Seconds()),
		totalUptime:           utils.DurationToString(v.TotalUptime),
		totalDowntime:         utils.DurationToString(v.TotalDowntime),
		longestUp:             "Never",
		longestUpStart:        "Never",
		longestUpEnd:          "Never",
		longestDown:           "Never",
		longestDownStart:      "Never",
		longestDownEnd:        "Never",
		lastSuccessfulProbe:   "Never succeeded",
		lastUnsuccessfulProbe: "Never failed",
		latencyMin:            "N/A",
		latencyAvg:            "N/A",
		latencyMax:            "N/A",
		startTimestamp:        v.StartTime.Format(time.DateTime),
		endTimestamp:          "In progress",
		hostnameChanges:       "Never changed",
	}

	if v.LongestUp.Duration != 0 {
		sf.longestUp = fmt.Sprintf("%.0f", v.LongestUp.Duration.Seconds())
		sf.longestUpStart = v.LongestUp.Start.Format(time.DateTime)
		sf.longestUpEnd = v.LongestUp.End.Format(time.DateTime)
	}

	if v.LongestDown.Duration != 0 {
		sf.longestDown = fmt.Sprintf("%.0f", v.LongestDown.Duration.Seconds())
		sf.longestDownStart = v.LongestDown.Start.Format(time.DateTime)
		sf.longestDownEnd = v.LongestDown.End.Format(time.DateTime)
	}

	if !v.LastSuccessfulProbe.IsZero() {
		sf.lastSuccessfulProbe = v.LastSuccessfulProbe.Format(time.DateTime)
	}

	if !v.LastUnsuccessfulProbe.IsZero() {
		sf.lastUnsuccessfulProbe = v.LastUnsuccessfulProbe.Format(time.DateTime)
	}

	if v.RTTResults.HasResults {
		sf.latencyMin = fmt.Sprintf("%.3f", v.RTTResults.Min)
		sf.latencyAvg = fmt.Sprintf("%.3f", v.RTTResults.Average)
		sf.latencyMax = fmt.Sprintf("%.3f", v.RTTResults.Max)
	}

	if !v.EndTime.IsZero() {
		sf.endTimestamp = v.EndTime.Format(time.DateTime)
	}

	// Render consecutive resolved IP transitions when DNS resolution changed across probes.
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
		if len(changes) > 0 {
			sf.hostnameChanges = strings.Join(changes, " | ")
		} else {
			sf.hostnameChanges = ""
		}
	}

	return sf
}
