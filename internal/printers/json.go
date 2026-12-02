// File: internal/printers/json.go
//
// Objectives:
//   - Emit thread-safe JSON and NDJSON/JSONL structured events for machine consumption.
//
// Core Components:
//   - JSONEventType / JSONData: Event discriminator constants and unified JSON payload schema.
//   - JSONPrinter: Mutex-guarded json.Encoder wrapper supporting compact and pretty-printed output.
//
// Functionality & Data Flow:
//   - Probe/session hooks read a stats.ViewSnapshot, populate JSONData fields, and serialize
//     each event atomically under JSONPrinter.mu to stdout or a custom io.Writer.

package printers

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	"github.com/edsilegx/netping/pkg/stats"
	"github.com/edsilegx/netping/pkg/utils"
)

// ==================================================
// Event Types & Payload Schema
// ==================================================

// JSONEventType is a special type for each method
// in the printer interface so that automatic tools
// can understand what kind of an event they've received.
type JSONEventType string

const (
	startEvent        JSONEventType = "start"        // Event type for `PrintStart` method.
	probeEvent        JSONEventType = "probe"        // Event type for both `PrintProbeSuccess` and `PrintProbeFail`.
	retryEvent        JSONEventType = "retry"        // Event type for `PrintRetryingToResolve` method.
	retrySuccessEvent JSONEventType = "retrySuccess" // Event type for `PrintTotalDowntime` method.
	statisticsEvent   JSONEventType = "statistics"   // Event type for `PrintStatistics` method.
	infoEvent         JSONEventType = "info"         // Event type for `PrintInfo` method.
	errorEvent        JSONEventType = "error"        // Event type for `PrintError` method.
)

// JSONData contains all possible fields for JSON output.
// Pointer booleans (Success, DestIsIP) distinguish explicit false values from omitted fields under omitempty.
type JSONData struct {
	Type                            JSONEventType          `json:"type"`
	Success                         *bool                  `json:"success,omitempty"`
	Timestamp                       string                 `json:"timestamp,omitempty"`
	Message                         string                 `json:"message"`
	IPAddr                          string                 `json:"ipAddress,omitempty"`
	Hostname                        string                 `json:"hostname,omitempty"`
	Port                            uint16                 `json:"port,omitempty"`
	TotalDuration                   string                 `json:"totalDuration,omitempty"`
	TotalUptime                     string                 `json:"totalUptime,omitempty"`
	TotalDowntime                   string                 `json:"totalDowntime,omitempty"`
	TotalPackets                    uint                   `json:"totalPackets,omitempty"`
	TotalSuccessfulPackets          uint                   `json:"totalSuccessfulPackets,omitempty"`
	TotalUnsuccessfulPackets        uint                   `json:"totalUnsuccessfulPackets,omitempty"`
	TotalPacketLossPercent          string                 `json:"totalPacketLossPercent,omitempty"`
	LongestUp                       string                 `json:"longestUp,omitempty"`
	LongestDown                     string                 `json:"longestDowntime,omitempty"`
	SourceAddr                      string                 `json:"sourceAddress,omitempty"`
	HostnameResolveRetries          uint                   `json:"hostnameResolveRetries,omitempty"`
	HostnameChanges                 []stats.HostnameChange `json:"hostnameChanges,omitempty"`
	DestIsIP                        *bool                  `json:"destinationIsIP,omitempty"`
	Time                            string                 `json:"time,omitempty"`
	LastSuccessfulProbe             string                 `json:"lastSuccessfulProbe,omitempty"`
	LastUnsuccessfulProbe           string                 `json:"lastUnsuccessfulProbe,omitempty"`
	LongestConsecutiveUptimeStart   string                 `json:"longestConsecutiveUptimeStart,omitempty"`
	LongestConsecutiveUptimeEnd     string                 `json:"longestConsecutiveUptimeEnd,omitempty"`
	LongestConsecutiveDowntimeStart string                 `json:"longestConsecutiveDowntimeStart,omitempty"`
	LongestConsecutiveDowntimeEnd   string                 `json:"longestConsecutiveDowntimeEnd,omitempty"`
	Latency                         float32                `json:"latency,omitempty"`
	LatencyMin                      string                 `json:"latencyMin,omitempty"`
	LatencyAvg                      string                 `json:"latencyAvg,omitempty"`
	LatencyMax                      string                 `json:"latencyMax,omitempty"`
	OngoingSuccessfulProbes         uint                   `json:"ongoingSuccessfulProbes,omitempty"`
	OngoingUnsuccessfulProbes       uint                   `json:"ongoingUnsuccessfulProbes,omitempty"`
	StartTimestamp                  string                 `json:"startTime,omitempty"`
	EndTimestamp                    string                 `json:"endTime,omitempty"`
}

// ==================================================
// JSON Printer & Lifecycle
// ==================================================

// JSONPrinter is a struct that holds a JSON encoder to print structured JSON output.
type JSONPrinter struct {
	mu      sync.Mutex
	encoder *json.Encoder
}

// NewJSONPrinter creates a new JSONPrinter instance writing to os.Stdout.
func NewJSONPrinter(pretty bool) *JSONPrinter {
	return NewJSONWriterPrinter(os.Stdout, pretty)
}

// NewJSONWriterPrinter creates a new JSONPrinter instance writing to any custom io.Writer.
func NewJSONWriterPrinter(w io.Writer, pretty bool) *JSONPrinter {
	encoder := json.NewEncoder(w)

	if pretty {
		encoder.SetIndent("", "\t")
	}

	return &JSONPrinter{encoder: encoder}
}

// Shutdown sets the end time and prints statistics.
func (p *JSONPrinter) Shutdown(s *stats.Statistics) {
	s.SetEndTime(time.Now())
	PrintStats(p, s)
}

// ==================================================
// Probe & Event Serialization
// ==================================================

// PrintStart prints the initial message before doing probes.
func (p *JSONPrinter) PrintStart(s *stats.Statistics) {
	v := s.View()
	p.mu.Lock()
	defer p.mu.Unlock()
	_ = p.encoder.Encode(JSONData{
		Type:     startEvent,
		Message:  fmt.Sprintf("Probing %s on port %d", v.Hostname, v.Port),
		Hostname: v.Hostname,
		Port:     v.Port,
	})
}

// PrintProbeSuccess prints successful TCP probe replies in JSON format.
func (p *JSONPrinter) PrintProbeSuccess(s *stats.Statistics) {
	v := s.View()
	f := false
	t := true
	rttFormatted := fmt.Sprintf("%.3f", v.LatestRTT)

	data := JSONData{
		Type:                    probeEvent,
		Hostname:                v.Hostname,
		IPAddr:                  v.IP,
		Port:                    v.Port,
		Time:                    rttFormatted,
		DestIsIP:                &t,
		Success:                 &t,
		OngoingSuccessfulProbes: v.OngoingSuccessfulProbes,
	}

	timestamp := ""
	if v.WithTimestamp {
		timestamp = time.Now().Format(time.DateTime)
	}

	if v.Hostname == v.IP {
		// Omit redundant hostname field when target was already specified as a literal IP.
		data.Hostname = ""

		if timestamp == "" {
			if v.WithSourceAddress {
				data.Message = fmt.Sprintf("Reply from %s on port %d using %s TCP_conn=%d time=%s ms",
					v.IP,
					v.Port,
					v.SourceAddr,
					v.OngoingSuccessfulProbes,
					rttFormatted)
			} else {
				data.Message = fmt.Sprintf("Reply from %s on port %d TCP_conn=%d time=%s ms",
					v.IP,
					v.Port,
					v.OngoingSuccessfulProbes,
					rttFormatted)
			}
		} else {
			data.Timestamp = timestamp
			if v.WithSourceAddress {
				data.Message = fmt.Sprintf("%s Reply from %s on port %d using %s TCP_conn=%d time=%s ms",
					timestamp,
					v.IP,
					v.Port,
					v.SourceAddr,
					v.OngoingSuccessfulProbes,
					rttFormatted)
			} else {
				data.Message = fmt.Sprintf("%s Reply from %s on port %d TCP_conn=%d time=%s ms",
					timestamp,
					v.IP,
					v.Port,
					v.OngoingSuccessfulProbes,
					rttFormatted)
			}
		}
	} else {
		data.DestIsIP = &f

		if timestamp == "" {
			if v.WithSourceAddress {
				data.Message = fmt.Sprintf("Reply from %s (%s) on port %d using %s TCP_conn=%d time=%s ms",
					v.Hostname,
					v.IP,
					v.Port,
					v.SourceAddr,
					v.OngoingSuccessfulProbes,
					rttFormatted)
			} else {
				data.Message = fmt.Sprintf("Reply from %s (%s) on port %d TCP_conn=%d time=%s ms",
					v.Hostname,
					v.IP,
					v.Port,
					v.OngoingSuccessfulProbes,
					rttFormatted)
			}
		} else {
			data.Timestamp = timestamp
			if v.WithSourceAddress {
				data.Message = fmt.Sprintf("%s Reply from %s (%s) on port %d using %s TCP_conn=%d time=%s ms",
					timestamp,
					v.Hostname,
					v.IP,
					v.Port,
					v.SourceAddr,
					v.OngoingSuccessfulProbes,
					rttFormatted)
			} else {
				data.Message = fmt.Sprintf("%s Reply from %s (%s) on port %d TCP_conn=%d time=%s ms",
					timestamp,
					v.Hostname,
					v.IP,
					v.Port,
					v.OngoingSuccessfulProbes,
					rttFormatted)
			}
		}
	}

	if v.WithSourceAddress {
		data.SourceAddr = v.SourceAddr
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	_ = p.encoder.Encode(data)
}

// PrintProbeFailure prints failed probe attempts in JSON format.
func (p *JSONPrinter) PrintProbeFailure(s *stats.Statistics) {
	v := s.View()
	f := false
	t := true

	data := JSONData{
		Type:                      probeEvent,
		Hostname:                  v.Hostname,
		IPAddr:                    v.IP,
		Port:                      v.Port,
		DestIsIP:                  &t,
		Success:                   &f,
		OngoingUnsuccessfulProbes: v.OngoingUnsuccessfulProbes,
	}

	timestamp := ""
	if v.WithTimestamp {
		timestamp = time.Now().Format(time.DateTime)
	}

	if v.Hostname == v.IP {
		// Omit redundant hostname field when target was already specified as a literal IP.
		data.Hostname = ""

		if timestamp == "" {
			data.Message = fmt.Sprintf("No reply from %s on port %d TCP_conn=%d",
				v.IP,
				v.Port,
				v.OngoingUnsuccessfulProbes)
		} else {
			data.Timestamp = timestamp
			data.Message = fmt.Sprintf("%s No reply from %s on port %d TCP_conn=%d",
				timestamp,
				v.IP,
				v.Port,
				v.OngoingUnsuccessfulProbes)
		}
	} else {
		data.DestIsIP = &f

		if timestamp == "" {
			data.Message = fmt.Sprintf("No reply from %s (%s) on port %d TCP_conn=%d",
				v.Hostname,
				v.IP,
				v.Port,
				v.OngoingUnsuccessfulProbes)
		} else {
			data.Timestamp = timestamp
			data.Message = fmt.Sprintf("%s No reply from %s (%s) on port %d TCP_conn=%d",
				timestamp,
				v.Hostname,
				v.IP,
				v.Port,
				v.OngoingUnsuccessfulProbes)
		}
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	_ = p.encoder.Encode(data)
}

// PrintRetryingToResolve prints a message indicating retry attempt to resolve hostname.
func (p *JSONPrinter) PrintRetryingToResolve(hostname string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	_ = p.encoder.Encode(JSONData{
		Type:     retryEvent,
		Message:  fmt.Sprintf("Retrying to resolve %s", hostname),
		Hostname: hostname,
	})
}

// PrintTotalDownTime prints the total duration of downtime when no response was received.
func (p *JSONPrinter) PrintTotalDownTime(s *stats.Statistics) {
	v := s.View()
	p.mu.Lock()
	defer p.mu.Unlock()
	_ = p.encoder.Encode(JSONData{
		Type:          retrySuccessEvent,
		Message:       fmt.Sprintf("No response received for %s", utils.DurationToString(v.DownTime)),
		TotalDowntime: utils.DurationToString(v.DownTime),
	})
}

// PrintError prints error messages.
func (p *JSONPrinter) PrintError(format string, args ...any) {
	p.mu.Lock()
	defer p.mu.Unlock()
	_ = p.encoder.Encode(JSONData{
		Type:    errorEvent,
		Message: fmt.Sprintf(format, args...),
	})
}

// ==================================================
// Session Statistics Serialization
// ==================================================

// PrintStatistics prints detailed statistics about the netping session.
func (p *JSONPrinter) PrintStatistics(s *stats.Statistics) {
	v := s.View()
	f := false
	t := true

	totalPackets := v.TotalSuccessfulProbes + v.TotalUnsuccessfulProbes
	packetLoss := calcPacketLossPercent(v.TotalSuccessfulProbes, v.TotalUnsuccessfulProbes)

	data := JSONData{
		Type:                     statisticsEvent,
		Message:                  fmt.Sprintf("--- %s netping statistics ---", v.Hostname),
		Hostname:                 v.Hostname,
		IPAddr:                   v.IP,
		Port:                     v.Port,
		DestIsIP:                 &t,
		TotalDuration:            time.Time{}.Add(v.TotalDowntime + v.TotalUptime).Format(time.TimeOnly),
		TotalUptime:              utils.DurationToString(v.TotalUptime),
		TotalDowntime:            utils.DurationToString(v.TotalDowntime),
		TotalPackets:             totalPackets,
		TotalSuccessfulPackets:   v.TotalSuccessfulProbes,
		TotalUnsuccessfulPackets: v.TotalUnsuccessfulProbes,
		TotalPacketLossPercent:   fmt.Sprintf("%.2f%%", packetLoss),
		StartTimestamp:           v.StartTime.Format(time.DateTime),
	}

	if v.Hostname != v.IP {
		data.DestIsIP = &f
		data.Message = fmt.Sprintf("--- %s (%s) netping statistics ---", v.Hostname, v.IP)
		data.HostnameResolveRetries = v.RetriedHostnameLookups
		data.HostnameChanges = v.HostnameChanges
	}

	if !v.EndTime.IsZero() {
		data.EndTimestamp = v.EndTime.Format(time.DateTime)
	}

	if v.LastSuccessfulProbe.IsZero() {
		data.LastSuccessfulProbe = "Never succeeded"
	} else {
		data.LastSuccessfulProbe = v.LastSuccessfulProbe.Format(time.DateTime)
	}

	if v.LastUnsuccessfulProbe.IsZero() {
		data.LastUnsuccessfulProbe = "Never failed"
	} else {
		data.LastUnsuccessfulProbe = v.LastUnsuccessfulProbe.Format(time.DateTime)
	}

	if v.LongestUp.Duration != 0 {
		data.LongestUp = utils.DurationToString(v.LongestUp.Duration)
		data.LongestConsecutiveUptimeStart = v.LongestUp.Start.Format(time.DateTime)
		data.LongestConsecutiveUptimeEnd = v.LongestUp.End.Format(time.DateTime)
	}

	if v.LongestDown.Duration != 0 {
		data.LongestDown = utils.DurationToString(v.LongestDown.Duration)
		data.LongestConsecutiveDowntimeStart = v.LongestDown.Start.Format(time.DateTime)
		data.LongestConsecutiveDowntimeEnd = v.LongestDown.End.Format(time.DateTime)
	}

	if v.RTTResults.HasResults {
		data.LatencyMin = fmt.Sprintf("%.3f", v.RTTResults.Min)
		data.LatencyAvg = fmt.Sprintf("%.3f", v.RTTResults.Average)
		data.LatencyMax = fmt.Sprintf("%.3f", v.RTTResults.Max)
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	_ = p.encoder.Encode(data)
}
