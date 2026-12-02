// File: internal/printers/plain.go
//
// Objectives:
//   - Render uncolored, human-readable terminal output when color is disabled or unsupported.
//
// Core Components:
//   - PlainPrinter: Stateless Printer implementation writing plain-text probe lines and summaries.
//   - NewPlainPrinter: Constructor for PlainPrinter.
//
// Functionality & Data Flow:
//   - Reads an immutable stats.ViewSnapshot on each printer hook and builds plain-text lines
//     for ICMP (Port == 0) or TCP/application probes, diagnostics, errors, and session summaries.

package printers

import (
	"fmt"
	"time"

	"github.com/edsilegx/netping/pkg/stats"
	"github.com/edsilegx/netping/pkg/utils"
)

// ==================================================
// Plain Printer Type & Lifecycle
// ==================================================

// PlainPrinter is a printer that prints messages without color.
type PlainPrinter struct{}

// NewPlainPrinter creates and returns a new instance of PlainPrinter.
func NewPlainPrinter() *PlainPrinter {
	return &PlainPrinter{}
}

// Shutdown sets the end time and prints statistics.
func (p *PlainPrinter) Shutdown(s *stats.Statistics) {
	s.SetEndTime(time.Now())
	PrintStats(p, s)
}

// ==================================================
// Probe & Event Output
// ==================================================

// PrintStart prints the start message for a netping session.
func (p *PlainPrinter) PrintStart(s *stats.Statistics) {
	v := s.View()
	if v.Port == 0 {
		fmt.Printf("Probing %s via ICMP\n", v.Hostname)
		return
	}
	fmt.Printf("Probing %s on port %d\n", v.Hostname, v.Port)
}

// PrintProbeSuccess prints a message when a probe is successful.
func (p *PlainPrinter) PrintProbeSuccess(s *stats.Statistics) {
	v := s.View()
	msg := "Reply from "

	if v.WithTimestamp {
		timestamp := time.Now().Format(time.DateTime)
		msg = fmt.Sprintf("%v %v", timestamp, msg)
	}

	hostnameAndIP := v.IP
	if v.Hostname != hostnameAndIP {
		hostnameAndIP = fmt.Sprintf("%s (%s)", v.Hostname, v.IP)
	}

	// Port == 0 selects ICMP output conventions (no port number, seq= counter).
	if v.Port == 0 {
		msg += hostnameAndIP
	} else {
		msg += fmt.Sprintf("%s on port %d", hostnameAndIP, v.Port)
	}

	if v.WithSourceAddress {
		msg += fmt.Sprintf(" using %s", v.SourceAddr)
	}

	if v.Port == 0 {
		msg += fmt.Sprintf(" seq=%d time=%.3f ms\n", v.OngoingSuccessfulProbes, v.LatestRTT)
	} else {
		msg += fmt.Sprintf(" TCP_conn=%d time=%.3f ms\n", v.OngoingSuccessfulProbes, v.LatestRTT)
	}

	if v.WithDiags && v.LatestDiagnostics != "" {
		msg += fmt.Sprintf("  └─ [DIAG] %s\n", v.LatestDiagnostics)
	}

	fmt.Print(msg)
}

// PrintProbeFailure prints a message when a probe fails.
func (p *PlainPrinter) PrintProbeFailure(s *stats.Statistics) {
	v := s.View()
	msg := "No reply from "

	if v.WithTimestamp {
		timestamp := time.Now().Format(time.DateTime)
		msg = fmt.Sprintf("%v %v", timestamp, msg)
	}

	hostnameAndIP := v.IP
	if v.Hostname != hostnameAndIP {
		hostnameAndIP = fmt.Sprintf("%s (%s)", v.Hostname, v.IP)
	}

	failureSuffix := ""
	if v.LastFailureReason != "" {
		failureSuffix = fmt.Sprintf(" (%s)", v.LastFailureReason)
	}

	if v.Port == 0 {
		msg += fmt.Sprintf("%s seq=%d%s\n", hostnameAndIP, v.OngoingUnsuccessfulProbes, failureSuffix)
	} else {
		msg += fmt.Sprintf("%s on port %d TCP_conn=%d%s\n", hostnameAndIP, v.Port, v.OngoingUnsuccessfulProbes, failureSuffix)
	}

	fmt.Print(msg)
}

// PrintTotalDownTime prints the total downtime when no response is received.
func (p *PlainPrinter) PrintTotalDownTime(s *stats.Statistics) {
	v := s.View()
	fmt.Printf("No response received for %s\n", utils.DurationToString(v.DownTime))
}

// PrintRetryingToResolve prints a message indicating that the program is retrying to resolve the hostname.
func (p *PlainPrinter) PrintRetryingToResolve(hostname string) {
	fmt.Printf("Retrying to resolve %s\n", hostname)
}

// PrintError prints error messages.
func (p *PlainPrinter) PrintError(format string, args ...any) {
	fmt.Printf(format+"\n", args...)
}

// ==================================================
// Session Statistics
// ==================================================

// PrintStatistics prints detailed statistics about the netping session.
func (p *PlainPrinter) PrintStatistics(s *stats.Statistics) {
	v := s.View()
	msg := fmt.Sprintf("\n--- %s netping statistics ---\n", v.Hostname)

	if !v.DestIsIP {
		msg = fmt.Sprintf("\n--- %s (%s) netping statistics ---\n",
			v.Hostname,
			v.IP)
	}

	totalPackets := v.TotalSuccessfulProbes + v.TotalUnsuccessfulProbes

	portMsg := fmt.Sprintf("on port %d", v.Port)
	if v.Port == 0 {
		portMsg = "via ICMP"
	}

	msg += fmt.Sprintf("%d probes transmitted %s | %d received, ",
		totalPackets,
		portMsg,
		v.TotalSuccessfulProbes)

	packetLoss := calcPacketLossPercent(v.TotalSuccessfulProbes, v.TotalUnsuccessfulProbes)

	msg += fmt.Sprintf("%.2f%% packet loss\n", packetLoss)

	msg += fmt.Sprintf("successful probes:   %d\n", v.TotalSuccessfulProbes)
	msg += fmt.Sprintf("unsuccessful probes: %d\n", v.TotalUnsuccessfulProbes)

	if v.LastSuccessfulProbe.IsZero() {
		msg += "last successful probe:   Never succeeded\n"
	} else {
		msg += fmt.Sprintf("last successful probe:   %v\n", v.LastSuccessfulProbe.Format(time.DateTime))
	}

	if v.LastUnsuccessfulProbe.IsZero() {
		msg += "last unsuccessful probe: Never failed\n"
	} else {
		msg += fmt.Sprintf("last unsuccessful probe: %v\n", v.LastUnsuccessfulProbe.Format(time.DateTime))
	}

	msg += fmt.Sprintf("total uptime:   %s\n", utils.DurationToString(v.TotalUptime))
	msg += fmt.Sprintf("total downtime: %s\n", utils.DurationToString(v.TotalDowntime))

	if v.LongestUp.Duration != 0 {
		uptime := utils.DurationToString(v.LongestUp.Duration)
		msg += fmt.Sprintf("longest consecutive uptime:   %s from %v to %v\n",
			uptime,
			v.LongestUp.Start.Format(time.DateTime),
			v.LongestUp.End.Format(time.DateTime))
	}

	if v.LongestDown.Duration != 0 {
		downtime := utils.DurationToString(v.LongestDown.Duration)
		msg += fmt.Sprintf("longest consecutive downtime: %s from %v to %v\n",
			downtime,
			v.LongestDown.Start.Format(time.DateTime),
			v.LongestDown.End.Format(time.DateTime))
	}

	if !v.DestIsIP {
		timeNoun := "time"
		if v.RetriedHostnameLookups > 1 {
			timeNoun = "times"
		}
		msg += fmt.Sprintf("retried to resolve hostname %d %s\n", v.RetriedHostnameLookups, timeNoun)

		if len(v.HostnameChanges) > 1 {
			msg += "IP address changes:\n"
			for i := 0; i < len(v.HostnameChanges)-1; i++ {
				msg += fmt.Sprintf("  from %s to %s at %v\n",
					v.HostnameChanges[i].Addr.String(),
					v.HostnameChanges[i+1].Addr.String(),
					v.HostnameChanges[i+1].When.Format(time.DateTime))
			}
		}
	}

	if v.RTTResults.HasResults {
		rttLine := fmt.Sprintf("rtt min/avg/max: %.3f/%.3f/%.3f ms",
			v.RTTResults.Min,
			v.RTTResults.Average,
			v.RTTResults.Max)
		if v.RTTResults.Jitter > 0 {
			rttLine += fmt.Sprintf(" | jitter: %.3f ms", v.RTTResults.Jitter)
		}
		if v.RTTResults.P95 > 0 {
			rttLine += fmt.Sprintf(" | p95: %.3f ms", v.RTTResults.P95)
		}
		msg += rttLine + "\n"
	}

	msg += "--------------------------------------\n"
	msg += fmt.Sprintf("netping started at: %v\n", v.StartTime.Format(time.DateTime))

	/* If the program was not terminated, no need to show the end time */
	if !v.EndTime.IsZero() {
		msg += fmt.Sprintf("netping ended at:   %v\n", v.EndTime.Format(time.DateTime))
	}

	durationTime := time.Time{}.Add(v.TotalDowntime + v.TotalUptime)
	msg += fmt.Sprintf("duration (HH:MM:SS): %v\n\n", durationTime.Format(time.TimeOnly))

	fmt.Print(msg)
}
