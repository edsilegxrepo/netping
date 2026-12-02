// File: internal/printers/color.go
//
// Objectives:
//   - Render ANSI 256-color terminal output for single-target probe streams and session summaries.
//
// Core Components:
//   - ColorPrinter: Stateless Printer implementation emitting VT/ANSI-formatted stdout lines.
//   - NewColorPrinter: Constructor for ColorPrinter.
//
// Functionality & Data Flow:
//   - Reads an immutable stats.ViewSnapshot on each callback and formats ICMP (Port == 0) or
//     TCP/application probe events, optional timestamps, source addresses, diagnostics, and
//     threshold-colored summary statistics directly to stdout.

package printers

import (
	"fmt"
	"time"

	"github.com/edsilegx/netping/pkg/stats"
	"github.com/edsilegx/netping/pkg/utils"
)

// ==================================================
// Color Printer Type & Lifecycle
// ==================================================

// ColorPrinter provides functionality for printing messages with color support.
type ColorPrinter struct{}

// NewColorPrinter creates a new ColorPrinter instance.
func NewColorPrinter() *ColorPrinter {
	return &ColorPrinter{}
}

// Shutdown sets the end time and prints statistics.
func (p *ColorPrinter) Shutdown(s *stats.Statistics) {
	s.SetEndTime(time.Now())
	PrintStats(p, s)
}

// ==================================================
// Probe & Event Output
// ==================================================

// PrintStart prints a message indicating the start of a TCP ping attempt.
func (p *ColorPrinter) PrintStart(s *stats.Statistics) {
	v := s.View()
	if v.Port == 0 {
		fmt.Printf("\033[38;5;244mProbing\033[0m \033[1;38;5;75m%s\033[0m \033[38;5;244mvia ICMP\033[0m\n", v.Hostname)
		return
	}
	fmt.Printf("\033[38;5;244mProbing\033[0m \033[1;38;5;75m%s\033[0m \033[38;5;244mon port\033[0m \033[1;38;5;75m%d\033[0m\n", v.Hostname, v.Port)
}

// PrintProbeSuccess prints a message indicating a successful probe response.
func (p *ColorPrinter) PrintProbeSuccess(s *stats.Statistics) {
	v := s.View()
	timestamp := ""
	if v.WithTimestamp {
		timestamp = fmt.Sprintf("\033[38;5;244m[%s]\033[0m ", time.Now().Format(time.DateTime))
	}

	hostnameAndIP := v.IP
	if v.Hostname != hostnameAndIP {
		hostnameAndIP = fmt.Sprintf("%s (%s)", v.Hostname, v.IP)
	}

	src := ""
	if v.WithSourceAddress {
		src = fmt.Sprintf(" \033[38;5;244mvia\033[0m %s", v.SourceAddr)
	}

	// Port == 0 indicates ICMP mode, which omits the port suffix and uses seq= instead of TCP_conn=.
	portInfo := fmt.Sprintf(" on port \033[38;5;75m%d\033[0m", v.Port)
	connLabel := fmt.Sprintf("TCP_conn=\033[38;5;248m%d\033[0m", v.OngoingSuccessfulProbes)
	if v.Port == 0 {
		portInfo = ""
		connLabel = fmt.Sprintf("seq=\033[38;5;248m%d\033[0m", v.OngoingSuccessfulProbes)
	}

	fmt.Printf("%s\033[38;5;71m●\033[0m Reply from \033[1;37m%s\033[0m%s%s: %s time=\033[1;37m%.3f ms\033[0m\n",
		timestamp, hostnameAndIP, portInfo, src, connLabel, v.LatestRTT)

	if v.WithDiags && v.LatestDiagnostics != "" {
		fmt.Printf("  \033[38;5;240m└─\033[0m \033[38;5;244m[DIAG]\033[0m \033[38;5;75m%s\033[0m\n", v.LatestDiagnostics)
	}
}

// PrintProbeFailure prints a message indicating a failed probe attempt.
func (p *ColorPrinter) PrintProbeFailure(s *stats.Statistics) {
	v := s.View()
	timestamp := ""
	if v.WithTimestamp {
		timestamp = fmt.Sprintf("\033[38;5;244m[%s]\033[0m ", time.Now().Format(time.DateTime))
	}

	hostnameAndIP := v.IP
	if v.Hostname != hostnameAndIP {
		hostnameAndIP = fmt.Sprintf("%s (%s)", v.Hostname, v.IP)
	}

	failureSuffix := ""
	if v.LastFailureReason != "" {
		failureSuffix = fmt.Sprintf(" (\033[38;5;167m%s\033[0m)", v.LastFailureReason)
	}

	portInfo := fmt.Sprintf(" on port \033[38;5;75m%d\033[0m", v.Port)
	connLabel := fmt.Sprintf("TCP_conn=\033[38;5;248m%d\033[0m", v.OngoingUnsuccessfulProbes)
	if v.Port == 0 {
		portInfo = ""
		connLabel = fmt.Sprintf("seq=\033[38;5;248m%d\033[0m", v.OngoingUnsuccessfulProbes)
	}

	fmt.Printf("%s\033[38;5;203m×\033[0m No reply from \033[1;37m%s\033[0m%s: %s%s\n",
		timestamp, hostnameAndIP, portInfo, connLabel, failureSuffix)
}

// PrintTotalDownTime prints the total duration of downtime when no response was received.
func (p *ColorPrinter) PrintTotalDownTime(s *stats.Statistics) {
	v := s.View()
	fmt.Printf("\033[38;5;244mNo response received for\033[0m \033[38;5;167m%s\033[0m\n", utils.DurationToString(v.DownTime))
}

// PrintRetryingToResolve prints a message indicating that the program is retrying to resolve a hostname.
func (p *ColorPrinter) PrintRetryingToResolve(hostname string) {
	fmt.Printf("\033[38;5;244mRetrying to resolve\033[0m \033[1;38;5;75m%s\033[0m\n", hostname)
}

// PrintError prints an error message in red.
func (p *ColorPrinter) PrintError(format string, args ...any) {
	fmt.Printf("\033[38;5;167mError: "+format+"\033[0m\n", args...)
}

// ==================================================
// Session Statistics
// ==================================================

// PrintStatistics prints a summary of TCP ping statistics.
func (p *ColorPrinter) PrintStatistics(s *stats.Statistics) {
	v := s.View()
	if !v.DestIsIP {
		fmt.Printf("\n\033[1;37m--- \033[1;38;5;75m%s (%s)\033[1;37m netping statistics ---\033[0m\n",
			v.Hostname,
			v.IP)
	} else {
		fmt.Printf("\n\033[1;37m--- \033[1;38;5;75m%s\033[1;37m netping statistics ---\033[0m\n", v.Hostname)
	}

	totalPackets := v.TotalSuccessfulProbes + v.TotalUnsuccessfulProbes

	// Color-code packet loss by severity: green (0%), yellow (<=30%), red (>30%).
	lossStr := "\033[38;5;71m0.00%\033[0m"
	packetLoss := calcPacketLossPercent(v.TotalSuccessfulProbes, v.TotalUnsuccessfulProbes)
	if packetLoss > 0 && packetLoss <= 30 {
		lossStr = fmt.Sprintf("\033[38;5;221m%.2f%%\033[0m", packetLoss)
	} else if packetLoss > 30 {
		lossStr = fmt.Sprintf("\033[38;5;167m%.2f%%\033[0m", packetLoss)
	}

	portMsg := fmt.Sprintf("\033[38;5;244mon port\033[0m \033[38;5;75m%d\033[0m", v.Port)
	if v.Port == 0 {
		portMsg = "\033[38;5;244mvia ICMP\033[0m"
	}

	fmt.Printf("\033[1;37m%d\033[0m \033[38;5;244mprobes transmitted\033[0m %s \033[38;5;240m│\033[0m \033[1;37m%d\033[0m \033[38;5;244mreceived,\033[0m %s \033[38;5;244mpacket loss\033[0m\n",
		totalPackets, portMsg, v.TotalSuccessfulProbes, lossStr)

	fmt.Printf("\033[38;5;244msuccessful probes:\033[0m   \033[38;5;71m%d\033[0m\n", v.TotalSuccessfulProbes)
	fmt.Printf("\033[38;5;244munsuccessful probes:\033[0m \033[38;5;167m%d\033[0m\n", v.TotalUnsuccessfulProbes)

	if v.LastSuccessfulProbe.IsZero() {
		fmt.Printf("\033[38;5;244mlast successful probe:\033[0m   \033[38;5;244mNever succeeded\033[0m\n")
	} else {
		fmt.Printf("\033[38;5;244mlast successful probe:\033[0m   \033[38;5;250m%v\033[0m\n", v.LastSuccessfulProbe.Format(time.DateTime))
	}

	if v.LastUnsuccessfulProbe.IsZero() {
		fmt.Printf("\033[38;5;244mlast unsuccessful probe:\033[0m \033[38;5;244mNever failed\033[0m\n")
	} else {
		fmt.Printf("\033[38;5;244mlast unsuccessful probe:\033[0m \033[38;5;167m%v\033[0m\n", v.LastUnsuccessfulProbe.Format(time.DateTime))
	}

	fmt.Printf("\033[38;5;244mtotal uptime:\033[0m   \033[38;5;71m%s\033[0m\n", utils.DurationToString(v.TotalUptime))
	fmt.Printf("\033[38;5;244mtotal downtime:\033[0m \033[38;5;167m%s\033[0m\n", utils.DurationToString(v.TotalDowntime))

	if v.LongestUp.Duration != 0 {
		uptime := utils.DurationToString(v.LongestUp.Duration)
		fmt.Printf("\033[38;5;244mlongest consecutive uptime:\033[0m   \033[38;5;71m%v\033[0m \033[38;5;244mfrom\033[0m \033[38;5;250m%v\033[0m \033[38;5;244mto\033[0m \033[38;5;250m%v\033[0m\n",
			uptime, v.LongestUp.Start.Format(time.DateTime), v.LongestUp.End.Format(time.DateTime))
	}

	if v.LongestDown.Duration != 0 {
		downtime := utils.DurationToString(v.LongestDown.Duration)
		fmt.Printf("\033[38;5;244mlongest consecutive downtime:\033[0m \033[38;5;167m%v\033[0m \033[38;5;244mfrom\033[0m \033[38;5;250m%v\033[0m \033[38;5;244mto\033[0m \033[38;5;250m%v\033[0m\n",
			downtime, v.LongestDown.Start.Format(time.DateTime), v.LongestDown.End.Format(time.DateTime))
	}

	if !v.DestIsIP {
		timeNoun := "time"
		if v.RetriedHostnameLookups > 1 {
			timeNoun = "times"
		}
		fmt.Printf("\033[38;5;244mretried to resolve hostname:\033[0m  \033[1;37m%d\033[0m \033[38;5;244m%s\033[0m\n", v.RetriedHostnameLookups, timeNoun)

		if len(v.HostnameChanges) > 1 {
			fmt.Printf("\033[38;5;244mIP address changes:\033[0m\n")
			for i := 0; i < len(v.HostnameChanges)-1; i++ {
				fmt.Printf("  \033[38;5;244mfrom\033[0m \033[38;5;167m%s\033[0m \033[38;5;244mto\033[0m \033[38;5;71m%s\033[0m \033[38;5;244mat\033[0m \033[38;5;250m%v\033[0m\n",
					v.HostnameChanges[i].Addr.String(), v.HostnameChanges[i+1].Addr.String(), v.HostnameChanges[i+1].When.Format(time.DateTime))
			}
		}
	}

	if v.RTTResults.HasResults {
		fmt.Printf("\033[38;5;244mrtt min/avg/max:\033[0m \033[1;37m%.3f\033[0m/\033[1;37m%.3f\033[0m/\033[1;37m%.3f\033[0m \033[38;5;244mms\033[0m",
			v.RTTResults.Min, v.RTTResults.Average, v.RTTResults.Max)
		if v.RTTResults.Jitter > 0 {
			fmt.Printf(" \033[38;5;240m│\033[0m \033[38;5;244mjitter:\033[0m \033[1;37m%.3f ms\033[0m", v.RTTResults.Jitter)
		}
		if v.RTTResults.P95 > 0 {
			fmt.Printf(" \033[38;5;240m│\033[0m \033[38;5;244mp95:\033[0m \033[38;5;221m%.3f ms\033[0m", v.RTTResults.P95)
		}
		fmt.Print("\n")
	}

	fmt.Printf("\033[38;5;240m--------------------------------------\033[0m\n")
	fmt.Printf("\033[38;5;244mnetping started at:\033[0m   \033[38;5;250m%v\033[0m\n", v.StartTime.Format(time.DateTime))

	if !v.EndTime.IsZero() {
		fmt.Printf("\033[38;5;244mnetping ended at:\033[0m     \033[38;5;250m%v\033[0m\n", v.EndTime.Format(time.DateTime))
	}

	// Format cumulative active time as HH:MM:SS by adding total uptime and downtime to the zero time.
	durationTime := time.Time{}.Add(v.TotalDowntime + v.TotalUptime)
	fmt.Printf("\033[38;5;244mduration (HH:MM:SS):\033[0m \033[1;37m%v\033[0m\n\n", durationTime.Format(time.TimeOnly))
}
