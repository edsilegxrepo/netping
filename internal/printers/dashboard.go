// File: internal/printers/dashboard.go
//
// Objectives: Define the shared Bubble Tea TUI styling palette, inter-goroutine message
// types, bounded probe history helpers, export modal renderer, and public
// DashboardPrinter / MultiDashboardPrinter wrappers.
// Core Components: Lip Gloss styles, singleProbeMsg, multiProbeMsg, tickMsg,
// exportResultMsg, modalState, appendProbeHistory, renderExportModal, cloneStats,
// closeTeaProgram, DashboardPrinter, FleetTarget, MultiDashboardPrinter.
// Functionality & Data Flow: Concurrent probers invoke DashboardPrinter or
// MultiDashboardPrinter methods, which snapshot statistics under mutex and push
// messages into a background tea.Program running on the alternate screen buffer.
// Exiting the TUI invokes the registered context.CancelFunc, while Close coordinates
// idempotent shutdown with a 1-second teardown timeout.

package printers

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/edsilegx/netping/pkg/stats"
)

// ==================================================
// STYLING & DESIGN SYSTEM (Lip Gloss)
// ==================================================

var (
	colorBorder  = lipgloss.Color("60")  // Slate blue
	colorHeader  = lipgloss.Color("255") // Bright white
	colorDim     = lipgloss.Color("244") // Muted gray
	colorCyan    = lipgloss.Color("75")  // Bright cyan
	colorTeal    = lipgloss.Color("73")  // Soft teal
	colorGreen   = lipgloss.Color("71")  // Muted green
	colorRed     = lipgloss.Color("167") // Soft coral red
	colorAmber   = lipgloss.Color("221") // Soft amber
	colorDivider = lipgloss.Color("239") // Inner divider line

	styleHeader = lipgloss.NewStyle().
			Bold(true).
			Foreground(colorHeader)

	styleDim = lipgloss.NewStyle().
			Foreground(colorDim)

	styleValue = lipgloss.NewStyle().
			Bold(true).
			Foreground(colorHeader)

	styleGreen = lipgloss.NewStyle().
			Foreground(colorGreen)

	styleRed = lipgloss.NewStyle().
			Foreground(colorRed)

	styleCyan = lipgloss.NewStyle().
			Bold(true).
			Foreground(colorCyan)

	styleTeal = lipgloss.NewStyle().
			Foreground(colorTeal)

	styleAmber = lipgloss.NewStyle().
			Foreground(colorAmber)
)

// ==================================================
// MESSAGES & SHARED TUI HELPERS
// ==================================================

// singleProbeMsg delivers a cloned statistics snapshot and probe outcome to singleDashboardModel.
type singleProbeMsg struct {
	stat        *stats.Statistics
	isSuccess   bool
	failReason  string
	timestamp   time.Time
	seq         uint
	rtt         float32
	ip          string
	diagnostics string
}

// multiProbeMsg delivers a single target probe outcome to multiDashboardModel.
type multiProbeMsg struct {
	target      string
	protocol    string
	ip          string
	rtt         time.Duration
	diagnostics string
	err         error
	seq         uint
	timestamp   time.Time
}

// tickMsg drives periodic 1-second elapsed-time and flash-message UI refreshes.
type tickMsg time.Time

// exportResultMsg reports the outcome of an asynchronous export command back to the TUI loop.
type exportResultMsg struct {
	err  error
	path string
}

// modalState tracks the active stage of the interactive export overlay.
type modalState int

const (
	modalNone         modalState = iota // Normal dashboard view (no modal open)
	modalSelectFormat                   // Format picker stage (1-6 / arrow keys)
	modalInputPath                      // Destination file path input stage
)

// maxTUIProbeHistory caps retained per-probe export records in memory during long sessions.
const maxTUIProbeHistory = 2000

// appendProbeHistory appends rec and slides the retained history window when exceeding
// maxTUIProbeHistory, clearing stale backing elements to allow garbage collection.
func appendProbeHistory(hist []SingleProbeExportRecord, rec SingleProbeExportRecord) []SingleProbeExportRecord {
	hist = append(hist, rec)
	if len(hist) <= maxTUIProbeHistory {
		return hist
	}
	trimmed := make([]SingleProbeExportRecord, maxTUIProbeHistory)
	copy(trimmed, hist[len(hist)-maxTUIProbeHistory:])
	clear(hist)
	return trimmed
}

// renderExportModal renders the Lip Gloss modal overlay for format selection or path input.
func renderExportModal(state modalState, selectedFormat int, inputPath string, boxW int) string {
	modalInnerW := 52
	if modalInnerW > boxW-4 {
		modalInnerW = boxW - 4
	}

	titleStyle := lipgloss.NewStyle().Bold(true).Foreground(colorHeader)
	cardStyle := lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		BorderForeground(colorCyan).
		Padding(0, 2).
		Width(modalInnerW).
		Align(lipgloss.Left)

	var content string
	switch state {
	case modalSelectFormat:
		var sb strings.Builder
		sb.WriteString(titleStyle.Render("EXPORT TELEMETRY DATA") + "\n")
		sb.WriteString(styleDim.Render("Select export format:") + "\n")
		for i, name := range FormatNames {
			ext := FormatExtensions[i]
			if i == selectedFormat {
				fmt.Fprintf(&sb, "  %s %s %s\n", styleCyan.Render("▶"), styleCyan.Bold(true).Render(name), styleDim.Render(ext))
			} else {
				fmt.Fprintf(&sb, "    %s %s\n", styleDim.Render(name), styleDim.Render(ext))
			}
		}
		sb.WriteString(styleDim.Render("[↑/↓/1-6] Select  •  [Enter] Next  •  [Esc] Cancel"))
		content = sb.String()
	case modalInputPath:
		var sb strings.Builder
		sb.WriteString(titleStyle.Render("EXPORT DATA - DESTINATION FILE") + "\n")
		fmt.Fprintf(&sb, "%s %s\n", styleDim.Render("Format:"), styleTeal.Render(FormatNames[selectedFormat]))
		sb.WriteString(styleDim.Render("Enter Destination File Path:") + "\n")
		sb.WriteString(styleCyan.Render("> ") + styleHeader.Render(inputPath) + styleCyan.Render("█") + "\n")
		sb.WriteString(styleDim.Render("[Enter] Confirm & Save  •  [Esc] Cancel"))
		content = sb.String()
	}

	return cardStyle.Render(content)
}

// cloneStats creates a safe deep copy of stats.Statistics without copying the internal mutex.
func cloneStats(s *stats.Statistics) *stats.Statistics {
	if s == nil {
		return &stats.Statistics{}
	}
	s.Mu.RLock()
	defer s.Mu.RUnlock()
	return &stats.Statistics{
		Hostname:                  s.Hostname,
		Port:                      s.Port,
		IP:                        s.IP,
		Protocol:                  s.Protocol,
		DestIsIP:                  s.DestIsIP,
		DestWasDown:               s.DestWasDown,
		LocalAddr:                 s.LocalAddr,
		WithTimestamp:             s.WithTimestamp,
		WithSourceAddress:         s.WithSourceAddress,
		WithDiags:                 s.WithDiags,
		TotalSuccessfulProbes:     s.TotalSuccessfulProbes,
		TotalUnsuccessfulProbes:   s.TotalUnsuccessfulProbes,
		OngoingSuccessfulProbes:   s.OngoingSuccessfulProbes,
		OngoingUnsuccessfulProbes: s.OngoingUnsuccessfulProbes,
		LastSuccessfulProbe:       s.LastSuccessfulProbe,
		LastUnsuccessfulProbe:     s.LastUnsuccessfulProbe,
		StartTime:                 s.StartTime,
		EndTime:                   s.EndTime,
		UpTime:                    s.UpTime,
		DownTime:                  s.DownTime,
		TotalUptime:               s.TotalUptime,
		TotalDowntime:             s.TotalDowntime,
		StartOfUptime:             s.StartOfUptime,
		StartOfDowntime:           s.StartOfDowntime,
		LongestUptime:             s.LongestUptime,
		LongestDowntime:           s.LongestDowntime,
		LongestUp:                 s.LongestUp,
		LongestDown:               s.LongestDown,
		HostnameChanges:           slices.Clone(s.HostnameChanges),
		RetriedHostnameLookups:    s.RetriedHostnameLookups,
		RTT:                       slices.Clone(s.RTT),
		LatestRTT:                 s.LatestRTT,
		MinRTT:                    s.MinRTT,
		MaxRTT:                    s.MaxRTT,
		SumRTT:                    s.SumRTT,
		CountRTT:                  s.CountRTT,
		Jitter:                    s.Jitter,
		LatestDiagnostics:         s.LatestDiagnostics,
		LatestDNSTime:             s.LatestDNSTime,
		LatestTCPTime:             s.LatestTCPTime,
		LatestTLSTime:             s.LatestTLSTime,
		LatestTTFB:                s.LatestTTFB,
		LatestHTTPStatus:          s.LatestHTTPStatus,
		LatestCertExpiry:          s.LatestCertExpiry,
		LastFailureReason:         s.LastFailureReason,
		RTTResults:                s.RTTResults,
		HasResults:                s.HasResults,
	}
}

// closeTeaProgram idempotently quits prog once under mu and waits up to 1 second for
// doneCh so shutdown cannot deadlock if the TUI loop exited independently.
func closeTeaProgram(mu *sync.Mutex, closed *bool, prog *tea.Program, doneCh chan struct{}) {
	mu.Lock()
	alreadyClosed := *closed
	if !alreadyClosed {
		*closed = true
	}
	mu.Unlock()

	if !alreadyClosed && prog != nil {
		prog.Quit()
	}
	if doneCh != nil {
		select {
		case <-doneCh:
		case <-time.After(time.Second):
		}
	}
}

// ==================================================
// PUBLIC EXPORTED DASHBOARD PRINTER WRAPPERS
// ==================================================

// DashboardPrinter renders a high-performance, real-time terminal UI dashboard.
type DashboardPrinter struct {
	mu         sync.Mutex
	target     string
	port       uint16
	protocol   string
	stats      *stats.Statistics
	underlying Printer
	prog       *tea.Program
	cancel     context.CancelFunc
	doneCh     chan struct{}
	closed     bool
}

// SetCancel configures the cancellation callback triggered when user exits TUI.
func (d *DashboardPrinter) SetCancel(cancel context.CancelFunc) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.cancel = cancel
}

// NewDashboardPrinter constructs a new live terminal dashboard using Bubble Tea.
func NewDashboardPrinter(target string, port uint16, protocol string, stat *stats.Statistics, underlying ...Printer) *DashboardPrinter {
	var und Printer
	if len(underlying) > 0 {
		und = underlying[0]
	}

	model := newSingleDashboardModel(target, port, protocol, stat)
	p := tea.NewProgram(model, tea.WithAltScreen())

	dp := &DashboardPrinter{
		target:     target,
		port:       port,
		protocol:   protocol,
		stats:      stat,
		underlying: und,
		prog:       p,
		doneCh:     make(chan struct{}),
	}

	go func() {
		defer close(dp.doneCh)
		if _, err := p.Run(); err != nil {
			fmt.Fprintf(os.Stderr, "Dashboard error: %v\n", err)
		}
		// Propagate user-initiated TUI exit (q/Esc/Ctrl+C) to cancel the probing context.
		dp.mu.Lock()
		c := dp.cancel
		dp.mu.Unlock()
		if c != nil {
			c()
		}
	}()

	return dp
}

// Close restores the normal terminal screen buffer and waits for the TUI program to flush exit.
func (d *DashboardPrinter) Close() {
	d.mu.Lock()
	prog, done := d.prog, d.doneCh
	d.mu.Unlock()
	closeTeaProgram(&d.mu, &d.closed, prog, done)
}

// PrintStart displays initial startup info if needed.
func (d *DashboardPrinter) PrintStart(s *stats.Statistics) {}

// PrintProbeSuccess records a probe success and updates the dashboard.
func (d *DashboardPrinter) PrintProbeSuccess(s *stats.Statistics) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed || d.prog == nil {
		return
	}

	// Snapshot stats before handing off to the Bubble Tea goroutine to avoid data races.
	statCopy := cloneStats(s)

	diagStr := ""
	if statCopy.WithDiags {
		diagStr = statCopy.LatestDiagnostics
	}

	d.prog.Send(singleProbeMsg{
		stat:        statCopy,
		isSuccess:   true,
		timestamp:   time.Now(),
		seq:         statCopy.OngoingSuccessfulProbes + statCopy.OngoingUnsuccessfulProbes,
		rtt:         statCopy.LatestRTT,
		ip:          statCopy.IP.String(),
		diagnostics: diagStr,
	})
}

// PrintProbeFailure records a probe failure and updates the dashboard.
func (d *DashboardPrinter) PrintProbeFailure(s *stats.Statistics) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed || d.prog == nil {
		return
	}

	// Snapshot stats before handing off to the Bubble Tea goroutine to avoid data races.
	statCopy := cloneStats(s)

	diagStr := ""
	if statCopy.WithDiags {
		diagStr = statCopy.LatestDiagnostics
	}

	d.prog.Send(singleProbeMsg{
		stat:        statCopy,
		isSuccess:   false,
		failReason:  statCopy.LastFailureReason,
		timestamp:   time.Now(),
		seq:         statCopy.OngoingSuccessfulProbes + statCopy.OngoingUnsuccessfulProbes,
		rtt:         0,
		ip:          statCopy.IP.String(),
		diagnostics: diagStr,
	})
}

// PrintRetryingToResolve stub for interface compliance.
func (d *DashboardPrinter) PrintRetryingToResolve(hostname string) {}

// PrintTotalDownTime stub for interface compliance.
func (d *DashboardPrinter) PrintTotalDownTime(s *stats.Statistics) {}

// PrintStatistics stub for interface compliance.
func (d *DashboardPrinter) PrintStatistics(s *stats.Statistics) {}

// PrintError stub for interface compliance.
func (d *DashboardPrinter) PrintError(format string, args ...any) {}

// Shutdown gracefully ends the TUI dashboard session and prints final statistics.
func (d *DashboardPrinter) Shutdown(s *stats.Statistics) {
	d.Close()
	if s != nil {
		s.SetEndTime(time.Now())
		p := NewColorPrinter()
		PrintStats(p, s)
	}
}

// ==================================================
// MULTI-TARGET FLEET DASHBOARD WRAPPER
// ==================================================

// FleetTarget represents an individual target endpoint monitored in a multi-target fleet session.
type FleetTarget struct {
	Target      string
	Host        string
	Port        uint16
	Protocol    string
	ServiceName string
	Stats       *stats.Statistics
}

// MultiDashboardPrinter implements a live, multi-target concurrent TUI matrix dashboard.
type MultiDashboardPrinter struct {
	mu         sync.Mutex
	targets    []FleetTarget
	underlying Printer
	prog       *tea.Program
	cancel     context.CancelFunc
	doneCh     chan struct{}
	closed     bool
}

// SetCancel configures the cancellation callback triggered when user exits TUI.
func (d *MultiDashboardPrinter) SetCancel(cancel context.CancelFunc) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.cancel = cancel
}

// NewMultiDashboardPrinter constructs a new MultiDashboardPrinter using Bubble Tea.
func NewMultiDashboardPrinter(targets []FleetTarget, underlying ...Printer) *MultiDashboardPrinter {
	var und Printer
	if len(underlying) > 0 {
		und = underlying[0]
	}

	model := newMultiDashboardModel(targets)
	p := tea.NewProgram(model, tea.WithAltScreen())

	mdp := &MultiDashboardPrinter{
		targets:    targets,
		underlying: und,
		prog:       p,
		doneCh:     make(chan struct{}),
	}

	go func() {
		defer close(mdp.doneCh)
		if _, err := p.Run(); err != nil {
			fmt.Fprintf(os.Stderr, "Multi-Dashboard error: %v\n", err)
		}
		// Cancel the shared fleet context when the user exits the TUI.
		mdp.mu.Lock()
		c := mdp.cancel
		mdp.mu.Unlock()
		if c != nil {
			c()
		}
	}()

	return mdp
}

// Close restores the normal terminal screen buffer and waits for TUI teardown.
func (d *MultiDashboardPrinter) Close() {
	d.mu.Lock()
	prog, done := d.prog, d.doneCh
	d.mu.Unlock()
	closeTeaProgram(&d.mu, &d.closed, prog, done)
}

// OnProbe records a live probe event from any concurrent worker and refreshes the fleet dashboard.
func (d *MultiDashboardPrinter) OnProbe(target, proto string, rtt time.Duration, diags string, err error, seq uint, ip ...string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed || d.prog == nil {
		return
	}

	// Use explicit IP when provided; otherwise fall back to the target's resolved Stats IP.
	ipStr := ""
	if len(ip) > 0 && ip[0] != "" {
		ipStr = ip[0]
	} else {
		for _, t := range d.targets {
			if t.Target == target && t.Stats != nil {
				resolved := t.Stats.IPStr()
				if resolved != "" && resolved != "invalid IP" {
					ipStr = resolved
					break
				}
			}
		}
	}

	d.prog.Send(multiProbeMsg{
		target:      target,
		protocol:    proto,
		ip:          ipStr,
		rtt:         rtt,
		diagnostics: diags,
		err:         err,
		seq:         seq,
		timestamp:   time.Now(),
	})
}
