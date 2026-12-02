// File: internal/printers/dashboard_multi.go
//
// Objectives: Implement the Bubble Tea tea.Model (multiDashboardModel) for concurrent
// multi-target fleet monitoring, per-target sparklines, optional fleet latency bar
// waveforms, live event streaming, and interactive export.
// Core Components: multiDashboardModel, newMultiDashboardModel, Init, Update, View.
// Functionality & Data Flow: Computes per-target badge sizing and terminal dimensions
// on startup; Update handles window resizes, two-stage export modal keystrokes, 1s
// ticks, exportResultMsg, and multiProbeMsg (updating per-target 100-sample RTT
// windows, bounded probeHistory, and 100-line recentLogs). View renders the fleet
// metrics table using thread-safe Stats.View() snapshots, appends latency bars when
// terminal height >= 24, and clamps event stream rows to prevent terminal scrolling.

package printers

import (
	"fmt"
	"net"
	"os"
	"slices"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
	"github.com/edsilegx/netping/pkg/utils"
	"golang.org/x/term"
)

// ==================================================
// MODEL & CONSTRUCTOR
// ==================================================

// multiDashboardModel holds the Bubble Tea UI state for concurrent fleet probing.
type multiDashboardModel struct {
	targets        []FleetTarget
	targetRTTs     map[string][]float64
	recentLogs     []string
	probeHistory   []SingleProbeExportRecord
	badgeWidth     int
	startTime      time.Time
	width          int
	height         int
	quitting       bool
	modalState     modalState
	selectedFormat int
	inputPath      string
	flashMsg       string
	flashTime      time.Time
}

// newMultiDashboardModel constructs a multiDashboardModel sized to the current terminal
// (defaulting to 80x24) and precomputes badgeWidth from the longest target label.
func newMultiDashboardModel(targets []FleetTarget) *multiDashboardModel {
	w, h, err := term.GetSize(int(os.Stdout.Fd()))
	if err != nil || w <= 0 || h <= 0 {
		w, h = 80, 24
	}

	maxBadgeW := 36
	for _, t := range targets {
		proto := strings.ToUpper(t.Protocol)
		if proto == "" {
			proto = "TCP"
		}
		ipStr := ""
		if t.Stats != nil {
			resolved := t.Stats.IPStr()
			if resolved != "" && resolved != "invalid IP" {
				ipStr = resolved
			}
		}
		raw := fmt.Sprintf("[%s %s, %s]", t.Target, ipStr, proto)
		if len(raw) > maxBadgeW {
			maxBadgeW = len(raw)
		}
	}

	return &multiDashboardModel{
		targets:      targets,
		targetRTTs:   make(map[string][]float64),
		recentLogs:   make([]string, 0, 100),
		probeHistory: make([]SingleProbeExportRecord, 0, 500),
		badgeWidth:   maxBadgeW + 2,
		startTime:    time.Now(),
		width:        w,
		height:       h,
	}
}

// ==================================================
// BUBBLE TEA LIFECYCLE
// ==================================================

// Init starts the 1-second tick timer for elapsed-time and flash-message updates.
func (m *multiDashboardModel) Init() tea.Cmd {
	return tea.Tick(time.Second, func(t time.Time) tea.Msg {
		return tickMsg(t)
	})
}

// Update processes terminal resizes, keyboard shortcuts, export modal interactions,
// asynchronous export results, timer ticks, and concurrent multiProbeMsg probe events.
func (m *multiDashboardModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
		return m, nil

	case tea.KeyMsg:
		if m.modalState == modalSelectFormat {
			switch msg.Type {
			case tea.KeyEsc, tea.KeyCtrlC:
				m.modalState = modalNone
				return m, nil
			case tea.KeyUp:
				m.selectedFormat = (m.selectedFormat + len(FormatNames) - 1) % len(FormatNames)
				return m, nil
			case tea.KeyDown:
				m.selectedFormat = (m.selectedFormat + 1) % len(FormatNames)
				return m, nil
			case tea.KeyEnter:
				m.modalState = modalInputPath
				m.inputPath = GenerateDefaultExportPath(true, ExportFormat(m.selectedFormat))
				return m, nil
			default:
				s := msg.String()
				switch s {
				case "k", "K":
					m.selectedFormat = (m.selectedFormat + len(FormatNames) - 1) % len(FormatNames)
					return m, nil
				case "j", "J":
					m.selectedFormat = (m.selectedFormat + 1) % len(FormatNames)
					return m, nil
				case "1", "2", "3", "4", "5", "6":
					idx := int(s[0] - '1')
					m.selectedFormat = idx
					m.modalState = modalInputPath
					m.inputPath = GenerateDefaultExportPath(true, ExportFormat(m.selectedFormat))
					return m, nil
				case "q", "Q", "esc":
					m.modalState = modalNone
					return m, nil
				}
			}
			return m, nil
		}

		if m.modalState == modalInputPath {
			switch msg.Type {
			case tea.KeyEsc, tea.KeyCtrlC:
				m.modalState = modalNone
				return m, nil
			case tea.KeyEnter:
				// Snapshot target slice and probe history before exporting in a background tea.Cmd.
				targetsCopy := make([]FleetTarget, len(m.targets))
				copy(targetsCopy, m.targets)
				historyCopy := slices.Clone(m.probeHistory)
				startTime := m.startTime
				fmtIdx := ExportFormat(m.selectedFormat)
				destPath := m.inputPath
				m.modalState = modalNone
				m.flashMsg = styleDim.Render("Saving export...")
				m.flashTime = time.Now()
				return m, func() tea.Msg {
					err := ExportMultiTarget(targetsCopy, startTime, historyCopy, fmtIdx, destPath)
					return exportResultMsg{err: err, path: destPath}
				}
			case tea.KeyBackspace:
				if len(m.inputPath) > 0 {
					m.inputPath = m.inputPath[:len(m.inputPath)-1]
				}
				return m, nil
			default:
				if len(msg.Runes) > 0 {
					m.inputPath += string(msg.Runes)
				}
				return m, nil
			}
		}

		if msg.Type == tea.KeyCtrlC || msg.Type == tea.KeyEsc {
			m.quitting = true
			return m, tea.Quit
		}
		switch msg.String() {
		case "ctrl+c", "q", "Q", "esc":
			m.quitting = true
			return m, tea.Quit
		case "s", "S":
			m.modalState = modalSelectFormat
			m.selectedFormat = 0
			m.inputPath = GenerateDefaultExportPath(true, ExportFormat(0))
			return m, nil
		}

	case exportResultMsg:
		if msg.err != nil {
			m.flashMsg = styleRed.Render(fmt.Sprintf("✖ Export failed: %s", msg.err.Error()))
		} else {
			m.flashMsg = styleGreen.Render(fmt.Sprintf("✔ Saved to %s", msg.path))
		}
		m.flashTime = time.Now()
		return m, nil

	case tickMsg:
		return m, tea.Tick(time.Second, func(t time.Time) tea.Msg {
			return tickMsg(t)
		})

	case multiProbeMsg:
		target := msg.target
		protoDisplay := strings.ToUpper(msg.protocol)
		if protoDisplay == "" {
			protoDisplay = "TCP"
		}

		h, p, err := net.SplitHostPort(target)
		if err != nil {
			h = target
			p = ""
		}
		portFormatted := ""
		if p != "" {
			portFormatted = ":" + p
		}

		var icon string
		if msg.err == nil {
			icon = styleGreen.Render("●")
		} else {
			icon = styleRed.Render("×")
		}

		ts := styleDim.Render(fmt.Sprintf("[%s]", msg.timestamp.Format("15:04:05")))
		seq := styleDim.Render(fmt.Sprintf("Seq=%-4d", msg.seq))

		maxTargetW := 22
		for _, t := range m.targets {
			if len(t.Target) > maxTargetW {
				maxTargetW = len(t.Target)
			}
		}
		targetText := fmt.Sprintf("%s%s", h, styleCyan.Render(portFormatted))
		targetCell := ansi.Truncate(targetText, maxTargetW+2, "")
		if pad := (maxTargetW + 2) - lipgloss.Width(targetCell); pad > 0 {
			targetCell += strings.Repeat(" ", pad)
		}

		protoCell := styleTeal.Render(fmt.Sprintf("%-7s", ansi.Truncate(protoDisplay, 7, "")))
		divider := styleDim.Render("│")

		var valueCell string
		rttValMs := float64(0)
		isSucc := msg.err == nil
		errReason := ""
		if msg.err == nil {
			rttValMs = float64(msg.rtt.Seconds() * 1000)
			m.targetRTTs[target] = append(m.targetRTTs[target], rttValMs)
			rttContent := fmt.Sprintf("%s%s", styleDim.Render("RTT="), styleValue.Render(fmt.Sprintf("%6.2f ms", rttValMs)))
			valueCell = rttContent
		} else {
			m.targetRTTs[target] = append(m.targetRTTs[target], 0)
			errMsg := msg.err.Error()
			errReason = errMsg
			// Strip wrapped error prefixes to keep the fixed 13-cell error column readable.
			if idx := strings.LastIndex(errMsg, ": "); idx != -1 {
				errMsg = errMsg[idx+2:]
			}
			cleanErr := utils.SanitizeSingleLine(errMsg)
			cleanErr = ansi.Truncate(cleanErr, 13, "…")
			if pad := 13 - lipgloss.Width(cleanErr); pad > 0 {
				cleanErr += strings.Repeat(" ", pad)
			}
			valueCell = styleRed.Render(cleanErr)
		}

		m.probeHistory = appendProbeHistory(m.probeHistory, SingleProbeExportRecord{
			Timestamp:   msg.timestamp,
			Seq:         msg.seq,
			Target:      msg.target,
			Protocol:    protoDisplay,
			IP:          msg.ip,
			IsSuccess:   isSucc,
			RTTMs:       rttValMs,
			Diagnostics: msg.diagnostics,
			Error:       errReason,
		})

		var ipSection string
		if msg.ip != "" && msg.ip != "-" {
			ipSection = fmt.Sprintf("  %s%s", styleDim.Render("IP="), styleDim.Render(msg.ip))
		}

		var diagSection string
		if msg.diagnostics != "" {
			cleanDiag := utils.SanitizeSingleLine(msg.diagnostics)
			diagSection = fmt.Sprintf("  %s %s", styleDim.Render("│"), styleCyan.Render(cleanDiag))
		}

		logLine := fmt.Sprintf("%s %s %s %s %s %s  %s%s%s", icon, ts, seq, targetCell, protoCell, divider, valueCell, ipSection, diagSection)

		if len(m.targetRTTs[target]) > 100 {
			m.targetRTTs[target] = m.targetRTTs[target][1:]
		}

		m.recentLogs = append(m.recentLogs, logLine)
		if len(m.recentLogs) > 100 {
			m.recentLogs = m.recentLogs[1:]
		}
		return m, nil
	}

	return m, nil
}

// ==================================================
// VIEW RENDERING
// ==================================================

// View renders the fleet matrix table, optional per-target latency bars (when height >= 24),
// and a height-clamped probe event stream inside a bordered frame.
func (m *multiDashboardModel) View() string {
	if m.quitting {
		return ""
	}

	w := m.width
	h := m.height
	if w <= 0 {
		w = 80
	}
	if h <= 0 {
		h = 24
	}

	// Scale minimum required terminal height dynamically with fleet size.
	minH := 16
	if len(m.targets) > 2 {
		minH = 14 + len(m.targets)*2
	}
	if w < 70 || h < minH {
		warnStyle := lipgloss.NewStyle().
			Border(lipgloss.RoundedBorder()).
			BorderForeground(colorRed).
			Padding(0, 1).
			Width(min(w-2, 60))
		content := fmt.Sprintf("%s\n%s",
			styleRed.Render(fmt.Sprintf("⚠ Window too small (%dx%d)", w, h)),
			styleDim.Render(fmt.Sprintf("Resize terminal to >= 70x%d", minH)),
		)
		return warnStyle.Render(content)
	}

	boxW := w - 2
	innerW := boxW - 2
	if innerW < 50 {
		innerW = 50
	}

	elapsed := time.Since(m.startTime).Round(time.Second)

	headerLeft := styleHeader.Render("NETPING FLEET DASHBOARD")
	headerMid := fmt.Sprintf("%s %s", styleDim.Render("Targets:"), styleCyan.Render(fmt.Sprintf("%d", len(m.targets))))
	headerRight := fmt.Sprintf("%s %s", styleDim.Render("Elapsed:"), styleDim.Render(elapsed.String()))
	headerContent := ansi.Truncate(fmt.Sprintf("%s   %s   %s", headerLeft, headerMid, headerRight), innerW, "")

	dividerLine := ansi.Truncate(lipgloss.NewStyle().Foreground(colorDivider).Render(strings.Repeat("─", innerW)), innerW, "")

	maxTargetLen := 20
	for _, t := range m.targets {
		if len(t.Target) > maxTargetLen {
			maxTargetLen = len(t.Target)
		}
	}
	targetColW := maxTargetLen + 2
	if targetColW < 22 {
		targetColW = 22
	}
	if targetColW > 36 {
		targetColW = 36
	}

	// Allocate sparkline width from remaining horizontal space after fixed metric columns.
	fixedMetricsW := 5 + 8 + 5 + 5 + 1 + 5 + 1 + 6 + 5 + 8 + 1 + 8 + 1 + 8 + 5
	sparkColW := innerW - targetColW - fixedMetricsW
	if sparkColW < 10 {
		sparkColW = 10
		targetColW = innerW - fixedMetricsW - sparkColW
		if targetColW < 18 {
			targetColW = 18
		}
	}

	sep := styleDim.Render("  │  ")
	tableHdr := fmt.Sprintf("%-*s%s%-8s%s%5s %5s %6s%s%8s %8s %8s%s%-*s",
		targetColW, "TARGET",
		sep,
		"PROTOCOL",
		sep,
		"SENT", "RECV", "LOSS%",
		sep,
		"LAST ms", "AVG ms", "MAX ms",
		sep,
		sparkColW, "SPARKLINE (RECENT)")
	styledTableHdr := ansi.Truncate(styleHeader.Render(tableHdr), innerW, "")

	var tableRows []string
	tableRows = append(tableRows, styledTableHdr, dividerLine)

	for _, t := range m.targets {
		v := t.Stats.View()
		total := v.TotalSuccessfulProbes + v.TotalUnsuccessfulProbes
		succ := v.TotalSuccessfulProbes
		loss := float64(0)
		if total > 0 {
			loss = float64(v.TotalUnsuccessfulProbes) / float64(total) * 100.0
		}
		latest := v.LatestRTT
		rttRes := CalcMinAvgMaxRttTime(v.RTT)

		protoDisplay := strings.ToUpper(t.Protocol)
		if protoDisplay == "" {
			protoDisplay = "TCP"
		}

		lossColor := styleGreen
		if loss > 0 {
			lossColor = styleRed
		}

		targetName := t.Target
		if len(targetName) > targetColW {
			targetName = targetName[:targetColW-3] + "..."
		}

		spark := renderSparklineTrend(m.targetRTTs[t.Target], sparkColW)

		rowStr := fmt.Sprintf("%-*s%s%-8s%s%5d %s %s%s%s %8.2f %8.2f%s%s",
			targetColW, targetName,
			sep,
			styleTeal.Render(fmt.Sprintf("%-8s", protoDisplay)),
			sep,
			total,
			styleGreen.Render(fmt.Sprintf("%5d", succ)),
			lossColor.Render(fmt.Sprintf("%5.1f%%", loss)),
			sep,
			styleValue.Render(fmt.Sprintf("%8.2f", latest)),
			rttRes.Average,
			rttRes.Max,
			sep,
			spark,
		)
		tableRows = append(tableRows, ansi.Truncate(rowStr, innerW, ""))
	}

	var blocks []string
	if m.modalState != modalNone {
		blocks = []string{
			headerContent,
			dividerLine,
			renderExportModal(m.modalState, m.selectedFormat, m.inputPath, boxW),
		}
	} else {
		blocks = []string{
			headerContent,
			dividerLine,
			strings.Join(tableRows, "\n"),
		}
		// Show per-target latency bars only when vertical space allows (h >= 24).
		showWaveform := h >= 24
		if showWaveform {
			blocks = append(blocks, dividerLine)
			chartPlotW := innerW - (targetColW + 12)
			if chartPlotW < 20 {
				chartPlotW = 20
			}
			blocks = append(blocks, ansi.Truncate(fmt.Sprintf("%s %s", styleHeader.Render("REAL-TIME FLEET LATENCY BARS (ms)"), styleDim.Render(fmt.Sprintf("(Last %d probes)", chartPlotW))), innerW, ""))
			for _, t := range m.targets {
				rtts := m.targetRTTs[t.Target]
				spark := renderLatencyBars(rtts, chartPlotW)
				protoDisplay := strings.ToUpper(t.Protocol)
				if protoDisplay == "" {
					protoDisplay = "TCP"
				}
				targetName := t.Target
				if len(targetName) > targetColW {
					targetName = targetName[:targetColW-3] + "..."
				}
				targetLabel := fmt.Sprintf("%s %s", styleCyan.Render(fmt.Sprintf("%-*s", targetColW, targetName)), styleTeal.Render(fmt.Sprintf("%-8s", protoDisplay)))
				blocks = append(blocks, ansi.Truncate(fmt.Sprintf("%s %s", targetLabel, spark), innerW, ""))
			}
		}

		blocks = append(blocks, dividerLine, ansi.Truncate(styleHeader.Render("RECENT PROBE EVENT STREAM"), innerW, ""))

		// Clamp event stream lines to remaining rows (h - 4) so the outer frame never scrolls.
		fixedLines := lipgloss.Height(strings.Join(blocks, "\n"))
		availLogs := (h - 4) - fixedLines
		if availLogs < 0 {
			availLogs = 0
		}

		logSlice := m.recentLogs
		if len(logSlice) > availLogs {
			logSlice = logSlice[len(logSlice)-availLogs:]
		}

		for i := 0; i < availLogs; i++ {
			if i < len(logSlice) {
				cleanLog := utils.SanitizeSingleLine(logSlice[i])
				blocks = append(blocks, ansi.Truncate(cleanLog, innerW, "…"))
			} else {
				blocks = append(blocks, "")
			}
		}
	}

	innerBody := strings.Join(blocks, "\n")
	outerBox := lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		BorderForeground(colorBorder).
		Padding(0, 1).
		Width(boxW).
		Render(innerBody)

	footerHelp := fmt.Sprintf("%s  %s  %s", styleDim.Render("Press s to save/export data"), styleDim.Render("│"), styleDim.Render("Press Ctrl+C or q to stop probing and view comparative fleet summary."))
	if m.flashMsg != "" && time.Since(m.flashTime) < 4*time.Second {
		footerHelp = fmt.Sprintf("%s   %s", m.flashMsg, footerHelp)
	}
	footerHelp = ansi.Truncate(footerHelp, w-2, "")
	return lipgloss.JoinVertical(lipgloss.Left, outerBox, footerHelp)
}
