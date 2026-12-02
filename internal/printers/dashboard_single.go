// File: internal/printers/dashboard_single.go
//
// Objectives: Implement the Bubble Tea tea.Model (singleDashboardModel) for live
// single-target probing telemetry, multi-line latency chart rendering, event logging,
// and interactive data export.
// Core Components: singleDashboardModel, newSingleDashboardModel, Init, Update, View.
// Functionality & Data Flow: Initializes from an initial Statistics snapshot and
// current terminal size; Update processes WindowSizeMsg, KeyMsg (quit and two-stage
// export modal), 1-second tickMsg, exportResultMsg, and singleProbeMsg (maintaining
// a 120-sample RTT window, 100-line log ring, and bounded probeHistory). View renders
// a fixed-height bordered dashboard frame that clamps event log lines to avoid scroll.

package printers

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
	"github.com/edsilegx/netping/pkg/stats"
	"github.com/edsilegx/netping/pkg/utils"
	"golang.org/x/term"
)

// ==================================================
// MODEL & CONSTRUCTOR
// ==================================================

// singleDashboardModel holds the Bubble Tea UI state for single-target live probing.
type singleDashboardModel struct {
	target         string
	port           uint16
	protocol       string
	stats          *stats.Statistics
	rawStats       *stats.Statistics
	recentRTTs     []float64
	recentProbes   []string
	probeHistory   []SingleProbeExportRecord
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

// newSingleDashboardModel constructs a singleDashboardModel initialized with a cloned
// stats snapshot and the current stdout terminal dimensions (defaulting to 80x24).
func newSingleDashboardModel(target string, port uint16, protocol string, initialStats *stats.Statistics) *singleDashboardModel {
	st := cloneStats(initialStats)
	w, h, err := term.GetSize(int(os.Stdout.Fd()))
	if err != nil || w <= 0 || h <= 0 {
		w, h = 80, 24
	}

	return &singleDashboardModel{
		target:       target,
		port:         port,
		protocol:     protocol,
		rawStats:     initialStats,
		stats:        st,
		recentRTTs:   make([]float64, 0, 100),
		recentProbes: make([]string, 0, 100),
		probeHistory: make([]SingleProbeExportRecord, 0, 200),
		startTime:    time.Now(),
		width:        w,
		height:       h,
	}
}

// ==================================================
// BUBBLE TEA LIFECYCLE
// ==================================================

// Init starts the 1-second tick timer that keeps elapsed duration and flash messages fresh.
func (m *singleDashboardModel) Init() tea.Cmd {
	return tea.Tick(time.Second, func(t time.Time) tea.Msg {
		return tickMsg(t)
	})
}

// Update handles terminal resizes, keyboard shortcuts, export modal state transitions,
// export completion notifications, timer ticks, and incoming singleProbeMsg updates.
func (m *singleDashboardModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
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
				m.inputPath = GenerateDefaultExportPath(false, ExportFormat(m.selectedFormat))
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
					m.inputPath = GenerateDefaultExportPath(false, ExportFormat(m.selectedFormat))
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
				// Capture immutable copies of stats and history before running disk I/O off the UI thread.
				target := m.target
				port := m.port
				proto := m.protocol
				statCopy := cloneStats(m.stats)
				historyCopy := slices.Clone(m.probeHistory)
				fmtIdx := ExportFormat(m.selectedFormat)
				destPath := m.inputPath
				m.modalState = modalNone
				m.flashMsg = styleDim.Render("Saving export...")
				m.flashTime = time.Now()
				return m, func() tea.Msg {
					err := ExportSingleTarget(target, port, proto, statCopy, historyCopy, fmtIdx, destPath)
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
			m.inputPath = GenerateDefaultExportPath(false, ExportFormat(0))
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

	case singleProbeMsg:
		m.stats = cloneStats(msg.stat)
		rttVal := float64(msg.rtt)
		if !msg.isSuccess {
			rttVal = 0
		}
		// Keep a sliding window of the latest 120 RTT samples for bar-chart rendering.
		m.recentRTTs = append(m.recentRTTs, rttVal)
		if len(m.recentRTTs) > 120 {
			m.recentRTTs = m.recentRTTs[1:]
		}

		var dnsMs, tcpMs, tlsMs, ttfbMs float64
		var httpStatus int
		if msg.stat != nil {
			dnsMs = float64(msg.stat.LatestDNSTime.Microseconds()) / 1000.0
			tcpMs = float64(msg.stat.LatestTCPTime.Microseconds()) / 1000.0
			tlsMs = float64(msg.stat.LatestTLSTime.Microseconds()) / 1000.0
			ttfbMs = float64(msg.stat.LatestTTFB.Microseconds()) / 1000.0
			httpStatus = msg.stat.LatestHTTPStatus
		}

		m.probeHistory = appendProbeHistory(m.probeHistory, SingleProbeExportRecord{
			Timestamp:   msg.timestamp,
			Seq:         msg.seq,
			Target:      m.target,
			Port:        m.port,
			Protocol:    m.protocol,
			IP:          msg.ip,
			IsSuccess:   msg.isSuccess,
			RTTMs:       float64(msg.rtt),
			DNSTimeMs:   dnsMs,
			TCPTimeMs:   tcpMs,
			TLSTimeMs:   tlsMs,
			TTFBMs:      ttfbMs,
			HTTPStatus:  httpStatus,
			Diagnostics: msg.diagnostics,
			Error:       msg.failReason,
		})

		var line string
		if msg.isSuccess {
			cleanDiag := utils.SanitizeSingleLine(msg.diagnostics)
			line = fmt.Sprintf("%s %s %s %s%s %s%s",
				styleGreen.Render("●"),
				styleDim.Render(fmt.Sprintf("[%s]", msg.timestamp.Format("15:04:05"))),
				styleDim.Render(fmt.Sprintf("Seq=%-4d", msg.seq)),
				styleDim.Render("RTT="),
				styleValue.Render(fmt.Sprintf("%6.2f ms", msg.rtt)),
				styleDim.Render("IP="),
				styleDim.Render(msg.ip),
			)
			if cleanDiag != "" && msg.stat.WithDiags {
				line += fmt.Sprintf(" %s %s", styleDim.Render("│"), styleCyan.Render(cleanDiag))
			}
		} else {
			errMsg := msg.failReason
			if errMsg == "" {
				errMsg = "Timeout"
			}
			cleanErr := utils.SanitizeSingleLine(errMsg)
			line = fmt.Sprintf("%s %s %s %s",
				styleRed.Render("×"),
				styleDim.Render(fmt.Sprintf("[%s]", msg.timestamp.Format("15:04:05"))),
				styleDim.Render(fmt.Sprintf("Seq=%-4d", msg.seq)),
				styleRed.Render(fmt.Sprintf("Error: %s", cleanErr)),
			)
		}

		m.recentProbes = append(m.recentProbes, line)
		if len(m.recentProbes) > 100 {
			m.recentProbes = m.recentProbes[1:]
		}
		return m, nil
	}

	return m, nil
}

// ==================================================
// VIEW RENDERING
// ==================================================

// View renders the single-target dashboard frame, enforcing minimum viewport bounds and
// clamping the probe event log height so the outer box never overflows the terminal.
func (m *singleDashboardModel) View() string {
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

	// Guard against narrow/short viewports where multi-column cards and charts would wrap and scroll.
	if w < 60 || h < 12 {
		warnStyle := lipgloss.NewStyle().
			Border(lipgloss.RoundedBorder()).
			BorderForeground(colorRed).
			Padding(0, 1).
			Width(min(w-2, 50))
		content := fmt.Sprintf("%s\n%s",
			styleRed.Render(fmt.Sprintf("⚠ Window too small (%dx%d)", w, h)),
			styleDim.Render("Resize terminal to >= 60x12"),
		)
		return warnStyle.Render(content)
	}

	boxW := w - 2
	innerW := boxW - 2
	if innerW < 40 {
		innerW = 40
	}

	// 1. Header Line
	elapsed := time.Since(m.startTime).Round(time.Second)
	targetDisplay := fmt.Sprintf("%s:%d", m.target, m.port)
	headerLeft := styleHeader.Render("NETPING DASHBOARD")
	headerMid := fmt.Sprintf("%s %s   %s %s",
		styleDim.Render("Target:"), styleCyan.Render(targetDisplay),
		styleDim.Render("Proto:"), styleTeal.Render(m.protocol),
	)
	headerRight := fmt.Sprintf("%s %s", styleDim.Render("Elapsed:"), styleDim.Render(elapsed.String()))
	headerContent := ansi.Truncate(fmt.Sprintf("%s  %s  %s", headerLeft, headerMid, headerRight), innerW, "")

	// 2. Metrics Rows
	total := m.stats.TotalSuccessfulProbes + m.stats.TotalUnsuccessfulProbes
	succ := m.stats.TotalSuccessfulProbes
	fail := m.stats.TotalUnsuccessfulProbes
	lossRatio := float64(0)
	if total > 0 {
		lossRatio = float64(fail) / float64(total) * 100.0
	}
	res := CalcMinAvgMaxRttTime(m.stats.RTT)

	lossStyle := styleGreen
	if fail > 0 {
		lossStyle = styleRed
	}

	// 4 separators of " │ " = 3 chars each = 12 chars total.
	// colW must satisfy: 5*colW + 12 <= innerW
	colW := (innerW - 12) / 5
	if colW < 8 {
		colW = 8
	}

	cardStyle := lipgloss.NewStyle().Width(colW).Align(lipgloss.Left)

	// Row 1 Cards
	cProbes := cardStyle.Render(fmt.Sprintf("%s %s", styleDim.Render("Probes:"), styleValue.Render(fmt.Sprintf("%d", total))))
	cSucc := cardStyle.Render(fmt.Sprintf("%s %s", styleDim.Render("Success:"), styleGreen.Render(fmt.Sprintf("%d", succ))))
	cFail := cardStyle.Render(fmt.Sprintf("%s %s", styleDim.Render("Failed:"), styleRed.Render(fmt.Sprintf("%d", fail))))
	cLoss := cardStyle.Render(fmt.Sprintf("%s %s", styleDim.Render("Loss:"), lossStyle.Render(fmt.Sprintf("%.1f%%", lossRatio))))
	cJit := cardStyle.Render(fmt.Sprintf("%s %s", styleDim.Render("Jit:"), styleValue.Render(fmt.Sprintf("%.2fms", res.Jitter))))

	sep := lipgloss.NewStyle().Foreground(colorDivider).Render("│")
	row1 := ansi.Truncate(lipgloss.JoinHorizontal(lipgloss.Top, cProbes, " "+sep+" ", cSucc, " "+sep+" ", cFail, " "+sep+" ", cLoss, " "+sep+" ", cJit), innerW, "")

	// Row 2 Cards
	cMin := cardStyle.Render(fmt.Sprintf("%s %s", styleDim.Render("Min:"), styleValue.Render(fmt.Sprintf("%.2fms", res.Min))))
	cAvg := cardStyle.Render(fmt.Sprintf("%s %s", styleDim.Render("Avg:"), styleValue.Render(fmt.Sprintf("%.2fms", res.Average))))
	cMax := cardStyle.Render(fmt.Sprintf("%s %s", styleDim.Render("Max:"), styleValue.Render(fmt.Sprintf("%.2fms", res.Max))))
	cP95 := cardStyle.Render(fmt.Sprintf("%s %s", styleDim.Render("P95:"), styleAmber.Render(fmt.Sprintf("%.2fms", res.P95))))
	cP99 := cardStyle.Render(fmt.Sprintf("%s %s", styleDim.Render("P99:"), styleAmber.Render(fmt.Sprintf("%.2fms", res.P99))))

	row2 := ansi.Truncate(lipgloss.JoinHorizontal(lipgloss.Top, cMin, " "+sep+" ", cAvg, " "+sep+" ", cMax, " "+sep+" ", cP95, " "+sep+" ", cP99), innerW, "")

	// 3. Diagnostics row (optional, wrapped cleanly at segment boundaries)
	var diagBlock string
	if m.stats.WithDiags && m.stats.LatestDiagnostics != "" {
		cleanDiags := utils.SanitizeSingleLine(m.stats.LatestDiagnostics)
		parts := strings.Split(cleanDiags, " │ ")
		var lines []string
		hdr := styleDim.Render("DIAGS:")
		currentLine := hdr
		currentLen := lipgloss.Width(hdr)
		indent := strings.Repeat(" ", currentLen+1)
		indentLen := len(indent)

		for _, part := range parts {
			partTrim := strings.TrimSpace(part)
			if partTrim == "" {
				continue
			}
			partLen := lipgloss.Width(partTrim)
			// Wrap onto a new indented line only at segment boundaries to keep ANSI colors intact.
			if currentLen+partLen+3 > innerW && currentLine != hdr {
				lines = append(lines, ansi.Truncate(currentLine, innerW, ""))
				currentLine = indent + styleCyan.Render(partTrim)
				currentLen = indentLen + partLen
			} else {
				if currentLine == hdr {
					currentLine += " " + styleCyan.Render(partTrim)
					currentLen += 1 + partLen
				} else {
					currentLine += styleDim.Render(" │ ") + styleCyan.Render(partTrim)
					currentLen += 3 + partLen
				}
			}
		}
		if currentLine != "" {
			lines = append(lines, ansi.Truncate(currentLine, innerW, ""))
		}
		diagBlock = strings.Join(lines, "\n")
	}

	// 4. Bar Chart
	chartW := innerW - 10
	if chartW < 20 {
		chartW = 20
	}
	chartH := 5

	var graphStr string
	if len(m.recentRTTs) > 0 {
		graphStr = renderMultiLineBarChart(m.recentRTTs, chartW, chartH)
	} else {
		graphStr = styleDim.Render("  Awaiting probe samples...")
	}
	graphTitle := ansi.Truncate(fmt.Sprintf("%s %s", styleHeader.Render("REAL-TIME LATENCY BARS (ms)"), styleDim.Render(fmt.Sprintf("(Last %d probes)", chartW))), innerW, "")

	// 5. Recent Event Log
	logTitle := ansi.Truncate(styleHeader.Render("RECENT PROBE EVENT LOG"), innerW, "")

	dividerLine := ansi.Truncate(lipgloss.NewStyle().Foreground(colorDivider).Render(strings.Repeat("─", innerW)), innerW, "")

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
			row1,
			row2,
		}

		if diagBlock != "" {
			blocks = append(blocks, dividerLine, diagBlock)
		}

		blocks = append(blocks,
			dividerLine,
			graphTitle,
			graphStr,
			dividerLine,
			logTitle,
		)

		// Calculate remaining lines for event log.
		// Budget: box uses (fixedLines + 2 borders + availLogLines) lines,
		// plus 1 footer line, plus 1 safety line = h - 4 total inner lines max.
		fixedLines := lipgloss.Height(strings.Join(blocks, "\n"))
		availLogLines := (h - 4) - fixedLines
		if availLogLines < 0 {
			availLogLines = 0
		}

		logSlice := m.recentProbes
		if len(logSlice) > availLogLines {
			logSlice = logSlice[len(logSlice)-availLogLines:]
		}

		for i := 0; i < availLogLines; i++ {
			if i < len(logSlice) {
				cleanLog := utils.SanitizeSingleLine(logSlice[i])
				blocks = append(blocks, ansi.Truncate(cleanLog, innerW, "…"))
			} else {
				blocks = append(blocks, "")
			}
		}
	}

	innerBody := strings.Join(blocks, "\n")

	// No MaxHeight: inner content is already clamped above so the bottom border always renders.
	outerBox := lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		BorderForeground(colorBorder).
		Padding(0, 1).
		Width(boxW).
		Render(innerBody)

	footerHelp := fmt.Sprintf("%s  %s  %s", styleDim.Render("Press s to save/export data"), styleDim.Render("│"), styleDim.Render("Press Ctrl+C or q to stop probing and view final report."))
	if m.flashMsg != "" && time.Since(m.flashTime) < 4*time.Second {
		footerHelp = fmt.Sprintf("%s   %s", m.flashMsg, footerHelp)
	}
	footerHelp = ansi.Truncate(footerHelp, w-2, "")
	return lipgloss.JoinVertical(lipgloss.Left, outerBox, footerHelp)
}
