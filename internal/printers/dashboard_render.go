package printers

import (
	"fmt"
	"os"
	"runtime"
	"strings"

	"github.com/charmbracelet/lipgloss"
)

var (
	modernSparkBlocks = []rune{'\u2581', '\u2582', '\u2583', '\u2584', '\u2585', '\u2586', '\u2587', '\u2588'}
	legacySparkBlocks = []rune{'_', '\u2584', '\u2588'}
)

// shouldUseCompatGlyphs returns true if compatibility 3-level glyphs are explicitly requested
// (via NETPING_LEGACY_CONSOLE=1 across any OS) or if auto-detected
// on Windows inside legacy conhost (e.g. cmd.exe) lacking modern fractional block glyph support.
func shouldUseCompatGlyphs() bool {
	if os.Getenv("NETPING_LEGACY_CONSOLE") == "1" {
		return true
	}
	if runtime.GOOS != "windows" {
		return false
	}
	if os.Getenv("NETPING_LEGACY_CONSOLE") == "0" {
		return false
	}
	if os.Getenv("WT_SESSION") != "" ||
		os.Getenv("WT_PROFILE_ID") != "" ||
		os.Getenv("TERM_PROGRAM") != "" ||
		os.Getenv("TERMINAL_EMULATOR") != "" ||
		os.Getenv("ConEmuPID") != "" ||
		os.Getenv("WEZTERM_PANE") != "" ||
		os.Getenv("ALACRITTY_LOG") != "" ||
		os.Getenv("MSYSTEM") != "" {
		return false
	}
	term := os.Getenv("TERM")
	if term != "" && (strings.Contains(term, "xterm") || strings.Contains(term, "256color") || strings.Contains(term, "alacritty")) {
		return false
	}
	return true
}

func getSparkBlocks() []rune {
	if shouldUseCompatGlyphs() {
		return legacySparkBlocks
	}
	return modernSparkBlocks
}

func renderLatencyBars(rtts []float64, width int) string {
	if width <= 0 {
		return ""
	}
	dataLen := len(rtts)
	slice := rtts
	if dataLen > width {
		slice = rtts[dataLen-width:]
	}

	maxVal := float64(10.0)
	for _, v := range slice {
		if v > maxVal {
			maxVal = v
		}
	}

	blocks := getSparkBlocks()
	var b strings.Builder
	pad := width - len(slice)
	for i := 0; i < pad; i++ {
		b.WriteRune(' ')
	}

	for _, v := range slice {
		if v <= 0 {
			b.WriteString(styleRed.Render("."))
			continue
		}
		idx := int((v / maxVal) * float64(len(blocks)-1))
		if idx >= len(blocks) {
			idx = len(blocks) - 1
		}
		if idx < 0 {
			idx = 0
		}
		st := styleCyan
		if v >= 150 {
			st = styleRed
		} else if v >= 50 {
			st = styleAmber
		}
		b.WriteString(st.Render(string(blocks[idx])))
	}

	return b.String()
}

func renderSparklineTrend(rtts []float64, width int) string {
	if width <= 0 {
		return ""
	}
	dataLen := len(rtts)
	slice := rtts
	if dataLen > width {
		slice = rtts[dataLen-width:]
	}

	var minVal, maxVal float64
	hasValid := false
	for _, v := range slice {
		if v > 0 {
			if !hasValid {
				minVal = v
				maxVal = v
				hasValid = true
			} else {
				if v < minVal {
					minVal = v
				}
				if v > maxVal {
					maxVal = v
				}
			}
		}
	}

	rangeVal := maxVal - minVal
	if rangeVal == 0 {
		rangeVal = 1.0
	}

	blocks := getSparkBlocks()
	var b strings.Builder
	pad := width - len(slice)
	for i := 0; i < pad; i++ {
		b.WriteRune(' ')
	}

	for _, v := range slice {
		if v <= 0 {
			b.WriteString(styleRed.Render("."))
			continue
		}
		var idx int
		if maxVal == minVal {
			idx = len(blocks) / 2
		} else {
			idx = int(((v - minVal) / rangeVal) * float64(len(blocks)-1))
		}
		if idx >= len(blocks) {
			idx = len(blocks) - 1
		}
		if idx < 0 {
			idx = 0
		}
		st := styleCyan
		if v >= 150 {
			st = styleRed
		} else if v >= 50 {
			st = styleAmber
		}
		b.WriteString(st.Render(string(blocks[idx])))
	}

	return b.String()
}

func renderMultiLineBarChart(rtts []float64, plotWidth, height int) string {
	if height < 3 {
		height = 5
	}

	maxVal := float64(10.0)
	for _, v := range rtts {
		if v > maxVal {
			maxVal = v
		}
	}
	maxVal = maxVal * 1.15

	dataLen := len(rtts)
	samples := make([]float64, plotWidth)
	offset := plotWidth - dataLen
	for i := 0; i < plotWidth; i++ {
		srcIdx := i - offset
		if srcIdx >= 0 && srcIdx < dataLen {
			samples[i] = rtts[srcIdx]
		} else {
			samples[i] = -1 // No data
		}
	}

	isLegacy := shouldUseCompatGlyphs()
	lowChar := "\u2581"
	if isLegacy {
		lowChar = "_"
	}

	var lines []string
	for row := height - 1; row >= 0; row-- {
		rowVal := (float64(row+1) / float64(height)) * maxVal
		var line strings.Builder
		line.WriteString(styleDim.Render(fmt.Sprintf("%6.1fms ", rowVal)) + lipgloss.NewStyle().Foreground(colorDivider).Render("┤"))

		for col := 0; col < plotWidth; col++ {
			val := samples[col]
			if val < 0 {
				line.WriteString(" ")
				continue
			}
			if val == 0 {
				if row == 0 {
					line.WriteString(styleRed.Render("."))
				} else {
					line.WriteString(" ")
				}
				continue
			}

			norm := (val / maxVal) * float64(height)
			colorStyle := styleCyan
			if val >= 150 {
				colorStyle = styleRed
			} else if val >= 50 {
				colorStyle = styleAmber
			}

			if norm >= float64(row+1) {
				line.WriteString(colorStyle.Render("█"))
			} else if norm >= float64(row)+0.5 {
				line.WriteString(colorStyle.Render("▄"))
			} else if norm >= float64(row)+0.15 {
				line.WriteString(colorStyle.Render(lowChar))
			} else {
				line.WriteString(" ")
			}
		}
		lines = append(lines, line.String())
	}

	axisLine := styleDim.Render("   0.0ms ") + lipgloss.NewStyle().Foreground(colorDivider).Render("┴"+strings.Repeat("─", plotWidth))
	lines = append(lines, axisLine)
	return strings.Join(lines, "\n")
}
