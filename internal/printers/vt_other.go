//go:build !windows

// File: internal/printers/vt_other.go
//
// Objectives: Provide the non-Windows implementation of virtual terminal (ANSI escape
// sequence) capability detection for package printers.
// Core Components: EnableVirtualTerminalProcessing.
// Functionality & Data Flow: Inspects os.Stdout with term.IsTerminal so callers enable
// ANSI styling only when attached to an interactive TTY rather than a pipe or file.

package printers

import (
	"os"

	"golang.org/x/term"
)

// EnableVirtualTerminalProcessing reports whether standard output is attached to an
// interactive terminal supporting ANSI escape sequences (false when piped or redirected).
func EnableVirtualTerminalProcessing() bool {
	return term.IsTerminal(int(os.Stdout.Fd()))
}
