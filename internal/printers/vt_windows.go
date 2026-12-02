//go:build windows

// File: internal/printers/vt_windows.go
//
// Objectives: Provide the Windows-specific virtual terminal (ANSI/VT100) console mode
// enabler for package printers.
// Core Components: EnableVirtualTerminalProcessing.
// Functionality & Data Flow: Reads the current console mode for os.Stdout via
// windows.GetConsoleMode and enables windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING via
// windows.SetConsoleMode, returning false when stdout is redirected or unsupported.

package printers

import (
	"os"

	"golang.org/x/sys/windows"
)

// EnableVirtualTerminalProcessing attempts to enable VT100 / ANSI escape sequence
// processing on the standard output console for Windows.
// Returns true if VT processing is successfully enabled, false otherwise.
func EnableVirtualTerminalProcessing() bool {
	handle := windows.Handle(os.Stdout.Fd())
	var mode uint32
	if err := windows.GetConsoleMode(handle, &mode); err != nil {
		return false
	}
	mode |= windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING
	return windows.SetConsoleMode(handle, mode) == nil
}
