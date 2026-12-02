//go:build windows

// File: cmd/foreground_windows.go
//
// Objectives:
//   - Provide Windows-specific interactive terminal detection for stdin summary prompts.
//
// Core Components:
//   - isForegroundTerminal: Checks whether stdout is attached to a Windows console/terminal.
//
// Functionality & Data Flow:
//   - Calls term.IsTerminal on os.Stdout without POSIX job-control process group checks.

package main

import (
	"os"

	"golang.org/x/term"
)

// ==================================================
// Terminal Foreground Detection
// ==================================================

// isForegroundTerminal reports whether we are running attached to a terminal.
// On Windows there is no POSIX-style job control, so we don't need to distinguish
// foreground vs background for the purpose of avoiding SIGTTIN-like behavior.
func isForegroundTerminal() bool {
	return term.IsTerminal(int(os.Stdout.Fd()))
}
