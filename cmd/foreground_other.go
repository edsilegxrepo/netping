//go:build !unix && !windows

// File: cmd/foreground_other.go
//
// Objectives:
//   - Provide a conservative foreground terminal check for non-Unix, non-Windows targets.
//
// Core Components:
//   - isForegroundTerminal: Verifies stdout is attached to an interactive terminal.
//
// Functionality & Data Flow:
//   - Delegates directly to term.IsTerminal on os.Stdout since non-POSIX platforms
//     lack SIGTTIN background job-control signals.

package main

import (
	"os"

	"golang.org/x/term"
)

// ==================================================
// Terminal Foreground Detection
// ==================================================

// isForegroundTerminal reports whether stdout is attached to an interactive terminal.
func isForegroundTerminal() bool {
	// Conservative default: only enable interactive stdin if we have a terminal.
	// These platforms don't have the same SIGTTIN job-control semantics as POSIX.
	return term.IsTerminal(int(os.Stdout.Fd()))
}
