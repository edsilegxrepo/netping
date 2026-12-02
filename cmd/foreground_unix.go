//go:build unix

// File: cmd/foreground_unix.go
//
// Objectives:
//   - Safely determine whether netping owns the controlling terminal on POSIX systems.
//   - Prevent SIGTTIN suspension when netping is launched as a background job.
//
// Core Components:
//   - isForegroundTerminal: Compares the terminal foreground process group against the current process group.
//
// Functionality & Data Flow:
//   - Checks term.IsTerminal(stdout) -> ioctl(TIOCGPGRP) -> compares against unix.Getpgrp().

package main

import (
	"os"

	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

// ==================================================
// Terminal Foreground Detection
// ==================================================

// isForegroundTerminal reports whether we are running attached to a terminal
// and are in the foreground process group (i.e., safe to read from stdin).
func isForegroundTerminal() bool {
	// Must be a terminal first
	if !term.IsTerminal(int(os.Stdout.Fd())) {
		return false
	}

	// Query the controlling terminal's foreground process group; reading stdin
	// from a background process group would trigger SIGTTIN and suspend netping.
	fgPgrp, err := unix.IoctlGetInt(int(os.Stdout.Fd()), unix.TIOCGPGRP)
	if err != nil {
		return false
	}

	myPgrp := unix.Getpgrp()

	return fgPgrp == myPgrp
}
