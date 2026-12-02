//go:build !windows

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
