//go:build windows

// File: pkg/utils/errors_windows.go
//
// Objectives:
//   - Map Windows Sockets (Winsock) and Win32 access errnos into standardized diagnostic error categories.
//   - Provide platform-specific predicates for connection-refused and permission-denied failures.
//
// Core Components:
//   - classifyPlatformErrno: Unwraps syscall.Errno values and maps Windows errnos to human-readable labels.
//   - IsConnectionRefused / IsPermissionError: Cross-platform API implementations backed by golang.org/x/sys/windows.
//
// Functionality & Data Flow:
//
//	net/syscall Error -> errors.As(syscall.Errno) -> Windows Errno Switch -> Standardized Label or Boolean Predicate.

package utils

import (
	"errors"
	"os"
	"syscall"

	"golang.org/x/sys/windows"
)

// ==================================================
// Windows Errno Classification & Predicates
// ==================================================

// classifyPlatformErrno inspects wrapped syscall.Errno values and returns a standardized Windows failure label.
func classifyPlatformErrno(err error) (string, bool) {
	var errno syscall.Errno
	// Use errors.As so wrapped errors (e.g., *net.OpError -> *os.SyscallError -> syscall.Errno) are matched.
	if !errors.As(err, &errno) {
		return "", false
	}
	switch errno {
	case windows.WSAECONNREFUSED:
		return "Connection Refused", true
	case windows.WSAEHOSTUNREACH:
		return "Host Unreachable", true
	case windows.WSAENETUNREACH:
		return "Network Unreachable", true
	case windows.WSAETIMEDOUT:
		return "Connection Timed Out", true
	case windows.WSAEACCES, windows.ERROR_ACCESS_DENIED:
		return "Permission Denied", true
	default:
		return "", false
	}
}

// IsConnectionRefused reports whether err is caused by an OS-level connection-refused errno.
func IsConnectionRefused(err error) bool {
	var errno syscall.Errno
	return errors.As(err, &errno) && errno == windows.WSAECONNREFUSED
}

// IsPermissionError reports whether err indicates an OS-level socket or file permission denial.
func IsPermissionError(err error) bool {
	if errors.Is(err, os.ErrPermission) {
		return true
	}
	var errno syscall.Errno
	return errors.As(err, &errno) && (errno == windows.WSAEACCES || errno == windows.ERROR_ACCESS_DENIED)
}
