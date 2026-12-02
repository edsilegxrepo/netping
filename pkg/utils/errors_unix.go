//go:build unix

// File: pkg/utils/errors_unix.go
//
// Objectives:
//   - Map Unix/POSIX socket and permission errnos into standardized diagnostic error categories.
//   - Provide platform-specific predicates for connection-refused and permission-denied failures.
//
// Core Components:
//   - classifyPlatformErrno: Unwraps syscall.Errno values and maps Unix errnos to human-readable labels.
//   - IsConnectionRefused / IsPermissionError: Cross-platform API implementations backed by golang.org/x/sys/unix.
//
// Functionality & Data Flow:
//
//	net/syscall Error -> errors.As(syscall.Errno) -> Unix Errno Switch -> Standardized Label or Boolean Predicate.

package utils

import (
	"errors"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// ==================================================
// Unix Errno Classification & Predicates
// ==================================================

// classifyPlatformErrno inspects wrapped syscall.Errno values and returns a standardized Unix failure label.
func classifyPlatformErrno(err error) (string, bool) {
	var errno syscall.Errno
	// Use errors.As so wrapped errors (e.g., *net.OpError -> *os.SyscallError -> syscall.Errno) are matched.
	if !errors.As(err, &errno) {
		return "", false
	}
	switch errno {
	case unix.ECONNREFUSED:
		return "Connection Refused", true
	case unix.EHOSTUNREACH:
		return "Host Unreachable", true
	case unix.ENETUNREACH:
		return "Network Unreachable", true
	case unix.ETIMEDOUT:
		return "Connection Timed Out", true
	case unix.EACCES, unix.EPERM:
		return "Permission Denied", true
	default:
		return "", false
	}
}

// IsConnectionRefused reports whether err is caused by an OS-level connection-refused errno.
func IsConnectionRefused(err error) bool {
	var errno syscall.Errno
	return errors.As(err, &errno) && errno == unix.ECONNREFUSED
}

// IsPermissionError reports whether err indicates an OS-level socket or file permission denial.
func IsPermissionError(err error) bool {
	if errors.Is(err, os.ErrPermission) {
		return true
	}
	var errno syscall.Errno
	return errors.As(err, &errno) && (errno == unix.EACCES || errno == unix.EPERM)
}
