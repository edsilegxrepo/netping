//go:build unix

package utils

import (
	"errors"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

func classifyPlatformErrno(err error) (string, bool) {
	var errno syscall.Errno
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
