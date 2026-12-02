//go:build windows

package utils

import (
	"errors"
	"os"
	"syscall"

	"golang.org/x/sys/windows"
)

func classifyPlatformErrno(err error) (string, bool) {
	var errno syscall.Errno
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
