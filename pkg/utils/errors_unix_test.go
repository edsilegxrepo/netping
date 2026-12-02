//go:build unix

// Test Strategy (pkg/utils - Unix Error Classification):
//  1. Errno Taxonomy: Verify ClassifyError maps wrapped *os.SyscallError values for ECONNREFUSED, EHOSTUNREACH, ENETUNREACH, ETIMEDOUT, EACCES, and EPERM.
//  2. Predicate Helpers: Validate IsConnectionRefused and IsPermissionError return true for matching Unix errnos and false for unrelated errors.
//  3. Isolation: Uses synthetic unix.Errno constants and os.SyscallError wrappers with no live socket operations.

package utils

import (
	"errors"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"golang.org/x/sys/unix"
)

// ==================================================
// Unix Errno Tests
// ==================================================

func TestClassifyError_UnixErrnos(t *testing.T) {
	assert.Equal(t, "Connection Refused", ClassifyError(&os.SyscallError{Syscall: "connect", Err: unix.ECONNREFUSED}))
	assert.Equal(t, "Host Unreachable", ClassifyError(&os.SyscallError{Syscall: "connect", Err: unix.EHOSTUNREACH}))
	assert.Equal(t, "Network Unreachable", ClassifyError(&os.SyscallError{Syscall: "connect", Err: unix.ENETUNREACH}))
	assert.Equal(t, "Connection Timed Out", ClassifyError(&os.SyscallError{Syscall: "connect", Err: unix.ETIMEDOUT}))
	assert.Equal(t, "Permission Denied", ClassifyError(&os.SyscallError{Syscall: "socket", Err: unix.EACCES}))
	assert.Equal(t, "Permission Denied", ClassifyError(&os.SyscallError{Syscall: "socket", Err: unix.EPERM}))

	assert.True(t, IsConnectionRefused(unix.ECONNREFUSED))
	assert.False(t, IsConnectionRefused(errors.New("other")))
	assert.True(t, IsPermissionError(unix.EACCES))
	assert.True(t, IsPermissionError(unix.EPERM))
	assert.False(t, IsPermissionError(unix.ECONNREFUSED))
}
