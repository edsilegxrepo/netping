//go:build unix

package utils

import (
	"errors"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"golang.org/x/sys/unix"
)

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
