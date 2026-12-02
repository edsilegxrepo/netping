//go:build windows

package utils

import (
	"errors"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"golang.org/x/sys/windows"
)

func TestClassifyError_WindowsErrnos(t *testing.T) {
	assert.Equal(t, "Connection Refused", ClassifyError(&os.SyscallError{Syscall: "connectex", Err: windows.WSAECONNREFUSED}))
	assert.Equal(t, "Host Unreachable", ClassifyError(&os.SyscallError{Syscall: "connectex", Err: windows.WSAEHOSTUNREACH}))
	assert.Equal(t, "Network Unreachable", ClassifyError(&os.SyscallError{Syscall: "connectex", Err: windows.WSAENETUNREACH}))
	assert.Equal(t, "Connection Timed Out", ClassifyError(&os.SyscallError{Syscall: "connectex", Err: windows.WSAETIMEDOUT}))
	assert.Equal(t, "Permission Denied", ClassifyError(&os.SyscallError{Syscall: "socket", Err: windows.WSAEACCES}))
	assert.Equal(t, "Permission Denied", ClassifyError(&os.SyscallError{Syscall: "socket", Err: windows.ERROR_ACCESS_DENIED}))

	assert.True(t, IsConnectionRefused(windows.WSAECONNREFUSED))
	assert.False(t, IsConnectionRefused(errors.New("other")))
	assert.True(t, IsPermissionError(windows.WSAEACCES))
	assert.True(t, IsPermissionError(windows.ERROR_ACCESS_DENIED))
	assert.False(t, IsPermissionError(windows.WSAECONNREFUSED))
}
