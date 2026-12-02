//go:build unix

// Test Strategy (cmd/signal_unix_test.go - Unix Signals & Privileged Bind Exit Codes):
//  1. Signal Interruption: Build a real CLI binary, target an ephemeral local TCP listener,
//     deliver SIGINT via cmd.Process.Signal, and assert deterministic exit code 130 (ExitInterrupted).
//  2. Graceful Export Flush: Verify SIGINT mid-run triggers deferred printer.Done() flushing for both
//     probe CSV rows and summary stats CSV output in an isolated t.TempDir().
//  3. Privileged Port Permission Errors: Skip cleanly when running as root or on kernels allowing
//     unprivileged low-port binds; otherwise assert binding 127.0.0.1:80 yields ExitPermissionError (9).

package main

import (
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/edsilegx/netping/pkg/consts"
	"github.com/edsilegx/netping/pkg/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ==================================================
// Unix Signal & Graceful Flush Tests
// ==================================================

func TestCLI_SIGINT_ExitInterrupted_Unix(t *testing.T) {
	binPath := buildTestCLI(t)
	ln, port := startTestTCPTarget(t)
	defer func() { _ = ln.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, binPath, "--host", "127.0.0.1", "--port", strconv.Itoa(int(port)), "--count", "100", "--interval", "0.2", "--no-color")
	require.NoError(t, cmd.Start())

	// Allow at least one probe cycle to initialize signal handlers before sending SIGINT.
	time.Sleep(250 * time.Millisecond)
	require.NoError(t, cmd.Process.Signal(syscall.SIGINT))

	err := cmd.Wait()
	var exitErr *exec.ExitError
	require.True(t, errors.As(err, &exitErr), "expected ExitError after SIGINT, got %v", err)
	assert.Equal(t, consts.ExitInterrupted, exitErr.ExitCode())
}

func TestCLI_SIGINT_FlushesCSVStats_Unix(t *testing.T) {
	binPath := buildTestCLI(t)
	ln, port := startTestTCPTarget(t)
	defer func() { _ = ln.Close() }()

	csvBase := filepath.Join(t.TempDir(), "sigint_export")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, binPath,
		"--host", "127.0.0.1",
		"--port", strconv.Itoa(int(port)),
		"--count", "100",
		"--interval", "0.2",
		"--output-format", "csv",
		"--output-file", csvBase,
		"--no-color",
	)
	require.NoError(t, cmd.Start())

	// Wait long enough for initial probes to be recorded before interrupting.
	time.Sleep(450 * time.Millisecond)
	require.NoError(t, cmd.Process.Signal(syscall.SIGINT))

	err := cmd.Wait()
	var exitErr *exec.ExitError
	require.True(t, errors.As(err, &exitErr), "expected ExitError after SIGINT, got %v", err)
	assert.Equal(t, consts.ExitInterrupted, exitErr.ExitCode())

	probeCSV, err := os.ReadFile(csvBase + ".csv")
	require.NoError(t, err, "expected flushed probe CSV after SIGINT")
	assert.Contains(t, string(probeCSV), "Reply,127.0.0.1")

	statsCSV, err := os.ReadFile(csvBase + "_stats.csv")
	require.NoError(t, err, "expected flushed stats CSV after SIGINT")
	assert.True(t, strings.Contains(string(statsCSV), "Total Packets"), "expected flushed summary row in %s", string(statsCSV))
}

// ==================================================
// Privileged Port Permission Exit Tests
// ==================================================

func TestCLI_ExitPermissionError_Unix(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root; privileged bind succeeds without EACCES")
	}
	// Pre-check that binding 127.0.0.1:80 yields an OS permission error on this kernel/user
	ln, err := net.Listen("tcp", "127.0.0.1:80")
	if err == nil {
		_ = ln.Close()
		t.Skip("unprivileged low-port bind permitted (net.ipv4.ip_unprivileged_port_start <= 80)")
	}
	if !utils.IsPermissionError(err) {
		t.Skipf("port 80 bind failed with non-permission error (%v); skipping", err)
	}

	binPath := buildTestCLI(t)
	code9, out9 := runCLIExitCode(t, binPath, "--trigger-mode", "--listen", "127.0.0.1:80")
	assert.Equal(t, consts.ExitPermissionError, code9, "expected ExitPermissionError: %s", out9)
}
