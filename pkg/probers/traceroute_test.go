// File: pkg/probers/traceroute_test.go
//
// Test Strategy (pkg/probers - Traceroute):
//  1. Localhost Route Discovery: Start an ephemeral loopback TCP listener and execute RunTraceroute with bounded MaxHops and single probe per hop.
//  2. Streaming Callback & Result Consistency: Verify RunTraceroute succeeds and populates both the returned TraceHop slice and the onHop callback slice.

package probers

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/edsilegx/netping/pkg/consts"
	"github.com/stretchr/testify/assert"
)

// ==================================================
// Traceroute Discovery Tests
// ==================================================

// TestTraceroute_Localhost verifies RunTraceroute reaches a local TCP listener and invokes onHop.
func TestTraceroute_Localhost(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	assert.NoError(t, err)
	defer func() { _ = ln.Close() }()

	parts := strings.Split(ln.Addr().String(), ":")
	portNum, _ := strconv.Atoi(parts[len(parts)-1])

	var hopsRecorded []TraceHop
	hops, err := RunTraceroute(context.Background(), TracerouteOptions{
		Target:   "127.0.0.1",
		IP:       netip.MustParseAddr("127.0.0.1"),
		Port:     uint16(portNum),
		Protocol: consts.TCP,
		MaxHops:  5,
		Probes:   1,
		Timeout:  500 * time.Millisecond,
	}, func(hop TraceHop) {
		hopsRecorded = append(hopsRecorded, hop)
	})

	assert.NoError(t, err)
	assert.NotEmpty(t, hops)
	assert.NotEmpty(t, hopsRecorded)
}
