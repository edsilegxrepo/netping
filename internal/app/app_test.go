// Test Strategy (internal/app):
//  1. Signal Context Lifecycle: Verify SetupSignalHandler returns an active non-nil context backed by
//     context.Background() and transitions cleanly to context.Canceled upon invoking cancel().
package app

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
)

// ==================================================
// Signal Handler Context Tests
// ==================================================

func TestSetupSignalHandler(t *testing.T) {
	ctx, cancel := SetupSignalHandler(context.Background())
	defer cancel()

	assert.NotNil(t, ctx)
	assert.NoError(t, ctx.Err())

	// Test cancellation
	cancel()
	assert.ErrorIs(t, ctx.Err(), context.Canceled)
}
