// File: pkg/consts/errors_test.go
//
// Test Strategy (pkg/consts):
//  1. Nil & Fallback Handling: Verify WithExitCode(nil) returns nil and ExitCodeForError returns ExitSuccess/fallback appropriately.
//  2. Error Chain Preservation: Verify CodedError preserves underlying errors through fmt.Errorf %w and errors.Is.
//  3. Exit Code Stability: Assert numeric invariants for ExitAuthError (8) and ExitPermissionError (9).

package consts

import (
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
)

// ==================================================
// Exit Code Wrapper & Extraction Tests
// ==================================================

func TestExitErrorWrapper(t *testing.T) {
	assert.NoError(t, WithExitCode(ExitAuthError, nil))
	assert.Equal(t, ExitSuccess, ExitCodeForError(nil, ExitGeneralError))
	assert.Equal(t, ExitGeneralError, ExitCodeForError(errors.New("plain"), ExitGeneralError))

	root := errors.New("bad tls bundle")
	wrapped := fmt.Errorf("config init: %w", WithExitCode(ExitAuthError, root))
	assert.Equal(t, ExitAuthError, ExitCodeForError(wrapped, ExitGeneralError))
	assert.True(t, errors.Is(wrapped, root))

	assert.Equal(t, 8, ExitAuthError)
	assert.Equal(t, 9, ExitPermissionError)
}
