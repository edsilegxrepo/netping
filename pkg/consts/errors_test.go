package consts

import (
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
)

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
