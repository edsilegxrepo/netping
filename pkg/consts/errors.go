// File: pkg/consts/errors.go
//
// Objectives:
//   - Attach deterministic CLI/daemon exit codes to domain errors without breaking errors.Is/As chains.
//
// Core Components:
//   - ExitCoder: Interface implemented by errors carrying a machine-readable exit code.
//   - CodedError: Error wrapper storing an Exit* constant alongside the underlying error.
//   - WithExitCode / ExitCodeForError: Wrapping and extraction helpers for cmd/netping.
//
// Functionality & Data Flow:
//
//	Subsystems -> WithExitCode(Exit*, err) -> fmt.Errorf("%w") -> ExitCodeForError -> os.Exit(code)

package consts

import "errors"

// ==================================================
// Error Interfaces & Types
// ==================================================

// ExitCoder allows domain errors to specify the process exit code returned by cmd/netping.
type ExitCoder interface {
	error
	ExitCode() int
}

// CodedError wraps an error with an explicit process exit code while preserving unwrapping.
type CodedError struct {
	Code int
	Err  error
}

// Error returns the wrapped error message.
func (e *CodedError) Error() string {
	if e == nil || e.Err == nil {
		return ""
	}
	return e.Err.Error()
}

// Unwrap exposes the underlying error for errors.Is / errors.As.
func (e *CodedError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// ExitCode returns the explicit diagnostic process exit code.
func (e *CodedError) ExitCode() int {
	if e == nil {
		return ExitGeneralError
	}
	return e.Code
}

// ==================================================
// Exit Code Wrapping & Extraction Helpers
// ==================================================

// WithExitCode wraps err with code. Returns nil if err is nil.
func WithExitCode(code int, err error) error {
	if err == nil {
		return nil
	}
	return &CodedError{Code: code, Err: err}
}

// ExitCodeForError returns the explicit exit code carried by err (if any), or fallback.
func ExitCodeForError(err error, fallback int) int {
	if err == nil {
		return ExitSuccess
	}
	var coder ExitCoder
	if errors.As(err, &coder) {
		return coder.ExitCode()
	}
	return fallback
}
