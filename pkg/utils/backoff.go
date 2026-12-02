// File: pkg/utils/backoff.go
//
// Objectives:
//   - Provide bounded exponential backoff delay computation with optional jitter to avoid thundering-herd retries.
//   - Provide context-cancellable sleep helpers that release timer resources promptly on early cancellation.
//
// Core Components:
//   - BackoffConfig / DefaultBackoffConfig: Retry delay configuration and safe defaults.
//   - CalculateBackoff: Computes clamped exponential delay with optional crypto/rand-backed 50%–100% jitter.
//   - SleepWithContext: Waits for a duration or returns ctx.Err() immediately on cancellation.
//
// Functionality & Data Flow:
//
//	Retry Attempt + BackoffConfig -> CalculateBackoff (Clamp + Pow + Jitter) -> SleepWithContext -> Early Cancel or Timer Expiry.

package utils

import (
	"context"
	crand "crypto/rand"
	"math"
	"math/big"
	"time"
)

// ==================================================
// Configuration & Defaults
// ==================================================

// BackoffConfig configures exponential retry backoff timing and jitter behavior.
type BackoffConfig struct {
	InitialDelay time.Duration
	MaxDelay     time.Duration
	Multiplier   float64
	Jitter       bool
}

// DefaultBackoffConfig returns standard exponential backoff defaults.
func DefaultBackoffConfig() BackoffConfig {
	return BackoffConfig{
		InitialDelay: 50 * time.Millisecond,
		MaxDelay:     2 * time.Second,
		Multiplier:   2.0,
		Jitter:       true,
	}
}

// ==================================================
// Backoff Calculation & Context-Aware Sleep
// ==================================================

// CalculateBackoff computes exponential backoff with optional full jitter for retry attempts.
func CalculateBackoff(attempt int, cfg BackoffConfig) time.Duration {
	// Normalize invalid or zeroed configuration inputs to safe defaults.
	if cfg.InitialDelay <= 0 {
		cfg.InitialDelay = 50 * time.Millisecond
	}
	if cfg.Multiplier <= 1.0 {
		cfg.Multiplier = 2.0
	}

	if attempt < 0 {
		attempt = 0
	}

	delay := float64(cfg.InitialDelay) * math.Pow(cfg.Multiplier, float64(attempt))
	if cfg.MaxDelay > 0 && delay > float64(cfg.MaxDelay) {
		delay = float64(cfg.MaxDelay)
	}

	if cfg.Jitter && delay > 0 {
		// Full jitter: randomized between 50% and 100% of the computed backoff
		// Fall back to the 0.5 midpoint if crypto/rand entropy read fails.
		randFraction := 0.5
		if n, err := crand.Int(crand.Reader, big.NewInt(10000)); err == nil {
			randFraction = float64(n.Int64()) / 10000.0
		}
		factor := 0.5 + (0.5 * randFraction)
		delay = delay * factor
	}

	return time.Duration(delay)
}

// SleepWithContext sleeps for the specified duration or wakes early if ctx is cancelled.
func SleepWithContext(ctx context.Context, duration time.Duration) error {
	timer := time.NewTimer(duration)
	// Always stop the timer on exit to prevent leaking timer goroutines/resources when ctx cancels early.
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
