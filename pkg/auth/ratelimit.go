package auth

import (
	"sync"
	"time"
)

const (
	// DefaultMaxLoginAttempts is the failed attempt limit per window before HTTP 429 throttling.
	DefaultMaxLoginAttempts = 5
	// DefaultRateLimitWindow is the sliding window duration tracked per client IP.
	DefaultRateLimitWindow = time.Minute
	maxTrackedIPs          = 4096
)

// LoginRateLimiter enforces a per-IP sliding-window threshold on failed login attempts.
type LoginRateLimiter struct {
	mu           sync.Mutex
	failures     map[string][]time.Time
	maxAttempts  int
	windowPeriod time.Duration
}

// NewLoginRateLimiter creates a rate limiter allowing up to maxAttempts failures per windowPeriod.
func NewLoginRateLimiter(maxAttempts int, windowPeriod time.Duration) *LoginRateLimiter {
	if maxAttempts <= 0 {
		maxAttempts = DefaultMaxLoginAttempts
	}
	if windowPeriod <= 0 {
		windowPeriod = DefaultRateLimitWindow
	}
	return &LoginRateLimiter{
		failures:     make(map[string][]time.Time),
		maxAttempts:  maxAttempts,
		windowPeriod: windowPeriod,
	}
}

// Allow returns true if ip has not reached the failed-attempt threshold inside the current window.
func (rl *LoginRateLimiter) Allow(ip string) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := time.Now()
	cutoff := now.Add(-rl.windowPeriod)

	attempts, exists := rl.failures[ip]
	if !exists {
		return true
	}

	valid := filterAfter(attempts, cutoff)
	if len(valid) == 0 {
		delete(rl.failures, ip)
		return true
	}
	rl.failures[ip] = valid
	return len(valid) < rl.maxAttempts
}

// RecordFailure logs a failed authentication attempt for ip and prunes stale entries.
func (rl *LoginRateLimiter) RecordFailure(ip string) {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := time.Now()
	cutoff := now.Add(-rl.windowPeriod)

	if len(rl.failures) >= maxTrackedIPs {
		for k, attempts := range rl.failures {
			valid := filterAfter(attempts, cutoff)
			if len(valid) == 0 {
				delete(rl.failures, k)
			} else {
				rl.failures[k] = valid
			}
		}
	}

	valid := filterAfter(rl.failures[ip], cutoff)
	rl.failures[ip] = append(valid, now)
}

// RecordSuccess clears any recorded failure history for ip after a successful login.
func (rl *LoginRateLimiter) RecordSuccess(ip string) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	delete(rl.failures, ip)
}

func filterAfter(attempts []time.Time, cutoff time.Time) []time.Time {
	var valid []time.Time
	for _, ts := range attempts {
		if ts.After(cutoff) {
			valid = append(valid, ts)
		}
	}
	return valid
}
