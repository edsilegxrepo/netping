// Package auth implements zero-dependency, ctop-aligned bearer token authentication,
// owner-only token file persistence, constant-time token comparison, bounded LRU cookie
// sessions, and per-IP login rate limiting using only the Go standard library.
//
// Objectives:
//   - Provide cryptographically random bearer tokens and session identifiers using crypto/rand.
//   - Persist bearer tokens securely on disk with owner-only file permissions (0o400 in 0o700 dir).
//   - Prevent timing side-channels during secret verification and brute-force attacks via rate limiting.
//   - Manage bounded in-memory browser sessions with both idle and absolute expiration policies.
//
// Core Components:
//   - Token & Secret Utilities (token.go): CSPRNG token/session generation, SHA-256 constant-time compare, file I/O.
//   - SessionStore (session.go): RWMutex-guarded LRU session map with idle and absolute TTL eviction.
//   - LoginRateLimiter (ratelimit.go): Per-IP sliding-window failure tracker with bounded map pruning.
//
// Functionality & Data Flow:
//
//	CLI / Daemon Init -> GenerateAuthToken / ReadSecureTokenFile -> WriteSecureTokenFile (0o400)
//	HTTP Login -> LoginRateLimiter.Allow -> ConstantTimeCompare -> SessionStore.CreateSession -> Cookie
//	Subsequent Requests -> SessionStore.ValidateSession (updates LastSeen & LRU order) -> Allow/Deny
package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
)

// ==================================================
// Constants
// ==================================================

const (
	// MinAuthTokenLength is the minimum required length for static or generated bearer tokens.
	MinAuthTokenLength = 64

	// base62Alphabet defines the URL-safe alphanumeric character set for generated tokens.
	base62Alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
)

// ==================================================
// Token Generation & Constant-Time Comparison
// ==================================================

// GenerateAuthToken generates a cryptographically random 64-character base62 bearer token.
func GenerateAuthToken() (string, error) {
	max := big.NewInt(int64(len(base62Alphabet)))
	buf := make([]byte, MinAuthTokenLength)
	for i := range buf {
		// Use rand.Int for uniform modulo-bias-free character selection.
		n, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", fmt.Errorf("failed to generate random auth token: %w", err)
		}
		buf[i] = base62Alphabet[n.Int64()]
	}
	return string(buf), nil
}

// GenerateSessionID generates a cryptographically random 256-bit hex session identifier.
func GenerateSessionID() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("failed to generate random session ID: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// ConstantTimeCompare compares two secret strings without leaking length or content via timing.
func ConstantTimeCompare(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	// Hash both inputs with SHA-256 so subtle.ConstantTimeCompare always operates on fixed 32-byte digests.
	ha := sha256.Sum256([]byte(a))
	hb := sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(ha[:], hb[:]) == 1
}

// ==================================================
// Secure Token File Persistence
// ==================================================

// DefaultAuthTokenPath returns the default per-user token storage path (~/.config/netping/token or OS config dir).
func DefaultAuthTokenPath() string {
	if configDir, err := os.UserConfigDir(); err == nil && configDir != "" {
		return filepath.Join(configDir, "netping", "token")
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".config", "netping", "token")
	}
	return filepath.Join(os.TempDir(), "netping-token")
}

// WriteSecureTokenFile persists the bearer token with owner-only (0o400) permissions inside a 0o700 directory.
func WriteSecureTokenFile(filePath, token string) (string, error) {
	trimmed := strings.TrimSpace(token)
	if len(trimmed) < MinAuthTokenLength {
		return "", fmt.Errorf("auth token must be at least %d characters", MinAuthTokenLength)
	}

	targetPath := strings.TrimSpace(filePath)
	if targetPath == "" {
		targetPath = DefaultAuthTokenPath()
	}
	cleanPath := filepath.Clean(targetPath)

	dir := filepath.Dir(cleanPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("failed to create token directory %s: %w", dir, err)
	}

	// Remove an existing 0o400 file cleanly before recreating on Windows and POSIX.
	_ = os.Remove(cleanPath)
	if err := os.WriteFile(cleanPath, []byte(trimmed+"\n"), 0o400); err != nil {
		return "", fmt.Errorf("failed to write secure token file %s: %w", cleanPath, err)
	}
	return cleanPath, nil
}

// ReadSecureTokenFile reads and validates the minimum length of the stored bearer token.
func ReadSecureTokenFile(filePath string) (string, error) {
	targetPath := strings.TrimSpace(filePath)
	if targetPath == "" {
		targetPath = DefaultAuthTokenPath()
	}
	cleanPath := filepath.Clean(targetPath)

	// #nosec G304 -- cleanPath points to DefaultAuthTokenPath() or an explicit CLI token path
	data, err := os.ReadFile(cleanPath)
	if err != nil {
		return "", err
	}

	token := strings.TrimSpace(string(data))
	if len(token) < MinAuthTokenLength {
		return "", fmt.Errorf("token in %s is too short (got %d chars, minimum %d required)", cleanPath, len(token), MinAuthTokenLength)
	}
	return token, nil
}

// RemoveSecureTokenFile deletes an ephemeral token file during shutdown.
func RemoveSecureTokenFile(filePath string) {
	if trimmed := strings.TrimSpace(filePath); trimmed != "" {
		_ = os.Remove(filepath.Clean(trimmed))
	}
}
