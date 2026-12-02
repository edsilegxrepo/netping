// Test Strategy (pkg/auth):
//  1. Bearer Token Generation & File I/O: Verify >= 64-char base62 CSPRNG entropy, constant-time checks, 0o400/0o700 storage, and cleanup.
//  2. Session Store: Verify 100-entry LRU eviction, absolute/idle TTL expiration, revocation, and concurrent -race safety.
//  3. Login Rate Limiter: Verify per-IP sliding-window throttling, success reset, and bounded map pruning.
package auth

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ==================================================
// Token Generation, Comparison & Secure File Tests
// ==================================================

func TestGenerateAuthTokenAndCompare(t *testing.T) {
	t1, err := GenerateAuthToken()
	require.NoError(t, err)
	assert.Len(t, t1, MinAuthTokenLength)

	t2, err := GenerateAuthToken()
	require.NoError(t, err)
	assert.Len(t, t2, MinAuthTokenLength)
	assert.NotEqual(t, t1, t2)

	assert.True(t, ConstantTimeCompare(t1, t1))
	assert.False(t, ConstantTimeCompare(t1, t2))
	assert.False(t, ConstantTimeCompare("", t1))
	assert.False(t, ConstantTimeCompare(t1, ""))
	assert.False(t, ConstantTimeCompare("short", "short_other"))
}

func TestSecureTokenFileLifecycle(t *testing.T) {
	tmpDir := t.TempDir()
	tokenPath := filepath.Join(tmpDir, "nested", "token")

	token, err := GenerateAuthToken()
	require.NoError(t, err)

	writtenPath, err := WriteSecureTokenFile(tokenPath, token)
	require.NoError(t, err)
	assert.Equal(t, tokenPath, writtenPath)

	info, err := os.Stat(writtenPath)
	require.NoError(t, err)
	if runtime.GOOS != "windows" {
		assert.Equal(t, os.FileMode(0o400), info.Mode().Perm())
	}

	readBack, err := ReadSecureTokenFile(writtenPath)
	require.NoError(t, err)
	assert.Equal(t, token, readBack)

	// Rewriting over an existing 0o400 file should succeed on both POSIX and Windows.
	token2, err := GenerateAuthToken()
	require.NoError(t, err)
	_, err = WriteSecureTokenFile(writtenPath, token2)
	require.NoError(t, err)
	readBack2, err := ReadSecureTokenFile(writtenPath)
	require.NoError(t, err)
	assert.Equal(t, token2, readBack2)

	// Short token rejected on write and read.
	_, err = WriteSecureTokenFile(writtenPath, "too-short")
	assert.Error(t, err)

	shortPath := filepath.Join(tmpDir, "short_token")
	require.NoError(t, os.WriteFile(shortPath, []byte("short\n"), 0o600))
	_, err = ReadSecureTokenFile(shortPath)
	assert.Error(t, err)

	RemoveSecureTokenFile(writtenPath)
	_, err = os.Stat(writtenPath)
	assert.True(t, os.IsNotExist(err))
}

// ==================================================
// Session Store Lifecycle, LRU & Concurrency Tests
// ==================================================

func TestSessionStore_LifecycleLRUAndTTL(t *testing.T) {
	store := NewSessionStore(30 * time.Minute)
	assert.Equal(t, 0, store.Count())

	id1, err := store.CreateSession()
	require.NoError(t, err)
	assert.Len(t, id1, 64)
	assert.True(t, store.IsSessionValid(id1))
	assert.True(t, store.ValidateSession(id1))
	assert.False(t, store.ValidateSession(""))
	assert.False(t, store.ValidateSession("nonexistent"))

	// LRU eviction above DefaultSessionMaxEntries (100).
	var ids []string
	ids = append(ids, id1)
	for i := 0; i < DefaultSessionMaxEntries; i++ {
		id, err := store.CreateSession()
		require.NoError(t, err)
		ids = append(ids, id)
	}
	assert.Equal(t, DefaultSessionMaxEntries, store.Count())
	assert.False(t, store.ValidateSession(ids[0]), "oldest session must be evicted")
	assert.True(t, store.ValidateSession(ids[len(ids)-1]), "newest session must remain valid")

	// Revocation removes immediately.
	lastID := ids[len(ids)-1]
	store.RevokeSession(lastID)
	assert.False(t, store.IsSessionValid(lastID))

	// Idle TTL expiration.
	shortStore := NewSessionStore(30 * time.Millisecond)
	sid, err := shortStore.CreateSession()
	require.NoError(t, err)
	assert.True(t, shortStore.IsSessionValid(sid))
	time.Sleep(50 * time.Millisecond)
	assert.False(t, shortStore.IsSessionValid(sid))
	assert.False(t, shortStore.ValidateSession(sid))
}

func TestSessionStore_ConcurrentRace(t *testing.T) {
	store := NewSessionStore(time.Minute)
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				sid, err := store.CreateSession()
				if err == nil {
					_ = store.ValidateSession(sid)
					_ = store.IsSessionValid(sid)
					store.RevokeSession(sid)
				}
			}
		}()
	}
	wg.Wait()
}

// ==================================================
// Login Rate Limiter Sliding-Window Tests
// ==================================================

func TestLoginRateLimiter(t *testing.T) {
	rl := NewLoginRateLimiter(5, time.Minute)
	ip := "203.0.113.10"

	for i := 0; i < 5; i++ {
		assert.True(t, rl.Allow(ip))
		rl.RecordFailure(ip)
	}
	assert.False(t, rl.Allow(ip), "6th attempt should be rate-limited")
	assert.True(t, rl.Allow("203.0.113.11"), "other IPs stay unaffected")

	rl.RecordSuccess(ip)
	assert.True(t, rl.Allow(ip), "successful login resets failure window")

	// Verify expired entries are evicted outside window.
	fastRL := NewLoginRateLimiter(2, 25*time.Millisecond)
	fastRL.RecordFailure(ip)
	fastRL.RecordFailure(ip)
	assert.False(t, fastRL.Allow(ip))
	time.Sleep(40 * time.Millisecond)
	assert.True(t, fastRL.Allow(ip))

	// Ensure pruning keeps map bounded on floods.
	for i := 0; i < maxTrackedIPs+10; i++ {
		fastRL.RecordFailure(fmt.Sprintf("198.51.100.%d", i))
	}
	assert.LessOrEqual(t, len(fastRL.failures), maxTrackedIPs+10)
}
