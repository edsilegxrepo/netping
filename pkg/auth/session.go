// File: pkg/auth/session.go
//
// Objectives:
//   - Maintain bounded, thread-safe authenticated browser sessions in memory.
//   - Enforce both idle inactivity timeouts and absolute maximum session lifetimes.
//
// Core Components:
//   - Session: Immutable-ID session record holding creation and last-seen timestamps.
//   - SessionStore: RWMutex-synchronized store with FIFO/LRU order tracking and capacity eviction.
//
// Functionality & Data Flow:
//
//	CreateSession -> cleanupExpiredLocked -> LRU evict if >= maxEntries -> store & append order
//	ValidateSession -> check expiration -> refresh LastSeen & move ID to tail of LRU slice

package auth

import (
	"sync"
	"time"
)

// ==================================================
// Constants & Types
// ==================================================

const (
	// DefaultSessionMaxEntries bounds concurrent active browser sessions via LRU eviction.
	DefaultSessionMaxEntries = 100
	// DefaultSessionAbsoluteTTL bounds maximum lifetime regardless of activity.
	DefaultSessionAbsoluteTTL = 24 * time.Hour
	// DefaultSessionIdleTTL bounds idle inactivity before re-authentication is required.
	DefaultSessionIdleTTL = 30 * time.Minute
)

// Session tracks creation and last activity timestamps for an authenticated browser cookie.
type Session struct {
	ID        string
	CreatedAt time.Time
	LastSeen  time.Time
}

// SessionStore manages active web sessions with LRU eviction, absolute TTL, and idle TTL.
type SessionStore struct {
	mu          sync.RWMutex
	sessions    map[string]*Session
	order       []string
	maxEntries  int
	absoluteTTL time.Duration
	idleTTL     time.Duration
}

// ==================================================
// Constructor & Lifecycle Operations
// ==================================================

// NewSessionStore creates a SessionStore using the given idle timeout (<= 0 disables idle timeout).
func NewSessionStore(idleTTL time.Duration) *SessionStore {
	if idleTTL < 0 {
		idleTTL = 0
	}
	return &SessionStore{
		sessions:    make(map[string]*Session),
		maxEntries:  DefaultSessionMaxEntries,
		absoluteTTL: DefaultSessionAbsoluteTTL,
		idleTTL:     idleTTL,
	}
}

// CreateSession generates a new session identifier, evicting expired or oldest entries if at capacity.
func (s *SessionStore) CreateSession() (string, error) {
	id, err := GenerateSessionID()
	if err != nil {
		return "", err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()
	s.cleanupExpiredLocked(now)

	for len(s.order) >= s.maxEntries {
		oldest := s.order[0]
		s.removeLocked(oldest)
	}

	s.sessions[id] = &Session{
		ID:        id,
		CreatedAt: now,
		LastSeen:  now,
	}
	s.order = append(s.order, id)
	return id, nil
}

// ValidateSession verifies a session ID against expiration bounds and refreshes LastSeen/LRU position.
func (s *SessionStore) ValidateSession(id string) bool {
	if id == "" {
		return false
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	sess, exists := s.sessions[id]
	if !exists {
		return false
	}

	now := time.Now()
	if s.isExpiredLocked(sess, now) {
		s.removeLocked(id)
		return false
	}

	sess.LastSeen = now
	s.touchOrderLocked(id)
	return true
}

// IsSessionValid checks session validity without mutating LastSeen or LRU order.
func (s *SessionStore) IsSessionValid(id string) bool {
	if id == "" {
		return false
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	sess, exists := s.sessions[id]
	if !exists {
		return false
	}
	return !s.isExpiredLocked(sess, time.Now())
}

// RevokeSession removes an active session immediately (logout).
func (s *SessionStore) RevokeSession(id string) {
	if id == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.removeLocked(id)
}

// SetIdleTTL updates the idle timeout enforced for active sessions.
func (s *SessionStore) SetIdleTTL(d time.Duration) {
	if d < 0 {
		d = 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.idleTTL = d
}

// IdleTTL returns the configured idle timeout duration.
func (s *SessionStore) IdleTTL() time.Duration {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.idleTTL
}

// Count returns the current number of stored sessions.
func (s *SessionStore) Count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.sessions)
}

// ==================================================
// Internal Locked Helpers (Caller Holds s.mu.Lock/RLock)
// ==================================================

// isExpiredLocked reports whether sess has exceeded either the absolute or idle TTL at now.
func (s *SessionStore) isExpiredLocked(sess *Session, now time.Time) bool {
	if s.absoluteTTL > 0 && now.Sub(sess.CreatedAt) > s.absoluteTTL {
		return true
	}
	if s.idleTTL > 0 && now.Sub(sess.LastSeen) > s.idleTTL {
		return true
	}
	return false
}

// cleanupExpiredLocked purges all expired sessions from the store and LRU order slice.
func (s *SessionStore) cleanupExpiredLocked(now time.Time) {
	for id, sess := range s.sessions {
		if s.isExpiredLocked(sess, now) {
			s.removeLocked(id)
		}
	}
}

// removeLocked deletes a session ID from both the lookup map and the LRU order slice.
func (s *SessionStore) removeLocked(id string) {
	delete(s.sessions, id)
	for i, sid := range s.order {
		if sid == id {
			s.order = append(s.order[:i], s.order[i+1:]...)
			break
		}
	}
}

// touchOrderLocked promotes an active session ID to the most-recently-used tail of s.order.
func (s *SessionStore) touchOrderLocked(id string) {
	for i, sid := range s.order {
		if sid == id {
			s.order = append(s.order[:i], s.order[i+1:]...)
			s.order = append(s.order, id)
			break
		}
	}
}
