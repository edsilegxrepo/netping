// File: pkg/engine/registry.go
//
// Objectives:
//   - Maintain a thread-safe inventory of active background targets and ad-hoc probe statistics.
//   - Bound memory consumption for ephemeral Trigger Mode targets using TTL and LRU eviction.
//
// Core Components:
//   - DynamicTarget: Metadata, cancellation handle, and Statistics pointer for a background worker.
//   - DynamicTargetRegistry: RWMutex-protected registry unifying background fleet targets and ad-hoc stats.
//
// Functionality & Data Flow:
//
//	Ad-Hoc Probe -> GetOrCreateStats -> evictLocked (TTL + LRU on non-background keys) -> Statistics
//	Fleet Worker -> RegisterTarget -> GetFleetTargets (merges targets + ad-hoc stats) -> RemoveTarget (cancel + delete)

package engine

import (
	"context"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"github.com/edsilegx/netping/internal/printers"
	"github.com/edsilegx/netping/pkg/consts"
	"github.com/edsilegx/netping/pkg/stats"
)

// ==================================================
// Types & Constants
// ==================================================

// DynamicTarget represents an active background-monitored target in Trigger Mode.
type DynamicTarget struct {
	ID          string
	Target      string
	Host        string
	IP          netip.Addr
	Port        uint16
	Protocol    string
	ServiceName string
	Interval    time.Duration
	Stats       *stats.Statistics
	cancel      context.CancelFunc
	CreatedAt   time.Time
}

const (
	defaultMaxRegistryStats = 4096
	defaultRegistryStatsTTL = 24 * time.Hour
)

// DynamicTargetRegistry stores target statistics and active fleet workers.
type DynamicTargetRegistry struct {
	mu       sync.RWMutex
	targets  map[string]*DynamicTarget
	stats    map[string]*stats.Statistics
	lastSeen map[string]time.Time
	maxStats int
	statsTTL time.Duration
}

// ==================================================
// Constructor & Capacity Configuration
// ==================================================

// NewDynamicTargetRegistry constructs a new target registry.
func NewDynamicTargetRegistry() *DynamicTargetRegistry {
	return &DynamicTargetRegistry{
		targets:  make(map[string]*DynamicTarget),
		stats:    make(map[string]*stats.Statistics),
		lastSeen: make(map[string]time.Time),
		maxStats: defaultMaxRegistryStats,
		statsTTL: defaultRegistryStatsTTL,
	}
}

// SetStatsLimits configures the maximum cached target count and idle TTL for ad-hoc stats eviction.
func (r *DynamicTargetRegistry) SetStatsLimits(maxEntries int, ttl time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if maxEntries > 0 {
		r.maxStats = maxEntries
	}
	if ttl > 0 {
		r.statsTTL = ttl
	}
	r.evictLocked(time.Now())
}

// ==================================================
// Eviction & Target Registration Helpers
// ==================================================

// evictLocked purges expired or least-recently-used ad-hoc stats while sparing active background targets.
func (r *DynamicTargetRegistry) evictLocked(now time.Time) {
	if r.statsTTL > 0 {
		cutoff := now.Add(-r.statsTTL)
		for k, ts := range r.lastSeen {
			// Active background targets remain pinned until explicitly removed.
			if _, active := r.targets[k]; active {
				continue
			}
			if ts.Before(cutoff) {
				delete(r.stats, k)
				delete(r.lastSeen, k)
			}
		}
	}

	limit := r.maxStats
	if limit <= 0 {
		limit = defaultMaxRegistryStats
	}
	for len(r.stats) > limit {
		var oldestKey string
		var oldestTime time.Time
		for k, ts := range r.lastSeen {
			if _, active := r.targets[k]; active {
				continue
			}
			if oldestKey == "" || ts.Before(oldestTime) {
				oldestKey = k
				oldestTime = ts
			}
		}
		if oldestKey == "" {
			break
		}
		delete(r.stats, oldestKey)
		delete(r.lastSeen, oldestKey)
	}
}

// GetOrCreateStats retrieves or registers a stats object for a target.
func (r *DynamicTargetRegistry) GetOrCreateStats(targetKey, host string, ip netip.Addr, port uint16, proto consts.Protocol, svc string) *stats.Statistics {
	now := time.Now()
	r.mu.Lock()
	defer r.mu.Unlock()

	if st, ok := r.stats[targetKey]; ok {
		r.lastSeen[targetKey] = now
		return st
	}

	r.evictLocked(now)

	st := stats.NewStatistics(stats.Options{
		Hostname: host,
		IP:       ip,
		Port:     port,
		Protocol: proto,
	})

	r.stats[targetKey] = st
	r.lastSeen[targetKey] = now
	// Re-check capacity in case insertion pushed len(r.stats) over maxStats; stop if only pinned targets remain.
	for len(r.stats) > r.maxStats {
		prevLen := len(r.stats)
		r.evictLocked(now)
		if len(r.stats) >= prevLen {
			break
		}
	}
	return st
}

// RegisterTarget registers a dynamic background target and starts its worker.
func (r *DynamicTargetRegistry) RegisterTarget(t *DynamicTarget) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	if _, exists := r.targets[t.Target]; exists {
		return fmt.Errorf("target %q is already registered", t.Target)
	}

	r.targets[t.Target] = t
	r.stats[t.Target] = t.Stats
	r.lastSeen[t.Target] = time.Now()
	return nil
}

// RemoveTarget stops and deregisters a dynamic target from the fleet.
func (r *DynamicTargetRegistry) RemoveTarget(targetID string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()

	// Match across map key, display target, hostname, or UUID so callers can deregister by any identifier.
	for k, t := range r.targets {
		if k == targetID || t.Target == targetID || t.Host == targetID || t.ID == targetID {
			if t.cancel != nil {
				t.cancel()
			}
			delete(r.targets, k)
			delete(r.stats, k)
			delete(r.lastSeen, k)
			return true
		}
	}

	return false
}

// ==================================================
// Fleet Snapshot & Lifecycle Queries
// ==================================================

// GetFleetTargets returns a slice of FleetTarget snapshots for web metrics and API queries.
func (r *DynamicTargetRegistry) GetFleetTargets() []printers.FleetTarget {
	r.mu.RLock()
	defer r.mu.RUnlock()

	fleet := make([]printers.FleetTarget, 0, len(r.stats))

	// Include registered background targets
	for _, t := range r.targets {
		fleet = append(fleet, printers.FleetTarget{
			Target:      t.Target,
			Host:        t.Host,
			Port:        t.Port,
			Protocol:    t.Protocol,
			ServiceName: t.ServiceName,
			Stats:       t.Stats,
		})
	}

	// Include ad-hoc triggered stats that aren't background targets
	for key, st := range r.stats {
		if _, exists := r.targets[key]; !exists {
			snap := st.Snapshot()
			fleet = append(fleet, printers.FleetTarget{
				Target:   key,
				Host:     snap.Hostname,
				Port:     snap.Port,
				Protocol: snap.Protocol,
				Stats:    st,
			})
		}
	}

	return fleet
}

// TargetCount returns the total number of tracked targets.
func (r *DynamicTargetRegistry) TargetCount() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.stats)
}

// Reset clears all in-memory stats.
func (r *DynamicTargetRegistry) Reset() {
	r.mu.Lock()
	defer r.mu.Unlock()

	for _, st := range r.stats {
		st.Reset()
	}
}
