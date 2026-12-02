// File: pkg/web/broadcaster.go
//
// Objectives:
//   - Distribute real-time probe telemetry events to connected SSE clients without blocking prober loops.
//   - Maintain a bounded, thread-safe in-memory history buffer for REST queries and exports.
//
// Core Components:
//   - ProbeEvent: Canonical SSE and REST probe measurement payload with latency breakdown and summary stats.
//   - Broadcaster: RWMutex-protected fan-out hub and ring-like history buffer.
//
// Functionality & Data Flow:
//   Prober -> Broadcaster.Broadcast() -> Append/trim history + non-blocking fan-out to subscriber channels.
//   REST/SSE Handlers -> Subscribe() / GetProbes() / GetHistory() -> JSON or text/event-stream responses.

package web

import (
	"sync"
	"time"

	"github.com/edsilegx/netping/pkg/utils"
)

// ==================================================
// Event Payload Types
// ==================================================

// ProbeEvent represents a single probe measurement and cumulative target statistics
// streamed over SSE and retained in Broadcaster history.
type ProbeEvent struct {
	RawTime        time.Time `json:"-"`
	Timestamp      string    `json:"timestamp"`
	Sequence       uint      `json:"sequence"`
	Success        bool      `json:"success"`
	RTT            float64   `json:"rtt"`
	Target         string    `json:"target"`
	Hostname       string    `json:"hostname"`
	IP             string    `json:"ip"`
	Port           uint16    `json:"port"`
	Protocol       string    `json:"protocol"`
	Diagnostics    string    `json:"diagnostics,omitempty"`
	Error          string    `json:"error,omitempty"`
	DNSTime        float64   `json:"dns_time,omitempty"`
	TCPTime        float64   `json:"tcp_time,omitempty"`
	TLSTime        float64   `json:"tls_time,omitempty"`
	TTFB           float64   `json:"ttfb,omitempty"`
	HTTPStatus     int       `json:"http_status,omitempty"`
	TotalSent      uint      `json:"total_sent"`
	TotalSuccess   uint      `json:"total_success"`
	TotalFailed    uint      `json:"total_failed"`
	PacketLoss     float64   `json:"packet_loss"`
	AvgRTT         float64   `json:"avg_rtt"`
	MinRTT         float64   `json:"min_rtt"`
	MaxRTT         float64   `json:"max_rtt"`
	P95RTT         float64   `json:"p95_rtt"`
	P99RTT         float64   `json:"p99_rtt"`
	Jitter         float64   `json:"jitter"`
	UptimeDuration string    `json:"uptime_duration"`
}

// ==================================================
// Broadcaster Lifecycle & History Capacity
// ==================================================

// Broadcaster manages real-time Server-Sent Events subscriber channels and probe history.
type Broadcaster struct {
	mu          sync.RWMutex
	subscribers map[chan ProbeEvent]struct{}
	history     []ProbeEvent
	maxHistory  int
}

// NewBroadcaster constructs a new event broadcaster with a 1,000,000 event capacity.
func NewBroadcaster() *Broadcaster {
	return &Broadcaster{
		subscribers: make(map[chan ProbeEvent]struct{}),
		history:     make([]ProbeEvent, 0, 500),
		maxHistory:  1000000,
	}
}

// trimProbeHistory keeps at most the newest limit events and zeroes the discarded slice backing array
// so old string fields can be garbage-collected promptly.
func trimProbeHistory(h []ProbeEvent, limit int) []ProbeEvent {
	if limit <= 0 || len(h) <= limit {
		return h
	}
	trimmed := make([]ProbeEvent, limit)
	copy(trimmed, h[len(h)-limit:])
	// Zero original backing array to release references to Diagnostics/Error strings.
	clear(h)
	return trimmed
}

// SetMaxHistory sets the maximum in-memory event retention limit (capped between 100 and 5,000,000).
func (b *Broadcaster) SetMaxHistory(limit int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if limit <= 0 {
		limit = 1000000
	}
	if limit > 5000000 {
		limit = 5000000
	}
	b.maxHistory = limit
	b.history = trimProbeHistory(b.history, b.maxHistory)
}

// GetMaxHistory returns the configured maximum in-memory event retention limit.
func (b *Broadcaster) GetMaxHistory() int {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.maxHistory <= 0 {
		return 1000000
	}
	return b.maxHistory
}

// GetHistoryCount returns the current count of stored historical probe events.
func (b *Broadcaster) GetHistoryCount() int {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return len(b.history)
}

// ==================================================
// Subscriber Management
// ==================================================

// Subscribe registers a new subscriber channel.
func (b *Broadcaster) Subscribe() chan ProbeEvent {
	b.mu.Lock()
	defer b.mu.Unlock()

	// Buffered channel absorbs transient client read stalls without dropping immediately.
	ch := make(chan ProbeEvent, 32)
	b.subscribers[ch] = struct{}{}
	return ch
}

// Unsubscribe removes and closes a subscriber channel.
func (b *Broadcaster) Unsubscribe(ch chan ProbeEvent) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if _, ok := b.subscribers[ch]; ok {
		delete(b.subscribers, ch)
		close(ch)
	}
}

// ==================================================
// History Querying & Reset
// ==================================================

// GetHistory returns a copy of all accumulated probe events.
func (b *Broadcaster) GetHistory() []ProbeEvent {
	b.mu.RLock()
	defer b.mu.RUnlock()

	res := make([]ProbeEvent, len(b.history))
	copy(res, b.history)
	return res
}

// GetProbes retrieves a paginated and optionally filtered window of probe events from history (newest first).
func (b *Broadcaster) GetProbes(target, status string, limit, offset int) ([]ProbeEvent, int) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	if limit <= 0 || limit > 500 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}

	filtered := make([]ProbeEvent, 0, min(limit, len(b.history)))
	totalMatching := 0

	// Walk backwards to return matching events in reverse-chronological (newest-first) order.
	for i := len(b.history) - 1; i >= 0; i-- {
		ev := b.history[i]
		if target != "" && ev.Target != target && ev.Hostname != target && ev.IP != target {
			continue
		}
		if status == "success" && !ev.Success {
			continue
		}
		if status == "failed" && ev.Success {
			continue
		}
		totalMatching++
		if totalMatching > offset && len(filtered) < limit {
			filtered = append(filtered, ev)
		}
	}

	return filtered, totalMatching
}

// ==================================================
// Event Dispatch
// ==================================================

// Broadcast sends a ProbeEvent to all active subscribers and stores it in history.
func (b *Broadcaster) Broadcast(event ProbeEvent) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if event.RawTime.IsZero() {
		event.RawTime = time.Now()
	}
	if event.Timestamp == "" {
		event.Timestamp = event.RawTime.Format("15:04:05.000")
	}

	// Normalize untrusted remote banners/errors to single-line text before storage and SSE emission.
	event.Diagnostics = utils.SanitizeSingleLine(event.Diagnostics)
	event.Error = utils.SanitizeSingleLine(event.Error)

	b.history = append(b.history, event)
	maxCap := b.maxHistory
	if maxCap <= 0 {
		maxCap = 1000000
	}
	b.history = trimProbeHistory(b.history, maxCap)

	for ch := range b.subscribers {
		select {
		case ch <- event:
		default:
			// Non-blocking drop if client buffer is full
		}
	}
}

// ClearHistory resets the broadcaster probe history.
func (b *Broadcaster) ClearHistory() {
	b.mu.Lock()
	defer b.mu.Unlock()
	clear(b.history)
	b.history = make([]ProbeEvent, 0, 500)
}
