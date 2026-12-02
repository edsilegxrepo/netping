// Package stats provides thread-safe statistical telemetry tracking, RFC 3550 network jitter calculation,
// running latency aggregates, uptime/downtime streak tracking, and immutable snapshot generation for netping.
//
// Objectives:
//   - Calculate real-time latency aggregates (min, max, average, jitter, packet loss) in O(1) time.
//   - Compute statistical interarrival network jitter compliant with RFC 3550.
//   - Track uptime/downtime streaks, DNS IP changes, and latest protocol diagnostics.
//   - Expose thread-safe immutable snapshots (Snapshot, ViewSnapshot) for TUI rendering, file exports, and REST APIs.
//
// Core Components:
//   - Statistics: Thread-safe operational state accumulating probe history, streaks, and metrics.
//   - Snapshot / ViewSnapshot: Immutable point-in-time representations safe for consumption without lock retention.
//   - RecordSuccess / RecordSuccessWithDetails / RecordFailure / RecordFailureWithDowntime: Atomically update counters, streak intervals, and jitter estimates.
//   - Finalize / Reset: Close active streaks at shutdown or reset runtime counters while preserving target identity.
//
// Functionality & Data Flow:
//
//	Probe Execution -> Statistics.Record* -> RWMutex Write -> Jitter/Streak/Loss Math -> Snapshot()/View() -> UI / Exporters.
package stats

import (
	"fmt"
	"math"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/edsilegx/netping/pkg/consts"
)

// ==================================================
// Core State & Constructor
// ==================================================

// Statistics holds thread-safe runtime telemetry, RTT aggregates, uptime/downtime streaks,
// and latest protocol diagnostics for a single monitored target.
type Statistics struct {
	Mu                        sync.RWMutex
	IP                        netip.Addr
	Port                      uint16
	Protocol                  consts.Protocol
	Hostname                  string
	DestWasDown               bool
	DestIsIP                  bool
	LocalAddr                 net.Addr
	StartTime                 time.Time
	EndTime                   time.Time
	UpTime                    time.Duration
	DownTime                  time.Duration
	Successful                int
	Failed                    int
	TotalSuccessfulProbes     uint
	TotalUnsuccessfulProbes   uint
	LastSuccessfulProbe       time.Time     // Timestamp of the last successful probe.
	LastUnsuccessfulProbe     time.Time     // Timestamp of the last unsuccessful probe.
	TotalDowntime             time.Duration // Total accumulated downtime.
	TotalUptime               time.Duration // Total accumulated uptime.
	StartOfUptime             time.Time     // Timestamp when the current uptime started.
	StartOfDowntime           time.Time     // Timestamp when the current downtime started.
	LongestUptime             LongestTime   // Data structure holding information about the longest uptime.
	LongestDowntime           LongestTime   // Data structure holding information about the longest downtime.
	HostnameChanges           []HostnameChange
	RetriedHostnameLookups    uint
	OngoingSuccessfulProbes   uint // Count of ongoing successful probes.
	OngoingUnsuccessfulProbes uint // Count of ongoing unsuccessful probes.
	LongestUp                 LongestTime
	LongestDown               LongestTime
	RTT                       []float32
	LatestRTT                 float32
	MinRTT                    float32
	MaxRTT                    float32
	SumRTT                    float64
	CountRTT                  uint
	Jitter                    float32
	LastFailureReason         string
	RTTResults                RTTResult
	HostChanges               []HostnameChange
	HasResults                bool
	WithTimestamp             bool
	WithSourceAddress         bool
	WithDiags                 bool
	LatestDiagnostics         string
	LatestDNSTime             time.Duration
	LatestTCPTime             time.Duration
	LatestTLSTime             time.Duration
	LatestTTFB                time.Duration
	LatestHTTPStatus          int
	LatestCertExpiry          time.Time
}

// Options configures initial target metadata and display flags when constructing Statistics.
type Options struct {
	Hostname          string
	IP                netip.Addr
	Port              uint16
	Protocol          consts.Protocol
	TargetIsIP        bool
	LocalAddr         net.Addr
	WithTimestamp     bool
	WithSourceAddress bool
	WithDiags         bool
}

// NewStatistics creates an initialized Statistics tracker for the target described by opts,
// defaulting empty Protocol values to consts.TCP and recording the initial resolved IP entry.
func NewStatistics(opts Options) *Statistics {
	proto := opts.Protocol
	if proto == "" {
		proto = consts.TCP
	}

	return &Statistics{
		Hostname:          opts.Hostname,
		IP:                opts.IP,
		Port:              opts.Port,
		DestIsIP:          opts.TargetIsIP,
		LocalAddr:         opts.LocalAddr,
		WithTimestamp:     opts.WithTimestamp,
		WithSourceAddress: opts.WithSourceAddress,
		WithDiags:         opts.WithDiags,
		Protocol:          proto,
		RTTResults:        RTTResult{HasResults: false},
		LongestUptime:     LongestTime{},
		LongestDowntime:   LongestTime{},
		HostnameChanges: []HostnameChange{{
			Addr: opts.IP,
			When: time.Now(),
		}},
		StartTime: time.Now(),
	}
}

// ==================================================
// Thread-Safe Accessors & Target Metadata Mutators
// ==================================================

// IPStr returns the string representation of the current target IP address under RLock.
func (s *Statistics) IPStr() string {
	s.Mu.RLock()
	defer s.Mu.RUnlock()
	return s.IP.String()
}

// PortStr returns the target port formatted as a decimal string under RLock.
func (s *Statistics) PortStr() string {
	s.Mu.RLock()
	defer s.Mu.RUnlock()
	return fmt.Sprint(s.Port)
}

// SourceAddr returns the local socket address string if recorded, or an empty string otherwise.
func (s *Statistics) SourceAddr() string {
	s.Mu.RLock()
	defer s.Mu.RUnlock()
	if s.LocalAddr == nil {
		return ""
	}
	return s.LocalAddr.String()
}

// StartTimeFormatted returns the probe session start timestamp formatted with time.DateTime.
func (s *Statistics) StartTimeFormatted() string {
	s.Mu.RLock()
	defer s.Mu.RUnlock()
	return s.StartTime.Format(time.DateTime)
}

// EndTimeFormatted returns the probe session end timestamp formatted with time.DateTime.
func (s *Statistics) EndTimeFormatted() string {
	s.Mu.RLock()
	defer s.Mu.RUnlock()
	return s.EndTime.Format(time.DateTime)
}

// ProtocolStr returns the configured probe protocol name under RLock.
func (s *Statistics) ProtocolStr() string {
	s.Mu.RLock()
	defer s.Mu.RUnlock()
	return string(s.Protocol)
}

// RTTStr returns the latest RTT formatted to three decimal places under RLock.
func (s *Statistics) RTTStr() string {
	s.Mu.RLock()
	defer s.Mu.RUnlock()
	return fmt.Sprintf("%.3f", s.LatestRTT)
}

// HostnameCopy returns a thread-safe copy of the target hostname.
func (s *Statistics) HostnameCopy() string {
	s.Mu.RLock()
	defer s.Mu.RUnlock()
	return s.Hostname
}

// IsDestIP reports whether the target was specified directly as an IP address rather than a hostname.
func (s *Statistics) IsDestIP() bool {
	s.Mu.RLock()
	defer s.Mu.RUnlock()
	return s.DestIsIP
}

// IsDestDown reports whether the target is currently in a downtime streak.
func (s *Statistics) IsDestDown() bool {
	s.Mu.RLock()
	defer s.Mu.RUnlock()
	return s.DestWasDown
}

// SetEndTime updates the session end timestamp under write lock.
func (s *Statistics) SetEndTime(t time.Time) {
	s.Mu.Lock()
	defer s.Mu.Unlock()
	s.EndTime = t
}

// PrepareForPrintStats atomically updates live longest streaks and RTT aggregate summary before printing.
func (s *Statistics) PrepareForPrintStats(calc func([]float32) RTTResult) {
	s.Mu.Lock()
	defer s.Mu.Unlock()

	// Fold any currently active streak into LongestDowntime/LongestUptime so printed summaries reflect live state.
	if s.DestWasDown && !s.StartOfDowntime.IsZero() {
		setLongestDurationLocked(s.StartOfDowntime, time.Since(s.StartOfDowntime), &s.LongestDowntime)
	} else if !s.StartOfUptime.IsZero() {
		setLongestDurationLocked(s.StartOfUptime, time.Since(s.StartOfUptime), &s.LongestUptime)
	}
	// Pass a clone so percentile calculators that sort in-place cannot mutate s.RTT.
	s.RTTResults = calc(slices.Clone(s.RTT))
}

// IncrementRetriedHostnameLookups atomically increments and returns the retried DNS lookup counter.
func (s *Statistics) IncrementRetriedHostnameLookups() uint {
	s.Mu.Lock()
	defer s.Mu.Unlock()
	s.RetriedHostnameLookups++
	return s.RetriedHostnameLookups
}

// UpdateResolvedIP updates the active target IP and appends to HostnameChanges when the IP changes.
func (s *Statistics) UpdateResolvedIP(newIP netip.Addr, now time.Time) {
	s.Mu.Lock()
	defer s.Mu.Unlock()
	s.IP = newIP
	// Deduplicate consecutive identical resolutions so only actual IP transitions are recorded.
	if len(s.HostnameChanges) == 0 || s.HostnameChanges[len(s.HostnameChanges)-1].Addr != newIP {
		s.HostnameChanges = append(s.HostnameChanges, HostnameChange{
			Addr: newIP,
			When: now,
		})
	}
}

// ==================================================
// Auxiliary Telemetry & Snapshot Types
// ==================================================

// RTTResult holds statistics for round-trip times (RTT) results.
type RTTResult struct {
	Min        float32 // Minimum RTT value.
	Max        float32 // Maximum RTT value.
	Average    float32 // Average RTT value.
	Jitter     float32 // Jitter value (RFC 3550).
	P95        float32 // 95th percentile RTT.
	P99        float32 // 99th percentile RTT.
	HasResults bool    // Flag indicating whether RTT results are available.
}

// LongestTime holds information about the longest period of uptime or downtime.
type LongestTime struct {
	Start    time.Time     // Start time of the longest period.
	End      time.Time     // End time of the longest period.
	Duration time.Duration // Duration of the longest period.
}

// NewLongestTime creates and returns a LongestTime instance with the provided start time and duration.
func NewLongestTime(startTime time.Time, duration time.Duration) LongestTime {
	return LongestTime{
		Start:    startTime,
		End:      startTime.Add(duration),
		Duration: duration,
	}
}

// HostnameChange represents changes in the IP address associated with a hostname.
type HostnameChange struct {
	Addr netip.Addr // New IP address associated with the hostname.
	When time.Time  // Timestamp of when the change occurred.
}

// Snapshot provides an immutable point-in-time snapshot of target statistics.
type Snapshot struct {
	Hostname              string    `json:"hostname"`
	IP                    string    `json:"ip"`
	Port                  uint16    `json:"port"`
	Protocol              string    `json:"protocol"`
	TotalSent             uint      `json:"total_sent"`
	TotalSuccess          uint      `json:"total_success"`
	TotalFailed           uint      `json:"total_failed"`
	PacketLoss            float64   `json:"packet_loss"`
	LatestRTT             float32   `json:"latest_rtt"`
	MinRTT                float32   `json:"min_rtt"`
	AvgRTT                float32   `json:"avg_rtt"`
	MaxRTT                float32   `json:"max_rtt"`
	Jitter                float32   `json:"jitter"`
	LastSuccessfulProbe   time.Time `json:"last_successful_probe,omitempty"`
	LastUnsuccessfulProbe time.Time `json:"last_unsuccessful_probe,omitempty"`
	LastFailureReason     string    `json:"last_failure_reason,omitempty"`
	UptimeDuration        string    `json:"uptime_duration"`
	StartTime             time.Time `json:"start_time"`
}

// ==================================================
// Probe Recording & Streak Lifecycle
// ==================================================

// RecordSuccess updates statistics for a successful probe in O(1) time.
func (s *Statistics) RecordSuccess(rtt float32, now time.Time) {
	s.Mu.Lock()
	defer s.Mu.Unlock()
	s.recordSuccessLocked(rtt, now)
}

// recordSuccessLocked updates RTT aggregates, RFC 3550 jitter, and the bounded RTT history window.
// Caller must hold s.Mu.Lock().
func (s *Statistics) recordSuccessLocked(rtt float32, now time.Time) {
	s.TotalSuccessfulProbes++
	s.Successful++
	s.HasResults = true
	s.OngoingSuccessfulProbes++
	s.OngoingUnsuccessfulProbes = 0
	s.LastSuccessfulProbe = now

	if s.CountRTT == 0 {
		s.MinRTT = rtt
		s.MaxRTT = rtt
		s.SumRTT = float64(rtt)
		s.CountRTT = 1
		s.Jitter = 0
	} else {
		if rtt < s.MinRTT {
			s.MinRTT = rtt
		}
		if rtt > s.MaxRTT {
			s.MaxRTT = rtt
		}
		s.SumRTT += float64(rtt)
		s.CountRTT++
		// RFC 3550 interarrival jitter algorithm:
		// D(i-1, i) = |RTT_i - RTT_{i-1}|
		// J_i = J_{i-1} + (|D(i-1, i)| - J_{i-1}) / 16
		d := math.Abs(float64(rtt - s.LatestRTT))
		s.Jitter += float32((d - float64(s.Jitter)) / 16.0)
	}
	s.LatestRTT = rtt
	s.RTT = append(s.RTT, rtt)
	// Cap retained RTT samples at 5000 entries to bound memory during long-running probe sessions.
	if len(s.RTT) > 5000 {
		s.RTT = s.RTT[len(s.RTT)-5000:]
	}
}

// setLongestDurationLocked updates lt in place if duration exceeds the previously recorded maximum.
func setLongestDurationLocked(startTime time.Time, duration time.Duration, lt *LongestTime) {
	if duration > lt.Duration {
		lt.Start = startTime
		lt.End = startTime.Add(duration)
		lt.Duration = duration
	}
}

// RecordSuccessWithDetails atomically records a successful probe together with protocol diagnostics,
// phase timings, and uptime/downtime streak recovery under a single lock acquisition.
func (s *Statistics) RecordSuccessWithDetails(
	rtt float32,
	now time.Time,
	localAddr net.Addr,
	diag string,
	dns, tcp, tls, ttfb time.Duration,
	httpStatus int,
	certExpiry time.Time,
) (wasDown bool, downDuration time.Duration) {
	s.Mu.Lock()
	defer s.Mu.Unlock()

	s.recordSuccessLocked(rtt, now)
	if localAddr != nil {
		s.LocalAddr = localAddr
	}
	s.LatestDiagnostics = diag
	s.LatestDNSTime = dns
	s.LatestTCPTime = tcp
	s.LatestTLSTime = tls
	s.LatestTTFB = ttfb
	s.LatestHTTPStatus = httpStatus
	s.LatestCertExpiry = certExpiry

	// Transition from down to up under the same lock so downtime totals and LongestDown stay consistent.
	if s.DestWasDown {
		s.DestWasDown = false
		downDuration = now.Sub(s.StartOfDowntime)
		s.TotalDowntime += downDuration
		s.DownTime = downDuration
		setLongestDurationLocked(s.StartOfDowntime, downDuration, &s.LongestDown)
		s.StartOfUptime = now
		wasDown = true
	} else if s.StartOfUptime.IsZero() {
		s.StartOfUptime = now
	}
	return wasDown, downDuration
}

// RecordFailure updates statistics for a failed probe in O(1) time.
func (s *Statistics) RecordFailure(reason string, now time.Time) {
	s.Mu.Lock()
	defer s.Mu.Unlock()

	s.TotalUnsuccessfulProbes++
	s.Failed++
	s.OngoingUnsuccessfulProbes++
	s.OngoingSuccessfulProbes = 0
	s.LastUnsuccessfulProbe = now
	s.LastFailureReason = reason
}

// RecordFailureWithDowntime atomically records a failed probe and starts downtime tracking if needed.
func (s *Statistics) RecordFailureWithDowntime(reason string, now time.Time) (ongoingUnsuccessful uint) {
	s.Mu.Lock()
	defer s.Mu.Unlock()

	s.TotalUnsuccessfulProbes++
	s.Failed++
	s.OngoingUnsuccessfulProbes++
	s.OngoingSuccessfulProbes = 0
	s.LastUnsuccessfulProbe = now
	s.LastFailureReason = reason

	// Mark downtime start only on the initial transition into the down state.
	if !s.DestWasDown {
		s.DestWasDown = true
		s.StartOfDowntime = now
	}
	return s.OngoingUnsuccessfulProbes
}

// Finalize closes active uptime or downtime streaks at end of probing.
func (s *Statistics) Finalize(now time.Time) {
	s.Mu.Lock()
	defer s.Mu.Unlock()

	s.EndTime = now
	s.UpTime = s.EndTime.Sub(s.StartTime)

	if s.DestWasDown {
		if !s.StartOfDowntime.IsZero() {
			downDuration := s.EndTime.Sub(s.StartOfDowntime)
			s.TotalDowntime += downDuration
			s.DownTime = downDuration
			setLongestDurationLocked(s.StartOfDowntime, downDuration, &s.LongestDown)
		}
	} else if !s.StartOfUptime.IsZero() {
		upDuration := s.EndTime.Sub(s.StartOfUptime)
		s.TotalUptime += upDuration
		setLongestDurationLocked(s.StartOfUptime, upDuration, &s.LongestUp)
	}
}

// ==================================================
// Snapshot Views & Reset
// ==================================================

// ViewSnapshot provides a complete immutable copy of Statistics safe for concurrent rendering/export without holding locks.
type ViewSnapshot struct {
	Hostname                  string
	IP                        string
	Port                      uint16
	Protocol                  string
	SourceAddr                string
	DestIsIP                  bool
	WithTimestamp             bool
	WithSourceAddress         bool
	WithDiags                 bool
	OngoingSuccessfulProbes   uint
	OngoingUnsuccessfulProbes uint
	TotalSuccessfulProbes     uint
	TotalUnsuccessfulProbes   uint
	LastSuccessfulProbe       time.Time
	LastUnsuccessfulProbe     time.Time
	LastFailureReason         string
	LatestRTT                 float32
	LatestDiagnostics         string
	LatestDNSTime             time.Duration
	LatestTCPTime             time.Duration
	LatestTLSTime             time.Duration
	LatestTTFB                time.Duration
	LatestHTTPStatus          int
	LatestCertExpiry          time.Time
	DownTime                  time.Duration
	TotalUptime               time.Duration
	TotalDowntime             time.Duration
	LongestUp                 LongestTime
	LongestDown               LongestTime
	RetriedHostnameLookups    uint
	HostnameChanges           []HostnameChange
	RTTResults                RTTResult
	RTT                       []float32
	Jitter                    float32
	StartTime                 time.Time
	EndTime                   time.Time
}

// View captures an immutable full ViewSnapshot under RLock for lock-free formatting and I/O.
func (s *Statistics) View() ViewSnapshot {
	s.Mu.RLock()
	defer s.Mu.RUnlock()

	return ViewSnapshot{
		Hostname:                  s.Hostname,
		IP:                        s.IP.String(),
		Port:                      s.Port,
		Protocol:                  string(s.Protocol),
		SourceAddr:                localAddrStr(s.LocalAddr),
		DestIsIP:                  s.DestIsIP,
		WithTimestamp:             s.WithTimestamp,
		WithSourceAddress:         s.WithSourceAddress,
		WithDiags:                 s.WithDiags,
		OngoingSuccessfulProbes:   s.OngoingSuccessfulProbes,
		OngoingUnsuccessfulProbes: s.OngoingUnsuccessfulProbes,
		TotalSuccessfulProbes:     s.TotalSuccessfulProbes,
		TotalUnsuccessfulProbes:   s.TotalUnsuccessfulProbes,
		LastSuccessfulProbe:       s.LastSuccessfulProbe,
		LastUnsuccessfulProbe:     s.LastUnsuccessfulProbe,
		LastFailureReason:         s.LastFailureReason,
		LatestRTT:                 s.LatestRTT,
		LatestDiagnostics:         s.LatestDiagnostics,
		LatestDNSTime:             s.LatestDNSTime,
		LatestTCPTime:             s.LatestTCPTime,
		LatestTLSTime:             s.LatestTLSTime,
		LatestTTFB:                s.LatestTTFB,
		LatestHTTPStatus:          s.LatestHTTPStatus,
		LatestCertExpiry:          s.LatestCertExpiry,
		DownTime:                  s.DownTime,
		TotalUptime:               s.TotalUptime,
		TotalDowntime:             s.TotalDowntime,
		LongestUp:                 s.LongestUp,
		LongestDown:               s.LongestDown,
		RetriedHostnameLookups:    s.RetriedHostnameLookups,
		// Clone slices so consumers reading the ViewSnapshot cannot race with subsequent probe writes.
		HostnameChanges: slices.Clone(s.HostnameChanges),
		RTTResults:      s.RTTResults,
		RTT:             slices.Clone(s.RTT),
		Jitter:          s.Jitter,
		StartTime:       s.StartTime,
		EndTime:         s.EndTime,
	}
}

// localAddrStr formats an optional net.Addr safely, returning "" when nil.
func localAddrStr(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	return addr.String()
}

// Snapshot returns an immutable point-in-time snapshot of the statistics.
func (s *Statistics) Snapshot() Snapshot {
	s.Mu.RLock()
	defer s.Mu.RUnlock()

	total := s.TotalSuccessfulProbes + s.TotalUnsuccessfulProbes
	loss := float64(0)
	if total > 0 {
		loss = float64(s.TotalUnsuccessfulProbes) / float64(total) * 100.0
	}

	avg := float32(0)
	if s.CountRTT > 0 {
		avg = float32(s.SumRTT / float64(s.CountRTT))
	}

	uptimeStr := ""
	if !s.StartTime.IsZero() {
		uptimeStr = time.Since(s.StartTime).Round(time.Second).String()
	}

	return Snapshot{
		Hostname:              s.Hostname,
		IP:                    s.IP.String(),
		Port:                  s.Port,
		Protocol:              string(s.Protocol),
		TotalSent:             total,
		TotalSuccess:          s.TotalSuccessfulProbes,
		TotalFailed:           s.TotalUnsuccessfulProbes,
		PacketLoss:            loss,
		LatestRTT:             s.LatestRTT,
		MinRTT:                s.MinRTT,
		AvgRTT:                avg,
		MaxRTT:                s.MaxRTT,
		Jitter:                s.Jitter,
		LastSuccessfulProbe:   s.LastSuccessfulProbe,
		LastUnsuccessfulProbe: s.LastUnsuccessfulProbe,
		LastFailureReason:     s.LastFailureReason,
		UptimeDuration:        uptimeStr,
		StartTime:             s.StartTime,
	}
}

// Reset clears historical RTT and counter metrics while preserving target identity.
func (s *Statistics) Reset() {
	s.Mu.Lock()
	defer s.Mu.Unlock()
	s.RTT = make([]float32, 0, 500)
	s.MinRTT = 0
	s.MaxRTT = 0
	s.SumRTT = 0
	s.CountRTT = 0
	s.LatestRTT = 0
	s.Jitter = 0
	s.TotalSuccessfulProbes = 0
	s.TotalUnsuccessfulProbes = 0
	s.Successful = 0
	s.Failed = 0
	s.OngoingSuccessfulProbes = 0
	s.OngoingUnsuccessfulProbes = 0
	s.StartTime = time.Now()
}
