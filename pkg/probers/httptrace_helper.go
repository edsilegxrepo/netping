package probers

import (
	"crypto/tls"
	"net"
	"net/http/httptrace"
	"sync"
	"time"
)

// HTTPTraceSnapshot holds an immutable point-in-time capture of httptrace timings and TLS state.
type HTTPTraceSnapshot struct {
	DNSStart       time.Time
	ConnStart      time.Time
	ConnDone       time.Time
	FirstByte      time.Time
	DNSTime        time.Duration
	TCPTime        time.Duration
	TLSTime        time.Duration
	TTFB           time.Duration
	LocalAddr      net.Addr
	CertExpiry     time.Time
	CertSubject    string
	CertIssuer     string
	TLSVersion     uint16
	TLSCipherSuite uint16
	ALPNProto      string
	HasTLSState    bool
	TLSState       tls.ConnectionState
}

// HTTPTraceCollector captures httptrace callbacks safely across concurrent transport goroutines.
type HTTPTraceCollector struct {
	mu             sync.Mutex
	start          time.Time
	dnsStart       time.Time
	dnsDone        time.Time
	connStart      time.Time
	connDone       time.Time
	tlsStart       time.Time
	tlsDone        time.Time
	firstByte      time.Time
	localAddr      net.Addr
	certExpiry     time.Time
	certSubject    string
	certIssuer     string
	tlsVersion     uint16
	tlsCipherSuite uint16
	alpnProto      string
	hasTLSState    bool
	tlsState       tls.ConnectionState
}

// NewHTTPTraceCollector creates a thread-safe httptrace timing collector anchored at start.
func NewHTTPTraceCollector(start time.Time) *HTTPTraceCollector {
	return &HTTPTraceCollector{start: start}
}

// ClientTrace returns an *httptrace.ClientTrace synchronized by c.mu.
func (c *HTTPTraceCollector) ClientTrace() *httptrace.ClientTrace {
	return &httptrace.ClientTrace{
		DNSStart: func(_ httptrace.DNSStartInfo) {
			now := time.Now()
			c.mu.Lock()
			c.dnsStart = now
			c.mu.Unlock()
		},
		DNSDone: func(_ httptrace.DNSDoneInfo) {
			now := time.Now()
			c.mu.Lock()
			c.dnsDone = now
			c.mu.Unlock()
		},
		ConnectStart: func(_, _ string) {
			now := time.Now()
			c.mu.Lock()
			if c.dnsStart.IsZero() {
				c.dnsStart = now
				c.dnsDone = now
			}
			c.connStart = now
			c.mu.Unlock()
		},
		ConnectDone: func(_, _ string, _ error) {
			now := time.Now()
			c.mu.Lock()
			c.connDone = now
			c.mu.Unlock()
		},
		TLSHandshakeStart: func() {
			now := time.Now()
			c.mu.Lock()
			if c.connStart.IsZero() {
				c.connStart = now
				c.connDone = now
			}
			c.tlsStart = now
			c.mu.Unlock()
		},
		TLSHandshakeDone: func(state tls.ConnectionState, _ error) {
			now := time.Now()
			c.mu.Lock()
			c.tlsDone = now
			c.tlsState = state
			c.hasTLSState = true
			c.tlsVersion = state.Version
			c.tlsCipherSuite = state.CipherSuite
			c.alpnProto = state.NegotiatedProtocol
			if len(state.PeerCertificates) > 0 {
				c.certExpiry = state.PeerCertificates[0].NotAfter
				c.certSubject = state.PeerCertificates[0].Subject.CommonName
				c.certIssuer = state.PeerCertificates[0].Issuer.CommonName
			}
			c.mu.Unlock()
		},
		GotConn: func(info httptrace.GotConnInfo) {
			if info.Conn == nil {
				return
			}
			addr := info.Conn.LocalAddr()
			c.mu.Lock()
			c.localAddr = addr
			c.mu.Unlock()
		},
		GotFirstResponseByte: func() {
			now := time.Now()
			c.mu.Lock()
			c.firstByte = now
			c.mu.Unlock()
		},
	}
}

// Snapshot computes immutable phase durations and returns captured metadata safely.
func (c *HTTPTraceCollector) Snapshot() HTTPTraceSnapshot {
	c.mu.Lock()
	defer c.mu.Unlock()

	return HTTPTraceSnapshot{
		DNSStart:       c.dnsStart,
		ConnStart:      c.connStart,
		ConnDone:       c.connDone,
		FirstByte:      c.firstByte,
		DNSTime:        timeSubOrZero(c.dnsDone, c.dnsStart),
		TCPTime:        timeSubOrZero(c.connDone, c.connStart),
		TLSTime:        timeSubOrZero(c.tlsDone, c.tlsStart),
		TTFB:           timeSubOrZero(c.firstByte, c.start),
		LocalAddr:      c.localAddr,
		CertExpiry:     c.certExpiry,
		CertSubject:    c.certSubject,
		CertIssuer:     c.certIssuer,
		TLSVersion:     c.tlsVersion,
		TLSCipherSuite: c.tlsCipherSuite,
		ALPNProto:      c.alpnProto,
		HasTLSState:    c.hasTLSState,
		TLSState:       c.tlsState,
	}
}
