// File: pkg/probers/storage.go
//
// Objectives:
//   - Implement Cloud Object Storage health probing for AWS S3, Azure Blob/ADLS,
//     and Google Cloud Storage over HTTPS with phase-level httptrace timing.
//
// Core Components:
//   - StorageType / StorageOptions: Provider enum (s3, azureblob, gcs) and
//     target/TLS/dialer configuration.
//   - Storageing: Pinger implementation sending unauthenticated GET probes and
//     extracting provider request IDs and region headers.
//
// Functionality & Data Flow:
//   - NewStorageing resolves provider default endpoints when no host/IP is given,
//     appends "/?comp=list" for Azure Blob endpoints, disables keep-alives and
//     redirects, and configures TLS with SNI targeting opts.Hostname.
//   - Ping traces DNS/TCP/TLS timings via HTTPTraceCollector, sends GET (adding
//     x-ms-version for Azure Blob), drains up to 4 KiB, and captures provider
//     request IDs (x-amz-request-id, x-ms-request-id, x-goog-request-id).

package probers

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"strings"
	"time"

	"github.com/edsilegx/netping/pkg/consts"
)

// ============================================================================
// Types, Constants & Constructors
// ============================================================================

// StorageType identifies the cloud object storage provider probed by Storageing.
type StorageType string

const (
	// StorageS3 targets Amazon S3 or S3-compatible HTTPS endpoints.
	StorageS3 StorageType = "s3"
	// StorageAzureBlob targets Azure Blob Storage or ADLS Gen2 endpoints.
	StorageAzureBlob StorageType = "azureblob"
	// StorageGCS targets Google Cloud Storage HTTPS endpoints.
	StorageGCS StorageType = "gcs"
)

// StorageOptions configures a Cloud Storage prober instance.
type StorageOptions struct {
	Type       StorageType
	Hostname   string
	IP         netip.Addr
	Port       uint16
	SkipVerify bool
	TLSConfig  *tls.Config
	Timeout    time.Duration
	Dialer     *net.Dialer
}

// Storageing implements Pinger for Cloud Storage Buckets (AWS S3, Azure Blob/ADLS, GCP Cloud Storage).
type Storageing struct {
	storageType StorageType
	hostname    string
	ip          netip.Addr
	port        uint16
	timeout     time.Duration
	url         string
	httpClient  *http.Client
}

// NewStorageing constructs a new Cloud Storage prober.
func NewStorageing(opts StorageOptions) *Storageing {
	port := opts.Port
	if port == 0 {
		port = 443
	}

	target := opts.Hostname
	if target == "" {
		if opts.IP.IsValid() {
			target = opts.IP.String()
		} else {
			switch opts.Type {
			case StorageAzureBlob:
				target = "blob.core.windows.net"
			case StorageGCS:
				target = "storage.googleapis.com"
			case StorageS3:
				fallthrough
			default:
				target = "s3.amazonaws.com"
			}
		}
	}

	suffix := "/"
	if opts.Type == StorageAzureBlob && (strings.Contains(target, "blob.core.windows.net") || strings.Contains(target, "dfs.core.windows.net")) {
		suffix = "/?comp=list"
	}
	targetURL := buildHTTPTargetURL("https", target, port, true, suffix)

	dialContext := (&net.Dialer{Timeout: opts.Timeout}).DialContext
	if opts.Dialer != nil {
		dialContext = opts.Dialer.DialContext
	}

	tr := &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig:   buildProberTLSConfig(opts.Hostname, opts.SkipVerify, opts.TLSConfig),
		DialContext:       dialContext,
	}

	client := &http.Client{
		Transport: tr,
		Timeout:   opts.Timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	return &Storageing{
		storageType: opts.Type,
		hostname:    target,
		ip:          opts.IP,
		port:        port,
		timeout:     opts.Timeout,
		url:         targetURL,
		httpClient:  client,
	}
}

// ============================================================================
// Core Probing Logic
// ============================================================================

// Ping executes an unauthenticated request to the Cloud Storage endpoint and measures end-to-end timing.
func (s *Storageing) Ping(ctx context.Context) ProbeResult {
	start := time.Now()
	tc := NewHTTPTraceCollector(start)

	reqCtx := httptrace.WithClientTrace(ctx, tc.ClientTrace())
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, s.url, nil)
	if err != nil {
		return ProbeResult{Err: err}
	}
	req.Header.Set("User-Agent", consts.DefaultUserAgent("storage"))
	if s.storageType == StorageAzureBlob {
		req.Header.Set("x-ms-version", "2023-08-03")
	}

	start = time.Now()
	resp, err := s.httpClient.Do(req)
	rtt := time.Since(start)
	snap := tc.Snapshot()
	if err != nil {
		return ProbeResult{
			LocalAddr: snap.LocalAddr,
			RTT:       rtt,
			Err:       err,
		}
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	dnsTime := snap.DNSTime
	tcpTime := snap.TCPTime
	tlsTime := snap.TLSTime

	var certExpiry time.Time
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		certExpiry = resp.TLS.PeerCertificates[0].NotAfter
	}

	var diagParts []string
	diagParts = append(diagParts, fmt.Sprintf("Storage: %s", string(s.storageType)))
	diagParts = append(diagParts, fmt.Sprintf("HTTP %d", resp.StatusCode))
	if reqID := resp.Header.Get("x-amz-request-id"); reqID != "" {
		diagParts = append(diagParts, fmt.Sprintf("RequestID: %s", reqID))
	} else if reqID := resp.Header.Get("x-ms-request-id"); reqID != "" {
		diagParts = append(diagParts, fmt.Sprintf("RequestID: %s", reqID))
	} else if reqID := resp.Header.Get("x-goog-request-id"); reqID != "" {
		diagParts = append(diagParts, fmt.Sprintf("RequestID: %s", reqID))
	}
	if region := resp.Header.Get("x-amz-bucket-region"); region != "" {
		diagParts = append(diagParts, fmt.Sprintf("Region: %s", region))
	}
	if srv := resp.Header.Get("Server"); srv != "" {
		diagParts = append(diagParts, fmt.Sprintf("Server: %s", srv))
	}

	return ProbeResult{
		LocalAddr:   snap.LocalAddr,
		RTT:         rtt,
		DNSTime:     dnsTime,
		TCPTime:     tcpTime,
		TLSTime:     tlsTime,
		HTTPStatus:  resp.StatusCode,
		CertExpiry:  certExpiry,
		Diagnostics: strings.Join(diagParts, " │ "),
		Err:         nil,
	}
}
