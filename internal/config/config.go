// Package config handles CLI flag registration, argument permutation, multi-target parsing,
// operational mode resolution, and configuration defaults for netping.
//
// Objectives:
//   - Parse POSIX and GNU-style command-line arguments and positional target endpoints.
//   - Validate conflicting CLI flags and resolve default ports, timeouts, and intervals.
//   - Initialize storage, printer, web server, and daemon operational configs.
//
// Core Components:
//   - Config: Top-level runtime configuration struct.
//   - TargetConfig: Individual target configuration (host, IP, port, protocol, service).
//   - ProcessUserInput / ParseConfig: CLI flag parsing and configuration validation pipeline.
//
// Data Flow:
//
//	os.Args -> permuteArgs -> FlagSet.Parse -> parseConfigFromParsed -> Config.
package config

import (
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/edsilegx/netping/internal/dns"
	"github.com/edsilegx/netping/internal/nic"
	"github.com/edsilegx/netping/internal/printers"
	"github.com/edsilegx/netping/pkg/consts"
	"github.com/edsilegx/netping/pkg/utils"
)

// ==================================================
// Constants & Configuration Types
// ==================================================

// minProbeInterval enforces a floor on probe cadence to prevent tight spin-loops.
const minProbeInterval = 2 * time.Millisecond

// TargetConfig represents an individual resolved probe target.
type TargetConfig struct {
	Host                    string
	IP                      netip.Addr
	Port                    uint16
	Protocol                consts.Protocol
	TargetIsIP              bool
	ServiceName             string
	URI                     string
	ShouldRetryResolve      bool
	ResolveErr              error
	RetryResolveAfterNFails uint
	HTTPMethod              string
	UserAgent               string
	WAFMode                 bool
}

// Config holds all user provided settings
type Config struct {
	Hostname                   string
	IP                         netip.Addr
	Port                       uint16
	Protocol                   consts.Protocol
	TargetConfigs              []TargetConfig
	Targets                    []string
	Concurrency                uint
	UseIPv4                    bool
	UseIPv6                    bool
	ShowSourceAddress          bool
	RetryResolveAfterNFailures uint
	ProbesBeforeQuit           uint
	IfaceNameOrIPAddress       string
	Timeout                    time.Duration
	IntervalBetweenProbes      time.Duration
	PrinterConfig              printers.PrinterConfig
	NetworkInterface           nic.NetworkInterface
	RetryHostnameLookupAfter   uint // Number of failed requests before retrying to resolve the hostname.
	TargetIsIP                 bool // Flag indicating whether the destination is an IP address (not a hostname).
	ShouldRetryResolve         bool
	ExplicitRetryResolve       bool
	ShowFailuresOnly           bool
	Resolver                   *dns.Resolver
	SendData                   string
	ExpectData                 string
	FastClose                  bool
	ResolveEveryProbe          bool
	MaxConsecutiveFails        uint
	MaxLatency                 float64
	MetricsAddr                string
	QuietMode                  bool
	ShowSparkline              bool
	ShowDashboard              bool
	TracerouteMode             bool
	Retries                    uint
	InitialRetryBackoff        time.Duration
	MaxRetryBackoff            time.Duration
	RetryJitter                bool
	EnableWeb                  bool
	WebAddr                    string
	ShowDiags                  bool
	StartTLS                   bool
	DNSHosts                   []string
	ServiceName                string
	HistoryLimit               uint
	WebAuthToken               bool
	PersistentToken            bool
	WebAuthTokenFile           string
	WebTLSCert                 string
	WebTLSKey                  string
	TLSSkipVerify              bool
	TLSCAFile                  string
	TLSConfig                  *tls.Config
	SessionTimeout             int
	WebExportDir               string
	WebCORSOrigin              string
	AllowInsecureTrigger       bool
	TriggerMode                bool
	TriggerConcurrency         int
	LegacyConsole              bool
	URLPrefix                  string
	HTTPMethod                 string
	UserAgent                  string
	WAFMode                    bool
}

// ==================================================
// CLI Entry & Configuration Parsing
// ==================================================

// ProcessUserInput gets and validate user input
func ProcessUserInput() Config {
	flag.CommandLine.Usage = usage
	opts := registerFlags(flag.CommandLine)
	args := make([]string, len(os.Args[1:]))
	copy(args, os.Args[1:])
	permuteArgs(flag.CommandLine, args)
	if err := flag.CommandLine.Parse(args); err != nil {
		fmt.Fprintln(os.Stderr, err)
		usage()
	}

	if *opts.showHelp {
		usage()
	}
	if *opts.showVer {
		showVersion()
	}
	if *opts.checkUpdates {
		checkForUpdates()
	}

	cfg, err := parseConfigFromParsed(flag.CommandLine, opts)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(consts.ExitCodeForError(err, consts.ExitUsageError))
	}
	return *cfg
}

// ParseConfig parses command line flags and positional arguments into a Config instance.
func ParseConfig(fs *flag.FlagSet, args []string) (*Config, error) {
	opts := registerFlags(fs)
	argsCopy := make([]string, len(args))
	copy(argsCopy, args)
	permuteArgs(fs, argsCopy)
	if err := fs.Parse(argsCopy); err != nil {
		return nil, err
	}

	return parseConfigFromParsed(fs, opts)
}

// parseConfigFromParsed validates parsed flag values, resolves target pools and DNS/NIC settings,
// loads any custom TLS CA bundle, and constructs a normalized Config struct.
func parseConfigFromParsed(fs *flag.FlagSet, opts flagOptions) (*Config, error) {
	if *opts.useIPv4 && *opts.useIPv6 {
		return nil, fmt.Errorf("only one IP version can be specified")
	}
	if *opts.persistentToken && !*opts.webAuthToken {
		return nil, fmt.Errorf("--persistent-token requires --web-auth-token")
	}
	if *opts.tokenFile != "" && !*opts.webAuthToken {
		return nil, fmt.Errorf("--token-file requires --web-auth-token")
	}
	if (*opts.webTLSCert != "" && *opts.webTLSKey == "") || (*opts.webTLSCert == "" && *opts.webTLSKey != "") {
		return nil, consts.WithExitCode(consts.ExitAuthError, fmt.Errorf("--web-tls-cert and --web-tls-key must both be specified"))
	}

	var probeTLSConfig *tls.Config
	tlsCAFile := strings.TrimSpace(*opts.tlsCAFile)
	if tlsCAFile != "" {
		// #nosec G304 -- user-provided --tls-ca PEM bundle path
		caPEM, err := os.ReadFile(tlsCAFile)
		if err != nil {
			return nil, consts.WithExitCode(consts.ExitAuthError, fmt.Errorf("failed to read --tls-ca file %q: %w", tlsCAFile, err))
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, consts.WithExitCode(consts.ExitAuthError, fmt.Errorf("failed to parse any PEM certificates from --tls-ca file %q", tlsCAFile))
		}
		probeTLSConfig = &tls.Config{
			RootCAs:    pool,
			MinVersion: tls.VersionTLS12,
		}
	}
	if *opts.sessionTimeout < 0 {
		return nil, fmt.Errorf("--session-timeout must be >= 0")
	}

	isTriggerMode := *opts.triggerMode || (*opts.listen != "" && *opts.host == "" && *opts.uri == "" && *opts.port == "")

	serviceName := *opts.serviceName

	var targetPool []TargetDef
	if !isTriggerMode {
		var err error
		targetPool, err = ResolveTargetPool(*opts.host, *opts.port, *opts.uri, *opts.protocol, serviceName)
		if err != nil {
			return nil, err
		}
	} else if *opts.host != "" || *opts.port != "" || *opts.uri != "" {
		var err error
		targetPool, err = ResolveTargetPool(*opts.host, *opts.port, *opts.uri, *opts.protocol, serviceName)
		if err != nil {
			return nil, err
		}
	}

	intervalBetweenProbesDuration := utils.SecondsToDuration(*opts.intervalBetweenProbes)
	if intervalBetweenProbesDuration < minProbeInterval {
		return nil, fmt.Errorf("wait interval should be more than 2 ms")
	}

	resolver := dns.NewResolver(
		*opts.customDNSServer,
		2*time.Second,
		*opts.useIPv4,
		*opts.useIPv6,
	)

	var targetConfigs []TargetConfig
	var targetStrings []string

	method := strings.ToUpper(strings.TrimSpace(*opts.method))
	if method == "" && *opts.httpMethod != "" {
		method = strings.ToUpper(strings.TrimSpace(*opts.httpMethod))
	}
	ua := strings.TrimSpace(*opts.userAgent)
	if ua == "" && *opts.ua != "" {
		ua = strings.TrimSpace(*opts.ua)
	}
	wafMode := *opts.waf

	// In WAF mode, raise the default 1s timeout to 5s unless the user explicitly passed --timeout.
	timeoutVal := *opts.timeout
	timeoutFlagProvided := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "timeout" {
			timeoutFlagProvided = true
		}
	})
	if wafMode && !timeoutFlagProvided && timeoutVal <= 1.0 {
		timeoutVal = 5.0
	}

	for _, tDef := range targetPool {
		var targetIsAlreadyIP bool
		resolvedIP, resolveErr := resolver.ResolveHostname(tDef.Host)
		if resolvedIP.IsValid() && resolvedIP.String() == tDef.Host {
			targetIsAlreadyIP = true
		}

		var shouldRetryResolve bool
		if (!resolvedIP.IsValid() || *opts.retryHostnameResolveAfterNFailures > 0) && !targetIsAlreadyIP {
			shouldRetryResolve = true
		}

		tCfg := TargetConfig{
			Host:                    tDef.Host,
			IP:                      resolvedIP,
			Port:                    tDef.Port,
			Protocol:                tDef.Protocol,
			TargetIsIP:              targetIsAlreadyIP,
			ServiceName:             tDef.ServiceName,
			URI:                     tDef.URI,
			ShouldRetryResolve:      shouldRetryResolve,
			ResolveErr:              resolveErr,
			RetryResolveAfterNFails: *opts.retryHostnameResolveAfterNFailures,
			HTTPMethod:              method,
			UserAgent:               ua,
			WAFMode:                 wafMode,
		}
		targetConfigs = append(targetConfigs, tCfg)
		targetStrings = append(targetStrings, fmt.Sprintf("%s:%d", tDef.Host, tDef.Port))
	}

	var primaryTarget TargetConfig
	if len(targetConfigs) > 0 {
		primaryTarget = targetConfigs[0]
	}
	timeoutInDuration := utils.SecondsToDuration(timeoutVal)

	var networkInterface nic.NetworkInterface
	if *opts.interfaceName != "" {
		var err error
		networkInterface, err = nic.NewNetworkInterface(
			*opts.interfaceName,
			primaryTarget.IP,
			primaryTarget.Port,
			*opts.useIPv4,
			*opts.useIPv6,
			timeoutInDuration,
		)
		if err != nil {
			return nil, err
		}
	}

	format := strings.ToLower(strings.TrimSpace(*opts.outputFormat))
	filePath := strings.TrimSpace(*opts.outputFile)

	// Auto-detect output format from file extension when --output-format is omitted.
	if format == "" && filePath != "" {
		ext := strings.ToLower(filepath.Ext(filePath))
		switch ext {
		case ".json":
			format = "json"
		case ".csv":
			format = "csv"
		case ".tsv":
			format = "tsv"
		case ".db", ".sqlite", ".sqlite3":
			format = "sqlite"
		case ".txt":
			format = "txt"
		}
	}

	var isJSON, isPretty bool
	var csvPath, tsvPath, dbPath string

	switch format {
	case "json":
		isJSON = true
	case "pretty_json", "pretty-json", "prettyjson":
		isJSON = true
		isPretty = true
	case "csv":
		csvPath = filePath
		if csvPath == "" {
			csvPath = printers.GenerateDefaultExportPath(len(targetPool) > 1, printers.FormatCSV)
		}
	case "tsv":
		tsvPath = filePath
		if tsvPath == "" {
			tsvPath = printers.GenerateDefaultExportPath(len(targetPool) > 1, printers.FormatTSV)
		}
	case "sqlite", "sqlite3", "db":
		dbPath = filePath
		if dbPath == "" {
			dbPath = printers.GenerateDefaultExportPath(len(targetPool) > 1, printers.FormatSQLite3)
		}
	case "txt", "text", "plain":
		// text export format
	case "":
		// standard console output
	default:
		return nil, fmt.Errorf("unsupported output format %q (supported: json, pretty_json, csv, tsv, sqlite, txt)", format)
	}

	printerConfig := printers.PrinterConfig{
		Target:            primaryTarget.Host,
		Port:              primaryTarget.Port,
		OutputFormat:      format,
		OutputFile:        filePath,
		OutputJSON:        isJSON,
		PrettyJSON:        isPretty,
		NoColor:           *opts.noColor,
		WithTimestamp:     *opts.showTimestamp,
		WithSourceAddress: *opts.showSourceAddress,
		WithDiags:         *opts.showDiags || *opts.showDiagnostics,
		OutputDBPath:      dbPath,
		OutputCSVPath:     csvPath,
		OutputTSVPath:     tsvPath,
	}

	var dnsHosts []string
	if *opts.dnsHost != "" {
		for _, h := range strings.Split(*opts.dnsHost, ",") {
			trimmed := strings.TrimSpace(h)
			if trimmed != "" {
				dnsHosts = append(dnsHosts, trimmed)
			}
		}
	}

	webAddr := *opts.listen
	if webAddr == "" && (*opts.enableWeb || isTriggerMode) {
		webAddr = "127.0.0.1:3000"
	}

	isLegacyConsole := *opts.legacyConsole
	if isLegacyConsole {
		_ = os.Setenv("NETPING_LEGACY_CONSOLE", "1")
	}

	rawPrefix := *opts.urlPrefix
	if rawPrefix == "" {
		rawPrefix = os.Getenv("NETPING_URL_PREFIX")
	}
	urlPrefix := normalizeURLPrefix(rawPrefix)

	cfg := &Config{
		Hostname:                   primaryTarget.Host,
		IP:                         primaryTarget.IP,
		Port:                       primaryTarget.Port,
		Protocol:                   primaryTarget.Protocol,
		TargetConfigs:              targetConfigs,
		Targets:                    targetStrings,
		Concurrency:                *opts.concurrency,
		UseIPv4:                    *opts.useIPv4,
		UseIPv6:                    *opts.useIPv6,
		ShowSourceAddress:          *opts.showSourceAddress,
		ProbesBeforeQuit:           *opts.probesBeforeQuit,
		Timeout:                    timeoutInDuration,
		IntervalBetweenProbes:      intervalBetweenProbesDuration,
		PrinterConfig:              printerConfig,
		NetworkInterface:           networkInterface,
		RetryResolveAfterNFailures: *opts.retryHostnameResolveAfterNFailures,
		RetryHostnameLookupAfter:   *opts.retryHostnameResolveAfterNFailures,
		TargetIsIP:                 primaryTarget.TargetIsIP,
		ShouldRetryResolve:         primaryTarget.ShouldRetryResolve,
		ExplicitRetryResolve:       *opts.retryHostnameResolveAfterNFailures > 0,
		ShowFailuresOnly:           *opts.showFailuresOnly,
		Resolver:                   resolver,
		SendData:                   *opts.sendData,
		ExpectData:                 *opts.expectData,
		FastClose:                  *opts.fastClose,
		ResolveEveryProbe:          *opts.resolveEveryProbe,
		MaxConsecutiveFails:        *opts.maxConsecutiveFails,
		MaxLatency:                 *opts.maxLatency,
		MetricsAddr:                *opts.metricsAddr,
		QuietMode:                  *opts.quietMode,
		ShowSparkline:              *opts.showSparkline,
		ShowDashboard:              *opts.showDashboard,
		TracerouteMode:             *opts.tracerouteMode,
		Retries:                    *opts.retries,
		InitialRetryBackoff:        utils.SecondsToDuration(*opts.retryBackoff),
		MaxRetryBackoff:            utils.SecondsToDuration(*opts.retryMaxBackoff),
		RetryJitter:                *opts.retryJitter,
		EnableWeb:                  *opts.enableWeb || isTriggerMode,
		WebAddr:                    webAddr,
		ShowDiags:                  *opts.showDiags || *opts.showDiagnostics,
		StartTLS:                   *opts.startTLS,
		DNSHosts:                   dnsHosts,
		ServiceName:                serviceName,
		HistoryLimit:               *opts.historyLimit,
		WebAuthToken:               *opts.webAuthToken,
		PersistentToken:            *opts.persistentToken,
		WebAuthTokenFile:           strings.TrimSpace(*opts.tokenFile),
		WebTLSCert:                 strings.TrimSpace(*opts.webTLSCert),
		WebTLSKey:                  strings.TrimSpace(*opts.webTLSKey),
		TLSSkipVerify:              *opts.tlsSkipVerify,
		TLSCAFile:                  tlsCAFile,
		TLSConfig:                  probeTLSConfig,
		SessionTimeout:             *opts.sessionTimeout,
		WebExportDir:               strings.TrimSpace(*opts.webExportDir),
		WebCORSOrigin:              strings.TrimSpace(*opts.webCORSOrigin),
		AllowInsecureTrigger:       *opts.allowInsecureTrigger,
		TriggerMode:                isTriggerMode,
		TriggerConcurrency:         *opts.triggerConcurrency,
		LegacyConsole:              isLegacyConsole,
		URLPrefix:                  urlPrefix,
		HTTPMethod:                 method,
		UserAgent:                  ua,
		WAFMode:                    wafMode,
	}

	return cfg, nil
}

// ==================================================
// Normalization Helpers
// ==================================================

// normalizeURLPrefix canonicalizes a reverse-proxy subpath to a leading-slash,
// no-trailing-slash form (or "" when empty or "/").
func normalizeURLPrefix(raw string) string {
	clean := strings.TrimSpace(raw)
	if clean == "" || clean == "/" {
		return ""
	}
	if !strings.HasPrefix(clean, "/") {
		clean = "/" + clean
	}
	return strings.TrimRight(clean, "/")
}
