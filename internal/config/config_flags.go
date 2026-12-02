// File: internal/config/config_flags.go
//
// Objectives:
//   - Register all netping CLI flags on a standard flag.FlagSet.
//   - Permute positional target arguments behind flag arguments so Go's flag parser accepts mixed ordering.
//
// Core Components:
//   - flagsRequiringValue: Dynamically identifies non-boolean flags needing a following argument.
//   - permuteArgs: Reorders argv slices into [flags..., positional...] in-place.
//   - flagOptions / registerFlags: Binds CLI options to typed pointers.
//
// Functionality & Data Flow:
//
//	registerFlags(fs) -> flagsRequiringValue(fs) -> permuteArgs(fs, args) -> fs.Parse(args).

package config

import (
	"flag"
	"fmt"
	"strconv"
	"strings"
)

// ==================================================
// Argument Permutation
// ==================================================

// flagsRequiringValue inspects every flag registered on flag.CommandLine and
// returns the set of flag names that expect a value on the command line
// (i.e. anything that isn't a bool flag). Derived directly from the flag
// definitions, so it can never drift out of sync when a flag is added,
// renamed, or removed.
func flagsRequiringValue(fs *flag.FlagSet) map[string]bool {
	if fs == nil {
		fs = flag.CommandLine
	}
	flagsWithValues := make(map[string]bool)

	fs.VisitAll(func(f *flag.Flag) {
		// Flags created via flag.Bool implement this interface, it's the
		// same check the flag package uses internally to decide whether a
		// flag needs a following argument.
		if bf, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && bf.IsBoolFlag() {
			return
		}

		flagsWithValues[f.Name] = true
	})

	return flagsWithValues
}

// permuteArgs rearranges user provided args for flag parsing.
// Go's standard flag package stops parsing flags as soon as it encounters the first non-flag argument,
// causing us to lose our flags, so we need to override that behavior.
// Given [netping example.com 443 -4 -r 1 -c 2] or [netping -4 -r 1 -c 2 example.com 443]
// returns [netping -4 -r 1 -c 2 example.com 443]
// nonFlagArgs are ["example.com", "443"]
// flagArgs are ["-4", "-c 2"]
func permuteArgs(fs *flag.FlagSet, args []string) {
	flagsWithValues := flagsRequiringValue(fs)

	flagArgs := make([]string, 0, len(args))
	nonFlagArgs := make([]string, 0, len(args))

	for i := 0; i < len(args); i++ {
		arg := args[i]

		if !strings.HasPrefix(arg, "-") {
			nonFlagArgs = append(nonFlagArgs, arg)
			continue
		}

		option := strings.TrimLeft(arg, "-")
		if idx := strings.IndexByte(option, '='); idx != -1 {
			// Already `--flag=value` (single token).
			flagArgs = append(flagArgs, arg)
			continue
		}

		if flagsWithValues[option] {
			if i+1 >= len(args) {
				fmt.Printf("-%s option requires a value\n", option)
				usage()
			}

			// Allow negative numeric values (e.g. --session-timeout -5) while rejecting dangling flags.
			if strings.HasPrefix(args[i+1], "-") {
				if _, numErr := strconv.ParseFloat(args[i+1], 64); numErr != nil {
					fmt.Printf("-%s option requires a value\n", option)
					usage()
				}
			}

			flagArgs = append(flagArgs, arg, args[i+1])

			i++
			continue
		}

		// bool flags
		flagArgs = append(flagArgs, arg)
	}

	copy(args, append(flagArgs, nonFlagArgs...))
}

// ==================================================
// Flag Definitions & Registration
// ==================================================

// flagOptions holds pointers populated by flag.FlagSet during CLI parsing.
type flagOptions struct {
	useIPv4                            *bool
	useIPv6                            *bool
	probesBeforeQuit                   *uint
	intervalBetweenProbes              *float64
	timeout                            *float64
	showTimestamp                      *bool
	retryHostnameResolveAfterNFailures *uint
	customDNSServer                    *string
	interfaceName                      *string
	showSourceAddress                  *bool
	showFailuresOnly                   *bool
	noColor                            *bool
	outputFormat                       *string
	outputFile                         *string
	showVer                            *bool
	checkUpdates                       *bool
	showHelp                           *bool
	sendData                           *string
	expectData                         *string
	fastClose                          *bool
	resolveEveryProbe                  *bool
	maxConsecutiveFails                *uint
	maxLatency                         *float64
	metricsAddr                        *string
	protocol                           *string
	quietMode                          *bool
	showSparkline                      *bool
	showDashboard                      *bool
	tracerouteMode                     *bool
	retries                            *uint
	retryBackoff                       *float64
	retryMaxBackoff                    *float64
	retryJitter                        *bool
	enableWeb                          *bool
	showDiags                          *bool
	showDiagnostics                    *bool
	startTLS                           *bool
	dnsHost                            *string
	serviceName                        *string
	host                               *string
	port                               *string
	uri                                *string
	concurrency                        *uint
	historyLimit                       *uint
	webAuthToken                       *bool
	persistentToken                    *bool
	tokenFile                          *string
	webTLSCert                         *string
	webTLSKey                          *string
	tlsSkipVerify                      *bool
	tlsCAFile                          *string
	sessionTimeout                     *int
	webExportDir                       *string
	webCORSOrigin                      *string
	allowInsecureTrigger               *bool
	triggerMode                        *bool
	listen                             *string
	triggerConcurrency                 *int
	legacyConsole                      *bool
	urlPrefix                          *string
	method                             *string
	httpMethod                         *string
	userAgent                          *string
	ua                                 *string
	waf                                *bool
}

// registerFlags binds all CLI flags to fs and returns the populated flagOptions handle.
func registerFlags(fs *flag.FlagSet) flagOptions {
	return flagOptions{
		host:        fs.String("host", "", "Target host(s), comma-separated for multi-target."),
		port:        fs.String("port", "", "Target port(s), comma-separated for multi-port."),
		uri:         fs.String("uri", "", "Target URI(s) in host:port or scheme://host:port format, comma-separated."),
		concurrency: fs.Uint("concurrency", 0, "Max parallel prober workers (0 = unconstrained)."),
		useIPv4:     fs.Bool("ipv4", false, "Only use IPv4 to initiate probes."),
		useIPv6:     fs.Bool("ipv6", false, "Only use IPv6 to initiate probes."),
		probesBeforeQuit: fs.Uint(
			"count",
			0,
			`Stop after <n> probes, regardless of the result.
		By default, no limit will be applied.`,
		),
		intervalBetweenProbes: fs.Float64(
			"interval",
			1,
			`Interval between probes.
		Real number allowed with dot as a decimal separator.
		The default value is one second`,
		),
		timeout: fs.Float64(
			"timeout",
			1,
			`Time to wait for a response in seconds.
		Real number allowed.
		0 means infinite timeout.`,
		),
		showTimestamp: fs.Bool(
			"timestamp",
			false,
			"Show a timestamp for each probe in the output.",
		),
		retryHostnameResolveAfterNFailures: fs.Uint(
			"retry-resolve",
			0,
			`Retry resolving target's hostname after <n> number of failed probes.
		e.g. --retry-resolve 10 to retry after 10 failed probes.`,
		),
		customDNSServer: fs.String(
			"dns-server",
			"",
			`Custom DNS server IP to use. Defaults to the system-wide server.
		IP and port combination is allowed: 1.1.1.1:53`,
		),
		interfaceName: fs.String(
			"interface",
			"",
			"Use a specific interface name or IP address to initiate the probes.",
		),
		showSourceAddress: fs.Bool(
			"show-source-address",
			false,
			"Show source address and port used for probes.",
		),
		showFailuresOnly: fs.Bool(
			"show-failures-only",
			false,
			"Show only the failed probes.",
		),
		noColor: fs.Bool("no-color", false, "Do not colorize output."),
		outputFormat: fs.String(
			"output-format",
			"",
			"Output format: json, pretty_json, csv, tsv, sqlite, txt.",
		),
		outputFile: fs.String(
			"output-file",
			"",
			"Path to destination output file.",
		),
		showVer:              fs.Bool("version", false, "Show version and exit."),
		checkUpdates:         fs.Bool("check-updates", false, "Check for updates and exit."),
		showHelp:             fs.Bool("help", false, "Show help message and exit."),
		sendData:             fs.String("send", "", "Send specific payload upon connection."),
		expectData:           fs.String("expect", "", "Expect specific string in response banner."),
		fastClose:            fs.Bool("fast-close", false, "Use SO_LINGER=0 to avoid TIME_WAIT socket accumulation."),
		resolveEveryProbe:    fs.Bool("resolve-every-probe", false, "Re-resolve target DNS on every probe cycle."),
		maxConsecutiveFails:  fs.Uint("max-consecutive-fails", 0, "Stop probing after N consecutive failed probes."),
		maxLatency:           fs.Float64("max-latency", 0, "Fail probe if latency exceeds threshold in ms."),
		metricsAddr:          fs.String("metrics-addr", "", "Enable Prometheus metrics exporter on given address (e.g. :9100)."),
		protocol:             fs.String("protocol", "tcp", "Probe protocol: tcp, http, https."),
		quietMode:            fs.Bool("quiet", false, "Quiet mode: suppress per-probe lines, show only final summary."),
		showSparkline:        fs.Bool("sparkline", false, "Render live terminal latency sparklines."),
		showDashboard:        fs.Bool("dashboard", false, "Open interactive live TUI dashboard."),
		tracerouteMode:       fs.Bool("traceroute", false, "Perform hop-by-hop route discovery."),
		retries:              fs.Uint("retry", 0, "Number of immediate retry attempts upon probe failure."),
		retryBackoff:         fs.Float64("retry-backoff", 0.05, "Initial exponential retry backoff delay in seconds."),
		retryMaxBackoff:      fs.Float64("retry-max-backoff", 2.0, "Maximum retry backoff delay in seconds."),
		retryJitter:          fs.Bool("retry-jitter", true, "Apply randomized jitter to exponential retry backoff."),
		enableWeb:            fs.Bool("web", false, "Start embedded real-time web dashboard (default 127.0.0.1:3000)."),
		showDiags:            fs.Bool("diags", false, "Show detailed protocol negotiation diagnostics."),
		showDiagnostics:      fs.Bool("diagnostics", false, "Show detailed protocol negotiation diagnostics."),
		startTLS:             fs.Bool("starttls", false, "Upgrade connection via STARTTLS (SMTP/IMAP/POP3)."),
		dnsHost:              fs.String("dns-host", "", "Host(s) to query in DNS mode (comma-separated, e.g. google.com,cloudflare.com)."),
		serviceName:          fs.String("service", "", "Service name / SID for Oracle database connections (e.g. ORCL, FREE, XE, ORCLPDB1)."),
		historyLimit:         fs.Uint("history-limit", 1000000, "Maximum in-memory historical probe events retained (default: 1000000, max: 5000000)."),
		webAuthToken:         fs.Bool("web-auth-token", false, "Enforce web authentication token (auto-generated in ~/.config/netping/token unless --token-file is set)."),
		persistentToken:      fs.Bool("persistent-token", false, "Persist authentication token across restarts (requires --web-auth-token)."),
		tokenFile:            fs.String("token-file", "", "Custom file path for the web authentication bearer token (requires --web-auth-token)."),
		webTLSCert:           fs.String("web-tls-cert", "", "Path to server TLS certificate PEM file for web HTTPS (and optional metrics TLS)."),
		webTLSKey:            fs.String("web-tls-key", "", "Path to server TLS private key PEM file for web HTTPS (and optional metrics TLS)."),
		tlsSkipVerify:        fs.Bool("tls-skip-verify", false, "Skip TLS certificate verification for outbound protocol probes."),
		tlsCAFile:            fs.String("tls-ca", "", "Path to custom PEM CA bundle for outbound protocol probe TLS verification."),
		sessionTimeout:       fs.Int("session-timeout", 1800, "Web session idle timeout in seconds (default: 1800 [30m], 0 to disable)."),
		webExportDir:         fs.String("web-export-dir", "", "Directory allowlist for host-side POST /api/v1/export writes (disabled if empty)."),
		webCORSOrigin:        fs.String("web-cors-origin", "", "Comma-separated allowed CORS origin(s) for web responses (empty = same-origin only)."),
		allowInsecureTrigger: fs.Bool("allow-insecure-trigger", false, "Allow non-loopback --trigger-mode listener without --web-auth-token."),
		triggerMode:          fs.Bool("trigger-mode", false, "Start in trigger-only mode without initial targets."),
		listen:               fs.String("listen", "", "Listen address for web dashboard and REST API (default: 127.0.0.1:3000)."),
		triggerConcurrency:   fs.Int("trigger-concurrency", 100, "Maximum concurrent dynamic probe workers."),
		legacyConsole:        fs.Bool("legacy-console", false, "Use CP437/ASCII fallback glyphs and square borders for legacy terminals (PuTTY, cmd.exe)."),
		urlPrefix:            fs.String("url-prefix", "", "URL subpath prefix when running behind a reverse proxy (e.g. /probe)."),
		method:               fs.String("method", "", "HTTP method for HTTP/HTTPS probes (GET, HEAD, POST, ...)."),
		httpMethod:           fs.String("http-method", "", "Alias for --method."),
		userAgent:            fs.String("user-agent", "", "Custom User-Agent header for HTTP/HTTPS probes."),
		ua:                   fs.String("ua", "", "Alias for --user-agent."),
		waf:                  fs.Bool("waf", false, "Enable WAF-resilient probing (browser headers, GET method, 5s timeout, WAF detection)."),
	}
}
