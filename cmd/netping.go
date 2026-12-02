// Package main is the entry point for netping — a high-performance, multi-protocol network
// latency prober, protocol diagnostics engine, TUI dashboard, and REST trigger listener daemon.
//
// Objectives:
//   - Parse CLI arguments and dispatch execution across operational modes.
//   - Manage process lifecycles, signal trapping (SIGINT/SIGTERM), and diagnostic exit codes.
//   - Coordinate concurrent multi-target probing loops, TUI event loops, and web servers.
//
// Core Components:
//   - main / run: Process entry point and operational mode dispatcher (Trigger Listener, Traceroute, Multi-Target Fleet, Single-Target).
//   - configureAndStartWebServer: Web dashboard, SSE broadcaster, dynamic trigger engine, and auth setup.
//   - buildPingerForTarget: Factory wrapper constructing protocol pingers.
//   - monitorSummaryRequest: Foreground stdin listener for on-demand summary stats printing.
//
// Functionality & Data Flow:
//
//	CLI Flags -> config.ProcessUserInput() -> Mode Dispatch (Trigger/Traceroute/Multi-Target/Single-Target)
//	-> Probing Loop -> Stats & Broadcaster -> Output Rendering -> Flush & Exit Code Mapping.
package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"github.com/edsilegx/netping/internal/app"
	"github.com/edsilegx/netping/internal/config"
	"github.com/edsilegx/netping/internal/printers"
	"github.com/edsilegx/netping/pkg/auth"
	"github.com/edsilegx/netping/pkg/consts"
	"github.com/edsilegx/netping/pkg/engine"
	"github.com/edsilegx/netping/pkg/metrics"
	"github.com/edsilegx/netping/pkg/probers"
	"github.com/edsilegx/netping/pkg/stats"
	"github.com/edsilegx/netping/pkg/utils"
	"github.com/edsilegx/netping/pkg/web"
)

// ==================================================
// Interactive Input & Pinger Factory Helpers
// ==================================================

// monitorSummaryRequest checks stdin to see whether the 'Enter' key was pressed
// if so, it prints the statistics
func monitorSummaryRequest(ctx context.Context, p printers.Printer, s *stats.Statistics) {
	reader := bufio.NewReader(os.Stdin)

	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		input, err := reader.ReadString('\n')
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}

		if strings.TrimSpace(input) == "" {
			printers.PrintStats(p, s)
		}
	}
}

// buildPingerForTarget constructs an initialized Pinger instance for a single target
// configuration using the centralized probers.BuildPinger factory with all user options applied.
func buildPingerForTarget(tCfg config.TargetConfig, cfg config.Config, dialer *net.Dialer) probers.Pinger {
	svc := tCfg.ServiceName
	if svc == "" {
		svc = cfg.ServiceName
	}
	method := tCfg.HTTPMethod
	if method == "" {
		method = cfg.HTTPMethod
	}
	ua := tCfg.UserAgent
	if ua == "" {
		ua = cfg.UserAgent
	}
	waf := tCfg.WAFMode || cfg.WAFMode

	return probers.BuildPinger(probers.FactoryOptions{
		Protocol:    tCfg.Protocol,
		Hostname:    tCfg.Host,
		IP:          tCfg.IP,
		Port:        tCfg.Port,
		Timeout:     cfg.Timeout,
		Dialer:      dialer,
		UseIPv4:     cfg.UseIPv4,
		UseIPv6:     cfg.UseIPv6,
		SendData:    cfg.SendData,
		ExpectData:  cfg.ExpectData,
		ServiceName: svc,
		DNSHosts:    cfg.DNSHosts,
		StartTLS:    cfg.StartTLS,
		FastClose:   cfg.FastClose,
		URI:         tCfg.URI,
		SkipVerify:  cfg.TLSSkipVerify,
		TLSConfig:   cfg.TLSConfig,
		HTTPMethod:  method,
		UserAgent:   ua,
		WAFMode:     waf,
	})
}

// ==================================================
// Web Server & Authentication Lifecycle
// ==================================================

// webServerRuntime holds the active web dashboard server handle and token cleanup state.
type webServerRuntime struct {
	server    *web.Server
	authMode  string
	tokenPath string
	cleanup   func()
}

// configureAndStartWebServer wires reverse-proxy prefixing, TLS, session timeouts,
// export/CORS policies, dynamic trigger execution, and bearer-token authentication
// before starting the embedded HTTP/HTTPS server.
func configureAndStartWebServer(
	ctx context.Context,
	cfg config.Config,
	webAddr string,
	st *stats.Statistics,
	broadcaster *web.Broadcaster,
	targetsSupplier func() []printers.FleetTarget,
) (webServerRuntime, error) {
	if webAddr == "" {
		webAddr = "127.0.0.1:3000"
	}
	webServer := web.NewServer(webAddr, st, broadcaster)
	if cfg.URLPrefix != "" {
		webServer.SetURLPrefix(cfg.URLPrefix)
	}
	if cfg.WebTLSCert != "" && cfg.WebTLSKey != "" {
		webServer.SetTLS(cfg.WebTLSCert, cfg.WebTLSKey)
	}
	if cfg.SessionTimeout > 0 {
		webServer.SetSessionIdleTimeout(time.Duration(cfg.SessionTimeout) * time.Second)
	}
	if cfg.WebExportDir != "" {
		webServer.SetExportDir(cfg.WebExportDir)
	}
	if cfg.WebCORSOrigin != "" {
		webServer.SetAllowedCORSOrigins(cfg.WebCORSOrigin)
	}
	webServer.SetAllowInsecureTrigger(cfg.AllowInsecureTrigger)

	dynReg := engine.NewDynamicTargetRegistry()
	dynamicEng := engine.NewDynamicEngine(broadcaster, dynReg, cfg.TriggerConcurrency)
	webServer.SetDynamicExecutor(dynamicEng)
	webServer.SetDynamicFleetManager(dynReg)
	if targetsSupplier != nil {
		webServer.SetTargetsSupplier(targetsSupplier)
	} else if cfg.TriggerMode {
		webServer.SetTargetsSupplier(dynReg.GetFleetTargets)
	}

	rt := webServerRuntime{
		server:   webServer,
		authMode: "Public (Loopback Only / Unauthenticated)",
		cleanup:  func() {},
	}

	// Auth precedence: explicit environment token > persistent token file > newly generated token.
	envToken := strings.TrimSpace(os.Getenv("NETPING_WEB_AUTH_TOKEN"))
	switch {
	case envToken != "":
		if err := webServer.EnableAuthWithToken(envToken); err != nil {
			return rt, consts.WithExitCode(consts.ExitAuthError, fmt.Errorf("invalid NETPING_WEB_AUTH_TOKEN: %w", err))
		}
		rt.authMode = "Token Required (NETPING_WEB_AUTH_TOKEN)"
	case cfg.WebAuthToken:
		if cfg.PersistentToken {
			if existing, err := auth.ReadSecureTokenFile(cfg.WebAuthTokenFile); err == nil && existing != "" {
				if err := webServer.EnableAuthWithToken(existing); err != nil {
					return rt, consts.WithExitCode(consts.ExitAuthError, fmt.Errorf("invalid persistent token in %q: %w", cfg.WebAuthTokenFile, err))
				}
				tokenPath := cfg.WebAuthTokenFile
				if tokenPath == "" {
					tokenPath = auth.DefaultAuthTokenPath()
				}
				rt.tokenPath = tokenPath
				rt.authMode = "Token Required (Persistent)"
				break
			}
		}
		token, err := webServer.EnableAuth()
		if err != nil {
			return rt, consts.WithExitCode(consts.ExitAuthError, fmt.Errorf("failed generating web auth token: %w", err))
		}
		writtenPath, err := auth.WriteSecureTokenFile(cfg.WebAuthTokenFile, token)
		if err != nil {
			wrapped := fmt.Errorf("failed writing secure web auth token file: %w", err)
			if utils.IsPermissionError(err) {
				return rt, consts.WithExitCode(consts.ExitPermissionError, wrapped)
			}
			return rt, consts.WithExitCode(consts.ExitAuthError, wrapped)
		}
		rt.tokenPath = writtenPath
		if cfg.PersistentToken {
			rt.authMode = "Token Required (Persistent)"
		} else {
			rt.authMode = "Token Required (Ephemeral)"
			// Ephemeral tokens are deleted on exit so stale credentials do not linger on disk.
			rt.cleanup = func() {
				auth.RemoveSecureTokenFile(writtenPath)
			}
		}
	}

	if err := webServer.Start(ctx); err != nil {
		rt.cleanup()
		return rt, err
	}
	return rt, nil
}

// ==================================================
// Diagnostic Exit & Process Entry Point
// ==================================================

// exitCodeFromError maps an error to a deterministic netping exit code, preferring
// explicit coded errors, then OS permission errors, and finally fallback.
func exitCodeFromError(err error, fallback int) int {
	if err == nil {
		return consts.ExitSuccess
	}
	if code := consts.ExitCodeForError(err, -1); code >= 0 {
		return code
	}
	if utils.IsPermissionError(err) {
		return consts.ExitPermissionError
	}
	return fallback
}

// checkInitialDNSError fails fast when all configured targets failed initial DNS resolution,
// unless dynamic DNS retry or per-probe resolution is enabled.
func checkInitialDNSError(cfg config.Config) error {
	if len(cfg.TargetConfigs) == 0 {
		return nil
	}
	if !cfg.TracerouteMode && (cfg.ExplicitRetryResolve || cfg.ResolveEveryProbe) {
		return nil
	}
	var firstErr error
	for _, t := range cfg.TargetConfigs {
		if t.TargetIsIP || t.IP.IsValid() {
			return nil
		}
		if t.ResolveErr != nil && firstErr == nil {
			firstErr = t.ResolveErr
		}
	}
	return firstErr
}

// flushAndCheckPrinterErr flushes buffered printer/storage writers and returns any deferred write error.
func flushAndCheckPrinterErr(p printers.Printer) error {
	if c, ok := p.(interface{ Done() }); ok {
		c.Done()
	}
	if e, ok := p.(interface{ Err() error }); ok {
		return e.Err()
	}
	return nil
}

// main invokes run and exits the process with its diagnostic exit code.
func main() {
	os.Exit(run())
}

// run parses configuration, dispatches across operational modes (Trigger Listener,
// Traceroute, Multi-Target Fleet, or Single-Target Probing), and returns the exit code.
func run() int {
	// Parse command line flags, environment variables, and target endpoints
	cfg := config.ProcessUserInput()

	// Mode 1: Trigger Listener Daemon (--trigger-mode with zero initial targets)
	if cfg.TriggerMode && len(cfg.TargetConfigs) == 0 {
		broadcaster := web.NewBroadcaster()
		if cfg.HistoryLimit > 0 {
			broadcaster.SetMaxHistory(int(cfg.HistoryLimit))
		}

		webAddr := cfg.WebAddr
		if webAddr == "" {
			webAddr = "127.0.0.1:3000"
		}

		probeCtx, cancel := app.SetupSignalHandler(context.Background())
		defer cancel()

		webRT, err := configureAndStartWebServer(probeCtx, cfg, webAddr, nil, broadcaster, nil)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error starting trigger listener: %v\n", err)
			return exitCodeFromError(err, consts.ExitGeneralError)
		}
		defer webRT.cleanup()

		scheme := "http"
		if cfg.WebTLSCert != "" && cfg.WebTLSKey != "" {
			scheme = "https"
		}
		listenDisplay := webRT.server.Addr()
		if listenDisplay == "" {
			listenDisplay = webAddr
		}

		fmt.Printf("╔════════════════════════════════════════════════════════════════╗\n")
		fmt.Printf("║  \033[1;36mNETPING TRIGGER MODE LISTENER\033[0m                                 ║\n")
		fmt.Printf("╠════════════════════════════════════════════════════════════════╣\n")
		fmt.Printf("║  \033[1mWeb Dashboard / Stream:\033[0m %s://%-35s ║\n", scheme, listenDisplay)
		fmt.Printf("║  \033[1mTrigger REST Endpoint:\033[0m  POST /api/v1/trigger                  ║\n")
		fmt.Printf("║  \033[1mAuthentication:\033[0m         %-36s ║\n", webRT.authMode)
		if webRT.tokenPath != "" {
			fmt.Printf("║  \033[1mAuth Token File:\033[0m        %-36s ║\n", webRT.tokenPath)
		}
		fmt.Printf("║  \033[1mMax Concurrency:\033[0m        %-36s ║\n", fmt.Sprintf("%d workers", cfg.TriggerConcurrency))
		fmt.Printf("╚════════════════════════════════════════════════════════════════╝\n")
		fmt.Printf("Waiting for dynamic probe triggers (Press Ctrl+C to stop)...\n")

		<-probeCtx.Done()
		fmt.Println("\nTrigger listener gracefully shut down.")
		return consts.ExitSuccess
	}

	printer, err := printers.NewPrinter(cfg.PrinterConfig)
	if err != nil {
		fmt.Fprintln(os.Stderr, "Failed to create printer:", err)
		return exitCodeFromError(err, consts.ExitStorageError)
	}
	defer func() {
		if c, ok := printer.(interface{ Done() }); ok {
			c.Done()
		}
	}()

	if dnsErr := checkInitialDNSError(cfg); dnsErr != nil {
		fmt.Fprintf(os.Stderr, "Failed to resolve target hostname: %v\n", dnsErr)
		return exitCodeFromError(dnsErr, consts.ExitDNSResolutionFailed)
	}

	probeCtx, cancel := app.SetupSignalHandler(context.Background())
	defer cancel()

	// Mode 2: Layer-4 Hop-by-Hop Traceroute Discovery (--traceroute)
	if cfg.TracerouteMode {
		var traceErr error
		reachedAny := false
		for i, tCfg := range cfg.TargetConfigs {
			if i > 0 {
				fmt.Println()
			}
			fmt.Printf("traceroute to %s:%d (%s), 30 hops max, %s probe\n", tCfg.Host, tCfg.Port, tCfg.IP, tCfg.Protocol)
			hops, err := probers.RunTraceroute(probeCtx, probers.TracerouteOptions{
				Target:   tCfg.Host,
				IP:       tCfg.IP,
				Port:     tCfg.Port,
				Protocol: tCfg.Protocol,
				MaxHops:  30,
				Probes:   3,
				Timeout:  cfg.Timeout,
			}, func(hop probers.TraceHop) {
				if hop.Reached {
					reachedAny = true
				}
				if hop.Timeout && len(hop.RTTs) == 0 {
					fmt.Printf("%2d  * * *\n", hop.Hop)
				} else {
					addrStr := "*"
					if hop.Addr != nil {
						addrStr = hop.Addr.String()
					}
					if hop.Hostname != "" {
						addrStr = fmt.Sprintf("%s (%s)", hop.Hostname, addrStr)
					}
					rttStr := ""
					for _, r := range hop.RTTs {
						rttStr += fmt.Sprintf("  %6.2f ms", r.Seconds()*1000)
					}
					fmt.Printf("%2d  %-35s%s\n", hop.Hop, addrStr, rttStr)
				}
			})
			for _, hop := range hops {
				if hop.Reached {
					reachedAny = true
				}
			}
			if err != nil && !errors.Is(err, context.Canceled) {
				fmt.Fprintf(os.Stderr, "traceroute error: %v\n", err)
				if traceErr == nil {
					traceErr = err
				}
			}
		}
		if probeCtx.Err() == context.Canceled {
			return consts.ExitInterrupted
		}
		if traceErr != nil {
			return exitCodeFromError(traceErr, consts.ExitGeneralError)
		}
		if !reachedAny {
			return consts.ExitTargetUnreachable
		}
		return consts.ExitSuccess
	}

	var dialer *net.Dialer
	if cfg.NetworkInterface.Use {
		dialer = &cfg.NetworkInterface.Dialer
	}

	var localAddr net.Addr
	if cfg.NetworkInterface.Use && cfg.NetworkInterface.Dialer.LocalAddr != nil {
		localAddr = cfg.NetworkInterface.Dialer.LocalAddr
	}

	// Mode 5: Multi-Target Fleet Probing (multiple targets specified)
	if len(cfg.TargetConfigs) > 1 {
		workers := make([]probers.TargetWorker, 0, len(cfg.TargetConfigs))
		for _, tCfg := range cfg.TargetConfigs {
			workerPinger := buildPingerForTarget(tCfg, cfg, dialer)
			workerStats := stats.NewStatistics(stats.Options{
				Hostname:          tCfg.Host,
				IP:                tCfg.IP,
				Port:              tCfg.Port,
				Protocol:          tCfg.Protocol,
				TargetIsIP:        tCfg.TargetIsIP,
				LocalAddr:         localAddr,
				WithTimestamp:     cfg.PrinterConfig.WithTimestamp,
				WithSourceAddress: cfg.PrinterConfig.WithSourceAddress,
				WithDiags:         cfg.PrinterConfig.WithDiags,
			})
			workers = append(workers, probers.TargetWorker{
				Target:      fmt.Sprintf("%s:%d", tCfg.Host, tCfg.Port),
				Host:        tCfg.Host,
				IP:          tCfg.IP,
				Port:        tCfg.Port,
				Protocol:    tCfg.Protocol,
				ServiceName: tCfg.ServiceName,
				Pinger:      workerPinger,
				Stats:       workerStats,
			})
		}

		var broadcaster *web.Broadcaster
		if cfg.EnableWeb {
			webAddr := cfg.WebAddr
			if webAddr == "" {
				webAddr = "127.0.0.1:3000"
			}
			broadcaster = web.NewBroadcaster()
			if cfg.HistoryLimit > 0 {
				broadcaster.SetMaxHistory(int(cfg.HistoryLimit))
			}
			fleetSupplier := func() []printers.FleetTarget {
				fleet := make([]printers.FleetTarget, len(workers))
				for i, w := range workers {
					fleet[i] = printers.FleetTarget{
						Target:      w.Target,
						Host:        w.Host,
						Port:        w.Port,
						Protocol:    string(w.Protocol),
						ServiceName: w.ServiceName,
						Stats:       w.Stats,
					}
				}
				return fleet
			}
			webRT, err := configureAndStartWebServer(probeCtx, cfg, webAddr, nil, broadcaster, fleetSupplier)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Error starting web server: %v\n", err)
				return exitCodeFromError(err, consts.ExitGeneralError)
			}
			defer webRT.cleanup()
			if webRT.tokenPath != "" {
				fmt.Fprintf(os.Stderr, "Web dashboard authentication enabled (token file: %s)\n", webRT.tokenPath)
			}
		}

		var multiDash *printers.MultiDashboardPrinter
		if cfg.ShowDashboard {
			if !printers.EnableVirtualTerminalProcessing() {
				fmt.Fprintln(os.Stderr, "Warning: Terminal does not support Virtual Terminal processing. Disabling dashboard mode.")
			} else {
				fleetTargets := make([]printers.FleetTarget, 0, len(workers))
				for _, w := range workers {
					fleetTargets = append(fleetTargets, printers.FleetTarget{
						Target:      w.Target,
						Host:        w.Host,
						Port:        w.Port,
						Protocol:    string(w.Protocol),
						ServiceName: w.ServiceName,
						Stats:       w.Stats,
					})
				}
				multiDash = printers.NewMultiDashboardPrinter(fleetTargets, printer)
				multiDash.SetCancel(cancel)
				defer multiDash.Close()
			}
		}

		onMultiProbe := func(res probers.ProbeResult, w probers.TargetWorker, seq uint) {
			if multiDash != nil {
				diagStr := ""
				if cfg.ShowDiags {
					diagStr = res.Diagnostics
				}
				ipStr := ""
				if w.Stats != nil && w.Stats.IP.IsValid() {
					ipStr = w.Stats.IP.String()
				}
				multiDash.OnProbe(w.Target, string(w.Protocol), res.RTT, diagStr, res.Err, seq, ipStr)
			}

			if cfg.PrinterConfig.OutputCSVPath != "" || cfg.PrinterConfig.OutputTSVPath != "" || cfg.PrinterConfig.OutputDBPath != "" {
				if res.Err == nil {
					printer.PrintProbeSuccess(w.Stats)
				} else {
					printer.PrintProbeFailure(w.Stats)
				}
			}

			if cfg.EnableWeb && broadcaster != nil {
				snap := w.Stats.Snapshot()
				proto := strings.ToUpper(string(w.Protocol))
				if proto == "" {
					proto = "TCP"
				}

				targetDisplay := fmt.Sprintf("%s:%d", snap.Hostname, snap.Port)
				if snap.Hostname == "" || snap.Hostname == snap.IP {
					targetDisplay = fmt.Sprintf("%s:%d", snap.IP, snap.Port)
				}

				diagStr := ""
				if cfg.ShowDiags {
					diagStr = res.Diagnostics
				}

				broadcaster.Broadcast(web.ProbeEvent{
					RawTime:      time.Now(),
					Sequence:     snap.TotalSent,
					Success:      res.Err == nil,
					RTT:          res.RTT.Seconds() * 1000,
					Target:       targetDisplay,
					Hostname:     snap.Hostname,
					IP:           snap.IP,
					Port:         snap.Port,
					Protocol:     proto,
					Diagnostics:  diagStr,
					Error:        utils.ClassifyError(res.Err),
					DNSTime:      res.DNSTime.Seconds() * 1000,
					TCPTime:      res.TCPTime.Seconds() * 1000,
					TLSTime:      res.TLSTime.Seconds() * 1000,
					TTFB:         res.TTFB.Seconds() * 1000,
					HTTPStatus:   res.HTTPStatus,
					TotalSent:    snap.TotalSent,
					TotalSuccess: snap.TotalSuccess,
					TotalFailed:  snap.TotalFailed,
					PacketLoss:   snap.PacketLoss,
					AvgRTT:       float64(snap.AvgRTT),
					MinRTT:       float64(snap.MinRTT),
					MaxRTT:       float64(snap.MaxRTT),
					Jitter:       float64(snap.Jitter),
				})
			}
		}

		if cfg.MetricsAddr != "" {
			statsList := make([]*stats.Statistics, 0, len(workers))
			for _, w := range workers {
				statsList = append(statsList, w.Stats)
			}
			metrics.StartMultiMetricsServerTLS(probeCtx, cfg.MetricsAddr, cfg.WebTLSCert, cfg.WebTLSKey, statsList)
		}

		multiProber := probers.NewMultiProber(workers, probers.MultiProberOptions{
			ProbeCount:          cfg.ProbesBeforeQuit,
			Interval:            cfg.IntervalBetweenProbes,
			Timeout:             cfg.Timeout,
			Concurrency:         cfg.Concurrency,
			ShowDiags:           cfg.ShowDiags,
			NoColor:             cfg.PrinterConfig.NoColor,
			QuietMode:           cfg.QuietMode,
			WithTimestamp:       cfg.PrinterConfig.WithTimestamp,
			ShowSourceAddress:   cfg.PrinterConfig.WithSourceAddress,
			ShowFailuresOnly:    cfg.ShowFailuresOnly,
			MaxLatency:          cfg.MaxLatency,
			MaxConsecutiveFails: cfg.MaxConsecutiveFails,
			Retries:             cfg.Retries,
			InitialRetryBackoff: cfg.InitialRetryBackoff,
			MaxRetryBackoff:     cfg.MaxRetryBackoff,
			RetryJitter:         cfg.RetryJitter,
			ResolveEveryProbe:   cfg.ResolveEveryProbe,
			Resolver:            cfg.Resolver,
			HideLiveLogs:        multiDash != nil,
			OnProbeEvent:        onMultiProbe,
		})

		multiProber.Run(probeCtx)

		if multiDash != nil {
			multiDash.Close()
			multiProber.PrintSummaryTable()
		}

		if cfg.PrinterConfig.OutputCSVPath != "" || cfg.PrinterConfig.OutputTSVPath != "" || cfg.PrinterConfig.OutputDBPath != "" {
			for _, w := range workers {
				printers.PrintStats(printer, w.Stats)
			}
		}

		if pErr := flushAndCheckPrinterErr(printer); pErr != nil {
			fmt.Fprintf(os.Stderr, "Storage flush error: %v\n", pErr)
			return exitCodeFromError(pErr, consts.ExitStorageError)
		}

		if probeCtx.Err() == context.Canceled {
			return consts.ExitInterrupted
		}
		var totalSucc, totalFail uint
		allDNSFailed := true
		allPermDenied := true
		for _, w := range workers {
			v := w.Stats.View()
			totalSucc += v.TotalSuccessfulProbes
			totalFail += v.TotalUnsuccessfulProbes
			if v.LastFailureReason != "DNS Resolution Failed" {
				allDNSFailed = false
			}
			if v.LastFailureReason != "Permission Denied" {
				allPermDenied = false
			}
		}
		if totalSucc == 0 && totalFail > 0 {
			if allPermDenied {
				return consts.ExitPermissionError
			}
			if allDNSFailed {
				return consts.ExitDNSResolutionFailed
			}
			return consts.ExitTargetUnreachable
		} else if totalFail > 0 {
			return consts.ExitPartialPacketLoss
		}
		return consts.ExitSuccess
	}

	// Mode 6: Single-Target Probing (standard mode)
	pinger := buildPingerForTarget(cfg.TargetConfigs[0], cfg, dialer)

	stat := stats.NewStatistics(stats.Options{
		Hostname:          cfg.Hostname,
		IP:                cfg.IP,
		Port:              cfg.Port,
		Protocol:          cfg.Protocol,
		TargetIsIP:        cfg.TargetIsIP,
		LocalAddr:         localAddr,
		WithTimestamp:     cfg.PrinterConfig.WithTimestamp,
		WithSourceAddress: cfg.PrinterConfig.WithSourceAddress,
		WithDiags:         cfg.PrinterConfig.WithDiags,
	})

	var dashPrinter *printers.DashboardPrinter
	if cfg.ShowDashboard {
		if !printers.EnableVirtualTerminalProcessing() {
			fmt.Fprintln(os.Stderr, "Warning: Terminal does not support Virtual Terminal processing. Disabling dashboard mode.")
		} else {
			dashPrinter = printers.NewDashboardPrinter(cfg.Hostname, cfg.Port, string(cfg.Protocol), stat, printer)
			dashPrinter.SetCancel(cancel)
			defer dashPrinter.Close()
			printer = dashPrinter
		}
	}

	var onProbe func(res probers.ProbeResult, s *stats.Statistics)
	if cfg.EnableWeb {
		webAddr := cfg.WebAddr
		if webAddr == "" {
			webAddr = "127.0.0.1:3000"
		}
		broadcaster := web.NewBroadcaster()
		if cfg.HistoryLimit > 0 {
			broadcaster.SetMaxHistory(int(cfg.HistoryLimit))
		}
		webRT, err := configureAndStartWebServer(probeCtx, cfg, webAddr, stat, broadcaster, nil)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error starting web server: %v\n", err)
			return exitCodeFromError(err, consts.ExitGeneralError)
		}
		defer webRT.cleanup()
		if webRT.tokenPath != "" {
			fmt.Fprintf(os.Stderr, "Web dashboard authentication enabled (token file: %s)\n", webRT.tokenPath)
		}

		onProbe = func(res probers.ProbeResult, s *stats.Statistics) {
			snap := s.Snapshot()
			proto := strings.ToUpper(string(cfg.Protocol))
			if proto == "" {
				proto = "TCP"
			}

			targetDisplay := fmt.Sprintf("%s:%d", snap.Hostname, snap.Port)
			if snap.Hostname == "" || snap.Hostname == snap.IP {
				targetDisplay = fmt.Sprintf("%s:%d", snap.IP, snap.Port)
			}

			diagStr := ""
			if cfg.ShowDiags {
				diagStr = res.Diagnostics
			}

			broadcaster.Broadcast(web.ProbeEvent{
				RawTime:      time.Now(),
				Sequence:     snap.TotalSent,
				Success:      res.Err == nil,
				RTT:          res.RTT.Seconds() * 1000,
				Target:       targetDisplay,
				Hostname:     snap.Hostname,
				IP:           snap.IP,
				Port:         snap.Port,
				Protocol:     proto,
				Diagnostics:  diagStr,
				Error:        utils.ClassifyError(res.Err),
				DNSTime:      res.DNSTime.Seconds() * 1000,
				TCPTime:      res.TCPTime.Seconds() * 1000,
				TLSTime:      res.TLSTime.Seconds() * 1000,
				TTFB:         res.TTFB.Seconds() * 1000,
				HTTPStatus:   res.HTTPStatus,
				TotalSent:    snap.TotalSent,
				TotalSuccess: snap.TotalSuccess,
				TotalFailed:  snap.TotalFailed,
				PacketLoss:   snap.PacketLoss,
				AvgRTT:       float64(snap.AvgRTT),
				MinRTT:       float64(snap.MinRTT),
				MaxRTT:       float64(snap.MaxRTT),
				Jitter:       float64(snap.Jitter),
			})
		}
	}

	prober := probers.NewProber(pinger, printer, stat, probers.Options{
		Timeout:                    cfg.Timeout,
		IntervalBetweenProbes:      cfg.IntervalBetweenProbes,
		ProbesBeforeQuit:           cfg.ProbesBeforeQuit,
		ShouldRetryResolve:         cfg.ShouldRetryResolve,
		RetryResolveAfterNFailures: cfg.RetryResolveAfterNFailures,
		ResolveEveryProbe:          cfg.ResolveEveryProbe,
		MaxConsecutiveFails:        cfg.MaxConsecutiveFails,
		MaxLatency:                 cfg.MaxLatency,
		QuietMode:                  cfg.QuietMode,
		Retries:                    cfg.Retries,
		InitialRetryBackoff:        cfg.InitialRetryBackoff,
		MaxRetryBackoff:            cfg.MaxRetryBackoff,
		RetryJitter:                cfg.RetryJitter,
		OnProbeResult:              onProbe,
		Resolver:                   cfg.Resolver,
	})

	if cfg.MetricsAddr != "" {
		metrics.StartMetricsServerTLS(probeCtx, cfg.MetricsAddr, cfg.WebTLSCert, cfg.WebTLSKey, prober.Statistics)
	}

	if isForegroundTerminal() && !cfg.ShowDashboard {
		go monitorSummaryRequest(probeCtx, printer, prober.Statistics)
	}

	resStats, err := prober.Probe(probeCtx)
	if err != nil && !errors.Is(err, context.Canceled) {
		printer.PrintError("%v", err)
	}
	if dashPrinter != nil {
		dashPrinter.Shutdown(resStats)
	} else {
		printers.PrintStats(printer, resStats)
	}
	if pErr := flushAndCheckPrinterErr(printer); pErr != nil {
		fmt.Fprintf(os.Stderr, "Storage flush error: %v\n", pErr)
		return exitCodeFromError(pErr, consts.ExitStorageError)
	}

	snap := resStats.View()
	if probeCtx.Err() == context.Canceled {
		return consts.ExitInterrupted
	} else if snap.TotalSuccessfulProbes == 0 && snap.TotalUnsuccessfulProbes > 0 {
		switch snap.LastFailureReason {
		case "Permission Denied":
			return consts.ExitPermissionError
		case "DNS Resolution Failed":
			return consts.ExitDNSResolutionFailed
		default:
			return consts.ExitTargetUnreachable
		}
	} else if snap.TotalUnsuccessfulProbes > 0 {
		return consts.ExitPartialPacketLoss
	}
	return consts.ExitSuccess
}
