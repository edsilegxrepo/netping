// File: pkg/consts/version.go
//
// Objectives:
//   - Provide build-time injectable version metadata and standardized HTTP/probe User-Agent strings.
//
// Core Components:
//   - Version: Package variable injected at link time via -ldflags.
//   - DefaultUserAgent: Formatter returning "netping/<version>" or "netping-<component>/<version>".
//
// Functionality & Data Flow:
//
//	Build -ldflags -> Version -> DefaultUserAgent(component) -> HTTP/TLS/WebSocket prober headers

package consts

// ==================================================
// Version & User-Agent Metadata
// ==================================================

// Version holds the application build version string, overridable via:
// -ldflags "-X github.com/edsilegx/netping/pkg/consts.Version=vX.Y.Z"
var Version = "dev"

// DefaultUserAgent returns a standardized, build-versioned User-Agent header value.
func DefaultUserAgent(component string) string {
	v := Version
	if v == "" {
		v = "dev"
	}
	if component == "" {
		return "netping/" + v
	}
	return "netping-" + component + "/" + v
}
