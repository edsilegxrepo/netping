package consts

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
