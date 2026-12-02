// File: pkg/web/auth_handlers.go
//
// Objectives:
//   - Implement ctop-aligned bearer-token login, logout, and status HTTP endpoints with HttpOnly session cookies.
//   - Enforce centralized security middleware (headers, CORS allowlist, path-traversal guard, Zero-Leak query ban, TLS gate).
//   - Confine host-side report exports strictly inside the configured --web-export-dir allowlist after symlink resolution.
//
// Core Components:
//   - handleAuthLogin / handleAuthLogout / handleAuthStatus: Session lifecycle handlers backed by auth.SessionStore and LoginRateLimiter.
//   - securityMiddleware / requestHasValidCredentials: Request-level authentication, CORS, and transport-security enforcement.
//   - resolveSandboxedExportPath: Symlink-safe path canonicalization for host-side exports.
//
// Functionality & Data Flow:
//   Incoming HTTP Request -> securityMiddleware (Headers/CORS/Traversal/Zero-Leak/TLS/Auth) -> Route Handler.
//   POST /api/v1/auth/login -> Rate Limiter -> Constant-Time Token Check -> Session Cookie Issued.

package web

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/edsilegx/netping/internal/printers"
	"github.com/edsilegx/netping/pkg/auth"
)

// ==================================================
// Constants & Request Types
// ==================================================

// sessionCookieName is the HttpOnly cookie key storing the server-side session identifier.
const sessionCookieName = "netping_session"

// authLoginRequest represents the JSON body submitted to POST /api/v1/auth/login.
type authLoginRequest struct {
	Token string `json:"token"`
}

// ==================================================
// Authentication Handlers
// ==================================================

// handleAuthLogin validates a submitted bearer token, enforces per-IP rate limiting,
// and issues an HttpOnly, SameSite=Strict session cookie on success.
func (s *Server) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeJSON(w, http.StatusMethodNotAllowed, map[string]interface{}{
			"error":   "method_not_allowed",
			"message": "Use POST to authenticate",
		})
		return
	}

	s.mu.RLock()
	token := s.authToken
	sessStore := s.sessionStore
	limiter := s.rateLimiter
	s.mu.RUnlock()

	if token == "" || sessStore == nil {
		writeJSON(w, http.StatusOK, map[string]interface{}{"status": "auth_disabled"})
		return
	}

	clientIP := getClientIP(r)
	if limiter != nil && !limiter.Allow(clientIP) {
		writeJSON(w, http.StatusTooManyRequests, map[string]interface{}{
			"error":   "rate_limited",
			"message": "Too many failed authentication attempts. Please retry later.",
		})
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	var req authLoginRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{
			"error":   "bad_request",
			"message": "Invalid JSON login payload",
		})
		return
	}

	if !auth.ConstantTimeCompare(strings.TrimSpace(req.Token), token) {
		if limiter != nil {
			limiter.RecordFailure(clientIP)
		}
		writeJSON(w, http.StatusUnauthorized, map[string]interface{}{
			"error":   "unauthorized",
			"message": "Invalid authentication token",
		})
		return
	}

	if limiter != nil {
		limiter.RecordSuccess(clientIP)
	}

	sessID, err := sessStore.CreateSession()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]interface{}{
			"error":   "session_error",
			"message": "Failed to establish session",
		})
		return
	}

	isSecure := isTLSOrSecureProxy(r)
	// #nosec G124 -- Cookie enforces HttpOnly and SameSite=Strict; Secure follows incoming TLS / reverse-proxy scheme
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    sessID,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Secure:   isSecure,
		MaxAge:   86400,
	})

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status": "authenticated",
	})
}

// handleAuthLogout revokes the caller's session token (if present) and clears the session cookie.
func (s *Server) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeJSON(w, http.StatusMethodNotAllowed, map[string]interface{}{
			"error":   "method_not_allowed",
			"message": "Use POST to log out",
		})
		return
	}

	s.mu.RLock()
	sessStore := s.sessionStore
	s.mu.RUnlock()

	if cookie, err := r.Cookie(sessionCookieName); err == nil && cookie != nil && sessStore != nil {
		sessStore.RevokeSession(cookie.Value)
	}

	// #nosec G124 -- Cookie enforces HttpOnly and SameSite=Strict; Secure follows incoming TLS / reverse-proxy scheme
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Secure:   isTLSOrSecureProxy(r),
		MaxAge:   -1,
		Expires:  time.Unix(0, 0),
	})

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status": "logged_out",
	})
}

// handleAuthStatus reports whether authentication is enabled, whether the caller is currently
// authenticated, whether the access is direct loopback, and the configured session idle timeout.
func (s *Server) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	token := s.authToken
	sessStore := s.sessionStore
	s.mu.RUnlock()

	timeoutSec := 0
	if sessStore != nil {
		timeoutSec = int(sessStore.IdleTTL().Seconds())
	}

	if token == "" {
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"authenticated":   true,
			"auth_enabled":    false,
			"direct_local":    isDirectLocalAccess(r),
			"session_timeout": timeoutSec,
		})
		return
	}

	// Pass touchSession=false so passive status polling does not extend the idle session TTL.
	authenticated := s.requestHasValidCredentials(r, token, sessStore, false)
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"authenticated":   authenticated,
		"auth_enabled":    true,
		"direct_local":    isDirectLocalAccess(r),
		"session_timeout": timeoutSec,
	})
}

// ==================================================
// Credential & Security Middleware
// ==================================================

// requestHasValidCredentials authenticates the request via header token (constant-time) or
// session cookie, optionally refreshing the session's last-activity timestamp when touchSession is true.
func (s *Server) requestHasValidCredentials(r *http.Request, token string, sessStore *auth.SessionStore, touchSession bool) bool {
	if rawKey := extractHeaderToken(r); rawKey != "" {
		return auth.ConstantTimeCompare(rawKey, token)
	}
	if cookie, err := r.Cookie(sessionCookieName); err == nil && cookie != nil && sessStore != nil {
		if touchSession {
			return sessStore.ValidateSession(cookie.Value)
		}
		return sessStore.IsSessionValid(cookie.Value)
	}
	return false
}

// extractHeaderToken extracts a bearer or API key token from X-API-Key or Authorization headers.
func extractHeaderToken(r *http.Request) string {
	if apiKey := strings.TrimSpace(r.Header.Get("X-API-Key")); apiKey != "" {
		return apiKey
	}
	authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
	lower := strings.ToLower(authHeader)
	if strings.HasPrefix(lower, "bearer ") {
		return strings.TrimSpace(authHeader[7:])
	}
	if strings.HasPrefix(lower, "apikey ") {
		return strings.TrimSpace(authHeader[7:])
	}
	return ""
}

// securityMiddleware wraps the HTTP router with security headers, strict CORS validation,
// path traversal checks, query-parameter token rejection, TLS enforcement, and auth verification.
func (s *Server) securityMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "SAMEORIGIN")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'self'")

		origin := strings.TrimSpace(r.Header.Get("Origin"))
		originAllowed := s.isOriginAllowed(origin, r.Host)
		if origin != "" && originAllowed {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Vary", "Origin")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Authorization, X-API-Key, Content-Type, Accept")
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}

		if r.Method == http.MethodOptions {
			if origin != "" && !originAllowed {
				writeJSON(w, http.StatusForbidden, map[string]interface{}{
					"error":   "cors_forbidden",
					"message": "Origin not allowed",
				})
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}

		// Path traversal check across URL path and raw path.
		if strings.Contains(r.URL.Path, "..") || strings.Contains(r.URL.RawPath, "..") || strings.Contains(r.URL.Path, "\\") {
			writeJSON(w, http.StatusBadRequest, map[string]interface{}{
				"error":   "invalid_path",
				"message": "Invalid request path",
			})
			return
		}

		// Zero-Leak Policy: disallow credentials in URL query strings.
		q := r.URL.Query()
		if q.Get("token") != "" || q.Get("auth") != "" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="netping"`)
			writeJSON(w, http.StatusUnauthorized, map[string]interface{}{
				"error":   "unauthorized",
				"message": "Query parameter tokens are not allowed; use Authorization header or session login",
			})
			return
		}

		s.mu.RLock()
		token := s.authToken
		sessStore := s.sessionStore
		prefix := s.urlPrefix
		s.mu.RUnlock()

		if token == "" {
			next.ServeHTTP(w, r)
			return
		}

		if !isDirectLocalAccess(r) && !isTLSOrSecureProxy(r) {
			writeJSON(w, http.StatusForbidden, map[string]interface{}{
				"error":   "tls_required",
				"message": "TLS encryption is required for remote authenticated requests",
			})
			return
		}

		reqPath := r.URL.Path
		if prefix != "" {
			if reqPath == prefix {
				http.Redirect(w, r, prefix+"/", http.StatusMovedPermanently)
				return
			}
			if !strings.HasPrefix(reqPath, prefix+"/") {
				http.NotFound(w, r)
				return
			}
			reqPath = strings.TrimPrefix(reqPath, prefix)
			if reqPath == "" {
				reqPath = "/"
			}
		}

		isAuthEndpoint := reqPath == "/api/v1/auth/login" || reqPath == "/api/v1/auth/login/" ||
			reqPath == "/api/v1/auth/logout" || reqPath == "/api/v1/auth/logout/" ||
			reqPath == "/api/v1/auth/status" || reqPath == "/api/v1/auth/status/"

		// Allow unauthenticated access only to auth endpoints and the root SPA shell (to render the unlock modal).
		if isAuthEndpoint || (reqPath == "/" && (r.Method == http.MethodGet || r.Method == http.MethodHead)) {
			next.ServeHTTP(w, r)
			return
		}

		if !s.requestHasValidCredentials(r, token, sessStore, true) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="netping"`)
			writeJSON(w, http.StatusUnauthorized, map[string]interface{}{
				"error":   "unauthorized",
				"message": "Authentication required. Unlock via dashboard or provide 'Authorization: Bearer <token>' header.",
			})
			return
		}

		next.ServeHTTP(w, r)
	})
}

// isOriginAllowed checks whether an Origin header matches the configured CORS allowlist or the request's own Host.
func (s *Server) isOriginAllowed(origin, reqHost string) bool {
	if origin == "" {
		return true
	}
	s.mu.RLock()
	allowed := s.allowedOrigins
	s.mu.RUnlock()

	if _, ok := allowed[origin]; ok {
		return true
	}
	// Allow exact same host origin match (scheme + host match reqHost) without wildcard CORS.
	if reqHost != "" && (strings.EqualFold(origin, "http://"+reqHost) || strings.EqualFold(origin, "https://"+reqHost)) {
		return true
	}
	return false
}

// ==================================================
// Network & Proxy Helpers
// ==================================================

// isLoopbackIPString reports whether raw represents localhost or a loopback IP (with optional port).
func isLoopbackIPString(raw string) bool {
	host := raw
	if h, _, err := net.SplitHostPort(raw); err == nil {
		host = h
	}
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if host == "" || strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// isDirectLocalAccess returns true only when the request arrived directly over loopback
// without reverse-proxy forwarding headers.
func isDirectLocalAccess(r *http.Request) bool {
	// Any proxy forwarding header implies an external/reverse-proxied hop, which must obey the TLS gate.
	if r.Header.Get("X-Forwarded-For") != "" ||
		r.Header.Get("X-Forwarded-Host") != "" ||
		r.Header.Get("X-Forwarded-Proto") != "" ||
		r.Header.Get("X-Real-IP") != "" ||
		r.Header.Get("Forwarded") != "" {
		return false
	}
	if !isLoopbackIPString(r.RemoteAddr) {
		return false
	}
	if r.Host != "" && !isLoopbackIPString(r.Host) {
		return false
	}
	return true
}

// isTLSOrSecureProxy reports whether the request arrived over native TLS or an HTTPS reverse proxy.
func isTLSOrSecureProxy(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	return strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https")
}

// getClientIP extracts the caller IP address from proxy headers or RemoteAddr for rate limiting.
func getClientIP(r *http.Request) string {
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		if idx := strings.IndexByte(xff, ','); idx != -1 {
			return strings.TrimSpace(xff[:idx])
		}
		return xff
	}
	if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
		return xri
	}
	if h, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return h
	}
	return r.RemoteAddr
}

// ==================================================
// Sandboxed Host Export Path Resolution
// ==================================================

// resolveSandboxedExportPath ensures host-side exports stay strictly within baseDir after symlink evaluation.
func resolveSandboxedExportPath(baseDir, requestedPath string, isFleet bool, format printers.ExportFormat) (string, error) {
	if strings.TrimSpace(baseDir) == "" {
		return "", errors.New("host-side exports are disabled unless --web-export-dir is configured")
	}

	absBase, err := filepath.Abs(filepath.Clean(baseDir))
	if err != nil {
		return "", fmt.Errorf("invalid export directory: %w", err)
	}
	if err := os.MkdirAll(absBase, 0o750); err != nil {
		return "", fmt.Errorf("cannot prepare export directory: %w", err)
	}
	realBase, err := filepath.EvalSymlinks(absBase)
	if err != nil {
		return "", fmt.Errorf("cannot resolve export directory: %w", err)
	}

	candidate := strings.TrimSpace(requestedPath)
	if candidate == "" {
		candidate = filepath.Base(printers.GenerateDefaultExportPath(isFleet, format))
	}
	if !filepath.IsAbs(candidate) {
		candidate = filepath.Join(realBase, candidate)
	}
	absTarget, err := filepath.Abs(filepath.Clean(candidate))
	if err != nil {
		return "", fmt.Errorf("invalid export path: %w", err)
	}

	realTarget, err := evalSymlinksWithMissingTail(absTarget)
	if err != nil {
		return "", fmt.Errorf("cannot resolve export target: %w", err)
	}

	rel, err := filepath.Rel(realBase, realTarget)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", errors.New("export path escapes configured --web-export-dir allowlist")
	}

	if parent := filepath.Dir(realTarget); parent != "" {
		if err := os.MkdirAll(parent, 0o750); err != nil {
			return "", fmt.Errorf("cannot create export directory: %w", err)
		}
	}
	return realTarget, nil
}

// evalSymlinksWithMissingTail resolves symlinks on the deepest existing ancestor of target
// and re-attaches non-existent trailing path segments so new export files cannot escape via symlinks.
func evalSymlinksWithMissingTail(target string) (string, error) {
	resolved, err := filepath.EvalSymlinks(target)
	if err == nil {
		return resolved, nil
	}
	if !os.IsNotExist(err) {
		return "", err
	}

	parent := filepath.Dir(target)
	if parent == target {
		return "", err
	}
	parentResolved, pErr := evalSymlinksWithMissingTail(parent)
	if pErr != nil {
		return "", pErr
	}
	return filepath.Join(parentResolved, filepath.Base(target)), nil
}
