package auth

import (
	"context"
	"net/http"
	"net/url"
	"strings"

	"github.com/goodtune/ghp/internal/metrics"
)

// Method is the credential a management request was authenticated with.
type Method int

const (
	// MethodNone means the request carried no valid session credential.
	MethodNone Method = iota
	// MethodCookie means the ghp_session browser cookie authenticated it.
	MethodCookie
	// MethodBearer means an "Authorization: Bearer ghpr_…" header
	// authenticated it.
	MethodBearer
)

// String returns the method's name as used in logs.
func (m Method) String() string {
	switch m {
	case MethodCookie:
		return "cookie"
	case MethodBearer:
		return "bearer"
	default:
		return "none"
	}
}

// CSRF refusal reasons, used as the reason label of
// ghp_csrf_rejected_total and in the csrf_rejected log line.
const (
	csrfReasonCrossOrigin   = "cross_origin"
	csrfReasonMissingHeader = "missing_header"
)

// csrfRejectedBody is the JSON body of every CSRF refusal.
const csrfRejectedBody = `{"message":"cross-origin request refused"}`

type authResultKey struct{}

type authResult struct {
	session *Session
	method  Method
}

// withAuthResult records the session and the credential that
// authenticated it, so that later layers need not look them up again.
func withAuthResult(ctx context.Context, s *Session, m Method) context.Context {
	return context.WithValue(ctx, authResultKey{}, authResult{session: s, method: m})
}

// authResultFromRequest returns the session and method recorded in the
// request context, computing (and not recording) them when absent.
func (h *Handler) authResultFromRequest(r *http.Request) (*Session, Method) {
	if res, ok := r.Context().Value(authResultKey{}).(authResult); ok {
		return res.session, res.method
	}
	return h.Authenticate(r)
}

// WithAuthenticatedSession returns r with its session and auth method
// recorded in the context, along with the session (nil when the request is
// unauthenticated). Management middleware calls it once per request.
func (h *Handler) WithAuthenticatedSession(r *http.Request) (*http.Request, *Session) {
	s, m := h.Authenticate(r)
	return r.WithContext(withAuthResult(r.Context(), s, m)), s
}

// newCrossOriginProtection builds the standard library's Fetch Metadata /
// Origin check, trusting the origin of server.base_url so a deployment
// behind a reverse proxy that rewrites Host keeps working for browsers that
// send only Origin.
func newCrossOriginProtection(baseURL string) *http.CrossOriginProtection {
	cop := http.NewCrossOriginProtection()
	if origin := originOf(baseURL); origin != "" {
		// AddTrustedOrigin only fails on a malformed origin, which
		// originOf never returns.
		_ = cop.AddTrustedOrigin(origin)
	}
	return cop
}

// originOf returns the scheme://host[:port] origin of rawURL, or "" when it
// has none.
func originOf(rawURL string) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

func isSafeMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	}
	return false
}

// checkCSRF decides whether an unsafe request may proceed. It returns ""
// when it may, or the refusal reason.
//
// Two rules apply:
//
//  1. Cross-origin: http.CrossOriginProtection refuses an unsafe request
//     whose Sec-Fetch-Site is anything but same-origin or none, or, without
//     Sec-Fetch-Site, whose Origin matches neither Host nor a trusted
//     origin. Requests with neither header pass this rule: that is how
//     webhook deliveries, the CLI and agents arrive.
//  2. Missing header: an unsafe request that ghp authenticated with the
//     session cookie must carry Sec-Fetch-Site or Origin. Only browsers use
//     the cookie, and every browser in use sends at least Origin on a POST,
//     so this closes the gap for browsers that send neither. The rule goes
//     by the credential ghp authenticated with: a request that carries an
//     Authorization: Bearer header was not built by a cross-origin page (a
//     script cannot add one without a CORS preflight, which ghp never
//     grants), so a cookie kept and replayed by a server-side client next to
//     its token does not trip it. Other schemes (Basic, Digest, Negotiate)
//     are not exempt: browsers attach those themselves when they hold
//     credentials for the origin, cross-origin form posts included.
func (h *Handler) checkCSRF(r *http.Request) string {
	if isSafeMethod(r.Method) {
		return ""
	}
	if err := h.crossOrigin.Check(r); err != nil {
		return csrfReasonCrossOrigin
	}
	if r.Header.Get("Sec-Fetch-Site") != "" || r.Header.Get("Origin") != "" {
		return ""
	}
	if hasBearerAuthorization(r) {
		return ""
	}
	if _, m := h.authResultFromRequest(r); m == MethodCookie {
		return csrfReasonMissingHeader
	}
	return ""
}

// hasBearerAuthorization reports whether the request carries an
// Authorization header with the Bearer scheme (case-insensitive).
func hasBearerAuthorization(r *http.Request) bool {
	v := r.Header.Get("Authorization")
	return len(v) > 7 && strings.EqualFold(v[:7], "Bearer ")
}

// rejectCSRF writes the 403 refusal, logs it and counts it. It never logs
// cookie or token values.
func (h *Handler) rejectCSRF(w http.ResponseWriter, r *http.Request, reason string) {
	_, hasCookie := r.Header["Cookie"]
	if hasCookie {
		_, err := r.Cookie(SessionCookieName)
		hasCookie = err == nil
	}
	h.logger.Warn("csrf_rejected",
		"method", r.Method,
		"path", r.URL.Path,
		"sec_fetch_site", r.Header.Get("Sec-Fetch-Site"),
		"origin", r.Header.Get("Origin"),
		"reason", reason,
		"has_cookie", hasCookie,
		"has_bearer", strings.HasPrefix(r.Header.Get("Authorization"), "Bearer "),
	)
	metrics.CSRFRejectedTotal.WithLabelValues(reason).Inc()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusForbidden)
	_, _ = w.Write([]byte(csrfRejectedBody))
}

// enforceCSRF applies checkCSRF and writes the refusal when it fails. It
// reports whether the request may proceed.
func (h *Handler) enforceCSRF(w http.ResponseWriter, r *http.Request) bool {
	if reason := h.checkCSRF(r); reason != "" {
		h.rejectCSRF(w, r, reason)
		return false
	}
	return true
}

// CSRFMiddleware refuses cross-origin and header-less cookie-authenticated
// unsafe requests on the management host. See checkCSRF for the rules.
func (h *Handler) CSRFMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !h.enforceCSRF(w, r) {
			return
		}
		next.ServeHTTP(w, r)
	})
}

// checkStateChangingGET decides whether a GET that changes stored state
// may proceed. It returns "" when it may, or the refusal reason.
//
// CSRFMiddleware leaves safe methods alone, so a handler whose GET creates
// or moves stored state calls EnforceStateChangingGET itself. The rules:
//
//  1. A request with an Authorization: Bearer header passes, even when it
//     also replays the session cookie: a cross-origin page cannot add the
//     header without a CORS preflight, which ghp never grants.
//  2. A request ghp authenticated with the session cookie must carry
//     Sec-Fetch-Site: same-origin or none. Any other value is refused as
//     cross_origin, and a missing header as missing_header. Origin is not
//     accepted in its place: browsers do not reliably send it on a
//     same-origin GET.
//  3. Anything else (no valid session) is left to RequireAuth/RequireAdmin.
func (h *Handler) checkStateChangingGET(r *http.Request) string {
	if hasBearerAuthorization(r) {
		return ""
	}
	if _, m := h.authResultFromRequest(r); m != MethodCookie {
		return ""
	}
	switch r.Header.Get("Sec-Fetch-Site") {
	case "same-origin", "none":
		return ""
	case "":
		return csrfReasonMissingHeader
	default:
		return csrfReasonCrossOrigin
	}
}

// EnforceStateChangingGET applies the cross-origin rules to a safe-method
// request that changes stored state (see checkStateChangingGET), writing
// the same 403, log line and metric as CSRFMiddleware on refusal. It
// reports whether the request may proceed.
func (h *Handler) EnforceStateChangingGET(w http.ResponseWriter, r *http.Request) bool {
	if reason := h.checkStateChangingGET(r); reason != "" {
		h.rejectCSRF(w, r, reason)
		return false
	}
	return true
}
