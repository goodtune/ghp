package proxy

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"net/url"
	pathpkg "path"
	"strings"
	"sync"
	"time"

	"github.com/goodtune/ghp/internal/asciiutil"
	"github.com/goodtune/ghp/internal/backend"
	"github.com/goodtune/ghp/internal/config"
	"github.com/goodtune/ghp/internal/database"
	"github.com/goodtune/ghp/internal/metrics"
	"github.com/goodtune/ghp/internal/permissions"
	"github.com/goodtune/ghp/internal/token"
)

// TokenResolver resolves a client token (ghx_/gha_) to a real GitHub access token.
type TokenResolver interface {
	ResolveToGitHubToken(ctx context.Context, clientToken string) (string, error)
}

// NewPassthroughHandler creates a transparent reverse proxy to the given
// upstream URL. If a client token (ghx_/gha_) is found in the Authorization
// header, it is resolved and replaced with the real GitHub credential.
// Enterprise access restriction enforcement lives in
// NewScopedPassthroughHandler (the production wrapper for this handler) so
// that its evaluation is charged to pre-forward decision time rather than
// the upstream roundtrip, and so the managed client token type is still
// known when the policy runs.
// The transport parameter allows callers to supply a custom RoundTripper
// (e.g. for test TLS); pass nil to use http.DefaultTransport.
func NewPassthroughHandler(upstream string, resolver TokenResolver, logger *slog.Logger, transport http.RoundTripper) http.Handler {
	target, _ := url.Parse(upstream)

	proxy := &httputil.ReverseProxy{
		Director: func(req *http.Request) {
			req.URL.Scheme = target.Scheme
			req.URL.Host = target.Host
			req.Host = target.Host

			if resolver != nil {
				if clientTok, _, rewriteAuth := extractClientToken(req); clientTok != "" {
					realToken, err := resolver.ResolveToGitHubToken(req.Context(), clientTok)
					if err != nil {
						if logger != nil {
							logger.Warn("passthrough token resolution failed", "error", err)
						}
						req.Header.Del("Authorization")
						return
					}
					req.Header.Set("Authorization", rewriteAuth(realToken))
				}
			}
		},
	}

	if transport != nil {
		proxy.Transport = transport
	}

	return proxy
}

// ScopeEnforcer resolves a client token string to the full ProxyToken record
// so that repository and permission scopes can be checked.
type ScopeEnforcer interface {
	Resolve(ctx context.Context, clientToken string) (*database.ProxyToken, error)
}

// NewScopedPassthroughHandler wraps a passthrough reverse proxy with github.com
// scope enforcement. For requests carrying a scoped client token (ghx_/gha_),
// the path is mapped by GitHubWebScope (git smart HTTP, archives, release
// downloads) and the token's repository and permission scopes are verified
// before the request is forwarded; unmapped paths are denied with 403
// (goodtune/ghp#292). Open-scoped client tokens are resolved and forwarded.
// Requests without a client token pass through unchanged.
//
// When cfg is non-nil, the token type border policy (cfg.Block) is enforced:
// requests bearing a raw GitHub token whose type prefix is blocked are rejected
// with 403 before they reach the upstream.
//
// The optional usernameResolver is used to resolve GitHub usernames for both
// client tokens (via the database) and raw GitHub tokens (via the GitHub API)
// so that they appear in metrics and access logs.
//
// When enterprise is non-nil, the enterprise access restriction policy is
// applied to the request (header injection or exception-driven omission,
// optionally substituting a managed identity) after token resolution and
// scope enforcement, immediately before the upstream forward — so its
// evaluation is charged to pre-forward decision time and labeled with the
// managed client token type.
func NewScopedPassthroughHandler(inner http.Handler, enforcer ScopeEnforcer, resolver TokenResolver, ur *UsernameResolver, enterprise *EnterprisePolicy, logger *slog.Logger, cfg ...*config.Config) http.Handler {
	var blockCfg *config.Config
	if len(cfg) > 0 {
		blockCfg = cfg[0]
	}
	return newScopedWebHandler(backend.GitHub, GitHubWebScope, githubWebBodyScope, inner, enforcer, resolver, ur, enterprise, logger, blockCfg)
}

// NewScopedCodeloadHandler wraps the codeload.github.com handler with the
// same client-token resolution and scope enforcement as the github.com
// virtual host (goodtune/ghp#292). A client token is always resolved and
// replaced with the real credential before the forward, so a ghx_/gha_
// string never reaches codeload. For scoped tokens, archive downloads need
// the repository in the allowlist and contents:read; any other path is
// denied. The enterprise and border policies are not applied here.
func NewScopedCodeloadHandler(inner http.Handler, enforcer ScopeEnforcer, resolver TokenResolver, ur *UsernameResolver, logger *slog.Logger) http.Handler {
	return newScopedWebHandler(backend.Codeload, CodeloadScope, nil, inner, enforcer, resolver, ur, nil, logger, nil)
}

// NewScopedLFSHandler wraps the lfs.github.com passthrough with the same
// client-token resolution and scope enforcement as the github.com virtual
// host (goodtune/ghp#388). Requests without a client token — the usual case,
// carrying the one-off Authorization header from GitHub's LFS batch response
// — are forwarded unchanged after the border policy check (cfg, may be nil).
// For scoped tokens, LFSScope maps object verify, upload and download to
// contents permissions on the repository in the path; anything else is
// denied. The enterprise policy is not applied, as on codeload.
func NewScopedLFSHandler(inner http.Handler, enforcer ScopeEnforcer, resolver TokenResolver, ur *UsernameResolver, logger *slog.Logger, cfg *config.Config) http.Handler {
	return newScopedWebHandler(backend.LFS, LFSScope, nil, inner, enforcer, resolver, ur, nil, logger, cfg)
}

// webScopeMapper maps a request to the repository, permission and level it
// needs. An empty permission means the request is not mapped.
type webScopeMapper func(method, path, query string) (repo, permission, level string)

// webBodyScope maps requests whose permission depends on their body. For a
// scoped client token and a request that match accepts, the handler reads
// up to limit bytes of the body, maps them with mapBody, and restores the
// body for the forward. A longer body is denied.
type webBodyScope struct {
	match   func(method, path string) bool
	mapBody func(body []byte) (permission, level string)
	limit   int64
}

// githubWebBodyScope decides the Git LFS batch call on the github.com vhost
// by its operation (goodtune/ghp#389).
var githubWebBodyScope = &webBodyScope{
	match:   isLFSBatchRequest,
	mapBody: LFSBatchScope,
	limit:   maxLFSBatchBodyBytes,
}

// newScopedWebHandler implements NewScopedPassthroughHandler,
// NewScopedCodeloadHandler and NewScopedLFSHandler. vhost is the backend
// name used for metrics. bodyScope may be nil.
func newScopedWebHandler(vhost string, mapScope webScopeMapper, bodyScope *webBodyScope, inner http.Handler, enforcer ScopeEnforcer, resolver TokenResolver, ur *UsernameResolver, enterprise *EnterprisePolicy, logger *slog.Logger, blockCfg *config.Config) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		decisionStart := time.Now()
		extractStart := time.Now()
		clientTok, rawCredential, rewriteAuth := extractClientToken(r)
		extractTokenType := ""
		if tt, ok := token.TokenTypeFromPrefix(clientTok); ok {
			extractTokenType = string(tt)
		}
		metrics.ObserveDecision(r.Context(), metrics.StageTokenExtraction, extractTokenType, time.Since(extractStart))
		if extractTokenType != "" {
			SetTokenType(r, extractTokenType)
		}

		// applyEnterprise evaluates the enterprise restriction policy against
		// the request's target, mutating r.Header (the reverse proxy copies
		// it to the outbound request). githubToken is the resolved credential
		// used to identify the caller for team-gated and identity-substituting
		// exceptions; identity is derived exclusively from it, so
		// cookie-authenticated github.com web requests fail those exception
		// types closed by design (see docs/admin/github-app.md).
		applyEnterprise := func(githubToken string) {
			if enterprise == nil {
				return
			}
			owner, repo := enterpriseTargetFromWebPath(r.URL.Path)
			usernameFn := func(ctx context.Context) string {
				if u := GetUsername(r); u != "" {
					return u
				}
				return ur.ResolveFromGitHubTokenSync(ctx, githubToken)
			}
			if identityTok := enterprise.Apply(r.Context(), r.Header, owner, repo, usernameFn, extractTokenType); identityTok != "" {
				// Identity substitution only fires for callers whose
				// credential resolved to a GitHub identity (Apply fails
				// closed otherwise), so an Authorization header is present
				// here; preserve its scheme. The Basic fallback is defensive
				// only.
				if orig := r.Header.Get("Authorization"); orig != "" {
					r.Header.Set("Authorization", substituteAuthHeader(orig, identityTok))
				} else {
					r.Header.Set("Authorization", basicAuthIdentityHeader(identityTok))
				}
			}
		}
		if clientTok == "" {
			// Check the token type border policy before forwarding.
			borderStart := time.Now()
			// Anonymous git blocking: short-circuit requests that carry a Git-Protocol
			// header but no Authorization header before they egress to GitHub.
			if blockCfg != nil && blockCfg.Block.AnonymousGit && rawCredential == "" && r.Header.Get("Git-Protocol") != "" {
				metrics.BlockAnonymousGitTotal.Inc()
				metrics.ObserveDecision(r.Context(), metrics.StageBorderPolicyCheck, "", time.Since(borderStart))
				metrics.ObserveDecision(r.Context(), metrics.StageTotal, "unknown", time.Since(decisionStart))
				w.Header().Set("WWW-Authenticate", `Basic realm="GitHub"`)
				writeError(w, http.StatusUnauthorized, "Anonymous git access is not permitted")
				return
			}
			if blockCfg != nil && blockCfg.IsTokenBlocked(rawCredential) {
				metrics.ObserveDecision(r.Context(), metrics.StageBorderPolicyCheck, "", time.Since(borderStart))
				metrics.ObserveDecision(r.Context(), metrics.StageTotal, "unknown", time.Since(decisionStart))
				writeError(w, http.StatusForbidden, msgBorderPolicy)
				return
			}
			metrics.ObserveDecision(r.Context(), metrics.StageBorderPolicyCheck, "", time.Since(borderStart))
			// Extract the raw GitHub token and trigger an async username
			// lookup before the upstream roundtrip so the background
			// goroutine can run concurrently with the upstream request.
			raw := extractRawGitHubToken(r)
			SetTokenType(r, passthroughTokenType(raw))
			if ur != nil && raw != "" {
				ur.ResolveFromGitHubToken(r.Context(), raw)
			}
			applyEnterprise(raw)
			metrics.ObserveDecision(r.Context(), metrics.StageTotal, "unknown", time.Since(decisionStart))
			rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
			upstreamStart := time.Now()
			inner.ServeHTTP(rec, r)
			metrics.ObserveDecision(r.Context(), metrics.StageUpstreamRoundtrip, "unknown", time.Since(upstreamStart))
			// Check the username cache after the roundtrip; the async
			// lookup may have completed during the upstream wait.
			if ur != nil && raw != "" && GetUsername(r) == "" {
				if u := ur.CheckCache(raw); u != "" {
					SetUsername(r, u)
				}
			}
			// Emit proxy-level metrics for passthrough traffic (token type may be "unknown").
			metrics.ObservePassthroughRequest(vhost, r.Method, rec.status, time.Since(decisionStart), "git", passthroughTokenType(raw), GetUsername(r))
			return
		}

		// Map the request to a repository and permission. An unmapped
		// request is denied below for scoped tokens (goodtune/ghp#292).
		// Timed as its own scope_enforcement sample so the later
		// allowlist/permission window (and its deny samples) is unchanged.
		mapStart := time.Now()
		repo, permission, level := mapScope(r.Method, r.URL.Path, r.URL.RawQuery)
		canonical := isCanonicalWebPath(r)
		if !canonical {
			// Dot segments, empty segments and encoded dots/slashes can make
			// the mapped repository differ from what upstream serves.
			permission, level = "", ""
		}
		metrics.ObserveDecision(r.Context(), metrics.StageScopeEnforcement, extractTokenType, time.Since(mapStart))

		start := time.Now()

		// Derive token type from prefix for pre-resolution metrics.
		resolveTokenType := ""
		if tt, ok := token.TokenTypeFromPrefix(clientTok); ok {
			resolveTokenType = string(tt)
		}

		// Resolve the full proxy token for scope checking.
		resolveStart := time.Now()
		pt, err := enforcer.Resolve(r.Context(), clientTok)
		metrics.ObserveDecision(r.Context(), metrics.StageTokenResolution, resolveTokenType, time.Since(resolveStart))
		if err != nil {
			if logger != nil {
				logger.Warn("git scope enforcement: token resolution failed", "error", err)
			}
			metrics.ObserveDecision(r.Context(), metrics.StageTotal, resolveTokenType, time.Since(decisionStart))
			writeError(w, http.StatusUnauthorized, "Invalid token")
			return
		}
		if pt == nil {
			metrics.ObserveDecision(r.Context(), metrics.StageTotal, resolveTokenType, time.Since(decisionStart))
			writeError(w, http.StatusUnauthorized, "Invalid token")
			return
		}

		tokenType := pt.TokenType

		// Record the resolved token identity for forward proxy routing: the
		// reverse proxy clones this request (context included), so the
		// transport's per-request proxy selection can match token- and
		// app-bound rulesets.
		ptAppID := ""
		if pt.AppID != nil {
			ptAppID = *pt.AppID
		}
		SetForwardProxyIdentity(r, pt.ID, ptAppID, tokenType)

		// Inject the token creator's user ID for auditing. The actual GitHub
		// username is resolved later via the GraphQL viewer endpoint, after the
		// real GitHub token is obtained — giving the authenticated identity
		// (bot account for gha_ tokens, human for ghx_ tokens).
		username := ""
		if pt.UserID != nil {
			SetUserID(r, *pt.UserID)
		}

		// Wrap response writer to capture status code for metrics.
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		defer func() {
			metrics.ObserveProxyRequest(vhost, pt, r.Method, rec.status, time.Since(start), "git", username)
		}()

		// Parse the token's scope restrictions once; fail-closed on corrupt JSON.
		scopeParseStart := time.Now()
		si, err := parseScopeInfo(pt)
		metrics.ObserveDecision(r.Context(), metrics.StageScopeParsing, tokenType, time.Since(scopeParseStart))
		if err != nil {
			if logger != nil {
				logger.Error("git scope enforcement: failed to parse token scope", "error", err)
			}
			metrics.ObserveDecision(r.Context(), metrics.StageTotal, tokenType, time.Since(decisionStart))
			writeError(rec, http.StatusInternalServerError, "Internal error")
			return
		}

		// Open-scoped tokens (no repos AND no scopes) skip all filtering — forward directly.
		if si.isOpenScoped() {
			ghTokenStart := time.Now()
			realToken, err := resolver.ResolveToGitHubToken(r.Context(), clientTok)
			metrics.ObserveDecision(r.Context(), metrics.StageGitHubTokenResolution, tokenType, time.Since(ghTokenStart))
			if err != nil {
				if logger != nil {
					logger.Warn("git scope enforcement: GitHub token resolution failed", "error", err)
				}
				metrics.ObserveDecision(r.Context(), metrics.StageTotal, tokenType, time.Since(decisionStart))
				writeError(rec, http.StatusUnauthorized, "Token resolution failed")
				return
			}
			usernameStart := time.Now()
			if ur != nil {
				if u := ur.ResolveFromGitHubToken(r.Context(), realToken); u != "" {
					username = u
					SetUsername(r, username)
				}
			}
			metrics.ObserveDecision(r.Context(), metrics.StageUsernameResolution, tokenType, time.Since(usernameStart))
			r.Header.Set("Authorization", rewriteAuth(realToken))
			applyEnterprise(realToken)
			metrics.ObserveDecision(r.Context(), metrics.StageTotal, tokenType, time.Since(decisionStart))
			upstreamStart := time.Now()
			inner.ServeHTTP(rec, r)
			metrics.ObserveDecision(r.Context(), metrics.StageUpstreamRoundtrip, tokenType, time.Since(upstreamStart))
			username = resolveUsernameAfterRoundtrip(r, realToken, username, ur, pt)
			return
		}

		// A request whose permission depends on its body (the LFS batch
		// call) is read here, for scoped tokens only, and restored for the
		// forward. Open-scoped tokens and requests without a client token
		// never have their body read.
		var peeked []byte
		peek := permission == "" && canonical && bodyScope != nil && bodyScope.match(r.Method, r.URL.Path)
		if peek {
			bodyReadStart := time.Now()
			var err error
			peeked, err = readBodyPrefix(r, bodyScope.limit+1)
			metrics.ObserveDecision(r.Context(), metrics.StageRequestBodyRead, tokenType, time.Since(bodyReadStart))
			if err != nil {
				if logger != nil {
					logger.Warn("git scope enforcement: failed to read request body", "error", err)
				}
				metrics.ObserveDecision(r.Context(), metrics.StageTotal, tokenType, time.Since(decisionStart))
				writeError(rec, http.StatusBadRequest, "Failed to read request body")
				return
			}
			if int64(len(peeked)) > bodyScope.limit {
				metrics.PassthroughScopeDeniedTotal.WithLabelValues(vhost, "unmapped").Inc()
				metrics.ObserveDecision(r.Context(), metrics.StageTotal, tokenType, time.Since(decisionStart))
				writeError(rec, http.StatusRequestEntityTooLarge,
					fmt.Sprintf("Token is scoped; request body for %s %q on %s is too large to check (limit %d bytes)", r.Method, r.URL.Path, vhost, bodyScope.limit))
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(peeked))
		}

		// Enforce repository scope only when the token has repo restrictions.
		// A token with repos=null carries no repo restriction (applies to any repo).
		scopeEnforceStart := time.Now()
		if peek {
			permission, level = bodyScope.mapBody(peeked)
		}
		if permission == "" {
			// Deny by default: GHP cannot prove an unmapped path stays inside
			// the token's repository allowlist or permission set.
			metrics.PassthroughScopeDeniedTotal.WithLabelValues(vhost, "unmapped").Inc()
			metrics.ObserveDecision(r.Context(), metrics.StageScopeEnforcement, tokenType, time.Since(scopeEnforceStart))
			metrics.ObserveDecision(r.Context(), metrics.StageTotal, tokenType, time.Since(decisionStart))
			writeError(rec, http.StatusForbidden,
				fmt.Sprintf("Token is scoped; %s %q on %s is not mapped to a repository permission", r.Method, r.URL.Path, vhost))
			return
		}
		if len(si.Repos) > 0 && !si.repoAllowed(repo) {
			metrics.PassthroughScopeDeniedTotal.WithLabelValues(vhost, "repo").Inc()
			metrics.ObserveDecision(r.Context(), metrics.StageScopeEnforcement, tokenType, time.Since(scopeEnforceStart))
			metrics.ObserveDecision(r.Context(), metrics.StageTotal, tokenType, time.Since(decisionStart))
			writeError(rec, http.StatusForbidden,
				fmt.Sprintf("Token is not scoped to %s", repo))
			return
		}

		// Enforce permission scope only when the token has scope restrictions.
		// A token with scopes=null carries no permission restriction (any endpoint allowed).
		if len(si.Scopes) > 0 && !si.Scopes.HasPermission(permission, level) {
			metrics.PassthroughScopeDeniedTotal.WithLabelValues(vhost, "permission").Inc()
			metrics.ObserveDecision(r.Context(), metrics.StageScopeEnforcement, tokenType, time.Since(scopeEnforceStart))
			metrics.ObserveDecision(r.Context(), metrics.StageTotal, tokenType, time.Since(decisionStart))
			writeError(rec, http.StatusForbidden,
				fmt.Sprintf("Token does not have permission for %s:%s on %s", permission, level, repo))
			return
		}
		metrics.ObserveDecision(r.Context(), metrics.StageScopeEnforcement, tokenType, time.Since(scopeEnforceStart))

		// Scope checks passed (or dimension is unrestricted) — forward with resolved token.
		ghTokenStart := time.Now()
		realToken, err := resolver.ResolveToGitHubToken(r.Context(), clientTok)
		metrics.ObserveDecision(r.Context(), metrics.StageGitHubTokenResolution, tokenType, time.Since(ghTokenStart))
		if err != nil {
			if logger != nil {
				logger.Warn("git scope enforcement: GitHub token resolution failed", "error", err)
			}
			metrics.ObserveDecision(r.Context(), metrics.StageTotal, tokenType, time.Since(decisionStart))
			writeError(rec, http.StatusUnauthorized, "Token resolution failed")
			return
		}
		usernameStart := time.Now()
		if ur != nil {
			if u := ur.ResolveFromGitHubToken(r.Context(), realToken); u != "" {
				username = u
				SetUsername(r, username)
			}
		}
		metrics.ObserveDecision(r.Context(), metrics.StageUsernameResolution, tokenType, time.Since(usernameStart))
		r.Header.Set("Authorization", rewriteAuth(realToken))
		applyEnterprise(realToken)
		metrics.ObserveDecision(r.Context(), metrics.StageTotal, tokenType, time.Since(decisionStart))
		upstreamStart := time.Now()
		inner.ServeHTTP(rec, r)
		metrics.ObserveDecision(r.Context(), metrics.StageUpstreamRoundtrip, tokenType, time.Since(upstreamStart))
		username = resolveUsernameAfterRoundtrip(r, realToken, username, ur, pt)
	})
}

// readBodyPrefix reads at most n bytes of the request body and closes it.
// A request without a body reads as empty.
func readBodyPrefix(r *http.Request, n int64) ([]byte, error) {
	if r.Body == nil {
		return nil, nil
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, n))
	_ = r.Body.Close()
	return body, err
}

// statusRecorder wraps http.ResponseWriter to capture the status code.
type statusRecorder struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

func (r *statusRecorder) WriteHeader(code int) {
	if r.wroteHeader {
		return
	}
	r.status = code
	r.wroteHeader = true
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Write(b []byte) (int, error) {
	if !r.wroteHeader {
		r.WriteHeader(http.StatusOK)
	}
	return r.ResponseWriter.Write(b)
}

// Flush implements http.Flusher by delegating to the underlying writer.
func (r *statusRecorder) Flush() {
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Unwrap returns the underlying ResponseWriter so callers can access
// optional interfaces (e.g. http.Hijacker) via httputil helpers.
func (r *statusRecorder) Unwrap() http.ResponseWriter {
	return r.ResponseWriter
}

// NewCopilotPassthroughHandler creates a transparent reverse proxy for
// *.githubcopilot.com traffic. The original Host header is preserved so the
// correct subdomain reaches the real Copilot service. No token interception
// or scope enforcement is performed; credentials in the Authorization header
// are forwarded verbatim. Caddy-compatible access logging and Prometheus
// metrics are applied consistently by the server layer (accessLogHandler),
// so this handler only concerns itself with proxying.
// The upstream parameter sets the network destination (scheme + host:port).
// The transport parameter allows callers to supply a custom RoundTripper;
// pass nil to use http.DefaultTransport.
func NewCopilotPassthroughHandler(upstream string, enterpriseSlug string, logger *slog.Logger, transport http.RoundTripper) http.Handler {
	target, _ := url.Parse(upstream)

	proxy := &httputil.ReverseProxy{
		Director: func(req *http.Request) {
			originalHost := req.Host
			req.URL.Scheme = target.Scheme
			req.URL.Host = target.Host
			req.Host = originalHost

			if enterpriseSlug != "" {
				req.Header.Set("sec-GitHub-allowed-enterprise", enterpriseSlug)
			}
		},
	}

	if transport != nil {
		proxy.Transport = transport
	}

	return proxy
}

// extractClientToken checks for a client token (ghx_/gha_) in the Authorization header.
// Supports "Bearer ghx_xxx", "token ghx_xxx", and Basic auth with
// username "x-access-token" and a client token password (as used by git credential helpers).
//
// Returns the plaintext client token (or "" if none found), the raw credential
// extracted from the header (for border-policy evaluation; "" if unparseable),
// and a rewrite function that builds a new Authorization header value preserving
// the original scheme.
func extractClientToken(r *http.Request) (string, string, func(realToken string) string) {
	auth := r.Header.Get("Authorization")
	if auth == "" {
		return "", "", nil
	}
	parts := strings.SplitN(auth, " ", 2)
	if len(parts) != 2 {
		return "", "", nil
	}
	scheme := strings.ToLower(parts[0])
	originalScheme := parts[0] // preserve original casing
	credential := parts[1]
	if scheme == "token" || scheme == "bearer" {
		if _, ok := token.TokenTypeFromPrefix(credential); ok {
			return credential, credential, func(realToken string) string {
				return originalScheme + " " + realToken
			}
		}
		// Not a managed client token — return raw credential for block-policy check.
		return "", credential, nil
	}
	if scheme == "basic" {
		decoded, err := base64.StdEncoding.DecodeString(credential)
		if err != nil {
			return "", "", nil
		}
		user, pass, ok := strings.Cut(string(decoded), ":")
		if ok && strings.EqualFold(user, "x-access-token") {
			if _, ok := token.TokenTypeFromPrefix(pass); ok {
				return pass, pass, func(realToken string) string {
					return originalScheme + " " + base64.StdEncoding.EncodeToString([]byte(user+":"+realToken))
				}
			}
		}
		// Basic auth (x-access-token or otherwise) — return the password for
		// block-policy evaluation. A non-client-token password may still carry
		// a GitHub token type that should be subject to the border policy.
		if ok {
			return "", pass, nil
		}
	}
	return "", "", nil
}

// tokenScopeInfo holds the parsed repository and permission scopes for a proxy
// token, and its push_refs. A nil/empty slice or map means no restriction for
// that dimension.
type tokenScopeInfo struct {
	Repos    []string
	Scopes   database.Scopes
	PushRefs []string
}

// isOpenScoped returns true when no repository, permission or push_refs
// restriction is set, meaning the token carries the full permissions of the
// underlying credential without any filtering. A token with push_refs is
// scoped, so deny-by-default applies to it.
func (si tokenScopeInfo) isOpenScoped() bool {
	return len(si.Repos) == 0 && len(si.Scopes) == 0 && len(si.PushRefs) == 0
}

// repoAllowed returns true if repo is in the token's repository allowlist.
// Must only be called when len(si.Repos) > 0. The compare folds ASCII
// case only, so a non-ASCII spelling cannot match an ASCII entry (#317).
func (si tokenScopeInfo) repoAllowed(repo string) bool {
	for _, r := range si.Repos {
		if asciiutil.EqualFold(r, repo) {
			return true
		}
	}
	return false
}

// parseScopeInfo parses the Repositories and Scopes JSON fields of a proxy
// token. JSON null decodes to a nil slice/map and JSON empty arrays/maps
// decode to zero-length values; both are treated as "no restriction" by
// callers that check len(...) == 0. Returns an error for invalid JSON so
// callers fail safely rather than silently treating corrupt data as open-scoped.
func parseScopeInfo(pt *database.ProxyToken) (tokenScopeInfo, error) {
	var repos []string
	if err := json.Unmarshal(pt.Repositories, &repos); err != nil {
		return tokenScopeInfo{}, fmt.Errorf("parsing token repositories: %w", err)
	}
	var scopes database.Scopes
	if err := json.Unmarshal(pt.Scopes, &scopes); err != nil {
		return tokenScopeInfo{}, fmt.Errorf("parsing token scopes: %w", err)
	}
	storedScopeWarner.warn(scopeWarnLogger(), pt.ID, scopes)
	return tokenScopeInfo{Repos: repos, Scopes: scopes, PushRefs: pt.PushRefs}, nil
}

// scopeNameWarner logs a warning the first time a stored token is seen with
// a permission name outside the canonical list (#293). Such tokens predate
// creation-time validation; they still resolve unchanged (no migration), but
// the unknown entry never satisfies an enforcement check. Each name is
// logged once per process to keep the log quiet on hot paths.
type scopeNameWarner struct {
	seen sync.Map // permission name -> struct{}
}

var storedScopeWarner = &scopeNameWarner{}

// scopeWarnLogger returns the logger for stored-scope warnings; tests swap it.
var scopeWarnLogger = slog.Default

func (w *scopeNameWarner) warn(logger *slog.Logger, tokenID string, scopes database.Scopes) {
	for name := range scopes {
		if permissions.IsKnown(name) {
			continue
		}
		if _, loaded := w.seen.LoadOrStore(name, struct{}{}); loaded {
			continue
		}
		logger.Warn("stored token scope has unknown permission name; it will never satisfy an enforcement check",
			"permission", name, "token_id", tokenID)
	}
}

// isCanonicalWebPath reports whether the request path is in canonical form:
// no dot segments, no empty segments, and no percent-encoded dots or
// slashes. Non-canonical paths are treated as unmapped for scoped tokens.
func isCanonicalWebPath(r *http.Request) bool {
	p := r.URL.Path
	if pathpkg.Clean(p) != p || strings.Contains(p, "//") {
		return false
	}
	for _, raw := range []string{r.URL.RawPath, r.RequestURI} {
		l := strings.ToLower(raw)
		if strings.Contains(l, "%2e") || strings.Contains(l, "%2f") {
			return false
		}
	}
	return true
}
