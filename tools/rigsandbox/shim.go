package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// handlePrefix marks the stable token the shim gives the rig. The rig's
// redaction recognises it (gh[oupsrx]_). The shim swaps it for the current
// native GitHub token before a request reaches ghp, so a re-mint does not
// change what the rig holds, as with ghp's own ghx_ tokens.
const handlePrefix = "ghx_rigsandbox_"

// maxReplay is the largest request body kept for a retry after a 401.
const maxReplay = 32 << 20

const (
	modeInstallation = "installation"
	modeUser         = "user"
)

// hostsPassed are the virtual hosts forwarded to ghp with their own Host.
var hostsPassed = map[string]bool{"api.github.com": true, "github.com": true, "codeload.github.com": true, "lfs.github.com": true}

// errRevoked is returned by native for a handle revoked after a request
// passed lookup; the request is answered 401, as for any revoked handle.
var errRevoked = errors.New("token revoked")

// handle is one token the rig created through the shim's /api/tokens.
type handle struct {
	ID             string
	Value          string
	Type           string
	Repositories   []string
	Scopes         string
	SessionID      string
	AppRecordID    string
	InstallationID int64
	CreatedAt      time.Time
	ExpiresAt      *time.Time
	RevokedAt      *time.Time

	names  []string          // bare repository names for GitHub
	owner  string            // the repositories' owner ("" for none)
	perms  map[string]string // GitHub permissions
	mintMu sync.Mutex        // serialises mints of this handle
	native minted            // guarded by mintMu
}

// dropped is a native token the shim no longer hands out, kept for the
// lifetime probe.
type dropped struct {
	HandleID  string
	Reason    string
	DroppedAt time.Time
	revoked   bool
	token     string
}

// shim answers the rig's management calls and forwards everything else to
// an unmodified ghp, with native GitHub tokens in place of its handles.
type shim struct {
	gh             *gitHub
	mode           string
	installationID int64
	account        string // the installation's (or the target's) account
	login          string // the login GET /user answers in installation mode
	session        string
	appRecordID    string
	appName        string
	ghp            *url.URL // http://127.0.0.1:port
	transport      http.RoundTripper
	log            *slog.Logger
	now            func() time.Time
	remintMargin   time.Duration
	userFile       string // user mode: where the parent token is kept
	callback       string // user mode: the loopback redirect URI
	oauthState     string

	mu      sync.Mutex
	tokens  map[string]*handle // by id
	byValue map[string]*handle
	order   []string
	drops   []*dropped
	parent  *userTokens
}

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func newUUID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeMsg(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"message": msg})
}

func (s *shim) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.ToLower(host)
	if hostsPassed[host] {
		s.forward(w, r, host, r.URL.Path, true)
		return
	}
	p := r.URL.Path
	switch {
	case p == "/_rigsandbox/health":
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "mode": s.mode, "authorised": s.authorised()})
	case strings.HasPrefix(p, "/_rigsandbox/"):
		if s.requireSession(w, r) {
			s.admin(w, r)
		}
	case p == "/api/tokens" || strings.HasPrefix(p, "/api/tokens/"):
		if s.requireSession(w, r) {
			s.tokenAPI(w, r)
		}
	case p == "/api/apps" || strings.HasPrefix(p, "/api/apps/"):
		if s.requireSession(w, r) {
			s.appsAPI(w, r)
		}
	case p == "/api/v3/user" && r.Method == http.MethodGet && s.mode == modeInstallation && s.synthUser(w, r):
	case p == "/api/v3" || strings.HasPrefix(p, "/api/v3/"):
		rest := strings.TrimPrefix(p, "/api/v3")
		if rest == "" {
			rest = "/"
		}
		s.forward(w, r, "api.github.com", rest, true)
	case p == "/api/graphql":
		s.forward(w, r, "api.github.com", "/graphql", true)
	case strings.HasPrefix(p, "/api/"):
		writeMsg(w, http.StatusNotImplemented, "not served by the rig sandbox")
	default:
		// ghp's management pages (/, /login): no credential of the
		// sandbox's reaches ghp.
		r.Header.Del("Authorization")
		r.Header.Del("Cookie")
		s.forward(w, r, r.Host, p, false)
	}
}

func (s *shim) requireSession(w http.ResponseWriter, r *http.Request) bool {
	tok, _ := parseAuth(r.Header.Get("Authorization"))
	if tok == "" || subtle.ConstantTimeCompare([]byte(tok), []byte(s.session)) != 1 {
		writeMsg(w, http.StatusUnauthorized, "session token required")
		return false
	}
	return true
}

// parseAuth returns the credential in an Authorization header and a
// function that rebuilds the header around another credential.
func parseAuth(h string) (string, func(string) string) {
	scheme, cred, ok := strings.Cut(strings.TrimSpace(h), " ")
	if !ok {
		return "", nil
	}
	cred = strings.TrimSpace(cred)
	switch strings.ToLower(scheme) {
	case "bearer", "token":
		return cred, func(n string) string { return scheme + " " + n }
	case "basic":
		raw, err := base64.StdEncoding.DecodeString(cred)
		if err != nil {
			return "", nil
		}
		user, pass, _ := strings.Cut(string(raw), ":")
		if strings.HasPrefix(user, handlePrefix) {
			return user, func(n string) string {
				return "Basic " + base64.StdEncoding.EncodeToString([]byte(n+":"+pass))
			}
		}
		return pass, func(n string) string {
			return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+n))
		}
	}
	return "", nil
}

// lookup returns the live handle with this value, or nil.
func (s *shim) lookup(value string) *handle {
	s.mu.Lock()
	defer s.mu.Unlock()
	h := s.byValue[value]
	if h == nil || h.RevokedAt != nil || (h.ExpiresAt != nil && !s.now().Before(*h.ExpiresAt)) {
		return nil
	}
	return h
}

func (s *shim) authorised() bool {
	if s.mode != modeUser {
		return true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.parent != nil
}

// synthUser answers GET /api/v3/user for an installation token, which
// GitHub refuses ("Resource not accessible by integration"); the rig needs
// a login for its templates. It reports false for anything else.
func (s *shim) synthUser(w http.ResponseWriter, r *http.Request) bool {
	tok, _ := parseAuth(r.Header.Get("Authorization"))
	if !strings.HasPrefix(tok, handlePrefix) || s.lookup(tok) == nil {
		return false
	}
	w.Header().Set("X-Rig-Sandbox-Synthesized", "true")
	s.log.Info("synthesized_user", "login", s.login)
	writeJSON(w, http.StatusOK, map[string]any{"login": s.login, "type": "User"})
	return true
}

var hopHeaders = []string{"Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Proxy-Connection", "Te", "Trailer", "Transfer-Encoding", "Upgrade"}

// forward sends r to ghp under vhost and path. With swap, a handle in the
// Authorization header is replaced by its native token (re-minted when it
// is near expiry, and once more after a 401). It fails closed: an unknown,
// revoked or expired handle is 401 and a failed mint is 502, and a handle
// never reaches ghp.
func (s *shim) forward(w http.ResponseWriter, r *http.Request, vhost, path string, swap bool) {
	var h *handle
	var rebuild func(string) string
	if swap {
		var tok string
		tok, rebuild = parseAuth(r.Header.Get("Authorization"))
		if strings.HasPrefix(tok, handlePrefix) {
			if h = s.lookup(tok); h == nil {
				writeMsg(w, http.StatusUnauthorized, "Bad credentials")
				return
			}
		}
	}
	var body []byte
	replay := r.Body == nil || r.Body == http.NoBody || (r.ContentLength >= 0 && r.ContentLength <= maxReplay)
	if replay && r.Body != nil && r.Body != http.NoBody {
		b, err := io.ReadAll(io.LimitReader(r.Body, maxReplay+1))
		if err != nil {
			writeMsg(w, http.StatusBadRequest, "read request body")
			return
		}
		body = b
	}
	for attempt := 0; ; attempt++ {
		out := r.Clone(r.Context())
		out.RequestURI = ""
		u := *s.ghp
		u.Path = path
		u.RawPath = ""
		u.RawQuery = r.URL.RawQuery
		out.URL = &u
		out.Host = vhost
		for _, k := range hopHeaders {
			out.Header.Del(k)
		}
		if replay {
			out.Body = io.NopCloser(bytes.NewReader(body))
			out.ContentLength = int64(len(body))
			if body == nil {
				out.Body = nil
			}
		}
		if h != nil {
			reason := "expiring"
			if attempt > 0 {
				reason = "401"
			}
			nat, err := s.native(r.Context(), h, attempt > 0, reason)
			if errors.Is(err, errRevoked) {
				writeMsg(w, http.StatusUnauthorized, "Bad credentials")
				return
			}
			if err != nil {
				writeMsg(w, http.StatusBadGateway, "rig sandbox: mint failed: "+err.Error())
				return
			}
			out.Header.Set("Authorization", rebuild(nat.token))
		}
		resp, err := s.transport.RoundTrip(out)
		if err != nil {
			writeMsg(w, http.StatusBadGateway, "rig sandbox: ghp unreachable")
			return
		}
		if resp.StatusCode == http.StatusUnauthorized && h != nil && replay && attempt == 0 {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
			_ = resp.Body.Close()
			s.log.Info("retry_after_401", "handle_id", h.ID)
			continue
		}
		defer func() { _ = resp.Body.Close() }()
		for _, k := range hopHeaders {
			resp.Header.Del(k)
		}
		for k, vs := range resp.Header {
			for _, v := range vs {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(resp.StatusCode)
		copyFlush(w, resp.Body)
		return
	}
}

func copyFlush(w http.ResponseWriter, r io.Reader) {
	f, _ := w.(http.Flusher)
	buf := make([]byte, 32<<10)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return
			}
			if f != nil {
				f.Flush()
			}
		}
		if err != nil {
			return
		}
	}
}

// native returns h's current native token, minting a new one when there is
// none, when it expires within the margin, or when force is set.
func (s *shim) native(ctx context.Context, h *handle, force bool, reason string) (minted, error) {
	h.mintMu.Lock()
	defer h.mintMu.Unlock()
	// revokeToken sets RevokedAt before it takes mintMu to clear the native
	// token, so checking here, under mintMu, means a request that passed
	// lookup just before a revoke neither mints a token for the revoked
	// handle nor uses the one the revoke is about to drop.
	s.mu.Lock()
	revoked := h.RevokedAt != nil
	s.mu.Unlock()
	if revoked {
		return minted{}, errRevoked
	}
	cur := h.native
	if !force && cur.token != "" && (cur.expiresAt.IsZero() || s.now().Add(s.remintMargin).Before(cur.expiresAt)) {
		return cur, nil
	}
	m, err := s.mint(ctx, h, reason)
	if err != nil {
		return minted{}, err
	}
	if cur.token != "" {
		s.drop(h.ID, cur.token, "remint-"+reason)
	}
	h.native = m
	return m, nil
}

func (s *shim) drop(id, tok, reason string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.drops = append(s.drops, &dropped{HandleID: id, Reason: reason, DroppedAt: s.now(), token: tok})
}

// mint asks GitHub for a native token for h and logs its latency and
// expiry, never its value.
func (s *shim) mint(ctx context.Context, h *handle, reason string) (minted, error) {
	start := s.now()
	var m minted
	var err error
	switch s.mode {
	case modeInstallation:
		m, err = s.gh.mintInstallation(ctx, s.installationID, h.names, h.perms)
	case modeUser:
		s.mu.Lock()
		p := s.parent
		s.mu.Unlock()
		if p == nil {
			err = &apiError{Status: http.StatusServiceUnavailable, Message: "the user authorisation is not complete; open the URL rig-sandbox up printed"}
			break
		}
		target := h.owner
		if target == "" {
			target = s.account
		}
		m, err = s.gh.mintScoped(ctx, p.parent(), target, h.names, h.perms)
	default:
		err = fmt.Errorf("unknown mode %q", s.mode)
	}
	attrs := []any{"handle_id", h.ID, "mode", s.mode, "reason", reason, "latency_ms", time.Since(start).Milliseconds()}
	if err != nil {
		status := 0
		var ae *apiError
		if errors.As(err, &ae) {
			status = ae.Status
		}
		s.log.Warn("mint_failed", append(attrs, "status", status, "error", err.Error())...)
		return minted{}, err
	}
	s.log.Info("mint", append(attrs, "expires_at", m.expiresAt.UTC().Format(time.RFC3339))...)
	return m, nil
}

// parseScopes turns ghp's "contents:read,issues:write" into GitHub permissions.
func parseScopes(sc string) (map[string]string, error) {
	perms := map[string]string{}
	for _, part := range strings.Split(sc, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		name, level, ok := strings.Cut(part, ":")
		if !ok || name == "" {
			return nil, fmt.Errorf("scope %q is not name:level", part)
		}
		switch level {
		case "read", "write", "admin":
		default:
			return nil, fmt.Errorf("scope %q: level must be read, write or admin", part)
		}
		perms[name] = level
	}
	return perms, nil
}

// parseDuration accepts Go durations and whole days ("7d"), as ghp does.
func parseDuration(d string) (time.Duration, error) {
	if strings.HasSuffix(d, "d") {
		n, err := strconv.Atoi(strings.TrimSuffix(d, "d"))
		if err != nil || n <= 0 {
			return 0, fmt.Errorf("invalid duration %q", d)
		}
		return time.Duration(n) * 24 * time.Hour, nil
	}
	v, err := time.ParseDuration(d)
	if err != nil || v <= 0 {
		return 0, fmt.Errorf("invalid duration %q", d)
	}
	return v, nil
}

type createReq struct {
	Type           string   `json:"type"`
	AppRecordID    string   `json:"app_record_id"`
	Repository     string   `json:"repository"`
	Repositories   []string `json:"repositories"`
	InstallationID int64    `json:"installation_id"`
	Scopes         string   `json:"scopes"`
	Duration       string   `json:"duration"`
	SessionID      string   `json:"session_id"`
}

func (s *shim) tokenAPI(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(strings.TrimPrefix(r.URL.Path, "/api/tokens"), "/")
	switch {
	case id == "" && r.Method == http.MethodPost:
		s.createToken(w, r)
	case id == "" && r.Method == http.MethodGet:
		s.mu.Lock()
		list := make([]map[string]any, 0, len(s.order))
		for _, k := range s.order {
			list = append(list, s.tokenJSON(s.tokens[k]))
		}
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, list)
	case id != "" && r.Method == http.MethodGet:
		s.mu.Lock()
		h := s.tokens[id]
		var j map[string]any
		if h != nil {
			j = s.tokenJSON(h)
		}
		s.mu.Unlock()
		if h == nil {
			writeMsg(w, http.StatusNotFound, "token not found")
			return
		}
		writeJSON(w, http.StatusOK, j)
	case id != "" && r.Method == http.MethodDelete:
		s.revokeToken(w, r, id)
	default:
		writeMsg(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func timeJSON(t *time.Time) any {
	if t == nil {
		return nil
	}
	return t.UTC().Format(time.RFC3339)
}

// tokenJSON is the token as ghp's API shows it, without its value. The
// caller holds s.mu.
func (s *shim) tokenJSON(h *handle) map[string]any {
	j := map[string]any{
		"id": h.ID, "type": h.Type, "repositories": h.Repositories, "scopes": h.Scopes,
		"session_id": h.SessionID, "created_at": h.CreatedAt.UTC().Format(time.RFC3339),
		"expires_at": timeJSON(h.ExpiresAt), "revoked_at": timeJSON(h.RevokedAt),
	}
	if h.Type == "agent" {
		j["app_record_id"] = h.AppRecordID
		j["installation_id"] = h.InstallationID
	}
	return j
}

func (s *shim) createToken(w http.ResponseWriter, r *http.Request) {
	var req createReq
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeMsg(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if req.Type == "" {
		req.Type = "proxy"
	}
	if req.Type != "proxy" && req.Type != "agent" {
		writeMsg(w, http.StatusBadRequest, "type must be proxy or agent")
		return
	}
	if req.Type == "agent" {
		if req.AppRecordID != s.appRecordID {
			writeMsg(w, http.StatusNotFound, "app not found")
			return
		}
		if req.InstallationID != 0 && req.InstallationID != s.installationID {
			writeMsg(w, http.StatusBadRequest, "installation is not the sandbox's")
			return
		}
	}
	repos := req.Repositories
	if req.Repository != "" {
		repos = append([]string{req.Repository}, repos...)
	}
	h := &handle{ID: newUUID(), Value: handlePrefix + randHex(20), Type: req.Type, Repositories: repos,
		Scopes: req.Scopes, SessionID: req.SessionID, AppRecordID: req.AppRecordID,
		InstallationID: s.installationID, CreatedAt: s.now()}
	if h.Repositories == nil {
		h.Repositories = []string{}
	}
	for _, full := range repos {
		owner, name, ok := strings.Cut(strings.TrimSpace(full), "/")
		if !ok || owner == "" || name == "" || strings.Contains(name, "/") {
			writeMsg(w, http.StatusBadRequest, fmt.Sprintf("repository %q must be owner/name", full))
			return
		}
		if h.owner != "" && !strings.EqualFold(h.owner, owner) {
			// One installation, or one scoped-token target.
			writeMsg(w, http.StatusBadRequest, "all repositories must have one owner in the rig sandbox")
			return
		}
		h.owner = owner
		h.names = append(h.names, name)
	}
	if s.mode == modeInstallation && h.owner != "" && !strings.EqualFold(h.owner, s.account) {
		writeMsg(w, http.StatusBadRequest, fmt.Sprintf("repository owner %q is not the installation account", h.owner))
		return
	}
	perms, err := parseScopes(req.Scopes)
	if err != nil {
		writeMsg(w, http.StatusBadRequest, err.Error())
		return
	}
	h.perms = perms
	dur := 24 * time.Hour
	if req.Duration != "" {
		if req.Duration == "never" {
			writeMsg(w, http.StatusBadRequest, "tokens without expiry are not allowed")
			return
		}
		if dur, err = parseDuration(req.Duration); err != nil {
			writeMsg(w, http.StatusBadRequest, err.Error())
			return
		}
		if dur > 7*24*time.Hour {
			writeMsg(w, http.StatusBadRequest, "duration exceeds the maximum of 168h")
			return
		}
	}
	exp := h.CreatedAt.Add(dur)
	h.ExpiresAt = &exp
	// Mint now, so that a GitHub refusal fails the create (fail closed).
	if _, err := s.native(r.Context(), h, true, "create"); err != nil {
		var ae *apiError
		if errors.As(err, &ae) {
			writeMsg(w, ae.Status, "GitHub refused the mint: "+ae.Message)
			return
		}
		writeMsg(w, http.StatusBadGateway, "mint failed: "+err.Error())
		return
	}
	s.mu.Lock()
	s.tokens[h.ID] = h
	s.byValue[h.Value] = h
	s.order = append(s.order, h.ID)
	j := s.tokenJSON(h)
	s.mu.Unlock()
	j["token"] = h.Value
	s.log.Info("token_created", "handle_id", h.ID, "type", h.Type, "repositories", h.Repositories, "scopes", h.Scopes, "session", h.SessionID)
	writeJSON(w, http.StatusCreated, j)
}

func (s *shim) revokeToken(w http.ResponseWriter, r *http.Request, id string) {
	s.mu.Lock()
	h := s.tokens[id]
	if h == nil {
		s.mu.Unlock()
		writeMsg(w, http.StatusNotFound, "token not found")
		return
	}
	if h.RevokedAt != nil {
		s.mu.Unlock()
		writeMsg(w, http.StatusBadRequest, "token already revoked")
		return
	}
	now := s.now()
	h.RevokedAt = &now
	s.mu.Unlock()
	h.mintMu.Lock()
	nat := h.native
	h.native = minted{}
	h.mintMu.Unlock()
	if nat.token != "" {
		d := &dropped{HandleID: h.ID, Reason: "revoked", DroppedAt: now, token: nat.token}
		d.revoked = s.revokeNative(r.Context(), h.ID, nat.token)
		s.mu.Lock()
		s.drops = append(s.drops, d)
		s.mu.Unlock()
	}
	writeMsg(w, http.StatusOK, "token revoked")
}

// revokeNative revokes a native token at GitHub and reports success.
func (s *shim) revokeNative(ctx context.Context, id, tok string) bool {
	var err error
	if s.mode == modeInstallation {
		err = s.gh.revokeInstallationToken(ctx, tok)
	} else {
		err = s.gh.revokeUserToken(ctx, tok)
	}
	if err != nil {
		s.log.Warn("native_revoke_failed", "handle_id", id, "error", err.Error())
		return false
	}
	s.log.Info("native_revoked", "handle_id", id)
	return true
}

func (s *shim) appsAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeMsg(w, http.StatusMethodNotAllowed, "the rig sandbox's apps are read-only")
		return
	}
	rec := map[string]any{"id": s.appRecordID, "name": s.appName, "app_id": s.gh.appID, "client_id": s.gh.clientID,
		"base_url": s.gh.api, "is_default": false}
	rest := strings.TrimPrefix(r.URL.Path, "/api/apps")
	switch rest {
	case "", "/":
		writeJSON(w, http.StatusOK, []any{rec})
	case "/" + s.appRecordID:
		writeJSON(w, http.StatusOK, rec)
	case "/" + s.appRecordID + "/installations":
		// Field order as ghp writes it: the rig matches the JSON text.
		type account struct {
			Login string `json:"login"`
		}
		type installation struct {
			ID      int64   `json:"id"`
			Account account `json:"account"`
		}
		writeJSON(w, http.StatusOK, []installation{{ID: s.installationID, Account: account{Login: s.account}}})
	default:
		writeMsg(w, http.StatusNotFound, "app not found")
	}
}

// probeResult is one line of the lifetime probe. It holds no token.
type probeResult struct {
	HandleID string `json:"handle_id"`
	State    string `json:"state"` // live, dropped or parent
	Reason   string `json:"reason,omitempty"`
	Status   int    `json:"status"`
}

func (s *shim) admin(w http.ResponseWriter, r *http.Request) {
	switch strings.TrimPrefix(r.URL.Path, "/_rigsandbox/") {
	case "probe":
		if r.Method != http.MethodPost {
			writeMsg(w, http.StatusMethodNotAllowed, "POST")
			return
		}
		writeJSON(w, http.StatusOK, s.probe(r.Context(), r.URL.Query().Get("label")))
	case "refresh-parent":
		if r.Method != http.MethodPost {
			writeMsg(w, http.StatusMethodNotAllowed, "POST")
			return
		}
		if err := s.refreshParent(r.Context()); err != nil {
			writeMsg(w, http.StatusBadGateway, err.Error())
			return
		}
		writeMsg(w, http.StatusOK, "parent user token refreshed")
	case "status":
		s.mu.Lock()
		live := 0
		for _, h := range s.tokens {
			if h.RevokedAt == nil {
				live++
			}
		}
		st := map[string]any{"mode": s.mode, "tokens": len(s.tokens), "live": live, "dropped": len(s.drops), "authorised": s.parent != nil || s.mode != modeUser}
		s.mu.Unlock()
		if s.mode == modeUser && !s.authorised() {
			s.mu.Lock()
			st["authorize_url"] = s.gh.authorizeURL(s.callback, s.oauthState)
			s.mu.Unlock()
		}
		writeJSON(w, http.StatusOK, st)
	default:
		writeMsg(w, http.StatusNotFound, "unknown sandbox command")
	}
}

// probe replays GET /user with every native token the shim has held: the
// live ones, the dropped ones and (user mode) old parents. It logs only the
// status: 401 means GitHub no longer accepts the token.
func (s *shim) probe(ctx context.Context, label string) []probeResult {
	type item struct {
		res probeResult
		tok string
	}
	var items []item
	s.mu.Lock()
	ids := append([]string(nil), s.order...)
	hs := make([]*handle, 0, len(ids))
	for _, id := range ids {
		hs = append(hs, s.tokens[id])
	}
	for _, d := range s.drops {
		items = append(items, item{probeResult{HandleID: d.HandleID, State: "dropped", Reason: d.Reason}, d.token})
	}
	if s.parent != nil {
		items = append(items, item{probeResult{HandleID: "parent", State: "parent"}, s.parent.AccessToken})
	}
	s.mu.Unlock()
	for _, h := range hs {
		h.mintMu.Lock()
		tok := h.native.token
		h.mintMu.Unlock()
		if tok != "" {
			items = append(items, item{probeResult{HandleID: h.ID, State: "live"}, tok})
		}
	}
	out := make([]probeResult, 0, len(items))
	for _, it := range items {
		it.res.Status = s.gh.userStatus(ctx, it.tok)
		s.log.Info("lifetime_probe", "label", label, "handle_id", it.res.HandleID, "state", it.res.State, "reason", it.res.Reason, "status", it.res.Status)
		out = append(out, it.res)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].State < out[j].State })
	return out
}

func (s *shim) saveParent(ut userTokens) error {
	b, err := json.Marshal(ut)
	if err != nil {
		return err
	}
	return os.WriteFile(s.userFile, b, 0o600)
}

func (s *shim) loadParent() {
	b, err := os.ReadFile(s.userFile)
	if err != nil {
		return
	}
	var ut userTokens
	if json.Unmarshal(b, &ut) == nil && ut.AccessToken != "" {
		s.parent = &ut
	}
}

// refreshParent refreshes the parent user token and keeps the old one for
// the probe. Narrowed tokens are left as they are, so that the probe shows
// whether they outlive the refresh.
func (s *shim) refreshParent(ctx context.Context) error {
	if s.mode != modeUser {
		return errors.New("refresh-parent is for user mode")
	}
	s.mu.Lock()
	p := s.parent
	s.mu.Unlock()
	if p == nil || p.RefreshToken == "" {
		return errors.New("no parent user token with a refresh token")
	}
	ut, err := s.gh.oauthToken(ctx, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {p.RefreshToken}})
	if err != nil {
		s.log.Warn("parent_refresh_failed", "error", err.Error())
		return err
	}
	if err := s.saveParent(ut); err != nil {
		return err
	}
	s.mu.Lock()
	s.drops = append(s.drops, &dropped{HandleID: "parent", Reason: "parent-refreshed", DroppedAt: s.now(), token: p.AccessToken})
	s.parent = &ut
	s.mu.Unlock()
	s.log.Info("parent_refreshed", "expires_at", ut.parent().expiresAt.UTC().Format(time.RFC3339))
	return nil
}

// callbackHandler completes the one-time browser authorisation (user mode).
func (s *shim) callbackHandler(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/callback" {
		http.NotFound(w, r)
		return
	}
	q := r.URL.Query()
	if subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(s.oauthState)) != 1 || q.Get("code") == "" {
		http.Error(w, "state mismatch or no code", http.StatusBadRequest)
		return
	}
	ut, err := s.gh.oauthToken(r.Context(), url.Values{"code": {q.Get("code")}, "redirect_uri": {s.callback}})
	if err != nil {
		s.log.Warn("authorisation_failed", "error", err.Error())
		http.Error(w, "code exchange failed; see the shim log", http.StatusBadGateway)
		return
	}
	login, err := s.gh.userLogin(r.Context(), ut.AccessToken)
	if err != nil {
		s.log.Warn("authorisation_login_failed", "error", err.Error())
	}
	if err := s.saveParent(ut); err != nil {
		http.Error(w, "could not keep the token", http.StatusInternalServerError)
		return
	}
	s.mu.Lock()
	s.parent = &ut
	if login != "" {
		s.login = login
	}
	s.oauthState = randHex(16) // one use
	s.mu.Unlock()
	s.log.Info("authorised", "login", login, "expires_at", ut.parent().expiresAt.UTC().Format(time.RFC3339))
	_, _ = io.WriteString(w, "The rig sandbox is authorised. You can close this window.\n")
}

// revokeAll revokes every native token still accepted by GitHub, as the
// shim stops: live tokens, dropped ones not yet revoked, and the parent.
func (s *shim) revokeAll(ctx context.Context) {
	s.mu.Lock()
	hs := make([]*handle, 0, len(s.tokens))
	for _, h := range s.tokens {
		hs = append(hs, h)
	}
	drops := append([]*dropped(nil), s.drops...)
	parent := s.parent
	s.mu.Unlock()
	for _, h := range hs {
		h.mintMu.Lock()
		tok := h.native.token
		h.native = minted{}
		h.mintMu.Unlock()
		if tok != "" {
			s.revokeNative(ctx, h.ID, tok)
		}
	}
	for _, d := range drops {
		if !d.revoked && d.HandleID != "parent" {
			d.revoked = s.revokeNative(ctx, d.HandleID, d.token)
		}
	}
	if parent != nil {
		if err := s.gh.revokeUserToken(ctx, parent.AccessToken); err != nil {
			s.log.Warn("parent_revoke_failed", "error", err.Error())
		} else {
			s.log.Info("parent_revoked")
		}
		_ = os.Remove(s.userFile)
	}
}
