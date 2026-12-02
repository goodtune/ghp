package proxy

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/goodtune/ghp/internal/config"
	"github.com/goodtune/ghp/internal/crypto"
	"github.com/goodtune/ghp/internal/database"
	"github.com/goodtune/ghp/internal/metrics"
	"github.com/goodtune/ghp/internal/token"
	"github.com/prometheus/client_golang/prometheus"
	io_prometheus_client "github.com/prometheus/client_model/go"
)

func TestGitHubWebScope(t *testing.T) {
	tests := []struct {
		name, method, path, query string
		wantRepo, wantPerm        string
		wantLevel                 string
	}{
		{"upload-pack refs", "GET", "/o/r.git/info/refs", "service=git-upload-pack", "o/r", "contents", "read"},
		{"receive-pack", "POST", "/o/r.git/git-receive-pack", "", "o/r", "contents", "write"},
		{"refs without service", "GET", "/o/r.git/info/refs", "", "o/r", "", ""},
		{"other .git suffix", "GET", "/o/r.git/HEAD", "", "o/r", "", ""},
		{"archive tar", "GET", "/o/r/archive/HEAD.tar.gz", "", "o/r", "contents", "read"},
		{"archive head", "HEAD", "/o/r/archive/refs/tags/v1.zip", "", "o/r", "contents", "read"},
		{"archive post", "POST", "/o/r/archive/HEAD.tar.gz", "", "o/r", "", ""},
		{"release download", "GET", "/o/r/releases/download/v1/a.tgz", "", "o/r", "contents", "read"},
		{"repo page", "GET", "/o/r", "", "o/r", "", ""},
		{"root", "GET", "/", "", "", "", ""},
		{"login", "GET", "/login", "", "", "", ""},
		// Git LFS (goodtune/ghp#389). The batch call is decided by its body,
		// so the path alone leaves it unmapped.
		{"lfs batch path only", "POST", "/o/r.git/info/lfs/objects/batch", "", "o/r", "", ""},
		{"lfs locks list", "GET", "/o/r.git/info/lfs/locks", "path=a.bin", "o/r", "contents", "read"},
		{"lfs locks create", "POST", "/o/r.git/info/lfs/locks", "", "o/r", "contents", "write"},
		{"lfs locks verify", "POST", "/o/r.git/info/lfs/locks/verify", "", "o/r", "contents", "write"},
		{"lfs unlock", "POST", "/o/r.git/info/lfs/locks/123/unlock", "", "o/r", "contents", "write"},
		{"lfs locks verify get", "GET", "/o/r.git/info/lfs/locks/verify", "", "o/r", "", ""},
		{"lfs locks delete", "DELETE", "/o/r.git/info/lfs/locks", "", "o/r", "", ""},
		{"lfs unlock get", "GET", "/o/r.git/info/lfs/locks/123/unlock", "", "o/r", "", ""},
		{"lfs unlock nested id", "POST", "/o/r.git/info/lfs/locks/1/2/unlock", "", "o/r", "", ""},
		{"lfs other", "GET", "/o/r.git/info/lfs/objects/abc", "", "o/r", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			repo, perm, level := GitHubWebScope(tt.method, tt.path, tt.query)
			if repo != tt.wantRepo || perm != tt.wantPerm || level != tt.wantLevel {
				t.Fatalf("GitHubWebScope = (%q, %q, %q), want (%q, %q, %q)", repo, perm, level, tt.wantRepo, tt.wantPerm, tt.wantLevel)
			}
		})
	}
}

func TestLFSBatchScope(t *testing.T) {
	tests := []struct {
		name, body          string
		wantPerm, wantLevel string
	}{
		{"download", `{"operation":"download","transfers":["basic"],"objects":[{"oid":"a","size":1}]}`, "contents", "read"},
		{"upload", `{"operation":"upload","objects":[{"oid":"a","size":1}]}`, "contents", "write"},
		{"upload after objects", `{"objects":[{"oid":"a","size":1,"operation":"download"}],"operation":"upload"}`, "contents", "write"},
		{"escaped key and value", `{"operatio\u006e":"\u0075pload"}`, "contents", "write"},
		{"missing operation", `{"objects":[]}`, "", ""},
		{"unknown operation", `{"operation":"delete"}`, "", ""},
		{"wrong case value", `{"operation":"Download"}`, "", ""},
		{"wrong case key", `{"Operation":"download"}`, "", ""},
		{"case-folded duplicate key", `{"operation":"upload","OPERATION":"download"}`, "contents", "write"},
		{"duplicate operation", `{"operation":"download","operation":"upload"}`, "", ""},
		{"duplicate same operation", `{"operation":"download","operation":"download"}`, "", ""},
		{"null operation", `{"operation":null}`, "", ""},
		{"numeric operation", `{"operation":1}`, "", ""},
		{"not an object", `["download"]`, "", ""},
		{"truncated", `{"operation":"download"`, "", ""},
		{"trailing data", `{"operation":"download"}{"operation":"upload"}`, "", ""},
		{"empty", ``, "", ""},
		{"garbage", `operation=download`, "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			perm, level := LFSBatchScope([]byte(tt.body))
			if perm != tt.wantPerm || level != tt.wantLevel {
				t.Fatalf("LFSBatchScope = (%q, %q), want (%q, %q)", perm, level, tt.wantPerm, tt.wantLevel)
			}
		})
	}
}

func TestCodeloadScope(t *testing.T) {
	tests := []struct {
		name, method, path string
		wantRepo, wantPerm string
	}{
		{"tar.gz", "GET", "/o/r/tar.gz/main", "o/r", "contents"},
		{"legacy.zip", "HEAD", "/o/r/legacy.zip/refs/heads/main", "o/r", "contents"},
		{"post archive", "POST", "/o/r/zip/main", "o/r", ""},
		{"non-archive", "GET", "/o/r/whatever", "o/r", ""},
		{"root", "GET", "/", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			repo, perm, _ := CodeloadScope(tt.method, tt.path, "")
			if repo != tt.wantRepo || perm != tt.wantPerm {
				t.Fatalf("CodeloadScope = (%q, %q), want (%q, %q)", repo, perm, tt.wantRepo, tt.wantPerm)
			}
		})
	}
}

func TestLFSScope(t *testing.T) {
	const oid = "4d7a214614ab2935c943f9e0ff69d22eadbb8f32b1258daaa5e2ca24d17e2393"
	tests := []struct {
		name, method, path string
		wantRepo, wantPerm string
		wantLevel          string
	}{
		{"verify", "POST", "/o/r/objects/" + oid + "/verify", "o/r", "contents", "write"},
		{"upload", "PUT", "/o/r/objects/" + oid, "o/r", "contents", "write"},
		{"download", "GET", "/o/r/objects/" + oid, "o/r", "contents", "read"},
		{"download head", "HEAD", "/o/r/objects/" + oid, "o/r", "contents", "read"},
		{"verify with GET", "GET", "/o/r/objects/" + oid + "/verify", "o/r", "", ""},
		{"verify with PUT", "PUT", "/o/r/objects/" + oid + "/verify", "o/r", "", ""},
		{"object with POST", "POST", "/o/r/objects/" + oid, "o/r", "", ""},
		{"object with DELETE", "DELETE", "/o/r/objects/" + oid, "o/r", "", ""},
		{"object with PATCH", "PATCH", "/o/r/objects/" + oid, "o/r", "", ""},
		{"batch on this host", "POST", "/o/r/objects/batch", "o/r", "", ""},
		{"locks on this host", "GET", "/o/r/locks", "o/r", "", ""},
		{"short oid", "GET", "/o/r/objects/abc123", "o/r", "", ""},
		{"uppercase oid", "GET", "/o/r/objects/" + strings.ToUpper(oid), "o/r", "", ""},
		{"trailing segment", "GET", "/o/r/objects/" + oid + "/x", "o/r", "", ""},
		{"verify trailing slash", "POST", "/o/r/objects/" + oid + "/verify/", "o/r", "", ""},
		{"extra leading segment", "GET", "/x/o/r/objects/" + oid, "x/o", "", ""},
		{"repo page", "GET", "/o/r", "o/r", "", ""},
		{"root", "GET", "/", "", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			repo, perm, level := LFSScope(tt.method, tt.path, "")
			if repo != tt.wantRepo || perm != tt.wantPerm || level != tt.wantLevel {
				t.Fatalf("LFSScope = (%q, %q, %q), want (%q, %q, %q)", repo, perm, level, tt.wantRepo, tt.wantPerm, tt.wantLevel)
			}
		})
	}
}

// webScopeFixture holds a token store, a resolver, and an upstream that
// records the Authorization header of every forwarded request.
type webScopeFixture struct {
	tokenSvc *token.Service
	resolver TokenResolver
	upstream *httptest.Server
	mu       sync.Mutex
	authSeen []string
	bodySeen [][]byte
	store    database.Store
	userID   string
	ghTokID  string
}

func (f *webScopeFixture) seen() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.authSeen...)
}

func (f *webScopeFixture) bodies() [][]byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([][]byte(nil), f.bodySeen...)
}

func newWebScopeFixture(t *testing.T) *webScopeFixture {
	t.Helper()
	store := newTestStore(t)
	ctx := context.Background()
	enc, err := crypto.NewEncryptor("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	user := &database.User{GitHubID: 1, GitHubUsername: "testuser", Role: "user"}
	if err := store.UpsertUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	encAccess, err := enc.Encrypt("real-github-pat")
	if err != nil {
		t.Fatal(err)
	}
	gt := &database.GitHubToken{
		UserID:                user.ID,
		AccessToken:           encAccess,
		RefreshToken:          "enc_refresh",
		AccessTokenExpiresAt:  time.Now().Add(8 * time.Hour),
		RefreshTokenExpiresAt: time.Now().Add(180 * 24 * time.Hour),
	}
	if err := store.UpsertGitHubToken(ctx, gt); err != nil {
		t.Fatal(err)
	}
	f := &webScopeFixture{store: store, userID: user.ID, ghTokID: gt.ID}
	f.tokenSvc = token.NewService(store, 7*24*time.Hour, false)
	f.resolver = NewProxyTokenResolver(f.tokenSvc, store, enc, nil)
	f.upstream = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.authSeen = append(f.authSeen, r.Header.Get("Authorization"))
		f.mu.Unlock()
		body, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		f.bodySeen = append(f.bodySeen, body)
		f.mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(f.upstream.Close)
	return f
}

func (f *webScopeFixture) token(t *testing.T, repo string, scopes map[string]string) string {
	t.Helper()
	res, err := f.tokenSvc.Create(context.Background(), token.CreateRequest{
		UserID:        f.userID,
		GitHubTokenID: f.ghTokID,
		Repository:    repo,
		Scopes:        scopes,
		Duration:      24 * time.Hour,
		SessionID:     "test-session",
	})
	if err != nil {
		t.Fatal(err)
	}
	return res.Token
}

func (f *webScopeFixture) githubHandler() http.Handler {
	inner := NewPassthroughHandler(f.upstream.URL, nil, nil, tlsTransport(f.upstream))
	return NewScopedPassthroughHandler(inner, f.tokenSvc, f.resolver, nil, nil, slog.Default())
}

func (f *webScopeFixture) codeloadHandler() http.Handler {
	// Point the codeload passthrough at the test upstream.
	inner := NewPassthroughHandler(f.upstream.URL, nil, nil, tlsTransport(f.upstream))
	return NewScopedCodeloadHandler(inner, f.tokenSvc, f.resolver, nil, slog.Default())
}

func (f *webScopeFixture) lfsHandler(cfg *config.Config) http.Handler {
	// Point the lfs.github.com passthrough at the test upstream.
	inner := NewPassthroughHandler(f.upstream.URL, f.resolver, nil, tlsTransport(f.upstream))
	return NewScopedLFSHandler(inner, f.tokenSvc, f.resolver, nil, slog.Default(), cfg)
}

func TestScopedPassthrough_GitHubVhost_Issue292(t *testing.T) {
	tests := []struct {
		name       string
		repo       string
		scopes     map[string]string
		method     string
		path       string
		wantStatus int
		wantBody   string
	}{
		// GAP-A3 live repro: repo-A token, B's archive on the github.com vhost.
		{"GAP-A3 archive other repo", "acme/a", nil, "GET", "/acme/b/archive/HEAD.tar.gz", 403, "not scoped to acme/b"},
		{"archive own repo", "acme/a", nil, "GET", "/acme/a/archive/HEAD.tar.gz", 200, ""},
		{"archive own repo with contents:read", "acme/a", map[string]string{"contents": "read"}, "GET", "/acme/a/archive/HEAD.tar.gz", 200, ""},
		{"archive without contents", "acme/a", map[string]string{"issues": "read"}, "GET", "/acme/a/archive/HEAD.tar.gz", 403, "contents:read"},
		{"release download other repo", "acme/a", nil, "GET", "/acme/b/releases/download/v1/x.tgz", 403, "not scoped to acme/b"},
		{"release download own repo", "acme/a", nil, "GET", "/acme/a/releases/download/v1/x.tgz", 200, ""},
		{"refs without service", "acme/a", nil, "GET", "/acme/a.git/info/refs", 403, "not mapped"},
		{"other .git suffix", "acme/a", nil, "GET", "/acme/a.git/HEAD", 403, "not mapped"},
		{"repo page", "acme/a", nil, "GET", "/acme/a", 403, "not mapped"},
		{"permission-only token unmapped", "", map[string]string{"contents": "read"}, "GET", "/acme/a/pulls", 403, "not mapped"},
		{"permission-only token archive", "", map[string]string{"contents": "read"}, "GET", "/acme/z/archive/main.zip", 200, ""},
		{"case-insensitive repo match", "o/r", nil, "GET", "/O/R/archive/x", 200, ""},
		{"dot-segment traversal", "acme/a", nil, "GET", "/acme/a/archive/../../../acme/b/archive/HEAD.tar.gz", 403, "not mapped"},
		{"encoded slash traversal", "acme/a", nil, "GET", "/acme/a/archive/..%2F..%2Facme/b", 403, "not mapped"},
		{"encoded dot", "acme/a", nil, "GET", "/acme/a/archive/%2e%2e/x", 403, "not mapped"},
		{"empty segment", "acme/a", nil, "GET", "/acme/a//archive/x", 403, "not mapped"},
		{"open-scoped token unmapped path", "", nil, "GET", "/acme/a/pulls", 200, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newWebScopeFixture(t)
			tok := f.token(t, tt.repo, tt.scopes)
			req := httptest.NewRequest(tt.method, "http://github.com"+tt.path, nil)
			req.Header.Set("Authorization", "Bearer "+tok)
			rr := httptest.NewRecorder()
			f.githubHandler().ServeHTTP(rr, req)
			if rr.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d; body: %s", rr.Code, tt.wantStatus, rr.Body.String())
			}
			if tt.wantBody != "" && !strings.Contains(rr.Body.String(), tt.wantBody) {
				t.Fatalf("body %q does not contain %q", rr.Body.String(), tt.wantBody)
			}
			seen := f.seen()
			if tt.wantStatus == 403 && len(seen) != 0 {
				t.Fatalf("denied request reached upstream: %v", seen)
			}
			if tt.wantStatus == 200 && (len(seen) != 1 || seen[0] != "Bearer real-github-pat") {
				t.Fatalf("upstream auth = %v, want real credential", seen)
			}
		})
	}
}

// TestScopedPassthrough_GitLFS_Issue389 covers the Git LFS batch and locks
// endpoints on the github.com vhost for scoped tokens.
func TestScopedPassthrough_GitLFS_Issue389(t *testing.T) {
	const (
		download = `{"operation":"download","transfers":["basic"],"objects":[{"oid":"aa","size":3}]}`
		upload   = `{"operation":"upload","transfers":["basic"],"objects":[{"oid":"aa","size":3}]}`
		batch    = "/acme/a.git/info/lfs/objects/batch"
	)
	read := map[string]string{"contents": "read"}
	write := map[string]string{"contents": "write"}
	oversized := `{"operation":"download","pad":"` + strings.Repeat("x", maxLFSBatchBodyBytes) + `"}`
	tests := []struct {
		name       string
		repo       string
		scopes     map[string]string
		method     string
		path       string
		body       string
		wantStatus int
		wantBody   string
	}{
		{"batch download read token", "acme/a", read, "POST", batch, download, 200, ""},
		{"batch upload write token", "acme/a", write, "POST", batch, upload, 200, ""},
		{"batch download write token", "acme/a", write, "POST", batch, download, 200, ""},
		{"batch upload read token", "acme/a", read, "POST", batch, upload, 403, "contents:write"},
		{"batch upload repo-only token", "acme/a", nil, "POST", batch, upload, 200, ""},
		{"batch missing operation", "acme/a", write, "POST", batch, `{"objects":[]}`, 403, "not mapped"},
		{"batch invalid operation", "acme/a", write, "POST", batch, `{"operation":"delete"}`, 403, "not mapped"},
		{"batch unparseable body", "acme/a", write, "POST", batch, `not json`, 403, "not mapped"},
		{"batch empty body", "acme/a", write, "POST", batch, ``, 403, "not mapped"},
		{"batch oversized body", "acme/a", write, "POST", batch, oversized, 413, "too large"},
		{"batch get", "acme/a", write, "GET", batch, ``, 403, "not mapped"},
		{"batch other repo", "acme/a", write, "POST", "/acme/b.git/info/lfs/objects/batch", download, 403, "not scoped to acme/b"},
		{"batch dot-segment traversal", "acme/a", write, "POST", "/acme/b.git/info/lfs/../../../acme/a.git/info/lfs/objects/batch", download, 403, "not mapped"},
		{"locks list read token", "acme/a", read, "GET", "/acme/a.git/info/lfs/locks", ``, 200, ""},
		{"locks list write token", "acme/a", write, "GET", "/acme/a.git/info/lfs/locks", ``, 200, ""},
		{"locks verify read token", "acme/a", read, "POST", "/acme/a.git/info/lfs/locks/verify", `{}`, 403, "contents:write"},
		{"locks verify write token", "acme/a", write, "POST", "/acme/a.git/info/lfs/locks/verify", `{}`, 200, ""},
		{"locks create read token", "acme/a", read, "POST", "/acme/a.git/info/lfs/locks", `{"path":"a.bin"}`, 403, "contents:write"},
		{"locks create write token", "acme/a", write, "POST", "/acme/a.git/info/lfs/locks", `{"path":"a.bin"}`, 200, ""},
		{"unlock write token", "acme/a", write, "POST", "/acme/a.git/info/lfs/locks/7/unlock", `{}`, 200, ""},
		{"unlock read token", "acme/a", read, "POST", "/acme/a.git/info/lfs/locks/7/unlock", `{}`, 403, "contents:write"},
		{"locks other repo", "acme/a", write, "GET", "/acme/b.git/info/lfs/locks", ``, 403, "not scoped to acme/b"},
		// Open-scoped tokens are forwarded as before, without a body check.
		{"open-scoped batch any body", "", nil, "POST", batch, `not json`, 200, ""},
		{"open-scoped batch oversized", "", nil, "POST", batch, oversized, 200, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newWebScopeFixture(t)
			tok := f.token(t, tt.repo, tt.scopes)
			req := httptest.NewRequest(tt.method, "http://github.com"+tt.path, strings.NewReader(tt.body))
			req.Header.Set("Authorization", basicAuth("x-access-token", tok))
			req.Header.Set("Content-Type", "application/vnd.git-lfs+json")
			rr := httptest.NewRecorder()
			f.githubHandler().ServeHTTP(rr, req)
			if rr.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d; body: %s", rr.Code, tt.wantStatus, rr.Body.String())
			}
			if tt.wantBody != "" && !strings.Contains(rr.Body.String(), tt.wantBody) {
				t.Fatalf("body %q does not contain %q", rr.Body.String(), tt.wantBody)
			}
			seen := f.seen()
			if tt.wantStatus != 200 {
				if len(seen) != 0 {
					t.Fatalf("denied request reached upstream: %v", seen)
				}
				return
			}
			if len(seen) != 1 || seen[0] != basicAuth("x-access-token", "real-github-pat") {
				t.Fatalf("upstream auth = %v, want real credential", seen)
			}
			if got := f.bodies(); len(got) != 1 || !bytes.Equal(got[0], []byte(tt.body)) {
				t.Fatalf("upstream body differs from client body (%d bytes sent)", len(tt.body))
			}
		})
	}
}

// TestScopedPassthrough_GitLFS_ResponseUntouched checks that the batch
// response, including the per-action Authorization headers GitHub returns,
// reaches the client unchanged.
func TestScopedPassthrough_GitLFS_ResponseUntouched(t *testing.T) {
	const resp = `{"objects":[{"oid":"aa","size":3,"actions":{"upload":{"href":"https://lfs.github.com/acme/a/objects/aa","header":{"Authorization":"RemoteAuth abc"}}}}]}`
	f := newWebScopeFixture(t)
	f.upstream.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/vnd.git-lfs+json")
		_, _ = io.WriteString(w, resp)
	})
	tok := f.token(t, "acme/a", map[string]string{"contents": "write"})
	req := httptest.NewRequest("POST", "http://github.com/acme/a.git/info/lfs/objects/batch", strings.NewReader(`{"operation":"upload"}`))
	req.Header.Set("Authorization", "Bearer "+tok)
	rr := httptest.NewRecorder()
	f.githubHandler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d; body: %s", rr.Code, rr.Body.String())
	}
	if rr.Body.String() != resp {
		t.Fatalf("response body = %q, want %q", rr.Body.String(), resp)
	}
}

// TestScopedPassthrough_GitLFS_NoClientToken checks that a batch call with
// no client token is forwarded unchanged, body and credential included.
func TestScopedPassthrough_GitLFS_NoClientToken(t *testing.T) {
	f := newWebScopeFixture(t)
	body := `not json, and not read by ghp`
	req := httptest.NewRequest("POST", "http://github.com/acme/a.git/info/lfs/objects/batch", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer ghp_rawcredential")
	rr := httptest.NewRecorder()
	f.githubHandler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d; body: %s", rr.Code, rr.Body.String())
	}
	if seen := f.seen(); len(seen) != 1 || seen[0] != "Bearer ghp_rawcredential" {
		t.Fatalf("upstream auth = %v", seen)
	}
	if got := f.bodies(); len(got) != 1 || string(got[0]) != body {
		t.Fatalf("upstream body = %q", got)
	}
}

func TestScopedCodeload_Issue292(t *testing.T) {
	tests := []struct {
		name       string
		repo       string
		scopes     map[string]string
		path       string
		auth       string // "" means use the client token
		wantStatus int
		wantAuth   string
	}{
		{"own repo archive", "acme/a", nil, "/acme/a/tar.gz/main", "", 200, "Bearer real-github-pat"},
		{"other repo archive", "acme/a", nil, "/acme/b/tar.gz/main", "", 403, ""},
		{"no contents permission", "acme/a", map[string]string{"issues": "read"}, "/acme/a/zip/main", "", 403, ""},
		{"unmapped path", "acme/a", nil, "/acme/a/whatever", "", 403, ""},
		{"traversal with leading empty segment", "acme/a", nil, "//acme/a/zip/../../../acme/b/zip/main", "", 403, ""},
		{"open-scoped token resolved", "", nil, "/acme/b/zip/main", "", 200, "Bearer real-github-pat"},
		{"anonymous unchanged", "acme/a", nil, "/acme/b/zip/main", "none", 200, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newWebScopeFixture(t)
			tok := f.token(t, tt.repo, tt.scopes)
			req := httptest.NewRequest("GET", "http://codeload.github.com"+tt.path, nil)
			if tt.auth == "" {
				req.Header.Set("Authorization", "Bearer "+tok)
			}
			rr := httptest.NewRecorder()
			f.codeloadHandler().ServeHTTP(rr, req)
			if rr.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d; body: %s", rr.Code, tt.wantStatus, rr.Body.String())
			}
			seen := f.seen()
			for _, a := range seen {
				if strings.Contains(a, token.PrefixProxy) {
					t.Fatalf("client token forwarded upstream: %q", a)
				}
			}
			if tt.wantStatus == 403 && len(seen) != 0 {
				t.Fatalf("denied request reached upstream: %v", seen)
			}
			if tt.wantStatus == 200 && (len(seen) != 1 || seen[0] != tt.wantAuth) {
				t.Fatalf("upstream auth = %v, want %q", seen, tt.wantAuth)
			}
		})
	}
}

// TestScopedLFS checks the lfs.github.com virtual host (goodtune/ghp#388):
// GitHub-issued credentials pass unchanged, and client tokens are resolved
// and checked against the repository in the path.
func TestScopedLFS(t *testing.T) {
	const oid = "4d7a214614ab2935c943f9e0ff69d22eadbb8f32b1258daaa5e2ca24d17e2393"
	verify := "/acme/a/objects/" + oid + "/verify"
	object := "/acme/a/objects/" + oid
	tests := []struct {
		name       string
		repo       string
		scopes     map[string]string
		method     string
		path       string
		auth       string // "" means use the client token as Bearer
		wantStatus int
		wantAuth   string
	}{
		{"no client token: GitHub header intact", "acme/a", nil, "POST", verify, "RemoteAuth github-issued-one-off", 200, "RemoteAuth github-issued-one-off"},
		{"no client token: basic header intact", "acme/a", nil, "PUT", object, "Basic dXNlcjpnaXRodWItaXNzdWVk", 200, "Basic dXNlcjpnaXRodWItaXNzdWVk"},
		{"no client token: unmapped path forwarded", "acme/a", nil, "POST", "/acme/b/objects/batch", "RemoteAuth x", 200, "RemoteAuth x"},
		{"anonymous forwarded", "acme/a", nil, "GET", object, "none", 200, ""},
		{"scoped token for another repository", "acme/b", nil, "POST", verify, "", 403, ""},
		{"read-only token on verify", "acme/a", map[string]string{"contents": "read"}, "POST", verify, "", 403, ""},
		{"read-only token on upload", "acme/a", map[string]string{"contents": "read"}, "PUT", object, "", 403, ""},
		{"read-only token on download", "acme/a", map[string]string{"contents": "read"}, "GET", object, "", 200, "Bearer real-github-pat"},
		{"write token on verify", "acme/a", map[string]string{"contents": "write"}, "POST", verify, "", 200, "Bearer real-github-pat"},
		{"write token on upload", "acme/a", map[string]string{"contents": "write"}, "PUT", object, "", 200, "Bearer real-github-pat"},
		{"repo-only token on verify", "acme/a", nil, "POST", verify, "", 200, "Bearer real-github-pat"},
		{"scoped token unmapped path", "acme/a", nil, "POST", "/acme/a/objects/batch", "", 403, ""},
		{"scoped token non-canonical path", "acme/a", nil, "GET", "/acme/a/objects/../../b/objects/" + oid, "", 403, ""},
		{"scoped token encoded slash", "acme/a", nil, "GET", "/acme%2fa/objects/" + oid, "", 403, ""},
		{"open-scoped token resolved", "", nil, "POST", "/acme/b/objects/batch", "", 200, "Bearer real-github-pat"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newWebScopeFixture(t)
			tok := f.token(t, tt.repo, tt.scopes)
			req := httptest.NewRequest(tt.method, "http://lfs.github.com"+tt.path, nil)
			switch tt.auth {
			case "":
				req.Header.Set("Authorization", "Bearer "+tok)
			case "none":
			default:
				req.Header.Set("Authorization", tt.auth)
			}
			rr := httptest.NewRecorder()
			f.lfsHandler(nil).ServeHTTP(rr, req)
			if rr.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d; body: %s", rr.Code, tt.wantStatus, rr.Body.String())
			}
			seen := f.seen()
			for _, a := range seen {
				if strings.Contains(a, token.PrefixProxy) {
					t.Fatalf("client token forwarded upstream: %q", a)
				}
			}
			if tt.wantStatus == 403 && len(seen) != 0 {
				t.Fatalf("denied request reached upstream: %v", seen)
			}
			if tt.wantStatus == 200 && (len(seen) != 1 || seen[0] != tt.wantAuth) {
				t.Fatalf("upstream auth = %v, want %q", seen, tt.wantAuth)
			}
		})
	}
}

// TestScopedLFS_BorderPolicy checks that the token type border policy applies
// on lfs.github.com as it does on github.com.
func TestScopedLFS_BorderPolicy(t *testing.T) {
	f := newWebScopeFixture(t)
	cfg := &config.Config{Block: config.BlockConfig{GHS: true}}
	req := httptest.NewRequest("GET", "http://lfs.github.com/acme/a/objects/x", nil)
	req.Header.Set("Authorization", "token ghs_blocked")
	rr := httptest.NewRecorder()
	f.lfsHandler(cfg).ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403; body: %s", rr.Code, rr.Body.String())
	}
	if seen := f.seen(); len(seen) != 0 {
		t.Fatalf("blocked request reached upstream: %v", seen)
	}
}

func TestScopedPassthrough_DenialMetric(t *testing.T) {
	f := newWebScopeFixture(t)
	tok := f.token(t, "acme/a", nil)
	cases := []struct {
		handler http.Handler
		host    string
		path    string
		vhost   string
		reason  string
	}{
		{f.githubHandler(), "github.com", "/acme/a", "github.com", "unmapped"},
		{f.githubHandler(), "github.com", "/acme/b/archive/HEAD.tar.gz", "github.com", "repo"},
		{f.codeloadHandler(), "codeload.github.com", "/acme/b/zip/main", "codeload.github.com", "repo"},
		{f.lfsHandler(nil), "lfs.github.com", "/acme/b/objects/" + strings.Repeat("a", 64), "lfs.github.com", "repo"},
		{f.lfsHandler(nil), "lfs.github.com", "/acme/a/objects/batch", "lfs.github.com", "unmapped"},
	}
	for _, c := range cases {
		before := deniedCount(t, c.vhost, c.reason)
		req := httptest.NewRequest("GET", "http://"+c.host+c.path, nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		rr := httptest.NewRecorder()
		c.handler.ServeHTTP(rr, req)
		if rr.Code != http.StatusForbidden {
			t.Fatalf("%s%s: status = %d, want 403", c.host, c.path, rr.Code)
		}
		after := deniedCount(t, c.vhost, c.reason)
		if after-before != 1 {
			t.Fatalf("%s%s: denial counter delta = %v, want 1", c.host, c.path, after-before)
		}
	}
}

func deniedCount(t *testing.T, vhost, reason string) float64 {
	t.Helper()
	var m io_prometheus_client.Metric
	c := metrics.PassthroughScopeDeniedTotal.WithLabelValues(vhost, reason)
	if err := c.(prometheus.Metric).Write(&m); err != nil {
		t.Fatalf("Write: %v", err)
	}
	return m.GetCounter().GetValue()
}

func scopeStageSampleCount(t *testing.T, tokenType, vhost string) uint64 {
	t.Helper()
	return stageVhostSampleCount(t, metrics.StageScopeEnforcement, tokenType, vhost)
}

func stageVhostSampleCount(t *testing.T, stage, tokenType, vhost string) uint64 {
	t.Helper()
	mfs, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, mf := range mfs {
		if mf.GetName() != "ghp_proxy_decision_duration_seconds" {
			continue
		}
		for _, m := range mf.GetMetric() {
			labels := map[string]string{}
			for _, lp := range m.GetLabel() {
				labels[lp.GetName()] = lp.GetValue()
			}
			if labels["stage"] == stage && labels["token_type"] == tokenType && labels["vhost"] == vhost {
				return m.GetHistogram().GetSampleCount()
			}
		}
	}
	return 0
}

// TestScopedWebHandler_MappingTimed checks that path mapping and the
// canonical-path check are timed under scope_enforcement: one sample for
// the mapping, plus one for the allowlist/permission window on scoped tokens.
func TestScopedWebHandler_MappingTimed(t *testing.T) {
	tests := []struct {
		name   string
		repo   string
		host   string
		path   string
		codeld bool
		lfs    bool
		want   uint64
		vhost  string
	}{
		{"github scoped archive", "acme/a", "github.com", "/acme/a/archive/HEAD.tar.gz", false, false, 2, metrics.VhostWeb},
		{"github open-scoped", "", "github.com", "/acme/a/pulls", false, false, 1, metrics.VhostWeb},
		{"codeload scoped", "acme/a", "codeload.github.com", "/acme/a/zip/main", true, false, 2, metrics.VhostCodeload},
		{"lfs scoped", "acme/a", "lfs.github.com", "/acme/a/objects/" + strings.Repeat("a", 64), false, true, 2, metrics.VhostLFS},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newWebScopeFixture(t)
			tok := f.token(t, tt.repo, nil)
			h := f.githubHandler()
			if tt.codeld {
				h = f.codeloadHandler()
			}
			if tt.lfs {
				h = f.lfsHandler(nil)
			}
			before := scopeStageSampleCount(t, "proxy", tt.vhost)
			req := httptest.NewRequest("GET", "http://"+tt.host+tt.path, nil)
			req = req.WithContext(metrics.WithVhost(req.Context(), tt.vhost))
			req.Header.Set("Authorization", "Bearer "+tok)
			rr := httptest.NewRecorder()
			h.ServeHTTP(rr, req)
			if rr.Code != http.StatusOK {
				t.Fatalf("status = %d; body: %s", rr.Code, rr.Body.String())
			}
			if got := scopeStageSampleCount(t, "proxy", tt.vhost) - before; got != tt.want {
				t.Fatalf("scope_enforcement samples = %d, want %d", got, tt.want)
			}
		})
	}
}

// TestScopedWebHandler_LFSBodyReadTimed checks that the LFS batch body read
// is timed under request_body_read for scoped tokens only.
func TestScopedWebHandler_LFSBodyReadTimed(t *testing.T) {
	tests := []struct {
		name string
		repo string
		want uint64
	}{
		{"scoped", "acme/a", 1},
		{"open-scoped", "", 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newWebScopeFixture(t)
			tok := f.token(t, tt.repo, nil)
			before := stageVhostSampleCount(t, metrics.StageRequestBodyRead, "proxy", metrics.VhostWeb)
			req := httptest.NewRequest("POST", "http://github.com/acme/a.git/info/lfs/objects/batch", strings.NewReader(`{"operation":"download"}`))
			req = req.WithContext(metrics.WithVhost(req.Context(), metrics.VhostWeb))
			req.Header.Set("Authorization", "Bearer "+tok)
			rr := httptest.NewRecorder()
			f.githubHandler().ServeHTTP(rr, req)
			if rr.Code != http.StatusOK {
				t.Fatalf("status = %d; body: %s", rr.Code, rr.Body.String())
			}
			if got := stageVhostSampleCount(t, metrics.StageRequestBodyRead, "proxy", metrics.VhostWeb) - before; got != tt.want {
				t.Fatalf("request_body_read samples = %d, want %d", got, tt.want)
			}
		})
	}
}
