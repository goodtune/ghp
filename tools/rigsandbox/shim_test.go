package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeGHP echoes what reached it, and answers 401 for native tokens in reject.
type fakeGHP struct {
	mu     sync.Mutex
	seen   []map[string]string
	reject map[string]bool
}

func (f *fakeGHP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	got := map[string]string{"host": r.Host, "path": r.URL.Path, "query": r.URL.RawQuery, "auth": r.Header.Get("Authorization"), "cookie": r.Header.Get("Cookie"), "body": string(body)}
	f.mu.Lock()
	f.seen = append(f.seen, got)
	rejected := false
	for tok := range f.reject {
		if strings.Contains(got["auth"], tok) {
			rejected = true
		}
	}
	f.mu.Unlock()
	if rejected {
		writeMsg(w, http.StatusUnauthorized, "Bad credentials")
		return
	}
	writeJSON(w, http.StatusOK, got)
}

func (f *fakeGHP) last() map[string]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.seen[len(f.seen)-1]
}

type shimRig struct {
	t    *testing.T
	s    *shim
	gh   *fakeGitHub
	ghp  *fakeGHP
	srv  *httptest.Server
	logs *bytes.Buffer
}

func newShimRig(t *testing.T) *shimRig {
	t.Helper()
	gh, ghSrv := newFakeGitHub(t)
	fg := &fakeGHP{reject: map[string]bool{}}
	ghpSrv := httptest.NewServer(fg)
	t.Cleanup(ghpSrv.Close)
	u, _ := url.Parse(ghpSrv.URL)
	logs := &bytes.Buffer{}
	s := &shim{
		gh:   &gitHub{api: ghSrv.URL, web: ghSrv.URL, appID: testAppID, clientID: testClientID, key: key(t), hc: ghSrv.Client(), now: time.Now},
		mode: modeInstallation, installationID: testInstallationID, account: testAccount, login: "operator",
		session: "ghpr_rigsandbox_testsession", appRecordID: "11111111-2222-4333-8444-555555555555", appName: "rig",
		ghp: u, transport: http.DefaultTransport, log: slog.New(slog.NewJSONHandler(logs, nil)), now: time.Now,
		remintMargin: 5 * time.Minute, tokens: map[string]*handle{}, byValue: map[string]*handle{},
	}
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	return &shimRig{t: t, s: s, gh: gh, ghp: fg, srv: srv, logs: logs}
}

func (r *shimRig) do(method, host, path, auth string, body any) (int, map[string]any) {
	r.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, r.srv.URL+path, rd)
	must(r.t, err)
	if host != "" {
		req.Host = host
	}
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	req.Header.Set("Cookie", "ghp_session=abc")
	resp, err := http.DefaultClient.Do(req)
	must(r.t, err)
	defer func() { _ = resp.Body.Close() }()
	var out map[string]any
	_ = json.Unmarshal([]byte(readAll(r.t, resp.Body)), &out)
	return resp.StatusCode, out
}

func (r *shimRig) create(body map[string]any) (string, string) {
	r.t.Helper()
	st, out := r.do(http.MethodPost, "", "/api/tokens", "Bearer "+r.s.session, body)
	if st != http.StatusCreated {
		r.t.Fatalf("create: %d %v", st, out)
	}
	return out["id"].(string), out["token"].(string)
}

func TestShimSwapsHandleForNativeToken(t *testing.T) {
	r := newShimRig(t)
	id, tok := r.create(map[string]any{"type": "proxy", "repositories": []string{"owner/a"}, "scopes": "contents:read", "session_id": "scoperig-x"})
	if !strings.HasPrefix(tok, handlePrefix) {
		t.Fatalf("token %q is not a handle", tok)
	}
	body := r.gh.mintBody[0]
	if got, _ := json.Marshal(body); string(got) != `{"permissions":{"contents":"read"},"repositories":["a"]}` {
		t.Fatalf("mint body %s", got)
	}
	st, _ := r.do(http.MethodGet, "", "/api/v3/repos/owner/a?x=1", "token "+tok, nil)
	if st != 200 {
		t.Fatalf("status %d", st)
	}
	got := r.ghp.last()
	if got["host"] != "api.github.com" || got["path"] != "/repos/owner/a" || got["query"] != "x=1" || got["auth"] != "token ghs_fakenative0001" {
		t.Fatalf("ghp saw %v", got)
	}
	r.do(http.MethodPost, "", "/api/graphql", "Bearer "+tok, map[string]string{"query": "{viewer{login}}"})
	if got := r.ghp.last(); got["path"] != "/graphql" || got["auth"] != "Bearer ghs_fakenative0001" || !strings.Contains(got["body"], "viewer") {
		t.Fatalf("graphql: ghp saw %v", got)
	}
	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte("x-access-token:"+tok))
	r.do(http.MethodGet, "github.com", "/owner/a.git/info/refs", basic, nil)
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte("x-access-token:ghs_fakenative0001"))
	if got := r.ghp.last(); got["host"] != "github.com" || got["auth"] != want {
		t.Fatalf("git: ghp saw %v", got)
	}

	// Revoked: the shim answers 401 itself and nothing reaches ghp.
	n := len(r.ghp.seen)
	if st, _ := r.do(http.MethodDelete, "", "/api/tokens/"+id, "Bearer "+r.s.session, nil); st != 200 {
		t.Fatalf("revoke %d", st)
	}
	if !r.gh.revoked["ghs_fakenative0001"] {
		t.Fatal("native token not revoked at GitHub")
	}
	if st, _ := r.do(http.MethodDelete, "", "/api/tokens/"+id, "Bearer "+r.s.session, nil); st != 400 {
		t.Fatalf("second revoke %d, want 400", st)
	}
	if st, _ := r.do(http.MethodGet, "", "/api/v3/user", "Bearer "+tok, nil); st != 401 {
		t.Fatalf("revoked handle: %d", st)
	}
	if st, _ := r.do(http.MethodGet, "", "/api/v3/repos/owner/a", "Bearer "+handlePrefix+"unknown0000", nil); st != 401 {
		t.Fatalf("unknown handle: %d", st)
	}
	if len(r.ghp.seen) != n {
		t.Fatal("a refused handle reached ghp")
	}
	if strings.Contains(r.logs.String(), "ghs_fakenative") || strings.Contains(r.logs.String(), handlePrefix) {
		t.Fatalf("token value in the shim log:\n%s", r.logs.String())
	}
}

func TestShimRemintsOn401AndBeforeExpiry(t *testing.T) {
	r := newShimRig(t)
	_, tok := r.create(map[string]any{"type": "proxy"})
	r.ghp.reject["ghs_fakenative0001"] = true
	st, _ := r.do(http.MethodPost, "", "/api/v3/repos/owner/w/issues", "Bearer "+tok, map[string]string{"title": "t"})
	if st != 200 {
		t.Fatalf("status %d after retry", st)
	}
	if got := r.ghp.last(); got["auth"] != "Bearer ghs_fakenative0002" || !strings.Contains(got["body"], `"title"`) {
		t.Fatalf("retry: ghp saw %v", got)
	}
	// Two 401s in a row: the second goes back to the rig, no third mint.
	r.ghp.reject["ghs_fakenative0002"] = true
	r.ghp.reject["ghs_fakenative0003"] = true
	if st, _ := r.do(http.MethodGet, "", "/api/v3/repos/owner/w", "Bearer "+tok, nil); st != 401 {
		t.Fatalf("status %d, want 401", st)
	}
	if r.gh.minted != 3 {
		t.Fatalf("minted %d, want 3", r.gh.minted)
	}
	// A native token that expires within the margin is replaced first.
	r.gh.expiry = 2 * time.Minute
	_, tok2 := r.create(map[string]any{"type": "proxy"})
	r.do(http.MethodGet, "", "/api/v3/repos/owner/w", "Bearer "+tok2, nil)
	if got := r.ghp.last(); got["auth"] != "Bearer ghs_fakenative0005" {
		t.Fatalf("expiring: ghp saw %v", got)
	}
	if !strings.Contains(r.logs.String(), `"reason":"expiring"`) || !strings.Contains(r.logs.String(), `"latency_ms"`) {
		t.Fatalf("log lacks the re-mint:\n%s", r.logs.String())
	}

	// The lifetime probe replays every native token and reports statuses.
	res := r.s.probe(context.Background(), "test")
	if len(res) != 5 {
		t.Fatalf("probe: %d results, want 5: %+v", len(res), res)
	}
	statuses := map[int]int{}
	for _, p := range res {
		statuses[p.Status]++
	}
	if statuses[http.StatusForbidden] != 5 {
		t.Fatalf("probe statuses %v", statuses)
	}
}

func TestShimFailsClosed(t *testing.T) {
	r := newShimRig(t)
	if st, _ := r.do(http.MethodPost, "", "/api/tokens", "Bearer wrong", map[string]any{"type": "proxy"}); st != 401 {
		t.Fatalf("no session: %d", st)
	}
	if st, _ := r.do(http.MethodGet, "", "/api/apps", "", nil); st != 401 {
		t.Fatalf("apps without session: %d", st)
	}
	cases := []struct {
		body map[string]any
		want int
	}{
		{map[string]any{"type": "proxy", "repositories": []string{"elsewhere/a"}}, 400},
		{map[string]any{"type": "proxy", "repositories": []string{"owner/a", "other/b"}}, 400},
		{map[string]any{"type": "proxy", "scopes": "administration:write"}, 422},
		{map[string]any{"type": "proxy", "scopes": "contents"}, 400},
		{map[string]any{"type": "proxy", "duration": "never"}, 400},
		{map[string]any{"type": "agent", "app_record_id": "00000000-0000-4000-8000-000000000000"}, 404},
	}
	for _, c := range cases {
		if st, out := r.do(http.MethodPost, "", "/api/tokens", "Bearer "+r.s.session, c.body); st != c.want {
			t.Errorf("%v: %d %v, want %d", c.body, st, out, c.want)
		}
	}
	if len(r.s.tokens) != 0 {
		t.Fatal("a refused create left a token")
	}
	// ghp's management pages get neither the session token nor cookies.
	r.do(http.MethodGet, "", "/login", "Bearer "+r.s.session, nil)
	if got := r.ghp.last(); got["auth"] != "" || got["cookie"] != "" || got["path"] != "/login" {
		t.Fatalf("management: ghp saw %v", got)
	}
	if st, _ := r.do(http.MethodGet, "", "/api/webhooks", "Bearer "+r.s.session, nil); st != http.StatusNotImplemented {
		t.Fatalf("other management API: %d", st)
	}
}

func TestShimAppsAndSynthesizedUser(t *testing.T) {
	r := newShimRig(t)
	sess := "Bearer " + r.s.session
	st, _ := r.do(http.MethodGet, "", "/api/apps/"+r.s.appRecordID, sess, nil)
	if st != 200 {
		t.Fatalf("app: %d", st)
	}
	req, _ := http.NewRequest(http.MethodGet, r.srv.URL+"/api/apps/"+r.s.appRecordID+"/installations", nil)
	req.Header.Set("Authorization", sess)
	resp, err := http.DefaultClient.Do(req)
	must(t, err)
	if body := readAll(t, resp.Body); !strings.Contains(body, `{"id":77,"account":{"login":"owner"}`) {
		t.Fatalf("installations: %s", body)
	}
	_, tok := r.create(map[string]any{"type": "agent", "app_record_id": r.s.appRecordID, "installation_id": testInstallationID})
	st, out := r.do(http.MethodGet, "", "/api/v3/user", "Bearer "+tok, nil)
	if st != 200 || out["login"] != "operator" {
		t.Fatalf("user: %d %v", st, out)
	}
	st, list := r.do(http.MethodGet, "", "/api/tokens/"+r.s.order[0], sess, nil)
	if st != 200 || list["token"] != nil || list["revoked_at"] != nil {
		t.Fatalf("get token: %d %v", st, list)
	}
}

func TestParseAuth(t *testing.T) {
	for _, h := range []string{"Bearer " + handlePrefix + "abc", "token " + handlePrefix + "abc",
		"Basic " + base64.StdEncoding.EncodeToString([]byte("x-access-token:"+handlePrefix+"abc")),
		"Basic " + base64.StdEncoding.EncodeToString([]byte(handlePrefix+"abc:x-oauth-basic"))} {
		tok, rebuild := parseAuth(h)
		if tok != handlePrefix+"abc" {
			t.Fatalf("%q: token %q", h, tok)
		}
		out := rebuild("ghs_new")
		if b, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(out, "Basic ")); err == nil {
			out = string(b)
		}
		if !strings.Contains(out, "ghs_new") || strings.Contains(out, handlePrefix) {
			t.Fatalf("%q: rebuilt to %q", h, out)
		}
	}
	if tok, _ := parseAuth("Bearer"); tok != "" {
		t.Fatal("no credential")
	}
}

// A request that passed lookup before a revoke must not mint a new native
// token for the revoked handle, and the probe must not show one as live.
func TestNativeRefusesRevokedHandle(t *testing.T) {
	r := newShimRig(t)
	id, tok := r.create(map[string]any{"type": "proxy"})
	h := r.s.lookup(tok) // the request passed lookup
	if st, _ := r.do(http.MethodDelete, "", "/api/tokens/"+id, "Bearer "+r.s.session, nil); st != 200 {
		t.Fatalf("revoke %d", st)
	}
	if _, err := r.s.native(context.Background(), h, false, "expiring"); err != errRevoked {
		t.Fatalf("native after revoke: %v, want errRevoked", err)
	}
	if _, err := r.s.native(context.Background(), h, true, "401"); err != errRevoked {
		t.Fatalf("forced native after revoke: %v, want errRevoked", err)
	}
	if r.gh.minted != 1 {
		t.Fatalf("minted %d, want 1", r.gh.minted)
	}
	for _, p := range r.s.probe(context.Background(), "after-revoke") {
		if p.State == "live" {
			t.Fatalf("probe shows a live token on a revoked handle: %+v", p)
		}
	}
}
