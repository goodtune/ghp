package server

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/goodtune/ghp/internal/auth"
	"github.com/goodtune/ghp/internal/config"
	"github.com/goodtune/ghp/internal/database"
	"github.com/goodtune/ghp/internal/webhook"
)

type csrfTestPublisher struct{ published int }

func (p *csrfTestPublisher) Publish(context.Context, string, nats.Header, []byte, string) (*jetstream.PubAck, error) {
	p.published++
	return &jetstream.PubAck{Stream: "GHP_WEBHOOKS", Sequence: uint64(p.published)}, nil
}
func (p *csrfTestPublisher) SubjectPrefix() string { return "ghp.webhooks" }
func (p *csrfTestPublisher) StreamName() string    { return "GHP_WEBHOOKS" }

type csrfTestSecrets struct{ secret []byte }

func (s csrfTestSecrets) Candidates(context.Context, string, string) ([]webhook.Candidate, error) {
	return []webhook.Candidate{{AppName: "test", Secret: s.secret}}, nil
}

// newCSRFTestServer builds the management chain over a mux with the routes
// the CSRF rules must leave alone: the proxied REST and GraphQL paths, the
// webhook ingress, the relay's ack path, a GET page and an authenticated
// unsafe route.
func newCSRFTestServer(t *testing.T) (http.Handler, *auth.Handler, *csrfTestPublisher) {
	t.Helper()
	store, err := database.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := database.NewMigrator(store, "sqlite").Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Server: config.ServerConfig{BaseURL: "https://ghp.example.com"}}
	ah := auth.NewHandler(cfg, store, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))

	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	mux := http.NewServeMux()
	ah.RegisterRoutes(mux)
	proxied := managementProxyHandler(ok, cfg)
	mux.Handle("/api/v3/", proxied)
	mux.Handle("/api/graphql", proxied)
	pub := &csrfTestPublisher{}
	mux.Handle("POST /webhooks/github", webhook.NewHandler(pub, csrfTestSecrets{secret: []byte("s3cret")}, 1<<20, nil))
	mux.Handle("POST "+webhook.StreamAckPath, ah.RequireAdmin(ok))
	mux.Handle("POST /api/tokens", ah.RequireAuth(ok))
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	return managementChain(ah, mux), ah, pub
}

func TestManagementCSRF_NonBrowserClientsPass(t *testing.T) {
	srv, ah, pub := newCSRFTestServer(t)
	cookie := ah.CreateTestSession("user-1", "alice", "admin")
	bearer := ah.CreateTestSession("user-2", "agent", "admin")

	body := []byte(`{"action":"opened"}`)
	mac := hmac.New(sha256.New, []byte("s3cret"))
	mac.Write(body)
	signature := "sha256=" + hex.EncodeToString(mac.Sum(nil))

	tests := []struct {
		name       string
		method     string
		path       string
		auth       string
		body       string
		headers    map[string]string
		wantStatus int
	}{
		{name: "gha_ REST", method: "POST", path: "/api/v3/repos/o/r/issues", auth: "Bearer gha_abc123", wantStatus: http.StatusOK},
		{name: "ghx_ REST", method: "DELETE", path: "/api/v3/repos/o/r/labels/x", auth: "Bearer ghx_abc123", wantStatus: http.StatusOK},
		{name: "gha_ GraphQL", method: "POST", path: "/api/graphql", auth: "Bearer gha_abc123", wantStatus: http.StatusOK},
		{name: "ghx_ GraphQL", method: "POST", path: "/api/graphql", auth: "Bearer ghx_abc123", wantStatus: http.StatusOK},
		{name: "ghpr_ token create", method: "POST", path: "/api/tokens", auth: "Bearer " + bearer, wantStatus: http.StatusOK},
		{name: "relay ack", method: "POST", path: webhook.StreamAckPath, auth: "Bearer " + bearer, body: `{}`, headers: map[string]string{"Content-Type": "application/json"}, wantStatus: http.StatusOK},
		{
			name: "signed webhook", method: "POST", path: "/webhooks/github", body: string(body),
			headers: map[string]string{
				webhook.HeaderEvent:        "issues",
				webhook.HeaderDelivery:     "d-1",
				webhook.HeaderSignature256: signature,
				"Content-Type":             "application/json",
			},
			wantStatus: http.StatusAccepted,
		},
	}
	for _, tc := range tests {
		// Each client with a token also replays the session cookie, as an
		// HTTP client with a cookie jar would: the rule goes by the
		// credential used. GitHub's webhook deliveries carry no cookie.
		for _, withCookie := range []bool{false, true} {
			if withCookie && tc.auth == "" {
				continue
			}
			name := tc.name
			if withCookie {
				name += " with cookie"
			}
			t.Run(name, func(t *testing.T) {
				req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
				if tc.auth != "" {
					req.Header.Set("Authorization", tc.auth)
				}
				for k, v := range tc.headers {
					req.Header.Set(k, v)
				}
				if withCookie {
					req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: cookie})
				}
				w := httptest.NewRecorder()
				srv.ServeHTTP(w, req)
				if w.Code != tc.wantStatus {
					t.Fatalf("status = %d, want %d (body %s)", w.Code, tc.wantStatus, w.Body.String())
				}
			})
		}
	}
	if pub.published != 1 {
		t.Errorf("webhook deliveries published = %d, want 1", pub.published)
	}
}

func TestManagementCSRF_BrowserRequests(t *testing.T) {
	srv, ah, _ := newCSRFTestServer(t)
	cookie := ah.CreateTestSession("user-1", "alice", "admin")

	tests := []struct {
		name       string
		method     string
		path       string
		headers    map[string]string
		wantStatus int
	}{
		{name: "same-origin token create", method: "POST", path: "/api/tokens", headers: map[string]string{"Sec-Fetch-Site": "same-origin"}, wantStatus: http.StatusOK},
		{name: "same-site token create", method: "POST", path: "/api/tokens", headers: map[string]string{"Sec-Fetch-Site": "same-site"}, wantStatus: http.StatusForbidden},
		{name: "header-less token create", method: "POST", path: "/api/tokens", wantStatus: http.StatusForbidden},
		{name: "header-less logout", method: "POST", path: "/auth/logout", wantStatus: http.StatusForbidden},
		{name: "same-origin logout", method: "POST", path: "/auth/logout", headers: map[string]string{"Sec-Fetch-Site": "same-origin"}, wantStatus: http.StatusOK},
		{name: "cross-site device decision", method: "POST", path: "/cli/auth/decision", headers: map[string]string{"Sec-Fetch-Site": "cross-site"}, wantStatus: http.StatusForbidden},
		{name: "GET page", method: "GET", path: "/", wantStatus: http.StatusOK},
		{name: "GET cross-site page", method: "GET", path: "/", headers: map[string]string{"Sec-Fetch-Site": "cross-site"}, wantStatus: http.StatusOK},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.path, nil)
			req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: cookie})
			for k, v := range tc.headers {
				req.Header.Set(k, v)
			}
			w := httptest.NewRecorder()
			srv.ServeHTTP(w, req)
			if w.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d (body %s)", w.Code, tc.wantStatus, w.Body.String())
			}
		})
	}
}

// The GitHub OAuth callback is a cross-site top-level GET navigation; the
// CSRF layer must not refuse it (the handler's own state check decides).
func TestManagementCSRF_OAuthCallbackNotRefused(t *testing.T) {
	srv, _, _ := newCSRFTestServer(t)
	req := httptest.NewRequest("GET", "/auth/github/callback?code=x&state=unknown", nil)
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)
	if strings.Contains(w.Body.String(), "cross-origin request refused") {
		t.Fatalf("callback refused by CSRF layer: %d %s", w.Code, w.Body.String())
	}
}
