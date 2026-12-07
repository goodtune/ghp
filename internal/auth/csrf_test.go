package auth

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	dto "github.com/prometheus/client_model/go"

	"github.com/goodtune/ghp/internal/config"
	"github.com/goodtune/ghp/internal/database"
	"github.com/goodtune/ghp/internal/metrics"
)

// newCSRFTestHandler returns an auth handler whose base URL is
// https://ghp.example.com, a log buffer, and a mux behind CSRFMiddleware with
// one authenticated unsafe route that echoes the session's username.
func newCSRFTestHandler(t *testing.T) (*Handler, http.Handler, *bytes.Buffer) {
	t.Helper()
	var logs bytes.Buffer
	cfg := &config.Config{Server: config.ServerConfig{BaseURL: "https://ghp.example.com"}}
	h := NewHandler(cfg, newTestStore(t), nil, slog.New(slog.NewTextHandler(&logs, nil)))
	mux := http.NewServeMux()
	echo := h.RequireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(SessionFromContext(r.Context()).Username))
	}))
	mux.Handle("POST /api/tokens", echo)
	mux.Handle("DELETE /api/tokens/{id}", echo)
	mux.Handle("GET /api/tokens", echo)
	mux.HandleFunc("POST /hook", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusAccepted)
	})
	return h, h.CSRFMiddleware(mux), &logs
}

func TestCSRF_CookieRequests(t *testing.T) {
	tests := []struct {
		name       string
		method     string
		host       string
		headers    map[string]string
		wantStatus int
	}{
		{name: "same-origin POST", method: "POST", headers: map[string]string{"Sec-Fetch-Site": "same-origin"}, wantStatus: http.StatusOK},
		{name: "same-origin DELETE", method: "DELETE", headers: map[string]string{"Sec-Fetch-Site": "same-origin"}, wantStatus: http.StatusOK},
		{name: "user-initiated (none)", method: "POST", headers: map[string]string{"Sec-Fetch-Site": "none"}, wantStatus: http.StatusOK},
		{name: "matching Origin only", method: "POST", headers: map[string]string{"Origin": "http://example.com"}, wantStatus: http.StatusOK},
		{name: "cross-site", method: "POST", headers: map[string]string{"Sec-Fetch-Site": "cross-site"}, wantStatus: http.StatusForbidden},
		{name: "same-site", method: "POST", headers: map[string]string{"Sec-Fetch-Site": "same-site", "Origin": "https://evil.example.com"}, wantStatus: http.StatusForbidden},
		{name: "same-site DELETE", method: "DELETE", headers: map[string]string{"Sec-Fetch-Site": "same-site"}, wantStatus: http.StatusForbidden},
		{name: "mismatched Origin", method: "POST", headers: map[string]string{"Origin": "https://evil.example.net"}, wantStatus: http.StatusForbidden},
		{name: "no browser headers", method: "POST", wantStatus: http.StatusForbidden},
		{name: "no browser headers DELETE", method: "DELETE", wantStatus: http.StatusForbidden},
		{name: "base_url Origin, rewritten Host", method: "POST", host: "10.0.0.5:8080", headers: map[string]string{"Origin": "https://ghp.example.com"}, wantStatus: http.StatusOK},
		{name: "GET without headers", method: "GET", wantStatus: http.StatusOK},
		{name: "GET cross-site", method: "GET", headers: map[string]string{"Sec-Fetch-Site": "cross-site"}, wantStatus: http.StatusOK},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h, srv, _ := newCSRFTestHandler(t)
			cookie := mustCreateSession(t, h, "user-1", "alice", "user")
			path := "/api/tokens"
			if tc.method == "DELETE" {
				path = "/api/tokens/tok-1"
			}
			req := httptest.NewRequest(tc.method, path, nil)
			if tc.host != "" {
				req.Host = tc.host
			}
			req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: cookie})
			for k, v := range tc.headers {
				req.Header.Set(k, v)
			}
			w := httptest.NewRecorder()
			srv.ServeHTTP(w, req)
			if w.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d (body %s)", w.Code, tc.wantStatus, w.Body.String())
			}
			if tc.wantStatus == http.StatusForbidden {
				if got := w.Body.String(); got != `{"message":"cross-origin request refused"}` {
					t.Errorf("body = %q", got)
				}
				if ct := w.Header().Get("Content-Type"); ct != "application/json" {
					t.Errorf("Content-Type = %q", ct)
				}
			}
		})
	}
}

// A Bearer ghpr_ token is the credential even when a cookie is present, and
// a Bearer request needs no browser headers.
func TestCSRF_BearerWinsOverCookie(t *testing.T) {
	h, srv, _ := newCSRFTestHandler(t)
	bearer := mustCreateSession(t, h, "user-2", "bot", "admin")
	cookie := mustCreateSession(t, h, "user-1", "alice", "user")

	for _, tc := range []struct {
		name   string
		cookie string
	}{
		{name: "no cookie"},
		{name: "foreign cookie", cookie: cookie},
		{name: "stale cookie", cookie: "ghpr_stale"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest("POST", "/api/tokens", nil)
			req.Header.Set("Authorization", "Bearer "+bearer)
			if tc.cookie != "" {
				req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: tc.cookie})
			}
			w := httptest.NewRecorder()
			srv.ServeHTTP(w, req)
			if w.Code != http.StatusOK {
				t.Fatalf("status = %d, body %s", w.Code, w.Body.String())
			}
			if got := w.Body.String(); got != "bot" {
				t.Errorf("authenticated as %q, want the Bearer token's user", got)
			}
		})
	}
}

// A non-Bearer Authorization header (browsers attach Basic/Digest/Negotiate
// themselves) does not exempt a cookie request from the missing-header rule.
func TestCSRF_NonBearerAuthorizationNotExempt(t *testing.T) {
	h, srv, logs := newCSRFTestHandler(t)
	cookie := mustCreateSession(t, h, "user-1", "alice", "user")
	req := httptest.NewRequest("POST", "/api/tokens", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: cookie})
	req.Header.Set("Authorization", "Basic dXNlcjpwYXNz")
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", w.Code)
	}
	out := logs.String()
	for _, want := range []string{"reason=missing_header", "has_bearer=false", "has_cookie=true"} {
		if !strings.Contains(out, want) {
			t.Errorf("log lacks %q: %s", want, out)
		}
	}
	if strings.Contains(out, "dXNlcjpwYXNz") {
		t.Errorf("log contains the Authorization value: %s", out)
	}
}

func TestAuthenticate_Method(t *testing.T) {
	h := NewHandler(&config.Config{}, newTestStore(t), nil, slog.Default())
	tok := mustCreateSession(t, h, "user-1", "alice", "user")

	cases := []struct {
		name       string
		bearer     string
		cookie     string
		wantMethod Method
		wantUser   string
	}{
		{name: "none", wantMethod: MethodNone},
		{name: "cookie", cookie: tok, wantMethod: MethodCookie, wantUser: "alice"},
		{name: "invalid cookie", cookie: "nope", wantMethod: MethodNone},
		{name: "bearer", bearer: tok, wantMethod: MethodBearer, wantUser: "alice"},
		// An invalid Bearer token does not fall back to the cookie.
		{name: "invalid bearer with cookie", bearer: "ghpr_bad", cookie: tok, wantMethod: MethodNone},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", "/", nil)
			if tc.bearer != "" {
				req.Header.Set("Authorization", "Bearer "+tc.bearer)
			}
			if tc.cookie != "" {
				req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: tc.cookie})
			}
			s, m := h.Authenticate(req)
			if m != tc.wantMethod {
				t.Errorf("method = %v, want %v", m, tc.wantMethod)
			}
			got := ""
			if s != nil {
				got = s.Username
			}
			if got != tc.wantUser {
				t.Errorf("user = %q, want %q", got, tc.wantUser)
			}
		})
	}
}

// Unauthenticated unsafe requests without browser headers (webhook
// deliveries) pass; with a cross-site header they do not.
func TestCSRF_UnauthenticatedPost(t *testing.T) {
	_, srv, _ := newCSRFTestHandler(t)
	req := httptest.NewRequest("POST", "/hook", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)
	if w.Code != http.StatusAccepted {
		t.Fatalf("status = %d", w.Code)
	}

	req = httptest.NewRequest("POST", "/hook", nil)
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	w = httptest.NewRecorder()
	srv.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("cross-site status = %d", w.Code)
	}
}

// A refusal logs one csrf_rejected line with the request's facts and no
// credential values, and increments the counter.
func TestCSRF_RefusalLogAndMetric(t *testing.T) {
	h, srv, logs := newCSRFTestHandler(t)
	cookie := mustCreateSession(t, h, "user-1", "alice", "user")

	for _, tc := range []struct {
		reason  string
		headers map[string]string
		want    []string
	}{
		{
			reason:  "cross_origin",
			headers: map[string]string{"Sec-Fetch-Site": "cross-site", "Origin": "https://evil.example.net"},
			want:    []string{"sec_fetch_site=cross-site", "origin=https://evil.example.net"},
		},
		{reason: "missing_header", want: []string{`sec_fetch_site=""`, `origin=""`}},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			logs.Reset()
			before := csrfRejected(t, tc.reason)
			req := httptest.NewRequest("POST", "/api/tokens", nil)
			req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: cookie})
			for k, v := range tc.headers {
				req.Header.Set(k, v)
			}
			srv.ServeHTTP(httptest.NewRecorder(), req)

			out := logs.String()
			if n := strings.Count(out, "csrf_rejected"); n != 1 {
				t.Fatalf("csrf_rejected lines = %d, log:\n%s", n, out)
			}
			for _, want := range append(tc.want, "method=POST", "path=/api/tokens", "reason="+tc.reason, "has_cookie=true", "has_bearer=false") {
				if !strings.Contains(out, want) {
					t.Errorf("log missing %q:\n%s", want, out)
				}
			}
			if strings.Contains(out, cookie) {
				t.Errorf("log contains the cookie value:\n%s", out)
			}
			if got := csrfRejected(t, tc.reason); got != before+1 {
				t.Errorf("counter = %v, want %v", got, before+1)
			}
		})
	}
}

// The device decision handler, which reads the session itself, applies the
// same check.
func TestDeviceDecision_CSRF(t *testing.T) {
	for _, tc := range []struct {
		name           string
		site           string
		wantStatus     int
		wantStatusInDB string
	}{
		{name: "cross-site", site: "cross-site", wantStatus: http.StatusForbidden, wantStatusInDB: database.DeviceAuthStatusPending},
		{name: "same-site", site: "same-site", wantStatus: http.StatusForbidden, wantStatusInDB: database.DeviceAuthStatusPending},
		{name: "no header", wantStatus: http.StatusForbidden, wantStatusInDB: database.DeviceAuthStatusPending},
		{name: "same-origin", site: "same-origin", wantStatus: http.StatusOK, wantStatusInDB: database.DeviceAuthStatusApproved},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.Config{Server: config.ServerConfig{BaseURL: "https://ghp.example.com"}}
			h := NewHandler(cfg, newTestStore(t), nil, slog.Default())
			ds := runDeviceStart(t, h)
			sess := mustCreateSession(t, h, "user-1", "alice", "user")

			form := url.Values{"user_code": {ds.UserCode}, "action": {"approve"}}
			req := httptest.NewRequest("POST", "/cli/auth/decision", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if tc.site != "" {
				req.Header.Set("Sec-Fetch-Site", tc.site)
			}
			req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: sess})
			w := httptest.NewRecorder()
			h.handleDeviceDecision(w, req)
			if w.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d (body %s)", w.Code, tc.wantStatus, w.Body.String())
			}
			da, err := h.store.GetDeviceAuthByUserCode(context.Background(), normaliseUserCode(ds.UserCode))
			if err != nil {
				t.Fatal(err)
			}
			if da.Status != tc.wantStatusInDB {
				t.Errorf("device status = %q, want %q", da.Status, tc.wantStatusInDB)
			}
		})
	}
}

func csrfRejected(t *testing.T, reason string) float64 {
	t.Helper()
	var m dto.Metric
	if err := metrics.CSRFRejectedTotal.WithLabelValues(reason).Write(&m); err != nil {
		t.Fatal(err)
	}
	return m.GetCounter().GetValue()
}
