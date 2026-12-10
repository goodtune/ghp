package server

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

	dto "github.com/prometheus/client_model/go"

	"github.com/goodtune/ghp/internal/auth"
	"github.com/goodtune/ghp/internal/config"
	"github.com/goodtune/ghp/internal/metrics"
	"github.com/goodtune/ghp/internal/webhook"
	"github.com/goodtune/ghp/internal/webhook/relay"
)

// newStreamCSRFServer serves the webhook stream, status and ack routes
// behind the real management chain and auth middleware, as server.go and
// api.go wire them, and returns the server, the API and the auth log.
func newStreamCSRFServer(t *testing.T) (*httptest.Server, *API, *webhook.Handler, *syncLog) {
	t.Helper()
	a, h, _ := newWebhookTestAPI(t)
	logs := &syncLog{}
	cfg := &config.Config{Server: config.ServerConfig{BaseURL: "https://ghp.example.com"}}
	a.authHandler = auth.NewHandler(cfg, a.store, nil, slog.New(slog.NewTextHandler(logs, nil)))
	mux := http.NewServeMux()
	mux.Handle("GET /api/webhooks/status", a.authHandler.RequireAdmin(http.HandlerFunc(a.handleWebhookStatus)))
	mux.Handle("GET /api/webhooks/stream", a.authHandler.RequireAdmin(http.HandlerFunc(a.handleWebhookStream)))
	mux.Handle("POST /api/webhooks/stream/ack", a.authHandler.RequireAdmin(http.HandlerFunc(a.handleWebhookStreamAck)))
	srv := httptest.NewServer(managementChain(a.authHandler, mux))
	t.Cleanup(srv.Close)
	return srv, a, h, logs
}

func streamCSRFRejected(t *testing.T, reason string) float64 {
	t.Helper()
	var m dto.Metric
	if err := metrics.CSRFRejectedTotal.WithLabelValues(reason).Write(&m); err != nil {
		t.Fatal(err)
	}
	return m.GetCounter().GetValue()
}

func consumerCount(t *testing.T, a *API) int {
	t.Helper()
	info, err := a.webhooks.bus.Info(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return info.State.Consumers
}

// streamGet opens the stream with the given query and headers. On a 200 it
// returns the SSE events and closes the stream at cancel; otherwise it
// returns the status and body.
func streamGet(t *testing.T, ctx context.Context, srv *httptest.Server, query string, headers map[string]string, cookie string) (int, string, <-chan sseTestEvent) {
	t.Helper()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/api/webhooks/stream?"+query, nil)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if cookie != "" {
		req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: cookie})
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp.StatusCode, string(body), nil
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp.StatusCode, "", sseEvents(resp.Body)
}

func TestWebhookStream_DurableCSRF(t *testing.T) {
	srv, a, _, logs := newStreamCSRFServer(t)
	cookie := a.authHandler.CreateTestSession("user-1", "alice", "admin")
	bearer := a.authHandler.CreateTestSession("user-2", "relay", "admin")

	tests := []struct {
		name       string
		query      string
		headers    map[string]string
		cookie     bool
		wantStatus int
		wantReason string // set on refusals
		wantNewCon int    // durable consumers created
	}{
		{name: "cookie durable cross-site", query: "durable=c1", headers: map[string]string{"Sec-Fetch-Site": "cross-site"}, cookie: true, wantStatus: http.StatusForbidden, wantReason: "cross_origin"},
		{name: "cookie durable same-site", query: "durable=c2", headers: map[string]string{"Sec-Fetch-Site": "same-site"}, cookie: true, wantStatus: http.StatusForbidden, wantReason: "cross_origin"},
		{name: "cookie durable no fetch metadata", query: "durable=c3", cookie: true, wantStatus: http.StatusForbidden, wantReason: "missing_header"},
		{name: "cookie durable Origin only", query: "durable=c4", headers: map[string]string{"Origin": "https://ghp.example.com"}, cookie: true, wantStatus: http.StatusForbidden, wantReason: "missing_header"},
		{name: "cookie durable client-ack cross-site", query: "durable=c5&ack=client", headers: map[string]string{"Sec-Fetch-Site": "cross-site"}, cookie: true, wantStatus: http.StatusForbidden, wantReason: "cross_origin"},
		{name: "cookie durable same-origin", query: "durable=c6", headers: map[string]string{"Sec-Fetch-Site": "same-origin"}, cookie: true, wantStatus: http.StatusOK, wantNewCon: 1},
		{name: "cookie durable none", query: "durable=c7", headers: map[string]string{"Sec-Fetch-Site": "none"}, cookie: true, wantStatus: http.StatusOK, wantNewCon: 1},
		{name: "bearer durable", query: "durable=c8", headers: map[string]string{"Authorization": "Bearer " + bearer}, wantStatus: http.StatusOK, wantNewCon: 1},
		{name: "bearer durable with replayed cookie", query: "durable=c9", headers: map[string]string{"Authorization": "Bearer " + bearer, "Sec-Fetch-Site": "cross-site"}, cookie: true, wantStatus: http.StatusOK, wantNewCon: 1},
		{name: "bearer client-ack durable with replayed cookie", query: "durable=c10&ack=client", headers: map[string]string{"Authorization": "Bearer " + bearer}, cookie: true, wantStatus: http.StatusOK, wantNewCon: 1},
		{name: "cookie ephemeral no headers", query: "", cookie: true, wantStatus: http.StatusOK},
		{name: "bearer ephemeral", query: "", headers: map[string]string{"Authorization": "Bearer " + bearer}, wantStatus: http.StatusOK},
		{name: "no session durable", query: "durable=c11", headers: map[string]string{"Sec-Fetch-Site": "cross-site"}, wantStatus: http.StatusUnauthorized},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			consumers := consumerCount(t, a)
			sessions := sessionCount(a)
			var before float64
			if tc.wantReason != "" {
				before = streamCSRFRejected(t, tc.wantReason)
			}
			c := ""
			if tc.cookie {
				c = cookie
			}
			status, body, _ := streamGet(t, ctx, srv, tc.query, tc.headers, c)
			if status != tc.wantStatus {
				t.Fatalf("status = %d, want %d (body %s)", status, tc.wantStatus, body)
			}
			if tc.wantReason != "" {
				if strings.TrimSpace(body) != `{"message":"cross-origin request refused"}` {
					t.Errorf("body = %q", body)
				}
				if d := streamCSRFRejected(t, tc.wantReason) - before; d != 1 {
					t.Errorf("ghp_csrf_rejected_total{reason=%q} delta = %v, want 1", tc.wantReason, d)
				}
				if !strings.Contains(logs.String(), "reason="+tc.wantReason) {
					t.Errorf("no csrf_rejected log with reason %s:\n%s", tc.wantReason, logs.String())
				}
				if n := sessionCount(a); n != sessions {
					t.Errorf("client-ack sessions = %d, want %d", n, sessions)
				}
			}
			// An ephemeral stream has a consumer of its own while it runs;
			// only durable requests are counted.
			if !strings.Contains(tc.query, "durable=") {
				return
			}
			if got := consumerCount(t, a) - consumers; got != tc.wantNewCon {
				t.Errorf("consumers created = %d, want %d", got, tc.wantNewCon)
			}
		})
	}
	if strings.Contains(logs.String(), cookie) || strings.Contains(logs.String(), bearer) {
		t.Error("csrf_rejected log contains a credential")
	}
}

// A refused cross-origin request must not evict the client-ack session that
// holds the durable.
func TestWebhookStream_DurableCSRFDoesNotEvict(t *testing.T) {
	srv, a, _, _ := newStreamCSRFServer(t)
	cookie := a.authHandler.CreateTestSession("user-1", "alice", "admin")
	bearer := a.authHandler.CreateTestSession("user-1", "alice", "admin")

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	status, body, events := streamGet(t, ctx, srv, "durable=held&ack=client", map[string]string{"Authorization": "Bearer " + bearer}, "")
	if status != http.StatusOK {
		t.Fatalf("holder: status %d: %s", status, body)
	}
	sessionToken(t, nextEvent(t, events, 5*time.Second))
	holder := durableSession(a, "held")
	if holder == nil {
		t.Fatal("no session holds the durable")
	}
	consumers := consumerCount(t, a)

	for _, h := range []map[string]string{{"Sec-Fetch-Site": "cross-site"}, nil} {
		status, body, _ = streamGet(t, ctx, srv, "durable=held&ack=client", h, cookie)
		if status != http.StatusForbidden {
			t.Fatalf("attacker (%v): status %d, want 403: %s", h, status, body)
		}
	}
	if got := durableSession(a, "held"); got != holder || holder.evicted.Load() {
		t.Fatal("the holder's session was evicted by a refused request")
	}
	if n := consumerCount(t, a); n != consumers {
		t.Errorf("consumers = %d, want %d", n, consumers)
	}
	expectNoEvent(t, events, 200*time.Millisecond)
}

// The relay authenticates with a Bearer token, so the durable check lets
// it stream, ack and take over its durable after a reconnect.
func TestRelay_DurableThroughCSRFCheck(t *testing.T) {
	srv, a, h, logs := newStreamCSRFServer(t)
	bearer := a.authHandler.CreateTestSession("user-1", "relay", "admin")
	secret := []byte("app-secret")
	for i, d := range []string{"d-csrf-1", "d-csrf-2"} {
		postDelivery(t, h, secret, "issues", d, `{"n":`+string(rune('1'+i))+`}`)
	}

	var mu sync.Mutex
	var got int
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got++
		mu.Unlock()
	}))
	defer target.Close()

	run := func(count int) {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		var out bytes.Buffer
		err := relay.Run(ctx, relay.Options{
			ServerURL: srv.URL, Token: bearer, Target: target.URL + "/hook",
			Durable: "csrf-relay", From: "all", Count: count,
			Backoff: 10 * time.Millisecond, ReconnectDelay: 10 * time.Millisecond,
		}, &out)
		if err != nil {
			t.Fatalf("relay: %v\n%s", err, out.String())
		}
	}
	acked := ackCounter(t, "acked")
	run(1)
	// A second relay on the same durable resumes after the first ack.
	run(1)
	mu.Lock()
	defer mu.Unlock()
	if got != 2 {
		t.Errorf("target got %d deliveries, want 2", got)
	}
	if d := ackCounter(t, "acked") - acked; d != 2 {
		t.Errorf("acked delta %v, want 2", d)
	}
	if strings.Contains(logs.String(), "csrf_rejected") {
		t.Errorf("relay was refused:\n%s", logs.String())
	}
}
