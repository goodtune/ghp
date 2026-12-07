package auth

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/goodtune/ghp/internal/config"
	"github.com/goodtune/ghp/internal/crypto"
)

func newTestLoginHandler(t *testing.T, cfg *config.Config) *Handler {
	t.Helper()
	enc, err := crypto.NewEncryptor(strings.Repeat("ab", 32))
	if err != nil {
		t.Fatal(err)
	}
	cfg.DevMode = true
	return NewHandler(cfg, newTestStore(t), enc, slog.Default())
}

func TestHandleTestLogin_PeerCheck(t *testing.T) {
	tests := []struct {
		name       string
		remoteAddr string
		localAddr  net.Addr // when set, stored as http.LocalAddrContextKey
		header     map[string]string
		ipHeader   string // server.client_ip_header
		force      bool
		want       int
	}{
		{name: "loopback IPv4", remoteAddr: "127.0.0.1:50000", want: http.StatusOK},
		{name: "loopback 127.0.0.2", remoteAddr: "127.0.0.2:50000", want: http.StatusOK},
		{name: "loopback IPv6", remoteAddr: "[::1]:50000", want: http.StatusOK},
		{name: "unix socket peer", remoteAddr: "@", localAddr: &net.UnixAddr{Name: "/tmp/ghp.sock", Net: "unix"}, want: http.StatusOK},
		{name: "unix socket peer empty addr", remoteAddr: "", localAddr: &net.UnixAddr{Name: "/tmp/ghp.sock", Net: "unix"}, want: http.StatusOK},
		{name: "non-loopback peer", remoteAddr: "192.0.2.10:50000", want: http.StatusForbidden},
		{name: "private network peer", remoteAddr: "172.17.0.1:50000", want: http.StatusForbidden},
		{name: "garbage remote addr", remoteAddr: "nonsense", want: http.StatusForbidden},
		{name: "Forwarded header", remoteAddr: "127.0.0.1:50000", header: map[string]string{"Forwarded": "for=192.0.2.10"}, want: http.StatusForbidden},
		{name: "X-Forwarded-For header", remoteAddr: "127.0.0.1:50000", header: map[string]string{"X-Forwarded-For": "192.0.2.10"}, want: http.StatusForbidden},
		{name: "X-Real-IP header", remoteAddr: "127.0.0.1:50000", header: map[string]string{"X-Real-IP": "192.0.2.10"}, want: http.StatusForbidden},
		{name: "empty X-Forwarded-For header", remoteAddr: "127.0.0.1:50000", header: map[string]string{"X-Forwarded-For": ""}, want: http.StatusForbidden},
		{name: "forwarding header on unix socket", remoteAddr: "@", localAddr: &net.UnixAddr{Name: "/tmp/ghp.sock", Net: "unix"}, header: map[string]string{"X-Real-IP": "192.0.2.10"}, want: http.StatusForbidden},
		{
			name:       "client_ip_header resolving to loopback is not trusted",
			remoteAddr: "192.0.2.10:50000",
			header:     map[string]string{"CF-Connecting-IP": "127.0.0.1"},
			ipHeader:   "CF-Connecting-IP",
			want:       http.StatusForbidden,
		},
		{name: "forced: non-loopback peer", remoteAddr: "192.0.2.10:50000", force: true, want: http.StatusOK},
		{name: "forced: forwarding header", remoteAddr: "192.0.2.10:50000", header: map[string]string{"X-Forwarded-For": "198.51.100.1"}, force: true, want: http.StatusOK},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &config.Config{}
			cfg.Server.ClientIPHeader = tt.ipHeader
			h := newTestLoginHandler(t, cfg)
			h.SetForceDevMode(tt.force)

			// Go through the routed handler so the rate limiter (which
			// does honour client_ip_header) runs in front, as in production.
			mux := http.NewServeMux()
			h.RegisterRoutes(mux)

			req := httptest.NewRequest("POST", "/auth/test-login", strings.NewReader(`{"username":"alice","role":"admin"}`))
			req.RemoteAddr = tt.remoteAddr
			for k, v := range tt.header {
				req.Header.Set(k, v)
			}
			if tt.localAddr != nil {
				req = req.WithContext(context.WithValue(req.Context(), http.LocalAddrContextKey, tt.localAddr))
			}
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, req)

			if w.Code != tt.want {
				t.Fatalf("got %d, want %d; body: %s", w.Code, tt.want, w.Body.String())
			}
			if tt.want == http.StatusForbidden {
				if ct := w.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
					t.Errorf("Content-Type = %q, want application/json", ct)
				}
				if !strings.Contains(w.Body.String(), `"message"`) || !strings.Contains(w.Body.String(), "--force-dev-mode") {
					t.Errorf("403 body should be a JSON message naming --force-dev-mode; got %s", w.Body.String())
				}
				for _, c := range w.Result().Cookies() {
					if c.Name == SessionCookieName {
						t.Errorf("refused request must not get a session cookie")
					}
				}
			}
		})
	}
}

// TestHandleTestLogin_RealUnixSocket checks the unix-socket rule end to end:
// a request over a real unix socket listener is accepted.
func TestHandleTestLogin_RealUnixSocket(t *testing.T) {
	h := newTestLoginHandler(t, &config.Config{})
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	sock := t.TempDir() + "/ghp.sock"
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Skipf("unix sockets unavailable: %v", err)
	}
	srv := &http.Server{Handler: mux}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })

	client := &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sock)
		},
	}}
	resp, err := client.Post("http://ghp/auth/test-login", "application/json", strings.NewReader(`{"username":"alice"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("unix socket peer: got %d, want 200", resp.StatusCode)
	}
}
