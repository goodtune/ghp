package web

import (
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/goodtune/ghp/internal/auth"
	"github.com/goodtune/ghp/internal/config"
	"github.com/goodtune/ghp/internal/crypto"
)

const devModeBannerText = "Dev mode is on: anyone who can reach this server can sign in as any user, including admin. Never run dev mode in production."

// newDevModeTestHandler builds a web.Handler whose dev mode banner setting is
// devMode. The auth handler always runs in dev mode so that tests can sign in
// through /auth/test-login.
func newDevModeTestHandler(t *testing.T, devMode bool) (*Handler, *http.ServeMux) {
	t.Helper()
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	enc, err := crypto.NewEncryptor(key)
	if err != nil {
		t.Fatal(err)
	}
	ah := auth.NewHandler(&config.Config{DevMode: true}, newTestAuthStore(t), enc, slog.Default())
	h := NewHandler(ah, newTestAuthStore(t), devMode, "dev", slog.Default())
	mux := http.NewServeMux()
	ah.RegisterRoutes(mux)
	h.RegisterRoutes(mux)
	return h, mux
}

func signIn(t *testing.T, mux *http.ServeMux, role string) []*http.Cookie {
	t.Helper()
	req := httptest.NewRequest("POST", "/auth/test-login",
		strings.NewReader(`{"username":"alice","role":"`+role+`"}`))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "127.0.0.1:40000" // test-login only answers loopback peers
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("test-login: got %d; body: %s", rr.Code, rr.Body.String())
	}
	return rr.Result().Cookies()
}

// TestDevModeBanner checks that every page shows the dev mode banner while
// dev mode is on, and that none shows it otherwise (#400).
func TestDevModeBanner(t *testing.T) {
	pages := []struct {
		name    string
		path    string
		role    string // empty: not signed in
		devOnly bool   // the page exists only in dev mode
	}{
		{name: "login", path: "/login"},
		{name: "dev admin login", path: "/admin", devOnly: true},
		{name: "dashboard", path: "/", role: "user"},
		{name: "admin", path: "/admin", role: "admin"},
	}
	for _, p := range pages {
		for _, devMode := range []bool{true, false} {
			if p.devOnly && !devMode {
				continue
			}
			name := p.name + "/dev_mode_off"
			if devMode {
				name = p.name + "/dev_mode_on"
			}
			t.Run(name, func(t *testing.T) {
				_, mux := newDevModeTestHandler(t, devMode)
				req := httptest.NewRequest("GET", p.path, nil)
				if p.role != "" {
					for _, c := range signIn(t, mux, p.role) {
						req.AddCookie(c)
					}
				}
				rr := httptest.NewRecorder()
				mux.ServeHTTP(rr, req)
				if rr.Code != http.StatusOK {
					t.Fatalf("GET %s: got %d, want 200", p.path, rr.Code)
				}
				body := rr.Body.String()
				hasBanner := strings.Contains(body, devModeBannerText) &&
					strings.Contains(body, `id="dev-mode-banner"`)
				if devMode && !hasBanner {
					t.Errorf("GET %s in dev mode: banner missing", p.path)
				}
				if !devMode && (strings.Contains(body, "dev-mode-banner") || strings.Contains(body, devModeBannerText)) {
					t.Errorf("GET %s without dev mode: banner rendered", p.path)
				}
			})
		}
	}
}

// TestEveryPageIncludesDevModeBanner guards future pages: each page template
// must include the shared dev-mode-banner block so that none can leave the
// warning out (#400). Files starting with "_" are partials, not pages.
func TestEveryPageIncludesDevModeBanner(t *testing.T) {
	names, err := fs.Glob(templateFS, "templates/*.html")
	if err != nil {
		t.Fatal(err)
	}
	pages := 0
	for _, name := range names {
		base := name[strings.LastIndex(name, "/")+1:]
		if strings.HasPrefix(base, "_") {
			continue
		}
		pages++
		b, err := fs.ReadFile(templateFS, name)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), `{{ template "dev-mode-banner" . }}`) {
			t.Errorf("%s does not include {{ template \"dev-mode-banner\" . }}", name)
		}
	}
	if pages == 0 {
		t.Fatal("no page templates found")
	}
}
