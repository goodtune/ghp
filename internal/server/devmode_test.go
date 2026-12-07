package server

import (
	"bytes"
	"context"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	io_prometheus_client "github.com/prometheus/client_model/go"

	"github.com/goodtune/ghp/internal/config"
	"github.com/goodtune/ghp/internal/metrics"
)

func TestIsLocalAddr(t *testing.T) {
	tests := []struct {
		name string
		addr net.Addr
		want bool
	}{
		{"127.0.0.1", &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 8080}, true},
		{"127.0.0.2", &net.TCPAddr{IP: net.ParseIP("127.0.0.2"), Port: 8080}, true},
		{"::1", &net.TCPAddr{IP: net.ParseIP("::1"), Port: 8080}, true},
		{"unix socket", &net.UnixAddr{Name: "/run/ghp.sock", Net: "unix"}, true},
		{"0.0.0.0", &net.TCPAddr{IP: net.IPv4zero, Port: 8080}, false},
		{"::", &net.TCPAddr{IP: net.IPv6unspecified, Port: 8080}, false},
		{"empty IP (all interfaces)", &net.TCPAddr{Port: 8080}, false},
		{"non-loopback", &net.TCPAddr{IP: net.ParseIP("192.0.2.10"), Port: 8080}, false},
		{"IPv4-mapped loopback", &net.TCPAddr{IP: net.ParseIP("::ffff:127.0.0.1"), Port: 8080}, true},
		{"nil", nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isLocalAddr(tt.addr); got != tt.want {
				t.Errorf("isLocalAddr(%v) = %v, want %v", tt.addr, got, tt.want)
			}
		})
	}
}

func newDevModeTestServer(listen string, devMode, force bool) (*Server, *bytes.Buffer) {
	var buf bytes.Buffer
	cfg := &config.Config{DevMode: devMode}
	cfg.Server.Listen = listen
	s := New(cfg, "", "test", slog.New(slog.NewTextHandler(&buf, nil)), nil, false)
	s.SetForceDevMode(force)
	return s, &buf
}

// runPlain starts servePlain and reports whether it refused to start. When it
// starts, it is shut down again after a short wait.
func runPlain(t *testing.T, s *Server) error {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.servePlain(ctx, http.NotFoundHandler()) }()
	select {
	case err := <-done:
		return err
	case <-time.After(300 * time.Millisecond):
	}
	cancel()
	select {
	case err := <-done:
		return err
	case <-time.After(10 * time.Second):
		t.Fatal("servePlain did not shut down")
		return nil
	}
}

func TestServePlain_DevModeListenerCheck(t *testing.T) {
	tests := []struct {
		name      string
		listen    string
		devMode   bool
		force     bool
		wantErr   bool
		wantLogEr bool // an Error-level dev_mode_non_loopback_listener line
	}{
		{name: "dev mode refuses wildcard", listen: "0.0.0.0:0", devMode: true, wantErr: true},
		{name: "dev mode refuses empty host", listen: ":0", devMode: true, wantErr: true},
		{name: "dev mode starts with --force-dev-mode", listen: "0.0.0.0:0", devMode: true, force: true, wantLogEr: true},
		{name: "dev mode starts on loopback", listen: "127.0.0.1:0", devMode: true},
		{name: "dev mode off is unaffected", listen: "0.0.0.0:0"},
		{name: "force without dev mode", listen: "0.0.0.0:0", force: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, logs := newDevModeTestServer(tt.listen, tt.devMode, tt.force)
			err := runPlain(t, s)
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected servePlain to refuse to start")
				}
				if !strings.Contains(err.Error(), "--force-dev-mode") || !strings.Contains(err.Error(), "non-loopback address") {
					t.Errorf("error should name the address and the flag; got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("servePlain: %v", err)
			}
			gotLog := strings.Contains(logs.String(), "level=ERROR msg=dev_mode_non_loopback_listener")
			if gotLog != tt.wantLogEr {
				t.Errorf("error log line present = %v, want %v; logs:\n%s", gotLog, tt.wantLogEr, logs.String())
			}
		})
	}
}

func TestServePlain_DevModeUnixSocket(t *testing.T) {
	sock := t.TempDir() + "/ghp.sock"
	s, _ := newDevModeTestServer("unix://"+sock, true, false)
	if err := runPlain(t, s); err != nil {
		t.Fatalf("dev mode on a unix socket should start: %v", err)
	}
}

// TestServeTLS_DevModeListenerCheck covers the HTTPS listener.
func TestServeTLS_DevModeListenerCheck(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := generateTestCert(t, dir, "ghp.test")
	tests := []struct {
		name    string
		listen  string
		force   bool
		wantErr bool
	}{
		{name: "refuses wildcard", listen: "0.0.0.0:0", wantErr: true},
		{name: "starts with --force-dev-mode", listen: "0.0.0.0:0", force: true},
		{name: "starts on loopback", listen: "127.0.0.1:0"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, _ := newDevModeTestServer("", true, tt.force)
			s.cfg.Server.HTTPSListen = tt.listen
			s.cfg.TLS.Certificates = []config.CertificateConfig{{CertFile: certFile, KeyFile: keyFile}}

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- s.serveTLS(ctx, http.NotFoundHandler()) }()
			var err error
			select {
			case err = <-done:
			case <-time.After(300 * time.Millisecond):
				cancel()
				err = <-done
			}
			if tt.wantErr {
				if err == nil || !strings.Contains(err.Error(), "--force-dev-mode") {
					t.Fatalf("expected refusal naming --force-dev-mode, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("serveTLS: %v", err)
			}
		})
	}
}

func TestRun_ForceWithoutDevModeWarns(t *testing.T) {
	// Run fails early on a bad database driver, after the warning.
	s, logs := newDevModeTestServer("127.0.0.1:0", false, true)
	s.cfg.Database.Driver = "sqlite"
	s.cfg.Database.DSN = t.TempDir() + "/nonexistent/dir/ghp.db"
	_ = s.Run(context.Background())
	if !strings.Contains(logs.String(), "force_dev_mode_without_dev_mode") {
		t.Errorf("expected a warning when --force-dev-mode is set without dev mode; logs:\n%s", logs.String())
	}
}

func TestRun_SetsDevModeForcedGauge(t *testing.T) {
	for _, force := range []bool{true, false} {
		s, _ := newDevModeTestServer("127.0.0.1:0", true, force)
		s.cfg.Database.Driver = "sqlite"
		s.cfg.Database.DSN = t.TempDir() + "/nonexistent/dir/ghp.db"
		_ = s.Run(context.Background())
		want := 0.0
		if force {
			want = 1
		}
		if got := gaugeValue(t, metrics.DevModeForced); got != want {
			t.Errorf("force=%v: ghp_dev_mode_forced = %v, want %v", force, got, want)
		}
		if got := gaugeValue(t, metrics.DevModeEnabled); got != 1 {
			t.Errorf("force=%v: ghp_dev_mode_enabled = %v, want 1", force, got)
		}
	}
}

func gaugeValue(t *testing.T, g prometheus.Gauge) float64 {
	t.Helper()
	var m io_prometheus_client.Metric
	if err := g.Write(&m); err != nil {
		t.Fatal(err)
	}
	return m.GetGauge().GetValue()
}
