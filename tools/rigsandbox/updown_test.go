//go:build unix

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// sandboxEnv runs the built rigsandbox with a controlled environment.
type sandboxEnv struct {
	t        *testing.T
	bin      string
	fakeGHP  string
	base     string // outside the temporary root
	tmpRoot  string // TMPDIR for the sandbox
	home     string
	state    string
	extraEnv []string
}

func goTool() string { return filepath.Join(runtime.GOROOT(), "bin", "go") }

func newSandboxEnv(t *testing.T) *sandboxEnv {
	t.Helper()
	base := t.TempDir()
	e := &sandboxEnv{t: t, base: base, tmpRoot: filepath.Join(base, "tmp"), home: filepath.Join(base, "home"),
		bin: filepath.Join(base, "rigsandbox"), fakeGHP: filepath.Join(base, "fakeghp")}
	e.state = filepath.Join(e.tmpRoot, "ghp-rig", "sandbox.json")
	must(t, os.MkdirAll(e.tmpRoot, 0o700))
	must(t, os.MkdirAll(e.home, 0o700))
	for _, b := range [][2]string{{e.bin, "."}, {e.fakeGHP, "./testdata/fakeghp"}} {
		cmd := exec.Command(goTool(), "build", "-o", b[0], b[1])
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build %s: %v\n%s", b[1], err, out)
		}
	}
	return e
}

func (e *sandboxEnv) run(args ...string) (int, string, string) {
	e.t.Helper()
	cmd := exec.Command(e.bin, args...)
	cmd.Dir = e.base
	var env []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "GHP_") && !strings.HasPrefix(kv, "RIG_SANDBOX_") && !strings.HasPrefix(kv, "TMPDIR=") && !strings.HasPrefix(kv, "HOME=") {
			env = append(env, kv)
		}
	}
	cmd.Env = append(append(env, "TMPDIR="+e.tmpRoot, "HOME="+e.home, "RIG_SANDBOX_STATE="+e.state), e.extraEnv...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	code := 0
	if err != nil {
		code = exitCode(err)
	}
	return code, out.String(), errb.String()
}

// assertNothingStarted checks a refused up left no sandbox behind.
func (e *sandboxEnv) assertNothingStarted() {
	e.t.Helper()
	entries, _ := os.ReadDir(e.tmpRoot)
	for _, en := range entries {
		if strings.HasPrefix(en.Name(), "ghp-rig-sandbox-") {
			e.t.Fatalf("a refused up left %s", en.Name())
		}
	}
	if _, err := os.Stat(e.state); err == nil {
		e.t.Fatal("a refused up recorded a sandbox")
	}
}

func TestUpDown(t *testing.T) {
	if testing.Short() {
		t.Skip("builds binaries and starts processes")
	}
	e := newSandboxEnv(t)
	gh, ghSrv := newFakeGitHub(t)
	appFile, denyFile := writeAppFiles(t, e.base)
	common := []string{"--ghp-binary", e.fakeGHP, "--github-api", ghSrv.URL, "--github-web", ghSrv.URL, "--scoperig", filepath.Join(e.base, "no-scoperig")}

	t.Run("refusals", func(t *testing.T) {
		denyApp := filepath.Join(e.base, "deny-app")
		must(t, os.WriteFile(denyApp, []byte("# permanent\n4242\n"), 0o600))
		denyClient := filepath.Join(e.base, "deny-client")
		must(t, os.WriteFile(denyClient, []byte("9999, "+testClientID+"  # the main app\n"), 0o600))
		ghpConfDir := filepath.Join(e.home, ".config", "ghp")
		must(t, os.MkdirAll(ghpConfDir, 0o700))
		b, _ := os.ReadFile(appFile)
		inGHPConfig := filepath.Join(ghpConfDir, "app.json")
		must(t, os.WriteFile(inGHPConfig, b, 0o600))
		cases := []struct {
			name string
			env  []string
			args []string
			want string
		}{
			{"deny-listed app ID", nil, []string{"--app", appFile, "--deny-list", denyApp}, "App ID 4242 is on the deny-list"},
			{"deny-listed client ID", nil, []string{"--app", appFile, "--deny-list", denyClient}, "client ID is on the deny-list"},
			{"no deny-list", nil, []string{"--app", appFile, "--deny-list", filepath.Join(e.base, "missing")}, "deny-list"},
			{"non-temporary directory", nil, []string{"--app", appFile, "--deny-list", denyFile, "--workdir", filepath.Join(e.base, "not-temp")}, "is not under the temporary directory"},
			{"dev mode", []string{"GHP_DEV_MODE=true"}, []string{"--app", appFile, "--deny-list", denyFile}, "dev mode is on"},
			{"app in the ghp config directory", nil, []string{"--app", inGHPConfig, "--deny-list", denyFile}, "normal ghp configuration directory"},
		}
		for _, c := range cases {
			e.extraEnv = c.env
			code, _, stderr := e.run(append(append([]string{"up"}, common...), c.args...)...)
			e.extraEnv = nil
			if code == 0 || !strings.Contains(stderr, c.want) {
				t.Errorf("%s: exit %d, stderr %q; want refusal %q", c.name, code, stderr, c.want)
			}
			e.assertNothingStarted()
		}
		if _, err := os.Stat(filepath.Join(e.base, "not-temp")); err == nil {
			t.Error("the refused non-temporary directory was created")
		}
	})

	// The operator's GHP_* settings never reach the sandbox's ghp.
	e.extraEnv = []string{"GHP_DATABASE_DSN=" + filepath.Join(e.base, "permanent.db"), "GHP_METRICS_ENABLED=true"}
	code, stdout, stderr := e.run(append(append([]string{"up"}, common...), "--app", appFile, "--deny-list", denyFile)...)
	e.extraEnv = nil
	if code != 0 {
		t.Fatalf("up: exit %d\n%s\n%s", code, stdout, stderr)
	}
	ptr, err := readPointer(e.state)
	must(t, err)
	t.Cleanup(func() { stop(ptr.ShimPID, time.Second); stop(ptr.GHPPID, time.Second) })
	if in, _ := within(ptr.Workdir, e.tmpRoot); !in {
		t.Fatalf("workdir %s is not under %s", ptr.Workdir, e.tmpRoot)
	}
	if !strings.Contains(stdout, "GHP_RIG_CA_FILE="+ptr.CAFile) || !strings.Contains(stdout, "GHP_SERVER_URL="+ptr.ServerURL) {
		t.Fatalf("up output lacks the URL or CA:\n%s", stdout)
	}
	if _, err := os.Stat(filepath.Join(ptr.Workdir, "ghp.db")); err != nil {
		t.Fatalf("database not in the sandbox directory: %v", err)
	}
	if _, err := os.Stat(filepath.Join(e.base, "permanent.db")); err == nil {
		t.Fatal("ghp used the operator's database")
	}

	pem, err := os.ReadFile(ptr.CAFile)
	must(t, err)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pem)
	addr := strings.TrimPrefix(ptr.ServerURL, "https://")
	hc := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		},
	}}
	sess, err := sessionToken(ptr)
	must(t, err)
	call := func(method, rawURL, auth, body string) (int, map[string]any) {
		t.Helper()
		req, err := http.NewRequest(method, rawURL, strings.NewReader(body))
		must(t, err)
		req.Header.Set("Authorization", auth)
		resp, err := hc.Do(req)
		must(t, err)
		defer func() { _ = resp.Body.Close() }()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}
	st, created := call(http.MethodPost, ptr.ServerURL+"/api/tokens", "Bearer "+sess, `{"type":"proxy","repositories":["owner/w"],"scopes":"contents:write","session_id":"scoperig-t"}`)
	if st != http.StatusCreated {
		t.Fatalf("create: %d %v\n%s", st, created, tail(filepath.Join(ptr.Workdir, "shim.log"), 20))
	}
	tok := created["token"].(string)
	st, seen := call(http.MethodGet, ptr.ServerURL+"/api/v3/repos/owner/w", "Bearer "+tok, "")
	if st != 200 || seen["host"] != "api.github.com" || seen["auth"] != "Bearer ghs_fakenative0001" || seen["dev_mode"] != false {
		t.Fatalf("proxied: %d %v", st, seen)
	}
	if env, _ := seen["ghp_env"].([]any); len(env) != 0 {
		t.Fatalf("ghp inherited %v", env)
	}
	// The github.com virtual host, by SNI, with the sandbox CA.
	st, seen = call(http.MethodGet, "https://github.com/owner/w.git/info/refs", "Bearer "+tok, "")
	if st != 200 || seen["host"] != "github.com" || seen["auth"] != "Bearer ghs_fakenative0001" {
		t.Fatalf("github.com vhost: %d %v", st, seen)
	}
	if code, out, errOut := e.run("status"); code != 0 || !strings.Contains(out, `"live": 1`) {
		t.Fatalf("status: %d %s %s", code, out, errOut)
	}
	if code, _, _ := e.run(append(append([]string{"up"}, common...), "--app", appFile, "--deny-list", denyFile)...); code == 0 {
		t.Fatal("a second up started while one is up")
	}

	code, stdout, stderr = e.run("down", "--no-sweep")
	if code != 0 {
		t.Fatalf("down: exit %d\n%s\n%s", code, stdout, stderr)
	}
	if _, err := os.Stat(ptr.Workdir); !os.IsNotExist(err) {
		t.Fatalf("workdir still there: %v", err)
	}
	if _, err := os.Stat(e.state); !os.IsNotExist(err) {
		t.Fatal("sandbox still recorded")
	}
	if alive(ptr.ShimPID) || alive(ptr.GHPPID) {
		t.Fatal("a sandbox process is still running")
	}
	if gh.revokedCount() != 1 {
		t.Fatalf("the shim revoked %d native tokens at GitHub, want 1", gh.revokedCount())
	}
	if code, out, _ := e.run("down"); code != 0 || !strings.Contains(out, "no sandbox is up") {
		t.Fatalf("second down: %d %s", code, out)
	}
}
