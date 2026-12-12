package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"gopkg.in/yaml.v3"
)

// markerFile marks a directory the sandbox made, so down deletes only those.
const markerFile = ".ghp-rig-sandbox"

// reportsDir is where run writes reports, as the rig's documentation says.
const reportsDir = "/tmp/ghp-rig/reports"

const defaultCallbackPort = 18411

// appConfig is the operator's file naming the spike-only GitHub App. The
// secrets stay in the files it names; nothing is read from ghp's own config.
type appConfig struct {
	Mode             string `json:"mode"`
	Name             string `json:"name"`
	AppID            int64  `json:"app_id"`
	ClientID         string `json:"client_id"`
	ClientSecretFile string `json:"client_secret_file"`
	PrivateKeyFile   string `json:"private_key_file"`
	InstallationID   int64  `json:"installation_id"`
	Account          string `json:"account"`
	Login            string `json:"login"`
	CallbackPort     int    `json:"callback_port"`
}

// state is the running sandbox, kept in <workdir>/sandbox.json.
type state struct {
	Workdir        string `json:"workdir"`
	Mode           string `json:"mode"`
	Ref            string `json:"ref"`
	Commit         string `json:"commit"`
	ServerURL      string `json:"server_url"`
	CAFile         string `json:"ca_file"`
	CertFile       string `json:"cert_file"`
	KeyFile        string `json:"key_file"`
	SessionFile    string `json:"session_file"`
	UserFile       string `json:"user_file"`
	AppFile        string `json:"app_file"`
	GitHubAPI      string `json:"github_api"`
	GitHubWeb      string `json:"github_web"`
	AppRecordID    string `json:"app_record_id"`
	InstallationID int64  `json:"installation_id"`
	ShimPort       int    `json:"shim_port"`
	GHPPort        int    `json:"ghp_port"`
	CallbackPort   int    `json:"callback_port"`
	GHPPID         int    `json:"ghp_pid"`
	ShimPID        int    `json:"shim_pid"`
	Scoperig       string `json:"scoperig"`
}

// pointer names the current sandbox's directory.
type pointer struct {
	Workdir string `json:"workdir"`
}

func defaultStatePath() string {
	if p := os.Getenv("RIG_SANDBOX_STATE"); p != "" {
		return p
	}
	return filepath.Join(os.TempDir(), "ghp-rig", "sandbox.json")
}

func defaultDenyList() string {
	if p := os.Getenv("RIG_SANDBOX_DENY_LIST"); p != "" {
		return p
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".config", "ghp-rig", "deny-list")
}

// resolve returns p made absolute with symlinks resolved, for the deepest
// existing ancestor (the rest is appended as written).
func resolve(p string) (string, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	rest := ""
	cur := abs
	for {
		if r, err := filepath.EvalSymlinks(cur); err == nil {
			return filepath.Join(r, rest), nil
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return abs, nil
		}
		rest = filepath.Join(filepath.Base(cur), rest)
		cur = parent
	}
}

// within reports whether p is strictly below dir. Both are resolved.
func within(p, dir string) (bool, error) {
	rp, err := resolve(p)
	if err != nil {
		return false, err
	}
	rd, err := resolve(dir)
	if err != nil {
		return false, err
	}
	rel, err := filepath.Rel(rd, rp)
	if err != nil {
		return false, nil
	}
	return rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)), nil
}

// checkWorkdir refuses a sandbox directory that is not below the system
// temporary directory.
func checkWorkdir(workdir, tempRoot string) error {
	ok, err := within(workdir, tempRoot)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("refusing: the sandbox directory %s is not under the temporary directory %s", workdir, tempRoot)
	}
	return nil
}

// checkDevModeEnv refuses when the operator's environment turns dev mode on.
// The sandbox's ghp never inherits GHP_* variables, but a set one says the
// operator expects something the sandbox will not do.
func checkDevModeEnv(getenv func(string) string) error {
	v := strings.TrimSpace(strings.ToLower(getenv("GHP_DEV_MODE")))
	if v == "" {
		return nil
	}
	if b, err := strconv.ParseBool(v); (err == nil && b) || v == "yes" || v == "on" {
		return errors.New("refusing: dev mode is on (GHP_DEV_MODE); unset it")
	}
	return nil
}

// checkDenyList refuses an App whose ID or client ID is in the operator's
// deny-list of permanent apps. The file must exist and live outside the
// repository.
func checkDenyList(path, repoRoot string, appID int64, clientID string) error {
	if path == "" {
		return errors.New("refusing: no deny-list (set --deny-list or RIG_SANDBOX_DENY_LIST)")
	}
	if repoRoot != "" {
		if in, err := within(path, repoRoot); err != nil || in {
			return fmt.Errorf("refusing: the deny-list %s must be kept outside the repository", path)
		}
	}
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("refusing: deny-list: %w", err)
	}
	defer func() { _ = f.Close() }()
	id := strconv.FormatInt(appID, 10)
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line, _, _ := strings.Cut(sc.Text(), "#")
		for _, field := range strings.FieldsFunc(line, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
			if field == id {
				return fmt.Errorf("refusing: App ID %s is on the deny-list of permanent apps", id)
			}
			if clientID != "" && field == clientID {
				return errors.New("refusing: the client ID is on the deny-list of permanent apps")
			}
		}
	}
	return sc.Err()
}

// checkAppConfigPath refuses App settings kept in the operator's normal ghp
// configuration directory.
func checkAppConfigPath(path string) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	if in, _ := within(path, filepath.Join(home, ".config", "ghp")); in {
		return fmt.Errorf("refusing: %s is in the normal ghp configuration directory; keep the spike App's settings apart", path)
	}
	return nil
}

func loadAppConfig(path, modeFlag string) (*appConfig, error) {
	if path == "" {
		return nil, errors.New("--app FILE is required")
	}
	if err := checkAppConfigPath(path); err != nil {
		return nil, err
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("app config: %w", err)
	}
	var c appConfig
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("app config %s: %w", path, err)
	}
	if modeFlag != "" {
		c.Mode = modeFlag
	}
	if c.Mode == "" {
		c.Mode = modeInstallation
	}
	if c.Name == "" {
		c.Name = "rig-sandbox"
	}
	if c.CallbackPort == 0 {
		c.CallbackPort = defaultCallbackPort
	}
	base := filepath.Dir(path)
	for _, p := range []*string{&c.ClientSecretFile, &c.PrivateKeyFile} {
		if *p != "" && !filepath.IsAbs(*p) {
			*p = filepath.Join(base, *p)
		}
	}
	switch {
	case c.AppID <= 0:
		return nil, errors.New("app config: app_id must be a positive integer")
	case c.ClientID == "":
		return nil, errors.New("app config: client_id is required")
	}
	switch c.Mode {
	case modeInstallation:
		if c.InstallationID <= 0 || c.PrivateKeyFile == "" {
			return nil, errors.New("app config: installation mode needs installation_id and private_key_file")
		}
	case modeUser:
		if c.ClientSecretFile == "" || c.Account == "" {
			return nil, errors.New("app config: user mode needs client_secret_file and account (the default target)")
		}
	default:
		return nil, fmt.Errorf("mode must be %s or %s", modeInstallation, modeUser)
	}
	return &c, nil
}

// newGitHub reads the App's secrets from the files the app config names.
func newGitHub(c *appConfig, api, web string) (*gitHub, error) {
	g := &gitHub{api: strings.TrimRight(api, "/"), web: strings.TrimRight(web, "/"), appID: c.AppID, clientID: c.ClientID,
		hc: &http.Client{Timeout: 30 * time.Second}, now: time.Now}
	if c.PrivateKeyFile != "" {
		b, err := os.ReadFile(c.PrivateKeyFile)
		if err != nil {
			return nil, fmt.Errorf("private key: %w", err)
		}
		if g.key, err = parsePrivateKey(b); err != nil {
			return nil, err
		}
	}
	if c.ClientSecretFile != "" {
		b, err := os.ReadFile(c.ClientSecretFile)
		if err != nil {
			return nil, fmt.Errorf("client secret: %w", err)
		}
		g.clientSecret = strings.TrimSpace(string(b))
		if g.clientSecret == "" {
			return nil, errors.New("client secret file is empty")
		}
	}
	return g, nil
}

// ghpConfig is the sandbox's ghp configuration: SQLite in the sandbox
// directory, loopback HTTP, no dev mode, and no metrics, OTLP export,
// webhooks (so no NATS or relay) or GitHub App of its own.
type ghpConfig struct {
	Database struct {
		Driver string `yaml:"driver"`
		DSN    string `yaml:"dsn"`
	} `yaml:"database"`
	Server struct {
		Listen string `yaml:"listen"`
	} `yaml:"server"`
	EncryptionKey string `yaml:"encryption_key"`
	DevMode       bool   `yaml:"dev_mode"`
	Metrics       struct {
		Enabled bool `yaml:"enabled"`
	} `yaml:"metrics"`
	OTEL struct {
		Enabled bool `yaml:"enabled"`
	} `yaml:"otel"`
	Webhooks struct {
		Enabled bool `yaml:"enabled"`
	} `yaml:"webhooks"`
	GitHub struct {
		ClientID     string `yaml:"client_id"`
		ClientSecret string `yaml:"client_secret"`
	} `yaml:"github"`
	Cache struct {
		StoragePath string `yaml:"storage_path"`
	} `yaml:"cache"`
	Logging struct {
		Output string `yaml:"output"`
		Level  string `yaml:"level"`
	} `yaml:"logging"`
}

func newGHPConfig(workdir string, port int) ghpConfig {
	var c ghpConfig
	c.Database.Driver = "sqlite"
	c.Database.DSN = filepath.Join(workdir, "ghp.db")
	c.Server.Listen = net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	c.EncryptionKey = randHex(32)
	c.GitHub.ClientID = "rig-sandbox-none"
	c.GitHub.ClientSecret = "rig-sandbox-none"
	c.Cache.StoragePath = filepath.Join(workdir, "cache")
	c.Logging.Output = "stdout"
	c.Logging.Level = "info"
	return c
}

// checkGHPConfig refuses a ghp configuration whose database is not in the
// sandbox directory, that turns dev mode on, or that listens off loopback.
func checkGHPConfig(c ghpConfig, workdir string) error {
	if c.DevMode {
		return errors.New("refusing: dev mode is on in the sandbox's ghp configuration")
	}
	if c.Database.Driver != "sqlite" {
		return errors.New("refusing: the sandbox's database must be SQLite")
	}
	if !filepath.IsAbs(c.Database.DSN) || strings.ContainsAny(c.Database.DSN, "?:") {
		return fmt.Errorf("refusing: database %q must be a plain absolute file path", c.Database.DSN)
	}
	if in, err := within(c.Database.DSN, workdir); err != nil || !in {
		return fmt.Errorf("refusing: database %s is not under the sandbox directory %s", c.Database.DSN, workdir)
	}
	host, _, err := net.SplitHostPort(c.Server.Listen)
	if err != nil || host != "127.0.0.1" {
		return fmt.Errorf("refusing: ghp must listen on 127.0.0.1, not %q", c.Server.Listen)
	}
	if c.Metrics.Enabled || c.OTEL.Enabled || c.Webhooks.Enabled {
		return errors.New("refusing: metrics, OTLP export and webhooks must be off in the sandbox")
	}
	return nil
}

func freePort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer func() { _ = ln.Close() }()
	return ln.Addr().(*net.TCPAddr).Port, nil
}

func repoRoot() string {
	out, err := exec.Command("git", "rev-parse", "--show-toplevel").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func readPointer(path string) (*state, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var p pointer
	if err := json.Unmarshal(b, &p); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	b, err = os.ReadFile(filepath.Join(p.Workdir, "sandbox.json"))
	if err != nil {
		return &state{Workdir: p.Workdir}, nil // partly torn down
	}
	var st state
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

func writeJSONFile(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o600)
}

var shaRE = regexp.MustCompile(`^[0-9a-f]{40}([0-9a-f]{24})?$`)

// buildGHP builds ghp at ref from the repository into dir/bin/ghp.
func buildGHP(ctx context.Context, repo, ref, dir string, log io.Writer) (bin, commit string, err error) {
	out, err := exec.CommandContext(ctx, "git", "-C", repo, "rev-parse", "--verify", "--end-of-options", ref+"^{commit}").Output()
	if err != nil {
		return "", "", fmt.Errorf("ref %q is not a commit in %s", ref, repo)
	}
	commit = strings.TrimSpace(string(out))
	if !shaRE.MatchString(commit) {
		return "", "", fmt.Errorf("unexpected commit id %q", commit)
	}
	src := filepath.Join(dir, "src")
	if err := os.MkdirAll(src, 0o700); err != nil {
		return "", "", err
	}
	archive := exec.CommandContext(ctx, "git", "-C", repo, "archive", "--format=tar", commit)
	untar := exec.CommandContext(ctx, "tar", "-x", "-C", src)
	pipe, err := archive.StdoutPipe()
	if err != nil {
		return "", "", err
	}
	untar.Stdin = pipe
	archive.Stderr, untar.Stderr = log, log
	if err := untar.Start(); err != nil {
		return "", "", err
	}
	if err := archive.Run(); err != nil {
		return "", "", fmt.Errorf("git archive: %w", err)
	}
	if err := untar.Wait(); err != nil {
		return "", "", fmt.Errorf("tar: %w", err)
	}
	bin = filepath.Join(dir, "bin", "ghp")
	build := exec.CommandContext(ctx, "go", "build", "-trimpath", "-ldflags", "-X main.version=rig-sandbox-"+commit[:12], "-o", bin, "./cmd/ghp")
	build.Dir = src
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	build.Stdout, build.Stderr = log, log
	if err := build.Run(); err != nil {
		return "", "", fmt.Errorf("go build ghp at %s: %w", commit[:12], err)
	}
	return bin, commit, nil
}

func tail(path string, n int) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

func caClient(caFile string) (*http.Client, error) {
	pem, err := os.ReadFile(caFile)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("CA file has no certificate")
	}
	return &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}, nil
}

func waitFor(ctx context.Context, pid int, check func() bool) bool {
	for ctx.Err() == nil {
		if check() {
			return true
		}
		if !alive(pid) {
			return false
		}
		time.Sleep(100 * time.Millisecond)
	}
	return false
}

// passEnv are the operator's variables a sandbox process keeps: the trust
// store and the outbound proxy, which it needs to reach GitHub. Nothing
// else is inherited, and no GHP_* variable.
var passEnv = []string{"PATH", "SSL_CERT_FILE", "SSL_CERT_DIR", "HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "NO_PROXY", "no_proxy"}

func processEnv(workdir string) []string {
	env := []string{"HOME=" + filepath.Join(workdir, "home"), "TMPDIR=" + filepath.Join(workdir, "tmp")}
	for _, k := range passEnv {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	return env
}

func cmdUp(args []string, stdout, stderr io.Writer) (err error) {
	fs := flag.NewFlagSet("up", flag.ContinueOnError)
	fs.SetOutput(stderr)
	ref := fs.String("ref", "", "git ref of ghp to build")
	appFile := fs.String("app", "", "JSON file naming the spike-only GitHub App")
	deny := fs.String("deny-list", defaultDenyList(), "file of permanent App IDs and client IDs, kept outside the repository")
	workdirFlag := fs.String("workdir", "", "sandbox directory (default: a new directory under the temporary directory)")
	modeFlag := fs.String("mode", "", "installation or user (overrides the app file)")
	api := fs.String("github-api", "https://api.github.com", "GitHub API base URL")
	web := fs.String("github-web", "https://github.com", "GitHub web base URL (user authorisation)")
	ghpBin := fs.String("ghp-binary", "", "use this ghp binary instead of building --ref (tests)")
	scoperig := fs.String("scoperig", "", "scoperig binary for run and down (default: ./scoperig in the repository)")
	statePath := fs.String("state", defaultStatePath(), "where the current sandbox is recorded")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *ref == "" && *ghpBin == "" {
		return errors.New("--ref is required")
	}
	if st, err := readPointer(*statePath); err == nil {
		if alive(st.ShimPID) || alive(st.GHPPID) {
			return fmt.Errorf("a sandbox is already up in %s; run rig-sandbox down first", st.Workdir)
		}
		return fmt.Errorf("a stale sandbox is recorded in %s; run rig-sandbox down first", *statePath)
	}
	if err := checkDevModeEnv(os.Getenv); err != nil {
		return err
	}
	app, err := loadAppConfig(*appFile, *modeFlag)
	if err != nil {
		return err
	}
	root := repoRoot()
	if err := checkDenyList(*deny, root, app.AppID, app.ClientID); err != nil {
		return err
	}
	if _, err := newGitHub(app, *api, *web); err != nil {
		return err
	}
	tempRoot := os.TempDir()
	workdir := *workdirFlag
	if workdir != "" {
		if err := checkWorkdir(workdir, tempRoot); err != nil {
			return err
		}
		if entries, err := os.ReadDir(workdir); err == nil && len(entries) > 0 {
			return fmt.Errorf("refusing: %s exists and is not empty", workdir)
		}
		if err := os.MkdirAll(workdir, 0o700); err != nil {
			return err
		}
	} else if workdir, err = os.MkdirTemp(tempRoot, "ghp-rig-sandbox-"); err != nil {
		return err
	}
	if workdir, err = resolve(workdir); err != nil {
		return err
	}
	if err := checkWorkdir(workdir, tempRoot); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(workdir, markerFile), nil, 0o600); err != nil {
		return err
	}
	st := &state{Workdir: workdir, Mode: app.Mode, Ref: *ref, GitHubAPI: *api, GitHubWeb: *web, AppFile: *appFile,
		InstallationID: app.InstallationID, AppRecordID: newUUID(), CallbackPort: app.CallbackPort}
	if st.AppFile, err = filepath.Abs(*appFile); err != nil {
		return err
	}
	defer func() {
		if err != nil {
			stop(st.ShimPID, 10*time.Second)
			stop(st.GHPPID, 10*time.Second)
			_ = os.RemoveAll(workdir)
		}
	}()
	for _, d := range []string{"home", "tmp", "bin"} {
		if err := os.MkdirAll(filepath.Join(workdir, d), 0o700); err != nil {
			return err
		}
	}
	ctx := context.Background()
	bin := *ghpBin
	if bin == "" {
		fmt.Fprintf(stdout, "building ghp at %s ...\n", *ref)
		if bin, st.Commit, err = buildGHP(ctx, root, *ref, workdir, stderr); err != nil {
			return err
		}
	}
	if st.GHPPort, err = freePort(); err != nil {
		return err
	}
	if st.ShimPort, err = freePort(); err != nil {
		return err
	}
	cfg := newGHPConfig(workdir, st.GHPPort)
	if err := checkGHPConfig(cfg, workdir); err != nil {
		return err
	}
	cfgBytes, err := yaml.Marshal(cfg)
	if err != nil {
		return err
	}
	cfgPath := filepath.Join(workdir, "ghp.yaml")
	if err := os.WriteFile(cfgPath, cfgBytes, 0o600); err != nil {
		return err
	}
	// ghp gets a clean environment: no GHP_* variable of the operator's
	// can point it at another database, turn on dev mode or add exports.
	// Only the trust store and proxy settings pass (passEnv).
	ghpEnv := processEnv(workdir)
	ghpLog, err := os.OpenFile(filepath.Join(workdir, "ghp.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = ghpLog.Close() }()
	migrate := exec.Command(bin, "migrate", "--config", cfgPath)
	migrate.Dir, migrate.Env, migrate.Stdout, migrate.Stderr = workdir, ghpEnv, ghpLog, ghpLog
	if err := migrate.Run(); err != nil {
		return fmt.Errorf("ghp migrate: %w\n%s", err, tail(filepath.Join(workdir, "ghp.log"), 20))
	}
	serve := exec.Command(bin, "serve", "--config", cfgPath)
	serve.Dir, serve.Env, serve.Stdout, serve.Stderr = workdir, ghpEnv, ghpLog, ghpLog
	if err := detach(serve); err != nil {
		return fmt.Errorf("start ghp: %w", err)
	}
	st.GHPPID = serve.Process.Pid

	if st.CAFile, st.CertFile, st.KeyFile, err = writeCerts(filepath.Join(workdir, "tls")); err != nil {
		return err
	}
	st.SessionFile = filepath.Join(workdir, "session-token")
	if err := os.WriteFile(st.SessionFile, []byte("ghpr_rigsandbox_"+randHex(20)), 0o600); err != nil {
		return err
	}
	st.UserFile = filepath.Join(workdir, "user-token.json")
	st.ServerURL = fmt.Sprintf("https://127.0.0.1:%d", st.ShimPort)
	st.Scoperig = *scoperig
	if st.Scoperig == "" && root != "" {
		st.Scoperig = filepath.Join(root, "scoperig")
	}
	if err := writeJSONFile(filepath.Join(workdir, "sandbox.json"), st); err != nil {
		return err
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	shimLog, err := os.OpenFile(filepath.Join(workdir, "shim.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = shimLog.Close() }()
	shimCmd := exec.Command(self, "shim", "--workdir", workdir)
	shimCmd.Dir, shimCmd.Stdout, shimCmd.Stderr = workdir, shimLog, shimLog
	shimCmd.Env = processEnv(workdir)
	if err := detach(shimCmd); err != nil {
		return fmt.Errorf("start shim: %w", err)
	}
	st.ShimPID = shimCmd.Process.Pid
	if err := writeJSONFile(filepath.Join(workdir, "sandbox.json"), st); err != nil {
		return err
	}

	wctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	plain := &http.Client{Timeout: 2 * time.Second}
	if !waitFor(wctx, st.GHPPID, func() bool {
		resp, err := plain.Get(fmt.Sprintf("http://127.0.0.1:%d/", st.GHPPort))
		if err == nil {
			_ = resp.Body.Close()
		}
		return err == nil
	}) {
		return fmt.Errorf("ghp did not start:\n%s", tail(filepath.Join(workdir, "ghp.log"), 20))
	}
	hc, err := caClient(st.CAFile)
	if err != nil {
		return err
	}
	if !waitFor(wctx, st.ShimPID, func() bool {
		resp, err := hc.Get(st.ServerURL + "/_rigsandbox/health")
		if err != nil {
			return false
		}
		_ = resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	}) {
		return fmt.Errorf("the shim did not start:\n%s", tail(filepath.Join(workdir, "shim.log"), 20))
	}
	if err := os.MkdirAll(filepath.Dir(*statePath), 0o700); err != nil {
		return err
	}
	if err := writeJSONFile(*statePath, pointer{Workdir: workdir}); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "rig sandbox up (%s mode) in %s\n", st.Mode, workdir)
	fmt.Fprintf(stdout, "  GHP_SERVER_URL=%s\n  GHP_RIG_CA_FILE=%s\n", st.ServerURL, st.CAFile)
	fmt.Fprintf(stdout, "  agent_installation: app_record_id %s, installation_id %d\n", st.AppRecordID, st.InstallationID)
	if st.Mode == modeUser {
		status, err := adminCall(st, http.MethodGet, "status", nil)
		if err == nil {
			if u, _ := status["authorize_url"].(string); u != "" {
				fmt.Fprintf(stdout, "Complete the one user authorisation in a browser:\n  %s\n", u)
			}
		}
	}
	return nil
}

func sessionToken(st *state) (string, error) {
	b, err := os.ReadFile(st.SessionFile)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

func adminCall(st *state, method, cmd string, q url.Values) (map[string]any, error) {
	hc, err := caClient(st.CAFile)
	if err != nil {
		return nil, err
	}
	sess, err := sessionToken(st)
	if err != nil {
		return nil, err
	}
	u := st.ServerURL + "/_rigsandbox/" + cmd
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequest(method, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+sess)
	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("the shim is not reachable: %w", errors.Unwrap(err))
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var out any
	_ = json.Unmarshal(raw, &out)
	m, ok := out.(map[string]any)
	if !ok {
		m = map[string]any{"results": out}
	}
	if resp.StatusCode != http.StatusOK {
		msg, _ := m["message"].(string)
		return m, fmt.Errorf("%s: %d %s", cmd, resp.StatusCode, msg)
	}
	return m, nil
}

func cmdAdmin(cmd string, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	label := fs.String("label", "", "probe label recorded in the shim log (for example after-revoke)")
	statePath := fs.String("state", defaultStatePath(), "where the current sandbox is recorded")
	if err := fs.Parse(args); err != nil {
		return err
	}
	st, err := readPointer(*statePath)
	if err != nil {
		return errors.New("no sandbox is up")
	}
	method, q := http.MethodPost, url.Values{}
	switch cmd {
	case "status":
		method = http.MethodGet
	case "probe":
		if *label != "" {
			q.Set("label", *label)
		}
	}
	out, err := adminCall(st, method, cmd, q)
	if err != nil {
		return err
	}
	b, _ := json.MarshalIndent(out, "", "  ")
	fmt.Fprintln(stdout, string(b))
	return nil
}

// rigEnv is the operator's environment with the sandbox's URL, session and
// CA in place of any GHP_* rig settings it had.
func rigEnv(st *state) ([]string, error) {
	sess, err := sessionToken(st)
	if err != nil {
		return nil, err
	}
	drop := map[string]bool{"GHP_SERVER_URL": true, "GHP_USER_TOKEN": true, "GHP_RIG_CA_FILE": true, "SSL_CERT_FILE": true}
	var env []string
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		if !drop[k] {
			env = append(env, kv)
		}
	}
	return append(env, "GHP_SERVER_URL="+st.ServerURL, "GHP_USER_TOKEN="+sess, "GHP_RIG_CA_FILE="+st.CAFile, "SSL_CERT_FILE="+st.CAFile), nil
}

func exitCode(err error) int {
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	return 1
}

// splitStateFlag takes rig-sandbox's own --state flag out of run's
// arguments, wherever it is, and leaves the rest for scoperig run.
func splitStateFlag(args []string) (statePath string, rest []string, err error) {
	statePath = defaultStatePath()
	rest = []string{}
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--state" || a == "-state":
			if i+1 >= len(args) {
				return "", nil, errors.New("--state needs a value")
			}
			statePath = args[i+1]
			i++
		case strings.HasPrefix(a, "--state=") || strings.HasPrefix(a, "-state="):
			_, statePath, _ = strings.Cut(a, "=")
		default:
			rest = append(rest, a)
		}
	}
	return statePath, rest, nil
}

func cmdRun(args []string, stdout, stderr io.Writer) (int, error) {
	statePath, args, err := splitStateFlag(args)
	if err != nil {
		return 2, err
	}
	st, err := readPointer(statePath)
	if err != nil || st.ServerURL == "" {
		return 1, errors.New("no sandbox is up; run rig-sandbox up first")
	}
	status, err := adminCall(st, http.MethodGet, "status", nil)
	if err != nil {
		return 1, err
	}
	if ok, _ := status["authorised"].(bool); !ok {
		u, _ := status["authorize_url"].(string)
		return 1, fmt.Errorf("the user authorisation is not complete; open:\n  %s", u)
	}
	hasOut := false
	for _, a := range args {
		if a == "--out" || strings.HasPrefix(a, "--out=") {
			hasOut = true
		}
	}
	if !hasOut {
		if err := os.MkdirAll(reportsDir, 0o700); err != nil {
			return 1, err
		}
		args = append(args, "--out", filepath.Join(reportsDir, "sandbox-"+time.Now().UTC().Format("20060102T150405Z")+".json"))
	}
	env, err := rigEnv(st)
	if err != nil {
		return 1, err
	}
	cmd := exec.Command(st.Scoperig, append([]string{"run"}, args...)...)
	cmd.Env, cmd.Stdout, cmd.Stderr = env, stdout, stderr
	if err := cmd.Run(); err != nil {
		return exitCode(err), fmt.Errorf("scoperig run: %w", err)
	}
	return 0, nil
}

func cmdDown(args []string, stdout, stderr io.Writer) (int, error) {
	fs := flag.NewFlagSet("down", flag.ContinueOnError)
	fs.SetOutput(stderr)
	statePath := fs.String("state", defaultStatePath(), "where the current sandbox is recorded")
	noSweep := fs.Bool("no-sweep", false, "skip scoperig sweep (the shim still revokes its tokens)")
	if err := fs.Parse(args); err != nil {
		return 1, err
	}
	st, err := readPointer(*statePath)
	if errors.Is(err, os.ErrNotExist) {
		fmt.Fprintln(stdout, "no sandbox is up")
		return 0, nil
	}
	if err != nil {
		return 1, err
	}
	var problems []string
	if !*noSweep && st.ServerURL != "" && alive(st.ShimPID) {
		if _, serr := os.Stat(st.Scoperig); serr != nil {
			problems = append(problems, "scoperig sweep skipped: no scoperig binary at "+st.Scoperig)
		} else if env, eerr := rigEnv(st); eerr == nil {
			sweep := exec.Command(st.Scoperig, "sweep")
			sweep.Env, sweep.Stdout, sweep.Stderr = env, stdout, stderr
			if err := sweep.Run(); err != nil {
				problems = append(problems, "scoperig sweep failed: "+err.Error())
			}
		}
	}
	// The shim revokes every native token it minted as it stops.
	if stop(st.ShimPID, 90*time.Second) {
		problems = append(problems, "the shim had to be killed; native tokens it held may not be revoked (they expire within an hour)")
	}
	stop(st.GHPPID, 30*time.Second)
	if st.Workdir != "" {
		if _, err := os.Stat(filepath.Join(st.Workdir, markerFile)); err != nil {
			problems = append(problems, "not deleting "+st.Workdir+": no sandbox marker")
		} else if err := checkWorkdir(st.Workdir, os.TempDir()); err != nil {
			problems = append(problems, err.Error())
		} else if err := os.RemoveAll(st.Workdir); err != nil {
			problems = append(problems, err.Error())
		}
	}
	if err := os.Remove(*statePath); err != nil && !errors.Is(err, os.ErrNotExist) {
		problems = append(problems, err.Error())
	}
	if len(problems) > 0 {
		return 1, errors.New(strings.Join(problems, "\n"))
	}
	fmt.Fprintf(stdout, "rig sandbox down; %s deleted\n", st.Workdir)
	return 0, nil
}

// cmdShim is the shim process that rig-sandbox up starts.
func cmdShim(args []string, stderr io.Writer) error {
	fs := flag.NewFlagSet("shim", flag.ContinueOnError)
	workdir := fs.String("workdir", "", "sandbox directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	log := slog.New(slog.NewJSONHandler(stderr, nil))
	b, err := os.ReadFile(filepath.Join(*workdir, "sandbox.json"))
	if err != nil {
		return err
	}
	var st state
	if err := json.Unmarshal(b, &st); err != nil {
		return err
	}
	app, err := loadAppConfig(st.AppFile, st.Mode)
	if err != nil {
		return err
	}
	gh, err := newGitHub(app, st.GitHubAPI, st.GitHubWeb)
	if err != nil {
		return err
	}
	sess, err := sessionToken(&st)
	if err != nil {
		return err
	}
	ghpURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", st.GHPPort))
	s := &shim{gh: gh, mode: st.Mode, installationID: st.InstallationID, account: app.Account, login: app.Login,
		session: sess, appRecordID: st.AppRecordID, appName: app.Name, ghp: ghpURL, log: log, now: time.Now,
		transport:    &http.Transport{Proxy: nil, MaxIdleConnsPerHost: 16, DisableCompression: true},
		remintMargin: 5 * time.Minute, userFile: st.UserFile, oauthState: randHex(16),
		tokens: map[string]*handle{}, byValue: map[string]*handle{}}
	ctx := context.Background()
	if gh.key != nil {
		if err := gh.checkApp(ctx); err != nil {
			log.Error("startup_failed", "error", err.Error())
			return err
		}
	}
	if s.mode == modeInstallation {
		acct, err := gh.installationAccount(ctx, s.installationID)
		if err != nil {
			log.Error("startup_failed", "error", err.Error())
			return err
		}
		if s.account != "" && !strings.EqualFold(s.account, acct) {
			err := fmt.Errorf("installation %d is on %s, not %s", s.installationID, acct, s.account)
			log.Error("startup_failed", "error", err.Error())
			return err
		}
		s.account = acct
	}
	if s.login == "" {
		s.login = s.account
	}
	cert, err := tls.LoadX509KeyPair(st.CertFile, st.KeyFile)
	if err != nil {
		return err
	}
	ln, err := tls.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(st.ShimPort)), &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: s, ReadHeaderTimeout: 30 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	var cb *http.Server
	if s.mode == modeUser {
		s.callback = fmt.Sprintf("http://127.0.0.1:%d/callback", st.CallbackPort)
		s.loadParent()
		cln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(st.CallbackPort)))
		if err != nil {
			return fmt.Errorf("callback listener: %w", err)
		}
		cb = &http.Server{Handler: http.HandlerFunc(s.callbackHandler), ReadHeaderTimeout: 30 * time.Second}
		go func() { _ = cb.Serve(cln) }()
	}
	log.Info("shim_ready", "mode", s.mode, "account", s.account, "listen", ln.Addr().String())
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	<-sig
	log.Info("shim_stopping")
	sctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	_ = srv.Shutdown(sctx)
	if cb != nil {
		_ = cb.Shutdown(sctx)
	}
	s.revokeAll(sctx)
	log.Info("shim_stopped")
	return nil
}
