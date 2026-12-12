package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckGHPConfig(t *testing.T) {
	tmp := t.TempDir()
	workdir := filepath.Join(tmp, "sandbox")
	must(t, os.MkdirAll(workdir, 0o700))
	if err := checkGHPConfig(newGHPConfig(workdir, 1234), workdir); err != nil {
		t.Fatalf("the generated config is refused: %v", err)
	}
	cases := map[string]func(*ghpConfig){
		"is not under the sandbox directory": func(c *ghpConfig) { c.Database.DSN = filepath.Join(tmp, "elsewhere.db") },
		"plain absolute file path":           func(c *ghpConfig) { c.Database.DSN = "file:" + filepath.Join(workdir, "x.db") + "?mode=rwc" },
		"must be SQLite":                     func(c *ghpConfig) { c.Database.Driver = "postgres" },
		"dev mode is on":                     func(c *ghpConfig) { c.DevMode = true },
		"must listen on 127.0.0.1":           func(c *ghpConfig) { c.Server.Listen = ":8080" },
		"must be off":                        func(c *ghpConfig) { c.Metrics.Enabled = true },
	}
	for want, mutate := range cases {
		c := newGHPConfig(workdir, 1234)
		mutate(&c)
		if err := checkGHPConfig(c, workdir); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v", want, err)
		}
	}
}

func TestCheckWorkdir(t *testing.T) {
	root := t.TempDir()
	tmp := filepath.Join(root, "tmp")
	must(t, os.MkdirAll(tmp, 0o700))
	if err := checkWorkdir(filepath.Join(tmp, "a", "b"), tmp); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(tmp, "escape")
	must(t, os.Symlink(root, link))
	for _, p := range []string{tmp, root, filepath.Join(tmp, ".."), filepath.Join(link, "x")} {
		if err := checkWorkdir(p, tmp); err == nil {
			t.Errorf("%s accepted", p)
		}
	}
}

func TestCheckDevModeEnv(t *testing.T) {
	for v, refused := range map[string]bool{"": false, "false": false, "0": false, "true": true, "1": true, "YES": true, "on": true} {
		err := checkDevModeEnv(func(string) string { return v })
		if (err != nil) != refused {
			t.Errorf("GHP_DEV_MODE=%q: %v", v, err)
		}
	}
}

func TestCheckDenyList(t *testing.T) {
	dir := t.TempDir()
	repo := filepath.Join(dir, "repo")
	must(t, os.MkdirAll(repo, 0o700))
	list := filepath.Join(dir, "deny")
	must(t, os.WriteFile(list, []byte("# permanent apps\n111,Iv23main\n42424 # another\n"), 0o600))
	if err := checkDenyList(list, repo, 4242, "Iv23spike"); err != nil {
		t.Fatalf("spike app refused: %v", err)
	}
	if err := checkDenyList(list, repo, 42424, "Iv23spike"); err == nil {
		t.Error("deny-listed app ID accepted")
	}
	if err := checkDenyList(list, repo, 4242, "Iv23main"); err == nil {
		t.Error("deny-listed client ID accepted")
	}
	inRepo := filepath.Join(repo, "deny")
	must(t, os.WriteFile(inRepo, nil, 0o600))
	if err := checkDenyList(inRepo, repo, 4242, "Iv23spike"); err == nil || !strings.Contains(err.Error(), "outside the repository") {
		t.Errorf("deny-list in the repository: %v", err)
	}
	if err := checkDenyList("", repo, 4242, "x"); err == nil {
		t.Error("no deny-list accepted")
	}
}

func TestSplitStateFlag(t *testing.T) {
	t.Setenv("RIG_SANDBOX_STATE", "/default.json")
	cases := []struct {
		args      []string
		state     string
		remaining []string
	}{
		{[]string{"--only", "A*"}, "/default.json", []string{"--only", "A*"}},
		{[]string{"--state", "/x.json", "--only", "A*"}, "/x.json", []string{"--only", "A*"}},
		{[]string{"--skip-known", "--state=/y.json"}, "/y.json", []string{"--skip-known"}},
		{[]string{"-state", "/z.json"}, "/z.json", []string{}},
	}
	for _, c := range cases {
		state, rest, err := splitStateFlag(c.args)
		if err != nil || state != c.state || strings.Join(rest, " ") != strings.Join(c.remaining, " ") {
			t.Errorf("%v: %q %v %v", c.args, state, rest, err)
		}
	}
	if _, _, err := splitStateFlag([]string{"--state"}); err == nil {
		t.Error("--state without a value accepted")
	}
}
