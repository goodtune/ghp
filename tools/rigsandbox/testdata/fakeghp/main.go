// Command fakeghp stands in for ghp in the rig sandbox's up/down test. It
// accepts "migrate" and "serve --config FILE", listens where the config
// says, and echoes each request with what it was started with.
package main

import (
	"encoding/json"
	"net/http"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

func main() {
	if len(os.Args) < 4 || os.Args[2] != "--config" {
		os.Exit(2)
	}
	b, err := os.ReadFile(os.Args[3])
	if err != nil {
		os.Exit(3)
	}
	var cfg struct {
		Database struct {
			DSN string `yaml:"dsn"`
		} `yaml:"database"`
		Server struct {
			Listen string `yaml:"listen"`
		} `yaml:"server"`
		DevMode bool `yaml:"dev_mode"`
	}
	if err := yaml.Unmarshal(b, &cfg); err != nil {
		os.Exit(4)
	}
	switch os.Args[1] {
	case "migrate":
		if err := os.WriteFile(cfg.Database.DSN, []byte("fake"), 0o600); err != nil {
			os.Exit(5)
		}
		return
	case "serve":
	default:
		os.Exit(2)
	}
	var ghpEnv []string
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "GHP_") {
			ghpEnv = append(ghpEnv, kv)
		}
	}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"host": r.Host, "path": r.URL.Path, "auth": r.Header.Get("Authorization"),
			"ghp_env": ghpEnv, "dev_mode": cfg.DevMode, "dsn": cfg.Database.DSN,
		})
	})
	if err := http.ListenAndServe(cfg.Server.Listen, h); err != nil {
		os.Exit(6)
	}
}
