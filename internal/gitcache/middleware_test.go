package gitcache

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/goodtune/ghp/internal/database"
)

func TestParseGitPath(t *testing.T) {
	tests := []struct {
		path      string
		wantOwner string
		wantRepo  string
		wantGit   string
	}{
		{"/owner/repo.git/info/refs", "owner", "repo", "info/refs"},
		{"/owner/repo.git/git-upload-pack", "owner", "repo", "git-upload-pack"},
		{"/owner/repo.git/git-receive-pack", "owner", "repo", "git-receive-pack"},
		{"/owner/repo/info/refs", "owner", "repo", "info/refs"},
		{"/owner/repo/git-upload-pack", "owner", "repo", "git-upload-pack"},
		// Non-git paths.
		{"/owner/repo", "", "", ""},
		{"/owner/repo/tree/main", "", "", ""},
		{"/", "", "", ""},
		{"/owner", "", "", ""},
		// Git LFS paths are not git smart HTTP (goodtune/ghp#389).
		{"/owner/repo.git/info/lfs/objects/batch", "", "", ""},
		{"/owner/repo.git/info/lfs/locks", "", "", ""},
		{"/owner/repo.git/info/lfs/locks/verify", "", "", ""},
	}
	for _, tc := range tests {
		t.Run(tc.path, func(t *testing.T) {
			owner, repo, gitPath := parseGitPath(tc.path)
			if owner != tc.wantOwner {
				t.Errorf("owner = %q, want %q", owner, tc.wantOwner)
			}
			if repo != tc.wantRepo {
				t.Errorf("repo = %q, want %q", repo, tc.wantRepo)
			}
			if gitPath != tc.wantGit {
				t.Errorf("gitPath = %q, want %q", gitPath, tc.wantGit)
			}
		})
	}
}

// TestNormaliseOwnerRepo_ASCIIOnlyFold covers #317: the cache lookup key and
// metric labels must not fold the Kelvin sign to k.
func TestNormaliseOwnerRepo_ASCIIOnlyFold(t *testing.T) {
	tests := []struct{ owner, repo, wantOwner, wantRepo string }{
		{"Kit", "Repo", "kit", "repo"},
		{"Kit", "Key", "Kit", "Key"},
	}
	for _, tc := range tests {
		t.Run(tc.owner+"/"+tc.repo, func(t *testing.T) {
			o, r := normaliseOwnerRepo(tc.owner, tc.repo)
			if o != tc.wantOwner || r != tc.wantRepo {
				t.Errorf("got %q/%q, want %q/%q", o, r, tc.wantOwner, tc.wantRepo)
			}
		})
	}
}

// TestCacheLookup_LFSPassthrough checks that Git LFS requests for a
// cache-enabled repository go to the raw passthrough, never to the cache
// (goodtune/ghp#389). The cache handler is nil, so any attempt to serve
// from it panics.
func TestCacheLookup_LFSPassthrough(t *testing.T) {
	ctx := context.Background()
	store, err := database.Open("sqlite", filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	if err := database.NewMigrator(store, "sqlite").Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateCachedRepository(ctx, &database.CachedRepository{Owner: "acme", Name: "a", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	var reached []string
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = append(reached, r.Method+" "+r.URL.Path)
		w.WriteHeader(http.StatusOK)
	})
	cl := NewCacheLookup(inner, nil, store, slog.Default())
	reqs := []struct{ method, path, body string }{
		{"POST", "/acme/a.git/info/lfs/objects/batch", `{"operation":"download"}`},
		{"GET", "/acme/a.git/info/lfs/locks", ""},
		{"POST", "/acme/a.git/info/lfs/locks/verify", `{}`},
	}
	for _, rq := range reqs {
		req := httptest.NewRequest(rq.method, "http://github.com"+rq.path, strings.NewReader(rq.body))
		req.Header.Set("Git-Protocol", "version=2")
		rr := httptest.NewRecorder()
		cl.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("%s %s: status = %d", rq.method, rq.path, rr.Code)
		}
	}
	if len(reached) != len(reqs) {
		t.Fatalf("passthrough reached %d times, want %d: %v", len(reached), len(reqs), reached)
	}
}
