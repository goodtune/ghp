package refpolicy

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestValidateEntryValid(t *testing.T) {
	for _, s := range []string{
		"refs/heads/main",
		"refs/heads/agent/123-fix-login",
		"refs/heads/agent/*",
		"refs/heads/feat*",
		"refs/heads/*",
		"refs/heads/a.b",
		"refs/heads/a@b",
		"refs/heads/ünïcode",
		"refs/heads/" + strings.Repeat("a", 255-len("refs/heads/")),
	} {
		if err := ValidateEntry(s); err != nil {
			t.Errorf("ValidateEntry(%q) = %v, want nil", s, err)
		}
	}
}

func TestValidateEntryInvalid(t *testing.T) {
	for _, s := range []string{
		"",
		"main",
		"refs/heads/",
		"refs/tags/v1",
		"refs/pull/1/head",
		"refs/notes/commits",
		"refs/heads",
		"refs/headsx/a",
		"refs/heads/a..b",
		"refs/heads/a/../b",
		"refs/heads/a b",
		"refs/heads/a~1",
		"refs/heads/a^",
		"refs/heads/a:b",
		"refs/heads/a?",
		"refs/heads/a[b",
		"refs/heads/a\\b",
		"refs/heads/a\x00b",
		"refs/heads/a\tb",
		"refs/heads/a\x7fb",
		"refs/heads/a@{1}",
		"refs/heads/a.lock",
		"refs/heads/a.lock/b",
		"refs/heads/.hidden",
		"refs/heads/a/.b",
		"refs/heads/a.",
		"refs/heads/a/",
		"refs/heads//a",
		"refs/heads/a//b",
		"refs/heads/a*b",
		"refs/heads/*a",
		"refs/heads/a**",
		"refs/heads/a/*/b",
		"refs/heads//*",
		"refs/heads/a..*",
		"refs/heads/a/.*",
		"refs/heads/" + strings.Repeat("a", 256-len("refs/heads/")),
	} {
		err := ValidateEntry(s)
		if err == nil {
			t.Errorf("ValidateEntry(%q) = nil, want error", s)
			continue
		}
		if !strings.Contains(err.Error(), "push_refs") {
			t.Errorf("ValidateEntry(%q) error %q does not name the field", s, err)
		}
	}
}

func TestValidateNamesEntry(t *testing.T) {
	err := Validate([]string{"refs/heads/ok", "refs/tags/v1"})
	if err == nil {
		t.Fatal("Validate accepted a tag")
	}
	var ve *ValidationError
	if !errors.As(err, &ve) {
		t.Fatalf("error %T is not a *ValidationError", err)
	}
	if ve.Entry != "refs/tags/v1" {
		t.Errorf("Entry = %q, want refs/tags/v1", ve.Entry)
	}
	if !strings.Contains(err.Error(), `"refs/tags/v1"`) {
		t.Errorf("message %q does not name the entry", err)
	}
}

func TestValidateCount(t *testing.T) {
	refs := make([]string, MaxEntries)
	for i := range refs {
		refs[i] = "refs/heads/b" + strings.Repeat("x", i)
	}
	if err := Validate(refs); err != nil {
		t.Fatalf("Validate(%d entries) = %v", MaxEntries, err)
	}
	refs = append(refs, "refs/heads/one-too-many")
	if err := Validate(refs); err == nil {
		t.Fatalf("Validate(%d entries) = nil, want error", len(refs))
	}
	if err := Validate(nil); err != nil {
		t.Errorf("Validate(nil) = %v", err)
	}
}

func TestAllowed(t *testing.T) {
	cases := []struct {
		patterns []string
		ref      string
		want     bool
	}{
		{nil, "refs/heads/a", false},
		{[]string{"refs/heads/agent/1"}, "refs/heads/agent/1", true},
		{[]string{"refs/heads/agent/1"}, "refs/heads/agent/10", false},
		{[]string{"refs/heads/agent/1"}, "refs/heads/Agent/1", false},
		{[]string{"refs/heads/agent/1"}, "refs/tags/agent/1", false},
		{[]string{"refs/heads/agent/*"}, "refs/heads/agent/1", true},
		{[]string{"refs/heads/agent/*"}, "refs/heads/agent/a/b/c", true},
		{[]string{"refs/heads/agent/*"}, "refs/heads/agent", false},
		{[]string{"refs/heads/agent/*"}, "refs/heads/agentx/1", false},
		{[]string{"refs/heads/feat*"}, "refs/heads/feature/x", true},
		{[]string{"refs/heads/*"}, "refs/tags/v1", false},
		{[]string{"refs/heads/x", "refs/heads/agent/*"}, "refs/heads/agent/2", true},
	}
	for _, c := range cases {
		if got := Allowed(c.patterns, c.ref); got != c.want {
			t.Errorf("Allowed(%q, %q) = %v, want %v", c.patterns, c.ref, got, c.want)
		}
	}
}

func newRepoServer(t *testing.T, body string, status int, hits *int32) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(hits, 1)
		if !strings.EqualFold(r.URL.Path, "/repos/o/r") {
			http.NotFound(w, r)
			return
		}
		if got := r.Header.Get("Authorization"); got != "Bearer cred" {
			http.Error(w, "bad auth "+got, http.StatusUnauthorized)
			return
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestDefaultBranchCache(t *testing.T) {
	var hits int32
	srv := newRepoServer(t, `{"default_branch":"trunk"}`, http.StatusOK, &hits)
	now := time.Unix(1000, 0)
	res := NewDefaultBranchResolver(srv.Client(), srv.URL)
	res.now = func() time.Time { return now }

	for i := 0; i < 3; i++ {
		b, err := res.DefaultBranch(context.Background(), "O/R", "cred")
		if err != nil || b != "refs/heads/trunk" {
			t.Fatalf("DefaultBranch = %q, %v", b, err)
		}
	}
	if hits != 1 {
		t.Fatalf("upstream hits = %d, want 1 (cache hit)", hits)
	}

	now = now.Add(DefaultBranchTTL - time.Second)
	if _, err := res.DefaultBranch(context.Background(), "o/r", "cred"); err != nil {
		t.Fatal(err)
	}
	if hits != 1 {
		t.Fatalf("upstream hits = %d before expiry, want 1", hits)
	}

	now = now.Add(2 * time.Second)
	if _, err := res.DefaultBranch(context.Background(), "o/r", "cred"); err != nil {
		t.Fatal(err)
	}
	if hits != 2 {
		t.Fatalf("upstream hits = %d after expiry, want 2", hits)
	}
}

func TestDefaultBranchErrors(t *testing.T) {
	for name, tc := range map[string]struct {
		body   string
		status int
		cred   string
		repo   string
	}{
		"http error":     {`{"message":"Not Found"}`, http.StatusNotFound, "cred", "o/r"},
		"unauthorised":   {`{}`, http.StatusOK, "wrong", "o/r"},
		"missing field":  {`{"name":"r"}`, http.StatusOK, "cred", "o/r"},
		"empty field":    {`{"default_branch":""}`, http.StatusOK, "cred", "o/r"},
		"not json":       {`<html>`, http.StatusOK, "cred", "o/r"},
		"invalid branch": {`{"default_branch":"a..b"}`, http.StatusOK, "cred", "o/r"},
		"bad repo":       {`{"default_branch":"main"}`, http.StatusOK, "cred", "o"},
	} {
		t.Run(name, func(t *testing.T) {
			var hits int32
			srv := newRepoServer(t, tc.body, tc.status, &hits)
			res := NewDefaultBranchResolver(srv.Client(), srv.URL)
			b, err := res.DefaultBranch(context.Background(), tc.repo, tc.cred)
			if err == nil {
				t.Fatalf("DefaultBranch = %q, nil; want error", b)
			}
			if b != "" {
				t.Errorf("branch = %q on error, want empty", b)
			}
			if strings.Contains(err.Error(), tc.cred) && tc.cred != "" && len(tc.cred) > 4 {
				t.Errorf("error leaks credential: %v", err)
			}
			// A failure is not cached: the next call asks again.
			_, _ = res.DefaultBranch(context.Background(), tc.repo, tc.cred)
			if tc.repo == "o/r" && hits != 2 {
				t.Errorf("upstream hits = %d, want 2 (errors are not cached)", hits)
			}
		})
	}
}

func TestDefaultBranchTimeout(t *testing.T) {
	block := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-block:
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()
	defer close(block)
	res := NewDefaultBranchResolver(srv.Client(), srv.URL)
	res.timeout = 50 * time.Millisecond
	if _, err := res.DefaultBranch(context.Background(), "o/r", "cred"); err == nil {
		t.Fatal("DefaultBranch returned no error on timeout")
	}
}

func TestDefaultBranchRefusal(t *testing.T) {
	var hits int32
	srv := newRepoServer(t, `{"message":"boom"}`, http.StatusInternalServerError, &hits)
	res := NewDefaultBranchResolver(srv.Client(), srv.URL)
	ok, reason := res.WriteAllowed(context.Background(), []string{"refs/heads/*"}, "o/r", "cred", "refs/heads/x")
	if ok || reason != ReasonDefaultBranchUnknown {
		t.Fatalf("WriteAllowed = %v, %q; want false, %q", ok, reason, ReasonDefaultBranchUnknown)
	}
}

func TestWriteAllowed(t *testing.T) {
	var hits int32
	srv := newRepoServer(t, `{"default_branch":"main"}`, http.StatusOK, &hits)
	res := NewDefaultBranchResolver(srv.Client(), srv.URL)
	ctx := context.Background()
	pats := []string{"refs/heads/*"}
	if ok, reason := res.WriteAllowed(ctx, pats, "o/r", "cred", "refs/heads/main"); ok || reason != ReasonDefaultBranch {
		t.Errorf("default branch: %v, %q", ok, reason)
	}
	if ok, reason := res.WriteAllowed(ctx, pats, "o/r", "cred", "refs/heads/feature"); !ok || reason != "" {
		t.Errorf("feature: %v, %q", ok, reason)
	}
	if ok, reason := res.WriteAllowed(ctx, []string{"refs/heads/a"}, "o/r", "cred", "refs/heads/b"); ok || reason != ReasonRefNotAllowed {
		t.Errorf("other branch: %v, %q", ok, reason)
	}
}
