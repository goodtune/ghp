// Package refpolicy holds the rules for a token's push_refs restriction: the
// validation applied when a token is created or updated, the match of a ref
// against the token's patterns, and the lookup of a repository's default
// branch, which a push-restricted token may never write.
//
// A push_refs entry is either an exact branch ref ("refs/heads/agent/1") or a
// prefix ending in a single "*" ("refs/heads/agent/*"), which matches any ref
// starting with the part before the "*", "/" included. Every entry must start
// with "refs/heads/" and pass git's ref-name rules (git check-ref-format).
package refpolicy

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	// BranchPrefix is the namespace every push_refs entry must be under.
	BranchPrefix = "refs/heads/"
	// MaxEntries is the most entries a token's push_refs may hold.
	MaxEntries = 32
	// MaxEntryBytes is the longest a single entry may be, in bytes.
	MaxEntryBytes = 255
	// DefaultBranchTTL is how long a repository's default branch is cached.
	DefaultBranchTTL = 5 * time.Minute
)

// Refusal reasons, used as the reason label of ghp_push_ref_denied_total.
const (
	ReasonRefNotAllowed        = "ref_not_allowed"
	ReasonDefaultBranch        = "default_branch"
	ReasonDefaultBranchUnknown = "default_branch_unknown"
	ReasonTag                  = "tag"
	ReasonRelease              = "release"
	ReasonMerge                = "merge"
	ReasonDispatch             = "dispatch"
	ReasonUpdateBranch         = "update_branch"
	ReasonMutation             = "mutation"
	ReasonOversize             = "oversize"
	ReasonMalformed            = "malformed"
	ReasonEncoding             = "encoding"
)

// Reasons lists every refusal reason, in the order the design gives them.
var Reasons = []string{
	ReasonRefNotAllowed, ReasonDefaultBranch, ReasonDefaultBranchUnknown,
	ReasonTag, ReasonRelease, ReasonMerge, ReasonDispatch, ReasonUpdateBranch,
	ReasonMutation, ReasonOversize, ReasonMalformed, ReasonEncoding,
}

// Paths lists the values of the path label of ghp_push_ref_denied_total.
var Paths = []string{"git", "rest", "graphql"}

// ValidationError reports a push_refs value that is refused at token create
// or update. Entry is the offending entry; it is empty when the list as a
// whole is refused (too many entries).
type ValidationError struct {
	Entry  string
	Reason string
}

func (e *ValidationError) Error() string {
	if e.Entry == "" {
		return "invalid push_refs: " + e.Reason
	}
	return fmt.Sprintf("invalid push_refs entry %q: %s", e.Entry, e.Reason)
}

// Validate checks a whole push_refs list. An empty or nil list is valid and
// means the token is not push-restricted.
func Validate(refs []string) error {
	if len(refs) > MaxEntries {
		return &ValidationError{Reason: fmt.Sprintf("at most %d entries are allowed, got %d", MaxEntries, len(refs))}
	}
	for _, r := range refs {
		if err := ValidateEntry(r); err != nil {
			return err
		}
	}
	return nil
}

// ValidateEntry checks one push_refs entry.
func ValidateEntry(s string) error {
	bad := func(reason string) error { return &ValidationError{Entry: s, Reason: reason} }
	if len(s) > MaxEntryBytes {
		return bad(fmt.Sprintf("longer than %d bytes", MaxEntryBytes))
	}
	if !strings.HasPrefix(s, BranchPrefix) {
		return bad("must start with " + BranchPrefix)
	}
	name := s
	if i := strings.IndexByte(s, '*'); i >= 0 {
		if i != len(s)-1 {
			return bad(`"*" is allowed only once, as the last character`)
		}
		// A prefix is valid when the refs it can match are: check it with
		// one character standing in for whatever the "*" matches.
		name = s[:i] + "x"
	}
	if len(name) == len(BranchPrefix) {
		return bad("names no branch")
	}
	if reason := checkRefFormat(name); reason != "" {
		return bad(reason)
	}
	return nil
}

// checkRefFormat applies git's ref-name rules (git check-ref-format) to a full
// ref name. It returns why the name is refused, or "" when it is valid.
func checkRefFormat(name string) string {
	if name == "@" {
		return `cannot be "@"`
	}
	if strings.HasPrefix(name, "/") || strings.HasSuffix(name, "/") {
		return `cannot begin or end with "/"`
	}
	if strings.HasSuffix(name, ".") {
		return `cannot end with "."`
	}
	if strings.Contains(name, "..") {
		return `cannot contain ".."`
	}
	if strings.Contains(name, "@{") {
		return `cannot contain "@{"`
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c < 0x20 || c == 0x7f {
			return "cannot contain control characters"
		}
		switch c {
		case ' ', '~', '^', ':', '?', '*', '[', '\\':
			return fmt.Sprintf("cannot contain %q", string(c))
		}
	}
	for _, comp := range strings.Split(name, "/") {
		if comp == "" {
			return `cannot contain "//"`
		}
		if strings.HasPrefix(comp, ".") {
			return `no component may begin with "."`
		}
		if strings.HasSuffix(comp, ".lock") {
			return `no component may end with ".lock"`
		}
	}
	return ""
}

// Allowed reports whether ref matches one of a token's push_refs patterns.
// An exact entry matches only itself; an entry ending in "*" matches every ref
// that starts with the part before the "*". Refs are compared byte for byte,
// as git does. It does not consider the default branch: see WriteAllowed.
func Allowed(pushRefs []string, ref string) bool {
	for _, p := range pushRefs {
		if prefix, ok := strings.CutSuffix(p, "*"); ok {
			if strings.HasPrefix(ref, prefix) {
				return true
			}
			continue
		}
		if p == ref {
			return true
		}
	}
	return false
}

// DefaultBranchResolver reads repositories' default branches from GitHub and
// caches each for DefaultBranchTTL. Only successful reads are cached.
type DefaultBranchResolver struct {
	client  *http.Client
	baseURL string

	mu    sync.Mutex
	cache map[string]cachedBranch

	now     func() time.Time
	timeout time.Duration
}

type cachedBranch struct {
	ref     string
	fetched time.Time
}

// NewDefaultBranchResolver returns a resolver that asks the GitHub REST API at
// baseURL (such as https://api.github.com) with client. A nil client uses
// http.DefaultClient.
func NewDefaultBranchResolver(client *http.Client, baseURL string) *DefaultBranchResolver {
	if client == nil {
		client = http.DefaultClient
	}
	return &DefaultBranchResolver{
		client:  client,
		baseURL: strings.TrimSuffix(baseURL, "/"),
		cache:   make(map[string]cachedBranch),
		now:     time.Now,
		timeout: 10 * time.Second,
	}
}

// DefaultBranch returns the default branch of repo ("owner/name") as a full
// ref ("refs/heads/main"). It reads GET /repos/{owner}/{name} with credential,
// the token's own GitHub credential, and caches the answer per repository for
// DefaultBranchTTL. Any failure (an error, a timeout, a non-200 answer or a
// missing or invalid field) returns an error, which callers treat as a
// refusal. Errors never include the credential.
func (d *DefaultBranchResolver) DefaultBranch(ctx context.Context, repo, credential string) (string, error) {
	owner, name, ok := strings.Cut(repo, "/")
	if !ok || owner == "" || name == "" || strings.Contains(name, "/") {
		return "", fmt.Errorf("default branch: invalid repository %q", repo)
	}
	key := strings.ToLower(repo)

	d.mu.Lock()
	if c, ok := d.cache[key]; ok && d.now().Sub(c.fetched) < DefaultBranchTTL {
		d.mu.Unlock()
		return c.ref, nil
	}
	d.mu.Unlock()

	ref, err := d.fetch(ctx, owner, name, credential)
	if err != nil {
		return "", fmt.Errorf("default branch of %s: %w", repo, err)
	}

	d.mu.Lock()
	d.cache[key] = cachedBranch{ref: ref, fetched: d.now()}
	d.mu.Unlock()
	return ref, nil
}

func (d *DefaultBranchResolver) fetch(ctx context.Context, owner, name, credential string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, d.timeout)
	defer cancel()
	u := d.baseURL + "/repos/" + url.PathEscape(owner) + "/" + url.PathEscape(name)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", fmt.Errorf("building request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+credential)
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := d.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("GitHub answered %d", resp.StatusCode)
	}
	var body struct {
		DefaultBranch string `json:"default_branch"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&body); err != nil {
		return "", fmt.Errorf("decoding response: %w", err)
	}
	if body.DefaultBranch == "" {
		return "", fmt.Errorf("response has no default_branch")
	}
	ref := BranchPrefix + body.DefaultBranch
	if reason := checkRefFormat(ref); reason != "" {
		return "", fmt.Errorf("default_branch %q is not a valid branch name", body.DefaultBranch)
	}
	return ref, nil
}

// WriteAllowed applies the whole push_refs rule to a write of ref in repo: the
// ref must match pushRefs and must not be the repository's default branch.
// It returns true, "" when the write is allowed, and otherwise false with one
// of ReasonRefNotAllowed, ReasonDefaultBranch or ReasonDefaultBranchUnknown.
func (d *DefaultBranchResolver) WriteAllowed(ctx context.Context, pushRefs []string, repo, credential, ref string) (bool, string) {
	if !Allowed(pushRefs, ref) {
		return false, ReasonRefNotAllowed
	}
	def, err := d.DefaultBranch(ctx, repo, credential)
	if err != nil {
		return false, ReasonDefaultBranchUnknown
	}
	if ref == def {
		return false, ReasonDefaultBranch
	}
	return true, ""
}
