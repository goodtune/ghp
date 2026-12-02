package proxy

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"strings"
)

// githubWebContentsReadPattern matches github.com web paths that download
// repository contents: source archives and release assets.
var githubWebContentsReadPattern = regexp.MustCompile(`^/([^/]+)/([^/]+)/(archive|releases/download)/.+$`)

// GitHubWebScope maps a request on the github.com virtual host to the
// repository, permission and level it needs (goodtune/ghp#292). Git LFS
// locks paths map as in gitLFSScope; the LFS batch path is left unmapped
// here because its body decides (LFSBatchScope). Git smart HTTP paths map
// as in GitSmartHTTPScope. Archive and release asset
// downloads (GET/HEAD) map to contents:read. Every other path returns an
// empty permission: callers must deny it for scoped tokens. repo is a best
// effort "owner/name" for messages and may be empty.
func GitHubWebScope(method, path, query string) (repo, permission, level string) {
	if m := gitLFSPattern.FindStringSubmatch(path); m != nil {
		permission, level = gitLFSScope(method, m[2])
		return m[1], permission, level
	}
	if repo, permission, level = GitSmartHTTPScope(method, path, query); repo != "" {
		return repo, permission, level
	}
	if m := githubWebContentsReadPattern.FindStringSubmatch(path); m != nil {
		repo = m[1] + "/" + m[2]
		if method == "GET" || method == "HEAD" {
			return repo, "contents", "read"
		}
		return repo, "", ""
	}
	return repoPrefix(path), "", ""
}

// gitLFSPattern matches the Git LFS API under a repository's git URL:
// /{owner}/{repo}.git/info/lfs/{suffix}.
var gitLFSPattern = regexp.MustCompile(`^/([^/]+/[^/]+)\.git/info/lfs/(.+)$`)

// gitLFSUnlockPattern matches the suffix of a lock release request.
var gitLFSUnlockPattern = regexp.MustCompile(`^locks/[^/]+/unlock$`)

// gitLFSBatchSuffix is the suffix of the LFS batch endpoint. Its permission
// depends on the operation in the request body (see LFSBatchScope), so the
// path alone leaves it unmapped.
const gitLFSBatchSuffix = "objects/batch"

// maxLFSBatchBodyBytes caps how much of an LFS batch request body ghp reads
// to decide its permission. Batch requests list object ids and sizes only.
const maxLFSBatchBodyBytes = 1 << 20

// gitLFSScope maps an LFS locks request by method and path suffix
// (goodtune/ghp#389). Listing locks needs contents:read; creating,
// verifying and releasing them need contents:write.
func gitLFSScope(method, suffix string) (permission, level string) {
	switch {
	case suffix == "locks" && (method == "GET" || method == "HEAD"):
		return "contents", "read"
	case suffix == "locks" && method == "POST",
		suffix == "locks/verify" && method == "POST",
		gitLFSUnlockPattern.MatchString(suffix) && method == "POST":
		return "contents", "write"
	}
	return "", ""
}

// isLFSBatchRequest reports whether the request is an LFS batch call on
// the github.com vhost, whose permission is decided by its body.
func isLFSBatchRequest(method, path string) bool {
	if method != "POST" {
		return false
	}
	m := gitLFSPattern.FindStringSubmatch(path)
	return m != nil && m[2] == gitLFSBatchSuffix
}

// LFSBatchScope maps an LFS batch request body to the permission it needs
// (goodtune/ghp#389): "operation": "download" needs contents:read and
// "upload" needs contents:write. Anything else returns an empty permission:
// a missing, repeated or non-string operation, an unknown value, or a body
// that is not a single JSON object. Keys are matched exactly, unlike
// encoding/json's case-insensitive struct matching, so ghp reads the same
// operation as GitHub does.
func LFSBatchScope(body []byte) (permission, level string) {
	dec := json.NewDecoder(bytes.NewReader(body))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return "", ""
	}
	op, seen := "", false
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return "", ""
		}
		key, ok := tok.(string)
		if !ok {
			return "", ""
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return "", ""
		}
		if key != "operation" {
			continue
		}
		if seen {
			return "", ""
		}
		seen = true
		if err := json.Unmarshal(raw, &op); err != nil {
			return "", ""
		}
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return "", ""
	}
	if _, err := dec.Token(); err != io.EOF {
		return "", ""
	}
	switch op {
	case "download":
		return "contents", "read"
	case "upload":
		return "contents", "write"
	}
	return "", ""
}

// CodeloadScope maps a request on the codeload.github.com virtual host to
// the repository, permission and level it needs. Archive downloads
// (GET/HEAD) map to contents:read; everything else is unmapped.
func CodeloadScope(method, path, _ string) (repo, permission, level string) {
	if m := codeloadArchiveRe.FindStringSubmatch(path); m != nil {
		repo = m[1] + "/" + m[2]
		if method == "GET" || method == "HEAD" {
			return repo, "contents", "read"
		}
		return repo, "", ""
	}
	return repoPrefix(path), "", ""
}

// lfsObjectRe matches Git LFS object paths on the lfs.github.com virtual
// host: /<owner>/<repo>/objects/<oid> and /<owner>/<repo>/objects/<oid>/verify.
// The oid is a lower-case SHA-256 hex digest, as the Git LFS spec defines it.
var lfsObjectRe = regexp.MustCompile(`^/([^/]+)/([^/]+)/objects/([0-9a-f]{64})(/verify)?$`)

// LFSScope maps a request on the lfs.github.com virtual host to the
// repository, permission and level it needs (goodtune/ghp#388). Verifying
// (POST .../verify) and uploading (PUT) an object need contents:write, the
// same rule as git push; downloading (GET/HEAD) needs contents:read. Every
// other request is unmapped and denied for scoped tokens.
func LFSScope(method, path, _ string) (repo, permission, level string) {
	m := lfsObjectRe.FindStringSubmatch(path)
	if m == nil {
		return repoPrefix(path), "", ""
	}
	repo = m[1] + "/" + m[2]
	switch {
	case m[4] != "" && method == http.MethodPost:
		return repo, "contents", "write"
	case m[4] == "" && method == http.MethodPut:
		return repo, "contents", "write"
	case m[4] == "" && (method == http.MethodGet || method == http.MethodHead):
		return repo, "contents", "read"
	}
	return repo, "", ""
}

// repoPrefix returns "owner/name" from the first two path segments, or "".
func repoPrefix(path string) string {
	parts := strings.SplitN(strings.TrimLeft(path, "/"), "/", 3)
	if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
		return ""
	}
	return parts[0] + "/" + parts[1]
}
