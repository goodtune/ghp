package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	testAppID          = 4242
	testClientID       = "Iv23testclient"
	testInstallationID = 77
	testAccount        = "owner"
)

var (
	testKeyOnce sync.Once
	testKey     *rsa.PrivateKey
)

func key(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	testKeyOnce.Do(func() {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		testKey = k
	})
	return testKey
}

// fakeGitHub answers the GitHub calls the shim makes and records them.
type fakeGitHub struct {
	t      *testing.T
	pub    *rsa.PublicKey
	expiry time.Duration

	mu        sync.Mutex
	minted    int
	mintBody  []map[string]any
	revoked   map[string]bool
	userCalls int
}

func newFakeGitHub(t *testing.T) (*fakeGitHub, *httptest.Server) {
	f := &fakeGitHub{t: t, pub: &key(t).PublicKey, expiry: time.Hour, revoked: map[string]bool{}}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return f, srv
}

func (f *fakeGitHub) verifyJWT(r *http.Request) bool {
	tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return false
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return false
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if rsa.VerifyPKCS1v15(f.pub, crypto.SHA256, sum[:], sig) != nil {
		return false
	}
	claims, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var c struct {
		Iss string `json:"iss"`
	}
	return json.Unmarshal(claims, &c) == nil && c.Iss == fmt.Sprint(testAppID)
}

func (f *fakeGitHub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/app":
		if !f.verifyJWT(r) {
			writeMsg(w, http.StatusUnauthorized, "bad JWT")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"id": testAppID, "client_id": testClientID})
	case r.Method == http.MethodGet && r.URL.Path == fmt.Sprintf("/app/installations/%d", testInstallationID):
		if !f.verifyJWT(r) {
			writeMsg(w, http.StatusUnauthorized, "bad JWT")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"account": map[string]any{"login": testAccount}})
	case r.Method == http.MethodPost && r.URL.Path == fmt.Sprintf("/app/installations/%d/access_tokens", testInstallationID):
		if !f.verifyJWT(r) {
			writeMsg(w, http.StatusUnauthorized, "bad JWT")
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.mintBody = append(f.mintBody, body)
		if p, _ := body["permissions"].(map[string]any); p["administration"] != nil {
			writeMsg(w, http.StatusUnprocessableEntity, "The permissions requested are not granted to this installation.")
			return
		}
		f.minted++
		writeJSON(w, http.StatusCreated, map[string]any{"token": fmt.Sprintf("ghs_fakenative%04d", f.minted),
			"expires_at": time.Now().Add(f.expiry).UTC().Format(time.RFC3339)})
	case r.Method == http.MethodDelete && r.URL.Path == "/installation/token":
		f.revoked[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")] = true
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodGet && r.URL.Path == "/user":
		f.userCalls++
		if f.revoked[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")] {
			writeMsg(w, http.StatusUnauthorized, "Bad credentials")
			return
		}
		writeMsg(w, http.StatusForbidden, "Resource not accessible by integration")
	default:
		writeMsg(w, http.StatusNotFound, "Not Found")
	}
}

func (f *fakeGitHub) revokedCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.revoked)
}

// writeAppFiles writes a fake app config, its key and secret, and a
// deny-list into dir, and returns the app config and deny-list paths.
func writeAppFiles(t *testing.T, dir string, deny ...string) (appFile, denyFile string) {
	t.Helper()
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key(t))})
	must(t, os.WriteFile(filepath.Join(dir, "app.pem"), keyPEM, 0o600))
	must(t, os.WriteFile(filepath.Join(dir, "secret"), []byte("s3cret\n"), 0o600))
	cfg := map[string]any{"app_id": testAppID, "client_id": testClientID, "private_key_file": "app.pem",
		"client_secret_file": "secret", "installation_id": testInstallationID}
	b, _ := json.Marshal(cfg)
	appFile = filepath.Join(dir, "app.json")
	must(t, os.WriteFile(appFile, b, 0o600))
	denyFile = filepath.Join(dir, "deny-list")
	must(t, os.WriteFile(denyFile, []byte("# permanent apps\n1111 Iv23permanent\n"+strings.Join(deny, "\n")+"\n"), 0o600))
	return appFile, denyFile
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func readAll(t *testing.T, r io.Reader) string {
	t.Helper()
	b, err := io.ReadAll(r)
	must(t, err)
	return string(b)
}
