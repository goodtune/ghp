package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/goodtune/ghp/internal/auth"
	"github.com/goodtune/ghp/internal/config"
	"github.com/goodtune/ghp/internal/database"
)

// newPushRefsAPI returns an API able to create proxy tokens for adminSession's user.
func newPushRefsAPI(t *testing.T) *API {
	t.Helper()
	a := newTestAPIFull(t)
	a.cfg = &config.Config{}
	a.cfg.Tokens.DefaultDuration = time.Hour
	seedGitHubToken(t, a, adminSession().UserID)
	return a
}

func createTokenJSON(t *testing.T, a *API, body map[string]interface{}) (int, map[string]interface{}, string) {
	t.Helper()
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest("POST", "/api/tokens", strings.NewReader(string(raw)))
	req = req.WithContext(auth.NewContextWithSession(req.Context(), adminSession()))
	w := httptest.NewRecorder()
	a.handleCreateToken(w, req)
	var resp map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	return w.Code, resp, w.Body.String()
}

func patchTokenJSON(t *testing.T, a *API, id, body string) (int, map[string]interface{}, string) {
	t.Helper()
	req := httptest.NewRequest("PATCH", "/api/tokens/"+id, strings.NewReader(body))
	req.SetPathValue("id", id)
	req = req.WithContext(auth.NewContextWithSession(req.Context(), adminSession()))
	w := httptest.NewRecorder()
	a.handleUpdateTokenScopes(w, req)
	var resp map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	return w.Code, resp, w.Body.String()
}

func getTokenJSON(t *testing.T, a *API, id string) map[string]interface{} {
	t.Helper()
	req := httptest.NewRequest("GET", "/api/tokens/"+id, nil)
	req.SetPathValue("id", id)
	req = req.WithContext(auth.NewContextWithSession(req.Context(), adminSession()))
	w := httptest.NewRecorder()
	a.handleGetToken(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("GET token: %d %s", w.Code, w.Body.String())
	}
	var resp map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	return resp
}

func listTokensJSON(t *testing.T, a *API) []map[string]interface{} {
	t.Helper()
	req := httptest.NewRequest("GET", "/api/tokens", nil)
	req = req.WithContext(auth.NewContextWithSession(req.Context(), adminSession()))
	w := httptest.NewRecorder()
	a.handleListTokens(w, req)
	var resp []map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("list: %v: %s", err, w.Body.String())
	}
	return resp
}

// pushRefsOf returns the push_refs value of a decoded response, failing when
// it is absent or not an array: the echo must always be present.
func pushRefsOf(t *testing.T, resp map[string]interface{}) []string {
	t.Helper()
	v, ok := resp["push_refs"]
	if !ok {
		t.Fatalf("response has no push_refs: %v", resp)
	}
	arr, ok := v.([]interface{})
	if !ok {
		t.Fatalf("push_refs = %#v, want an array", v)
	}
	out := []string{}
	for _, e := range arr {
		out = append(out, e.(string))
	}
	return out
}

func TestPushRefs_CreateEchoesAndStores(t *testing.T) {
	a := newPushRefsAPI(t)
	want := []string{"refs/heads/agent/1-fix", "refs/heads/agent/*"}
	code, resp, body := createTokenJSON(t, a, map[string]interface{}{
		"type": "proxy", "duration": "1h", "push_refs": want,
	})
	if code != http.StatusCreated {
		t.Fatalf("create: %d %s", code, body)
	}
	if got := pushRefsOf(t, resp); !reflect.DeepEqual(got, want) {
		t.Errorf("create echo = %v, want %v", got, want)
	}
	id := resp["id"].(string)
	if got := pushRefsOf(t, getTokenJSON(t, a, id)); !reflect.DeepEqual(got, want) {
		t.Errorf("GET push_refs = %v, want %v", got, want)
	}
	list := listTokensJSON(t, a)
	if len(list) != 1 {
		t.Fatalf("list has %d tokens", len(list))
	}
	if got := pushRefsOf(t, list[0]); !reflect.DeepEqual(got, want) {
		t.Errorf("list push_refs = %v, want %v", got, want)
	}
}

func TestPushRefs_UnsetEchoesEmptyArray(t *testing.T) {
	a := newPushRefsAPI(t)
	code, resp, body := createTokenJSON(t, a, map[string]interface{}{"type": "proxy", "duration": "1h"})
	if code != http.StatusCreated {
		t.Fatalf("create: %d %s", code, body)
	}
	if !strings.Contains(body, `"push_refs":[]`) {
		t.Errorf("create response %s does not echo push_refs as []", body)
	}
	id := resp["id"].(string)
	if got := pushRefsOf(t, getTokenJSON(t, a, id)); len(got) != 0 {
		t.Errorf("GET push_refs = %v, want []", got)
	}
	if got := pushRefsOf(t, listTokensJSON(t, a)[0]); len(got) != 0 {
		t.Errorf("list push_refs = %v, want []", got)
	}

	// A token stored without the field (as before the column existed) also echoes [].
	pt := &database.ProxyToken{TokenHash: "h_old", TokenPrefix: "ghx_old", TokenType: "proxy",
		UserID: &adminSession().UserID, ExpiresAt: timePtrServer(time.Now().Add(time.Hour))}
	if err := a.store.CreateProxyToken(context.Background(), pt); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(pt)
	if !strings.Contains(string(raw), `"push_refs":[]`) {
		t.Errorf("ProxyToken without push_refs encodes as %s", raw)
	}
}

func TestPushRefs_CreateRejectsInvalid(t *testing.T) {
	for _, refs := range [][]string{
		{"refs/tags/v1"},
		{"refs/heads/ok", "main"},
		{"refs/heads/a*b"},
		{"refs/heads/a..b"},
	} {
		a := newPushRefsAPI(t)
		code, _, body := createTokenJSON(t, a, map[string]interface{}{
			"type": "proxy", "duration": "1h", "push_refs": refs,
		})
		if code != http.StatusBadRequest {
			t.Errorf("%v: status %d, want 400: %s", refs, code, body)
			continue
		}
		bad := refs[len(refs)-1]
		quoted, _ := json.Marshal(bad)
		if !strings.Contains(body, strings.Trim(string(quoted), `"`)) {
			t.Errorf("%v: message %s does not name %q", refs, body, bad)
		}
		if len(listTokensJSON(t, a)) != 0 {
			t.Errorf("%v: a token was stored", refs)
		}
	}

	a := newPushRefsAPI(t)
	many := make([]string, 33)
	for i := range many {
		many[i] = "refs/heads/b" + strings.Repeat("x", i)
	}
	if code, _, body := createTokenJSON(t, a, map[string]interface{}{"type": "proxy", "duration": "1h", "push_refs": many}); code != http.StatusBadRequest {
		t.Errorf("33 entries: status %d, want 400: %s", code, body)
	}
}

func TestPushRefs_PatchSetChangeClear(t *testing.T) {
	a := newPushRefsAPI(t)
	code, resp, body := createTokenJSON(t, a, map[string]interface{}{
		"type": "proxy", "duration": "1h", "scopes": "contents:write", "repositories": []string{"o/r"},
	})
	if code != http.StatusCreated {
		t.Fatalf("create: %d %s", code, body)
	}
	id := resp["id"].(string)

	// Set, with no other field: push_refs alone is a valid update.
	code, resp, body = patchTokenJSON(t, a, id, `{"push_refs":["refs/heads/agent/1"]}`)
	if code != http.StatusOK {
		t.Fatalf("set: %d %s", code, body)
	}
	if got := pushRefsOf(t, resp); !reflect.DeepEqual(got, []string{"refs/heads/agent/1"}) {
		t.Errorf("set echo = %v", got)
	}
	// Other fields are kept.
	if repos, _ := resp["repositories"].([]interface{}); len(repos) != 1 || repos[0] != "o/r" {
		t.Errorf("repositories changed: %v", resp["repositories"])
	}

	// An update of other fields leaves push_refs alone.
	code, resp, body = patchTokenJSON(t, a, id, `{"repositories":["o/r","o/s"]}`)
	if code != http.StatusOK {
		t.Fatalf("repos: %d %s", code, body)
	}
	if got := pushRefsOf(t, resp); !reflect.DeepEqual(got, []string{"refs/heads/agent/1"}) {
		t.Errorf("push_refs after repositories update = %v", got)
	}

	// Change.
	code, resp, body = patchTokenJSON(t, a, id, `{"push_refs":["refs/heads/agent/*","refs/heads/x"]}`)
	if code != http.StatusOK {
		t.Fatalf("change: %d %s", code, body)
	}
	if got := pushRefsOf(t, resp); !reflect.DeepEqual(got, []string{"refs/heads/agent/*", "refs/heads/x"}) {
		t.Errorf("change echo = %v", got)
	}

	// Invalid: refused, stored value unchanged.
	code, _, body = patchTokenJSON(t, a, id, `{"push_refs":["refs/tags/v1"]}`)
	if code != http.StatusBadRequest || !strings.Contains(body, "refs/tags/v1") {
		t.Errorf("invalid: %d %s, want 400 naming the entry", code, body)
	}
	if got := pushRefsOf(t, getTokenJSON(t, a, id)); len(got) != 2 {
		t.Errorf("push_refs after refused update = %v", got)
	}

	// Clear.
	code, resp, body = patchTokenJSON(t, a, id, `{"push_refs":[]}`)
	if code != http.StatusOK {
		t.Fatalf("clear: %d %s", code, body)
	}
	if got := pushRefsOf(t, resp); len(got) != 0 {
		t.Errorf("clear echo = %v", got)
	}

	// An empty body still asks for a field.
	code, _, body = patchTokenJSON(t, a, id, `{}`)
	if code != http.StatusBadRequest || !strings.Contains(body, "push_refs") {
		t.Errorf("empty body: %d %s", code, body)
	}
}
