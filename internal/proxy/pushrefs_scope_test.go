package proxy

import (
	"encoding/json"
	"testing"

	"github.com/goodtune/ghp/internal/database"
)

// A token with push_refs and no other restriction is scoped, so that
// deny-by-default applies to it (goodtune/ghp#418).
func TestPushRefsMakeTokenScoped(t *testing.T) {
	pt := &database.ProxyToken{
		Repositories: json.RawMessage(`null`),
		Scopes:       json.RawMessage(`null`),
		PushRefs:     database.PushRefs{"refs/heads/agent/1"},
	}
	si, err := parseScopeInfo(pt)
	if err != nil {
		t.Fatal(err)
	}
	if si.isOpenScoped() {
		t.Error("token with push_refs is open-scoped")
	}
	if len(si.PushRefs) != 1 || si.PushRefs[0] != "refs/heads/agent/1" {
		t.Errorf("PushRefs = %v", si.PushRefs)
	}
	// Unmapped endpoints are refused for it, as for any scoped token.
	if d := decideREST(si, "GET", "/repos/o/r/some-unmapped-thing"); d.allowed {
		t.Error("unmapped endpoint allowed for a push-restricted token")
	}

	pt.PushRefs = nil
	si, err = parseScopeInfo(pt)
	if err != nil {
		t.Fatal(err)
	}
	if !si.isOpenScoped() {
		t.Error("token without any restriction is not open-scoped")
	}
}
