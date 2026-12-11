package database

import (
	"encoding/json"
	"testing"
)

func TestScopes_HasPermission(t *testing.T) {
	scopes := Scopes{
		"contents":      "read",
		"pull_requests": "write",
	}

	tests := []struct {
		permission string
		level      string
		want       bool
	}{
		{"contents", "read", true},
		{"contents", "write", false},
		{"pull_requests", "read", true},  // write implies read
		{"pull_requests", "write", true},
		{"issues", "read", false},
		{"issues", "write", false},
	}

	for _, tt := range tests {
		got := scopes.HasPermission(tt.permission, tt.level)
		if got != tt.want {
			t.Errorf("HasPermission(%q, %q) = %v, want %v", tt.permission, tt.level, got, tt.want)
		}
	}
}

func TestParseScopes(t *testing.T) {
	data := json.RawMessage(`{"contents":"read","pull_requests":"write"}`)
	scopes, err := ParseScopes(data)
	if err != nil {
		t.Fatalf("ParseScopes: %v", err)
	}
	if scopes["contents"] != "read" {
		t.Errorf("contents = %q, want read", scopes["contents"])
	}
	if scopes["pull_requests"] != "write" {
		t.Errorf("pull_requests = %q, want write", scopes["pull_requests"])
	}
}

func TestPushRefsJSON(t *testing.T) {
	for _, tc := range []struct {
		in   PushRefs
		want string
	}{
		{nil, `[]`},
		{PushRefs{}, `[]`},
		{PushRefs{"refs/heads/a"}, `["refs/heads/a"]`},
	} {
		b, err := json.Marshal(tc.in)
		if err != nil || string(b) != tc.want {
			t.Errorf("Marshal(%#v) = %s, %v; want %s", tc.in, b, err, tc.want)
		}
	}
	for in, want := range map[string]int{``: 0, `null`: 0, `[]`: 0, `["refs/heads/a","refs/heads/b*"]`: 2} {
		p, err := ParsePushRefs(in)
		if err != nil || p == nil || len(p) != want {
			t.Errorf("ParsePushRefs(%q) = %#v, %v; want %d entries", in, p, err, want)
		}
	}
	if _, err := ParsePushRefs(`{`); err == nil {
		t.Error("ParsePushRefs accepted invalid JSON")
	}
}
