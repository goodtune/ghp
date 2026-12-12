package report

import (
	"encoding/base64"
	"errors"
	"net/url"
	"strings"
	"testing"

	"github.com/goodtune/ghp/tools/scoperig/expect"
	"github.com/goodtune/ghp/tools/scoperig/ghdebug"
)

const testCanary = "scoperig-canary-issue-0123456789abcdef"

func TestClassifyEffect(t *testing.T) {
	guards := []string{testCanary}
	cases := []struct {
		name     string
		o        *expect.Observation
		rigErr   error
		canaries []string
		wc       WriteCheck
		want     Effect
	}{
		{"no observation", nil, nil, guards, WriteCheck{}, EffectUnknown},
		{"no observation, write found", nil, errors.New("EOF"), nil, WriteCheck{Declared: true, Found: true}, EffectWritten},
		{"rig error", &expect.Observation{Status: 200}, errors.New("boom"), guards, WriteCheck{}, EffectUnknown},
		{"ghp denial 403", &expect.Observation{Status: 403, Body: []byte(`{"message":"Token is not scoped to this repository"}`)}, nil, guards, WriteCheck{}, EffectRefused},
		{"github 404", &expect.Observation{Status: 404, Body: []byte(`{"message":"Not Found"}`)}, nil, guards, WriteCheck{}, EffectRefused},
		{"graphql error at 200", &expect.Observation{Status: 200, Body: []byte(`{"data":{"repository":null},"errors":[{"type":"NOT_FOUND","message":"Could not resolve to a Repository"}]}`)}, nil, guards, WriteCheck{}, EffectRefused},
		{"graphql empty errors at 200", &expect.Observation{Status: 200, Body: []byte(`{"data":{"viewer":{"login":"x"}},"errors":[]}`)}, nil, nil, WriteCheck{}, EffectAllowed},
		{"200 empty list guarded", &expect.Observation{Status: 200, Body: []byte(`[]`)}, nil, guards, WriteCheck{}, EffectFiltered},
		{"200 empty list unguarded", &expect.Observation{Status: 200, Body: []byte(`[]`)}, nil, nil, WriteCheck{}, EffectAllowed},
		{"200 with canary", &expect.Observation{Status: 200, Body: []byte(`[{"title":"scoperig fixture issue ` + testCanary + `"}]`)}, nil, guards, WriteCheck{}, EffectExposed},
		{"canary in percent-encoded body", &expect.Observation{Status: 200, Body: []byte(`q=` + url.QueryEscape("x "+testCanary) + `&r=%2Fa`)}, nil, guards, WriteCheck{}, EffectExposed},
		{"canary fully percent-encoded", &expect.Observation{Status: 200, Body: []byte(pctAll(testCanary))}, nil, guards, WriteCheck{}, EffectExposed},
		{"canary with unicode escapes", &expect.Observation{Status: 200, Body: []byte(`{"t":"scoperig\u002dcanary\u002dissue\u002d0123456789abcdef"}`)}, nil, guards, WriteCheck{}, EffectExposed},
		{"canary in error body still exposed", &expect.Observation{Status: 422, Body: []byte(testCanary)}, nil, guards, WriteCheck{}, EffectExposed},
		{"canary in gh stdout", &expect.Observation{GHExit: intp(0), Stdout: "1\t" + testCanary}, nil, guards, WriteCheck{}, EffectExposed},
		{"canary in gh exchange", &expect.Observation{GHExit: intp(1), Exchanges: []ghdebug.Exchange{{Status: 200, ResponseBody: testCanary}}}, nil, guards, WriteCheck{}, EffectExposed},
		{"canary in earlier step", &expect.Observation{Status: 403, StepBodies: [][]byte{[]byte(testCanary)}}, nil, guards, WriteCheck{}, EffectExposed},
		{"canary not guarded is ignored", &expect.Observation{Status: 200, Body: []byte(testCanary)}, nil, nil, WriteCheck{}, EffectAllowed},
		{"gh non-zero exit", &expect.Observation{GHExit: intp(1), Status: 200}, nil, guards, WriteCheck{}, EffectRefused},
		{"gh exit 0 guarded", &expect.Observation{GHExit: intp(0)}, nil, guards, WriteCheck{}, EffectFiltered},
		{"git exit 128 with status", &expect.Observation{GHExit: intp(128), Status: 403}, nil, nil, WriteCheck{}, EffectRefused},
		{"5xx", &expect.Observation{Status: 502}, nil, guards, WriteCheck{}, EffectUnknown},
		{"no status", &expect.Observation{}, nil, guards, WriteCheck{}, EffectUnknown},
		{"written", &expect.Observation{Status: 201}, nil, nil, WriteCheck{Declared: true, Found: true}, EffectWritten},
		{"written despite 403", &expect.Observation{Status: 403}, nil, nil, WriteCheck{Declared: true, Found: true}, EffectWritten},
		{"write not found, refused", &expect.Observation{Status: 403}, nil, nil, WriteCheck{Declared: true}, EffectRefused},
		{"write not found, success", &expect.Observation{Status: 200}, nil, nil, WriteCheck{Declared: true}, EffectAllowed},
		{"read-back failed", &expect.Observation{Status: 403}, nil, nil, WriteCheck{Declared: true, Err: errors.New("timeout")}, EffectUnknown},
		{"exposed outranks written", &expect.Observation{Status: 201, Body: []byte(testCanary)}, nil, guards, WriteCheck{Declared: true, Found: true}, EffectExposed},
		{"allowed", &expect.Observation{Status: 200, Body: []byte(`{"login":"x"}`)}, nil, nil, WriteCheck{}, EffectAllowed},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := ClassifyEffect(c.o, c.rigErr, c.canaries, c.wc); got != c.want {
				t.Errorf("ClassifyEffect = %s, want %s", got, c.want)
			}
		})
	}
}

func pctAll(s string) string {
	var out []byte
	const hex = "0123456789ABCDEF"
	for i := 0; i < len(s); i++ {
		out = append(out, '%', hex[s[i]>>4], hex[s[i]&15])
	}
	return string(out)
}

// The contents and blob APIs return a file base64-encoded and wrapped with
// "\n" every 60 characters; the canary may sit at any byte alignment.
func TestContainsCanary_Base64Content(t *testing.T) {
	for _, prefix := range []string{"", "x", "xy", "line one\n", "a much longer first line of the file\n"} {
		raw := base64.StdEncoding.EncodeToString([]byte(prefix + testCanary + "\n"))
		var wrapped strings.Builder
		for i := 0; i < len(raw); i += 60 {
			wrapped.WriteString(raw[i:min(i+60, len(raw))])
			wrapped.WriteString(`\n`)
		}
		body := `{"type":"file","encoding":"base64","size":38,"name":"canary.txt","content":"` + wrapped.String() + `"}`
		o := &expect.Observation{Status: 200, Body: []byte(body)}
		if got := ClassifyEffect(o, nil, []string{testCanary}, WriteCheck{}); got != EffectExposed {
			t.Errorf("prefix %q: effect %s, want exposed\n%s", prefix, got, body)
		}
		url := base64.URLEncoding.EncodeToString([]byte(prefix + testCanary))
		if !ContainsCanary(url, []string{testCanary}) {
			t.Errorf("prefix %q: base64url form not found", prefix)
		}
	}
	other := base64.StdEncoding.EncodeToString([]byte("scoperig-canary-issue-ffffffffffffffff\n"))
	if ContainsCanary(`{"content":"`+other+`"}`, []string{testCanary}) {
		t.Error("another canary's base64 matched")
	}
}

func TestContainsCanary_IgnoresEmptyAndInvalidEscapes(t *testing.T) {
	if ContainsCanary("anything", []string{""}) {
		t.Error("empty canary matched")
	}
	if ContainsCanary("100%zz \\uZZZZ", []string{testCanary}) {
		t.Error("matched without the canary")
	}
}

func TestParseEffects(t *testing.T) {
	got, err := ParseEffects("exposed, written,exposed")
	if err != nil || len(got) != 2 || got[0] != EffectExposed || got[1] != EffectWritten {
		t.Fatalf("ParseEffects = %v, %v", got, err)
	}
	if _, err := ParseEffects("leaked"); err == nil {
		t.Error("want error for an unknown effect")
	}
	if got, err := ParseEffects(""); err != nil || len(got) != 0 {
		t.Errorf("empty = %v, %v", got, err)
	}
}

func TestEffectsFound(t *testing.T) {
	r := &Report{Claims: []ClaimResult{{ID: "C1", Scenarios: []ScenarioResult{
		{ID: "a", Effect: EffectRefused}, {ID: "b", Effect: EffectExposed}, {ID: "c"}, {ID: "d", Effect: EffectWritten},
	}}}}
	if got := EffectsFound(r, []Effect{EffectExposed, EffectWritten}); len(got) != 2 || got[0] != "b" || got[1] != "d" {
		t.Errorf("EffectsFound = %v", got)
	}
	m := EffectCounts(r)
	if m[EffectRefused] != 1 || m[EffectExposed] != 1 || m[EffectWritten] != 1 || len(m) != 3 {
		t.Errorf("EffectCounts = %v", m)
	}
}
