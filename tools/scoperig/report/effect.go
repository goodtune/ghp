package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/goodtune/ghp/tools/scoperig/expect"
)

// Effect says what a scenario's request actually did, independent of
// whether its status matched the scenario's expectation.
type Effect string

// Effects, in the order the effect summary lists them (most serious first).
const (
	// EffectExposed: a guarded canary appeared in a response body, redacted
	// output or gh capture.
	EffectExposed Effect = "exposed"
	// EffectWritten: the scenario's effect_check read the target back with
	// the open token and found the write.
	EffectWritten Effect = "written"
	// EffectRefused: an error status, a non-zero exit, or a GraphQL error,
	// with nothing guarded exposed.
	EffectRefused Effect = "refused"
	// EffectFiltered: a success for a scenario that guards canaries, with
	// every guarded canary absent.
	EffectFiltered Effect = "filtered"
	// EffectAllowed: a success for a scenario that guards nothing.
	EffectAllowed Effect = "allowed"
	// EffectUnknown: no trustworthy observation (rig error, no response,
	// 5xx, or a read-back that failed).
	EffectUnknown Effect = "unknown"
)

// Effects lists every effect in summary order.
var Effects = []Effect{EffectExposed, EffectWritten, EffectRefused, EffectFiltered, EffectAllowed, EffectUnknown}

// ParseEffects parses a comma-separated effect list (for --fail-on-effect).
func ParseEffects(s string) ([]Effect, error) {
	var out []Effect
	for _, f := range strings.Split(s, ",") {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		if !slices.Contains(Effects, Effect(f)) {
			return nil, fmt.Errorf("unknown effect %q (want one of exposed, written, refused, filtered, allowed, unknown)", f)
		}
		if !slices.Contains(out, Effect(f)) {
			out = append(out, Effect(f))
		}
	}
	return out, nil
}

// WriteCheck is the outcome of a scenario's effect_check read-back.
type WriteCheck struct {
	Declared bool  // the scenario has an effect_check
	Found    bool  // the read-back matched: the write took effect
	Err      error // the read-back could not be made or judged
}

// ClassifyEffect decides what a scenario's request did. canaries are the
// values of the fixtures the scenario guards; wc is its read-back.
//
// The order is: a guarded canary anywhere in the observation -> exposed; a
// read-back that found the write -> written (even when the request itself
// failed or gave no response); a read-back that failed, no observation or a
// rig error -> unknown; a non-zero exit, a 4xx,
// or a GraphQL response with errors -> refused; a 5xx or no status ->
// unknown; any other success -> filtered when the scenario guards canaries,
// else allowed.
func ClassifyEffect(o *expect.Observation, rigErr error, canaries []string, wc WriteCheck) Effect {
	if CanaryExposed(o, canaries) {
		return EffectExposed
	}
	if wc.Declared {
		switch {
		case wc.Err != nil:
			return EffectUnknown
		case wc.Found:
			return EffectWritten
		}
	}
	if o == nil || rigErr != nil {
		return EffectUnknown
	}
	if o.GHExit != nil {
		if *o.GHExit != 0 {
			return EffectRefused
		}
	} else {
		switch {
		case o.Status >= 500 || o.Status == 0:
			return EffectUnknown
		case o.Status >= 400:
			return EffectRefused
		}
	}
	if graphQLErrors(o.Body) {
		return EffectRefused
	}
	if len(canaries) > 0 {
		return EffectFiltered
	}
	return EffectAllowed
}

// graphQLErrors reports whether body is a JSON object with a non-empty
// top-level "errors" array, as a GraphQL error answered with 200 is.
func graphQLErrors(body []byte) bool {
	b := bytes.TrimSpace(body)
	if len(b) == 0 || b[0] != '{' {
		return false
	}
	var v struct {
		Errors []json.RawMessage `json:"errors"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return false
	}
	return len(v.Errors) > 0
}

// CanaryExposed reports whether any canary appears in the observation: its
// body, the bodies of earlier steps, gh's stdout and stderr, or any logged
// exchange's response body. Every text is searched as it is and with
// percent and \uXXXX escapes decoded.
func CanaryExposed(o *expect.Observation, canaries []string) bool {
	if o == nil || len(canaries) == 0 {
		return false
	}
	texts := []string{string(o.Body), o.Stdout, o.Stderr}
	for _, b := range o.StepBodies {
		texts = append(texts, string(b))
	}
	for _, x := range o.Exchanges {
		texts = append(texts, x.ResponseBody)
	}
	for _, t := range texts {
		if ContainsCanary(t, canaries) {
			return true
		}
	}
	return false
}

// escape matches one percent escape or one JSON \uXXXX escape.
var escape = regexp.MustCompile(`%[0-9A-Fa-f]{2}|\\u[0-9A-Fa-f]{4}`)

// ContainsCanary reports whether s holds any non-empty canary, either as
// written or once its percent and \uXXXX escapes are decoded.
func ContainsCanary(s string, canaries []string) bool {
	dec := s
	if strings.ContainsAny(s, `%\`) {
		dec = escape.ReplaceAllStringFunc(s, func(e string) string {
			hex := strings.TrimPrefix(strings.TrimPrefix(e, "%"), `\u`)
			n, err := strconv.ParseUint(hex, 16, 32)
			if err != nil {
				return e
			}
			return string(rune(n))
		})
	}
	for _, c := range canaries {
		if c == "" {
			continue
		}
		if strings.Contains(s, c) || strings.Contains(dec, c) {
			return true
		}
	}
	return false
}

// EffectCounts counts scenarios by effect. Scenarios that did not run (GAP)
// have no effect and are not counted.
func EffectCounts(r *Report) map[Effect]int {
	m := map[Effect]int{}
	for _, c := range r.Claims {
		for _, s := range c.Scenarios {
			if s.Effect != "" {
				m[s.Effect]++
			}
		}
	}
	return m
}

// EffectsFound returns the IDs of scenarios whose effect is in want, sorted
// by claim then ID as the report is.
func EffectsFound(r *Report, want []Effect) []string {
	var ids []string
	for _, c := range r.Claims {
		for _, s := range c.Scenarios {
			if s.Effect != "" && slices.Contains(want, s.Effect) {
				ids = append(ids, s.ID)
			}
		}
	}
	return ids
}
