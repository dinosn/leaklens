package check

import (
	"crypto/sha3"
	"fmt"
	"strings"
	"testing"
)

// Reproduce the independent configuration layouts and input distribution from
// docs/betterleaks-comparison/method.md. No provider tokens or raw fixture
// values need to be stored. Compare the full source span, not just an alert.
func matrixValues(t *testing.T) []string {
	const alnum = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	var inputs []string
	for _, a := range []struct{ name, chars string }{{"hex", "0123456789abcdef"}, {"alnum", alnum}, {"url", alnum + "-_"}} {
		for _, size := range []int{16, 24, 32, 40, 48, 64} {
			for seed := 0; seed < 8; seed++ {
				stream := sha3.SumSHAKE256(fmt.Appendf(nil, "qa:%s:%d:%d", a.name, size, seed), 200)
				n := len(a.chars)
				var b strings.Builder
				for _, r := range stream {
					if int(r) < 256/n*n {
						b.WriteByte(a.chars[int(r)%n])
					}
					if b.Len() == size {
						break
					}
				}
				if b.Len() != size {
					t.Fatal("insufficient test stream")
				}
				inputs = append(inputs, b.String())
			}
		}
	}
	return inputs
}

func TestConfigurationMatrix(t *testing.T) {
	if testing.Short() {
		t.Skip("full configuration matrix")
	}
	c := newChecker(t, 0)
	inputs := matrixValues(t)
	for _, layout := range []struct{ name, format string }{
		{"js-api", `const cfg = {apiKey: "%s"};`},
		{"js-client", `const cfg = {clientSecret: "%s"};`},
		{"js-secret", `const cfg = {apiSecret: "%s"};`},
		{"js-password", `const cfg = {password: "%s"};`},
		{"dotenv-api", `API_KEY=%s`},
		{"dotenv-password", `DATABASE_PASSWORD=%s`},
		{"react", `REACT_APP_PASSWORD="%s"`},
		{"json-api", `{"apiKey":"%s"}`},
		{"json-name-api", `{"name":"API_KEY","value":"%s"}`},
		{"json-nested-api", `{"apiKey":{"type":"String","value":"%s"}}`},
		{"json-name-password", `{"name":"DB_PASSWORD","value":"%s"}`},
		{"json-nested-password", `{"password":{"type":"String","value":"%s"}}`},
		{"xml-api", `<apiKey type="string">%s</apiKey>`},
		{"xml-password", `<password type="string">%s</password>`},
		{"header", `X-API-Key: %s`},
		{"query", `const url = "https://example.test/report?api_key=%s";`},
	} {
		total, duplicates, providers := 0, 0, map[string]int{}
		for _, value := range inputs {
			src := fmt.Sprintf(layout.format, value)
			start := strings.Index(src, value)
			hits := run(t, c, src)
			if len(hits) > 1 {
				duplicates++
			}
			for _, h := range hits {
				if h.Location.Offset == span(start, start+len(value)) {
					total++
				}
				if h.RuleID != configID && !(layout.name == "react" && h.RuleID == "np.reactapp.2") && !strings.HasPrefix(h.RuleID, "np.generic.") && !strings.HasPrefix(h.RuleID, "leaklens.") {
					providers[h.RuleID]++
				}
			}
		}
		t.Logf("%s: exact=%d/%d multiple=%d provider=%v", layout.name, total, len(inputs), duplicates, providers)
		if total != len(inputs) || duplicates != 0 || len(providers) != 0 {
			t.Errorf("check %s coverage or attribution", layout.name)
		}
	}
}

func TestEncodedMatrix(t *testing.T) {
	if testing.Short() {
		t.Skip("encoded input matrix")
	}
	c := newChecker(t, 2)
	const prefix = "DATABASE_PASSWORD="
	var positives, negatives int
	for _, v := range matrixValues(t) {
		s := prefix + v
		for _, tc := range representations(s) {
			hits := run(t, c, tc.input)
			if len(hits) != 1 || hits[0].DecodedOffset == nil || *hits[0].DecodedOffset != span(len(prefix), len(s)) ||
				hits[0].Location.Offset != span(0, len(tc.input)) || hits[0].Detection.Depth != len(tc.enc) {
				t.Errorf("case %d via %v: expected one complete, mapped result", positives, tc.enc)
			}
			positives++
		}
	}
	for _, s := range benignControls() {
		for _, tc := range representations(s) {
			if hits := run(t, c, tc.input); len(hits) > 0 {
				t.Errorf("benign case %d via %v triggered %s", negatives, tc.enc, hits[0].RuleID)
			}
			negatives++
		}
	}
	t.Logf("%d encoded configurations, %d encoded benign controls", positives, negatives)
}
