package check

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/dinosn/leaklens/pkg/matcher"
	"github.com/dinosn/leaklens/pkg/types"
)

func newChecker(t *testing.T, depth int) *Checker {
	t.Helper()
	c, err := New(Options{MaxDecodeDepth: depth})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := c.Close(); err != nil {
			t.Error(err)
		}
	})
	return c
}

func run(t *testing.T, c *Checker, input string) []Issue {
	t.Helper()
	hits, err := c.Check(context.Background(), []byte(input))
	if err != nil {
		t.Fatal(err)
	}
	return hits
}

const sample = "Synthetic7-Check_42"

func TestLocalSettings(t *testing.T) {
	c := newChecker(t, 0)
	for _, layout := range []string{
		"export DATABASE_PASSWORD=%s # comment\r\n",
		`[{"name":"API_KEY","value":"%s"}]`,
		`{"value":"%s","key":"db_password"}`,
		`{"password":{"type":"String","value":"%s"}}`,
		`{"apiKey":{"type":"String","value":"%s"}}`,
		`<password type="string">%s</password>`,
		`<settings><apiKey type="string">%s</apiKey></settings>`,
		"  \n  const cfg = {clientSecret: '%s'};",
		`{"title":"é","password":"%s"}`,
		"X-API-Key: %s",
	} {
		s := fmt.Sprintf(layout, sample)
		hits := run(t, c, s)
		i := strings.Index(s, sample)
		if len(hits) != 1 || hits[0].Location.Offset != span(i, i+len(sample)) || hits[0].Detection.Role != "secret" {
			t.Errorf("%s: unexpected evidence %+v", layout, hits)
		}
	}
	// Only known configuration names can appear in reasons.
	for _, fieldName := range []string{"OPENAI_API_KEY", "ANTHROPIC_API_KEY", "AZURE_AD_CLIENT_SECRET", "VERCEL_TOKEN", "UPSTASH_REDIS_REST_TOKEN", "GITLAB_ACCESS_TOKEN", "SLACK_BOT_TOKEN", "DISCORD_WEBHOOK_URL", "SUPABASE_SERVICE_ROLE_SECRET"} {
		name, _, _ := strings.Cut(strings.ToLower(fieldName), "_")
		s := fieldName + "=" + sample
		hits := run(t, c, s)
		if len(hits) != 1 || hits[0].RuleID != configID || hits[0].Detection.Confidence != "low" || !strings.Contains(hits[0].Detection.Reason, name+" configuration") {
			t.Errorf("bad attribution for %s: %+v", name, hits)
		}
	}
	for _, s := range []string{
		`[{"name":"API_KEY"},{"value":"%s"}]`,
		`{"password":{"child":{"value":"%s"}}}`,
		`{"name":"password","value":{"child":"%s"}}`,
		`<config><name>password</name><value>%s</value></config>`,
		`{"public_token":"%s"}`,
		`{"supabase_public_api_key":"%s"}`,
		`{"gitlab_sample_token":"%s"}`,
		`{"token":"process.env.%s"}`,
		`const password = lookup("%s")`,
	} {
		if hits := run(t, c, fmt.Sprintf(s, sample)); len(hits) != 0 {
			t.Errorf("unexpected alert for %s: %+v", s, hits)
		}
	}
}

func benignControls() []string {
	var controls []string
	for _, group := range []struct {
		key    string
		values []string
	}{
		{"password", []string{
			"Enter your password", "Forgot password?", "Password must contain eight characters", "Please choose a new password",
			"Passwort eingeben", "Mot de passe oublié", "Retype password", "Change your password",
			"current-password", "new-password", "autocomplete-password", "passwordHelpText", "passwordValidationMessage",
			"password.reset.title", "settings.password.label", "form.fields.password.placeholder",
		}},
		{"apiKey", []string{
			"YOUR_API_KEY_HERE", "REPLACE_WITH_YOUR_KEY", "YOUR_TOKEN_GOES_HERE", "example_api_key_123456", "$(API_KEY)", "{{ .Values.api_key }}", "__INSERT_API_KEY__", "<your-api-key>",
			"process.env.API_KEY", "window.runtime.apiKey", "import.meta.env.VITE_API_KEY", "settings.credentials.apiKey", "config.application.api_key", "vault://service/api_key", "secret-manager://project/shared/api_key", "reference.application.apiKey",
		}},
	} {
		for _, value := range group.values {
			s, _ := json.Marshal(map[string]string{group.key: value})
			controls = append(controls, string(s))
		}
	}
	return controls
}

func TestBenignControls(t *testing.T) {
	c := newChecker(t, 0)
	for _, s := range benignControls() {
		if hits := run(t, c, s); len(hits) > 0 {
			t.Errorf("benign %q: %+v", s, hits)
		}
	}
}

func encode(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

type representation struct {
	input string
	enc   []string
}

func representations(s string) []representation {
	percent, unicode := &strings.Builder{}, &strings.Builder{}
	for _, b := range []byte(s) {
		fmt.Fprintf(percent, "%%%02X", b)
	}
	for _, unit := range utf16.Encode([]rune(s)) {
		fmt.Fprintf(unicode, "\\u%04x", unit)
	}
	return []representation{
		{encode(s), []string{"base64"}},
		{hex.EncodeToString([]byte(s)), []string{"hex"}},
		{percent.String(), []string{"percent"}},
		{unicode.String(), []string{"unicode"}},
		{encode(encode(s)), []string{"base64", "base64"}},
	}
}

func TestWholeTextDecoding(t *testing.T) {
	c := newChecker(t, 2)
	s := "DATABASE_PASSWORD=" + sample
	cases := append(representations(s), representation{base64.RawURLEncoding.EncodeToString([]byte(s)), []string{"base64"}})
	for _, tc := range cases {
		input := "\n  " + tc.input + "\n"
		c.depth = len(tc.enc) - 1
		if hits := run(t, c, input); len(hits) > 0 {
			t.Errorf("depth limit failed for %v: %+v", tc.enc, hits)
		}
		c.depth++
		hits := run(t, c, input)
		if len(hits) != 1 {
			t.Errorf("%v: %d issues", tc.enc, len(hits))
			continue
		}
		hit := hits[0]
		if hit.Location.Offset != span(3, 3+len(tc.input)) || hit.Location.Source.Start != (types.SourcePoint{Line: 2, Column: 3}) || hit.DecodedOffset == nil || *hit.DecodedOffset != span(len(s)-len(sample), len(s)) || !slices.Equal(hit.Detection.Encodings, tc.enc) || hit.Detection.Depth != len(tc.enc) {
			t.Errorf("incorrect provenance: %+v", hit)
		}
		out, _ := json.Marshal(hit)
		if bytes.Contains(out, []byte(tc.input)) || bytes.Contains(out, []byte(sample)) {
			t.Error("unredacted representation")
		}
	}
	for _, bad := range []string{"%41%42%GG", `\u0050\u0Q40`, "AABB00CC", "prefix: " + encode(s), encode(encode(encode(s)))} {
		if hits := run(t, c, bad); len(hits) != 0 {
			t.Error("malformed, partial or over-depth content accepted")
		}
	}
}

func TestCheckLimits(t *testing.T) {
	for _, depth := range []int{-1, 3} {
		if _, err := New(Options{MaxDecodeDepth: depth}); err == nil {
			t.Error("invalid depth")
		}
	}
	c := newChecker(t, 0)
	for _, b := range [][]byte{make([]byte, MaxBytes+1), {0}, {0xff}} {
		if _, err := c.Check(context.Background(), b); err == nil {
			t.Error("invalid input accepted")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.Check(ctx, []byte("hello")); !errors.Is(err, context.Canceled) {
		t.Error(err)
	}
}

func TestSameRecordEvidence(t *testing.T) {
	rs := []*types.Rule{
		{ID: "support", Name: "Support", Role: "context", Pattern: `(?P<token>region_oda)`},
		{ID: "specific", Name: "Specific", Pattern: `(?P<token>Synthetic7-Check_42)`, Confidence: "medium", DependsOnRule: []types.RuleDependency{{RuleID: "support", Variable: "region"}}},
	}
	rules := map[string]*types.Rule{}
	for _, r := range rs {
		r.StructuralID = r.ComputeStructuralID()
		rules[r.ID] = r
	}
	engine, err := matcher.New(matcher.Config{Rules: rs})
	if err != nil {
		t.Fatal(err)
	}
	c := &Checker{rules: rules, engine: engine}
	defer c.Close()
	s := fmt.Sprintf(`[{"region":"region_oda","password":"%s"},{"password":"%s"},{"region":"region_oda","pad":"%s","password":"%s"}]`, sample, sample, strings.Repeat("a", 2050), sample)
	hits := run(t, c, s)
	if len(hits) != 3 {
		t.Fatalf("lost distinct locations: %+v", hits)
	}
	for i, hit := range hits {
		d := hit.Detection
		if hit.RuleID != "specific" || d.Confidence != "medium" || !slices.Equal(d.Alternates, []string{configID}) || slices.Contains(d.Related, "support") != (i == 0) {
			t.Errorf("wrong context or priority at %d: %+v", i, hit)
		}
	}
}
