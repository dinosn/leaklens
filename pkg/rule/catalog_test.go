//go:build !wasm

package rule_test

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/dinosn/leaklens/pkg/matcher"
	"github.com/dinosn/leaklens/pkg/rule"
	"github.com/dinosn/leaklens/pkg/types"
)

func TestCatalog(t *testing.T) {
	rs, err := rule.NewLoader().LoadBuiltinRules()
	if err != nil {
		t.Fatal(err)
	}
	if err := rule.ValidateCatalog(rs); err != nil {
		t.Fatal(err)
	}
	catalog, err := matcher.New(matcher.Config{Rules: rs, FailOnRuleError: true})
	if err != nil {
		t.Fatal(err)
	}
	defer catalog.Close()
	b, err := os.ReadFile("testdata/catalog-known.txt")
	if err != nil {
		t.Fatal(err)
	}
	known := map[string]bool{}
	for row := range strings.Lines(string(b)) {
		row = strings.TrimSpace(row)
		if row != "" && !strings.HasPrefix(row, "#") {
			known[row] = true
		}
	}
	var pos, neg, miss, falseHit, nativePos, nativeNeg int
	for _, r := range rs {
		single, err := matcher.NewPortableRegexp([]*types.Rule{r}, 0)
		if err != nil {
			t.Fatalf("%s: %v", r.ID, err)
		}
		for _, set := range []struct {
			name     string
			values   []string
			positive bool
		}{
			{"examples", r.Examples, true}, {"negative_examples", r.NegativeExamples, false},
		} {
			for ix, example := range set.values {
				key := fmt.Sprintf("%s %s %d", r.ID, set.name, ix+1)
				owner := func(engine matcher.Matcher) bool {
					hits, err := engine.Match([]byte(example))
					if err != nil {
						t.Fatalf("%s: %v", key, err)
					}
					for _, m := range hits {
						if m.RuleID == r.ID && m.RuleName == r.Name {
							return true
						}
					}
					return false
				}
				want := set.positive != known[key]
				isolated, full := owner(single), owner(catalog)
				if full != want || isolated != want {
					t.Errorf("%s: isolated=%v catalog=%v want=%v (review the fixture and known list)", key, isolated, full, want)
				}
				delete(known, key)
				if strings.HasPrefix(r.ID, "leaklens.") {
					if set.positive {
						nativePos++
					} else {
						nativeNeg++
					}
				}
				if set.positive {
					pos++
					if !full {
						miss++
					}
				} else {
					neg++
					if full {
						falseHit++
					}
				}
			}
		}
		single.Close()
	}
	for key := range known {
		t.Errorf("orphan catalog exception: %s", key)
	}
	if pos < 1080 || neg < 351 || nativePos < 37 || nativeNeg < 47 {
		t.Fatalf("lost catalog fixtures (positive=%d negative=%d LeakLens=%d/%d)", pos, neg, nativePos, nativeNeg)
	}
	t.Logf("%d rules, %d/%d positive owners, %d/%d negative owners", len(rs), pos-miss, pos, falseHit, neg)
}

func TestCatalogRejectsAmbiguity(t *testing.T) {
	a := &types.Rule{ID: "first", Name: "one", Pattern: `(?P<label>abc)`}
	for _, b := range []*types.Rule{
		{ID: a.ID, Name: "two", Pattern: "other"},
		{ID: "second", Name: "two", Pattern: `(?P<other>abc)`},
		{ID: "second", Name: "two", Pattern: "other", DependsOnRule: []types.RuleDependency{{RuleID: "missing", Variable: "name"}}},
		{ID: "second", Name: "two", Pattern: "other", SecretGroup: "missing"},
		{ID: "second", Name: "two", Pattern: "(other)", SecretGroup: "1"},
		{ID: "second", Name: "two", Pattern: "other", Confidence: "certain"},
		{ID: "second", Name: "two", Pattern: "other", Role: "invalid"},
	} {
		if err := rule.ValidateCatalog([]*types.Rule{a, b}); err == nil {
			t.Errorf("accepted invalid rule %v", b)
		}
	}
}

func TestMailerFixtureWithoutFinalField(t *testing.T) {
	rs, err := rule.NewLoader().LoadBuiltinRules()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rs {
		if r.ID != "np.phpmailer.1" {
			continue
		}
		engine, err := matcher.New(matcher.Config{Rules: []*types.Rule{r}, FailOnRuleError: true})
		if err != nil {
			t.Fatal(err)
		}
		defer engine.Close()
		for i, s := range r.Examples {
			missing := strings.ReplaceAll(s, "$mail->Password", strings.Repeat(" ", 256)+"$mail->Unrelated")
			if hits, err := engine.Match([]byte(missing)); err != nil || len(hits) != 0 {
				t.Errorf("example %d incomplete, got %d results, error %v", i+1, len(hits), err)
			}
		}
		return
	}
	t.Fatal("missing mailer rule")
}
