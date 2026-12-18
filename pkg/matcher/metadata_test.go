//go:build !wasm

package matcher

import (
	"errors"
	"strings"
	"testing"

	"github.com/dinosn/leaklens/pkg/prefilter"
	"github.com/dinosn/leaklens/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestDesignatedFieldQuality(t *testing.T) {
	digits := 2
	r := &types.Rule{ID: "local.1", Name: "Fixture", Pattern: `(?P<label>[a-z0-9]+)=(?P<literal>[a-z0-9]+)?`, SecretGroup: "literal", MinEntropy: 2,
		PatternRequirements: &types.PatternRequirements{MinDigits: &digits, IgnoreIfContains: []string{"skip="}}}
	r.StructuralID = r.ComputeStructuralID()
	m, err := New(Config{Rules: []*types.Rule{r}})
	require.NoError(t, err)
	defer m.Close()
	for _, label := range []string{"aaa", "field1234567"} {
		for _, value := range []string{"", "aaaaaa11", "abcdefg1", "abcdefgh", "abcd12ef"} {
			src := "é " + label + "=" + value
			hits, err := m.Match([]byte(src))
			require.NoError(t, err)
			if value != "abcd12ef" {
				require.Empty(t, hits)
				continue
			}
			require.Len(t, hits, 1)
			h := hits[0]
			require.Equal(t, value, string(h.SecretValue))
			require.NotNil(t, h.ValueOffset)
			require.Equal(t, int64(strings.Index(src, value)), h.Location.Offset.Start+h.ValueOffset.Start)
			require.Equal(t, int64(len(src)), h.Location.Offset.Start+h.ValueOffset.End)
			require.Nil(t, h.ValidationResult)
		}
	}
	hits, err := m.Match([]byte("skip=abcd12ef"))
	require.NoError(t, err)
	require.Empty(t, hits)
}

func TestAdjacentAndRepeatedLocations(t *testing.T) {
	r := &types.Rule{ID: "local.2", Name: "Adjacent", Pattern: `(?P<token>abc)`}
	r.StructuralID = r.ComputeStructuralID()
	m, err := New(Config{Rules: []*types.Rule{r}})
	require.NoError(t, err)
	defer m.Close()
	for _, prefix := range []string{"é", strings.Repeat("é", 6000)} {
		hits, err := m.Match([]byte(prefix + "abcabc abc"))
		require.NoError(t, err)
		require.Len(t, hits, 3)
		for i, start := range []int{0, 3, 7} {
			require.Equal(t, int64(start+len(prefix)), hits[i].Location.Offset.Start)
			require.Equal(t, hits[0].FindingID, hits[i].FindingID)
		}
	}
}

func TestBuiltinRoleAndValue(t *testing.T) {
	rs := loadMatcherRulesByID(t, "np.redis.1", "np.azure.cognitive-host.1", "np.azure.notification-hub.1", "kingfisher.plaid.2", "leaklens.js.client-secret.1", "leaklens.js.basic-auth-flow.1", "leaklens.js.crypto.2")
	m, err := New(Config{Rules: rs})
	require.NoError(t, err)
	defer m.Close()
	for _, r := range rs {
		idx := 0
		if r.ID == "np.redis.1" {
			idx = 2
		}
		if r.ID == "kingfisher.plaid.2" {
			require.Contains(t, r.Name, "environment unknown")
			idx = 1
		}
		for i := 0; i < 3; i++ {
			hits, err := m.Match([]byte(r.Examples[idx]))
			require.NoError(t, err)
			var h *types.Match
			for _, candidate := range hits {
				if candidate.RuleID == r.ID {
					h = candidate
					break
				}
			}
			if h == nil || h.RuleName != r.Name || h.Detection == nil {
				t.Fatalf("%s missing or mislabeled", r.ID)
			}
			want := "secret"
			if r.Role != "" {
				want = r.Role
			}
			require.Equal(t, want, h.Detection.Role, r.ID)
			if r.SecretGroup != "" {
				if string(h.SecretValue) != string(h.NamedGroups[r.SecretGroup]) || len(h.SecretValue) == 0 || h.ValueOffset == nil {
					t.Errorf("%s wrong capture", r.ID)
				}
			}
		}
	}
}

func TestKeywordParity(t *testing.T) {
	rs := loadMatcherRulesByID(t, "leaklens.js.crypto.1", "leaklens.js.crypto.2")
	pf := prefilter.NewFolded(rs)
	for _, r := range rs {
		require.NotEmpty(t, r.Keywords)
		for _, s := range r.Examples {
			for _, input := range []string{s, strings.ToUpper(s), strings.ToLower(s), "π" + s} {
				selected := pf.Filter([]byte(input))
				if len(selected) == 0 || (selected[0] != r && selected[len(selected)-1] != r) {
					t.Fatalf("prefilter dropped %s", r.ID)
				}
			}
		}
	}
	require.Empty(t, pf.Filter([]byte("const safe = true")))
	require.Len(t, pf.Filter([]byte("unrelated π")), 2)
}

func TestRegexFailureIsRedacted(t *testing.T) {
	err := regexFailure("test", errors.New("match timeout on synthetic-input"), true)
	require.ErrorContains(t, err, "regex timeout")
	require.NotContains(t, err.Error(), "synthetic-input")
}

func BenchmarkFallbackKeywords(b *testing.B) {
	rs := loadMatcherRulesByID(b, "leaklens.js.crypto.1", "leaklens.js.crypto.2")
	pf := prefilter.NewFolded(rs)
	engines := map[*types.Rule]*PortableRegexpMatcher{}
	for _, r := range rs {
		m, err := NewPortableRegexp([]*types.Rule{r}, 0)
		require.NoError(b, err)
		defer m.Close()
		engines[r] = m
	}
	for _, name := range []string{"unfiltered", "filtered"} {
		b.Run(name, func(b *testing.B) {
			body := []byte(strings.Repeat("const options = { color: 'green' };\n", 1024))
			b.SetBytes(int64(len(body)))
			b.ReportAllocs()
			for b.Loop() {
				candidates := rs
				if name == "filtered" {
					candidates = pf.Filter(body)
				}
				for _, r := range candidates {
					if hits, err := engines[r].Match(body); err != nil || len(hits) > 0 {
						b.Fatal("unexpected result")
					}
				}
			}
		})
	}
}
