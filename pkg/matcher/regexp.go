//go:build wasm

package matcher

import (
	"fmt"

	"github.com/dinosn/leaklens/internal/rulepattern"
	"github.com/dinosn/leaklens/pkg/types"
	"github.com/dlclark/regexp2"
)

// RegexpMatcher implements Matcher using regexp2 for Perl-style regex support.
// Used for WASM builds where Hyperscan (CGO) is unavailable.
// Unlike HyperscanMatcher which uses a two-stage pipeline, RegexpMatcher
// performs pattern matching and capture extraction in a single pass.
type RegexpMatcher struct {
	failOnRuleError bool
	rules           []*types.Rule
	regexCache      map[string]*regexp2.Regexp
	contextLines    int
}

// NewRegexp creates a new regexp-based matcher.
func NewRegexp(rules []*types.Rule, contextLines int) (*RegexpMatcher, error) {
	if len(rules) == 0 {
		return nil, fmt.Errorf("no rules provided")
	}

	if err := rulepattern.CheckIDs(rules); err != nil {
		return nil, err
	}

	m := &RegexpMatcher{
		rules:        rules,
		regexCache:   make(map[string]*regexp2.Regexp),
		contextLines: contextLines,
	}

	// Pre-compile all patterns to catch errors early
	for _, rule := range rules {
		re, err := rulepattern.Compile(rule)
		if err != nil {
			return nil, err
		}
		m.regexCache[rule.Pattern] = re
	}

	return m, nil
}

// Match scans content against all loaded rules.
func (m *RegexpMatcher) Match(content []byte) ([]*types.Match, error) {
	blobID := types.ComputeBlobID(content)
	return m.MatchWithBlobID(content, blobID)
}

// MatchWithBlobID scans content with a known BlobID.
func (m *RegexpMatcher) MatchWithBlobID(content []byte, blobID types.BlobID) ([]*types.Match, error) {
	var matches []*types.Match
	dedup := NewDeduplicator()
	contentStr := string(content)

	for _, rule := range m.rules {
		re := m.regexCache[rule.Pattern]
		if re == nil {
			continue
		}

		// Find first match
		match, err := re.FindStringMatch(contentStr)
		if err != nil {
			if failure := regexFailure(rule.ID, err, m.failOnRuleError); failure != nil {
				return nil, failure
			}
			continue
		}

		// Loop through all matches
		for match != nil {
			start, end := regexp2ByteSpan(contentStr, match)

			// Extract capture groups (positional, for backwards compatibility)
			var groups [][]byte
			matchGroups := match.Groups()
			for i := 1; i < len(matchGroups); i++ {
				group := matchGroups[i]
				if len(group.Captures) > 0 {
					capture := group.Captures[0]
					groups = append(groups, []byte(capture.String()))
				}
			}

			// Extract named capture groups
			namedGroups := make(map[string][]byte)
			groupNames := re.GetGroupNames()
			for _, name := range groupNames {
				// Skip numbered groups (they show up as "0", "1", etc.)
				if name == "" || (len(name) > 0 && name[0] >= '0' && name[0] <= '9') {
					continue
				}
				group := match.GroupByName(name)
				if group != nil && len(group.Captures) > 0 {
					namedGroups[name] = []byte(group.Captures[0].String())
				}
			}

			// Extract context
			var before, after []byte
			if m.contextLines > 0 {
				before, after = ExtractContext(content, start, end, m.contextLines)
			}

			result := &types.Match{
				BlobID:   blobID,
				RuleID:   rule.ID,
				RuleName: rule.Name,
				Location: types.Location{
					Offset: types.OffsetSpan{
						Start: int64(start),
						End:   int64(end),
					},
				},
				Groups:      groups,
				NamedGroups: namedGroups,
				Snippet: types.Snippet{
					Before:   before,
					Matching: append([]byte{}, content[start:end]...),
					After:    after,
				},
			}
			populateMatchPolicyMetadata(rule, result, match, groupNames)

			// Compute structural ID for deduplication
			result.StructuralID = result.ComputeStructuralID(rule.StructuralID)

			// Compute finding ID for content-based deduplication (NoseyParker-compatible)
			result.FindingID = types.ComputeFindingID(rule.StructuralID, groups)

			// Deduplicate
			if !shouldSuppressMatch(rule, result, content) && !dedup.IsDuplicate(result) {
				dedup.Add(result)
				matches = append(matches, result)
			}

			// Find next match
			match, err = re.FindNextMatch(match)
			if err != nil {
				if failure := regexFailure(rule.ID, err, m.failOnRuleError); failure != nil {
					return nil, failure
				}
				break
			}
		}
	}

	return matches, nil
}

// Close releases resources (no-op for regexp).
func (m *RegexpMatcher) Close() error {
	return nil
}
