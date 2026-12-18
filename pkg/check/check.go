// Package check provides offline, redacted checks for local source and build
// artifacts. Its results intentionally contain no values, snippets or hashes.
package check

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/dinosn/leaklens/pkg/matcher"
	"github.com/dinosn/leaklens/pkg/rule"
	"github.com/dinosn/leaklens/pkg/types"
)

const (
	MaxBytes = 4 << 20
	MaxDepth = 2
)

type Options struct {
	// MaxDecodeDepth is opt-in and applies only to whole text artifacts.
	MaxDecodeDepth int
}

type Issue struct {
	RuleID        string            `json:"rule_id"`
	RuleName      string            `json:"rule_name"`
	Location      types.Location    `json:"location"`
	DecodedOffset *types.OffsetSpan `json:"decoded_offset,omitempty"`
	Detection     types.Detection   `json:"detection"`
}

type Checker struct {
	engine matcher.Matcher
	rules  map[string]*types.Rule
	depth  int
}

func New(opts Options) (*Checker, error) {
	if opts.MaxDecodeDepth < 0 || opts.MaxDecodeDepth > MaxDepth {
		return nil, fmt.Errorf("decode depth must be between 0 and %d", MaxDepth)
	}
	rs, err := rule.NewLoader().LoadBuiltinRules()
	if err != nil {
		return nil, err
	}
	engine, err := matcher.New(matcher.Config{Rules: rs, FailOnRuleError: true})
	if err != nil {
		return nil, err
	}
	c := &Checker{engine: engine, depth: opts.MaxDecodeDepth, rules: map[string]*types.Rule{}}
	for _, r := range rs {
		c.rules[r.ID] = r
	}
	return c, nil
}

func (c *Checker) Close() error { return c.engine.Close() }

// Check uses byte offsets and one-based byte columns. A decoded issue points
// back to its outer envelope, with a separate span inside the decoded text.
func (c *Checker) Check(ctx context.Context, input []byte) ([]Issue, error) {
	if len(input) > MaxBytes {
		return nil, fmt.Errorf("input exceeds %d bytes", MaxBytes)
	}
	if !utf8.Valid(input) || bytes.IndexByte(input, 0) >= 0 {
		return nil, fmt.Errorf("expected UTF-8 text")
	}
	src := input
	remaining := 2 * MaxBytes
	issues := []Issue{}
	var encodings []string
	trimmed := bytes.TrimSpace(input)
	start := bytes.Index(input, trimmed)
	outer := span(start, start+len(trimmed))
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		batch, err := c.inspect(ctx, src)
		if err != nil {
			return nil, err
		}
		for i := range batch {
			hit := &batch[i]
			if len(encodings) > 0 {
				offset := hit.Location.Offset
				hit.DecodedOffset = &offset
				hit.Location.Offset = outer
				hit.Detection.Encodings = slices.Clone(encodings)
				hit.Detection.Depth = len(encodings)
			}
			issues = append(issues, *hit)
		}
		if len(encodings) >= c.depth {
			break
		}
		decoded, kind := decodeText(src)
		if decoded == nil {
			break
		}
		remaining -= len(decoded)
		if remaining < 0 {
			return nil, fmt.Errorf("decoded byte budget exceeded")
		}
		src = decoded
		encodings = append(encodings, kind)
	}
	if len(issues) > 0 {
		// Build one line index per file, including when many encoded issues
		// share an outer span.
		starts := []int{0}
		for i, b := range input {
			if b == '\n' {
				starts = append(starts, i+1)
			}
		}
		point := func(pos int64) types.SourcePoint {
			line := sort.Search(len(starts), func(i int) bool { return starts[i] > int(pos) })
			return types.SourcePoint{Line: line, Column: int(pos) - starts[line-1] + 1}
		}
		for i := range issues {
			loc := &issues[i].Location
			loc.Source = types.SourceSpan{Start: point(loc.Offset.Start), End: point(loc.Offset.End)}
		}
	}
	return issues, ctx.Err()
}

func valueSpan(m *types.Match) types.OffsetSpan {
	s := m.Location.Offset
	if v := m.ValueOffset; v != nil && m.Detection.Role == "secret" {
		return types.OffsetSpan{Start: s.Start + v.Start, End: s.Start + v.End}
	}
	return s
}

// A generic setting name cannot establish an Azure, Google or Twitter/X
// identity. The original rule is retained as evidence, not a provider claim.
func ambiguous(id string) bool {
	switch id {
	case "np.azure.notification-hub.1", "np.google.3", "np.twitter.1", "np.twitter.2":
		return true
	}
	return false
}

func (c *Checker) inspect(ctx context.Context, src []byte) ([]Issue, error) {
	ms, err := c.engine.Match(src)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var candidates []Issue
	records := make(map[types.OffsetSpan]int)
	var literals []types.OffsetSpan
	fields(src, func(f field) {
		if f.record > 0 {
			records[span(f.start, f.end)] = f.record
		}
		if hit, ok := configIssue(f); ok {
			candidates = append(candidates, hit)
			literals = append(literals, hit.Location.Offset)
		}
	})
	sort.Slice(literals, func(a, b int) bool { return literals[a].Start < literals[b].Start })
	// Lookup by object and rule, never by text, line number or a cross-file ID.
	type indexKey struct {
		record int
		id     string
	}
	near := map[indexKey][]int64{}
	record := func(m *types.Match) int {
		if m.ValueOffset == nil {
			return 0
		}
		base := m.Location.Offset.Start
		return records[types.OffsetSpan{Start: base + m.ValueOffset.Start, End: base + m.ValueOffset.End}]
	}
	for _, m := range ms {
		if obj := record(m); obj != 0 {
			key := indexKey{obj, m.RuleID}
			near[key] = append(near[key], m.Location.Offset.Start)
		}
	}
	for _, m := range ms {
		d := *m.Detection
		if d.Role == "context" {
			continue
		}
		if d.Role == "secret" && matcher.IsConfigurationReference(string(m.SecretValue)) {
			continue
		}
		i := Issue{RuleID: m.RuleID, RuleName: m.RuleName, Location: types.Location{Offset: valueSpan(m)}, Detection: d}
		// A bounded field is better evidence of the complete span than a
		// generic regex that captured a prefix or skipped punctuation.
		if ambiguous(m.RuleID) || strings.HasPrefix(m.RuleID, "np.generic.") {
			s := i.Location.Offset
			j := sort.Search(len(literals), func(j int) bool { return literals[j].Start > s.Start }) - 1
			if j >= 0 && s.End <= literals[j].End {
				i.Location.Offset = literals[j]
			}
		}
		if ambiguous(m.RuleID) {
			i.RuleID, i.RuleName = configID, "Configuration literal"
			i.Detection.Confidence = "low"
			i.Detection.Reason = "provider unconfirmed"
			i.Detection.Alternates = []string{m.RuleID}
		}
		if obj := record(m); obj != 0 {
			for _, dep := range c.rules[m.RuleID].DependsOnRule {
				positions := near[indexKey{obj, dep.RuleID}]
				j := sort.Search(len(positions), func(j int) bool { return positions[j] >= m.Location.Offset.Start-2048 })
				if j < len(positions) && positions[j] <= m.Location.Offset.End+2048 {
					i.Detection.Related = append(i.Detection.Related, dep.RuleID)
				}
			}
			if len(i.Detection.Related) > 0 {
				i.Detection.Reason += " with context in the same record"
			}
		}
		candidates = append(candidates, i)
	}
	return consolidate(candidates), ctx.Err()
}

func priority(i Issue) int {
	if i.Detection.Role == "flow" {
		return 0
	}
	if strings.HasPrefix(i.RuleID, "np.generic.") {
		return 1
	}
	if i.RuleID == configID {
		return 2
	}
	if len(i.Detection.Related) > 0 {
		return 6
	}
	switch i.Detection.Confidence {
	case "high":
		return 5
	case "medium":
		return 4
	}
	return 3
}

func consolidate(hits []Issue) []Issue {
	sort.SliceStable(hits, func(a, b int) bool {
		i, j := hits[a], hits[b]
		x, y := i.Location.Offset, j.Location.Offset
		if x.Start != y.Start {
			return x.Start < y.Start
		}
		if x.End != y.End {
			return x.End < y.End
		}
		if i.Detection.Role != j.Detection.Role {
			return i.Detection.Role < j.Detection.Role
		}
		if priority(i) != priority(j) {
			return priority(i) > priority(j)
		}
		return i.RuleID < j.RuleID
	})
	out := hits[:0]
	for _, i := range hits {
		if len(out) > 0 {
			winner := &out[len(out)-1]
			if winner.Location.Offset == i.Location.Offset && winner.Detection.Role == i.Detection.Role {
				ids := append(i.Detection.Alternates, i.RuleID)
				for _, id := range ids {
					if id != winner.RuleID && !slices.Contains(winner.Detection.Alternates, id) {
						winner.Detection.Alternates = append(winner.Detection.Alternates, id)
					}
				}
				continue
			}
		}
		out = append(out, i)
	}
	return out
}
