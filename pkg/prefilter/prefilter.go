package prefilter

import (
	"bytes"
	"strings"
	"unicode/utf8"

	"github.com/cloudflare/ahocorasick"
	"github.com/dinosn/leaklens/pkg/types"
)

// Prefilter uses Aho-Corasick for efficient keyword matching.
type Prefilter struct {
	all            []*types.Rule
	fold           bool
	matcher        *ahocorasick.Matcher
	keywords       []string                 // keyword at each index
	keywordRules   map[string][]*types.Rule // keyword -> rules needing it
	noKeywordRules []*types.Rule            // rules without keywords (always checked)
}

// New creates a prefilter from rules.
func New(rules []*types.Rule) *Prefilter {
	return newPrefilter(rules, false)
}

// NewFolded conservatively filters rules with mandatory ASCII alternatives.
// Non-ASCII input bypasses the optimization to preserve Unicode case folding.
func NewFolded(rules []*types.Rule) *Prefilter {
	return newPrefilter(rules, true)
}

func newPrefilter(rules []*types.Rule, fold bool) *Prefilter {
	pf := &Prefilter{
		all:            rules,
		fold:           fold,
		keywordRules:   make(map[string][]*types.Rule),
		noKeywordRules: make([]*types.Rule, 0),
	}

	// Collect all keywords and build mapping
	keywordSet := make(map[string]bool)
	for _, rule := range rules {
		usable := len(rule.Keywords) > 0
		for _, word := range rule.Keywords {
			if word == "" || (fold && len(word) != utf8.RuneCountInString(word)) {
				usable = false
			}
		}
		if !usable {
			// No keywords = always check this rule
			pf.noKeywordRules = append(pf.noKeywordRules, rule)
		} else {
			// Map each keyword to this rule
			for _, keyword := range rule.Keywords {
				if fold {
					keyword = strings.ToLower(keyword)
				}
				if !keywordSet[keyword] {
					keywordSet[keyword] = true
					pf.keywords = append(pf.keywords, keyword)
				}
				pf.keywordRules[keyword] = append(pf.keywordRules[keyword], rule)
			}
		}
	}

	// Build Aho-Corasick matcher if we have keywords
	if len(pf.keywords) > 0 {
		pf.matcher = ahocorasick.NewStringMatcher(pf.keywords)
	}

	return pf
}

// Filter returns rules that might match content (keywords found OR no keywords defined).
func (pf *Prefilter) Filter(content []byte) []*types.Rule {
	// Always include rules without keywords
	result := make([]*types.Rule, 0, len(pf.noKeywordRules))
	result = append(result, pf.noKeywordRules...)

	// If no Aho-Corasick matcher, return only no-keyword rules
	if pf.matcher == nil {
		return result
	}

	// Find all keyword matches in content
	if pf.fold {
		for _, b := range content {
			if b >= utf8.RuneSelf {
				return append([]*types.Rule(nil), pf.all...)
			}
		}
		content = bytes.ToLower(content)
	}
	hits := pf.matcher.MatchThreadSafe(content)

	// Collect unique rules that have matching keywords
	seenRules := make(map[*types.Rule]bool)
	for _, rule := range pf.noKeywordRules {
		seenRules[rule] = true
	}

	for _, hit := range hits {
		keyword := pf.keywords[hit]
		for _, rule := range pf.keywordRules[keyword] {
			if !seenRules[rule] {
				seenRules[rule] = true
				result = append(result, rule)
			}
		}
	}

	return result
}
