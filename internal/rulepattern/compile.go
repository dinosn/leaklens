// Package rulepattern keeps catalog validation and matcher compilation in sync.
package rulepattern

import (
	"fmt"
	"time"

	"github.com/dinosn/leaklens/pkg/types"
	"github.com/dlclark/regexp2"
)

func Compile(r *types.Rule) (*regexp2.Regexp, error) {
	re, err := regexp2.Compile(r.Pattern, regexp2.RE2|regexp2.Multiline)
	if err != nil {
		re, err = regexp2.Compile(r.Pattern, regexp2.None)
		if err != nil {
			return nil, fmt.Errorf("invalid pattern for rule %s: %w", r.ID, err)
		}
	}
	if r.SecretGroup != "" && ((r.SecretGroup[0] >= '0' && r.SecretGroup[0] <= '9') || re.GroupNumberFromName(r.SecretGroup) <= 0) {
		return nil, fmt.Errorf("rule %s: unknown secret_group %q", r.ID, r.SecretGroup)
	}
	switch r.Confidence {
	case "", "low", "medium", "high":
	default:
		return nil, fmt.Errorf("rule %s: invalid confidence %q", r.ID, r.Confidence)
	}
	switch r.Role {
	case "", "secret", "context", "flow":
	default:
		return nil, fmt.Errorf("rule %s: invalid role %q", r.ID, r.Role)
	}
	re.MatchTimeout = 5 * time.Second
	return re, nil
}

func CheckIDs(rules []*types.Rule) error {
	seen := make(map[string]bool, len(rules))
	for _, r := range rules {
		if r == nil || r.ID == "" {
			return fmt.Errorf("rule ID is required")
		}
		if seen[r.ID] {
			return fmt.Errorf("duplicate rule ID %q", r.ID)
		}
		seen[r.ID] = true
	}
	return nil
}
