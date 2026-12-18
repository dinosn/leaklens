package rule

import (
	"fmt"
	"math"

	"github.com/dinosn/leaklens/internal/rulepattern"
	"github.com/dinosn/leaklens/pkg/types"
)

// ValidateRule checks rule consistency and required fields.
// Returns error if rule is invalid.
func ValidateRule(r *types.Rule) error {
	if r == nil {
		return fmt.Errorf("rule is nil")
	}

	// Check required fields
	if r.ID == "" {
		return fmt.Errorf("rule ID is required")
	}
	if r.Name == "" {
		return fmt.Errorf("rule name is required")
	}
	if r.Pattern == "" {
		return fmt.Errorf("rule pattern is required")
	}
	if math.IsNaN(r.MinEntropy) || math.IsInf(r.MinEntropy, 0) || r.MinEntropy < 0 {
		return fmt.Errorf("rule %s has invalid min_entropy: %v", r.ID, r.MinEntropy)
	}
	if err := validatePatternRequirements(r.ID, r.PatternRequirements); err != nil {
		return err
	}

	if _, err := rulepattern.Compile(r); err != nil {
		return err
	}

	// Validate StructuralID matches computed value
	expectedID := r.ComputeStructuralID()
	if r.StructuralID != "" && r.StructuralID != expectedID {
		return fmt.Errorf("rule %s has inconsistent StructuralID: got %s, expected %s",
			r.ID, r.StructuralID, expectedID)
	}

	return nil
}

// ValidateCatalog audits a complete rule set before filtering.
func ValidateCatalog(rules []*types.Rule) error {
	if err := rulepattern.CheckIDs(rules); err != nil {
		return err
	}
	patterns := make(map[string]string, len(rules))
	ids := make(map[string]bool, len(rules))
	for _, r := range rules {
		if err := ValidateRule(r); err != nil {
			return err
		}
		key := r.ComputeStructuralID()
		if owner := patterns[key]; owner != "" {
			return fmt.Errorf("duplicate pattern in %s and %s", owner, r.ID)
		}
		patterns[key], ids[r.ID] = r.ID, true
	}
	for _, r := range rules {
		for _, d := range r.DependsOnRule {
			if !ids[d.RuleID] || d.RuleID == r.ID || d.Variable == "" {
				return fmt.Errorf("rule %s: invalid dependency %q", r.ID, d.RuleID)
			}
		}
	}
	return nil
}

func validatePatternRequirements(ruleID string, requirements *types.PatternRequirements) error {
	if requirements == nil {
		return nil
	}

	for name, value := range map[string]*int{
		"min_digits":        requirements.MinDigits,
		"min_uppercase":     requirements.MinUppercase,
		"min_lowercase":     requirements.MinLowercase,
		"min_special_chars": requirements.MinSpecialChars,
	} {
		if value != nil && *value < 0 {
			return fmt.Errorf("rule %s has negative %s", ruleID, name)
		}
	}

	if checksum := requirements.Checksum; checksum != nil {
		if checksum.Actual.Template == "" {
			return fmt.Errorf("rule %s checksum actual template is required", ruleID)
		}
		if checksum.Expected == "" {
			return fmt.Errorf("rule %s checksum expected template is required", ruleID)
		}
	}

	return nil
}

// ValidateRuleset checks ruleset consistency and required fields.
// knownRuleIDs is a map of valid rule IDs for reference checking.
// Returns error if ruleset is invalid.
func ValidateRuleset(rs *types.Ruleset, knownRuleIDs map[string]bool) error {
	if rs == nil {
		return fmt.Errorf("ruleset is nil")
	}

	// Check required fields
	if rs.ID == "" {
		return fmt.Errorf("ruleset ID is required")
	}
	if rs.Name == "" {
		return fmt.Errorf("ruleset name is required")
	}
	if len(rs.RuleIDs) == 0 {
		return fmt.Errorf("ruleset %s must reference at least one rule", rs.ID)
	}

	// Validate all referenced rule IDs exist
	if knownRuleIDs != nil {
		for _, ruleID := range rs.RuleIDs {
			if !knownRuleIDs[ruleID] {
				return fmt.Errorf("ruleset %s references unknown rule ID: %s", rs.ID, ruleID)
			}
		}
	}

	// Check for duplicate rule IDs
	seen := make(map[string]bool)
	for _, ruleID := range rs.RuleIDs {
		if seen[ruleID] {
			return fmt.Errorf("ruleset %s contains duplicate rule ID: %s", rs.ID, ruleID)
		}
		seen[ruleID] = true
	}

	return nil
}
