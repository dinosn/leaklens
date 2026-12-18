package rule

import "github.com/dinosn/leaklens/pkg/types"

// ResolveLegacyLabels repairs the report view only. Old Azure finding IDs could
// be calculated using the other rule's pattern, so the match ID is authoritative.
// Never rewrite IDs that annotations in the existing datastore depend on.
func ResolveLegacyLabels(rules map[string]*types.Rule, findings []*types.Finding, matches []*types.Match) *types.Rule {
	const legacy = "np.azure.6"
	unknown := &types.Rule{ID: legacy, Name: "Azure (ambiguous legacy rule)"}
	azure := []*types.Rule{rules["np.azure.cognitive-host.1"], rules["np.azure.notification-hub.1"]}
	byID := make(map[string]*types.Finding)
	for _, f := range findings {
		switch f.RuleID {
		case legacy:
			byID[f.ID] = f
		case "kingfisher.plaid.3":
			f.RuleID = "kingfisher.plaid.2"
		}
	}
	var extra *types.Rule
	for _, m := range matches {
		switch m.RuleID {
		case legacy:
			chosen := unknown
			for _, r := range azure {
				if r == nil {
					continue
				}
				if m.ComputeStructuralID(r.StructuralID) == m.StructuralID {
					chosen = r
				}
				if id := types.ComputeFindingID(r.StructuralID, m.Groups); byID[m.FindingID] == nil && byID[id] != nil {
					m.FindingID = id
				}
			}
			if chosen == unknown {
				extra = unknown
			}
			m.RuleID, m.RuleName = chosen.ID, chosen.Name
			if f := byID[m.FindingID]; f != nil {
				f.RuleID = chosen.ID
			}
		case "kingfisher.plaid.2", "kingfisher.plaid.3":
			if r := rules["kingfisher.plaid.2"]; r != nil {
				m.RuleID, m.RuleName = r.ID, r.Name
			}
		}
	}
	for _, f := range byID {
		if f.RuleID == legacy {
			extra = unknown
		}
	}
	if extra != nil {
		rules[legacy] = unknown
	}
	return extra
}
