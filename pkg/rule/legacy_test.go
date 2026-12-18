package rule

import (
	"testing"

	"github.com/dinosn/leaklens/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestResolveLegacyLabels(t *testing.T) {
	rs, err := NewLoader().LoadBuiltinRules()
	require.NoError(t, err)
	byID := map[string]*types.Rule{}
	for _, r := range rs {
		byID[r.ID] = r
	}
	hub := byID["np.azure.notification-hub.1"]
	host := byID["np.azure.cognitive-host.1"]
	// The old command could store the host's finding ID against a Hub match.
	m := &types.Match{RuleID: "np.azure.6", Groups: [][]byte{[]byte("fixture")}}
	m.StructuralID = m.ComputeStructuralID(hub.StructuralID)
	old := types.ComputeFindingID(host.StructuralID, m.Groups)
	f := &types.Finding{ID: old, RuleID: m.RuleID}
	unknown := &types.Match{RuleID: m.RuleID, StructuralID: "unresolved"}
	plaid := &types.Match{RuleID: "kingfisher.plaid.3"}
	extra := ResolveLegacyLabels(byID, []*types.Finding{f}, []*types.Match{m, unknown, plaid})
	require.Equal(t, old, f.ID)
	require.Equal(t, old, m.FindingID)
	require.Equal(t, hub.ID, f.RuleID)
	require.Equal(t, hub.Name, m.RuleName)
	require.Equal(t, hub.ID, m.RuleID)
	require.Equal(t, "kingfisher.plaid.2", plaid.RuleID)
	require.Contains(t, plaid.RuleName, "environment unknown")
	require.NotNil(t, extra)
	require.Equal(t, unknown.RuleName, extra.Name)
	require.Contains(t, extra.Name, "ambiguous")
}
