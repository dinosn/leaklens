package matcher

import (
	"strings"

	"github.com/dinosn/leaklens/pkg/types"
	"github.com/dlclark/regexp2"
)

func populateMatchPolicyMetadata(rule *types.Rule, result *types.Match, match *regexp2.Match, groupNames []string) {
	if result == nil || match == nil {
		return
	}
	var capture *regexp2.Capture
	if rule.SecretGroup != "" {
		capture = firstGroupCapture(match.GroupByName(rule.SecretGroup))
	} else {
		capture = selectedCapture(match, groupNames)
	}
	if capture != nil {
		result.SecretValue = []byte(capture.String())
		if capture.Index >= match.Index && capture.Index+capture.Length <= match.Index+match.Length {
			start, end := runeIndexLengthToByteSpan(string(result.Snippet.Matching), capture.Index-match.Index, capture.Length)
			result.ValueOffset = &types.OffsetSpan{Start: int64(start), End: int64(end)}
		}
	}
	if groups := match.Groups(); len(groups) > 0 {
		result.CaptureGroupCount = len(groups) - 1
	}
	result.HasNamedGroups = hasNamedCaptures(groupNames)
}

// selectedCapture mirrors the rule corpus's canonical capture selection:
// TOKEN (case-insensitive), first matched named group, group 1, then group 0.
func selectedCapture(match *regexp2.Match, groupNames []string) *regexp2.Capture {
	if match == nil {
		return nil
	}

	for _, name := range groupNames {
		if !isNamedCapture(name) || !strings.EqualFold(name, "token") {
			continue
		}
		if value := firstGroupCapture(match.GroupByName(name)); value != nil {
			return value
		}
	}

	for _, name := range groupNames {
		if !isNamedCapture(name) {
			continue
		}
		if value := firstGroupCapture(match.GroupByName(name)); value != nil {
			return value
		}
	}

	groups := match.Groups()
	if len(groups) > 1 {
		if value := firstGroupCapture(&groups[1]); value != nil {
			return value
		}
	}
	if len(groups) > 0 {
		return firstGroupCapture(&groups[0])
	}
	return nil
}

func firstGroupCapture(group *regexp2.Group) *regexp2.Capture {
	if group == nil || len(group.Captures) == 0 {
		return nil
	}
	return &group.Captures[0]
}

func isNamedCapture(name string) bool {
	return name != "" && (name[0] < '0' || name[0] > '9')
}

func hasNamedCaptures(groupNames []string) bool {
	for _, name := range groupNames {
		if isNamedCapture(name) {
			return true
		}
	}
	return false
}
