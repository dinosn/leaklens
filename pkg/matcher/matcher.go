package matcher

import (
	"fmt"
	"os"
	"strings"

	"github.com/dinosn/leaklens/pkg/types"
)

// regexp2 errors may include the entire input. Never pass them through to
// terminal logs or CI, including for malformed or timed out matches.
func regexFailure(id string, err error, strict bool) error {
	message := "regex error"
	if strings.Contains(err.Error(), "match timeout") {
		message = "regex timeout"
	}
	failure := fmt.Errorf("rule %s: %s", id, message)
	if strict {
		return failure
	}
	fmt.Fprintf(os.Stderr, "[warn] %v (skipping rule for this blob)\n", failure)
	return nil
}

// Matcher scans content for rule matches.
type Matcher interface {
	// Match scans content against all loaded rules.
	// Returns matches with offsets and capture groups.
	Match(content []byte) ([]*types.Match, error)

	// MatchWithBlobID scans content with a known BlobID.
	MatchWithBlobID(content []byte, blobID types.BlobID) ([]*types.Match, error)

	// Close releases resources (e.g., Hyperscan scratch space).
	Close() error
}

// Config for matcher initialization.
type Config struct {
	// Rules to compile and load into the matcher
	Rules []*types.Rule

	// MaxMatchesPerBlob limits matches returned per blob (0 = unlimited)
	MaxMatchesPerBlob int

	// FailOnRuleError treats an incomplete evaluation as a scan error.
	FailOnRuleError bool

	// ContextLines is the number of lines of context to extract before/after matches (0 = none)
	ContextLines int
}
