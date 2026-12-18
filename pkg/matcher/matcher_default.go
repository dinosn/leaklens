//go:build !wasm && !vectorscan

package matcher

// New creates a regexp-based matcher using pure Go (no CGO required).
// Uses regexp2 for Perl-compatible regex matching with these characteristics:
// - Fully portable: builds with CGO_ENABLED=0 on any platform
// - High detection accuracy: finds 20% more secrets than NoseyParker v0.24.0
// - Performance: comparable on small files, sufficient for most use cases
func New(cfg Config) (Matcher, error) {
	base, err := NewPortableRegexp(cfg.Rules, cfg.ContextLines)
	if err != nil {
		return nil, err
	}
	// Finding IDs group repeats. Keep each location available to the reporter.
	base.byLocation = true
	base.failOnRuleError = cfg.FailOnRuleError
	return newPostProcessingMatcher(base, cfg), nil
}
