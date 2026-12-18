# LeakLens v0.3.0 offline checks

Use `leaklens check` to review your own source tree or build output in CI. It reads local UTF-8 text, skips update checks and never calls a provider, opens a datastore or follows URLs. It reports paths, rule labels, locations and reasons. It omits file contents, captured values, snippets and credential fingerprints. Paths and rule names remain visible.

```sh
leaklens check ./config
leaklens check --exclude vendor --exclude '*.map' --format json ./build
leaklens check --max-decode-depth 2 --fail-on medium --format sarif ./artifacts > results.sarif
```

Keep the output file outside the input tree. Start in audit mode. After reviewing the results, choose a confidence threshold for CI.

| Option | Behavior |
|---|---|
| `--format human` | Human output by default. JSON includes counts and byte spans. SARIF includes confidence, roles and encoding information. |
| `--fail-on never` | Findings alone leave the exit status at zero. `low`, `medium` and `high` make findings at or above the given confidence return a nonzero exit after the report. Invalid input, read failures and incomplete rule evaluation also return errors. |
| `--max-decode-depth 0` | No extra decoding by default. Set to `1` or `2` for whole text representations. |
| `--timeout 15s` | Per-file processing budget checked between stages. An in-progress match can run past the deadline. Individual regex evaluations have a five-second timeout. |
| `--exclude` | Repeatable filesystem globs against basenames or paths relative to the requested directory. Matching directories are pruned. Bundles and maps are included by default. |

Directory checks skip `.git` subdirectories, symlinks, nonregular entries and binary inputs. An explicitly supplied symlink or binary file is an error. Each input may contain up to 4 MiB of text. Oversized text fails the check so the gap is visible. A skipped directory counts as one skipped entry.

## Reading results

- `secret` marks a candidate. `flow` marks code that needs review. A `context` match such as an identifier can support a candidate without raising its own alert in `check`. Confidence describes the detection. It makes no claim that a credential is valid or active.
- The checker combines the embedded catalog with low-confidence literal checks for dotenv, JavaScript, JSON, XML element text, API key headers and literal URL query settings. It handles JSON name/value pairs and nested value records. Structural parsing stops at 64 levels. JavaScript support is lexical and does not evaluate code.
- A configuration name can identify an OpenAI, Anthropic, Azure, Vercel, Upstash, GitLab, Slack, Discord or Supabase namespace. The generic rule remains `leaklens.config.literal`. A namespace alone establishes neither the exact credential class nor its validity. These checks do not cover every proprietary format.
- Dependencies count as optional evidence only when both captured values map to the same JSON object and the supporting match starts within 2,048 bytes of the primary match. Separate objects on a minified line remain independent.
- Prefer a complete parsed literal over a generic substring. Within a single span and role, keep the strongest available label and record alternatives. Repeated values at different locations remain separate. An alternate ID records a rule that matched, including ambiguous provider rules.
- Decoding accepts complete Base64, URL-safe Base64, hexadecimal, bytewise percent encoding or Unicode escape sequences. Each transformation must shrink the input and yield text. The cumulative decoded limit is 8 MiB. Mixed or partially encoded spans inside larger files are outside this pass. JSON uses zero-based, half-open byte offsets and one-based byte columns. A decoded result points to the original encoded span and includes a separate `decoded_offset` and the ordered transformation list.

The broader `scan` and `report` commands retain their own behavior and can expose sensitive data. Their matches now carry detection metadata alongside any validation results. The offline structured checks, decoding and redacted output are specific to `check` and its Go API.

## Go API

```go
import (
    "context"

    "github.com/dinosn/leaklens/pkg/check"
)

func review(ctx context.Context, content []byte) ([]check.Issue, error) {
    c, err := check.New(check.Options{MaxDecodeDepth: 1})
    if err != nil {
        return nil, err
    }
    defer c.Close()
    return c.Check(ctx, content)
}
```

Reuse a checker across files to amortize rule compilation. Treat a returned error as an incomplete check.

## Rule and datastore migration

| Previous rule | v0.3.0 |
|---|---|
| `np.azure.6` | Use `np.azure.notification-hub.1` for the access-key rule and `np.azure.cognitive-host.1` for host context. Include both in filters that previously covered the shared ID. |
| `kingfisher.plaid.2` and `kingfisher.plaid.3` | Use `kingfisher.plaid.2`. Their identical patterns could not distinguish production from sandbox. The label now says the environment is unknown. |

Old Azure rows are resolved from the original match identity where possible. Unresolved rows display an ambiguous legacy label. Report and explorer views preserve the finding IDs used by annotations. An additive SQLite table stores detection metadata for new matches. Older rows may lack it.

For rule authors, `secret_group` selects a named capture for entropy and character requirements. Absent or empty designated captures fail the match. Existing ignore markers and checksums keep their former scope. Unannotated rules keep the existing capture policy. The validator uses the runtime compiler. For Vectorscan fallback rules, list `keywords` only if at least one is guaranteed in every matching input. Matching is case-insensitive for ASCII. Non-ASCII input bypasses the keyword optimization.

## What changed in the tests

The [v0.2.21 baseline](betterleaks-comparison/README.md) describes the original scanner. The first two rows below compare catalog results. The configuration and UI rows compare the old scanner with the new offline checker. Both current engines passed the same assertions.

| Synthetic test | v0.2.21 | v0.3.0 |
|---|---:|---:|
| Positive examples reported by the intended rule | 1,008 / 1,080 | 1,010 / 1,080 |
| Negative examples reported by that rule, lower is better | 16 / 351 | 2 / 351 |
| Exact configuration value spans | 1,037 / 2,304 | 2,304 / 2,304 |
| Alerts on benign prompts, labels, references and placeholders | 5 / 32 | 0 / 32 |

The [configuration test](../pkg/check/matrix_test.go) reuses 144 generated values across 16 layouts. It checks the complete byte span and rejects duplicate results and unsupported provider labels. Five representations of 144 dotenv assignments produced 720 complete mapped results. Five representations of 32 benign controls produced zero alerts. This smaller encoding suite is distinct from the original 2,520-case comparison.

The [catalog test](../pkg/rule/catalog_test.go) runs each example in isolation and against the full catalog. All 37 LeakLens-specific positives and 47 owner negatives pass. The [remaining 72 cases](../pkg/rule/testdata/catalog-known.txt) comprise 70 positive misses and two Grafana negative owner hits. The local test suite flags unexpected changes in either direction. Review the fixture and its intent before changing the list. No general entropy thresholds were lowered.

An offline trial used the [pinned cl100k_base ranks](https://github.com/betterleaks/betterleaks/blob/dc012bc99ec90743f01e78605df02952a6040c64/internal/tokenizer/assets/cl100k_base.tiktoken.gz) to measure UTF-8 bytes per token on the same 144 values and 32 benign strings. Rejecting values above 2.0 would discard two intended values. At 2.5 it would discard none. Neither cutoff improved on the checker's zero benign alerts. The release has no tokenizer dependency or suppression step.

On an Apple M4 Pro with Go 1.26.4, a single cold CLI run on a 1 MiB synthetic JavaScript file with one inserted assignment used 1.10 seconds and 319 MiB peak RSS for portable Go and 3.46 seconds and 193 MiB for Vectorscan. Both returned one result. The timing includes startup and compilation. A separate microbenchmark of the two fallback rules on a 36 KiB keyword-free buffer took 28.3 ms unfiltered and 64 µs filtered. The microbenchmark measures a favorable skip case. It does not predict full-project throughput.

These are fixture checks. A held-out set of sanitized application configurations and build outputs is still needed to estimate production precision and recall. Keep generic detections at low confidence pending that evaluation.

```sh
CGO_ENABLED=0 go test -mod=readonly ./...
CGO_ENABLED=1 go test -mod=readonly -tags vectorscan ./...
go test -run '^$' -bench BenchmarkFallbackKeywords -benchmem ./pkg/matcher
```
