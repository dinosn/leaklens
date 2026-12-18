# LeakLens detection review

18 December 2026 · [LeakLens v0.2.21](https://github.com/dinosn/leaklens/commit/d1ddb8b2f4062113531110a8284b08dad405f407) · [Betterleaks main, 17 December](https://github.com/betterleaks/betterleaks/commit/dc012bc99ec90743f01e78605df02952a6040c64)

**Keep the LeakLens JavaScript rules. Fix attribution and capture selection first, then add structured configuration support and bounded decoding.** Betterleaks’ most useful design choices are its distinction between supporting evidence and reportable findings, its tests for competing rules, and its handling of different representations of the same value.

This review covers local code and build artifacts. All results come from repository test fixtures or generated controls. No application was crawled, no credential was tried and no provider was contacted for validation.

## Where the tools differ

| Offline test | LeakLens | Betterleaks |
|---|---:|---:|
| Shared plaintext controls, exact value | 504 / 504 | 504 / 504 |
| Five encoded versions per shared control, exact value | 0 / 2,520 | 2,520 / 2,520 |
| Four JSON record layouts with nested or paired values | 0 / 576 | 544 / 576 |
| Unquoted database password assignments in dotenv | 0 / 144 | 144 / 144 |
| XML elements with attributes | 0 / 288 | 272 / 288 |
| Four JavaScript object literal layouts | 512 / 576 | 528 / 576 |
| JavaScript URL query values | 138 / 144 | 128 / 144 |
| Benign UI text and field labels triggering an alert, lower is better | 5 / 16 | 16 / 16 |

Betterleaks ran with RE2 and the CLI’s five-pass decode setting. The Go SDK defaults to zero passes. **All** its alerts on the independent configuration matrix, including the UI controls, were low confidence. A medium-only policy would discard every gain shown for that matrix. Keep a review channel for uncertain findings.

The matrix reuses 144 generated values across 16 layouts. Both LeakLens engines recovered 1,037 of 2,304 exact values, and Betterleaks recovered 2,144. These are deliberately balanced tests of specific layouts. Production precision, prevalence and recall remain unknown. [Method and controls](method.md) · [Full matrix](configuration-matrix.csv) · [Encoding results](encoding-controls.csv)

### What LeakLens should keep

On the 37 positive examples belonging to the eight `leaklens.*` rules, LeakLens reported the intended rule 37 times. Betterleaks alerted on nine, all through generic rules. On the 22 [JavaScript crypto examples](../../pkg/rule/rules/js_crypto.yml), the split was 22 intended hits versus four generic alerts. Preserve the distinction between an embedded value, a runtime input and an encryption flow. The flow can guide code review without proving a hardcoded secret.

The optional [JS intelligence heuristic](../../pkg/jsintel/analyzer.go#L588-L611) also produced hints on 64 matrix cases without an exact core match. It masks values and runs separately. Reuse its handling of JavaScript syntax and the core [UI prompt filters](../../pkg/matcher/suppress.go#L526-L581). Keep informational hints separate from findings that block a build.

## First changes to make

### 1. Make rule labels and test outcomes reliable

**A single JavaScript configuration file produced three inconsistent descriptions.** The matcher and JSON identified an Azure Notification Hub access key. The terminal showed an Azure Cognitive Services host. SARIF defined both names under `np.azure.6`. The file contained a generic `apiKey` field and no Azure context.

- [Notification Hub](../../pkg/rule/rules/azure-notification-hub.yml#L3-L13) and [Cognitive Services](../../pkg/rule/rules/azure.yml#L234-L246) share an ID. The CLI [indexes rules by ID](../../cmd/leaklens/scan.go#L697-L710), then uses the later entry for [finding identity](../../cmd/leaklens/scan.go#L946-L960) and [terminal labels](../../cmd/leaklens/scan.go#L1471-L1475). Give each definition a unique ID. Use the old pattern identity to disambiguate historical rows where possible. Flag unresolved old IDs as ambiguous.
- [Plaid production and sandbox](../../pkg/rule/rules/plaid.yml#L26-L116) share a pattern and [structural ID](../../pkg/types/rule.go#L52-L63). In 100 repetitions of the sandbox example, portable Go showed production 100 times. Vectorscan showed production 86 times and sandbox 14 times. [Map iteration](../../pkg/matcher/vectorscan.go#L443-L452) and [first-match deduplication](../../pkg/matcher/postprocess.go#L52-L79) make the winner sensitive to order. Report one Plaid finding with environment unknown unless separate evidence establishes it.
- Borrow Betterleaks’ [duplicate checks](https://github.com/betterleaks/betterleaks/blob/dc012bc99ec90743f01e78605df02952a6040c64/internal/rulebuilder/rulebuilder.go#L42-L74) and [isolated plus full-catalog tests](https://github.com/betterleaks/betterleaks/blob/dc012bc99ec90743f01e78605df02952a6040c64/rules/rules_test.go#L41-L119). Reject duplicate IDs and unreviewed identical patterns in CI. Use the actual matcher compiler. The current [standalone validator](../../pkg/rule/validate.go#L35-L39) rejects 413 of 491 definitions with Go’s standard regex parser, even though both runtime matchers initialize.

**Acceptance test** — Require one consistent label and rule definition across terminal, JSON and SARIF, stable output across repeated runs, and the same intended primary finding in both engines.

### 2. Score the intended field and preserve context

LeakLens reported the owning rule on 1,008 of 1,080 positive examples. It also reported the owner on 16 of 351 negative examples. The [88 disagreements](leaklens-disagreements.csv) are a review queue. Some labels need review because the corpus includes known misses under [negative examples](../../pkg/rule/rules/generic.yml#L27-L31).

| Where the 72 positive disagreements occurred | Cases | First review |
|---|---:|---|
| Entropy check | 38 | Confirm which capture was scored |
| Character or other pattern requirements | 25 | Check whether the policy applies to the value or surrounding text |
| No initial regex match | 8 | Compare the fixture with the intended format |
| Overlapping Plaid definitions | 1 | Resolve the ambiguous label |

The [capture selector](../../pkg/matcher/secret_capture.go#L21-L55) prefers `token`, then the first matched named group. Three Redis examples scored `username` even though `password` exceeded the entropy threshold. All three JavaScript client-secret examples selected `secret_name` for general scoring. The dedicated JavaScript filter separately checked the correct value. [Pattern requirements](../../pkg/matcher/suppress.go#L62-L108) can also count characters in the full match.

Add an explicit `secret_group` to the [YAML schema](../../pkg/rule/yaml.go#L7-L19), [loader](../../pkg/rule/loader.go#L225-L240) and [rule type](../../pkg/types/rule.go#L9-L23). Keep the legacy default for unannotated rules. Validate capture names during compilation. Apply entropy and character composition to the designated value. Give context exclusions and checksums an explicit scope. Test that changing a username or field label alone cannot change a password’s quality score. Avoid globally lowering thresholds.

### 3. Separate confidence, provider evidence and duplicates

Betterleaks has 509 rules, including 54 hidden helpers and 47 parent rules with [components](https://github.com/betterleaks/betterleaks/blob/dc012bc99ec90743f01e78605df02952a6040c64/config/rule.go#L40-L57). Of those parents, 36 require supporting evidence and 11 use it only when available. Its [overlap logic](https://github.com/betterleaks/betterleaks/blob/dc012bc99ec90743f01e78605df02952a6040c64/scan/scanner.go#L1794-L1875) gives a stronger rule precedence when locations overlap and its value contains the weaker match.

LeakLens loads 491 definitions with 490 IDs. Its YAML already contains confidence on 243 definitions and 38 dependency references across 32 definitions. The detection loader drops both fields. Treat existing dependencies as clues for review. Some support validation or identify alternatives. For instance, [Azure Storage](../../pkg/rule/rules/azurestorage.yml#L66-L72) lists three sources for the same account name. Requiring all three would lose findings.

- Add detection confidence, a reason, and an evidence role to the shared match model. Keep provider validation status independent. An identifier, hostname or public client setting can support a finding without becoming a secret alert.
- Start with optional context for ambiguous rules. Associate supporting fields within one configuration record or a bounded local window. Never join separate records purely because they share a minified line. Preserve a generic finding if provider evidence is weak.
- Prefer one primary result per source span and exact value. Retain alternate labels as evidence. Keep distinct locations and adjacent values. In the generated matrix, 564 cases had multiple rules recover the same expected value. In 250 provider-neutral cases a rule assigned Azure, Google or Twitter/X without supporting provider context. A provider name alone should never win a tie.

Betterleaks also uses [bytes per tokenizer token](https://github.com/betterleaks/betterleaks/blob/dc012bc99ec90743f01e78605df02952a6040c64/docs/config.md#L440-L446) in 125 rule filters to identify readable strings. LeakLens already supports entropy, composition and checksums. Evaluate the extra signal only on ambiguous candidates. Compare the same controls with and without it before using it to suppress anything. The current comparison measures whole scanners and cannot isolate the tokenizer’s effect.

### 4. Expand coverage where the tests show the biggest gains

**Structured configuration.** Betterleaks handles [JSON records and XML metadata](https://github.com/betterleaks/betterleaks/blob/dc012bc99ec90743f01e78605df02952a6040c64/rules/generic/api_key.go#L10-L44) and [unquoted password assignments](https://github.com/betterleaks/betterleaks/blob/dc012bc99ec90743f01e78605df02952a6040c64/rules/generic/password.go#L10-L31). Start with dotenv assignments and JSON name/value records in local source and CI scans. Those five layouts account for 688 of the 1,155 matrix cases recovered only by Betterleaks. Add XML next. Preserve source spans, reject references and UI metadata, and test adjacent records with unrelated values. Reuse the existing JS filters.

**Encoded content.** Betterleaks’ [decoder](https://github.com/betterleaks/betterleaks/blob/dc012bc99ec90743f01e78605df02952a6040c64/internal/codec/decoder.go#L8-L36) preserves original offsets across passes. LeakLens already [decodes inline source maps](../../pkg/jsintel/analyzer.go#L539-L567). Its general matcher lacks the equivalent pass. Introduce an opt-in stage shared by the CLI and Go library. Start with one pass, then measure two for nested data. Cap bytes, expansion, time and nesting per input. Record encoding, depth and original span. Redact source and decoded forms together. Check malformed input, repeats and large bundles before changing defaults. The two-pass suggestion covers the tested nesting depth only.

### 5. Update provider families using evidence

The [full comparison](betterleaks-coverage.csv) lists all 509 Betterleaks rules, their source files, scope, exact-value results and overlapping LeakLens rule IDs. Use exact-value gaps to choose tests. Check the provider’s current format documentation before changing a rule. Small fixture sets can overrepresent one format.

| Betterleaks fixture family | LeakLens exact / positives | First distinction to test |
|---|---:|---|
| OpenAI | 1 / 11 | Full value versus partial or generic match |
| Anthropic | 2 / 7 | Standard API examples passed, other credential classes differed |
| Azure AD client secrets | 2 / 17 | Generic capture versus provider attribution with companion fields |
| Vercel | 1 / 16 | Six distinct rule families versus a single existing rule |
| Upstash | 4 / 32 | Generic coverage versus service-specific context |
| GitLab | 3 / 20 | Standard personal token versus additional classes |
| Slack and Discord webhooks | 2 / 22 | URL variants and complete redaction |
| Supabase | 4 / 4 | Preserve exact recovery and check whether the correct provider won |

Across 1,269 Betterleaks positive content cases, LeakLens produced an alert on 577 and recovered the expected value on 522. Of the 692 silent cases, 114 come from one Base64 JWT rule. A rule count or a pooled percentage would give that one family disproportionate influence. Track each family separately.

On Betterleaks’ own 181 generic negative cases, LeakLens alerted on 31 and Betterleaks on one with decoding enabled. The independent UI controls favored LeakLens. Keep both sets to avoid tuning toward one project’s definition of a false alarm.

## Scaling and release checks

Betterleaks specifies keywords on 508 of 509 rules and uses them to [select candidate windows](https://github.com/betterleaks/betterleaks/blob/dc012bc99ec90743f01e78605df02952a6040c64/scan/scanner.go#L781-L814). LeakLens already has a [keyword prefilter](../../pkg/prefilter/prefilter.go#L16-L61), but none of the 491 loaded rules supplied keywords. Its [Vectorscan fallback](../../pkg/matcher/vectorscan.go#L696-L715) uses that prefilter, while the main Vectorscan path already filters with Hyperscan. Benchmark this separately from detection accuracy. Require identical findings with prefiltering on and off, including mixed case and Unicode.

Keep file exclusions configurable. Betterleaks’ [default path policy](https://github.com/betterleaks/betterleaks/blob/dc012bc99ec90743f01e78605df02952a6040c64/config/betterleaks.toml#L21-L45) skips certain library bundles and maps. LeakLens users may deliberately include those artifacts in a release review.

1. Make the reviewed 88-case baseline explicit. Fail CI on new disagreements. Require positive, negative and collision examples for every changed rule, including exact capture, location, role and label.
2. Preserve all 37 LeakLens-specific positives and review the existing 47 negatives. Check both engines and all report formats. Keep the 16 benign UI controls in the same suite as the new structured cases.
3. Compare a held-out set of sanitized application configurations and build outputs before promoting any low-confidence detection. Measure correctly attributed findings, duplicate alerts, false alerts per file, elapsed time and peak memory. Keep validation disabled during this evaluation.
