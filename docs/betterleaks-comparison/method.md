# Detection comparison method

[Review and priorities](README.md) · 18 December 2026

## Snapshots and boundaries

| Source | Pinned revision | Entry point |
|---|---|---|
| LeakLens v0.2.21 | [d1ddb8b2f4062113531110a8284b08dad405f407](https://github.com/dinosn/leaklens/commit/d1ddb8b2f4062113531110a8284b08dad405f407) | [LoadBuiltinRules](../../pkg/rule/loader.go#L151-L185) and [matcher.New](../../leaklens.go#L163-L179) |
| Betterleaks main | [dc012bc99ec90743f01e78605df02952a6040c64](https://github.com/betterleaks/betterleaks/commit/dc012bc99ec90743f01e78605df02952a6040c64) | [config.Default and scan.New](https://github.com/betterleaks/betterleaks/blob/dc012bc99ec90743f01e78605df02952a6040c64/scan/doc.go#L1-L25) |

The runs used Go 1.26.4 on macOS arm64, Vectorscan 5.4.12 and one input at a time. Temporary harnesses used the default rules with no include or exclude list. Inputs had no path or source metadata. No live validation, Git history, browser activity, AI analysis, or network-based assessment was part of the comparison. The separate CLI check used only a generated local file.

- LeakLens used the portable engine and the `vectorscan` build. Vectorscan compiled 489 definitions and used its regexp2 fallback for the two JavaScript crypto rules. Both passed the existing `pkg/rule` and `pkg/matcher` tests. The CLI [loads all built-ins by default](../../cmd/leaklens/scan.go#L1119-L1152). Counting rules only in `rulesets/default.yml` would undercount.
- Betterleaks used its embedded TOML and [Go scanner](https://github.com/betterleaks/betterleaks/blob/dc012bc99ec90743f01e78605df02952a6040c64/scan/scanner.go#L710-L735), precompiled with one worker. The main tables use [RE2](https://github.com/betterleaks/betterleaks/blob/dc012bc99ec90743f01e78605df02952a6040c64/cmd/root.go#L73-L74) and [five decoding passes](https://github.com/betterleaks/betterleaks/blob/dc012bc99ec90743f01e78605df02952a6040c64/docs/scanning.md#L295-L317). A second run used zero passes. The standard Go and RE2 engines agreed on recorded rule IDs, expected-value equality, confidence, component-set counts and depth across the 3,986 repository cases at each depth.
- Each test checked all rules together. No discovered values, snippets or credentials appear in the CSV files. The comparison measured detection behavior. It did not test which test values would grant access, scanner throughput or field prevalence.

## How to read the counts

**Exact** means every expected value in the case equaled a complete captured string. For Betterleaks this was `Match.Value`. For LeakLens this was `SecretValue`, a named or positional capture, or the entire matched snippet. This deliberately gives LeakLens credit for recovering the value anywhere. `leaklens_primary_exact` uses only its selected `SecretValue`. Substrings, partial captures and unrelated findings do not count. An exact result can still have an incorrect provider label. Duplicate alerts never increase a case’s score.

**Any** means at least one rule alerted. **Owner** means the expected rule reported, with the rule name also checked for LeakLens because two definitions share an ID. LeakLens examples lack explicit expected values, so they were evaluated by owner. Negative examples generally describe a single rule’s expectation. Another rule may legitimately recognize a different field.

### Repository cases

| Input set | Cases | LeakLens any | Betterleaks any, depth 5 |
|---|---:|---:|---:|
| LeakLens positives | 1,080 | 1,014 | 627 |
| LeakLens negatives | 351 | 65 | 56 |
| Betterleaks content positives | 1,269 | 577 | 1,269 |
| Betterleaks content negatives | 989 | 234 | 219 |

[Betterleaks coverage](betterleaks-coverage.csv) has one row per definition from the [rule registry](https://github.com/betterleaks/betterleaks/blob/dc012bc99ec90743f01e78605df02952a6040c64/internal/rulebuilder/rulebuilder.go#L37-L75). Of 2,555 tests, 231 component or special-mode tests and 66 tests with attributes were excluded from direct comparisons. The 54 helper rules and seven path-dependent rules have empty result columns. A blank is unmeasured. For each of the remaining 448 rules, a positive had a nonempty `Expect` array. There were 1,268 single-value positives and one two-value positive. Betterleaks recovered all expected strings on 1,268 cases. One URI case intentionally yielded a more specific MongoDB result with different value boundaries. The project [documents three intended rule overrides](https://github.com/betterleaks/betterleaks/blob/dc012bc99ec90743f01e78605df02952a6040c64/rules/rules_test.go#L105-L118).

LeakLens selected all expected values as the primary capture in 505 cases and recovered them somewhere in 522. Another 55 had an alert without every expected value, and 692 were silent. Grouping by Betterleaks rule, 167 had exact recovery on every positive, 64 on some, 12 had only other or partial hits and 205 had no alert on any positive. Each group reflects the tested inputs only.

The coverage table lists each LeakLens ID once per row. The first ID column lists rules that returned at least one expected value in a positive case. The other ID column lists the remaining rules that fired in positive cases. An ID may have both correct and incorrect hits across the row. `betterleaks_linked_positives` counts cases where a finding had at least one component set.

[LeakLens disagreements](leaklens-disagreements.csv) lists the original YAML path, line, one-based index within its positive or negative list, and both engines’ reported IDs. The first complete runs agreed on 1,008 owner hits and 16 negative owner hits. For each disagreement a temporary Go test overlay inspected the owner’s raw regexp2 match and existing suppression decision. A positive that survived suppression but lost its label in the full scan was classified as overlap. The stage names identify where to investigate, without assuming that the fixture is correctly labeled.

The portable matcher [deduplicates by rule and captures](../../pkg/matcher/regexp_portable.go#L58-L64). Vectorscan [starts with location-based deduplication](../../pkg/matcher/vectorscan.go#L443-L451). One Betterleaks Deepgram fixture produced a repeated generic alert only in Vectorscan. Exact-value totals agreed. On 100 extra repetitions per Plaid example, the output varied as follows. These are observed counts for this run, not expected probabilities.

| Plaid example | Portable production / sandbox labels | Vectorscan production / sandbox labels |
|---|---:|---:|
| Production | 100 / 0 | 89 / 11 |
| Sandbox | 100 / 0 | 86 / 14 |

The Azure CLI comparison used the JavaScript `apiKey` case below with the 32-character hex value at seed zero. The built CLI ran with update checks off and human, JSON and SARIF output. The terminal selected the host name, JSON and the SARIF result selected the Notification Hub label, and the SARIF rule list contained both under the same ID.

### Independent configuration controls

[Configuration matrix](configuration-matrix.csv) groups eight inputs per row. The same 144 deterministic strings were reused for each of 16 formats. They represent intended private configuration values without claiming that their content identifies a real provider. A field named `apiKey` can be a public setting in an actual application.

| Test group | Inputs | LeakLens exact | Betterleaks exact |
|---|---:|---:|---:|
| JavaScript apiKey | 144 | 92 | 128 |
| JavaScript clientSecret | 144 | 138 | 128 |
| JavaScript apiSecret | 144 | 138 | 128 |
| JavaScript password | 144 | 144 | 144 |
| Dotenv API_KEY | 144 | 92 | 128 |
| Dotenv DATABASE_PASSWORD | 144 | 0 | 144 |
| React password | 144 | 144 | 144 |
| JSON apiKey | 144 | 92 | 128 |
| JSON name/value API key | 144 | 0 | 128 |
| JSON nested API key with metadata | 144 | 0 | 128 |
| JSON name/value password | 144 | 0 | 144 |
| JSON nested password with metadata | 144 | 0 | 144 |
| XML API key | 144 | 0 | 128 |
| XML password | 144 | 0 | 144 |
| HTTP API key header | 144 | 59 | 128 |
| JavaScript URL query | 144 | 138 | 128 |
| **Total** | **2,304** | **1,037** | **2,144** |

Both recovered the exact value on 989 cases. LeakLens alone did so on 48, Betterleaks alone on 1,155 and neither on 112. All 62 LeakLens alerts on the HTTP header cases came from Twitter/X rules. The [dedicated header rule](../../pkg/rule/rules/http.yml#L70-L75) expects a quoted form, while the test used a plain header. This illustrates why correct attribution and exact recovery need separate measurements.

To reconstruct the matrix, use lengths 16, 24, 32, 40, 48 and 64 with seeds 0 through 7. The ordered alphabets are lowercase hexadecimal (`hex`), lowercase letters then uppercase letters then digits (`alnum`), and that same sequence followed by hyphen and underscore (`url`). Take the first 200 SHAKE-256 bytes of the ASCII text `qa:{alphabet_name}:{length}:{seed}` after substituting the three parameters. For alphabet length `n`, keep bytes below `floor(256/n) × n` and select characters by byte modulo `n` until the requested length is reached.

The JavaScript assignments used `const cfg = {field: "VALUE"}` followed by a semicolon. Dotenv used unquoted values, React used a quoted `REACT_APP_PASSWORD`, and the HTTP header was plain `X-API-Key`. Compact JSON used a direct `apiKey` field, a `name` and `value` pair with `API_KEY` or `DB_PASSWORD`, or a nested object under `apiKey` or `password` with `type` set to `String` before `value`. XML used `apiKey` or `password` with a `type="string"` attribute. The JavaScript URL was a quoted `const url` assignment using `https://example.test/report` with one `api_key` query field and a trailing semicolon.

The 32 benign controls used eight translations or prompts, eight UI field labels, eight documented placeholders and eight reference strings. Each was a single JSON string field, `password` for the first two groups and `apiKey` for the rest. The control strings are listed in [benign-controls.csv](benign-controls.csv). The groups intentionally emphasize UI text, so their alert rates cannot be generalized. The separate `jsintel_optional_hint` column counts masked hints from `jsintel.Analyzer` with only `GenericSecrets` enabled. Those hints do not contribute to the core detection scores.

### Representation controls

[Encoding controls](encoding-controls.csv) isolate representation from provider coverage. Select every ASCII Betterleaks positive with one expected value recovered as the primary value by both LeakLens engines and by Betterleaks at depth zero. This yielded 504 cases across 222 rule IDs. Repeat the same plaintext input as standard Base64, lowercase hex, full bytewise percent encoding, four-digit Unicode escapes and two successive Base64 layers. Apply the same transformations to all 181 generic negative cases. Each input consists of the complete representation without a surrounding file or wrapper.

Betterleaks recovered zero of the 2,520 transformed expected values with decoding off and all of them at depth five. LeakLens alerted on two Base64 cases without recovering the expected value. The trial supports a benefit on isolated representations only. Partial escaping, binary data, mixed content, original source locations, redaction and resource cost require their own tests.
