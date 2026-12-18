package check

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"regexp"
	"strings"
	"unicode"

	"github.com/dinosn/leaklens/pkg/matcher"
	"github.com/dinosn/leaklens/pkg/types"
)

const configID = "leaklens.config.literal"

// A field carries a location in the input and its containing record. Text is
// used only for local policy evaluation and never enters an Issue.
type field struct {
	name, value string
	start, end  int
	record      int
}

func span(start, end int) types.OffsetSpan {
	return types.OffsetSpan{Start: int64(start), End: int64(end)}
}

var fieldSeparators = strings.NewReplacer("_", "", "-", "", ".", "")

func setting(name string) (string, bool) {
	if len(name) > 128 {
		return "", false
	}
	lower := strings.ToLower(name)
	n := fieldSeparators.Replace(lower)
	for _, suffix := range []string{"password", "passwd", "clientsecret", "apisecret", "apikey", "accesstoken", "authtoken", "webhookurl", "secretkey", "privatekey", "token", "secret"} {
		if !strings.HasSuffix(n, suffix) {
			continue
		}
		prefix := strings.TrimSuffix(n, suffix)
		switch prefix {
		case "new", "confirm", "current", "reset", "csrf", "xsrf":
			return "", false
		}
		// A service name is evidence about the configuration namespace only.
		// Public settings, for example a frontend publishable key, need a
		// separate provider rule before we call them sensitive.
		for _, visible := range []string{"public", "publishable", "example", "sample", "mock", "placeholder"} {
			if strings.HasSuffix(prefix, visible) {
				return "", false
			}
		}
		service := lower
		if i := strings.IndexAny(lower, "_.-"); i >= 0 {
			service = lower[:i]
		}
		for _, known := range []string{"openai", "anthropic", "azure", "vercel", "upstash", "gitlab", "slack", "discord", "supabase"} {
			if known == prefix || known == service {
				return known, true
			}
		}
		return "", true
	}
	return "", false
}

func configIssue(f field) (Issue, bool) {
	provider, ok := setting(f.name)
	if !ok || len(f.value) < 8 || len(f.value) > 4096 || matcher.IsConfigurationReference(f.value) {
		return Issue{}, false
	}
	var alpha, other, previousUpper bool
	transitions := 0
	for _, r := range f.value {
		if unicode.IsLetter(r) {
			upper := unicode.IsUpper(r)
			if alpha && upper != previousUpper {
				transitions++
			}
			previousUpper, alpha = upper, true
		} else if !unicode.IsSpace(r) {
			other = true
		}
	}
	// A long string with repeated changes of case can be opaque even
	// without digits. Keep it at low confidence and exclude ordinary phrases.
	mixed := len(f.value) >= 16 && transitions >= 5 && !strings.ContainsFunc(f.value, unicode.IsSpace)
	if !alpha || (!other && !mixed) || strings.ContainsAny(f.value, "\r\n") {
		return Issue{}, false
	}
	reason := "literal in a sensitive configuration field"
	if provider != "" {
		reason += " (" + provider + " configuration)"
	}
	return Issue{
		RuleID: configID, RuleName: "Configuration literal",
		Location:  types.Location{Offset: span(f.start, f.end)},
		Detection: types.Detection{Confidence: "low", Role: "secret", Reason: reason},
	}, true
}

// Use token offsets rather than searching the file for a repeated value.
// Only a direct value child may inherit an object's label.
func jsonFields(src []byte, emit func(field)) {
	d := json.NewDecoder(bytes.NewReader(src))
	d.UseNumber()
	var walk func(string, int, int) bool
	walk = func(key string, depth, record int) bool {
		if depth > 64 {
			return false
		}
		start := int(d.InputOffset())
		t, err := d.Token()
		if err != nil {
			return false
		}
		switch t {
		case json.Delim('['):
			for d.More() {
				if !walk("", depth+1, 0) {
					return false
				}
			}
			_, err = d.Token()
		case json.Delim('{'):
			object := int(d.InputOffset())
			var label string
			var value field
			for d.More() {
				token, e := d.Token()
				k, ok := token.(string)
				if e != nil || !ok {
					return false
				}
				before := int(d.InputOffset())
				switch strings.ToLower(k) {
				case "name", "key", "value":
					// Composite metadata must not lend its children to a sibling.
					next := bytes.TrimLeft(src[before:], ": \r\n\t")
					if len(next) == 0 {
						return false
					}
					if next[0] != '"' {
						if !walk(k, depth+1, object) {
							return false
						}
						continue
					}
					raw, e := d.Token()
					if e != nil {
						return false
					}
					str := raw.(string)
					f := field{k, str, len(src) - len(next) + 1, int(d.InputOffset()) - 1, object}
					emit(f)
					if strings.EqualFold(k, "value") {
						value = f
					} else {
						label = str
					}
				default:
					if !walk(k, depth+1, object) {
						return false
					}
				}
			}
			_, err = d.Token()
			if value.end > 0 {
				value.name = key
				if _, ok := setting(label); ok {
					value.name = label
				}
				emit(value)
			}
		default:
			if s, ok := t.(string); ok {
				end := int(d.InputOffset())
				i := bytes.IndexByte(src[start:end], '"')
				if i >= 0 {
					emit(field{key, s, start + i + 1, end - 1, record})
				}
			}
		}
		return err == nil
	}
	walk("", 0, 0)
}

func xmlFields(src []byte, emit func(field)) {
	d := xml.NewDecoder(bytes.NewReader(src))
	var current string
	depth := 0
	for {
		start := int(d.InputOffset())
		t, err := d.Token()
		if err != nil {
			return
		}
		switch v := t.(type) {
		case xml.StartElement:
			depth++
			if depth > 64 {
				return
			}
			current = v.Name.Local
		case xml.EndElement:
			depth--
			current = ""
		case xml.CharData:
			if current == "" {
				continue
			}
			raw := src[start:int(d.InputOffset())]
			trim := bytes.TrimSpace(raw)
			if len(trim) > 0 {
				begin := start + bytes.Index(raw, trim)
				emit(field{current, strings.TrimSpace(string(v)), begin, begin + len(trim), 0})
			}
		}
	}
}

// Only quoted properties and whole-line assignments count as declarations.
// An expression, comment or other field cannot supply the missing value.
var (
	quoted = regexp.MustCompile(`(?:^|[,{;\s])["']?([A-Za-z_][A-Za-z0-9_.-]{0,100})["']?[ \t]*[=:][ \t]*(?:"([^"\r\n]+)"|'([^'\r\n]+)')`)
	plain  = regexp.MustCompile(`(?im)^[ \t]*(?:export[ \t]+)?([a-z_][a-z0-9_.-]{0,100})[ \t]*(?:=|:)[ \t]*([a-z0-9_./+~=-]{8,512})[ \t]*(?:#[^\r\n]*)?\r?$`)
)

// Check literal query settings in a quoted URL locally. Never resolve or
// fetch a URL and never join fields across URL or fragment boundaries.
func urlFields(src []byte, start, end int, emit func(field)) {
	value := src[start:end]
	if !bytes.HasPrefix(value, []byte("https://")) && !bytes.HasPrefix(value, []byte("http://")) {
		return
	}
	if fragment := bytes.IndexByte(value, '#'); fragment >= 0 {
		value = value[:fragment]
	}
	q := bytes.IndexByte(value, '?')
	if q < 0 {
		return
	}
	pos := start + q + 1
	for pair := range bytes.SplitSeq(value[q+1:], []byte("&")) {
		name, v, ok := bytes.Cut(pair, []byte("="))
		if ok && len(name) <= 100 {
			emit(field{string(name), string(v), pos + len(name) + 1, pos + len(pair), 0})
		}
		pos += len(pair) + 1
	}
}

func fields(src []byte, emit func(field)) {
	b := bytes.TrimSpace(src)
	if len(b) == 0 {
		return
	}
	switch b[0] {
	case '{', '[':
		if json.Valid(src) {
			jsonFields(src, func(f field) {
				emit(f)
				urlFields(src, f.start, f.end, emit)
			})
			return
		}
	case '<':
		xmlFields(src, emit)
		return
	}
	for _, re := range []*regexp.Regexp{quoted, plain} {
		for _, idx := range re.FindAllSubmatchIndex(src, -1) {
			start, end := idx[4], idx[5]
			if start < 0 {
				start, end = idx[6], idx[7]
			}
			emit(field{string(src[idx[2]:idx[3]]), string(src[start:end]), start, end, 0})
			if re == quoted {
				urlFields(src, start, end, emit)
			}
		}
	}
}
