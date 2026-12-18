package check

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"unicode/utf8"
)

// Only complete textual representations are eligible. Each pass must shrink,
// and the caller enforces an aggregate byte budget and a nesting limit.
func decodeText(src []byte) ([]byte, string) {
	b := bytes.TrimSpace(src)
	if len(b) < 8 {
		return nil, ""
	}
	text := func(data []byte, kind string) ([]byte, string) {
		if len(data) == 0 || len(data) >= len(b) || !utf8.Valid(data) {
			return nil, ""
		}
		for _, c := range data {
			if c < 32 && c != '\n' && c != '\r' && c != '\t' {
				return nil, ""
			}
		}
		return data, kind
	}
	switch b[0] {
	case '%':
		if len(b)%3 != 0 {
			return nil, ""
		}
		dst := make([]byte, len(b)/3)
		for i := range dst {
			if b[3*i] != '%' {
				return nil, ""
			}
			if _, err := hex.Decode(dst[i:i+1], b[3*i+1:3*i+3]); err != nil {
				return nil, ""
			}
		}
		return text(dst, "percent")
	case '\\':
		if len(b)%6 != 0 {
			return nil, ""
		}
		for i := 0; i < len(b); i += 6 {
			if b[i] != '\\' || b[i+1] != 'u' {
				return nil, ""
			}
		}
		quoted := make([]byte, len(b)+2)
		quoted[0], quoted[len(quoted)-1] = '"', '"'
		copy(quoted[1:], b)
		var decoded string
		if json.Unmarshal(quoted, &decoded) != nil {
			return nil, ""
		}
		return text([]byte(decoded), "unicode")
	}
	if len(b)%2 == 0 {
		dst := make([]byte, len(b)/2)
		if _, err := hex.Decode(dst, b); err == nil {
			if decoded, kind := text(dst, "hex"); decoded != nil {
				return decoded, kind
			}
		}
	}
	enc := base64.StdEncoding
	if bytes.ContainsAny(b, "-_") {
		enc = base64.URLEncoding
	}
	if len(b)%4 != 0 && !bytes.ContainsRune(b, '=') {
		enc = enc.WithPadding(base64.NoPadding)
	}
	dst := make([]byte, enc.DecodedLen(len(b)))
	if n, err := enc.Strict().Decode(dst, b); err == nil {
		return text(dst[:n], "base64")
	}
	return nil, ""
}
