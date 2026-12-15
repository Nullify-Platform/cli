package engine

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

var encodings = []struct {
	pattern *regexp.Regexp
	decode  func([]byte) []byte
}{
	{regexp.MustCompile(`[A-Za-z0-9+/_-]{16,}={0,2}`), tryBase64},
	{regexp.MustCompile(`[0-9A-Fa-f]{32,}`), tryHex},
	{regexp.MustCompile(`[^\s%"\x27\x60]*%[0-9A-Fa-f]{2}[^\s"\x27\x60]*`), tryPercent},
	{regexp.MustCompile(`(?i)(?:U\+[a-f0-9]{4}|\\{1,2}u[a-f0-9]{4}){2,}`), tryUnicode},
}

func (rs *Ruleset) decode(ctx context.Context, path string, raw []byte, line, depth int, budget *int, hits *[]Match) error {
	if depth == 0 {
		return nil
	}
	for _, codec := range encodings {
		rest := raw
		current := line
		for len(rest) > 0 {
			if err := ctx.Err(); err != nil {
				return err
			}
			idx := codec.pattern.FindIndex(rest)
			if idx == nil {
				break
			}
			start, end := idx[0], idx[1]
			current += bytes.Count(rest[:start], []byte{'\n'})
			number := current
			current += bytes.Count(rest[start:end], []byte{'\n'})
			offset := len(raw) - len(rest)
			data := codec.decode(rest[start:end])
			rest = rest[end:]
			if len(data) == 0 {
				continue
			}
			*budget--
			if *budget < 0 {
				return errLimit
			}
			first := len(*hits)
			if err := rs.scan(ctx, path, data, number, true, hits); err != nil {
				return err
			}
			if err := rs.decode(ctx, path, data, number, depth-1, budget, hits); err != nil {
				return err
			}
			for i := first; i < len(*hits); i++ {
				(*hits)[i].setLocation(raw, offset+start, offset+end, number)
			}
		}
	}
	return nil
}

func tryBase64(token []byte) []byte {
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(string(token)); err == nil && printableASCII(b) {
			return b
		}
	}
	return nil
}

func tryHex(token []byte) []byte {
	if len(token)%2 != 0 || !strings.ContainsAny(string(token), "0123456789") {
		return nil
	}
	decoded := make([]byte, hex.DecodedLen(len(token)))
	if _, err := hex.Decode(decoded, token); err != nil || !printableASCII(decoded) {
		return nil
	}
	return decoded
}

func tryPercent(token []byte) []byte {
	decoded := make([]byte, 0, len(token))
	for i := 0; i < len(token); {
		if token[i] == '%' && i+2 < len(token) {
			value, err := strconv.ParseUint(string(token[i+1:i+3]), 16, 8)
			if err == nil {
				b := byte(value)
				if b <= 0x08 || b >= 0x7f {
					return nil
				}
				decoded = append(decoded, b)
				i += 3
				continue
			}
		}
		decoded = append(decoded, token[i])
		i++
	}
	return decoded
}

var unicodeUnit = regexp.MustCompile(`(?i)(?:U\+|\\{1,2}u)([0-9a-f]{4})`)

func tryUnicode(token []byte) []byte {
	matches := unicodeUnit.FindAllSubmatch(token, -1)
	if len(matches) == 0 {
		return nil
	}
	decoded := make([]byte, 0, len(matches)*2)
	for _, match := range matches {
		value, err := strconv.ParseUint(string(match[1]), 16, 16)
		if err != nil || !utf8.ValidRune(rune(value)) {
			return nil
		}
		decoded = utf8.AppendRune(decoded, rune(value))
	}
	return decoded
}

func printableASCII(value []byte) bool {
	for _, b := range value {
		if b <= 0x08 || b >= 0x7f {
			return false
		}
	}
	return true
}
