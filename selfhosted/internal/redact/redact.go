// Package redact removes credentials from human-facing agent output.
package redact

import (
	"encoding/json"
	"io"
	"net/url"
	"regexp"
	"strings"
)

const replacement = "[REDACTED]"
const escapedJSONString = `\\"(?:[^"\\\r\n]|\\\\(?:\\"|\\\\|[^"\\\r\n]))*\\"`

// logSource is what can stand before the text of a log line: the name of the
// Pod that kubectl logs --prefix writes, an indent, and a time and a level.
const logSource = `(?:\[pod/[^\]\r\n]*\] )?[ \t]*(?:[^ \t\r\n]+[ \t]+){0,3}`

var (
	privateKey       = regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----.*?(?:-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----|\z)`)
	privateKeyTail   = regexp.MustCompile(`(?m)(?:^` + logSource + `[A-Za-z0-9+/=]{16,}[ \t\r]*\n)+(?:^` + logSource + `[A-Za-z0-9+/=]*[ \t\r]*\n){0,2}^` + logSource + `-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----`)
	bearer           = regexp.MustCompile(`(?i)\b(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+`)
	authorization    = regexp.MustCompile(`(?i)(\b(?:proxy-)?authorization\s*[=:]\s*)(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\r\n,;"']+)`)
	credential       = regexp.MustCompile(`(?i)(\b(?:[A-Za-z0-9_.-]*[_-])?(?:password|passwd|passphrase|secret|client[_-]?secret|api[_-]?key|access[_-]?key|private[_-]?key|signing[_-]?key|encryption[_-]?key|secret[_-]?key|refresh[_-]?token|access[_-]?token|session[_-]?token|auth[_-]?token|api[_-]?token|account[_-]?key|shared[_-]?access[_-]?key|token|authorization|cookie|set-cookie)\b\s*(?:[=:]|\bis\b)\s*)(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s,;}]+)`)
	camelCredential  = regexp.MustCompile(`(\b[_a-z][A-Za-z0-9]*?(?:Token|Secret|Password|Passwd|Passphrase|ApiKey|AccessKey|AccountKey|PrivateKey|SecretKey|SigningKey|AuthKey)\b\s*[=:]\s*)(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s,;}]+)`)
	jsonAuth         = regexp.MustCompile(`(?i)("auth"\s*:\s*)"[^"\r\n]*"`)
	jsonStringField  = regexp.MustCompile(`("(?:\\[^\r\n]|[^"\\\r\n])*")(\s*:\s*)"(?:\\[^\r\n]|[^"\\\r\n])*"`)
	escapedJSONField = regexp.MustCompile(`(` + escapedJSONString + `)(\s*:\s*)` + escapedJSONString)
	sigV4Signature   = regexp.MustCompile(`(?i)(\bSignature=)[0-9a-f]{16,}`)
	loginPassword    = regexp.MustCompile(`(?i)(\blogin\b[^\r\n]*?\s-p(?:=|\s+))(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s]+)`)
	urlUserinfo      = regexp.MustCompile(`://[^/@\s]*@`)
	slashedPassword  = regexp.MustCompile(`://(\[[^\]\s"'@]*\]|[^\s"'/?#@:]*):([^\s"'/?#]*)[/?#][^\s"']*@`)
	port             = regexp.MustCompile(`^[0-9]{1,5}$`)
	knownToken       = regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9_]+|github_pat_[A-Za-z0-9_]+|xox[baprs]-[A-Za-z0-9-]+|sk-(?:proj-)?[A-Za-z0-9_-]{16,}|AKIA[A-Z0-9]{16}|ASIA[A-Z0-9]{16}|eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{10,}|glpat-[A-Za-z0-9_-]{20,}|fw_[A-Za-z0-9]{20,}|npm_[A-Za-z0-9]{36}|AIza[0-9A-Za-z_-]{35}|whsec_[A-Za-z0-9]{24,}|pypi-[A-Za-z0-9_-]{50,}|hooks\.slack\.com/(?:services|workflows|triggers)/[A-Za-z0-9/_+-]+)\b`)
	urlPattern       = regexp.MustCompile(`[a-z][a-z0-9+.-]*://[^\s<>"']+`)
	cookieHeader     = regexp.MustCompile(`(?im)\b(?:cookie|set-cookie)\s*:\s*[^\r\n]+`)
	cookiePair       = regexp.MustCompile(`([^\s=;,]+[ \t]*=[ \t]*)(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s;,"']+)`)
	credentialFlag   = regexp.MustCompile(`(?i)((?:^|\s)(?:--(?:password|passwd|passphrase|token|api[-_]key|client[-_]secret|user|secret|auth[-_]token|access[-_]token)|-u)(?:=|\s+))(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s]+)`)
)

// harmlessKeys are field names that end like a credential name but hold a
// flag or the name of a Kubernetes Secret, never a credential, in the
// normalized form of SensitiveKey. A value under one of them is still masked
// by its own shape, and the fields inside an object under one of them are
// still checked.
var harmlessKeys = map[string]bool{
	"hascredential":      true,
	"credentialpresent":  true,
	"secretname":         true,
	"existingsecret":     true,
	"generatedsecret":    true,
	"credentialssecret":  true,
	"passwordsecret":     true,
	"apikeysecret":       true,
	"tlssecret":          true,
	"signingkeysecret":   true,
	"clientsecretsecret": true,
	"clientcertsecret":   true,
	"connectorsecret":    true,
	"headerssecret":      true,
	"pullcredentials":    true,
}

// SensitiveKey reports whether a field, header or parameter name names a
// credential, by the same rule Text applies to JSON keys and URL queries. The
// names in harmlessKeys are not sensitive.
func SensitiveKey(key string) bool {
	key = strings.ToLower(strings.NewReplacer("-", "", "_", "", ".", "").Replace(key))
	if harmlessKeys[key] {
		return false
	}
	for _, name := range []string{"password", "passwd", "passphrase", "secret", "token", "apikey", "authorization", "cookie", "credential", "credentials", "signature", "sig", "privatekey", "signingkey", "encryptionkey", "secretkey", "accesskey", "connectionstring"} {
		if key == name || strings.HasSuffix(key, name) {
			return true
		}
	}
	return false
}

// Text preserves narration while masking structured and labelled credentials.
//
// In a URL, an unencoded /, ? or # in the password makes the user and password
// look like a host and a path. Text masks such user information unless the
// part before the colon has a dot or is an IPv6 address and the part after
// it is a port, as in https://api.example.test:8443/users/alice@example.test.
// Thus a short host name with a port and an @ in the path is masked, and the
// user information is kept when the user name has a dot and the password
// starts with one to five digits and then a /, ? or #.
func Text(text string) string {
	var value any
	if decode(text, &value) {
		redacted := walk(value)
		if encoded, err := json.Marshal(redacted); err == nil {
			return string(encoded)
		}
	}
	return plain(text)
}

func walk(value any) any {
	switch v := value.(type) {
	case map[string]any:
		for key, item := range v {
			if _, isString := item.(string); SensitiveKey(key) || (isString && strings.EqualFold(key, "auth")) {
				v[key] = replacement
			} else {
				v[key] = walk(item)
			}
		}
	case []any:
		for i, item := range v {
			v[i] = walk(item)
		}
	case string:
		return textString(v)
	}
	return value
}

func textString(text string) string {
	textJSON := strings.TrimSpace(text)
	var nested any
	if len(textJSON) > 1 && (textJSON[0] == '{' || textJSON[0] == '[') && decode(textJSON, &nested) {
		encoded, err := json.Marshal(walk(nested))
		if err == nil {
			return string(encoded)
		}
	}
	return plain(text)
}

func plain(text string) string {
	text = privateKey.ReplaceAllString(text, replacement)
	text = privateKeyTail.ReplaceAllString(text, replacement)
	text = jsonStringField.ReplaceAllStringFunc(text, func(field string) string {
		match := jsonStringField.FindStringSubmatch(field)
		if sensitiveJSONKey(match[1]) {
			return match[1] + match[2] + `"` + replacement + `"`
		}
		return field
	})
	text = escapedJSONField.ReplaceAllStringFunc(text, func(field string) string {
		match := escapedJSONField.FindStringSubmatch(field)
		var key string
		if json.Unmarshal([]byte(`"`+match[1]+`"`), &key) == nil && sensitiveJSONKey(key) {
			return match[1] + match[2] + `\"` + replacement + `\"`
		}
		return field
	})
	text = cookieHeader.ReplaceAllStringFunc(text, func(header string) string {
		return cookiePair.ReplaceAllString(header, "${1}"+replacement)
	})
	text = credentialFlag.ReplaceAllString(text, "${1}"+replacement)
	text = loginPassword.ReplaceAllString(text, "${1}"+replacement)
	text = sigV4Signature.ReplaceAllString(text, "${1}"+replacement)
	text = authorization.ReplaceAllString(text, "${1}"+replacement)
	text = bearer.ReplaceAllStringFunc(text, func(value string) string {
		scheme, _, _ := strings.Cut(value, " ")
		return scheme + " " + replacement
	})
	text = credential.ReplaceAllString(text, "${1}"+replacement)
	text = camelCredential.ReplaceAllString(text, "${1}"+replacement)
	text = jsonAuth.ReplaceAllString(text, "${1}"+`"`+replacement+`"`)
	text = knownToken.ReplaceAllString(text, replacement)
	return urlPattern.ReplaceAllStringFunc(text, func(raw string) string {
		raw = slashedPassword.ReplaceAllStringFunc(raw, maskSlashedPassword)
		parsed, err := url.Parse(raw)
		if err != nil {
			return urlUserinfo.ReplaceAllString(raw, "://"+replacement+"@")
		}
		changed := false
		if parsed.User != nil {
			parsed.User = url.User(replacement)
			changed = true
		}
		query := parsed.Query()
		for key := range query {
			if SensitiveKey(key) {
				query.Set(key, replacement)
				changed = true
			}
		}
		if !changed {
			return raw
		}
		parsed.RawQuery = query.Encode()
		return parsed.String()
	})
}

func sensitiveJSONKey(quotedKey string) bool {
	var key string
	return json.Unmarshal([]byte(quotedKey), &key) == nil && (SensitiveKey(key) || strings.EqualFold(key, "auth"))
}

func decode(text string, out any) bool {
	decoder := json.NewDecoder(strings.NewReader(text))
	decoder.UseNumber()
	if err := decoder.Decode(out); err != nil {
		return false
	}
	var extra any
	return decoder.Decode(&extra) == io.EOF
}

// maskSlashedPassword masks the user information of a URL whose password
// holds an unencoded /, ? or #, which a URL parser reads as the end of the
// host. A host name or an IPv6 address with a port before the first /, ? or #
// is a host, not a user: the URL then stays as it is.
func maskSlashedPassword(match string) string {
	parts := slashedPassword.FindStringSubmatch(match)
	if strings.ContainsAny(parts[1], ".[") && port.MatchString(parts[2]) {
		return match
	}
	return "://" + replacement + "@"
}
