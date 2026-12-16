package engine

import "strings"

const (
	ValidatorGitHubToken = "github-token"
	ValidatorJWT         = "jwt"
	ChecksumPass         = "pass"
	ChecksumFail         = "fail"
	ChecksumInapplicable = "inapplicable"
)

func jwtStructural(secret string) string {
	parts := strings.Split(secret, ".")
	if len(parts) != 3 {
		return ChecksumInapplicable
	}
	for _, p := range parts {
		if p == "" || !isBase64URL(p) {
			return ChecksumFail
		}
	}
	header := base64URLDecode(parts[0])
	if len(header) == 0 || header[0] != '{' {
		return ChecksumFail
	}
	return ChecksumPass
}

func githubTokenCRC(secret string) string {
	us := strings.IndexByte(secret, '_')
	if us < 0 || us == len(secret)-1 {
		return ChecksumInapplicable
	}
	body := secret[us+1:]
	if len(body) < 7 {
		return ChecksumInapplicable
	}
	payload := body[:len(body)-6]
	want := body[len(body)-6:]
	if !isBase62(payload) || !isBase62(want) {
		return ChecksumInapplicable
	}
	got := base62Encode6(crc32ATM([]byte(payload)))
	if got == want {
		return ChecksumPass
	}
	return ChecksumFail
}
