package scanfile

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func fakeGitHubPAT() string {
	return "ghp_" + "Z9yX8wV7uT6sR5qP4oN3mL2kJ1iH0gFeDcBa"
}

func fakeSlackWebhook() string {
	return "https://hooks.slack.com/services/" + "T0AB12CD3/B0EF45GH6/" + "q8Wz3Xk1Lm9Np2Rs7Tv4Yb6C"
}

func fakePrivateKey() string {
	return "-----BEGIN RSA " + "PRIVATE KEY-----\nMIIEowIBAAKCAQEA0Zx9\nqQ7wLm3\n-----END RSA " + "PRIVATE KEY-----"
}

func TestRedact(t *testing.T) {
	tests := []struct {
		name        string
		text        string
		want        string
		wantMatches []Match
	}{
		{
			name:        "aws access key id",
			text:        "id=" + fakeAWSKey() + "\n",
			want:        "id=[secret withheld: aws-access-key-id]\n",
			wantMatches: []Match{{RuleID: "aws-access-key-id", Line: 1, Start: 3, End: 23}},
		},
		{
			name:        "github token on the second line",
			text:        "a\ntoken: " + fakeGitHubPAT(),
			want:        "a\ntoken: [secret withheld: github-pat]",
			wantMatches: []Match{{RuleID: "github-pat", Line: 2, Start: 9, End: 49}},
		},
		{
			name:        "slack webhook",
			text:        "curl " + fakeSlackWebhook() + " -d x",
			want:        "curl [secret withheld: slack-webhook-url] -d x",
			wantMatches: []Match{{RuleID: "slack-webhook-url", Line: 1, Start: 5, End: 5 + len(fakeSlackWebhook())}},
		},
		{
			name:        "private key body is withheld to its end line",
			text:        "key:\n" + fakePrivateKey() + "\ndone",
			want:        "key:\n[secret withheld: pem-private-key]\ndone",
			wantMatches: []Match{{RuleID: "pem-private-key", Line: 2, Start: 5, End: 5 + len(fakePrivateKey())}},
		},
		{
			name:        "private key with no end line is withheld to the end",
			text:        "-----BEGIN " + "PRIVATE KEY-----\nMIIEow",
			want:        "[secret withheld: pem-private-key]",
			wantMatches: []Match{{RuleID: "pem-private-key", Line: 1, Start: 0, End: 34}},
		},
		{
			name: "innocuous lookalike",
			text: "AKIA is a prefix; ghp_short; https://hooks.slack.com/services/x",
			want: "AKIA is a prefix; ghp_short; https://hooks.slack.com/services/x",
		},
		{
			name: "placeholder",
			text: "AKIAIOSFODNN7EXAMPLE",
			want: "AKIAIOSFODNN7EXAMPLE",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, matches := Redact(tt.text)

			require.Equal(t, tt.want, got)
			require.Equal(t, tt.wantMatches, matches)
		})
	}
}

func TestScanContentUnchangedByRedactRefactor(t *testing.T) {
	content := []byte("x\n  k := \"" + fakeAWSKey() + "\"\n" + strings.Repeat("y", 3) + "\n")

	findings := ScanContent(content, "config.go", "")

	require.Len(t, findings, 1)
	require.Equal(t, 2, findings[0].StartLine)
	require.Equal(t, 2, findings[0].EndLine)
	require.Equal(t, 9, findings[0].StartColumn)
	require.Equal(t, 28, findings[0].EndColumn)
}
