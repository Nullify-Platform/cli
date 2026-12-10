package localtools

import (
	"cmp"
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRedactOutput(t *testing.T) {
	awsKey := "AKIA" + "Q7RZ4XBN2LMKP3WD"
	githubPAT := "ghp_" + "Z9yX8wV7uT6sR5qP4oN3mL2kJ1iH0gFeDcBa"
	slackWebhook := "https://hooks.slack.com/services/" + "T0AB12CD3/B0EF45GH6/" + "q8Wz3Xk1Lm9Np2Rs7Tv4Yb6C"
	keyFile := "tls:\n  -----BEGIN RSA " + "PRIVATE KEY-----\n  MIIEowIBAAKCAQEA0Zx9\n  qQ7wLm3Tz8\n  -----END RSA " + "PRIVATE KEY-----\nport: 443\n"
	tests := []struct {
		name    string
		tool    string
		input   string
		content string
		want    string
	}{
		{
			name:    "aws access key id",
			content: "region: us-east-1\nkey: " + awsKey + "\n",
			want: "     1\tregion: us-east-1\n     2\tkey: [secret withheld: aws-access-key-id]\n" +
				"[Nullify withheld 1 secret from this output on the user's computer: aws-access-key-id at output line 2.]",
		},
		{
			name:    "github token and slack webhook",
			content: "token = \"" + githubPAT + "\"\nhook = \"" + slackWebhook + "\"\n",
			want: "     1\ttoken = \"[secret withheld: github-pat]\"\n     2\thook = \"[secret withheld: slack-webhook-url]\"\n" +
				"[Nullify withheld 2 secrets from this output on the user's computer: github-pat at output line 1, slack-webhook-url at output line 2.]",
		},
		{
			name:    "innocuous lookalike",
			content: "prefix: AKIA\nexample: ghp_short\n",
			want:    "     1\tprefix: AKIA\n     2\texample: ghp_short\n",
		},
		{
			name:    "a read that starts after the BEGIN line of a private key withholds the key body",
			input:   `{"file_path":"config/app.yml","offset":3}`,
			content: keyFile,
			want: "     3\t[secret withheld: pem-private-key]\n     4\t[secret withheld: pem-private-key]\n" +
				"     5\t[secret withheld: pem-private-key]\n     6\tport: 443\n",
		},
		{
			name:    "a grep for the lines of a private key body withholds them",
			tool:    "grep",
			input:   `{"pattern":"^  [A-Za-z0-9]{10,}$","output_mode":"content"}`,
			content: keyFile,
			want:    "config/app.yml:3:[secret withheld: pem-private-key]\nconfig/app.yml:4:[secret withheld: pem-private-key]\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			x, _ := newTestExecutor(t, fixture{files: map[string]string{"config/app.yml": tt.content}})

			tool, input := cmp.Or(tt.tool, "read"), cmp.Or(tt.input, `{"file_path":"config/app.yml"}`)

			got := x.Handle(context.Background(), Call{ID: "c1", Name: tool, Input: json.RawMessage(input)}, nil, nil)

			require.Equal(t, tt.want, got.Output)
		})
	}
}
