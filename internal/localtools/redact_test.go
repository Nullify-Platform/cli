package localtools

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRedactOutput(t *testing.T) {
	awsKey := "AKIA" + "Q7RZ4XBN2LMKP3WD"
	githubPAT := "ghp_" + "Z9yX8wV7uT6sR5qP4oN3mL2kJ1iH0gFeDcBa"
	slackWebhook := "https://hooks.slack.com/services/" + "T0AB12CD3/B0EF45GH6/" + "q8Wz3Xk1Lm9Np2Rs7Tv4Yb6C"
	deepSeekFile := "deepseek:\n  api_key: sk-" + "9f3k2m8q1z7x4c6v0b5n3j8h2g7d1s4a\nport: 443\n"
	jsonKeyFile := `{"private_key": "-----BEGIN ` + `PRIVATE KEY-----\n` + strings.Repeat("A", 1600) + `\n-----END ` + `PRIVATE KEY-----\n"}` + "\nport: 443\n"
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
			tool:    "read",
			input:   `{"file_path":"config/app.yml"}`,
			content: "region: us-east-1\nkey: " + awsKey + "\n",
			want: "     1\tregion: us-east-1\n     2\tkey: [secret withheld: aws-access-key-id]\n" +
				"[Nullify withheld 1 secret from this output on the user's computer: aws-access-key-id at output line 2.]",
		},
		{
			name:    "github token and slack webhook",
			tool:    "read",
			input:   `{"file_path":"config/app.yml"}`,
			content: "token = \"" + githubPAT + "\"\nhook = \"" + slackWebhook + "\"\n",
			want: "     1\ttoken = \"[secret withheld: github-pat]\"\n     2\thook = \"[secret withheld: slack-webhook-url]\"\n" +
				"[Nullify withheld 2 secrets from this output on the user's computer: github-pat at output line 1, slack-webhook-url at output line 2.]",
		},
		{
			name:    "innocuous lookalike",
			tool:    "read",
			input:   `{"file_path":"config/app.yml"}`,
			content: "prefix: AKIA\nexample: ghp_short\n",
			want:    "     1\tprefix: AKIA\n     2\texample: ghp_short\n",
		},
		{
			name:    "a read that starts after the BEGIN line of a private key withholds the key body",
			tool:    "read",
			input:   `{"file_path":"config/app.yml","offset":3}`,
			content: keyFile,
			want: "     3\t[secret withheld: pem-private-key]\n     4\t[secret withheld: pem-private-key]\n" +
				"     5\t[secret withheld: pem-private-key]\n     6\tport: 443\n[Showing lines 3-6 of 6. This is the end of the file.]\n",
		},
		{
			name:    "a grep for the lines of a private key body withholds them",
			tool:    "grep",
			input:   `{"pattern":"^  [A-Za-z0-9]{10,}$","output_mode":"content"}`,
			content: keyFile,
			want:    "config/app.yml:3:[secret withheld: pem-private-key]\nconfig/app.yml:4:[secret withheld: pem-private-key]\n",
		},
		{
			name:    "a read that starts after the keyword line of a DeepSeek key withholds the key",
			tool:    "read",
			input:   `{"file_path":"config/app.yml","offset":2}`,
			content: deepSeekFile,
			want:    "     2\t[secret withheld: deepseek-api-key]\n     3\tport: 443\n[Showing lines 2-3 of 3. This is the end of the file.]\n",
		},
		{
			name:    "a grep for the line of a DeepSeek key withholds it",
			tool:    "grep",
			input:   `{"pattern":"api_key","output_mode":"content"}`,
			content: deepSeekFile,
			want:    "config/app.yml:2:[secret withheld: deepseek-api-key]\n",
		},
		{
			name:    "a DeepSeek key at the furthest reach of its keyword is withheld from a read that starts after the keyword",
			tool:    "read",
			input:   `{"file_path":"config/app.yml","offset":2}`,
			content: "deepseek:\n  " + strings.Repeat("k", 34) + ": sk-" + "9f3k2m8q1z7x4c6v0b5n3j8h2g7d1s4a\n",
			want:    "     2\t[secret withheld: deepseek-api-key]\n[Showing lines 2-2 of 2. This is the end of the file.]\n",
		},
		{
			name:    "a read of code that names the END line of a key shows every line",
			tool:    "read",
			input:   `{"file_path":"config/app.yml"}`,
			content: "func trim(s string) string {\n\treturn strings.TrimSuffix(s, \"-----END RSA " + "PRIVATE KEY-----\")\n}\n",
			want: "     1\tfunc trim(s string) string {\n     2\t\treturn strings.TrimSuffix(s, \"-----END RSA PRIVATE KEY-----\")\n" +
				"     3\t}\n",
		},
		{
			name:    "a key on one long line before the range does not hide the lines after it",
			tool:    "read",
			input:   `{"file_path":"config/app.yml","offset":2}`,
			content: jsonKeyFile,
			want:    "     2\tport: 443\n[Showing lines 2-2 of 2. This is the end of the file.]\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			x, _ := newTestExecutor(t, fixture{files: map[string]string{"config/app.yml": tt.content}})

			got := x.Handle(context.Background(), Call{ID: "c1", Name: tt.tool, Input: json.RawMessage(tt.input)}, nil, nil)

			require.Equal(t, tt.want, got.Output)
		})
	}
}
