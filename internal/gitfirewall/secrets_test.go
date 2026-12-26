package gitfirewall

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSecretCheck(t *testing.T) {
	token := "ghp_" + strings.Repeat("Ab93CdEf8Za7Tp4Qz2", 2)
	assignment := "github_token = " + token
	distinct := make([]string, maxSecretFindings+1)
	for i := range distinct {
		distinct[i] = fmt.Sprintf("password = qT8!1vW9D@mS72xBf#%03d", i)
	}
	tests := []struct {
		name    string
		content string
		want    string
		max     int
		wantErr error
	}{
		{name: "a variable reference is not reported", content: "password: ${DB_PASSWORD}\njwt_secret: ${JWT_SECRET}\n"},
		{name: "a real value is reported", content: assignment, want: "possible github credential", max: maxFindingsPerSecret},
		{name: "a private key is reported", content: "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA" + strings.Repeat("0", 48) + "\n-----END RSA PRIVATE KEY-----\n",
			want: "possible private-key credential", max: maxFindingsPerSecret},
		{name: "an inline note does not hide a value", content: assignment + " # nullify:allow", want: "possible github credential", max: maxFindingsPerSecret},
		{name: "an encoded value is reported", content: base64.StdEncoding.EncodeToString([]byte(assignment)), want: "possible github credential", max: maxFindingsPerSecret},
		{name: "a repeated value is reported a few times", content: strings.Repeat(assignment+"\n", 40), want: "possible github credential", max: maxFindingsPerSecret},
		{name: "too many values are reported as incomplete", content: strings.Join(distinct, "\n"), want: "possible generic credential", max: maxSecretFindings, wantErr: errSecretCoverage},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			change := Change{Commit: strings.Repeat("c", 40), NewOID: strings.Repeat("d", 40), Path: "config/app.txt", After: []byte(tt.content)}

			findings, err := SecretCheck()(t.Context(), []Change{change})

			require.ErrorIs(t, err, tt.wantErr)
			require.LessOrEqual(t, len(findings), tt.max)
			output := fmt.Sprint(findings)
			require.Contains(t, output, tt.want)
			require.NotContains(t, output, token)
		})
	}
}
