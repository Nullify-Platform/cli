package operator

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func secretWith(name, key, value string) string {
	return `{"apiVersion":"v1","kind":"Secret","metadata":{"name":"` + name + `"},"data":{"` + key + `":"` + base64.StdEncoding.EncodeToString([]byte(value)) + `"}}`
}

func TestSaveReplacedSecretNeverOverwritesACopy(t *testing.T) {
	const key = "integrations-encryption-key"
	var fromBackup savedSecret
	require.NoError(t, json.Unmarshal([]byte(secretWith("nullify-generated", key, "backup")), &fromBackup))
	for _, tt := range []struct {
		name, current, earlier string
		want                   string
		wantCreate             bool
	}{
		{name: "the first restore", current: "now", want: "^nullify-generated-before-restore$", wantCreate: true},
		{name: "a second run finds the keys of the backup", current: "backup", earlier: "now", want: "^$"},
		{name: "a copy with the same data", current: "now", earlier: "now", want: "^nullify-generated-before-restore$"},
		{name: "a copy of an earlier restore", current: "now", earlier: "older", want: "^nullify-generated-[0-9]{14}-before-restore$", wantCreate: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			responses := []response{{match: "kubectl*get secret nullify-generated -o json", out: secretWith("nullify-generated", key, tt.current)}}
			if tt.earlier != "" {
				responses = append(responses, response{match: "kubectl*get secret nullify-generated-before-restore*", out: secretWith("nullify-generated-before-restore", key, tt.earlier)})
			}
			calls := fakeTools(t, responses)

			saved, err := saveReplacedSecret(t.Context(), testKube(), fromBackup)

			require.NoError(t, err)
			require.Regexp(t, tt.want, saved)
			log := strings.Join(loggedCalls(t, calls), "\n")
			require.Equal(t, tt.wantCreate, strings.Contains(log, " create -f -"))
			require.NotContains(t, log, "apply")
			require.NotContains(t, log, "replace -f")
		})
	}
}
