package operator

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// TestFindSecrets checks that setup asks for no key of a Secret that exists,
// and stops on a Secret that lacks one.
func TestFindSecrets(t *testing.T) {
	for _, tt := range []struct {
		name, secret string
		want         []string
		wantErr      error
	}{
		{name: "no Secret", want: []string{"gitlab-token", "oidc-client-secret", "fireworks-api-key"}},
		{name: "the Secret has the key", secret: `{"metadata":{"name":"nullify-ai"},"data":{"fireworks-api-key":"a2V5"}}`, want: []string{"gitlab-token", "oidc-client-secret"}},
		{name: "the Secret lacks the key", secret: `{"metadata":{"name":"nullify-ai"},"data":{"other":"a2V5"}}`,
			want: []string{"gitlab-token", "oidc-client-secret", "fireworks-api-key"}, wantErr: ErrSecretIncomplete},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{{match: "kubectl*get secret " + aiSecret + "*", out: tt.secret}})
			a := &answers{aiProviders: "fireworks", scm: scmGitLab, identityMode: "oidc"}

			require.ErrorIs(t, a.findSecrets(t.Context(), testKube()), tt.wantErr)
			var asked []string
			for _, q := range a.secretQuestions() {
				asked = append(asked, q.flag)
			}
			require.Equal(t, tt.want, asked)
		})
	}
}
