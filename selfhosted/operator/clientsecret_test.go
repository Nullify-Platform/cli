package operator

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCheckClientSecret(t *testing.T) {
	const secretJSON = `{"data":{"client-secret":"czNjcmV0"}}`
	tests := []struct {
		name, secret, methods string
		basic, post           string
		status, detail        string
	}{
		{name: "the provider looks at the code", secret: secretJSON, basic: "invalid_grant", status: statusPass, detail: "does not refuse"},
		{name: "refused in both ways", secret: secretJSON, basic: "invalid_client", post: "invalid_client", status: statusFail, detail: "expired secret; nobody can sign in"},
		{name: "a provider that takes the secret only in the body", secret: secretJSON, basic: "invalid_client", post: "invalid_grant", status: statusPass, detail: "does not refuse"},
		{name: "only the supported way counts", secret: secretJSON, methods: `"client_secret_post"`, post: "invalid_client", status: statusFail, detail: "expired secret"},
		{name: "Keycloak refuses with unauthorized_client", secret: secretJSON, basic: "unauthorized_client", post: "unauthorized_client", status: statusFail, detail: "nobody can sign in"},
		{name: "an answer about something else is not a pass", secret: secretJSON, basic: "invalid_client", post: "invalid_request", status: statusNotChecked, detail: "invalid_request"},
		{name: "no OAuth answer is not a pass", secret: secretJSON, status: statusNotChecked, detail: "no clear answer to this machine"},
		{name: "an empty Secret", secret: `{"data":{}}`, status: statusFail, detail: "has no client-secret"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var server *httptest.Server
			server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.URL.Path, "openid-configuration") {
					_, _ = fmt.Fprintf(w, `{"token_endpoint":"%s/token","token_endpoint_auth_methods_supported":[%s]}`, server.URL, tt.methods)
					return
				}
				answer := tt.post
				if _, password, ok := r.BasicAuth(); ok {
					require.Equal(t, "s3cret", password)
					answer = tt.basic
				} else {
					require.Equal(t, "s3cret", r.PostFormValue("client_secret"))
				}
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = fmt.Fprintf(w, `{"error":"%s","error_description":"expired secret"}`, answer)
			}))
			defer server.Close()
			fakeTools(t, []response{{match: "kubectl*get secret nullify-oidc*", out: tt.secret}})
			values := &chartValues{}
			values.Identity.Mode, values.Identity.IssuerURL = "oidc", server.URL
			values.Identity.ClientID, values.Identity.ClientSecretSecret = "nullify", "nullify-oidc"
			r := &report{out: new(strings.Builder)}

			checkClientSecret(t.Context(), testKube(), server.Client(), values, r)

			require.Equal(t, tt.status, r.results[0].status, r.results[0].detail)
			require.Contains(t, r.results[0].detail, tt.detail)
			require.NotContains(t, r.results[0].detail+r.results[0].fix, "s3cret")
		})
	}
}
