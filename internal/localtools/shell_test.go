package localtools

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestChildEnvSecrets(t *testing.T) {
	tests := []struct {
		name string
		kv   string
		kept bool
	}{
		{name: "a bare secret key", kv: "SECRET_KEY=s"},
		{name: "a bare private key", kv: "PRIVATE_KEY=s"},
		{name: "a bare access key", kv: "ACCESS_KEY=s"},
		{name: "a bare access key id", kv: "ACCESS_KEY_ID=s"},
		{name: "a bare api key in lower case", kv: "api_key=s"},
		{name: "a database URL", kv: "DATABASE_URL=postgres://db/app"},
		{name: "a prefixed database URL", kv: "READONLY_DATABASE_URL=postgres://db/app"},
		{name: "a DSN", kv: "SENTRY_DSN=https://k@o.ingest.sentry.io/1"},
		{name: "a bare DSN", kv: "DSN=mysql://db/app"},
		{name: "a connection string", kv: "AZURE_CONNECTION_STRING=AccountKey=s"},
		{name: "a URL with a user and password", kv: "PIP_INDEX_URL=https://user:pass@pypi.example.com/simple"},
		{name: "a URL with a token as the user", kv: "REPO_URL=https://ghp_x@github.com/o/r.git"},
		{name: "a proxy URL with a password", kv: "HTTPS_PROXY=http://u:p@proxy:3128"},
		{name: "a URL with a password that is not a valid URL", kv: "MONGO=mongodb://u:p%zz@h/db"},
		{name: "an ssh URL with a user name only", kv: "DOCKER_HOST=ssh://me@build", kept: true},
		{name: "an ssh URL with a password", kv: "DOCKER_HOST=ssh://me:pw@build"},
		{name: "a git+ssh URL with a user name only", kv: "REPO=git+ssh://git@github.com/o/r", kept: true},
		{name: "a URL without a user", kv: "API_BASE_URL=https://api.example.com/v1", kept: true},
		{name: "a region", kv: "AWS_REGION=us-east-1", kept: true},
		{name: "a value with an at sign that is not a URL", kv: "MAILTO=dev@example.com", kept: true},
		{name: "a name that only contains key", kv: "KEYBOARD=us", kept: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.kept, slices.Contains(childEnv([]string{tt.kv}), tt.kv))
		})
	}
}
