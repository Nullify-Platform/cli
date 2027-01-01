package release

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRegistryDefaultsToHTTPDefaultTransport(t *testing.T) {
	r := Registry{Host: "registry.example.com"}
	opts := r.RemoteOptions(t.Context())
	require.Len(t, opts, 3)

	custom := &http.Transport{}
	r.Transport = custom
	opts = r.RemoteOptions(t.Context())
	require.Len(t, opts, 3)
}
