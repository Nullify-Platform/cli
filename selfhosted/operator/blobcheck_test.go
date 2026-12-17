package operator

import (
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestBlobTLSClientVerifiesMinIOServerName(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})

	client, err := blobTLSClient(ca, "example.com")
	require.NoError(t, err)
	t.Cleanup(client.CloseIdleConnections)
	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL, nil)
	require.NoError(t, err)
	response, err := client.Do(request)
	require.NoError(t, err)
	require.NoError(t, response.Body.Close())

	wrongName, err := blobTLSClient(ca, "wrong.minio")
	require.NoError(t, err)
	t.Cleanup(wrongName.CloseIdleConnections)
	_, err = wrongName.Do(request) //nolint:bodyclose // the TLS handshake fails, so there is no body
	var hostnameError x509.HostnameError
	require.ErrorAs(t, err, &hostnameError)
}

func TestToolboxBlobPresignEndpoint(t *testing.T) {
	template := podTemplate{Spec: mustMap(t, `
initContainers:
  - name: wait-for-schema
    image: nullify/schema-runner:test
containers:
  - name: api
    envFrom:
      - configMapRef: {name: nullify-config}
`)}
	const forwarded = "http://localhost:19000"
	const service = "http://nullify-minio:9000"
	for _, tt := range []struct {
		name       string
		test       bool
		ingress    string
		store      string
		public     string
		mode       toolboxMode
		useService bool
	}{
		{"kind port forward", true, "none", "internal", forwarded, toolboxWorkload, true},
		{"IPv4 loopback", true, "none", "internal", "http://127.0.0.1:19000", toolboxWorkload, true},
		{"IPv6 loopback", true, "none", "internal", "http://[::1]:19000", toolboxWorkload, true},
		{"public test store", true, "none", "internal", "https://blob.example", toolboxWorkload, true},
		{"external test store", true, "none", "external", forwarded, toolboxWorkload, false},
		{"production MinIO behind a private load balancer", false, "ingress", "internal", "https://blob.example", toolboxWorkload, true},
		{"production without an ingress", false, "none", "internal", forwarded, toolboxWorkload, true},
		{"production external", false, "ingress", "external", "https://storage.example", toolboxWorkload, false},
		{"routed test profile", true, "gateway", "internal", forwarded, toolboxWorkload, true},
		{"database backup", true, "none", "internal", forwarded, toolboxDatabase, false},
		{"operator", true, "none", "internal", forwarded, toolboxOperator, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var values chartValues
			values.Advanced.Install.TestInstall = tt.test
			values.Ingress.Mode = tt.ingress
			values.ObjectStore.Mode = tt.store
			values.facts.PublicURL = map[string]string{"blob": tt.public}
			values.facts.Blob.Endpoint = service

			manifest, err := toolboxManifest("nullify", template, &values, tt.mode)
			require.NoError(t, err)
			container := namedContainer(manifest["spec"].(map[string]any), "containers", "toolbox")
			if tt.mode == toolboxWorkload {
				api := namedContainer(template.Spec, "containers", "api")
				require.Equal(t, api["envFrom"], container["envFrom"])
			}
			if tt.useService {
				require.Equal(t, []any{map[string]any{"name": "NULLIFY_BLOB_PRESIGN_ENDPOINT", "value": service}}, container["env"])
			} else {
				require.Empty(t, container["env"])
			}
			require.Equal(t, tt.public, values.facts.PublicURL["blob"])
		})
	}
}
