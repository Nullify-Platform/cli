package client

import (
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAddCABundle(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(server.Close)
	serverCA := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})

	tests := []struct {
		name          string
		bundle        []byte
		file          string
		wantErr       error
		wantReachable bool
	}{
		{name: "bundle with the server's CA", bundle: serverCA, file: "ca.pem", wantErr: nil, wantReachable: true},
		{name: "bundle without a certificate", bundle: []byte("not a certificate"), file: "ca.pem", wantErr: ErrNoCertificates},
		{name: "missing bundle", bundle: serverCA, file: "missing.pem", wantErr: os.ErrNotExist},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(dir, "ca.pem"), tt.bundle, 0o600))
			transport := &http.Transport{}
			t.Cleanup(transport.CloseIdleConnections)

			require.ErrorIs(t, addCABundle(transport, filepath.Join(dir, tt.file)), tt.wantErr)

			err := get(&http.Client{Transport: transport}, server.URL)
			require.Equal(t, tt.wantReachable, err == nil, "request error: %v", err)
		})
	}
}

func get(c *http.Client, url string) error {
	resp, err := c.Get(url)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}
