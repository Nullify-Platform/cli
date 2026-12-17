package commands

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

type contextUploadTransport func(*http.Request) (*http.Response, error)

func (f contextUploadTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestContextPushRejectsIncompleteUploadCredentials(t *testing.T) {
	filePath := filepath.Join(t.TempDir(), "plan.json")
	require.NoError(t, os.WriteFile(filePath, []byte("{}"), 0o600))
	t.Setenv("GITHUB_SHA", "fixture-commit")
	root := &cobra.Command{Use: "api", SilenceErrors: true, SilenceUsage: true}
	calls := 0
	RegisterContextPushCommand(root, func(context.Context) (*api.Client, error) {
		return &api.Client{
			BaseURL:       "https://example.com",
			DefaultParams: map[string]string{"githubOwnerId": "42"},
			HTTPClient: &http.Client{Transport: contextUploadTransport(func(req *http.Request) (*http.Response, error) {
				calls++
				require.Equal(t, http.MethodPost, req.Method)
				require.Equal(t, "/admin/context/ingest", req.URL.Path)
				require.Equal(t, "42", req.URL.Query().Get("githubOwnerId"))
				body, err := io.ReadAll(req.Body)
				require.NoError(t, err)
				var sent map[string]any
				require.NoError(t, json.Unmarshal(body, &sent))
				files, _ := sent["files"].([]any)
				require.Len(t, files, 2)
				require.Equal(t, "latest.json", files[0])
				require.Regexp(t, `^history/[0-9TZ-]+\.json$`, files[1])
				delete(sent, "files")
				require.Equal(t, map[string]any{
					"contextType": "terraform", "repository": "org/repo", "branch": "main", "name": "networking", "commitSha": "fixture-commit",
				}, sent)
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader("{}")),
				}, nil
			})},
		}, nil
	})
	root.SetArgs([]string{"context", "push", filePath, "--type", "terraform",
		"--repository", "org/repo", "--branch", "main", "--name", "networking"})

	require.ErrorContains(t, root.ExecuteContext(t.Context()), "incomplete context upload credentials")
	require.Equal(t, 1, calls)
}

func TestContextPushSendsToPresignedURLs(t *testing.T) {
	for _, tt := range []struct {
		name    string
		status  int
		omit    bool
		wantErr string
	}{
		{name: "both objects are stored", status: http.StatusCreated},
		{name: "the storage refuses", status: http.StatusForbidden, wantErr: "the storage answered 403"},
		{name: "a URL is missing", status: http.StatusCreated, omit: true, wantErr: "no upload URL for history/"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			filePath := filepath.Join(t.TempDir(), "plan.json")
			require.NoError(t, os.WriteFile(filePath, []byte(`{"plan":1}`), 0o600))

			var stored []string
			storage := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var envelope struct {
					Payload json.RawMessage `json:"payload"`
				}
				if r.Method != http.MethodPut || r.Header.Get("x-ms-blob-type") != "BlockBlob" ||
					json.NewDecoder(r.Body).Decode(&envelope) != nil || string(envelope.Payload) != `{"plan":1}` {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				stored = append(stored, r.URL.Path)
				w.WriteHeader(tt.status)
			}))
			defer storage.Close()

			root := &cobra.Command{Use: "api", SilenceErrors: true, SilenceUsage: true}
			RegisterContextPushCommand(root, func(context.Context) (*api.Client, error) {
				return &api.Client{
					BaseURL: "https://example.com",
					HTTPClient: &http.Client{Transport: contextUploadTransport(func(req *http.Request) (*http.Response, error) {
						var sent struct {
							Files []string `json:"files"`
						}
						if err := json.NewDecoder(req.Body).Decode(&sent); err != nil {
							return nil, err
						}
						uploads := []map[string]string{}
						for i, file := range sent.Files {
							if tt.omit && i > 0 {
								continue
							}
							uploads = append(uploads, map[string]string{"file": file, "url": storage.URL + "/" + file + "?sig=secret-signature"})
						}
						answer, err := json.Marshal(map[string]any{"bucket": "context", "keyPrefix": "org/repo/", "uploads": uploads})
						if err != nil {
							return nil, err
						}
						return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(answer))}, nil
					})},
				}, nil
			})
			root.SetArgs([]string{"context", "push", filePath, "--type", "terraform",
				"--repository", "org/repo", "--branch", "main", "--name", "networking"})

			err := root.ExecuteContext(t.Context())

			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				require.NotContains(t, err.Error(), "secret-signature")
				return
			}
			require.NoError(t, err)
			require.Len(t, stored, 2)
			require.Equal(t, "/latest.json", stored[0])
			require.Regexp(t, `^/history/[0-9TZ-]+\.json$`, stored[1])
		})
	}
}
