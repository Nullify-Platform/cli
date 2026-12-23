package commands

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/api"
)

type requestBodyInput struct {
	Path   string                     `path:"path" json:"-"`
	Name   string                     `json:"name"`
	Policy requestBodyPolicy          `json:"policy"`
	Labels map[string]json.RawMessage `json:"labels,omitempty"`
	Raw    json.RawMessage            `json:"raw,omitempty"`
}

type requestBodyPolicy struct {
	Mode string `json:"mode"`
}

func setStdin(t *testing.T, content string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "stdin.json")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	f, err := os.Open(path)
	require.NoError(t, err)

	original := os.Stdin
	os.Stdin = f
	t.Cleanup(func() {
		os.Stdin = original
		_ = f.Close()
	})
}

func TestReadRequestBody(t *testing.T) {
	sources := map[string]func(t *testing.T, body string) []string{
		"--data": func(_ *testing.T, body string) []string { return []string{"--data", body} },
		"--data-file": func(t *testing.T, body string) []string {
			path := filepath.Join(t.TempDir(), "body.json")
			require.NoError(t, os.WriteFile(path, []byte(body), 0o600))
			return []string{"--data-file", path}
		},
		"--data-file stdin": func(t *testing.T, body string) []string {
			setStdin(t, body)
			return []string{"--data-file", "-"}
		},
		"body from stdin": func(t *testing.T, body string) []string {
			setStdin(t, body)
			return nil
		},
	}
	bodies := []struct {
		name    string
		body    string
		wantErr string
	}{
		{name: "known fields", body: `{"name":"a","policy":{"mode":"block"}}`},
		{name: "any key in free-form fields", body: `{"name":"a","policy":{"mode":"block"},"labels":{"x":{"y":1}},"raw":{"z":[2]}}`},
		{name: "unknown top-level field", body: `{"name":"a","extra":1}`, wantErr: `does not know the field "extra"`},
		{name: "unknown nested field", body: `{"name":"a","policy":{"mode":"block","codeVulns":"block"}}`, wantErr: `does not know the field "codeVulns"`},
		{name: "path argument in the body", body: `{"name":"a","path":"b"}`, wantErr: `does not know the field "path"`},
		{name: "malformed JSON", body: `{"name":`, wantErr: "unexpected EOF"},
	}

	for source, args := range sources {
		for _, tt := range bodies {
			t.Run(source+"/"+tt.name, func(t *testing.T) {
				var in requestBodyInput
				err := runReadRequestBody(t, &in, args(t, tt.body))
				if tt.wantErr != "" {
					require.ErrorContains(t, err, "decode "+source+": ")
					require.ErrorContains(t, err, tt.wantErr)
					return
				}

				require.NoError(t, err)
				got, err := json.Marshal(in)
				require.NoError(t, err)
				require.JSONEq(t, tt.body, string(got))
			})
		}
	}
}

func TestReadRequestBodySourceOrder(t *testing.T) {
	path := filepath.Join(t.TempDir(), "body.json")
	require.NoError(t, os.WriteFile(path, []byte(`{"name":"file"}`), 0o600))
	setStdin(t, `{"name":"stdin"}`)

	var in requestBodyInput
	require.NoError(t, runReadRequestBody(t, &in, []string{"--data", `{"name":"flag"}`, "--data-file", path}))
	require.Equal(t, "flag", in.Name)

	require.NoError(t, runReadRequestBody(t, &in, []string{"--data-file", path}))
	require.Equal(t, "file", in.Name)

	require.NoError(t, runReadRequestBody(t, &in, nil))
	require.Equal(t, "stdin", in.Name)
}

func TestReadRequestBodyWithoutBody(t *testing.T) {
	null, err := os.Open(os.DevNull)
	require.NoError(t, err)
	original := os.Stdin
	os.Stdin = null
	t.Cleanup(func() {
		os.Stdin = original
		_ = null.Close()
	})

	in := requestBodyInput{Name: "unchanged"}
	require.NoError(t, runReadRequestBody(t, &in, nil))
	require.Equal(t, "unchanged", in.Name)

	missing := filepath.Join(t.TempDir(), "missing.json")
	require.ErrorIs(t, runReadRequestBody(t, &in, []string{"--data-file", missing}), os.ErrNotExist)
}

func runReadRequestBody(t *testing.T, in any, args []string) error {
	t.Helper()
	cmd := &cobra.Command{
		Use:           "test",
		SilenceErrors: true,
		SilenceUsage:  true,
		RunE:          func(cmd *cobra.Command, _ []string) error { return readRequestBody(cmd, in) },
	}
	cmd.Flags().String("data", "", "")
	cmd.Flags().String("data-file", "", "")
	cmd.SetArgs(append([]string{}, args...))

	return cmd.ExecuteContext(t.Context())
}

func TestWriteCommandRefusesUnknownField(t *testing.T) {
	const policy = `"author":"off","automation":"off","committer":"off","dependencies":"off","destination":"off","domains":"off","incomplete":"off","integrity":"off","kind":"off","owners":"off","packages":"off","protectedRefs":"off","secrets":"block","signatures":"off","version":1`
	tests := []struct {
		name      string
		body      string
		wantErr   string
		wantCalls int
	}{
		{name: "known fields are sent", body: `{"expectedRevision":3,"policy":{` + policy + `}}`, wantCalls: 1},
		{name: "unknown policy field sends nothing", body: `{"expectedRevision":3,"policy":{` + policy + `,"futureRule":"block"}}`, wantErr: `"futureRule"`},
		{name: "unknown top-level field sends nothing", body: `{"expectedRevision":3,"policy":{` + policy + `},"updatedBy":"me"}`, wantErr: `"updatedBy"`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				assert.Equal(t, "/admin/git-firewall/policy", r.URL.Path)
				body, err := io.ReadAll(r.Body)
				assert.NoError(t, err)
				assert.JSONEq(t, tt.body, string(body))
				_, err = io.WriteString(w, `{}`)
				assert.NoError(t, err)
			}))
			defer server.Close()

			client := &api.Client{BaseURL: server.URL, HTTPClient: server.Client()}
			root := &cobra.Command{Use: "api", SilenceErrors: true, SilenceUsage: true}
			root.SetOut(io.Discard)
			RegisterAdminCommands(root, func(context.Context) (*api.Client, error) { return client, nil })
			root.SetArgs([]string{"admin", "update-git-firewall-policy", "--data", tt.body})

			err := root.ExecuteContext(t.Context())
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
			} else {
				require.NoError(t, err)
			}
			require.Equal(t, tt.wantCalls, calls)
		})
	}
}

func TestCreateRawSendsNamedMapQuery(t *testing.T) {
	tests := []struct {
		name      string
		body      string
		wantErr   string
		wantCalls int
	}{
		{name: "metric names are free-form", body: `{"query":{"open":{"severity":["CRITICAL"]}}}`, wantCalls: 1},
		{name: "unknown field of a metric sends nothing", body: `{"query":{"open":{"futureFilter":true}}}`, wantErr: `"futureFilter"`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				assert.Equal(t, "/admin/metrics/raw", r.URL.Path)
				body, err := io.ReadAll(r.Body)
				assert.NoError(t, err)
				assert.JSONEq(t, tt.body, string(body))
				_, err = io.WriteString(w, `{}`)
				assert.NoError(t, err)
			}))
			defer server.Close()

			client := &api.Client{BaseURL: server.URL, HTTPClient: server.Client()}
			root := &cobra.Command{Use: "api", SilenceErrors: true, SilenceUsage: true}
			root.SetOut(io.Discard)
			RegisterAdminCommands(root, func(context.Context) (*api.Client, error) { return client, nil })
			root.SetArgs([]string{"admin", "create-raw", "--data", tt.body})

			err := root.ExecuteContext(t.Context())
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
			} else {
				require.NoError(t, err)
			}
			require.Equal(t, tt.wantCalls, calls)
		})
	}
}

func TestEveryWriteCommandRefusesUnknownField(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
	}))
	defer server.Close()

	client := &api.Client{BaseURL: server.URL, HTTPClient: server.Client()}
	root := &cobra.Command{Use: "api", SilenceErrors: true, SilenceUsage: true}
	root.SetOut(io.Discard)
	root.SetErr(io.Discard)
	RegisterAPICommands(root, func(context.Context) (*api.Client, error) { return client, nil })

	checked := 0
	for _, service := range root.Commands() {
		for _, cmd := range service.Commands() {
			if cmd.Flags().Lookup("data") == nil {
				continue
			}
			checked++

			args := []string{service.Name(), cmd.Name()}
			for range strings.Count(cmd.Use, "<") {
				args = append(args, "1")
			}
			root.SetArgs(append(args, "--data", `{"notAnAPIField":true}`))
			require.ErrorContains(t, root.ExecuteContext(t.Context()), `"notAnAPIField"`, cmd.CommandPath())
		}
	}
	require.Positive(t, checked)
}

func TestWriteCommandKeepsEmptyListsAndMaps(t *testing.T) {
	const policy = `"author":"off","automation":"off","committer":"off","dependencies":"off","destination":"off","domains":"off","incomplete":"off","integrity":"off","kind":"off","owners":"off","packages":"off","protectedRefs":"off","secrets":"block","signatures":"off","version":1`
	tests := []struct {
		name     string
		register func(*cobra.Command, ClientFactory)
		args     []string
		body     string
	}{
		{
			name:     "nested list is empty",
			register: RegisterAdminCommands,
			args:     []string{"admin", "update-git-firewall-policy"},
			body:     `{"expectedRevision":3,"policy":{` + policy + `,"protectedRefPatterns":[]}}`,
		},
		{
			name:     "nested list is absent",
			register: RegisterAdminCommands,
			args:     []string{"admin", "update-git-firewall-policy"},
			body:     `{"expectedRevision":3,"policy":{` + policy + `}}`,
		},
		{
			name:     "nested list has values",
			register: RegisterAdminCommands,
			args:     []string{"admin", "update-git-firewall-policy"},
			body:     `{"expectedRevision":3,"policy":{` + policy + `,"protectedRefPatterns":["refs/heads/main"]}}`,
		},
		{
			name:     "top-level list is empty",
			register: RegisterContextCommands,
			args:     []string{"context", "create-memories"},
			body:     `{"content":"a","memoryType":"knowledge","tags":[]}`,
		},
		{
			name:     "top-level map is empty",
			register: RegisterContextCommands,
			args:     []string{"context", "patch-tags", "service", "x"},
			body:     `{"tags":{}}`,
		},
		{
			name:     "top-level map is absent",
			register: RegisterContextCommands,
			args:     []string{"context", "patch-tags", "service", "x"},
			body:     `{}`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				body, err := io.ReadAll(r.Body)
				assert.NoError(t, err)
				assert.JSONEq(t, tt.body, string(body))
				_, err = io.WriteString(w, `{}`)
				assert.NoError(t, err)
			}))
			defer server.Close()

			client := &api.Client{BaseURL: server.URL, HTTPClient: server.Client()}
			root := &cobra.Command{Use: "api", SilenceErrors: true, SilenceUsage: true}
			root.SetOut(io.Discard)
			tt.register(root, func(context.Context) (*api.Client, error) { return client, nil })
			root.SetArgs(append(tt.args, "--data", tt.body))

			require.NoError(t, root.ExecuteContext(t.Context()))
			require.Equal(t, 1, calls)
		})
	}
}
