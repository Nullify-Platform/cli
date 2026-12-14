package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/commands"
)

const testSpec = `openapi: 3.0.0
paths:
  /things:
    get: {}
    post:
      requestBody:
        content:
          application/json:
            schema:
              $ref: '#/components/schemas/Thing'
  /things/{id}:
    parameters:
      - name: id
        in: path
    delete: {}
    put:
      requestBody:
        content:
          application/json:
            schema:
              $ref: '#/components/schemas/Open'
  /things/export:
    post:
      requestBody:
        content:
          application/json:
            schema:
              type: object
              properties:
                format: {type: string}
components:
  schemas:
    Thing:
      $ref: '#/components/schemas/ThingBody'
    ThingBody:
      type: object
      properties:
        name: {type: string}
        tags: {type: array}
    Open:
      type: object
      properties:
        name: {type: string}
      additionalProperties: true
`

func writeTestSpec(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "spec.yaml")
	if err := os.WriteFile(path, []byte(testSpec), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestSpecCheck(t *testing.T) {
	spec, err := loadSpec(writeTestSpec(t))
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name         string
		req          capturedRequest
		wantProblems []string
	}{
		{"known route and fields", capturedRequest{"POST", "/things", []byte(`{"name":"a","tags":[]}`)}, nil},
		{"no body", capturedRequest{"POST", "/things", nil}, nil},
		{"body that is not an object", capturedRequest{"POST", "/things", []byte(`[1]`)}, nil},
		{"path parameter", capturedRequest{"DELETE", "/things/42", nil}, nil},
		{"open schema takes any field", capturedRequest{"PUT", "/things/42", []byte(`{"anything":1}`)}, nil},
		{"literal route wins over template", capturedRequest{"POST", "/things/export", []byte(`{"format":"csv"}`)}, nil},
		{"unknown path", capturedRequest{"POST", "/gone", nil}, []string{`POST /gone: path not in the spec`}},
		{"wrong method", capturedRequest{"PATCH", "/things", nil}, []string{`PATCH /things: method not in the spec for this path`}},
		{"unknown body fields", capturedRequest{"POST", "/things", []byte(`{"owner":"b","name":"a","color":1}`)}, []string{
			`POST /things: body field "color" not in the spec`,
			`POST /things: body field "owner" not in the spec`,
		}},
		{"unknown field on literal route", capturedRequest{"POST", "/things/export", []byte(`{"name":"a"}`)}, []string{
			`POST /things/export: body field "name" not in the spec`,
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := spec.check(tt.req)
			if strings.Join(got, "\n") != strings.Join(tt.wantProblems, "\n") {
				t.Errorf("check() = %q, want %q", got, tt.wantProblems)
			}
		})
	}
}

func TestLoadSpecRefusesASpecWithoutPaths(t *testing.T) {
	path := filepath.Join(t.TempDir(), "empty.yaml")
	if err := os.WriteFile(path, []byte("openapi: 3.0.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadSpec(path); err == nil {
		t.Fatal("loadSpec() error = nil, want an error for a spec with no paths")
	}
}

// fakeWriteCLI acts as the CLI for a write command: it sends the request its
// last argument names to NULLIFY_HOST, trusting NULLIFY_CA_BUNDLE.
func fakeWriteCLI() int {
	if os.Getenv("NULLIFY_TOKEN") != shapeToken {
		fmt.Fprintln(os.Stderr, "not the dummy token")
		return 5
	}

	args := os.Args[1:]
	type request struct{ method, path, body string }
	var req request
	switch {
	case slices.Contains(args, "create-ok"):
		req = request{"POST", "/things", `{"name":"a"}`}
	case slices.Contains(args, "create-owner"):
		req = request{"POST", "/things", `{"name":"a","owner":"b"}`}
	case slices.Contains(args, "delete-by-id"):
		req = request{"DELETE", "/things/" + args[len(args)-1], ""}
	case slices.Contains(args, "create-gone"):
		req = request{"POST", "/gone", ""}
	case slices.Contains(args, "create-flag"):
		fmt.Fprintln(os.Stderr, `Error: required flag(s) "repo" not set`)
		return 1
	default:
		fmt.Fprintln(os.Stderr, "Error: refused")
		return 1
	}

	pemBytes, err := os.ReadFile(os.Getenv("NULLIFY_CA_BUNDLE"))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 6
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pemBytes)
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}

	httpReq, err := http.NewRequest(req.method, os.Getenv("NULLIFY_HOST")+req.path, bytes.NewBufferString(req.body))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 7
	}
	httpReq.Header.Set("Authorization", "Bearer "+os.Getenv("NULLIFY_TOKEN"))
	resp, err := client.Do(httpReq)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 8
	}
	resp.Body.Close()
	return 0
}

func TestCheckCommandsChecksWritesAgainstTheCaptureServer(t *testing.T) {
	var realHostHits atomic.Int32
	realHost := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		realHostHits.Add(1)
	}))
	defer realHost.Close()
	t.Setenv("NULLIFY_HOST", realHost.URL)
	t.Setenv("NULLIFY_TOKEN", testToken)

	spec, err := loadSpec(writeTestSpec(t))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	capture, err := newCaptureServer(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer capture.Close()
	shape := &shapeChecker{spec: spec, capture: capture, run: shapeRunner(os.Args[0], dir, capture.caFile, "COMPAT_FAKE_CLI=shape")}

	surface := []commands.SurfaceEntry{
		{Command: "nullify api x list-things", Route: "GET /things"},
		{Command: "nullify api x create-ok", Route: "POST /things"},
		{Command: "nullify api x create-owner", Route: "POST /things"},
		{Command: "nullify api x delete-by-id", Route: "DELETE /things/{id}", Args: "<id>"},
		{Command: "nullify api x create-gone", Route: "POST /gone"},
		{Command: "nullify api x create-flag", Route: "POST /things"},
		{Command: "nullify api x create-refused", Route: "POST /things"},
		{Command: "nullify api x get-thing", Route: "GET /things/{id}", Args: "<id>"},
	}
	run := func(_ context.Context, args []string) (string, error) {
		if args[len(args)-1] != "list-things" {
			t.Errorf("live run of %v", args)
		}
		return "", nil
	}

	results := checkCommands(context.Background(), surface, run, shape, testToken, 10*time.Second, 3)

	want := []struct{ kind, status, errText string }{
		{kindCommand, statusPass, ""},
		{kindWriteShape, statusPass, ""},
		{kindWriteShape, statusFail, `POST /things: body field "owner" not in the spec`},
		{kindWriteShape, statusPass, ""},
		{kindWriteShape, statusFail, "POST /gone: path not in the spec"},
		{kindWriteShape, statusSkip, "needs a required flag"},
		{kindWriteShape, statusSkip, "sent no request: Error: refused"},
		{kindCommand, statusSkip, "needs a path parameter"},
	}
	if len(results) != len(want) {
		t.Fatalf("got %d results, want %d: %+v", len(results), len(want), results)
	}
	for i, w := range want {
		got := results[i]
		if got.Name != surface[i].Command || got.Kind != w.kind || got.Status != w.status || got.Error != w.errText {
			t.Errorf("result %d = %+v, want kind %q status %q error %q", i, got, w.kind, w.status, w.errText)
		}
	}
	if n := realHostHits.Load(); n != 0 {
		t.Errorf("the configured host got %d requests, want 0", n)
	}
}

func TestSpecCheckEmptyObjects(t *testing.T) {
	tests := []struct {
		name, schema string
		want         []string
	}{
		{"closed inline", "{type: object, properties: {}, additionalProperties: false}", []string{`POST /things: body field "commentText" not in the spec`, `POST /things: body field "verdict" not in the spec`}},
		{"closed reference", "{$ref: '#/components/schemas/Empty'}", []string{`POST /things: body field "commentText" not in the spec`, `POST /things: body field "verdict" not in the spec`}},
		{"open inline", "{type: object, properties: {}, additionalProperties: true}", nil},
		{"implicit open", "{type: object, properties: {}}", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "empty.yaml")
			text := "paths:\n  /things:\n    post:\n      requestBody:\n        content:\n          application/json:\n            schema: " + tt.schema + "\ncomponents:\n  schemas:\n    Empty: {type: object, properties: {}, additionalProperties: false}\n"
			require.NoError(t, os.WriteFile(path, []byte(text), 0o600))
			spec, err := loadSpec(path)
			require.NoError(t, err)
			require.Equal(t, tt.want, spec.check(capturedRequest{"POST", "/things", []byte(`{"commentText":"fixture","verdict":"helpful"}`)}))
		})
	}
}
