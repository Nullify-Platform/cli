package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const spec = `openapi: 3.0.3
paths:
  /manager/agent-sessions:
    get:
      responses:
        '200':
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/List'
  /manager/internal:
    get:
      responses:
        '200':
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Secret'
  /manager/broken:
    get:
      responses:
        '200':
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Absent'
components:
  schemas:
    List:
      properties:
        sessions:
          items:
            $ref: '#/components/schemas/Session'
    Session:
      properties:
        parent:
          $ref: '#/components/schemas/Session'
    Secret:
      type: object
`

const agentSessions = `openapi: 3.0.3
paths:
  /manager/agent-sessions:
    get:
      responses:
        '200':
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/List'
components:
  schemas:
    List:
      properties:
        sessions:
          items:
            $ref: '#/components/schemas/Session'
    Session:
      properties:
        parent:
          $ref: '#/components/schemas/Session'
`

func TestRun(t *testing.T) {
	tests := []struct {
		name    string
		prefix  string
		paths   []string
		in      string
		want    string
		wantErr error
	}{
		{name: "keeps the paths under the prefix and the schemas they use", prefix: "/manager/agent-sessions", in: spec, want: agentSessions},
		{name: "keeps only the exact path and the schemas it uses", paths: []string{"/manager/agent-sessions"}, in: spec, want: agentSessions},
		{name: "an exact path does not match a longer path", paths: []string{"/manager/agent"}, in: spec, wantErr: errNoPaths},
		{name: "every exact path must exist", paths: []string{"/manager/agent-sessions", "/missing"}, in: spec, wantErr: errNoPaths},
		{name: "a prefix with no path", prefix: "/manager/agent-hosts", in: spec, wantErr: errNoPaths},
		{name: "a schema that is not in the spec", prefix: "/manager/broken", in: spec, wantErr: errMissingSchema},
		{name: "an empty download", prefix: "/manager/agent-sessions", wantErr: errNotSpec},
		{name: "an error page", prefix: "/manager/agent-sessions", in: "\t{", wantErr: errNotSpec},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out bytes.Buffer
			err := subsetSpec(tt.prefix, "", tt.paths, strings.NewReader(tt.in), &out)
			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, out.String())
		})
	}
}

func TestResponseSubset(t *testing.T) {
	var output bytes.Buffer
	require.NoError(t, subsetSpec("", "List", nil, strings.NewReader(spec), &output))
	require.Contains(t, output.String(), "List:")
	require.NotContains(t, output.String(), "paths:")
	require.ErrorIs(t, subsetSpec("", "Missing", nil, strings.NewReader(spec), &output), errMissingSchema)
}
