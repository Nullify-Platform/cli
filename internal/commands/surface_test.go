package commands

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

func TestCheckSurface(t *testing.T) {
	base := SurfaceEntry{Command: "nullify api cspm list-scans", Route: "GET /cspm/scans", Args: "<id>", Flags: []string{"limit", "region"}}

	tests := []struct {
		name      string
		live      []SurfaceEntry
		decisions SurfaceDecisions
		want      error
	}{
		{name: "unchanged", live: []SurfaceEntry{base}},
		{
			name: "new flag and new command are allowed",
			live: []SurfaceEntry{
				{Command: base.Command, Route: base.Route, Args: base.Args, Flags: []string{"limit", "offset", "region"}},
				{Command: "nullify api cspm get-triage"},
			},
		},
		{name: "command gone", live: nil, want: ErrCommandDisappeared},
		{name: "command renamed", live: []SurfaceEntry{{Command: "nullify api cspm list-cspm-scans", Route: base.Route, Args: base.Args, Flags: base.Flags}}, want: ErrCommandDisappeared},
		{name: "command gone with a decision", live: nil, decisions: SurfaceDecisions{RemovedCommands: []RemovedCommand{{Command: base.Command}}}},
		{name: "flag gone", live: []SurfaceEntry{{Command: base.Command, Route: base.Route, Args: base.Args, Flags: []string{"limit"}}}, want: ErrFlagDisappeared},
		{
			name:      "flag gone with a decision",
			live:      []SurfaceEntry{{Command: base.Command, Route: base.Route, Args: base.Args, Flags: []string{"limit"}}},
			decisions: SurfaceDecisions{RemovedFlags: []RemovedFlag{{Command: base.Command, Flag: "region"}}},
		},
		{
			name:      "a decision for another command does not cover the flag",
			live:      []SurfaceEntry{{Command: base.Command, Route: base.Route, Args: base.Args, Flags: []string{"limit"}}},
			decisions: SurfaceDecisions{RemovedFlags: []RemovedFlag{{Command: "nullify api cspm get-scan", Flag: "region"}}},
			want:      ErrFlagDisappeared,
		},
		{name: "route changed", live: []SurfaceEntry{{Command: base.Command, Route: "GET /cspm/other", Args: base.Args, Flags: base.Flags}}, want: ErrRouteChanged},
		{
			name:      "route changed with a move",
			live:      []SurfaceEntry{{Command: base.Command, Route: "GET /context/scans", Args: base.Args, Flags: base.Flags}},
			decisions: SurfaceDecisions{Moved: []MovedCommand{{From: base.Command, To: "nullify api context list-scans"}}},
		},
		{name: "recorded change to optional argument", live: []SurfaceEntry{{Command: base.Command, Route: base.Route, Args: "[<id>]", Flags: base.Flags}}, decisions: SurfaceDecisions{Arguments: []ChangedArguments{{Command: base.Command, From: base.Args, To: "[<id>]"}}}},
		{name: "a later argument change needs a new decision", live: []SurfaceEntry{{Command: base.Command, Route: base.Route, Args: "[<item>]", Flags: base.Flags}}, decisions: SurfaceDecisions{Arguments: []ChangedArguments{{Command: base.Command, From: base.Args, To: "[<id>]"}}}, want: ErrArgsChanged},
		{name: "arguments changed", live: []SurfaceEntry{{Command: base.Command, Route: base.Route, Args: "<id> <other>", Flags: base.Flags}}, want: ErrArgsChanged},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := CheckSurface([]SurfaceEntry{base}, tt.live, tt.decisions)

			require.ErrorIs(t, err, tt.want)
		})
	}
}

func TestCheckSnapshotComplete(t *testing.T) {
	listed := SurfaceEntry{Command: "nullify findings"}

	tests := []struct {
		name string
		live []SurfaceEntry
		want error
	}{
		{name: "all listed", live: []SurfaceEntry{listed}},
		{name: "new command not listed", live: []SurfaceEntry{listed, {Command: "nullify new"}}, want: ErrNotInSnapshot},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.ErrorIs(t, CheckSnapshotComplete([]SurfaceEntry{listed}, tt.live), tt.want)
		})
	}
}

func TestSurfaceFormatRoundTrip(t *testing.T) {
	entries := []SurfaceEntry{
		{Command: "nullify", Flags: []string{"host"}},
		{Command: "nullify api old", Args: "<id>", Route: "GET /new/{id}", Deprecated: true, Flags: []string{"data", "limit"}},
	}

	parsed, err := ParseSurface(FormatSurface(entries))

	require.ErrorIs(t, err, nil)
	require.Equal(t, entries, parsed)
}

func TestApplySurfaceDecisions(t *testing.T) {
	var ran []string
	target := &cobra.Command{
		Use:         "list-search <id>",
		Annotations: map[string]string{routeAnnotation: "GET /context/asset-graph/search"},
		RunE: func(_ *cobra.Command, args []string) error {
			ran = args
			return nil
		},
	}
	target.Flags().String("limit", "", "")

	api := &cobra.Command{Use: "api"}
	api.AddCommand(&cobra.Command{Use: "context"})
	api.Commands()[0].AddCommand(target)
	root := &cobra.Command{Use: "nullify"}
	root.AddCommand(api)

	ApplySurfaceDecisions(root, SurfaceDecisions{
		Moved:        []MovedCommand{{From: "nullify api asset-graph list-search", To: "nullify api context list-search"}},
		RetiredFlags: []RetiredFlag{{Command: "nullify api asset-graph list-search", Flag: "account-id", Evidence: "no effect"}},
	})

	root.SetArgs([]string{"api", "asset-graph", "list-search", "n1", "--limit", "5", "--account-id", "a1"})
	require.ErrorIs(t, root.Execute(), nil)

	alias, _, err := root.Find([]string{"api", "asset-graph", "list-search"})
	require.ErrorIs(t, err, nil)
	require.Equal(t, []string{"n1"}, ran)
	require.NotEmpty(t, alias.Deprecated)
	require.Equal(t, "GET /context/asset-graph/search", Route(alias))
	require.Equal(t, SurfaceEntry{
		Command:    "nullify api asset-graph list-search",
		Args:       "<id>",
		Route:      "GET /context/asset-graph/search",
		Deprecated: true,
		Flags:      []string{"account-id", "limit"},
	}, surfaceEntry(alias))
}

func TestRequiredQueryValidationPrecedesPersistentPreRun(t *testing.T) {
	clientErr := errors.New("test API client initialization")
	for _, group := range []string{"context", "asset-graph"} {
		for _, tt := range []struct {
			name      string
			flags     []string
			wantErr   string
			wantCalls int
		}{
			{name: "missing", wantErr: `required flag(s) "q" not set`},
			{name: "empty", flags: []string{"--q="}, wantErr: "--q requires a non-empty value"},
			{name: "supplied", flags: []string{"--q=repository"}, wantErr: clientErr.Error(), wantCalls: 1},
		} {
			t.Run(group+"/"+tt.name, func(t *testing.T) {
				var requests atomic.Int32
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					requests.Add(1)
					w.WriteHeader(http.StatusNoContent)
				}))
				defer server.Close()

				root := &cobra.Command{
					Use:           "nullify",
					SilenceErrors: true,
					SilenceUsage:  true,
					PersistentPreRunE: func(cmd *cobra.Command, _ []string) error {
						req, err := http.NewRequestWithContext(cmd.Context(), http.MethodGet, server.URL, nil)
						if err != nil {
							return err
						}
						resp, err := server.Client().Do(req)
						if err != nil {
							return err
						}
						return resp.Body.Close()
					},
				}
				apiGroup := &cobra.Command{Use: "api"}
				root.AddCommand(apiGroup)
				calls := 0
				RegisterContextCommands(apiGroup, func(context.Context) (*api.Client, error) {
					calls++
					return nil, clientErr
				})
				ApplySurfaceDecisions(root, Decisions)

				root.SetArgs(append([]string{"api", group, "list-search"}, tt.flags...))
				require.EqualError(t, root.ExecuteContext(t.Context()), tt.wantErr)
				require.Equal(t, tt.wantCalls, calls)
				require.Equal(t, int32(tt.wantCalls), requests.Load())
			})
		}
	}
}

func TestCallableSurfaceListsAliasPaths(t *testing.T) {
	root := &cobra.Command{Use: "nullify"}
	group := &cobra.Command{Use: "selfhosted", Aliases: []string{"k8s"}}
	upgrade := &cobra.Command{Use: "upgrade", Aliases: []string{"update"}, Run: func(*cobra.Command, []string) {}}
	upgrade.Flags().Bool("apply", false, "")
	group.AddCommand(upgrade)
	root.AddCommand(group)

	var commands []string
	for _, e := range CallableSurface(root) {
		commands = append(commands, e.Command)
	}
	require.Equal(t, []string{"nullify", "nullify k8s", "nullify k8s update", "nullify k8s upgrade", "nullify selfhosted", "nullify selfhosted update", "nullify selfhosted upgrade"}, commands)

	group.PersistentFlags().String("namespace", "", "")
	base := []SurfaceEntry{{Command: "nullify k8s update", Flags: []string{"apply", "namespace"}}}
	require.NoError(t, CheckSurface(base, CallableSurface(root), SurfaceDecisions{}))
	require.ErrorIs(t, CheckSurface(base, Surface(root), SurfaceDecisions{}), ErrCommandDisappeared)
}
