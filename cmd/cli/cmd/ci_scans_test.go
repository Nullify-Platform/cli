package cmd

import (
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

const (
	finishedRow   = `{"owner":"acme","repository":"app","repositoryId":"42","lastScanAt":"2026-01-02T03:04:05Z"}`
	unfinishedRow = `{"owner":"acme","repository":"app","repositoryId":"42","lastScanIncomplete":false,"totalCount":0}`
	otherRow      = `{"owner":"acme","repository":"app-web","repositoryId":"7","lastScanAt":"2026-01-02T03:04:05Z"}`
)

// scansByType answers a request for the scan coverage with the row of its scanner, or with rest for the others.
func scansByType(rest string, rows map[string]string) func(*http.Request) (int, string) {
	return func(r *http.Request) (int, string) {
		row, ok := rows[r.URL.Query().Get("type")]
		if !ok {
			row = rest
		}
		return http.StatusOK, `{"repositories":[` + row + `]}`
	}
}

func TestCICommandsNeedAFinishedScan(t *testing.T) {
	const (
		codeAndSecrets = `{"owner":"acme","repository":"app","repositoryId":"42","timestamp":"2026-01-02T03:04:05Z","scanScope":{"code":{"inScope":true},"secrets":{"inScope":true}}}`
		secretsOnly    = `{"owner":"acme","repository":"app","repositoryId":"42","timestamp":"2026-01-02T03:04:05Z","scanScope":{"code":{"inScope":false},"secrets":{"inScope":true}}}`
	)
	fullPage := strings.Repeat(otherRow+",", 499) + otherRow
	secondPage := func(r *http.Request) (int, string) {
		rows := map[string]string{"0": fullPage, "500": finishedRow}
		return http.StatusOK, `{"repositories":[` + rows[r.URL.Query().Get("offset")] + `]}`
	}
	both := []*cobra.Command{ciGateCmd, ciReportCmd}
	gate := []*cobra.Command{ciGateCmd}
	report := []*cobra.Command{ciReportCmd}

	tests := []struct {
		name       string
		commands   []*cobra.Command
		flags      map[string]string
		repository string
		scans      func(*http.Request) (int, string)
		exit       int
		wantErr    error
		text       string
		out        string
		notOut     string
		warning    string
	}{
		{name: "the named scanner never finished", commands: gate, flags: map[string]string{"type": "sca_dependencies"}, repository: codeAndSecrets, scans: scansByType(finishedRow, map[string]string{"sca_dependencies": unfinishedRow}), exit: ExitUsageError, wantErr: errNoFinishedScan, text: "for sca_dependencies"},
		{name: "the named scanner finished and another did not", commands: gate, flags: map[string]string{"type": "sast"}, repository: codeAndSecrets, scans: scansByType(unfinishedRow, map[string]string{"sast": finishedRow}), out: "Gate passed", notOut: "not covered"},
		{name: "one scanner never finished", commands: both, repository: codeAndSecrets, scans: scansByType(finishedRow, map[string]string{"sca_containers": unfinishedRow}), out: "Not scanned, so not covered: sca_containers (no finished scan)", warning: "has not finished a scan of acme/app for sca_containers"},
		{name: "a sarif report", commands: report, flags: map[string]string{"format": "sarif"}, repository: codeAndSecrets, scans: scansByType(finishedRow, map[string]string{"sca_containers": unfinishedRow}), out: "2.1.0", notOut: "not covered", warning: "has not finished a scan of acme/app for sca_containers"},
		{name: "no scanner finished", commands: both, repository: codeAndSecrets, scans: scansByType(unfinishedRow, nil), exit: ExitUsageError, wantErr: errNoFinishedScan, text: "for sast, sca_dependencies, sca_containers, secrets"},
		{name: "the only scanner in scope never finished", commands: both, repository: secretsOnly, scans: scansByType(unfinishedRow, nil), exit: ExitUsageError, wantErr: errNoFinishedScan, text: "for secrets"},
		{name: "a scanner out of scope is not asked for", commands: both, repository: secretsOnly, scans: scansByType(unfinishedRow, map[string]string{"secrets": finishedRow}), out: "Not scanned, so not covered: sast, sca_dependencies, sca_containers", notOut: "no finished scan"},
		{name: "every scanner finished", commands: both, repository: codeAndSecrets, scans: scansByType(finishedRow, nil), notOut: "not covered"},
		{name: "the server has no row of the scanner", commands: both, repository: codeAndSecrets, scans: scansByType(finishedRow, map[string]string{"sca_containers": otherRow}), out: "No scan state for this token, so maybe not covered: sca_containers", notOut: "no finished scan", warning: "does not show this token whether a scan of acme/app for sca_containers finished"},
		{name: "the server has no row of the named scanner", commands: gate, flags: map[string]string{"type": "secrets"}, repository: codeAndSecrets, scans: scansByType("", nil), out: "No scan state for this token, so maybe not covered: secrets"},
		{name: "the row is on the second page", commands: both, repository: codeAndSecrets, scans: secondPage, notOut: "not covered"},
		{name: "every repository", commands: both, flags: map[string]string{"all-repositories": "true"}, repository: codeAndSecrets, scans: scansByType(unfinishedRow, nil), notOut: "not covered"},
		{name: "the server refuses the scan state", commands: both, repository: codeAndSecrets, scans: answer(http.StatusForbidden, `{}`), exit: ExitAuthError, wantErr: errScanStateRead, text: "finding:read"},
		{name: "the scan state cannot be read", commands: both, repository: codeAndSecrets, scans: answer(http.StatusBadRequest, `{}`), exit: ExitNetworkError, wantErr: errScanStateRead},
	}
	for _, tt := range tests {
		for _, cmd := range tt.commands {
			t.Run(cmd.Name()+"/"+tt.name, func(t *testing.T) {
				useCIEnv(t)
				t.Setenv("GITHUB_ACTIONS", "true")
				t.Setenv("GITHUB_REPOSITORY_ID", "42")
				serveAPI(t, repositoryList(tt.repository), cleanTenant(http.StatusOK, `{"teamScopeEnabled":false}`)).scans = tt.scans

				var out string
				var err error
				warnings := captureStderr(t, func() { out, err = runCI(t, cmd, tt.flags) })

				require.ErrorIs(t, err, tt.wantErr)
				require.Equal(t, tt.exit, ExitCodeForError(err))
				require.Equal(t, tt.exit != ExitSuccess, out == "", "a refused repository prints no result: %q", out)
				require.Contains(t, errorText(err), tt.text)
				require.Contains(t, out, tt.out)
				require.False(t, tt.notOut != "" && strings.Contains(out, tt.notOut), "unexpected %q in %q", tt.notOut, out)
				require.Contains(t, warnings, tt.warning)
			})
		}
	}
}

// TestScanStateQueries checks that each scanner is asked for by its own type and by the name of the repository.
func TestScanStateQueries(t *testing.T) {
	useCIEnv(t)
	asked := make(chan string, 8)
	serveScannerAPI(t, emptyFindings).scans = func(r *http.Request) (int, string) {
		q := r.URL.Query()
		asked <- strings.Join([]string{q.Get("type"), q.Get("search"), q.Get("limit"), q.Get("offset")}, " ")
		return http.StatusOK, `{"repositories":[` + finishedRow + `]}`
	}

	_, err := runCI(t, ciGateCmd, map[string]string{"repository-id": "42"})
	close(asked)

	require.NoError(t, err)
	var got []string
	for q := range asked {
		got = append(got, q)
	}
	size := strconv.Itoa(scanCoveragePageSize)
	require.ElementsMatch(t, []string{
		"sast app " + size + " 0", "sca_dependencies app " + size + " 0", "sca_containers app " + size + " 0", "secrets app " + size + " 0",
	}, got)
}
