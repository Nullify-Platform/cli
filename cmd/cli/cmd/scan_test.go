package cmd

import (
	"context"
	"fmt"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestListScanRunsRequest(t *testing.T) {
	tests := []struct {
		scanType     string
		wantPath     string
		wantScanType string
	}{
		{scanType: "sca", wantPath: "/sca/scan-runs", wantScanType: "sca_dependencies"},
		{scanType: "sca_dependencies", wantPath: "/sca/scan-runs", wantScanType: "sca_dependencies"},
		{scanType: "sca_containers", wantPath: "/sca/scan-runs", wantScanType: "sca_containers"},
		{scanType: "sast", wantPath: "/sast/scan-runs"},
		{scanType: "secrets", wantPath: "/secrets/scan-runs"},
	}

	for _, tt := range tests {
		t.Run(tt.scanType, func(t *testing.T) {
			var gotPath, gotScanType, gotRepo, gotLimit string
			c := testAPIClient(t, func(w http.ResponseWriter, r *http.Request) {
				gotPath = r.URL.Path
				q := r.URL.Query()
				gotScanType, gotRepo, gotLimit = q.Get("scanType"), q.Get("repositoryId"), q.Get("limit")
				_, _ = fmt.Fprint(w, `{"scanRuns":[]}`)
			})

			_, err := listScanRuns(context.Background(), c, tt.scanType, "repo-123", 10)
			require.NoError(t, err)
			require.Equal(t, tt.wantPath, gotPath)
			require.Equal(t, tt.wantScanType, gotScanType)
			require.Equal(t, "repo-123", gotRepo)
			require.Equal(t, "10", gotLimit)
		})
	}
}

func TestListScanRunsRejectsAnUnknownType(t *testing.T) {
	c := testAPIClient(t, func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected request %s", r.URL.Path)
	})

	_, err := listScanRuns(context.Background(), c, "dast", "repo-123", 0)
	require.ErrorContains(t, err, `invalid --type "dast"`)
	require.ErrorContains(t, err, "sca_containers")
}

func TestScanStatusChecksTheScanID(t *testing.T) {
	tests := []struct {
		name         string
		scanID       string
		wantErr      error
		wantExit     int
		wantRequests []string
		wantNote     string
	}{
		{name: "a word is not a scan ID", scanID: "nope", wantErr: errInvalidScanID, wantExit: ExitUsageError},
		{name: "a short ID is not a scan ID", scanID: "01J9Z8", wantErr: errInvalidScanID, wantExit: ExitUsageError},
		{
			name:         "a scan ID with no provider report says so",
			scanID:       "01J9Z8X7W6V5T4S3R2Q1P0N9M8",
			wantExit:     ExitSuccess,
			wantRequests: []string{"/context/cloud-scan/01J9Z8X7W6V5T4S3R2Q1P0N9M8/status"},
			wantNote:     "No cloud provider has reported on scan 01J9Z8X7W6V5T4S3R2Q1P0N9M8 yet. A scan ID that does not exist gives the same answer.\n",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			useCIEnv(t)
			api := serveScannerAPI(t, func(*http.Request) (int, string) {
				return http.StatusOK, `{"overallStatus":"in_progress","scanId":"x"}`
			})
			scanStatusCmd.SetContext(context.Background())

			var err error
			stderr := captureStderr(t, func() {
				captureStdout(t, func() { err = scanStatusCmd.RunE(scanStatusCmd, []string{tt.scanID}) })
			})

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantExit, ExitCodeForError(err))
			require.Equal(t, tt.wantRequests, nilIfEmpty(api.requests()))
			require.Contains(t, stderr, tt.wantNote)
		})
	}
}

func TestCloudScanRejectsScannerName(t *testing.T) {
	err := scanStartCmd.Args(scanStartCmd, []string{"sast"})
	require.Equal(t, ExitUsageError, ExitCodeForError(err))
	require.Contains(t, err.Error(), "cloud scan")
	require.NoError(t, scanStartCmd.Args(scanStartCmd, nil))
}
