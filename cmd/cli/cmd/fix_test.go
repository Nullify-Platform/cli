package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/nullify-platform/cli/internal/findings"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

func TestRunBatchFixDryRunAndConfirmGuards(t *testing.T) {
	t.Run("requires confirm or dry-run", func(t *testing.T) {
		cmd := &cobra.Command{Use: "fix"}
		cmd.SetContext(context.Background())
		err := runBatchFix(cmd, nil, []string{"f1", "f2"}, batchFixOptions{FindingType: "sast"})
		require.ErrorContains(t, err, "--confirm")
	})

	t.Run("dry-run previews explicit IDs without API calls", func(t *testing.T) {
		var buf bytes.Buffer
		cmd := &cobra.Command{Use: "fix"}
		cmd.SetOut(&buf)
		cmd.SetContext(context.Background())

		err := runBatchFix(cmd, nil, []string{"f1", "f2"}, batchFixOptions{
			FindingType: "sast",
			DryRun:      true,
		})
		require.NoError(t, err)

		var plan struct {
			DryRun bool           `json:"dry_run"`
			Total  int            `json:"total"`
			Items  []batchFixItem `json:"items"`
		}
		require.NoError(t, json.Unmarshal(buf.Bytes(), &plan))
		require.True(t, plan.DryRun)
		require.Equal(t, 2, plan.Total)
		require.Equal(t, "f1", plan.Items[0].FindingID)
		require.Equal(t, "f2", plan.Items[1].FindingID)
	})

	t.Run("confirm starts batch fixes with no-wait", func(t *testing.T) {
		var started []string
		c := testAPIClient(t, func(w http.ResponseWriter, r *http.Request) {
			started = append(started, r.Method+" "+r.URL.Path)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"IN_PROGRESS","runId":"run-1"}`))
		})

		var buf bytes.Buffer
		cmd := &cobra.Command{Use: "fix"}
		cmd.SetOut(&buf)
		cmd.SetContext(context.Background())

		err := runBatchFix(cmd, c, []string{"f1", "f2"}, batchFixOptions{
			FindingType: "sast",
			Confirm:     true,
			NoWait:      true,
			FixOpts:     findings.FixOptions{},
		})
		require.NoError(t, err)
		require.Len(t, started, 2)

		var summary struct {
			Batch     bool `json:"batch"`
			Total     int  `json:"total"`
			Succeeded int  `json:"succeeded"`
			Failed    int  `json:"failed"`
		}
		require.NoError(t, json.Unmarshal(buf.Bytes(), &summary))
		require.True(t, summary.Batch)
		require.Equal(t, 2, summary.Total)
		require.Equal(t, 2, summary.Succeeded)
		require.Equal(t, 0, summary.Failed)
	})
}
