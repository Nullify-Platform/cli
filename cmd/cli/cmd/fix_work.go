package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/output"
	"github.com/spf13/cobra"
)

const fixWorkPageSize = "100"

var errEmptyFixWorkID = errors.New("empty fix work ID")

var fixWorkServices = []string{"sast", "sca"}

// fixWork is one fix attempt that holds its finding. The write requests repeat the fields that name the state that was
// read, so the server refuses them after a change.
type fixWork struct {
	Service       string          `json:"service"`
	SubjectID     string          `json:"subjectId"`
	State         string          `json:"state"`
	Holds         []string        `json:"holds"`
	AttemptID     string          `json:"attemptId"`
	Generation    int64           `json:"generation"`
	Version       int64           `json:"version"`
	Digest        string          `json:"digest"`
	RuntimeID     *string         `json:"runtimeId"`
	InvocationID  *string         `json:"invocationId"`
	Fenced        bool            `json:"fenced"`
	Evidence      json.RawMessage `json:"evidence,omitempty"`
	AbandonmentID string          `json:"abandonmentId,omitempty"`
	AbandonedAt   string          `json:"abandonedAt,omitempty"`
	Outcome       string          `json:"outcome,omitempty"`
}

type fixWorkAction struct {
	ExpectedAttemptID    string  `json:"expectedAttemptId"`
	ExpectedGeneration   int64   `json:"expectedGeneration"`
	ExpectedVersion      int64   `json:"expectedVersion"`
	ExpectedDigest       string  `json:"expectedDigest"`
	ExpectedRuntimeID    *string `json:"expectedRuntimeId"`
	ExpectedInvocationID *string `json:"expectedInvocationId"`
	Reason               string  `json:"reason"`
	Confirm              bool    `json:"confirm"`
}

type fixWorkPage struct {
	Items     []fixWork `json:"items"`
	NextAfter string    `json:"nextAfter,omitempty"`
}

var fixWorkCmd = &cobra.Command{
	Use:   "fix-work",
	Short: "See and end the fixes that are stuck (administrators of a self-hosted installation)",
	Long: `See and end the fix attempts that stopped without a known result. Such an attempt
holds its finding, so that Nullify does not open a second pull request for it.
Most of them end by themselves when Nullify knows what happened.

These commands need an administrator of a self-hosted installation. On Nullify
Cloud, Nullify does this work.`,
}

var fixWorkListCmd = &cobra.Command{
	Use:     "list",
	Short:   "List the fixes that are stuck",
	Example: "  nullify fix-work list --service sast",
	Args:    cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		path, err := fixWorkPath(cmd)
		if err != nil {
			return err
		}
		return runRead(cmd, output.Table{Rows: "items", Columns: []output.Column{
			{Header: "id", Fields: []string{"subjectId"}},
			{Header: "state", Fields: []string{"state"}},
			{Header: "held by", Fields: []string{"holds"}, Width: 100},
		}}, func(ctx context.Context, c *api.Client) (fixWorkPage, error) {
			return listFixWork(ctx, c, path)
		})
	},
}

func listFixWork(ctx context.Context, c *api.Client, path string) (fixWorkPage, error) {
	all := fixWorkPage{Items: []fixWork{}}
	query := url.Values{"limit": {fixWorkPageSize}}
	for {
		var page fixWorkPage
		if err := c.DoJSON(ctx, http.MethodGet, path, query, nil, &page); err != nil {
			return all, err
		}
		all.Items = append(all.Items, page.Items...)
		if page.NextAfter == "" || page.NextAfter == query.Get("after") {
			return all, nil
		}
		query.Set("after", page.NextAfter)
	}
}

var fixWorkShowCmd = &cobra.Command{
	Use:     "show <id>",
	Short:   "Show a fix that is stuck and what holds it",
	Example: "  nullify fix-work show 01KFIX... --service sast",
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		path, err := fixWorkPath(cmd, args[0])
		if err != nil {
			return err
		}
		return runRead(cmd, output.Table{Record: []output.Column{
			{Header: "Fix", Fields: []string{"subjectId"}},
			{Header: "State", Fields: []string{"state"}},
			{Header: "Held by", Fields: []string{"holds"}, Width: 500},
		}}, func(ctx context.Context, c *api.Client) (fixWork, error) {
			return readFixWork(ctx, c, path)
		})
	},
}

var fixWorkRefreshCmd = &cobra.Command{
	Use:     "refresh <id>",
	Short:   "Look again at what happened to a fix that is stuck",
	Long:    "Look again at what happened to a fix that is stuck. This changes neither the fix nor its pull request.",
	Example: "  nullify fix-work refresh 01KFIX... --service sast",
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		path, err := fixWorkPath(cmd, args[0])
		if err != nil {
			return err
		}
		return runWrite(cmd, func(ctx context.Context, c *api.Client) (fixWork, error) {
			return actOnFixWork(ctx, c, path, "evidence", fixWorkAction{})
		}, func(out fixWork) string {
			if len(out.Holds) == 0 {
				return "Nothing holds fix " + output.Cell(args[0], 0) + " now."
			}
			return "Fix " + output.Cell(args[0], 0) + " is still held by: " + output.Cell(strings.Join(out.Holds, ", "), 500)
		})
	},
}

var fixWorkAbandonCmd = &cobra.Command{
	Use:   "abandon <id>",
	Short: "End a fix that is stuck, so that the finding can be fixed again",
	Long: "End a fix that is stuck, so that the finding can be fixed again. You cannot undo this. The server refuses it when " +
		"the state of the fix changed, or when it does not know enough about what happened. Then run 'nullify fix-work refresh'.",
	Example: `  nullify fix-work abandon 01KFIX... --service sast --reason "The worker is gone" --yes`,
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		path, err := fixWorkPath(cmd, args[0])
		if err != nil {
			return err
		}
		if err := confirmed(cmd, "end this fix"); err != nil {
			return err
		}
		reason, _ := cmd.Flags().GetString("reason")
		return runWrite(cmd, func(ctx context.Context, c *api.Client) (fixWork, error) {
			return actOnFixWork(ctx, c, path, "abandon", fixWorkAction{Reason: reason, Confirm: true})
		}, func(fixWork) string {
			return "Ended fix " + output.Cell(args[0], 0) + ". The finding can be fixed again."
		})
	},
}

func readFixWork(ctx context.Context, c *api.Client, path string) (fixWork, error) {
	var work fixWork
	err := c.DoJSON(ctx, http.MethodGet, path, nil, nil, &work)
	return work, err
}

func actOnFixWork(ctx context.Context, c *api.Client, path, name string, action fixWorkAction) (fixWork, error) {
	work, err := readFixWork(ctx, c, path)
	if err != nil {
		return work, err
	}

	action.ExpectedAttemptID = work.AttemptID
	action.ExpectedGeneration = work.Generation
	action.ExpectedVersion = work.Version
	action.ExpectedDigest = work.Digest
	action.ExpectedRuntimeID = work.RuntimeID
	action.ExpectedInvocationID = work.InvocationID

	var result fixWork
	err = c.DoJSON(ctx, http.MethodPost, path+"/"+name, nil, action, &result)
	return result, err
}

// fixWorkPath returns the API path of the fix work of --service, or of the one that ids names.
func fixWorkPath(cmd *cobra.Command, ids ...string) (string, error) {
	service, _ := cmd.Flags().GetString("service")
	if err := oneOf("service", service, fixWorkServices); err != nil {
		return "", err
	}
	path := "/" + service + "/pr-work"
	for _, id := range ids {
		if strings.TrimSpace(id) == "" {
			return "", usageError("%w", errEmptyFixWorkID)
		}
		path += "/" + url.PathEscape(id)
	}
	return path, nil
}

func init() {
	for _, cmd := range []*cobra.Command{fixWorkListCmd, fixWorkShowCmd, fixWorkRefreshCmd, fixWorkAbandonCmd} {
		cmd.Flags().String("service", "", "Kind of fix: sast for code, sca for dependencies")
		_ = cmd.MarkFlagRequired("service")
	}
	fixWorkAbandonCmd.Flags().String("reason", "", "Reason, for the audit log")
	_ = fixWorkAbandonCmd.MarkFlagRequired("reason")
	fixWorkAbandonCmd.Flags().Bool("yes", false, "Confirm that the fix ends")

	addDryRunFlag(fixWorkRefreshCmd, fixWorkAbandonCmd)
	fixWorkCmd.AddCommand(fixWorkListCmd, fixWorkShowCmd, fixWorkRefreshCmd, fixWorkAbandonCmd)
	rootCmd.AddCommand(fixWorkCmd)
}
