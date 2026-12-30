package cmd

import (
	"errors"
	"fmt"
	"strings"
	"text/tabwriter"

	"github.com/nullify-platform/cli/internal/agentlink"
	"github.com/nullify-platform/cli/internal/providerhome"
	"github.com/spf13/cobra"
)

func newDaemonSubscriptionsCmd() *cobra.Command {
	root := &cobra.Command{Use: "subscriptions", Short: "Choose a subscription for new linked sessions"}
	var asJSON bool
	root.PersistentFlags().BoolVar(&asJSON, "json", false, "output the selection as JSON")
	for _, action := range []struct {
		use, short string
		count      int
	}{
		{"list <instance> <backend>", "Show configured names, selection and available usage information", 2},
		{"pin <instance> <backend> <name>", "Select a configured subscription for future sessions", 3},
		{"auto <instance> <backend>", "Restore automatic selection", 2},
	} {
		root.AddCommand(&cobra.Command{
			Use: action.use, Short: action.short, Args: cobra.ExactArgs(action.count),
			Long: action.short + ". Use the exact enrolled instance key and backend claude-code or codex. Sign in with nullify daemon login <backend> <name>.",
			RunE: func(cmd *cobra.Command, args []string) error {
				store, err := agentlink.DefaultStore()
				if err != nil {
					return err
				}
				key, backend := args[0], args[1]
				if cmd.Name() != "list" {
					name := ""
					if cmd.Name() == "pin" {
						name = args[2]
						if name == "" {
							return errors.New("pin requires a profile name")
						}
					}
					if err := store.SetSubscriptionPin(key, backend, name); err != nil {
						return err
					}
				}
				cfg, err := store.LoadConfig()
				if err != nil {
					return err
				}
				selection, err := store.SubscriptionSelection(cfg, key, backend)
				if err != nil {
					return err
				}
				var capacity []providerhome.Capacity
				if cmd.Name() == "list" && len(selection.Profiles) > 0 {
					ctx := providerhome.WithUsageCLI(cmd.Context(), cfg.SubscriptionUsageCLI)
					capacity = providerhome.LoadCapacity(ctx, backend, selection.Profiles)
					for i := range capacity {
						capacity[i].Selected = capacity[i].Profile == selection.Selected
					}
				}
				if format := resolvedOutputFormat(cmd, asJSON); format != "table" {
					return printStructuredData(cmd, format, struct {
						agentlink.SubscriptionSelection
						Capacity []providerhome.Capacity `json:"capacity,omitempty"`
					}{selection, capacity})
				}
				out := cmd.OutOrStdout()
				if selection.Selected != "" {
					fmt.Fprintln(out, "Pinned:", selection.Selected)
				} else {
					fmt.Fprintln(out, "Selection: automatic")
				}
				if selection.Stale {
					fmt.Fprintln(out, "The pin is no longer in this pool. Select another profile or use auto before launching.")
				}
				if len(selection.Profiles) == 0 {
					fmt.Fprintln(out, "No pool configured for this instance and backend.")
					return nil
				}
				fmt.Fprintln(out, "Profiles:", strings.Join(selection.Profiles, ", "))
				if cmd.Name() != "list" {
					return nil
				}
				w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
				if len(capacity) > 0 {
					fmt.Fprintln(w, "PROFILE\tSTATE\tREMAINING")
				}
				for _, item := range capacity {
					remaining := "unknown"
					if item.RemainingPercent != nil {
						remaining = fmt.Sprintf("%d%%", *item.RemainingPercent)
					}
					fmt.Fprintf(w, "%s\t%s\t%s\n", item.Profile, item.State, remaining)
				}
				if err := w.Flush(); err != nil {
					return err
				}
				fmt.Fprintf(out, "Check sign-in with nullify daemon login %s <name> --status\n", backend)
				return nil
			},
		})
	}
	return root
}
