package operator

import (
	"fmt"
	"io"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/nullify-platform/cli/selfhosted/profile"
	"github.com/nullify-platform/cli/selfhosted/region"
)

// addProfileCommands adds use, add, list and remove to the install command.
func addProfileCommands(install *cobra.Command, s *settings) {
	for _, cmd := range []*cobra.Command{profileUseCommand(), profileAddCommand(s), profileListCommand(), profileRemoveCommand()} {
		cmd.Annotations = map[string]string{annotationProfile: profileSkip}
		install.AddCommand(cmd)
	}
}

func loadProfiles() (*profile.Store, *profile.File, error) {
	store, err := profile.Default()
	if err != nil {
		return nil, nil, err
	}
	f, err := store.Load()
	if err != nil {
		return nil, nil, err
	}
	return store, f, nil
}

func profileUseCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "use <name>",
		Short: "Make an install profile the current profile",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			store, f, err := loadProfiles()
			if err != nil {
				return err
			}
			if err := f.Use(args[0]); err != nil {
				return err
			}
			if err := store.Save(f); err != nil {
				return err
			}
			p, _ := f.Get(args[0])
			return emit(cmd, p, func(w io.Writer) error {
				_, err := fmt.Fprintf(w, "current install profile: %s\n", p.Name)
				return err
			})
		},
	}
}

func profileAddCommand(s *settings) *cobra.Command {
	var p profile.Install
	var replace, use bool
	cmd := &cobra.Command{
		Use:   "add <name>",
		Short: "Add an install profile: the cluster, API host, licence file and distribution service of one install",
		Long: "add saves the profile in ~/.nullify/selfhosted/installs.yaml. Every nullify selfhosted command uses the\n" +
			"profile of --install, else $" + profile.EnvInstall + ", else the current profile, for the flags that are not given.\n" +
			"With --license, the region and the connectivity come from the licence. An air-gapped profile makes no call to\n" +
			"Nullify and turns off the self-update of the CLI. add records the identity of the cluster of --kube-context\n" +
			"(the uid of namespace kube-system) when it can read it: later commands refuse to run when the context points\n" +
			"at another cluster.",
		Example: "  nullify selfhosted install add prod --kube-context prod --host https://nullify.example.com/api --license ./" + LicenseFileName,
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			p.Name = args[0]
			p.KubeContext = firstNonEmpty(p.KubeContext, s.kubeContext)
			p.Kubeconfig = fullPath(firstNonEmpty(p.Kubeconfig, s.kubeconfig))
			p.Namespace = firstNonEmpty(p.Namespace, s.namespace)
			p.Release = firstNonEmpty(p.Release, s.release)
			p.Host = firstNonEmpty(p.Host, s.g.host)
			p.DistURL = firstNonEmpty(p.DistURL, s.g.distURL)
			p.License = fullPath(firstNonEmpty(p.License, s.g.license))
			if p.License != "" {
				if err := profileFromLicense(&p); err != nil {
					return err
				}
			}
			if p.Host != "" {
				if _, err := apiBaseURL(p.Host); err != nil {
					return err
				}
			}
			if p.KubeContext != "" && p.ClusterID == "" && requireTools("kubectl") == nil {
				k := &kube{context: p.KubeContext, kubeconfig: p.Kubeconfig, stdout: io.Discard, stderr: io.Discard, opts: s.opts}
				p.ClusterID, _ = clusterID(cmd.Context(), k)
			}

			store, f, err := loadProfiles()
			if err != nil {
				return err
			}
			if err := f.Put(p, replace); err != nil {
				return err
			}
			if use {
				f.Current = p.Name
			}
			if err := store.Save(f); err != nil {
				return err
			}
			return emit(cmd, p, func(w io.Writer) error {
				_, err := fmt.Fprintf(w, "saved install profile %s in %s (current: %s)\n", p.Name, store.Path(), f.Current)
				return err
			})
		},
	}
	f := cmd.Flags()
	f.StringVar(&p.Region, "region", "", "licence region: au, eu or us (default the licence's)")
	f.StringVar(&p.Connectivity, "connectivity", "", "connected or airgapped (default the licence's)")
	f.BoolVar(&replace, "replace", false, "replace a profile of the same name")
	f.BoolVar(&use, "use", false, "also make it the current profile")
	return cmd
}

// profileFromLicense fills the region and the connectivity of the profile
// from its licence file, and refuses values that the licence contradicts.
func profileFromLicense(p *profile.Install) error {
	bundle, err := readLicenseBundle(p.License)
	if err != nil {
		return err
	}
	claims, err := bundle.claims()
	if err != nil {
		return err
	}
	lp := InstallProfileFromLicense(claims)
	if r := lp.Region; r != "" {
		if _, err := region.Parse(r); err != nil {
			return fmt.Errorf("%w: %w", ErrLicenseInvalid, err)
		}
		if p.Region != "" && p.Region != r {
			return fmt.Errorf("%w: --region %s, the licence region is %s", ErrLicenseConflict, p.Region, r)
		}
		p.Region = r
	}
	if c := string(lp.Connectivity); c != "" {
		if p.Connectivity != "" && p.Connectivity != c {
			return fmt.Errorf("%w: --connectivity %s, the licence connectivity is %s", ErrLicenseConflict, p.Connectivity, c)
		}
		p.Connectivity = c
	}
	return nil
}

// profileList is the data of install list.
type profileList struct {
	Current  string            `json:"current,omitempty"`
	Installs []profile.Install `json:"installs"`
}

func profileListCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List the install profiles",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, f, err := loadProfiles()
			if err != nil {
				return err
			}
			list := profileList{Current: f.Current, Installs: f.Installs}
			if list.Installs == nil {
				list.Installs = []profile.Install{}
			}
			return emit(cmd, list, func(w io.Writer) error {
				tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
				_, _ = fmt.Fprintln(tw, "CURRENT\tNAME\tCONTEXT\tNAMESPACE\tRELEASE\tHOST\tREGION\tCONNECTIVITY")
				for _, p := range list.Installs {
					current := ""
					if p.Name == list.Current {
						current = "*"
					}
					_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", current, p.Name, p.KubeContext, p.Namespace, p.Release, p.Host, p.Region, InstallProfileFrom(p, true, "", nil).EffectiveConnectivity())
				}
				return tw.Flush()
			})
		},
	}
}

func profileRemoveCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "remove <name>",
		Short: "Remove an install profile (the install is not changed)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			store, f, err := loadProfiles()
			if err != nil {
				return err
			}
			if err := f.Remove(args[0]); err != nil {
				return err
			}
			if err := store.Save(f); err != nil {
				return err
			}
			return emit(cmd, map[string]string{"removed": args[0]}, func(w io.Writer) error {
				_, err := fmt.Fprintf(w, "removed install profile %s\n", args[0])
				return err
			})
		},
	}
}
