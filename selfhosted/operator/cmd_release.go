package operator

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"text/tabwriter"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/spf13/cobra"

	offline "github.com/nullify-platform/cli/selfhosted/bundle"
	"github.com/nullify-platform/cli/selfhosted/release"
	"github.com/nullify-platform/cli/selfhosted/trust"
)

// ReleaseFiles is the data of release download and release verify: a
// verified release in the release cache.
type ReleaseFiles struct {
	Version string `json:"version"`
	Dir     string `json:"dir"`
	// Chart is the verified chart archive, when the cache has it.
	Chart string `json:"chart,omitempty"`
	// Bundle is the offline bundle that release download --bundle wrote.
	Bundle string `json:"bundle,omitempty"`
	// Infra is the directory of the Terraform modules that release download unpacked, or the verified archive
	// in the cache for release verify.
	Infra string `json:"infra,omitempty"`
	// InfraNote says why infra is not in the usual directory, or why there is none.
	InfraNote string `json:"infraNote,omitempty"`
	// KeyFingerprint is the release key that signed release.json.
	KeyFingerprint string `json:"keyFingerprint"`
	// VulnDataKeyFingerprint is the key that signs the vulnerability data, as release.json names it.
	VulnDataKeyFingerprint string `json:"vulnDataKeyFingerprint,omitempty"`
}

func releaseCommand(s *settings) *cobra.Command {
	cmd := &cobra.Command{Use: "release", Short: "Download and verify signed releases"}
	cmd.AddCommand(releaseDownloadCommand(s), releaseVerifyCommand(s), releaseSBOMCommand(s))
	return cmd
}

func releaseDownloadCommand(s *settings) *cobra.Command {
	var withBundle, noChart, noInfra bool
	var dir, architecture string
	cmd := &cobra.Command{
		Use:   "download <version>",
		Short: "Download release.json, its notes, chart and Terraform modules, and check their signatures and digests",
		Long: "download gets release.json of the version with the licence credential, checks it against the signed release\n" +
			"index and the release key, gets the release notes, catalog and migrations bundle it pins, and by default pulls the chart\n" +
			"by digest, into ~/.nullify/selfhosted/releases/<version>/. It unpacks the Terraform modules of the release\n" +
			"into <dir>/infra. It never changes an infra directory that has other content, for example your edits or the\n" +
			"modules of an earlier release: then the modules go to <dir>/infra-<version>, for you to compare.\n" +
			"For air-gapped licences, --bundle downloads the offline bundle for --arch into --dir and skips the separate chart pull.\n" +
			"Run nullify selfhosted bundle import on the air-gapped side. An interrupted download keeps <dir>/<name>.part. The same\n" +
			"command continues it.",
		Example: "  nullify selfhosted release download 1.4.0 --license nullify-license.json\n" +
			"  nullify selfhosted release download 1.4.0 --bundle --arch amd64 --dir bundles --license nullify-license.json\n" +
			"  cd infra/eks",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if withBundle {
				if err := release.CheckArchitecture(architecture); err != nil {
					return fmt.Errorf("%w: --arch: %w", ErrInvalidOption, err)
				}
			}
			version := strings.TrimPrefix(args[0], "v")
			ch, err := s.commandChannel(cmd.Context(), cmd, forDownload)
			if err != nil {
				return err
			}
			downloaded, err := ch.Download(cmd.Context(), version)
			if err != nil {
				return err
			}
			if err := s.checkOperable(downloaded.Manifest); err != nil {
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "nullify selfhosted: warning: %v\n", err)
			}
			result := releaseFiles(downloaded.Manifest, downloaded.Dir)
			if !noChart && !withBundle {
				if result.Chart, err = ch.FetchChart(cmd.Context(), downloaded.Manifest); err != nil {
					return err
				}
			}
			if !noInfra {
				archive, err := ch.FetchInfra(cmd.Context(), downloaded.Manifest)
				switch {
				case errors.Is(err, release.ErrNotPublished):
					result.InfraNote = "the distribution service does not serve the Terraform modules of this release; the release itself is complete"
				case err != nil:
					return err
				default:
					if result.Infra, result.InfraNote, err = unpackInfra(archive, version, dir); err != nil {
						return err
					}
				}
			}
			if withBundle {
				if result.Bundle, err = downloadBundle(cmd.Context(), ch, version, architecture, dir); err != nil {
					return err
				}
			}
			return emit(cmd, result, func(w io.Writer) error { return printReleaseFiles(w, "downloaded and verified", result) })
		},
	}
	cmd.Flags().BoolVar(&withBundle, "bundle", false, "download the offline bundle with its SHA-256 and signature and skip the separate chart pull")
	cmd.Flags().StringVar(&architecture, "arch", "", "with --bundle, the architecture of the cluster nodes: amd64 or arm64")
	cmd.Flags().StringVar(&dir, "dir", ".", "directory for infra, and for the offline bundle with --bundle")
	cmd.Flags().BoolVar(&noChart, "no-chart", false, "do not pull the chart")
	cmd.Flags().BoolVar(&noInfra, "no-infra", false, "do not download and unpack the Terraform modules")
	return cmd
}

// downloadBundle ends the download on Ctrl-C with the state of the partial file.
func downloadBundle(ctx context.Context, ch *release.Channel, version, architecture, dir string) (string, error) {
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	return ch.DownloadBundle(ctx, version, architecture, dir)
}

func releaseVerifyCommand(s *settings) *cobra.Command {
	var file, signature, chart string
	cmd := &cobra.Command{
		Use:   "verify [<version>]",
		Short: "Check the signature of a cached release, or of release.json files, and the chart and pinned files",
		Long: "verify <version> checks the cached release.json of the version against the release key, and the chart\n" +
			"archive, release notes, catalog, migrations bundle and Terraform modules in the cache against the digests it pins. --file,\n" +
			"--signature and --chart check files from elsewhere, for example a copy that a colleague downloaded. It makes\n" +
			"no network call.",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			keys, err := s.releaseKeys()
			if err != nil {
				return err
			}
			if file != "" {
				if len(args) > 0 {
					return fmt.Errorf("%w: give a version or --file, not both", ErrInvalidOption)
				}
				result, err := verifyReleaseFiles(s, keys, file, firstNonEmpty(signature, file+".sig"), chart)
				if err != nil {
					return err
				}
				return emit(cmd, result, func(w io.Writer) error { return printReleaseFiles(w, "verified", result) })
			}
			if len(args) == 0 {
				return fmt.Errorf("%w: give a version or --file", ErrInvalidOption)
			}
			if signature != "" || chart != "" {
				return fmt.Errorf("%w: --signature and --chart go with --file. Without it, verify checks the files of the cached release and not these", ErrInvalidOption)
			}
			m, cache, err := s.cachedRelease(strings.TrimPrefix(args[0], "v"))
			if err != nil {
				return err
			}
			dir, err := cache.Dir(m.Version)
			if err != nil {
				return err
			}
			result := releaseFiles(m, dir)
			if archive, err := cache.ReadFile(m.Version, release.ChartArchiveName(m.Version)); err == nil {
				if err := release.CheckChartArchive(m, archive); err != nil {
					return err
				}
				result.Chart = filepath.Join(dir, release.ChartArchiveName(m.Version))
			} else if !errors.Is(err, release.ErrNotCached) {
				return err
			}
			for _, pinned := range m.PinnedFiles() {
				data, err := cache.ReadFile(m.Version, pinned.File)
				if errors.Is(err, release.ErrNotCached) {
					continue
				}
				if err != nil {
					return err
				}
				if err := pinned.Check(data); err != nil {
					return err
				}
				if m.Infra != nil && pinned == *m.Infra {
					result.Infra = filepath.Join(dir, pinned.File)
				}
			}
			return emit(cmd, result, func(w io.Writer) error { return printReleaseFiles(w, "verified", result) })
		},
	}
	cmd.Flags().StringVar(&file, "file", "", "release.json to check instead of a cached release")
	cmd.Flags().StringVar(&signature, "signature", "", "with --file, its cosign signature (default <file>.sig)")
	cmd.Flags().StringVar(&chart, "chart", "", "with --file, the chart archive to check against chart.archiveSHA256")
	return cmd
}

func releaseFiles(m *release.Manifest, dir string) ReleaseFiles {
	return ReleaseFiles{Version: m.Version, Dir: dir, KeyFingerprint: m.Signing.KeyFingerprint, VulnDataKeyFingerprint: m.Signing.VulnDataKeyFingerprint}
}

// ReleaseSBOM is the data of release sbom: verified files that the command wrote.
type ReleaseSBOM struct {
	Version string   `json:"version"`
	Files   []string `json:"files"`
}

func releaseSBOMCommand(s *settings) *cobra.Command {
	var dir string
	cmd := &cobra.Command{
		Use:   "sbom <version>",
		Short: "Write the software bills of materials, the image scan report and the licence notices of a release",
		Long: "sbom writes the archive with the software bills of materials of the images, the vulnerability scan report of\n" +
			"the images and the licence notices of the third-party software to --dir. It checks each file against the\n" +
			"signed release.json. It reads the files of an imported offline bundle, else it downloads them with the licence\n" +
			"credential.",
		Example: "  nullify selfhosted release sbom 1.4.0 --dir release-1.4.0",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			m, cache, err := s.cachedRelease(strings.TrimPrefix(args[0], "v"))
			if err != nil {
				return err
			}
			if m.SBOM == nil || m.Vulnerabilities == nil {
				return fmt.Errorf("%w: release %s has no software bill of materials", release.ErrNotPublished, m.Version)
			}

			files, err := s.cachedPinned(cmd, m, cache, release.ArtifactSBOM, *m.SBOM, *m.Vulnerabilities)
			if err != nil {
				return err
			}
			if m.Notices != nil {
				notices, err := s.cachedPinned(cmd, m, cache, release.ArtifactNotices, *m.Notices)
				if err != nil {
					return err
				}
				maps.Copy(files, notices)
			}

			if err := os.MkdirAll(dir, 0o755); err != nil {
				return fmt.Errorf("create %s: %w", dir, err)
			}
			result := ReleaseSBOM{Version: m.Version}
			for _, name := range slices.Sorted(maps.Keys(files)) {
				path := filepath.Join(dir, name)
				if err := os.WriteFile(path, files[name], 0o644); err != nil { //nolint:gosec // the files are public
					return err
				}
				result.Files = append(result.Files, path)
			}
			return emit(cmd, result, func(w io.Writer) error {
				_, err := fmt.Fprintf(w, "release %s: wrote\n  %s\n", result.Version, strings.Join(result.Files, "\n  "))
				return err
			})
		},
	}
	cmd.Flags().StringVar(&dir, "dir", ".", "directory for the files")
	return cmd
}

// cachedPinned returns files, which m pins, from the release cache, or downloads artifact, which holds them.
func (s *settings) cachedPinned(cmd *cobra.Command, m *release.Manifest, cache *release.Cache, artifact release.Artifact, files ...release.File) (map[string][]byte, error) {
	content := make(map[string][]byte, len(files))
	for _, file := range files {
		data, err := cache.ReadFile(m.Version, file.File)
		if errors.Is(err, release.ErrNotCached) {
			ch, err := s.commandChannel(cmd.Context(), cmd, forDownload)
			if err != nil {
				return nil, fmt.Errorf("the release cache has no %s of %s, and the distribution service is not reachable: %w", file.File, m.Version, err)
			}
			return ch.FetchPinned(cmd.Context(), m, artifact, files...)
		}
		if err != nil {
			return nil, err
		}
		if err := file.Check(data); err != nil {
			return nil, err
		}
		content[file.File] = data
	}
	return content, nil
}

func verifyReleaseFiles(s *settings, keys trust.KeySet, file, signature, chart string) (ReleaseFiles, error) {
	raw, err := os.ReadFile(file)
	if err != nil {
		return ReleaseFiles{}, err
	}
	sig, err := os.ReadFile(signature)
	if err != nil {
		return ReleaseFiles{}, err
	}
	m, err := release.VerifyManifest(keys, s.now(), raw, sig)
	if err != nil {
		return ReleaseFiles{}, err
	}
	result := releaseFiles(m, filepath.Dir(file))
	if chart != "" {
		archive, err := os.ReadFile(chart)
		if err != nil {
			return ReleaseFiles{}, err
		}
		if err := release.CheckChartArchive(m, archive); err != nil {
			return ReleaseFiles{}, err
		}
		result.Chart = chart
	}
	return result, nil
}

func printReleaseFiles(w io.Writer, verb string, result ReleaseFiles) error {
	_, _ = fmt.Fprintf(w, "release %s %s (key %s)\n  cache: %s\n", result.Version, verb, result.KeyFingerprint, result.Dir)
	if result.VulnDataKeyFingerprint != "" {
		_, _ = fmt.Fprintf(w, "  vulnerability data key: %s\n", result.VulnDataKeyFingerprint)
	}
	if result.Chart != "" {
		_, _ = fmt.Fprintf(w, "  chart: %s\n", result.Chart)
	}
	if result.Bundle != "" {
		_, _ = fmt.Fprintf(w, "  offline bundle: %s\n", result.Bundle)
	}
	printInfra(w, result.Infra, result.InfraNote)
	return nil
}

// unpackInfra unpacks the Terraform module archive of version into dir. It returns the directory of the
// modules and a note for the operator. archive is nil for a release without the modules.
func unpackInfra(archive []byte, version, dir string) (string, string, error) {
	if archive == nil {
		return "", "release " + version + " has no Terraform modules; the release itself is complete", nil
	}
	unpacked, err := offline.UnpackInfra(archive, version, dir)
	if err != nil {
		return "", "", err
	}

	path, err := filepath.Abs(unpacked.Dir)
	if err != nil {
		return "", "", err
	}
	if unpacked.Kept != "" {
		return path, fmt.Sprintf("%s has other content and was not changed; compare it with: diff -ru %s %s", unpacked.Kept, unpacked.Kept, unpacked.Dir), nil
	}
	if unpacked.Unchanged {
		return path, "already has the modules of this release; nothing was changed", nil
	}
	return path, "", nil
}

func printInfra(w io.Writer, dir, note string) {
	if dir != "" {
		_, _ = fmt.Fprintf(w, "  terraform modules: %s\n", dir)
	}
	if note != "" {
		_, _ = fmt.Fprintf(w, "  terraform modules: %s\n", note)
	}
}

// ImportedBundle is the data of bundle import.
type ImportedBundle struct {
	Version string `json:"version"`
	Dir     string `json:"dir"`
	// IndexStored is false when the cache kept a newer release index.
	IndexStored bool   `json:"indexStored"`
	IndexNote   string `json:"indexNote,omitempty"`
	// Infra is the directory of the Terraform modules that the import unpacked.
	Infra string `json:"infra,omitempty"`
	// InfraNote says why infra is not in the usual directory, or why there is none.
	InfraNote string `json:"infraNote,omitempty"`
}

func bundleCommand(s *settings) *cobra.Command {
	cmd := &cobra.Command{Use: "bundle", Short: "Import offline bundles for air-gapped installs"}
	var sumFile, sigFile, dir string
	var noInfra bool
	importCmd := &cobra.Command{
		Use:   "import <nullify-<version>-offline-<arch>.tar>",
		Short: "Check the SHA-256 and the signature of an offline bundle and extract it into the release cache",
		Long: "import checks the bundle against <bundle>.sha256 and the release key signature <bundle>.sig before it reads\n" +
			"the bundle, extracts it into ~/.nullify/selfhosted/releases/<version>/ (no links, absolute paths or ..), and\n" +
			"checks release.json, the chart and every pinned file. It unpacks the Terraform modules of the release into\n" +
			"<dir>/infra, or into <dir>/infra-<version> when infra has other content, which it never changes. Then nullify selfhosted images mirror copies its\n" +
			"images, and install and upgrade use its chart.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			keys, err := s.releaseKeys()
			if err != nil {
				return err
			}
			cache, err := s.releaseCache()
			if err != nil {
				return err
			}
			ctx, stop := interruptible(cmd.Context())
			defer stop()
			imported, err := offline.Import(ctx, args[0], keys, cache, offline.Options{SHA256File: sumFile, SignatureFile: sigFile, Now: s.now})
			if err != nil {
				return err
			}
			result := ImportedBundle{Version: imported.Version, Dir: imported.Dir, IndexStored: imported.IndexNotStored == nil}
			if imported.IndexNotStored != nil {
				result.IndexNote = imported.IndexNotStored.Error()
			}
			if !noInfra {
				archive, err := cachedInfra(cache, imported.Manifest)
				if err != nil {
					return err
				}
				if result.Infra, result.InfraNote, err = unpackInfra(archive, imported.Version, dir); err != nil {
					return fmt.Errorf("release %s is imported into %s: %w", imported.Version, imported.Dir, err)
				}
			}
			return emit(cmd, result, func(w io.Writer) error {
				_, _ = fmt.Fprintf(w, "imported release %s into %s\n", result.Version, result.Dir)
				if result.IndexNote != "" {
					_, _ = fmt.Fprintf(w, "kept the cached release index: %s\n", result.IndexNote)
				}
				printInfra(w, result.Infra, result.InfraNote)
				_, err := fmt.Fprintf(w, "next: nullify selfhosted images mirror --release %s --to <registry> --apply\n", result.Version)
				return err
			})
		},
	}
	importCmd.Flags().StringVar(&sumFile, "sha256", "", "sha256sum file of the bundle (default <bundle>.sha256)")
	importCmd.Flags().StringVar(&sigFile, "signature", "", "cosign signature of the bundle (default <bundle>.sig)")
	importCmd.Flags().StringVar(&dir, "dir", ".", "directory for infra")
	importCmd.Flags().BoolVar(&noInfra, "no-infra", false, "do not unpack the Terraform modules")
	cmd.AddCommand(importCmd)
	return cmd
}

// cachedInfra returns the Terraform module archive of m that the bundle import verified and cached, or nil
// when the release or its bundle has none.
func cachedInfra(cache *release.Cache, m *release.Manifest) ([]byte, error) {
	if m.Infra == nil {
		return nil, nil
	}
	archive, err := cache.ReadFile(m.Version, m.Infra.File)
	if errors.Is(err, release.ErrNotCached) {
		return nil, nil
	}
	return archive, err
}

// ImageRow is one OCI artifact of a release, for images list and images
// mirror.
type ImageRow struct {
	Kind   string `json:"kind"`
	Name   string `json:"name"`
	Path   string `json:"path"`
	Digest string `json:"digest"`
	Tag    string `json:"tag"`
	// Signatures counts the signatures and attestations that a mirror copied.
	Signatures int `json:"signatures,omitempty"`
	// Unchecked is true when the registry did not show the copy to the mirror.
	Unchecked bool `json:"unchecked,omitempty"`
}

// ImageList is the data of images list and images mirror.
type ImageList struct {
	Version string `json:"version"`
	Target  string `json:"target,omitempty"`
	// Architecture is the architecture of the copied images, or empty when the
	// release has every architecture.
	Architecture string     `json:"architecture,omitempty"`
	Applied      bool       `json:"applied"`
	Images       []ImageRow `json:"images"`
}

func imagesCommand(s *settings) *cobra.Command {
	cmd := &cobra.Command{Use: "images", Short: "List and mirror the images of a release"}
	cmd.AddCommand(imagesListCommand(s), imagesMirrorCommand(s))
	return cmd
}

func imagesListCommand(s *settings) *cobra.Command {
	var version string
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List every image and the chart of a cached release, with digests",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			m, _, err := s.cachedRelease(strings.TrimPrefix(version, "v"))
			if err != nil {
				return err
			}
			list := ImageList{Version: m.Version, Images: imageRows(m.ImageList())}
			return emit(cmd, list, func(w io.Writer) error { return printImages(w, list) })
		},
	}
	cmd.Flags().StringVar(&version, "release", "", "release version (default the newest cached release)")
	return cmd
}

func imagesMirrorCommand(s *settings) *cobra.Command {
	var version, to string
	var apply, insecure bool
	cmd := &cobra.Command{
		Use:   "mirror",
		Short: "Copy every image and the chart of a release, with signatures, to your registry",
		Long: "mirror copies every image, image index and the chart of the release by digest, with their cosign signatures\n" +
			"and attestations, to --to (a registry host with an optional path prefix). It reads an imported offline bundle\n" +
			"when the cache has one, else the release registry with the licence credential. The target registry login\n" +
			"comes from your Docker config (docker login). Without --apply it lists what it would copy. With --values it\n" +
			"leaves out the images that advanced.images.overrides of those values replaces; push those images to your\n" +
			"registry yourself.",
		Example: "  nullify selfhosted images mirror --release 1.2.3 --to registry.example.com/nullify --apply\n" +
			"  nullify selfhosted images mirror --release 1.2.3 --to registry.example.com/nullify -f values.yaml --apply",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if version == "" || to == "" {
				return fmt.Errorf("%w: --release and --to are required", ErrInvalidOption)
			}
			m, cache, err := s.cachedRelease(strings.TrimPrefix(version, "v"))
			if err != nil {
				return err
			}
			overridden, err := overriddenImageKeys(s.values)
			if err != nil {
				return err
			}
			full := m
			m, skipped := m.WithoutOverridden(overridden)
			skipPaths := map[string]bool{}
			for _, ref := range full.ImageList() {
				skipPaths[ref.Path] = true
			}
			for _, ref := range m.ImageList() {
				delete(skipPaths, ref.Path)
			}
			for _, name := range skipped {
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "skip %s: advanced.images.overrides replaces it\n", name)
			}
			if strings.Contains(to, "://") {
				return fmt.Errorf("%w: --to %q must be a registry host and optional path without a URL scheme (for example registry.example.com/nullify)", ErrInvalidOption, to)
			}
			host, prefix, _ := strings.Cut(strings.TrimSuffix(to, "/"), "/")
			target := offline.Target{Prefix: prefix, Registry: release.Registry{Host: host, Insecure: insecure, Auth: keychainAuth(host)}}
			list := ImageList{Version: m.Version, Target: to, Images: imageRows(m.ImageList())}
			if !apply {
				if chart := m.CollectorChart; chart != nil {
					list.Images = append(list.Images, collectorChartRow(offline.Mirrored{Path: offline.CollectorChartPath, Tag: chart.Version}))
				}
				return emit(cmd, list, func(w io.Writer) error {
					if err := printImages(w, list); err != nil {
						return err
					}
					_, err := fmt.Fprintf(w, "Preview: add --apply to copy %d artifacts to %s.\n", len(list.Images), to)
					return err
				})
			}

			dir, err := cache.Dir(m.Version)
			if err != nil {
				return err
			}
			if list.Architecture, err = offline.Architecture(dir); err != nil {
				return err
			}
			var mirrored []offline.Mirrored
			if info, statErr := os.Stat(filepath.Join(dir, "images")); statErr == nil && info.IsDir() {
				mirrored, err = offline.MirrorBundle(cmd.Context(), dir, full, skipPaths, target)
			} else {
				ch, chErr := s.commandChannel(cmd.Context(), cmd, forOperation)
				if chErr != nil {
					return fmt.Errorf("the cache has no offline bundle images for %s and the release registry is not reachable: %w", m.Version, chErr)
				}
				from, loginErr := ch.SourceRegistry(cmd.Context(), m)
				if loginErr != nil {
					return loginErr
				}
				mirrored, err = offline.MirrorRelease(cmd.Context(), m, from, target)
			}
			list.Applied = err == nil
			list.Images = mirroredRows(list.Images, mirrored)
			if err != nil {
				return err
			}
			var unread []string
			for _, m := range mirrored {
				if m.Unread {
					unread = append(unread, m.Path+"@"+m.Digest)
				}
			}
			if len(unread) > 0 {
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "WARNING: %s refused to show these images after the copy (403), so nothing checked that it has them: %s. Check them with a login that can read\n", host, strings.Join(unread, ", "))
			}
			if m.CollectorChart != nil {
				copied, err := s.mirrorCollectorChart(cmd, m, cache, target)
				switch {
				case errors.Is(err, release.ErrNotPublished):
					_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "WARNING: the chart of the Kubernetes collector was not copied: %v. Copy it from its public repository to %s/%s if a cluster can reach only your registry\n",
						err, strings.TrimSuffix(to, "/"), offline.CollectorChartPath)
				case err != nil:
					return err
				default:
					list.Images = append(list.Images, collectorChartRow(copied))
				}
			}
			return emit(cmd, list, func(w io.Writer) error {
				if err := printImages(w, list); err != nil || list.Architecture == "" {
					return err
				}
				_, err := fmt.Fprintf(w, "The registry holds only the %s images: setup and upgrade set %s=%s\n", list.Architecture, imagePlatformValue, list.Architecture)
				return err
			})
		},
	}
	f := cmd.Flags()
	f.StringVar(&version, "release", "", "release version to mirror (it must be in the release cache: release download or bundle import)")
	f.StringVar(&to, "to", "", "target registry host and optional path prefix, for example registry.example.com/nullify")
	f.BoolVar(&apply, "apply", false, "copy the artifacts (default: list them)")
	f.BoolVar(&insecure, "insecure", false, "use plain HTTP to the target registry (only on a trusted local network)")
	return cmd
}

// mirrorCollectorChart copies the chart of the Kubernetes collector that m pins to target.
func (s *settings) mirrorCollectorChart(cmd *cobra.Command, m *release.Manifest, cache *release.Cache, target offline.Target) (offline.Mirrored, error) {
	file := m.CollectorChart.File
	content, err := s.cachedPinned(cmd, m, cache, release.ArtifactRelease, file)
	if err != nil {
		return offline.Mirrored{}, err
	}
	return offline.MirrorCollectorChart(cmd.Context(), *m.CollectorChart, content[file.File], target)
}

func collectorChartRow(m offline.Mirrored) ImageRow {
	return ImageRow{Kind: string(release.KindChart), Name: "nullify-k8s-collector", Path: m.Path, Digest: m.Digest, Tag: m.Tag}
}

// keychainAuth returns the login of the Docker config for host.
func keychainAuth(host string) authn.Authenticator {
	return keychainResource(host)
}

type keychainResource string

func (r keychainResource) String() string      { return string(r) }
func (r keychainResource) RegistryStr() string { return string(r) }

func (r keychainResource) Authorization() (*authn.AuthConfig, error) {
	auth, err := authn.DefaultKeychain.Resolve(r)
	if err != nil {
		return nil, err
	}
	return auth.Authorization()
}

func imageRows(refs []release.ImageRef) []ImageRow {
	rows := make([]ImageRow, 0, len(refs))
	for _, ref := range refs {
		rows = append(rows, ImageRow{Kind: string(ref.Kind), Name: ref.Name, Path: ref.Path, Digest: ref.Digest, Tag: ref.Tag})
	}
	return rows
}

func mirroredRows(rows []ImageRow, mirrored []offline.Mirrored) []ImageRow {
	copies := map[string]offline.Mirrored{}
	for _, m := range mirrored {
		copies[m.Path+":"+m.ReleaseTag+"@"+m.Pinned] = m
	}
	for i := range rows {
		if m, ok := copies[rows[i].Path+":"+rows[i].Tag+"@"+rows[i].Digest]; ok {
			rows[i].Digest, rows[i].Tag, rows[i].Signatures, rows[i].Unchecked = m.Digest, m.Tag, m.Signatures, m.Unread
		}
	}
	return rows
}

func printImages(w io.Writer, list ImageList) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "KIND\tPATH\tTAG\tDIGEST")
	for _, row := range list.Images {
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", row.Kind, row.Path, row.Tag, row.Digest)
	}
	return tw.Flush()
}

// overriddenImageKeys returns the advanced.images.overrides keys of the values files that set an image.
func overriddenImageKeys(files []string) (map[string]bool, error) {
	keys := map[string]bool{}
	if len(files) == 0 {
		return keys, nil
	}
	raw, err := readValuesFiles(files)
	if err != nil {
		return nil, err
	}
	values, err := decodeValues(raw)
	if err != nil {
		return nil, err
	}
	for key, value := range values.Advanced.Images.Overrides {
		if ref, ok := value.(string); ok && strings.TrimSpace(ref) != "" {
			keys[key] = true
		}
	}
	return keys, nil
}
