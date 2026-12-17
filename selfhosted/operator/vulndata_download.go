package operator

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/nullify-platform/cli/selfhosted/release"
	"github.com/spf13/cobra"
)

// VulnDataDownload is the data of vulndata download.
type VulnDataDownload struct {
	ID                  string `json:"id"`
	BuiltAt             string `json:"builtAt"`
	Bundle              string `json:"bundle"`
	Signature           string `json:"signature"`
	Descriptor          string `json:"descriptor"`
	DescriptorSignature string `json:"descriptorSignature"`
	Key                 string `json:"key"`
}

func vulndataDownloadCommand(s *settings) *cobra.Command {
	var version, dir string
	cmd := &cobra.Command{
		Use:   "download",
		Short: "Download a signed vulnerability data bundle with its descriptor, and check their signatures",
		Long: "download gets a vulnerability data bundle with the licence credential (air-gapped licences): the newest\n" +
			"bundle, the bundle that release --version pins, or the bundle with id --version (vdb-<id>). It writes\n" +
			"<id>.tar, <id>.tar.sig, <id>.json and <id>.json.sig to --dir only after it checked the descriptor signature,\n" +
			"the SHA-256 of the bundle and the bundle signature with the release key. Run it on a connected machine,\n" +
			"carry the files to the air-gapped side, and import them with nullify selfhosted vulndata import. A\n" +
			"download that stops continues when you run the same command again.",
		Example: "  nullify selfhosted vulndata download --dir ./vuln-data\n" +
			"  nullify selfhosted vulndata download --version 1.42.0 --dir ./vuln-data",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			s.connectedDownload = true
			ch, _, err := s.channel(ctx)
			if err != nil {
				return err
			}
			result, err := s.downloadVulnData(ctx, ch.Client, strings.TrimPrefix(version, "v"), dir)
			if err != nil {
				return err
			}
			return emit(cmd, result, func(w io.Writer) error {
				_, _ = fmt.Fprintf(w, "vulnerability data %s (built %s) downloaded to %s and verified with release key %s\n", result.ID, result.BuiltAt, dir, result.Key)
				_, err := fmt.Fprintf(w, "next: copy the files to the air-gapped side, extract %s to the bundle bucket and prefix of the release, then run\n"+
					"  nullify selfhosted vulndata import %s --descriptor %s --apply\n", result.Bundle, result.Bundle, result.Descriptor)
				return err
			})
		},
	}
	cmd.Flags().StringVar(&version, "version", "", "release version whose pinned bundle to get, or a bundle id vdb-<id> (default: the newest bundle)")
	cmd.Flags().StringVar(&dir, "dir", ".", "directory of the downloaded files")
	return cmd
}

// downloadVulnData streams the small files of a vulnerability data bundle
// into a staging directory under dir, and checks the signed descriptor and the
// target names before it downloads the bundle. It verifies all files as
// vulndata import does, and only then moves them to dir with the names of the
// bundle id.
func (s *settings) downloadVulnData(ctx context.Context, client *release.Client, version, dir string) (VulnDataDownload, error) {
	downloads, err := client.Downloads(ctx, version, release.ArtifactVulnData)
	if err != nil {
		return VulnDataDownload{}, err
	}
	links := map[string]release.Download{}
	for _, suffix := range []string{".tar", ".tar.sig", ".json", ".json.sig"} {
		for _, d := range downloads {
			if strings.HasSuffix(d.Name, suffix) {
				links[suffix] = d
			}
		}
		if _, ok := links[suffix]; !ok {
			return VulnDataDownload{}, fmt.Errorf("%w: the distribution service sent no %s file of the vulnerability data", release.ErrNotPublished, suffix)
		}
	}

	if err := os.MkdirAll(dir, 0o700); err != nil {
		return VulnDataDownload{}, fmt.Errorf("create %s: %w", dir, err)
	}
	staging, err := os.MkdirTemp(dir, ".vuln-data-*")
	if err != nil {
		return VulnDataDownload{}, fmt.Errorf("create a staging directory in %s: %w", dir, err)
	}
	defer os.RemoveAll(staging)
	for _, suffix := range []string{".tar.sig", ".json", ".json.sig"} {
		link := links[suffix]
		if err := fetchFile(ctx, client, link, filepath.Join(staging, "bundle"+suffix)); err != nil {
			return VulnDataDownload{}, err
		}
	}

	src := vulnDataSources{
		bundle:              filepath.Join(staging, "bundle.tar"),
		signature:           filepath.Join(staging, "bundle.tar.sig"),
		descriptor:          filepath.Join(staging, "bundle.json"),
		descriptorSignature: filepath.Join(staging, "bundle.json.sig"),
	}
	keys, err := s.releaseKeys()
	if err != nil {
		return VulnDataDownload{}, err
	}
	described, _, err := vulnDataOfDescriptor(keys, s.now(), src.descriptor, src.descriptorSignature)
	if err != nil {
		return VulnDataDownload{}, err
	}
	if !vulnDataID.MatchString(described.ID) {
		return VulnDataDownload{}, fmt.Errorf("%w: vulnerability data id %q", ErrInvalidOption, described.ID)
	}
	result := VulnDataDownload{ID: described.ID, BuiltAt: described.BuiltAt}
	targets := map[*string]string{&result.Bundle: ".tar", &result.Signature: ".tar.sig", &result.Descriptor: ".json", &result.DescriptorSignature: ".json.sig"}
	for field, suffix := range targets {
		*field = filepath.Join(dir, described.ID+suffix)
		if _, err := os.Lstat(*field); err == nil {
			return VulnDataDownload{}, fmt.Errorf("%w: %s exists; it is the bundle %s: import it, or move it away and run the command again", ErrOutputExists, *field, described.ID)
		}
	}

	partial := filepath.Join(dir, ".vuln-data.tar.part")
	if err := fetchVulnDataBundle(ctx, client, version, links[".tar"].Name, partial, src.bundle, described); err != nil {
		return VulnDataDownload{}, err
	}
	verified, err := s.verifyVulnData(src)
	if err != nil {
		return VulnDataDownload{}, fmt.Errorf("%w. Nothing was written to %s: run the command again, and ask Nullify support if it fails again", err, dir)
	}
	result.Key = verified.Key
	for field, suffix := range targets {
		if err := os.Rename(filepath.Join(staging, "bundle"+suffix), *field); err != nil {
			return VulnDataDownload{}, fmt.Errorf("write %s: %w", *field, err)
		}
	}
	return result, nil
}

// fetchVulnDataBundle downloads the bundle name, which the verified descriptor describes, to path. It keeps
// the received data in partial, so a second run continues a download that stopped.
func fetchVulnDataBundle(ctx context.Context, client *release.Client, version, name, partial, path string, described VulnDataImport) error {
	sum, err := release.ParseSHA256File([]byte(described.SHA256))
	if err != nil {
		return fmt.Errorf("read the descriptor: %w", err)
	}

	link := func(ctx context.Context) (release.Download, error) {
		downloads, err := client.Downloads(ctx, version, release.ArtifactVulnData)
		if err != nil {
			return release.Download{}, err
		}
		for _, d := range downloads {
			if d.Name == name {
				return d, nil
			}
		}
		return release.Download{}, fmt.Errorf("%w: %s; a newer bundle can have replaced it", release.ErrNotPublished, name)
	}
	return client.FetchLargeFile(ctx, path, release.LargeFile{Version: described.ID, Partial: partial, SHA256: sum, Link: link})
}

// fetchFile streams one download link to a new file with mode 0600.
func fetchFile(ctx context.Context, client *release.Client, link release.Download, path string) error {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("create %s: %w", path, err)
	}
	_, fetchErr := client.FetchTo(ctx, link, file)
	return errors.Join(fetchErr, file.Close())
}
