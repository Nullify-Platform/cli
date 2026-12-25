package operator

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"
)

// serverDryRun makes the API server check a write without a change.
const serverDryRun = "--dry-run=server"

// githubKeysKept is the error of a new App whose keys are in a file on this
// machine and not in the cluster.
type githubKeysKept struct{ error }

func (e githubKeysKept) Unwrap() error { return e.error }

// newGitHubApp registers a private GitHub App and writes its keys to its
// Secret. GitHub gives the keys one time only, so it first proves that the
// cluster accepts the Secrets, and it keeps the keys in a private file when
// the write fails after all. replace overwrites the App of the Secret.
func newGitHubApp(ctx context.Context, cmd *cobra.Command, k *kube, client *http.Client, cfg resolvedGitHubCreate, handoff githubHandoff, replace bool) (*githubManifestConversion, error) {
	if err := proveGitHubSecrets(ctx, k, cfg); err != nil {
		return nil, fmt.Errorf("the cluster refuses the Secret for the keys of the GitHub App: %w. No App was made", err)
	}

	conv, err := registerGitHubApp(ctx, cmd, client, cfg, handoff)
	if err != nil {
		return nil, err
	}
	err = validateManifestConversion(conv, cfg.org)
	if err == nil {
		err = upsertSecret(ctx, k, cfg.secretName, githubAppSecretData(conv), true, replace)
	}
	if err != nil {
		return nil, keepGitHubAppKeys(k, conv, cfg.secretName, filepath.Dir(handoff.pageFile), err)
	}
	return conv, nil
}

// proveGitHubSecrets asks the API server to check the Secrets of a new App
// without a write. It makes the release namespace when that is missing.
func proveGitHubSecrets(ctx context.Context, k *kube, cfg resolvedGitHubCreate) error {
	err := proveSecretWrite(ctx, k, cfg.secretName, "private-key")
	if err != nil && strings.Contains(err.Error(), fmt.Sprintf("namespaces %q not found", k.namespace)) {
		if err := ensureNamespace(ctx, k); err != nil {
			return err
		}
		_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: made the namespace %s for the Secret of the GitHub App\n", k.namespace)
		err = proveSecretWrite(ctx, k, cfg.secretName, "private-key")
	}
	if err != nil || cfg.identityMode != "dex" {
		return err
	}
	return proveSecretWrite(ctx, k, cfg.dexSecretName, cfg.dexSecretKey())
}

// proveSecretWrite asks the API server to check a write of key to a Secret
// that exists or not, without the write.
func proveSecretWrite(ctx context.Context, k *kube, secretName, key string) error {
	_, _, found, err := readSecret(ctx, k, secretName)
	if err != nil {
		return err
	}
	data := map[string][]byte{key: []byte("check")}
	if !found {
		return createSecret(ctx, k, secretPlan{name: secretName, secretType: "Opaque"}, data, serverDryRun)
	}
	return mergePatchSecret(ctx, k, secretName, map[string]any{"data": encodeData(data)}, serverDryRun)
}

// keepGitHubAppKeys writes the keys of a new App that are not in the cluster
// because of cause to a new private file in dir, and tells how to use it. The
// file is the manifest of the Secret.
func keepGitHubAppKeys(k *kube, conv *githubManifestConversion, secretName, dir string, cause error) error {
	path, err := writeGitHubAppKeys(k, conv, secretName, dir)
	if err != nil {
		return errors.Join(cause, fmt.Errorf("GitHub App %s (id %d) exists, and its keys are lost: %w. Make a new private key, client secret and webhook secret in the settings of the App, or delete the App", conv.Slug, conv.ID, err))
	}
	return githubKeysKept{fmt.Errorf("%w. GitHub App %s (id %d) exists, and its keys are only in %s, which only you can read. "+
		"To use this App, run %s, then run the same command again, without --replace. Else delete the App in its settings. Delete the file after that",
		cause, conv.Slug, conv.ID, path, k.kubectlHint("apply --server-side --force-conflicts --filename "+shellWord(path)))}
}

func writeGitHubAppKeys(k *kube, conv *githubManifestConversion, secretName, dir string) (string, error) {
	manifest, err := secretDataManifest(k, secretPlan{name: secretName, secretType: "Opaque"}, githubAppSecretData(conv))
	if err != nil {
		return "", err
	}
	file, err := os.CreateTemp(dir, "nullify-github-app-keys-*.json")
	if err != nil {
		return "", fmt.Errorf("make a file for the keys: %w", err)
	}
	_, err = file.Write(manifest)
	if err := errors.Join(err, file.Close()); err != nil {
		return "", fmt.Errorf("write the keys to %s: %w", file.Name(), err)
	}
	return file.Name(), nil
}

// githubAppInstallURL is the page that installs the App slug of the GitHub
// server baseURL. htmlURL is the page of the App as GitHub gives it, or "". A
// GitHub Enterprise Server has the pages of Apps at another path than
// github.com.
func githubAppInstallURL(baseURL, slug, htmlURL string) string {
	base := strings.TrimSuffix(firstNonEmpty(baseURL, githubCom), "/")
	if strings.HasPrefix(htmlURL, base+"/") {
		return strings.TrimSuffix(htmlURL, "/") + "/installations/new"
	}
	apps := "/github-apps/"
	if strings.EqualFold(base, githubCom) {
		apps = "/apps/"
	}
	return base + apps + url.PathEscape(slug) + "/installations/new"
}
