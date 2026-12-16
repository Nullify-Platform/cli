package operator

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"

	"github.com/google/go-containerregistry/pkg/authn"
	ggcrname "github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/remote/transport"
	"gopkg.in/yaml.v3"
)

// ErrImagesMissing is returned when an image that the release pulls is not in
// its registry. Nothing in the cluster changed.
var ErrImagesMissing = errors.New("images of the release are missing from their registries")

// imageCheckFix is the fix of a missing release image.
const imageCheckFix = "nullify selfhosted images mirror --release <version> --to <registry> --apply"

const overrideImageFix = "push the images that advanced.images.overrides names to their registries, or correct the references"

// releaseImageRefs returns every image reference of the rendered manifests:
// each image of a container and each value of an environment variable whose
// name ends in _IMAGE (the task images that the release starts as Jobs),
// sorted and without duplicates.
func releaseImageRefs(manifests ...string) ([]string, error) {
	seen := map[string]bool{}
	for _, manifest := range manifests {
		decoder := yaml.NewDecoder(strings.NewReader(manifest))
		for {
			var object any
			err := decoder.Decode(&object)
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return nil, fmt.Errorf("decode the rendered manifest: %w", err)
			}
			collectImageRefs(object, seen)
		}
	}
	refs := make([]string, 0, len(seen))
	for ref := range seen {
		refs = append(refs, ref)
	}
	slices.Sort(refs)
	return refs, nil
}

func collectImageRefs(node any, seen map[string]bool) {
	switch value := node.(type) {
	case map[string]any:
		if image, ok := value["image"].(string); ok && strings.TrimSpace(image) != "" {
			seen[strings.TrimSpace(image)] = true
		}
		if envName, ok := value["name"].(string); ok && strings.HasSuffix(envName, "_IMAGE") {
			if image, ok := value["value"].(string); ok && strings.TrimSpace(image) != "" {
				seen[strings.TrimSpace(image)] = true
			}
		}
		for _, child := range value {
			collectImageRefs(child, seen)
		}
	case []any:
		for _, child := range value {
			collectImageRefs(child, seen)
		}
	}
}

// pullSecretNames returns the names of the imagePullSecrets of the rendered
// manifests, sorted and without duplicates.
func pullSecretNames(manifests ...string) []string {
	var names []string
	for _, manifest := range manifests {
		decoder := yaml.NewDecoder(strings.NewReader(manifest))
		for {
			var object any
			if err := decoder.Decode(&object); err != nil {
				break
			}
			collectPullSecrets(object, &names)
		}
	}
	slices.Sort(names)
	return slices.Compact(names)
}

func collectPullSecrets(node any, names *[]string) {
	switch value := node.(type) {
	case map[string]any:
		if secrets, ok := value["imagePullSecrets"].([]any); ok {
			for _, secret := range secrets {
				if entry, ok := secret.(map[string]any); ok {
					if secretName, ok := entry["name"].(string); ok && secretName != "" {
						*names = append(*names, secretName)
					}
				}
			}
		}
		for _, child := range value {
			collectPullSecrets(child, names)
		}
	case []any:
		for _, child := range value {
			collectPullSecrets(child, names)
		}
	}
}

// pullKeychain is the registry logins of the image pull Secrets of a release.
type pullKeychain map[string]authn.AuthConfig

// Resolve implements authn.Keychain. A registry with no login is anonymous.
func (k pullKeychain) Resolve(target authn.Resource) (authn.Authenticator, error) {
	if config, ok := k[target.RegistryStr()]; ok {
		return authn.FromConfig(config), nil
	}
	return authn.Anonymous, nil
}

// parseDockerConfig adds the logins of a .dockerconfigjson to k.
func (k pullKeychain) parseDockerConfig(raw []byte) error {
	var config struct {
		Auths map[string]authn.AuthConfig `json:"auths"`
	}
	if err := json.Unmarshal(raw, &config); err != nil {
		return err
	}
	for host, auth := range config.Auths {
		host = strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(host, "https://"), "http://"), "/")
		if host == "index.docker.io/v1" {
			host = ggcrname.DefaultRegistry
		}
		k[host] = auth
	}
	return nil
}

// releasePullKeychain reads the image pull Secrets that the manifests name
// from the release namespace. A Secret that does not exist or has no
// .dockerconfigjson adds no login.
func releasePullKeychain(ctx context.Context, k *kube, names []string) pullKeychain {
	keychain := pullKeychain{}
	for _, secret := range names {
		raw, err := secretValue(ctx, k, secret, ".dockerconfigjson")
		if err != nil {
			continue
		}
		_ = keychain.parseDockerConfig(raw)
	}
	return keychain
}

// imagePresence is the result of a registry check of the release images.
type imagePresence struct {
	// Missing are the images whose registry answered that the manifest or
	// the repository does not exist.
	Missing []string
	// Unchecked are the images that the CLI could not check from this
	// machine, with the reason.
	Unchecked []string
}

// checkImagePresence asks the registry of each image for its manifest (a
// HEAD request) with the logins of keychain.
func checkImagePresence(ctx context.Context, refs []string, keychain authn.Keychain, options ...remote.Option) imagePresence {
	var result imagePresence
	options = append([]remote.Option{remote.WithContext(ctx), remote.WithAuthFromKeychain(keychain)}, options...)
	for _, image := range refs {
		ref, err := ggcrname.ParseReference(image)
		if err != nil {
			result.Unchecked = append(result.Unchecked, fmt.Sprintf("%s: %v", image, err))
			continue
		}
		_, err = remote.Head(ref, options...)
		switch {
		case err == nil:
		case manifestNotFound(err):
			result.Missing = append(result.Missing, image)
		default:
			result.Unchecked = append(result.Unchecked, fmt.Sprintf("%s: %v", image, err))
		}
	}
	return result
}

// manifestNotFound reports whether err is a registry answer that the manifest
// or the repository does not exist.
func manifestNotFound(err error) bool {
	var registryErr *transport.Error
	if !errors.As(err, &registryErr) {
		return false
	}
	if registryErr.StatusCode == http.StatusNotFound {
		return true
	}
	for _, diagnostic := range registryErr.Errors {
		if diagnostic.Code == transport.ManifestUnknownErrorCode || diagnostic.Code == transport.NameUnknownErrorCode {
			return true
		}
	}
	return false
}

// checkReleaseImages checks that every image that the planned release pulls
// is in its registry, with the image pull Secrets of the release. It adds a
// row to r and returns ErrImagesMissing with the list of missing images. An
// image that this machine cannot check (no route to the registry, no login
// the CLI can read) is a warning: the nodes may still pull it.
func checkReleaseImages(ctx context.Context, k *kube, values *chartValues, r *report, options ...remote.Option) error {
	manifests := []string{values.manifest, values.hooks}
	refs, err := releaseImageRefs(manifests...)
	if err != nil {
		return err
	}
	if len(refs) == 0 {
		r.skip("release images", "the planned release names no image")
		return nil
	}
	keychain := releasePullKeychain(ctx, k, pullSecretNames(manifests...))
	presence := checkImagePresence(ctx, refs, keychain, options...)

	if len(presence.Unchecked) > 0 {
		r.warn("release images", fmt.Sprintf("%d of %d images not checked from this machine: %s", len(presence.Unchecked), len(refs), strings.Join(presence.Unchecked, "; ")))
	}
	if len(presence.Missing) > 0 {
		overrides := values.imageOverrides()
		var fixes []string
		var list bytes.Buffer
		for _, image := range presence.Missing {
			fix := imageCheckFix
			if overrides[image] {
				fix = overrideImageFix
			}
			if !slices.Contains(fixes, fix) {
				fixes = append(fixes, fix)
			}
			_, _ = fmt.Fprintf(&list, "\n  %s", image)
		}
		fix := strings.Join(fixes, "; ")
		r.add(checkResult{check: "release images", status: statusFail, detail: "missing: " + strings.Join(presence.Missing, ", "), fix: fix})
		return fmt.Errorf("%w; copy them before the upgrade (%s):%s", ErrImagesMissing, fix, list.String())
	}
	if len(presence.Unchecked) == 0 {
		r.pass("release images", fmt.Sprintf("%d images in their registries", len(refs)))
	}
	return nil
}
