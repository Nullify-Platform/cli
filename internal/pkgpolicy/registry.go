package pkgpolicy

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// maxRegistryBytes bounds a registry answer. The npm install metadata of a large package is several megabytes.
const maxRegistryBytes = 64 << 20

// distTag matches an npm dist-tag name, such as latest, next or beta.
var distTag = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9._-]*$`)

// resolve returns the version that the package manager would install for p, from the public registry.
func (c *Checker) resolve(ctx context.Context, p Package) (version, from string, err error) {
	switch p.Ecosystem {
	case EcosystemNPM:
		return c.resolveNPM(ctx, p)
	case EcosystemPyPI:
		return c.resolvePyPI(ctx, p)
	case EcosystemConda:
		return c.resolveConda(ctx, p)
	}
	return "", "", fmt.Errorf("%w: no public registry is known for %s; give the exact version", ErrRegistry, p.Ecosystem)
}

func (c *Checker) resolveNPM(ctx context.Context, p Package) (string, string, error) {
	var doc struct {
		DistTags map[string]string          `json:"dist-tags"`
		Versions map[string]json.RawMessage `json:"versions"`
	}
	target := c.npmURL + "/" + strings.Replace(url.PathEscape(p.Name), "%40", "@", 1)
	if err := c.getRegistry(ctx, target, "application/vnd.npm.install-v1+json", &doc); err != nil {
		return "", "", err
	}

	spec := strings.TrimSpace(p.Spec)
	if spec == "" || (distTag.MatchString(spec) && spec != "x" && spec != "X") {
		tag := spec
		if tag == "" {
			tag = "latest"
		}
		v := doc.DistTags[tag]
		if v == "" {
			return "", "", fmt.Errorf("%w: npm has no %q tag for %s", ErrNoMatchingVersion, tag, p.Name)
		}
		return v, "the " + tag + " version on npm", nil
	}
	r, ok := parseNPMRange(spec)
	if !ok {
		return "", "", fmt.Errorf("%w: %q is not a version range this check reads", ErrRegistry, spec)
	}
	versions := make([]string, 0, len(doc.Versions))
	for v := range doc.Versions {
		versions = append(versions, v)
	}
	v, ok := r.pick(versions, doc.DistTags["latest"])
	if !ok {
		return "", "", fmt.Errorf("%w %q for %s on npm", ErrNoMatchingVersion, spec, p.Name)
	}
	return v, "the version npm picks for " + spec, nil
}

func (c *Checker) resolvePyPI(ctx context.Context, p Package) (string, string, error) {
	var doc struct {
		Info struct {
			Version string `json:"version"`
		} `json:"info"`
		Releases map[string][]struct {
			Yanked bool `json:"yanked"`
		} `json:"releases"`
	}
	if err := c.getRegistry(ctx, c.pypiURL+"/pypi/"+url.PathEscape(p.Name)+"/json", "application/json", &doc); err != nil {
		return "", "", err
	}
	if strings.TrimSpace(p.Spec) == "" {
		if doc.Info.Version == "" {
			return "", "", fmt.Errorf("%w: PyPI gave no version for %s", ErrRegistry, p.Name)
		}
		return doc.Info.Version, "the latest version on PyPI", nil
	}
	r, ok := rangeFor(EcosystemPyPI, p.Spec)
	if !ok {
		return "", "", fmt.Errorf("%w: %q is not a version specifier this check reads", ErrRegistry, p.Spec)
	}
	var versions []string
	for v, files := range doc.Releases {
		yanked := len(files) > 0
		for _, f := range files {
			yanked = yanked && f.Yanked
		}
		if !yanked {
			versions = append(versions, v)
		}
	}
	v, ok := r.pick(versions, doc.Info.Version)
	if !ok {
		return "", "", fmt.Errorf("%w %q for %s on PyPI", ErrNoMatchingVersion, p.Spec, p.Name)
	}
	return v, "the version pip picks for " + p.Spec, nil
}

func (c *Checker) resolveConda(ctx context.Context, p Package) (string, string, error) {
	var doc struct {
		LatestVersion string   `json:"latest_version"`
		Versions      []string `json:"versions"`
	}
	if err := c.getRegistry(ctx, c.condaURL+"/package/conda-forge/"+url.PathEscape(p.Name), "application/json", &doc); err != nil {
		return "", "", err
	}
	r, ok := parseCondaSpec(p.Spec)
	if !ok {
		return "", "", fmt.Errorf("%w: %q is not a version specifier this check reads", ErrRegistry, p.Spec)
	}
	v, ok := r.pick(doc.Versions, doc.LatestVersion)
	if !ok {
		return "", "", fmt.Errorf("%w %q for %s on conda-forge", ErrNoMatchingVersion, p.Spec, p.Name)
	}
	return v, "the version conda-forge offers for " + p.Name + strings.TrimSpace(" "+p.Spec), nil
}

func (c *Checker) getRegistry(ctx context.Context, target, accept string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrRegistry, err)
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("User-Agent", c.userAgent)
	resp, err := c.registry.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrRegistry, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return fmt.Errorf("%w: the package is not on the registry (%s)", ErrRegistry, req.URL.Host)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: %s answered HTTP %d", ErrRegistry, req.URL.Host, resp.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxRegistryBytes)).Decode(out); err != nil {
		return fmt.Errorf("%w: read the answer of %s: %w", ErrRegistry, req.URL.Host, err)
	}
	return nil
}
