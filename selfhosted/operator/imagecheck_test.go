package operator

import (
	"bytes"
	"net/http/httptest"
	"strings"
	"testing"

	ggcrname "github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/stretchr/testify/require"
)

func TestReleaseImageRefs(t *testing.T) {
	manifest := `apiVersion: apps/v1
kind: Deployment
spec:
  template:
    spec:
      imagePullSecrets: [{name: corp-mirror}]
      initContainers: [{name: wait, image: "mirror.example/nullify/api@sha256:aa"}]
      containers:
        - name: api
          image: mirror.example/nullify/api@sha256:aa
          env:
            - {name: SAST_IMAGE, value: "mirror.example/nullify/sast@sha256:bb"}
            - {name: LOG_LEVEL, value: info}
`
	hooks := `---
kind: Job
spec: {template: {spec: {imagePullSecrets: [{name: corp-mirror}, {name: nullify-registry}], containers: [{name: migrate, image: "mirror.example/nullify/schema-runner@sha256:cc"}]}}}
`
	refs, err := releaseImageRefs(manifest, hooks)
	require.NoError(t, err)
	require.Equal(t, []string{"mirror.example/nullify/api@sha256:aa", "mirror.example/nullify/sast@sha256:bb", "mirror.example/nullify/schema-runner@sha256:cc"}, refs)
	require.Equal(t, []string{"corp-mirror", "nullify-registry"}, pullSecretNames(manifest, hooks))
}

// TestCheckReleaseImages proves that the upgrade preflight refuses a release
// whose images are not in the registry that the rendered chart pulls from,
// and lists them.
func TestCheckReleaseImages(t *testing.T) {
	server := httptest.NewServer(registry.New())
	t.Cleanup(server.Close)
	host := strings.TrimPrefix(server.URL, "http://")
	image, err := random.Image(64, 1)
	require.NoError(t, err)
	present, err := ggcrname.ParseReference(host + "/nullify/api:1.2.0")
	require.NoError(t, err)
	require.NoError(t, remote.Write(present, image))
	digest, err := image.Digest()
	require.NoError(t, err)
	pinned := host + "/nullify/api@" + digest.String()
	absent := host + "/nullify/scanworker@" + digest.String()
	render := func(images ...string) *chartValues {
		var manifest strings.Builder
		for _, ref := range images {
			manifest.WriteString("---\nkind: Pod\nspec: {imagePullSecrets: [{name: corp-mirror}], containers: [{name: c, image: \"" + ref + "\"}]}\n")
		}
		return &chartValues{manifest: manifest.String()}
	}
	fakeTools(t, []response{{match: "kubectl * get secret corp-mirror *", exit: 1, stderr: "NotFound"}})
	k := &kube{namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}

	r := &report{out: &bytes.Buffer{}}
	require.NoError(t, checkReleaseImages(t.Context(), k, render(pinned), r))
	require.Equal(t, statusPass, r.results[0].status)

	r = &report{out: &bytes.Buffer{}}
	err = checkReleaseImages(t.Context(), k, render(pinned, absent), r)
	require.ErrorIs(t, err, ErrImagesMissing)
	require.Contains(t, err.Error(), absent)
	require.NotContains(t, err.Error(), pinned)
	require.Equal(t, statusFail, r.results[0].status)
	require.Equal(t, imageCheckFix, r.results[0].fix)

	customer := host + "/hardened/api@" + digest.String()
	values := render(pinned, customer)
	values.Advanced.Images.Overrides = map[string]any{"api": customer}
	r = &report{out: &bytes.Buffer{}}
	err = checkReleaseImages(t.Context(), k, values, r)
	require.ErrorIs(t, err, ErrImagesMissing)
	require.Contains(t, err.Error(), customer)
	require.Contains(t, err.Error(), overrideImageFix)
	require.NotContains(t, err.Error(), imageCheckFix)
	require.Equal(t, overrideImageFix, r.results[0].fix)
}

func TestPullKeychainReadsDockerConfig(t *testing.T) {
	keychain := pullKeychain{}
	require.NoError(t, keychain.parseDockerConfig([]byte(`{"auths":{"https://mirror.example/":{"username":"u","password":"p"},"https://index.docker.io/v1/":{"auth":"dTpw"}}}`)))
	require.Equal(t, "u", keychain["mirror.example"].Username)
	require.Equal(t, "dTpw", keychain[ggcrname.DefaultRegistry].Auth)
}
