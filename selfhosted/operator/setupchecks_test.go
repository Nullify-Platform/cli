package operator

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCheckRegistrySkipsYourChart(t *testing.T) {
	for _, version := range []string{"", "1.0.0"} {
		c := &setupCheck{s: &settings{chart: "nullify-1.0.0.tgz"}, values: &chartValues{chartVersion: version}, lic: &installLicenseFile{}}
		r := &report{table: true}
		c.checkRegistry(context.Background(), r)
		if len(r.results) != 1 || r.results[0].status != statusSkip || r.failed != 0 {
			t.Fatalf("chart version %q: results %+v, want one SKIP row", version, r.results)
		}
	}
}

func TestCheckRegistryChecksTheSignedChart(t *testing.T) {
	f := newReleaseFixture(t)
	c := &setupCheck{s: &settings{chart: "/tmp/nullify-setup/nullify-1.0.0.tgz", signedChart: true, opts: f.options()},
		values: &chartValues{chartVersion: "1.0.0"}, lic: &installLicenseFile{}}
	r := &report{table: true}

	c.checkRegistry(context.Background(), r)

	require.Len(t, r.results, 1)
	require.Equal(t, statusFail, r.results[0].status)
	require.Contains(t, r.results[0].detail, "read release.json")
}

func TestCheckInstallIdentity(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	keyPEM, err := encodePrivateKeyPEM(private)
	require.NoError(t, err)
	public := encodePublicKey(private.Public().(ed25519.PublicKey))
	secret := func(installID string) string {
		return fmt.Sprintf(`{"type":"Opaque","data":{"install-id":%q,%q:%q}}`,
			base64.StdEncoding.EncodeToString([]byte(installID)), usageSigningKeyName, base64.StdEncoding.EncodeToString(keyPEM))
	}
	const get = "kubectl --context prod --namespace nullify get secret nullify-generated --ignore-not-found -o json"
	for _, tt := range []struct {
		name   string
		claims LicenseClaims
		out    string
		status string
		detail string
	}{
		{name: "no install id in the licence", claims: LicenseClaims{}},
		{name: "no install keys yet", claims: LicenseClaims{InstallID: "install-a"}, status: statusFail, detail: "has no install id yet"},
		{name: "another install", claims: LicenseClaims{InstallID: "install-a"}, out: secret("install-b"), status: statusFail, detail: "this cluster is install install-b"},
		{name: "another install key", claims: LicenseClaims{InstallID: "install-a", InstallPublicKey: "b3RoZXI="}, out: secret("install-a"), status: statusFail, detail: "names install key b3RoZXI="},
		{name: "this install", claims: LicenseClaims{InstallID: "install-a", InstallPublicKey: public}, out: secret("install-a"), status: statusPass},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{{match: get, out: tt.out}})
			k := &kube{context: "prod", namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}
			c := &setupCheck{k: k, values: &chartValues{}, lic: &installLicenseFile{claims: tt.claims}}
			r := &report{table: true}
			c.checkInstallIdentity(t.Context(), r)
			if tt.status == "" {
				require.Empty(t, r.results)
				return
			}
			require.Len(t, r.results, 1)
			require.Equal(t, tt.status, r.results[0].status)
			require.Contains(t, r.results[0].detail, tt.detail)
			if tt.status == statusFail {
				require.Contains(t, r.results[0].fix, "license request --kube-context prod")
			}
		})
	}
}

func TestSetupChecksOfExternalDependenciesFromValuesFiles(t *testing.T) {
	values := &chartValues{}
	values.PostgreSQL.Mode, values.ObjectStore.Mode = "external", "external"
	c := &setupCheck{values: values}
	r := &report{table: true}

	c.checkPostgres(t.Context(), r)
	c.checkObjectStore(t.Context(), r)

	require.Len(t, r.results, 2)
	for _, result := range r.results {
		require.Equal(t, statusSkip, result.status)
		require.Equal(t, notTestedFromValues, result.detail)
	}
}

type unresolvedNames struct {
	NetworkProber
	lookups []string
}

func (n *unresolvedNames) LookupHost(_ context.Context, host string) ([]string, error) {
	n.lookups = append(n.lookups, host)
	return nil, errors.New("no such host")
}

func TestCheckNamesResolvesEachHostOnce(t *testing.T) {
	values := &chartValues{Domain: "acme.example"}
	values.facts.PublicURL = map[string]string{"app": "https://acme.example", "api": "https://acme.example/api", "dex": "https://dex.acme.example"}
	names := &unresolvedNames{}
	c := &setupCheck{values: values, net: names}
	r := &report{table: true}

	c.checkNames(t.Context(), r)

	require.ElementsMatch(t, []string{"acme.example", "dex.acme.example"}, names.lookups)
	require.Len(t, r.results, 2)
}
