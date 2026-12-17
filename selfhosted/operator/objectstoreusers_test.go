package operator

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const bucketManifest = `apiVersion: batch/v1
kind: Job
metadata:
  name: nullify-buckets-1
  labels: {app.kubernetes.io/component: buckets}
`

func objectStoreValues(usersSecret string) *chartValues {
	values := &chartValues{}
	values.facts.Blob.UsersSecret = usersSecret
	return values
}

func TestRestoreMakesTheObjectStoreUsersAgain(t *testing.T) {
	calls := fakeTools(t, []response{
		{match: "helm*get manifest nullify", out: bucketManifest},
		{match: "kubectl*get job nullify-buckets-1 -o json", out: `{"status":{"conditions":[{"type":"Complete","status":"True"}]}}`},
		{match: "kubectl*"},
	})

	require.NoError(t, restoreObjectStoreUsers(t.Context(), testKube(), objectStoreValues("nullify-minio-users"), true, "5m"))

	log := strings.Join(loggedCalls(t, calls), "\n")
	var last int
	for _, step := range []string{"rollout restart statefulset/nullify-minio", "rollout status statefulset/nullify-minio", "delete job nullify-buckets-1", "apply -f -"} {
		at := strings.Index(log, step)
		require.Greater(t, at, last, "%s is missing or out of order in:\n%s", step, log)
		last = at
	}
}

func TestRestoreLeavesAReleaseWithoutObjectStoreUsers(t *testing.T) {
	calls := fakeTools(t, []response{{match: "kubectl*"}})

	require.NoError(t, restoreObjectStoreUsers(t.Context(), testKube(), objectStoreValues(""), true, "5m"))

	require.NoFileExists(t, calls)
}

func TestCheckObjectStoreUsers(t *testing.T) {
	tests := []struct {
		name   string
		secret string
		jobs   string
		want   string
		detail string
	}{
		{name: "the Secret has keys", secret: `{"data":{"api.access-key-id":"YQ=="}}`, want: statusPass, detail: "has the keys"},
		{name: "the Job runs", secret: `{}`, jobs: `{"items":[{"status":{"active":1}}]}`, want: statusWarn, detail: "the Job runs"},
		{name: "the Job failed", secret: `{}`, jobs: `{"items":[{"status":{"conditions":[{"type":"Failed","status":"True"}]}}]}`, want: statusFail, detail: "nullify-buckets-1 ended without filling it"},
		{name: "the Job is gone", secret: `{}`, jobs: `{"items":[]}`, want: statusFail, detail: "nullify-buckets-1 ended without filling it"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{
				{match: "kubectl*get secret nullify-minio-users*", out: tt.secret},
				{match: "helm*get manifest nullify", out: bucketManifest},
				{match: "kubectl*get job*", out: tt.jobs},
			})
			r := &report{out: new(bytes.Buffer)}

			checkObjectStoreUsers(t.Context(), testKube(), objectStoreValues("nullify-minio-users"), r)

			require.Len(t, r.results, 1)
			require.Equal(t, tt.want, r.results[0].status)
			require.Contains(t, r.results[0].detail, tt.detail)
			if tt.want == statusFail {
				require.Equal(t, objectStoreUsersFix, r.results[0].fix)
			}
		})
	}
}

func TestLicenseSecretWithASplitCredential(t *testing.T) {
	_, installed := licenseBundleFile(t, LicenseClaims{ID: "lic-1", Serial: 1, InstallID: "install-a"}, "credential")
	split, err := installed.licenseSecretData(true)
	require.NoError(t, err)
	require.NotContains(t, string(split[licenseSecretKey]), "credential")
	joined, err := parseLicenseBundle(joinedLicense(split))
	require.NoError(t, err)
	require.Equal(t, installed.Credential, joined.Credential)
	require.JSONEq(t, string(installed.License), string(joined.License))

	_, renewal := licenseBundleFile(t, LicenseClaims{ID: "lic-2", Serial: 2, InstallID: "install-a"}, "")
	for _, next := range []bool{true, false} {
		data, err := renewedLicenseData(renewal, split, next, time.Now())
		require.NoError(t, err)
		bundle, err := parseLicenseBundle(joinedLicense(data))
		require.NoError(t, err)
		require.Equal(t, "credential", bundle.Credential, "the renewal keeps the credential")
		_, apart := data[licenseCredentialKey]
		require.Equal(t, next, apart)
	}

	replaced, err := installed.encode()
	require.NoError(t, err)
	require.Equal(t, replaced, joinedLicense(map[string][]byte{licenseSecretKey: replaced, licenseCredentialKey: []byte("old")}), "a whole bundle wins over the old credential key")
}
