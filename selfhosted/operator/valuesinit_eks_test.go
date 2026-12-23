package operator

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// TestValuesInitEKSKeepsTheInfraOverlayIdentity checks that values init on
// eks writes values that go after the overlay of deploy/kubernetes/infra/eks
// without replacing its workload identity: S3 with workloadIdentity (no
// access-key Secret), RDS IAM sign-in with no password Secret, and no
// advanced.backup, which the chart refuses with RDS IAM.
func TestValuesInitEKSKeepsTheInfraOverlayIdentity(t *testing.T) {
	eks := func(change func(a *answers)) answers {
		a := profileAnswers["production"]
		a.platform, a.tlsMode, a.postgresProvider, a.storeRegion = "eks", "upstream", "aurora", "ap-southeast-2"
		a.ingressPeerCIDRs = "10.0.0.0/19"
		change(&a)
		return a
	}
	tests := []struct {
		name       string
		answers    answers
		want       map[string]any
		wantAbsent []string
		wantOut    []string
		notWantOut []string
	}{
		{name: "eks defaults",
			answers: eks(func(a *answers) { a.postgresAWSRegion = "ap-southeast-2" }),
			want: map[string]any{
				"objectStore.external.auth": "workloadIdentity", "objectStore.external.createBuckets": false, "postgresql.external.auth": "rdsIam", "postgresql.external.awsRegion": "ap-southeast-2",
				"postgresql.external.provision": false, "postgresql.external.ownerUser": postgresIAMOwner,
			},
			wantAbsent: []string{"objectStore.external.accessKey", "postgresql.external.existingSecret", "advanced.backup"},
			notWantOut: []string{objectStoreSecret, "secret generic " + postgresSecretName + " "},
		},
		{name: "eks with access keys and passwords",
			answers: eks(func(a *answers) { a.postgresAuth, a.storeAuth = "password", "accessKey" }),
			want: map[string]any{
				"objectStore.external.auth": "accessKey", "objectStore.external.accessKey.existingSecret": objectStoreSecret,
				"postgresql.external.existingSecret": postgresSecretName, "advanced.backup.enabled": true,
			},
			wantAbsent: []string{"postgresql.external.auth"},
			wantOut:    []string{objectStoreSecret, postgresSecretName},
		},
		{name: "aks keeps access keys and passwords",
			answers: profileAnswers["production"],
			want: map[string]any{
				"objectStore.external.auth": "accessKey", "postgresql.external.existingSecret": postgresSecretName, "advanced.backup.enabled": true,
			},
			wantAbsent: []string{"postgresql.external.auth"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := tt.answers
			a.output = filepath.Join(t.TempDir(), "values.yaml")
			var out bytes.Buffer

			require.NoError(t, valuesInit(testKube(), nil, &out, &a))

			written, err := os.ReadFile(a.output)
			require.NoError(t, err)
			var values map[string]any
			require.NoError(t, yaml.Unmarshal(written, &values))
			for path, want := range tt.want {
				require.Equal(t, want, valueAt(t, values, path), path)
			}
			for _, path := range tt.wantAbsent {
				require.Nil(t, valueAt(t, values, path), path)
			}
			for _, want := range tt.wantOut {
				require.Contains(t, out.String(), want)
			}
			for _, notWant := range tt.notWantOut {
				require.NotContains(t, out.String(), notWant)
			}
		})
	}
}

// TestValuesInitRDSIAMNeedsTheRegion checks that RDS IAM sign-in asks for the
// AWS region of the database, which the token is signed for.
func TestValuesInitRDSIAMNeedsTheRegion(t *testing.T) {
	a := profileAnswers["production"]
	a.platform, a.tlsMode, a.postgresProvider, a.output = "eks", "upstream", "aurora", filepath.Join(t.TempDir(), "values.yaml")
	a.ingressPeerCIDRs = "10.0.0.0/19"

	err := valuesInit(testKube(), nil, &bytes.Buffer{}, &a)

	require.ErrorContains(t, err, "--postgres-aws-region")
}
