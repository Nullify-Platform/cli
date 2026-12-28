package operator

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestReadSavedValues(t *testing.T) {
	setup := savedSecret{Data: map[string]string{setupValuesKey: base64.StdEncoding.EncodeToString([]byte("domain: setup.example\n"))}}
	setup.Metadata.Name = "nullify-setup"
	for _, tt := range []struct {
		name     string
		files    map[string]string
		secrets  []savedSecret
		options  restoreOptions
		want     string
		wantErr  error
		wantText string
	}{
		{name: "the file of the folder", files: map[string]string{"values.yaml": "domain: file.example\n"}, secrets: []savedSecret{setup}, want: "domain: file.example\n", wantText: ""},
		{name: "the Secret of setup", secrets: []savedSecret{setup}, want: "domain: setup.example\n", wantText: ""},
		{name: "no values", wantErr: ErrInvalidOption, wantText: "Give the values files of your Git repository with -f"},
		{name: "the files of Git", options: restoreOptions{values: []string{"git.yaml"}}, wantText: ""},
		{name: "a rehearsal without the values of the backup", options: restoreOptions{values: []string{"git.yaml"}, rehearsal: true}, wantErr: ErrInvalidOption, wantText: "cannot compare the addresses"},
		{name: "files over the values of the backup", secrets: []savedSecret{setup}, options: restoreOptions{values: []string{"git.yaml"}}, want: "domain: setup.example\n",
			wantErr: ErrInvalidOption, wantText: "restore --from <dir> --secrets-only --yes --apply; nullify selfhosted setup -f <values file> --apply"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			o := tt.options
			o.from = t.TempDir()
			for name, content := range tt.files {
				require.NoError(t, os.WriteFile(filepath.Join(o.from, name), []byte(content), 0o600))
			}

			remove, err := o.readSavedValues(tt.secrets)
			require.NoError(t, err)
			got, _ := os.ReadFile(o.savedValues)
			remove()

			require.Equal(t, tt.want, string(got))
			err = o.checkSavedValues(testKube())
			require.ErrorIs(t, err, tt.wantErr)
			require.Contains(t, errorText(err), tt.wantText)
		})
	}
}

func TestLabelCLISecretsLabelsOnlyTheSecretsOfTheCLI(t *testing.T) {
	secrets := make([]savedSecret, 3)
	secrets[0].Metadata.Name = "nullify-generated"
	secrets[1].Metadata.Name = "nullify-ai"
	secrets[2].Metadata.Name = "nullify-license"
	secrets[2].Metadata.Labels = map[string]string{"own": "label"}

	labelCLISecrets("nullify", secrets)

	labels, annotations := secretMetadata("nullify")
	require.Equal(t, labels, secrets[0].Metadata.Labels)
	require.Equal(t, annotations, secrets[0].Metadata.Annotations)
	require.Empty(t, secrets[1].Metadata.Labels)
	require.Equal(t, map[string]string{"own": "label"}, secrets[2].Metadata.Labels)
}

func TestRestoreRuntimeParamsKeepsTheRingsOfARunningInstallation(t *testing.T) {
	const apiTemplate = `{"spec":{"template":{"spec":{"initContainers":[{"name":"wait-for-schema","image":"schema-runner"}]}}}}`
	const separate = `{"postgresql":{"mode":"external","external":{"host":"app.test","hosts":{"runtime":"runtime.test"}}},"advanced":{"postgresql":{"databases":{"app":"nullify"}}}}`
	const shared = `{"postgresql":{"mode":"external","external":{"host":"app.test"}},"advanced":{"postgresql":{"databases":{"app":"nullify"}}}}`
	for _, tt := range []struct {
		name   string
		values string
		file   string
		fresh  bool
		want   []string
	}{
		{name: "a running installation", values: separate, file: runtimeParamsFile, want: []string{"ON CONFLICT (name) DO NOTHING; runtime.test"}},
		{name: "a new installation", values: separate, file: runtimeParamsFile, fresh: true, want: []string{"ON CONFLICT (name) DO UPDATE SET ciphertext = EXCLUDED.ciphertext, updated_at = EXCLUDED.updated_at; runtime.test"}},
		{name: "a backup with the rings in the app database", values: separate, file: "databases/nullify.dump", want: []string{"ON CONFLICT (name) DO NOTHING; runtime.test"}},
		{name: "a release without a runtime server", values: shared, file: runtimeParamsFile, want: []string{"ON CONFLICT (name) DO UPDATE SET ciphertext = EXCLUDED.ciphertext, updated_at = EXCLUDED.updated_at; "}},
		{name: "no runtime server at all", values: shared, file: "databases/nullify.dump"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			log := fakeTools(t, []response{{match: "kubectl*get deployment nullify-api*", out: apiTemplate}})
			values := &chartValues{}
			require.NoError(t, json.Unmarshal([]byte(tt.values), values))
			dir := t.TempDir()
			require.NoError(t, os.Mkdir(filepath.Join(dir, "databases"), 0o700))
			require.NoError(t, os.WriteFile(filepath.Join(dir, filepath.FromSlash(tt.file)), []byte("dump"), 0o600))

			require.NoError(t, restoreRuntimeParams(t.Context(), testKube(), values, dir, tt.fresh))

			var got []string
			for _, call := range loggedCalls(t, log) {
				if _, sql, ok := strings.Cut(call, mergeRuntimeParamsSQL); ok {
					got = append(got, "ON CONFLICT (name) "+sql)
				}
			}
			require.Equal(t, tt.want, got)
		})
	}
}
