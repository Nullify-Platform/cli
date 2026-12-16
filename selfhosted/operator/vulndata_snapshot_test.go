package operator

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/selfhosted/release"
)

func TestVerifyDBSnapshot(t *testing.T) {
	f := newReleaseFixture(t)
	keys := release.Keys{f.signer.key}
	dump := "PGDMP snapshot"
	write := func(t *testing.T, d DBSnapshotDescriptor, dumpBody string) string {
		t.Helper()
		dir := t.TempDir()
		writeFile(t, dir, d.ID+".dump", dumpBody)
		raw := mustJSON(t, d)
		path := writeFile(t, dir, d.ID+".json", string(raw))
		writeFile(t, dir, d.ID+".json.sig", string(f.signer.sign(t, raw)))
		return path
	}
	good := DBSnapshotDescriptor{Format: DBSnapshotFormat, ID: "vdbs-0123456789abcdef", BuiltAt: "2026-12-14T00:00:00Z",
		SHA256: sha256Text([]byte(dump)), SizeBytes: int64(len(dump)), SchemaVersion: 20261216015632}

	path := write(t, good, dump)
	result, err := verifyDBSnapshot(keys, testNow, path, "vulndb", "")
	require.NoError(t, err)
	require.Equal(t, "vdbs-0123456789abcdef", result.ID)
	require.Equal(t, map[string]string{
		filepath.Join(filepath.Dir(path), "vdbs-0123456789abcdef.dump"): "s3://vulndb/vulndb/snapshot/vdbs-0123456789abcdef.dump",
		path:          "s3://vulndb/vulndb/snapshot/current.json",
		path + ".sig": "s3://vulndb/vulndb/snapshot/current.json.sig",
	}, result.Copies)

	result, err = verifyDBSnapshot(keys, testNow, path, "vulndb", "/airgap/db/")
	require.NoError(t, err)
	require.Equal(t, "s3://vulndb/airgap/db/current.json", result.Copies[path])

	tests := []struct {
		name    string
		path    func(t *testing.T) string
		wantErr error
	}{
		{name: "changed dump", path: func(t *testing.T) string { return write(t, good, dump+"x") }, wantErr: release.ErrDigestMismatch},
		{name: "unsigned descriptor", path: func(t *testing.T) string {
			p := write(t, good, dump)
			writeFile(t, filepath.Dir(p), good.ID+".json.sig", string(f.signer.sign(t, []byte("other"))))
			return p
		}, wantErr: release.ErrBadSignature},
		{name: "not a snapshot descriptor", path: func(t *testing.T) string {
			bad := good
			bad.Format = VulnDataFormat
			return write(t, bad, dump)
		}, wantErr: ErrInvalidOption},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := verifyDBSnapshot(keys, testNow, tt.path(t), "vulndb", "")
			require.ErrorIs(t, err, tt.wantErr)
		})
	}
}
