package bundle

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func infraArchive(t *testing.T, entries ...entry) []byte {
	t.Helper()
	var buf bytes.Buffer
	zipped := gzip.NewWriter(&buf)
	writer := tar.NewWriter(zipped)
	for _, e := range entries {
		require.NoError(t, writer.WriteHeader(&tar.Header{Name: e.name, Typeflag: e.typeflag, Mode: 0o644, Size: int64(len(e.data)), Linkname: e.linkname}))
		_, err := writer.Write(e.data)
		require.NoError(t, err)
	}
	require.NoError(t, writer.Close())
	require.NoError(t, zipped.Close())
	return buf.Bytes()
}

func modules(t *testing.T, main string) []byte {
	t.Helper()
	return infraArchive(t,
		entry{name: "infra/", typeflag: tar.TypeDir},
		entry{name: "infra/eks/main.tf", typeflag: tar.TypeReg, data: []byte(main)},
	)
}

func requireFile(t *testing.T, want string, path ...string) {
	t.Helper()
	got, err := os.ReadFile(filepath.Join(path...))
	require.NoError(t, err)
	require.Equal(t, want, string(got))
}

func TestUnpackInfraKeepsCustomerFiles(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "new")
	infra, next := filepath.Join(dir, "infra"), filepath.Join(dir, "infra-1.1.0")

	got, err := UnpackInfra(modules(t, "one"), "1.0.0", dir)
	require.NoError(t, err)
	require.Equal(t, UnpackedInfra{Dir: infra}, got)
	requireFile(t, "one", infra, "eks", "main.tf")

	require.NoError(t, os.WriteFile(filepath.Join(infra, "eks", "terraform.tfstate"), []byte("state"), 0o600))
	got, err = UnpackInfra(modules(t, "one"), "1.0.0", dir)
	require.NoError(t, err)
	require.Equal(t, UnpackedInfra{Dir: infra, Unchanged: true}, got)

	got, err = UnpackInfra(modules(t, "two"), "1.1.0", dir)
	require.NoError(t, err)
	require.Equal(t, UnpackedInfra{Dir: next, Kept: infra}, got)
	requireFile(t, "one", infra, "eks", "main.tf")
	requireFile(t, "state", infra, "eks", "terraform.tfstate")
	requireFile(t, "two", next, "eks", "main.tf")

	got, err = UnpackInfra(modules(t, "two"), "1.1.0", dir)
	require.NoError(t, err)
	require.Equal(t, UnpackedInfra{Dir: next, Kept: infra, Unchanged: true}, got)

	require.NoError(t, os.WriteFile(filepath.Join(next, "eks", "main.tf"), []byte("edited"), 0o600))
	_, err = UnpackInfra(modules(t, "two"), "1.1.0", dir)
	require.ErrorIs(t, err, ErrInfraExists)
	requireFile(t, "edited", next, "eks", "main.tf")

	left, err := filepath.Glob(filepath.Join(dir, ".nullify-infra-*"))
	require.NoError(t, err)
	require.Empty(t, left)
}

func TestUnpackInfraRefusesUnsafeArchives(t *testing.T) {
	file := entry{name: "infra/README.md", typeflag: tar.TypeReg, data: []byte("x")}
	tests := []struct {
		name    string
		archive []byte
		want    error
	}{
		{name: "parent path", archive: infraArchive(t, file, entry{name: "infra/../../evil", typeflag: tar.TypeReg}), want: ErrUnsafeEntry},
		{name: "absolute path", archive: infraArchive(t, file, entry{name: "/infra/evil", typeflag: tar.TypeReg}), want: ErrUnsafeEntry},
		{name: "symbolic link", archive: infraArchive(t, file, entry{name: "infra/link", typeflag: tar.TypeSymlink, linkname: "/etc"}), want: ErrUnsafeEntry},
		{name: "hard link", archive: infraArchive(t, file, entry{name: "infra/link", typeflag: tar.TypeLink, linkname: "../evil"}), want: ErrUnsafeEntry},
		{name: "other top directory", archive: infraArchive(t, file, entry{name: "other/evil", typeflag: tar.TypeReg}), want: ErrUnsafeEntry},
		{name: "file at the top", archive: infraArchive(t, entry{name: "infra", typeflag: tar.TypeReg}), want: ErrUnsafeEntry},
		{name: "duplicate file", archive: infraArchive(t, file, file), want: ErrUnsafeEntry},
		{name: "too large", archive: infraArchive(t, entry{name: "infra/big", typeflag: tar.TypeReg, data: make([]byte, maxInfraBytes+1)}), want: ErrBadInfra},
		{name: "empty", archive: infraArchive(t), want: ErrBadInfra},
		{name: "not gzip", archive: []byte("text"), want: ErrBadInfra},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			_, err := UnpackInfra(tt.archive, "1.0.0", dir)
			require.ErrorIs(t, err, tt.want)
			left, err := os.ReadDir(dir)
			require.NoError(t, err)
			require.Empty(t, left)
		})
	}
}
