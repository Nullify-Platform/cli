//go:build !windows

package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestPackageDockerBuilder(t *testing.T) {
	c := dockerTestCI()
	base, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	dir := filepath.Join(base, "project")
	require.NoError(t, os.Mkdir(dir, 0700))
	t.Setenv("TMPDIR", base)
	t.Setenv("DOCKER_CONFIG", filepath.Join(base, "config"))
	t.Setenv("DOCKER_HOST", "")
	t.Setenv("NULLIFY_PKG_TOKEN", c.token)
	t.Setenv("NULLIFY_PKG_DEVICE_ID", c.id)
	builder := filepath.Join(base, "docker")
	script := `#!/bin/sh
set -eu
[ "$1" = buildx ] && [ "$2" = build ] && [ "$3" = --load ] && [ "$4" = --no-cache ] || exit 10
[ -z "${NULLIFY_PKG_TOKEN-}" ] && [ -z "${NULLIFY_PKG_DEVICE_ID-}" ] || exit 11
[ "$(cat)" = "approved bytes" ] || exit 12
dir=$(dirname "$0")
printf '%s\n' "$@" > "$dir/args"
count=0
for arg in "$@"; do
  case "$arg" in
    type=file,id=nullify-*,src=*)
      file=${arg##*,src=}
      [ -s "$file" ] || exit 13
      printf '%s\n' "$file" >> "$dir/files"
      count=$((count+1))
      ;;
  esac
done
[ "$count" = 2 ] || exit 14
exit 37
`
	require.NoError(t, os.WriteFile(builder, []byte(script), 0700))
	plan, err := packageDockerPlan("go", c)
	require.NoError(t, err)
	err = plan.execute(t.Context(), dockerBuilder{path: builder}, dir, "private.example/app:ci", []byte("approved bytes"), "tenant.pkg.example-9")
	require.Error(t, err)
	require.Equal(t, 37, ExitCodeForError(err))
	args, err := os.ReadFile(filepath.Join(base, "args"))
	require.NoError(t, err)
	require.Contains(t, string(args), "NULLIFY_PACKAGE_POLICY=tenant.pkg.example-9")
	require.NotContains(t, string(args), c.id)
	require.NotContains(t, string(args), c.token)
	files, err := os.ReadFile(filepath.Join(base, "files"))
	require.NoError(t, err)
	for _, name := range strings.Split(strings.TrimSpace(string(files)), "\n") {
		require.NoFileExists(t, name)
	}
	t.Setenv("TMPDIR", dir)
	err = plan.execute(t.Context(), dockerBuilder{path: builder}, dir, "test", nil, "revision")
	require.ErrorContains(t, err, "outside the build context")
}
