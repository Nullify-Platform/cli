package review

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestChangedLines(t *testing.T) {
	tests := []struct {
		name  string
		patch string
		want  map[int]bool
	}{
		{
			name:  "added lines",
			patch: "diff --git a/a b/a\n--- a/a\n+++ b/a\n@@ -1,2 +1,4 @@\n one\n+two\n+three\n four\n",
			want:  map[int]bool{2: true, 3: true},
		},
		{
			name:  "a removal marks the lines around it",
			patch: "diff --git a/a b/a\n--- a/a\n+++ b/a\n@@ -3,3 +3,2 @@\n three\n-check()\n five\n",
			want:  map[int]bool{3: true, 4: true},
		},
		{
			name:  "two hunks",
			patch: "--- a/a\n+++ b/a\n@@ -1 +1 @@\n-x\n+y\n@@ -10,0 +11 @@\n+z\n",
			want:  map[int]bool{1: true, 11: true},
		},
		{
			name:  "header lines are not changes",
			patch: "diff --git a/a b/a\n--- a/a\n+++ b/a\n",
			want:  map[int]bool{},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, changedLines(tt.patch))
		})
	}
}

func TestResolve(t *testing.T) {
	tests := []struct {
		name    string
		fixture repoFixture
		opts    ScopeOptions
		want    []ChangedFile
		wantErr error
	}{
		{
			name:    "the working tree with an untracked file",
			fixture: repoFixture{worktree: map[string]string{"src/app.js": "const express = require('express');\n", "src/new.js": "a\nb\n"}},
			want: []ChangedFile{
				{Path: "src/app.js", Status: "M", Added: 0, Removed: 5},
				{Path: "src/new.js", Status: "A", Added: 2},
			},
		},
		{
			name: "staged changes only",
			fixture: repoFixture{staged: map[string]string{"src/staged.js": "s\n"},
				worktree: map[string]string{"src/unstaged.js": "u\n"}},
			opts: ScopeOptions{Staged: true},
			want: []ChangedFile{{Path: "src/staged.js", Status: "A", Added: 1}},
		},
		{
			name:    "a head commit leaves out the working tree",
			fixture: repoFixture{branch: map[string]string{"src/feature.js": "f\n"}, worktree: map[string]string{"src/wip.js": "w\n"}},
			opts:    ScopeOptions{Base: "main", Head: "HEAD"},
			want:    []ChangedFile{{Path: "src/feature.js", Status: "A", Added: 1}},
		},
		{
			name: "sensitive, generated, binary and lockfile content is withheld",
			fixture: repoFixture{worktree: map[string]string{
				".env": "KEY=" + envKey + "\n", "vendor/lib.js": "v\n", "logo.png": "\x89PNG\x00\x01", "src/x.js": "x\n",
				"package-lock.json": `{"name":"app","lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/lodash":{"version":"4.17.21"}}}`,
			}},
			want: []ChangedFile{
				{Path: "package-lock.json", Status: "M", Withheld: WithheldLockfile},
				{Path: ".env", Status: "A", Added: 1, Withheld: WithheldSensitive},
				{Path: "logo.png", Status: "A", Withheld: WithheldBinary},
				{Path: "src/x.js", Status: "A", Added: 1},
				{Path: "vendor/lib.js", Status: "A", Added: 1, Withheld: WithheldGenerated},
			},
		},
		{
			name:    "paths limit the change",
			fixture: repoFixture{worktree: map[string]string{"src/a.js": "a\n", "docs/b.md": "b\n"}},
			opts:    ScopeOptions{Paths: []string{"src/**"}},
			want:    []ChangedFile{{Path: "src/a.js", Status: "A", Added: 1}},
		},
		{
			name:    "no change",
			fixture: repoFixture{},
			wantErr: ErrNoChanges,
		},
		{
			name:    "only generated and binary files",
			fixture: repoFixture{worktree: map[string]string{"dist/app.min.js": "x\n", "a.bin": "\x00\x01"}},
			want: []ChangedFile{
				{Path: "a.bin", Status: "A", Withheld: WithheldBinary},
				{Path: "dist/app.min.js", Status: "A", Added: 1, Withheld: WithheldGenerated},
			},
			wantErr: ErrNoChanges,
		},
		{
			name:    "an unknown base",
			fixture: repoFixture{worktree: map[string]string{"src/a.js": "a\n"}},
			opts:    ScopeOptions{Base: "no-such-branch"},
			wantErr: ErrUnknownRef,
		},
		{
			name:    "a base that looks like an option",
			fixture: repoFixture{worktree: map[string]string{"src/a.js": "a\n"}},
			opts:    ScopeOptions{Base: "--output=/tmp/x"},
			wantErr: ErrUnknownRef,
		},
		{
			name:    "staged and head together",
			fixture: repoFixture{},
			opts:    ScopeOptions{Staged: true, Head: "HEAD"},
			wantErr: ErrInvalidScope,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := newRepo(t, tt.fixture)

			s, err := Resolve(context.Background(), dir, tt.opts, nil)

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, s.Files)
		})
	}
}

func TestResolveBoundsTrackedPatches(t *testing.T) {
	large := strings.Repeat("x", maxPatchBytes+1) + "\n"
	s := resolveFixture(t, repoFixture{branch: map[string]string{
		"dist/generated.js": large,
		"package-lock.json": large,
		"src/small file.js": "small change\n",
		"src/zz-large.js":   large,
	}}, ScopeOptions{Base: "main", Head: "HEAD"})

	require.Equal(t, []ChangedFile{
		{Path: "dist/generated.js", Status: "A", Withheld: WithheldGenerated},
		{Path: "package-lock.json", Status: "M", Withheld: WithheldTooLarge},
		{Path: "src/small file.js", Status: "A", Added: 1},
		{Path: "src/zz-large.js", Status: "A", Added: 1, Withheld: WithheldTooLarge},
	}, s.Files)
	require.Len(t, s.patches, 1)
	require.Contains(t, s.patches["src/small file.js"], "+small change\n")
}

func TestBuildFindsNewSecretInWithheldTrackedFile(t *testing.T) {
	dir := newRepo(t, repoFixture{})
	putFiles(t, dir, map[string]string{".env": "OLD_KEY=" + envKey + "\n"})
	gitCmd(t, dir, "add", ".env")
	gitCmd(t, dir, "commit", "-q", "-m", "base env")
	putFiles(t, dir, map[string]string{".env": "OLD_KEY=" + envKey + "\nNEW_KEY=" + plantedKey + "\n"})

	s, err := Resolve(context.Background(), dir, ScopeOptions{Base: "HEAD"}, nil)
	require.NoError(t, err)
	require.Empty(t, s.patches)
	msg, err := Build(context.Background(), s, nil, true)
	require.NoError(t, err)
	require.Equal(t, []SecretHit{{RuleID: "aws-access-key-id", File: ".env", Line: 2}}, msg.LocalSecrets)
	require.NotContains(t, msg.Text, plantedKey)
}

func TestResolveRunsNoFilterOfTheRepository(t *testing.T) {
	dir, marker := newRepo(t, repoFixture{}), filepath.Join(t.TempDir(), "filter-ran")
	putFiles(t, dir, map[string]string{".gitattributes": "*.js filter=x\n"})
	gitCmd(t, dir, "add", "-A")
	gitCmd(t, dir, "commit", "-q", "-m", "attributes")
	gitCmd(t, dir, "config", "filter.x.clean", "touch "+marker+"; cat")
	gitCmd(t, dir, "config", "filter.x.process", "touch "+marker)
	putFiles(t, dir, map[string]string{"src/app.js": "changed\n"})

	s, err := Resolve(context.Background(), dir, ScopeOptions{}, nil)

	require.ErrorIs(t, err, nil)
	require.Equal(t, []ChangedFile{{Path: ".gitattributes", Status: "A", Added: 1}, {Path: "src/app.js", Status: "M", Added: 1, Removed: 6}}, s.Files)
	require.NoFileExists(t, marker)
}

func TestResolveFindsTheMergeBase(t *testing.T) {
	dir := newRepo(t, repoFixture{branch: map[string]string{"src/feature.js": "f\n"}})
	gitCmd(t, dir, "checkout", "-q", "main")
	putFiles(t, dir, map[string]string{"src/main-only.js": "m\n"})
	gitCmd(t, dir, "add", "-A")
	gitCmd(t, dir, "commit", "-q", "-m", "main moves on")
	gitCmd(t, dir, "checkout", "-q", "feature")

	s, err := Resolve(context.Background(), dir, ScopeOptions{Head: "HEAD"}, nil)

	require.NoError(t, err)
	require.Equal(t, []ChangedFile{{Path: "src/feature.js", Status: "A", Added: 1}}, s.Files)
	require.Equal(t, gitRev(t, dir, "main~1"), s.MergeBase)
	require.Equal(t, gitRev(t, dir, "main"), s.Base)
}

func TestResolveDependencies(t *testing.T) {
	s := resolveFixture(t, repoFixture{worktree: map[string]string{
		"package-lock.json": `{"name":"app","lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/lodash":{"version":"4.17.21"},"node_modules/left-pad":{"version":"1.3.0"}}}`,
	}}, ScopeOptions{})

	require.Equal(t, []DependencyChange{
		{Ecosystem: "npm", Name: "left-pad", Version: "1.3.0", Kind: "added", File: "package-lock.json"},
		{Ecosystem: "npm", Name: "lodash", Version: "4.17.21", PreviousVersion: "4.17.15", Kind: "bumped", File: "package-lock.json"},
	}, s.Dependencies)
}

func gitRev(t *testing.T, dir, ref string) string {
	t.Helper()
	out := gitCmd(t, dir, "rev-parse", ref)
	return out[:len(out)-1]
}
