package main

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

type fakeRepository struct {
	tag     string
	commits []string
	pulls   map[string]string
	taken   []string
}

func (f fakeRepository) latestTag() (string, error)            { return f.tag, nil }
func (f fakeRepository) commitsSince(string) ([]string, error) { return f.commits, nil }

func (f fakeRepository) tagOnAnotherCommit(tag string) (bool, error) {
	return slices.Contains(f.taken, tag), nil
}

func (f fakeRepository) pullRequests(commit string) ([]pullRequest, error) {
	var pulls []pullRequest
	return pulls, json.Unmarshal([]byte(f.pulls[commit]), &pulls)
}

func merged(number, labels string) string {
	names := strings.Split(labels, ",")
	for i, name := range names {
		names[i] = `{"name":"` + name + `"}`
	}
	return `[{"number":` + number + `,"merged_at":"2026-12-17T00:49:00Z","base":{"ref":"main"},"labels":[` + strings.Join(names, ",") + `]}]`
}

func TestNextVersion(t *testing.T) {
	tests := []struct {
		name    string
		tag     string
		pulls   []string
		taken   []string
		want    string
		wantErr error
	}{
		{name: "a pull request merged while the latest release was built", pulls: []string{merged("241", "patch,type:bug")}, want: "1.4.2"},
		{name: "the highest label wins", pulls: []string{merged("1", "patch"), merged("2", "minor"), merged("3", "no-release")}, want: "1.5.0"},
		{name: "a failed release left its tag", pulls: []string{merged("1", "patch")}, taken: []string{"v1.4.2", "v1.4.3"}, want: "1.4.4"},
		{name: "a failed minor release left its tag", pulls: []string{merged("1", "minor")}, taken: []string{"v1.5.0"}, want: "1.5.1"},
		{name: "major", pulls: []string{merged("1", "major")}, want: "2.0.0"},
		{name: "only no-release", pulls: []string{merged("1", "no-release")}, want: undefined},
		{name: "nothing since the release", want: undefined},
		{name: "a commit without a pull request", pulls: []string{merged("1", "patch"), `[]`}, wantErr: errNoPullRequest},
		{name: "an open pull request does not count", pulls: []string{`[{"number":9,"base":{"ref":"main"},"labels":[{"name":"patch"}]}]`}, wantErr: errNoPullRequest},
		{name: "no release label", pulls: []string{merged("1", "type:bug")}, wantErr: errLabels},
		{name: "two release labels", pulls: []string{merged("1", "patch,no-release")}, wantErr: errLabels},
		{name: "another tag format", tag: "sast/1.2.3", wantErr: errTag},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			src := fakeRepository{tag: "v1.4.1", pulls: map[string]string{}, taken: tt.taken}
			if tt.tag != "" {
				src.tag = tt.tag
			}
			for i, pulls := range tt.pulls {
				commit := string(rune('a' + i))
				src.commits = append(src.commits, commit)
				src.pulls[commit] = pulls
			}

			got, err := nextVersion(src, func(string) {})

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestCommitsSince(t *testing.T) {
	t.Chdir(t.TempDir())
	git := func(args ...string) string {
		out, err := exec.Command("git", append([]string{"-c", "user.name=test", "-c", "user.email=test@example.com", "-c", "commit.gpgsign=false"}, args...)...).CombinedOutput()
		require.NoError(t, err, string(out))
		return strings.TrimSpace(string(out))
	}
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	git("init", "-q", "-b", "main")
	git("commit", "-q", "--allow-empty", "-m", "one")
	git("tag", "v1.0.0")

	commits, err := repository{}.commitsSince("v1.0.0")
	require.NoError(t, err)
	require.Empty(t, commits)

	git("commit", "-q", "--allow-empty", "-m", "two")
	head := git("rev-parse", "HEAD")
	commits, err = repository{}.commitsSince("v1.0.0")
	require.NoError(t, err)
	require.Equal(t, []string{head}, commits)

	git("tag", "v1.0.1")
	for tag, want := range map[string]bool{"v1.0.0": true, "v1.0.1": false, "v1.0.2": false} {
		taken, err := repository{}.tagOnAnotherCommit(tag)
		require.NoError(t, err)
		require.Equal(t, want, taken, tag)
	}
	git("checkout", "-q", "v1.0.0")
	commits, err = repository{}.commitsSince("v1.0.1")
	require.NoError(t, err)
	require.Empty(t, commits, "a run for a commit that the latest release has needs no release")

	git("commit", "-q", "--allow-empty", "-m", "elsewhere")
	_, err = repository{}.commitsSince("v1.0.1")
	require.True(t, errors.Is(err, errHistory))
}
