package gitfirewall

import (
	"bufio"
	"context"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestLargeGitInspection(t *testing.T) {
	dir, _, _, base := historyFixture(t)
	git := func(input string, args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), "git", append([]string{"-C", dir, "-c", "user.name=Tester"}, args...)...)
		cmd.Stdin = strings.NewReader(input)
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, string(out))
		return strings.TrimSpace(string(out))
	}
	p := offPolicy()
	p.Dependencies, p.Secrets = Block, Block
	never := func(context.Context, []Change) ([]Finding, error) {
		t.Fatal("unexpected checker call")
		return nil, nil
	}
	require.False(t, p.EvaluateStaged(t.Context(), dir, never, never).Blocked)

	content := strings.Repeat("a", 96<<10)
	oid := git(content, "hash-object", "-w", "--stdin")
	last := git("last", "hash-object", "-w", "--stdin")
	var index strings.Builder
	for i := range 1600 {
		fmt.Fprintf(&index, "100644 %s\tfile%04d\n", oid, i)
	}
	fmt.Fprintf(&index, "100644 %s\tz\n", last)
	git(index.String(), "update-index", "--index-info")
	tree := git("", "write-tree")
	tip := git("", "commit-tree", tree, "-p", base, "-m", "large commit")
	git("", "tag", "-a", "-m", "large tag", "large", tip)
	tag := git("", "rev-parse", "refs/tags/large")
	updates := []Update{{Old: base, New: tag, Ref: "refs/tags/large"}}

	tagSize := git("", "cat-file", "-s", tag)
	t.Run("batch byte limits", func(t *testing.T) {
		r := repository{dir: dir}
		ids := []string{oid, last}
		payload := len(content) + len("last")
		blobs, err := r.objects(t.Context(), "blob", ids, payload)
		require.NoError(t, err)
		require.Equal(t, "last", string(blobs[last]))
		blobs, err = r.objects(t.Context(), "blob", ids, payload-1)
		require.ErrorIs(t, err, errLimit)
		require.Nil(t, blobs)

		size, err := strconv.Atoi(tagSize)
		require.NoError(t, err)
		framed := len(fmt.Sprintf("%s tag %d\n", tag, size)) + size + 1
		_, err = r.objects(t.Context(), "tag", []string{tag}, framed)
		require.NoError(t, err)
		_, err = r.objects(t.Context(), "tag", []string{tag}, framed-1)
		require.ErrorIs(t, err, errLimit)
	})

	for _, staged := range []bool{true, false} {
		var calls []string
		check := func(rule string) Check {
			return func(_ context.Context, changes []Change) ([]Finding, error) {
				calls = append(calls, rule)
				if staged {
					require.Len(t, changes, 1601)
				} else {
					require.Len(t, changes, 1603)
					require.Equal(t, "COMMIT_EDITMSG", changes[1601].Path)
					require.Equal(t, "large commit\n", string(changes[1601].After))
					require.Equal(t, "TAG_EDITMSG", changes[1602].Path)
					require.Contains(t, string(changes[1602].After), "large tag")
				}
				require.Equal(t, content, string(changes[0].After))
				for i, change := range changes[:1600] {
					require.Equal(t, fmt.Sprintf("file%04d", i), change.Path)
					require.Equal(t, oid, change.NewOID)
					require.Len(t, change.After, len(content))
				}
				require.Equal(t, "z", changes[1600].Path)
				require.Equal(t, "last", string(changes[1600].After))
				if rule == "secrets" {
					return []Finding{{rule, "last file"}}, nil
				}
				return nil, nil
			}
		}
		var d Decision
		if staged {
			d = p.EvaluateStaged(t.Context(), dir, check("secrets"), check("dependencies"))
		} else {
			d = p.Evaluate(t.Context(), dir, "", updates, check("secrets"), check("dependencies"))
		}
		require.Equal(t, []string{"dependencies", "secrets"}, calls)
		require.True(t, d.Blocked)
		require.Equal(t, []string{"secrets"}, d.BlockedRules)
	}

	large := git(strings.Repeat("b", 180<<10), "hash-object", "-w", "--stdin")
	git(strings.ReplaceAll(index.String(), oid, large), "update-index", "--index-info")
	d := p.EvaluateStaged(t.Context(), dir, never, never)
	require.True(t, d.Blocked)
	require.False(t, d.OverridableOnly)
	require.Equal(t, []string{"incomplete"}, d.BlockedRules)
}

func TestBlobBudgets(t *testing.T) {
	objects := map[string][]byte{"a": []byte("abc"), "b": []byte("de")}
	changes := []Change{{OldOID: "a", NewOID: "b"}, {NewOID: "a"}}
	require.NoError(t, attachBlobs(changes, objects, 5, 8))
	require.ErrorIs(t, attachBlobs(changes, objects, 4, 8), errLimit)
	require.ErrorIs(t, attachBlobs(changes, objects, 5, 7), errLimit)
	delete(objects, "b")
	require.ErrorIs(t, attachBlobs(changes, objects, 5, 8), errHistory)
}

func TestObjectStreamErrors(t *testing.T) {
	const empty = "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
	const first = empty + " blob 0\n\n"
	next := "f" + empty[1:]
	for _, tail := range []string{
		"", first, next + " missing\n", next + " tag 0\n\n",
		next + " blob 2\na", next + " blob 1\na!", next + " blob 1\na\n",
	} {
		reader := bufio.NewReader(strings.NewReader(first + tail))
		require.ErrorIs(t, readObjects(t.Context(), reader, "blob", []string{empty, next}, 2, map[string][]byte{}), errHistory)
	}
	read := func(ctx context.Context, data string) error {
		return readObjects(ctx, bufio.NewReader(strings.NewReader(data)), "blob", []string{empty}, maxScanBytes, map[string][]byte{})
	}
	require.NoError(t, read(t.Context(), first))
	require.ErrorIs(t, read(t.Context(), first+"extra"), errHistory)
	require.ErrorIs(t, read(t.Context(), fmt.Sprintf("%s blob %d\n", empty, maxChangeBytes+1)), errLimit)
	ctx, cancel := context.WithTimeout(t.Context(), -time.Second)
	defer cancel()
	require.ErrorIs(t, read(ctx, first), errHistory)
}
