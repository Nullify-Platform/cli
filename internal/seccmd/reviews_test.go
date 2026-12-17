package seccmd

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestReviewInbox(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	t.Setenv("GH_HOST", "git.example")
	service := New(Deps{})
	ctx := context.Background()
	_, err := service.Inbox(ctx, "reviews")
	require.ErrorContains(t, err, "install GitHub CLI")
	for _, line := range []string{"reviews --team test", "reviews --limit 101", "reviews --page 101", "reviews --page 0", "reviews other"} {
		_, err := service.Inbox(ctx, line)
		require.ErrorIs(t, err, ErrUsage)
	}
	const fixture = `#!/bin/sh
[ "$GH_PROMPT_DISABLED" = 1 ] || exit 1
case "$*" in
"api --hostname git.example -X GET search/issues -f q=is:pr is:open review-requested:@me -f sort=updated -f order=desc -F page=1 -F per_page=1")
echo '{"total_count":2,"items":[{"user":{"login":"nullify[bot]"},"title":"Autofix\\u001b[31m","html_url":"https://git.example/team/repo/pull/42"}]}' ;;
*"page=2 -F per_page=1")
echo '{"total_count":2,"incomplete_results":true,"items":[{"user":{"login":"dev"},"title":"Refactor","draft":true,"html_url":"https://git.example/org/lib/pull/8"}]}' ;;
*) echo "private failure" >&2; exit 1 ;;
esac
`
	require.NoError(t, os.WriteFile(filepath.Join(dir, "gh"), []byte(fixture), 0700))
	got, err := service.Inbox(ctx, "reviews --limit 1")
	require.NoError(t, err)
	require.True(t, got.Work.More)
	require.NotContains(t, got.Text, "\x1b")
	require.Contains(t, got.Text, "team/repo#42")
	require.Contains(t, got.Text, "@nullify[bot]")
	next, err := got.Work.Load(ctx, 2, "")
	require.NoError(t, err)
	require.False(t, next.More)
	require.Contains(t, next.Scope, "partial")
	detail, err := next.Items[0].Open(ctx)
	require.NoError(t, err)
	require.Contains(t, detail, "@dev · draft")
	require.Contains(t, detail, "org/lib/pull/8")
	_, err = ListReviews(ctx, Page{1, 10})
	require.ErrorContains(t, err, "gh auth status")
	require.NotContains(t, err.Error(), "private failure")
}
