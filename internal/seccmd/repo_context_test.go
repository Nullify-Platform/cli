package seccmd

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const enrolledRepo = `{"repositories":[{"owner":"demo","repository":"project","repositoryId":"17","isEnrolled":true,"defaultBranch":"main"}]}`

func TestRepoNetworkNavigation(t *testing.T) {
	f := &fakeAPI{routes: []route{
		ok("GET", "/admin/repositories", enrolledRepo),
		ok("GET", "/context/repositories/17", `{"repository":{"contextSummary":{"technicalSummary":"Payment processing","reasoning":"hidden"},"projects":[{"name":"API","languages":["Go"],"description":"Checkout API","pathPrefix":"api"}],"cloudAccounts":[{"accountId":"demo-prod"},{"accountId":"demo-prod"},{"accountId":"../invalid"}],"secretsSurface":[{"name":"hidden"}]}}`),
		ok("GET", "/context/cloud-recon/accounts/demo-prod/overview", `{"overview":{"accountId":"demo-prod","discoveryCompleteness":"partial","metadata":{"completedAt":"2026-12-01"},"exposure":{"criticalNetworkExposureCount":0,"publicDataStoreCount":2},"summary":"hidden"}}`),
	}}
	ctx := t.Context()
	s := f.service("demo/project", "")
	res, err := s.repositoryContext(ctx, "")
	require.NoError(t, err)
	require.Equal(t, []string{"GET /admin/repositories", "GET /context/repositories/17"}, f.calls)
	require.Len(t, res.Work.Items, 3)
	require.Contains(t, res.Text, "Payment processing")
	require.NotContains(t, res.Text, "hidden")
	detail, err := res.Work.Items[2].Open(ctx)
	require.NoError(t, err)
	require.Contains(t, detail, "Go")
	require.Len(t, f.calls, 2)
	page, err := res.Work.Items[1].Browse(ctx)
	require.NoError(t, err)
	require.Len(t, f.calls, 3)
	require.Contains(t, page.Scope, "partial")
	require.Contains(t, page.Scope, "2026-12-01")
	require.Equal(t, "0", page.Items[0].Status)
	require.Equal(t, "2", page.Items[1].Status)
	require.Equal(t, "?", page.Items[2].Status)
	require.NotContains(t, page.Text, "hidden")
	_, err = page.Load(ctx, 1, "")
	require.NoError(t, err)
	require.Equal(t, f.calls[2], f.calls[3])
}

func TestSingleContextScope(t *testing.T) {
	ctx := t.Context()
	f := &fakeAPI{routes: []route{
		ok("GET", "/admin/repositories", enrolledRepo),
		ok("GET", "/context/repositories/17", `{"repository":{"isInitializedOnly":true,"description":"identity only"}}`),
		ok("GET", "/context/cloud-recon/accounts/abc/overview", `{"overview":{"accountId":"other","exposure":{}}}`),
	}}
	for _, bad := range []string{"", "*", "../bad", "repo other", "owner/", "https://example.invalid", "x?sig=key"} {
		_, err := RepositoryContext(ctx, f.client(), bad)
		require.ErrorIs(t, err, ErrUsage)
		_, err = CloudNetwork(ctx, f.client(), bad)
		require.ErrorIs(t, err, ErrUsage)
	}
	require.Empty(t, f.calls)
	_, err := RepositoryContext(ctx, f.client(), "other/project")
	require.ErrorIs(t, err, ErrUsage)
	require.Len(t, f.calls, 1)
	v, err := RepositoryContext(ctx, f.client(), "Demo/project")
	require.NoError(t, err)
	require.Empty(t, v.work.Items)
	require.NotContains(t, string(v.Data), "identity only")
	_, err = CloudNetwork(ctx, f.client(), "abc")
	require.ErrorIs(t, err, ErrUnreadableResponse)
}

type snapshotTransport func(*http.Request) (*http.Response, error)

func (fn snapshotTransport) RoundTrip(req *http.Request) (*http.Response, error) { return fn(req) }

func TestRepositorySnapshot(t *testing.T) {
	ctx := t.Context()
	const host = "https://bucket.s3.ap-southeast-2.amazonaws.com"
	const query = "?X-Amz-Signature=hidden"
	calls := 0
	status := http.StatusOK
	body := `{"repoContext":{"description":"ok"},"commitSha":"123456a"}`
	transport := snapshotTransport(func(req *http.Request) (*http.Response, error) {
		calls++
		require.Empty(t, req.Header.Get("Authorization"))
		require.Empty(t, req.Header.Get("Cookie"))
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{"Location": {"https://example.invalid"}}}, nil
	})
	for _, raw := range []string{host, "https://other.invalid/" + query, "http://bucket.s3.amazonaws.com/" + query, host + ".example.invalid/" + query, "https://user:pass@s3.amazonaws.com/" + query} {
		_, err := readSnapshot(ctx, raw, false, transport)
		require.ErrorIs(t, err, ErrUnreadableResponse)
		require.NotContains(t, err.Error(), "hidden")
	}
	require.Zero(t, calls)
	data, err := readSnapshot(ctx, host+"/object"+query, false, transport)
	require.NoError(t, err)
	require.Equal(t, "ok", value(data.Repository.Description))
	require.Equal(t, "123456a", data.Commit)
	body = "{}"
	_, err = readSnapshot(ctx, host+"/object"+query, false, transport)
	require.ErrorIs(t, err, ErrUnreadableResponse)
	status = http.StatusFound
	_, err = readSnapshot(ctx, host+"/object"+query, false, transport)
	require.ErrorIs(t, err, ErrUnreadableResponse)
	require.NotContains(t, err.Error(), "hidden")
	require.Equal(t, 3, calls)
}

func TestRepositorySnapshotOfSelfHostedInstall(t *testing.T) {
	ctx := t.Context()
	calls := 0
	status := http.StatusOK
	transport := snapshotTransport(func(req *http.Request) (*http.Response, error) {
		calls++
		require.Empty(t, req.Header.Get("Authorization"))
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(`{"repoContext":{"description":"ok"}}`)), Header: http.Header{"Location": {"https://example.invalid"}}}, nil
	})

	for _, raw := range []string{
		"https://nullify.example.com/storage/object?X-Amz-Signature=hidden",
		"https://account.blob.core.windows.net/container/object?sig=hidden",
		"https://storage.googleapis.com/bucket/object?X-Goog-Signature=hidden",
		"https://minio.example.com:9000/bucket/object?X-Amz-Signature=hidden",
	} {
		data, err := readSnapshot(ctx, raw, true, transport)
		require.NoError(t, err)
		require.Equal(t, "ok", value(data.Repository.Description))
		_, err = readSnapshot(ctx, raw, false, transport)
		require.ErrorIs(t, err, ErrUnreadableResponse)
	}
	require.Equal(t, 4, calls)

	for _, raw := range []string{"http://nullify.example.com/object?sig=hidden", "https://user:pass@nullify.example.com/object", "https:///object", "/object"} {
		_, err := readSnapshot(ctx, raw, true, transport)
		require.ErrorIs(t, err, ErrUnreadableResponse)
		require.NotContains(t, err.Error(), "hidden")
	}
	require.Equal(t, 4, calls)

	status = http.StatusFound
	_, err := readSnapshot(ctx, "https://nullify.example.com/object?sig=hidden", true, transport)
	require.ErrorIs(t, err, ErrUnreadableResponse)
	require.Equal(t, 5, calls)
}
