package seccmd

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"time"

	"github.com/nullify-platform/cli/internal/api/models"
)

const maxSnapshotBytes = 32 << 20

var snapshotHost = regexp.MustCompile(`^([a-z0-9.-]+\.)?s3([.-][a-z0-9-]+)?\.amazonaws\.com(\.cn)?$`)

type repoSnapshot struct {
	Repository *models.RepocontextRepoContext `json:"repoContext"`
	Commit     string                         `json:"commitSha"`
	Metadata   struct {
		Generated string `json:"generatedAt"`
	} `json:"metadata"`
}

// validSnapshotURL reports whether the CLI downloads a snapshot from u. Nullify Cloud gives signed Amazon S3 links
// only. A self-hosted install has its own object store, so any https host is valid there.
func validSnapshotURL(u *url.URL, selfHosted bool) bool {
	if u.Scheme != "https" || u.Host == "" || u.User != nil {
		return false
	}
	return selfHosted || snapshotHost.MatchString(u.Host) && u.Query().Get("X-Amz-Signature") != ""
}

// readSnapshot downloads the snapshot at raw without the Nullify token and without following a redirect. A nil
// transport is http.DefaultTransport, which trusts the configured CA bundle.
func readSnapshot(ctx context.Context, raw string, selfHosted bool, transport http.RoundTripper) (*repoSnapshot, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil || !validSnapshotURL(req.URL, selfHosted) {
		return nil, fmt.Errorf("%w: invalid repository snapshot URL", ErrUnreadableResponse)
	}
	client := http.Client{
		Transport: transport, Timeout: 25 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("%w: repository snapshot download failed", ErrUnreadableResponse)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: repository snapshot HTTP %d", ErrUnreadableResponse, resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxSnapshotBytes+1))
	if err != nil || len(data) > maxSnapshotBytes {
		return nil, fmt.Errorf("%w: cannot read repository snapshot within 32 MiB", ErrUnreadableResponse)
	}
	var envelope repoSnapshot
	if json.Unmarshal(data, &envelope) != nil || envelope.Repository == nil {
		return nil, fmt.Errorf("%w: invalid repository snapshot", ErrUnreadableResponse)
	}
	return &envelope, nil
}
