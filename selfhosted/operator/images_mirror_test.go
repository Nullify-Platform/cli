package operator

import (
	"testing"

	"github.com/stretchr/testify/require"

	offline "github.com/nullify-platform/cli/selfhosted/bundle"
)

func TestMirroredRowsShowTheTagOfTheCopy(t *testing.T) {
	rows := []ImageRow{
		{Path: "nullify/third-party/org/tool", Tag: "2", Digest: "sha256:aa"},
		{Path: "nullify/third-party/org/tool", Tag: "2-slim", Digest: "sha256:aa"},
		{Path: "nullify/api", Tag: "1.3.0", Digest: "sha256:bb"},
	}

	got := mirroredRows(rows, []offline.Mirrored{
		{Path: "nullify/third-party/org/tool", ReleaseTag: "2", Tag: "pinned-aa", Digest: "sha256:aa", Pinned: "sha256:aa", Signatures: 1},
		{Path: "nullify/third-party/org/tool", ReleaseTag: "2-slim", Tag: "2-slim", Digest: "sha256:aa", Pinned: "sha256:aa", Unread: true},
	})

	require.Equal(t, []ImageRow{
		{Path: "nullify/third-party/org/tool", Tag: "pinned-aa", Digest: "sha256:aa", Signatures: 1},
		{Path: "nullify/third-party/org/tool", Tag: "2-slim", Digest: "sha256:aa", Unchecked: true},
		{Path: "nullify/api", Tag: "1.3.0", Digest: "sha256:bb"},
	}, got)
}
