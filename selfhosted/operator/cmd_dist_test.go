package operator

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/selfhosted/trust"
)

func TestNoReleaseKeyErrorHint(t *testing.T) {
	err := noReleaseKeyError(trust.ErrNoReleaseKeys, "")
	require.ErrorIs(t, err, trust.ErrNoReleaseKeys)
	require.ErrorContains(t, err, "accepts no self-hosted release")
	require.ErrorContains(t, err, "Ask your Nullify contact when they open")
	require.NotContains(t, err.Error(), "--chart", "the message names no way around the signature check")
	require.NotContains(t, err.Error(), "release-key-file")

	err = noReleaseKeyError(trust.ErrNoReleaseKeys, "./chart")
	require.ErrorIs(t, err, trust.ErrNoReleaseKeys)
	require.NotContains(t, err.Error(), "pass --chart")
	require.ErrorContains(t, err, "signed release index")
}
