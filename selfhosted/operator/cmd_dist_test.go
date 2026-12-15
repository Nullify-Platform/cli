package operator

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/selfhosted/trust"
)

func TestNoReleaseKeyErrorHint(t *testing.T) {
	err := noReleaseKeyError(trust.ErrNoReleaseKeys, "")
	require.ErrorIs(t, err, trust.ErrNoReleaseKeys)
	require.ErrorContains(t, err, "pass --chart")

	err = noReleaseKeyError(trust.ErrNoReleaseKeys, "./chart")
	require.ErrorIs(t, err, trust.ErrNoReleaseKeys)
	require.NotContains(t, err.Error(), "pass --chart")
	require.ErrorContains(t, err, "signed release index")
}
