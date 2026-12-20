package firewallcache

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/stretchr/testify/require"
)

func TestFetchCachesAndRespectsBypass(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("NULLIFY_FIREWALL_NO_CACHE", "")

	client := &api.Client{
		BaseURL:       "https://api.acme.nullify.ai",
		DefaultParams: map[string]string{"githubOwner": "acme"},
	}

	var calls atomic.Int32
	fetch := func(context.Context) (string, error) {
		calls.Add(1)
		return "v1", nil
	}

	got, err := Fetch(t.Context(), "test", 4096, client, func(s string) bool { return s != "" }, fetch)
	require.NoError(t, err)
	require.Equal(t, "v1", got)
	require.Equal(t, int32(1), calls.Load())

	got, err = Fetch(t.Context(), "test", 4096, client, func(s string) bool { return s != "" }, fetch)
	require.NoError(t, err)
	require.Equal(t, "v1", got)
	require.Equal(t, int32(1), calls.Load())

	got, err = Fetch(WithNoCache(t.Context()), "test", 4096, client, func(s string) bool { return s != "" }, fetch)
	require.NoError(t, err)
	require.Equal(t, "v1", got)
	require.Equal(t, int32(2), calls.Load())
}

func TestReadExpiryAndValidator(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	client := &api.Client{BaseURL: "https://api.acme.nullify.ai"}
	path, err := Path("exp", client)
	require.NoError(t, err)

	now := time.Now().UTC()
	Write(path, "exp", "ok", now)

	val, ok := Read(path, 4096, now.Add(30*time.Second), func(s string) bool { return s == "ok" })
	require.True(t, ok)
	require.Equal(t, "ok", val)

	_, ok = Read[string](path, 4096, now.Add(DefaultTTL+time.Second), nil)
	require.False(t, ok)

	_, ok = Read(path, 4096, now.Add(time.Second), func(s string) bool { return false })
	require.False(t, ok)
}

func TestValidateOverrideReason(t *testing.T) {
	clean, err := ValidateOverrideReason("  urgent production fix  ")
	require.NoError(t, err)
	require.Equal(t, "urgent production fix", clean)

	for _, bad := range []string{"", "short", "line1\nline2", "has\x00null", strings.Repeat("a", MaxOverrideReasonLen+1)} {
		_, err := ValidateOverrideReason(bad)
		require.ErrorIs(t, err, ErrInvalidOverrideReason)
	}
}
