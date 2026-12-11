package cmd

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestExpiryFields(t *testing.T) {
	tests := []struct {
		name string
		zone *time.Location
		unix int64
		want map[string]any
	}{
		{name: "utc", zone: time.UTC, unix: 1796891407,
			want: map[string]any{"expires_at": int64(1796891407), "expires": "2026-12-10T08:30:07Z"}},
		{name: "local time with an offset", zone: time.FixedZone("AEDT", 11*3600), unix: 1796891407,
			want: map[string]any{"expires_at": int64(1796891407), "expires": "2026-12-10T19:30:07+11:00"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			original := time.Local
			time.Local = tt.zone
			t.Cleanup(func() { time.Local = original })

			require.Equal(t, tt.want, expiryFields(tt.unix))
		})
	}
}
