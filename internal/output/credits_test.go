package output

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCredits(t *testing.T) {
	for _, tt := range []struct {
		name         string
		microcredits int64
		want         string
	}{
		{name: "zero", microcredits: 0, want: "0 credits"},
		{name: "a negative amount", microcredits: -5, want: "0 credits"},
		{name: "below a hundredth", microcredits: 9_999, want: "<0.01 credits"},
		{name: "a hundredth", microcredits: 10_000, want: "0.01 credits"},
		{name: "one", microcredits: 1_000_000, want: "1 credit"},
		{name: "one decimal", microcredits: 4_200_000, want: "4.2 credits"},
		{name: "two decimals, rounded", microcredits: 1_254_999, want: "1.25 credits"},
		{name: "just below 100", microcredits: 99_990_000, want: "99.99 credits"},
		{name: "whole credits from 100", microcredits: 420_400_000, want: "420 credits"},
		{name: "thousands", microcredits: 12_345_678_000_000, want: "12,345,678 credits"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, Credits(tt.microcredits))
		})
	}
}
