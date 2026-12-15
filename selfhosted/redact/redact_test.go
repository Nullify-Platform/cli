package redact

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestText(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{name: "json credential field", in: `{"release":"nullify","password":"hunter2"}`, want: `{"password":"[REDACTED]","release":"nullify"}`},
		{name: "bearer header", in: "Authorization: Bearer abc.def", want: "Authorization: [REDACTED] [REDACTED]"},
		{name: "plain text", in: "release nullify is ready", want: "release nullify is ready"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, Text(tt.in))
		})
	}
}
