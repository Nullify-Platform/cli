package main

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestJSONTag(t *testing.T) {
	tests := []struct {
		name     string
		goType   string
		required bool
		nullable bool
		want     string
	}{
		{name: "required list", goType: "[]string", required: true, want: "`json:\"f\"`"},
		{name: "optional list", goType: "[]string", want: "`json:\"f,omitzero\"`"},
		{name: "required nullable list", goType: "[]string", required: true, nullable: true, want: "`json:\"f,omitzero\"`"},
		{name: "optional map", goType: "map[string]string", want: "`json:\"f,omitzero\"`"},
		{name: "required string", goType: "string", required: true, want: "`json:\"f\"`"},
		{name: "optional string", goType: "*string", want: "`json:\"f,omitempty\"`"},
		{name: "optional object", goType: "*models.Policy", want: "`json:\"f,omitempty\"`"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, jsonTag("f", tt.goType, tt.required, tt.nullable))
		})
	}
}
