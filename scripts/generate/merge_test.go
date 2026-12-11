package main

import (
	"errors"
	"reflect"
	"testing"
)

func TestMergeExtraSpec(t *testing.T) {
	bundleOp := Operation{Summary: "bundle"}
	extraOp := Operation{Summary: "extra"}
	shared := Schema{Type: "object", Properties: map[string]SchemaRef{"error": {Type: "string"}}}
	changed := Schema{Type: "object", Properties: map[string]SchemaRef{"message": {Type: "string"}}}

	tests := []struct {
		name        string
		bundle      OpenAPISpec
		extra       OpenAPISpec
		wantPaths   map[string]string
		wantSkipped []string
		wantErr     error
	}{
		{
			name:      "adds a path the bundle does not have",
			bundle:    specWith(map[string]Operation{"/sast/findings": bundleOp}, nil),
			extra:     specWith(map[string]Operation{"/pkgfirewall/explain": extraOp}, map[string]Schema{"RestErrResponse": shared}),
			wantPaths: map[string]string{"/sast/findings": "bundle", "/pkgfirewall/explain": "extra"},
		},
		{
			name:        "keeps the bundle copy of a path both have",
			bundle:      specWith(map[string]Operation{"/pkgfirewall/explain": bundleOp}, map[string]Schema{"RestErrResponse": shared}),
			extra:       specWith(map[string]Operation{"/pkgfirewall/explain": extraOp}, map[string]Schema{"RestErrResponse": shared}),
			wantPaths:   map[string]string{"/pkgfirewall/explain": "bundle"},
			wantSkipped: []string{"/pkgfirewall/explain"},
		},
		{
			name:      "refuses a schema with another definition",
			bundle:    specWith(nil, map[string]Schema{"RestErrResponse": shared}),
			extra:     specWith(map[string]Operation{"/pkgfirewall/explain": extraOp}, map[string]Schema{"RestErrResponse": changed}),
			wantPaths: map[string]string{},
			wantErr:   ErrSpecConflict,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			spec := tt.bundle
			skipped, err := mergeExtraSpec(&spec, tt.extra)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("mergeExtraSpec error = %v, want %v", err, tt.wantErr)
			}
			if !reflect.DeepEqual(skipped, tt.wantSkipped) {
				t.Errorf("skipped = %v, want %v", skipped, tt.wantSkipped)
			}
			if got := summaries(spec); !reflect.DeepEqual(got, tt.wantPaths) {
				t.Errorf("paths = %v, want %v", got, tt.wantPaths)
			}
		})
	}
}

func specWith(paths map[string]Operation, schemas map[string]Schema) OpenAPISpec {
	var spec OpenAPISpec
	spec.Paths = map[string]map[string]Operation{}
	for path, op := range paths {
		spec.Paths[path] = map[string]Operation{"get": op}
	}
	spec.Components.Schemas = schemas
	return spec
}

func summaries(spec OpenAPISpec) map[string]string {
	got := map[string]string{}
	for path, methods := range spec.Paths {
		got[path] = methods["get"].Summary
	}
	return got
}
