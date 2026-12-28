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

	wider := Schema{Type: "object", Properties: map[string]SchemaRef{"error": {Type: "string", Description: "Updated description"}, "toolCall": {Type: "string"}}}
	required := wider
	required.Required = []string{"toolCall"}

	tests := []struct {
		name        string
		bundle      OpenAPISpec
		extra       OpenAPISpec
		wantPaths   map[string]string
		wantSkipped []string
		wantSchemas map[string]Schema
		wantErr     error
	}{
		{
			name:        "adds a path the bundle does not have",
			bundle:      specWith(map[string]Operation{"/sast/findings": bundleOp}, nil),
			extra:       specWith(map[string]Operation{"/pkgfirewall/explain": extraOp}, map[string]Schema{"RestErrResponse": shared}),
			wantPaths:   map[string]string{"/sast/findings": "bundle", "/pkgfirewall/explain": "extra"},
			wantSchemas: map[string]Schema{"RestErrResponse": shared},
		},
		{
			name:        "keeps the bundle copy of a path both have",
			bundle:      specWith(map[string]Operation{"/pkgfirewall/explain": bundleOp}, map[string]Schema{"RestErrResponse": shared}),
			extra:       specWith(map[string]Operation{"/pkgfirewall/explain": extraOp}, map[string]Schema{"RestErrResponse": shared}),
			wantPaths:   map[string]string{"/pkgfirewall/explain": "bundle"},
			wantSkipped: []string{"/pkgfirewall/explain"},
			wantSchemas: map[string]Schema{"RestErrResponse": shared},
		},
		{
			name:        "takes the extra copy of a schema that adds an optional property",
			bundle:      specWith(nil, map[string]Schema{"ActionItem": shared}),
			extra:       specWith(map[string]Operation{"/pkgfirewall/explain": extraOp}, map[string]Schema{"ActionItem": wider}),
			wantPaths:   map[string]string{"/pkgfirewall/explain": "extra"},
			wantSchemas: map[string]Schema{"ActionItem": wider},
		},
		{
			name:        "keeps the bundle copy of a schema that adds an optional property",
			bundle:      specWith(nil, map[string]Schema{"ActionItem": wider}),
			extra:       specWith(nil, map[string]Schema{"ActionItem": shared}),
			wantPaths:   map[string]string{},
			wantSchemas: map[string]Schema{"ActionItem": wider},
		},
		{
			name:        "takes the extra copy of an enum that adds a value",
			bundle:      specWith(nil, map[string]Schema{"Kind": {Type: "string", Enum: []string{"A"}}}),
			extra:       specWith(nil, map[string]Schema{"Kind": {Type: "string", Enum: []string{"A", "B"}}}),
			wantPaths:   map[string]string{},
			wantSchemas: map[string]Schema{"Kind": {Type: "string", Enum: []string{"A", "B"}}},
		},
		{
			name:        "refuses a schema that adds a required property",
			bundle:      specWith(nil, map[string]Schema{"ActionItem": shared}),
			extra:       specWith(nil, map[string]Schema{"ActionItem": required}),
			wantPaths:   map[string]string{},
			wantSchemas: map[string]Schema{"ActionItem": shared},
			wantErr:     ErrSpecConflict,
		},
		{
			name:        "refuses a string that becomes an enum",
			bundle:      specWith(nil, map[string]Schema{"Kind": {Type: "string"}}),
			extra:       specWith(nil, map[string]Schema{"Kind": {Type: "string", Enum: []string{"A"}}}),
			wantPaths:   map[string]string{},
			wantSchemas: map[string]Schema{"Kind": {Type: "string"}},
			wantErr:     ErrSpecConflict,
		},
		{
			name:        "refuses a schema with another definition",
			bundle:      specWith(nil, map[string]Schema{"RestErrResponse": shared}),
			extra:       specWith(map[string]Operation{"/pkgfirewall/explain": extraOp}, map[string]Schema{"RestErrResponse": changed}),
			wantPaths:   map[string]string{},
			wantSchemas: map[string]Schema{"RestErrResponse": shared},
			wantErr:     ErrSpecConflict,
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
			if !reflect.DeepEqual(spec.Components.Schemas, tt.wantSchemas) {
				t.Errorf("schemas = %v, want %v", spec.Components.Schemas, tt.wantSchemas)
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

func TestCreditSchemaReplacement(t *testing.T) {
	prior := Schema{Properties: map[string]SchemaRef{"dailyCents": {Type: "integer"}}, Required: []string{"dailyCents"}}
	next := Schema{Properties: map[string]SchemaRef{"dailyMicrocredits": {Type: "integer", Format: "int64"}}, Required: []string{"dailyMicrocredits"}}
	if !replacesCreditLimits("EndpointsUserAISpendBySource", next, prior) || prior.Required[0] != "dailyCents" {
		t.Fatal("expected replacement without modifying the bundle")
	}
	if replacesCreditLimits("Unrelated", next, prior) {
		t.Fatal("accepted an unrelated schema")
	}
	next.Properties["dailyMicrocredits"] = SchemaRef{Type: "string"}
	if replacesCreditLimits("EndpointsUserAISpendBySource", next, prior) {
		t.Fatal("accepted a non-integer amount")
	}
}
