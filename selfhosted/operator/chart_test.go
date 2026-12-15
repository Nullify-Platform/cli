package operator

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestResolveChart(t *testing.T) {
	const published = "oci://registry.example.com/nullify/charts/nullify"
	tests := []struct {
		name         string
		ref          string
		defaultChart string
		want         chartSource
		wantErr      error
	}{
		{name: "explicit chart", ref: "/charts/nullify", defaultChart: published, want: chartSource{ref: "/charts/nullify", version: "2.0.0"}},
		{name: "default chart of the build", defaultChart: published, want: chartSource{ref: published, version: "2.0.0"}},
		{name: "no chart", wantErr: ErrNoChart},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := resolveChart(tt.ref, "2.0.0", tt.defaultChart)
			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestResolveInstalledChart(t *testing.T) {
	const mirror = "oci://registry.example.com/nullify/charts/nullify"
	tests := []struct {
		name    string
		history string
		ref     string
		want    chartSource
		wantErr error
	}{
		{name: "recorded mirror", history: `[{"status":"deployed","description":"nullify-k8s chart source: oci://registry.example.com/nullify/charts/nullify"}]`,
			want: chartSource{ref: mirror, version: "2.0.0"}},
		{name: "explicit override", ref: "/charts/nullify", want: chartSource{ref: "/charts/nullify", version: "2.0.0"}},
		{name: "deployment without source", history: `[{"status":"deployed","description":"Upgrade complete"}]`, wantErr: ErrNoChart},
		{name: "pinned version is never an implicit source", history: `[{"status":"deployed","description":"nullify-k8s chart source: oci://registry.example.com/nullify/charts/nullify:1.0.0"}]`, wantErr: ErrNoChart},
		{name: "failed revision does not determine the next source", history: `[{"status":"failed","description":"nullify-k8s chart source: oci://registry.example.com/nullify/charts/nullify"}]`, wantErr: ErrNoChart},
		{name: "userinfo is not used", history: `[{"status":"deployed","description":"nullify-k8s chart source: oci://user:password@registry.example.com/nullify/charts/nullify"}]`, wantErr: ErrNoChart},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Chdir(t.TempDir())
			fakeTools(t, []response{{match: "helm * history nullify --max 1 --output json", out: tt.history}})
			k := &kube{namespace: "nullify", release: "nullify", stderr: new(bytes.Buffer)}

			got, err := resolveInstalledChart(t.Context(), k, tt.ref, "2.0.0")

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, got)
			if tt.name == "recorded mirror" {
				require.Contains(t, k.stderr.(*bytes.Buffer).String(), "using the recorded chart source "+mirror)
			}
		})
	}
}

func TestChartDescriptionOnlyRecordsUnversionedOCI(t *testing.T) {
	tests := []struct {
		ref  string
		want []string
	}{
		{"oci://registry.example.com:5443/nullify/chart", []string{"--description", "nullify-k8s chart source: oci://registry.example.com:5443/nullify/chart"}},
		{"oci://registry.example.com/nullify/chart:1.0.0", nil},
		{"oci://registry.example.com/nullify/chart@sha256:0123", nil},
		{"oci://user:password@registry.example.com/chart", nil},
		{"oci://registry.example.com/chart?key=password", nil},
		{"oci://registry.example.com/chart#password", nil},
		{"/charts/nullify", nil},
	}
	for _, tt := range tests {
		t.Run(tt.ref, func(t *testing.T) {
			require.Equal(t, tt.want, chartDescriptionArgs(chartSource{ref: tt.ref, version: "2.0.0"}))
		})
	}
}
