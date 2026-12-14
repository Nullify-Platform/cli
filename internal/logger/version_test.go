package logger

import (
	"runtime/debug"
	"testing"
)

func TestResolveVersion(t *testing.T) {
	buildInfo := func(version string) func() (*debug.BuildInfo, bool) {
		return func() (*debug.BuildInfo, bool) {
			return &debug.BuildInfo{Main: debug.Module{Version: version}}, true
		}
	}
	noBuildInfo := func() (*debug.BuildInfo, bool) { return nil, false }
	embedded := func(dep debug.Module) func() (*debug.BuildInfo, bool) {
		return func() (*debug.BuildInfo, bool) {
			return &debug.BuildInfo{Main: debug.Module{Path: "example.com/other", Version: "v9.0.0"}, Deps: []*debug.Module{&dep}}, true
		}
	}
	const cli = "github.com/nullify-platform/cli"

	tests := []struct {
		name      string
		ldflags   string
		buildInfo func() (*debug.BuildInfo, bool)
		want      string
	}{
		{name: "ldflags version wins", ldflags: "1.4.0", buildInfo: buildInfo("v1.3.0"), want: "1.4.0"},
		{name: "go install module version", buildInfo: buildInfo("v1.3.0"), want: "1.3.0"},
		{name: "go install pseudo-version", buildInfo: buildInfo("v1.3.1-0.20261119000000-abcdef123456"), want: "1.3.1-0.20261119000000-abcdef123456"},
		{name: "local build without a module version", buildInfo: buildInfo("(devel)"), want: "dev"},
		{name: "empty module version", buildInfo: buildInfo(""), want: "dev"},
		{name: "no build info", buildInfo: noBuildInfo, want: "dev"},
		{name: "an embedding binary reports this module's version", buildInfo: embedded(debug.Module{Path: cli, Version: "v1.3.1-0.20261119000000-abcdef123456"}), want: "1.3.1-0.20261119000000-abcdef123456"},
		{name: "an embedding binary with a local copy of this module", buildInfo: embedded(debug.Module{Path: cli, Version: "v0.0.0-00010101000000-000000000000", Replace: &debug.Module{Path: "../../cli"}}), want: "dev"},
		{name: "an embedding binary with a fork of this module", buildInfo: embedded(debug.Module{Path: cli, Version: "v1.3.0", Replace: &debug.Module{Path: "example.com/fork", Version: "v1.3.2"}}), want: "1.3.2"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := resolveVersion(tt.ldflags, tt.buildInfo); got != tt.want {
				t.Errorf("resolveVersion() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestVersionIsNeverEmpty(t *testing.T) {
	if Version == "" {
		t.Fatal("Version is empty, so cobra adds no --version flag")
	}
}
