package pkgpolicy

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestParseCommand(t *testing.T) {
	tests := []struct {
		name     string
		command  string
		want     []Package
		installs bool
	}{
		{name: "npm install with no version", command: "npm install lodash",
			want: []Package{{Ecosystem: EcosystemNPM, Name: "lodash"}}, installs: true},
		{name: "npm i scoped with version and flags", command: "npm i -D --registry https://r.example @types/node@20.1.0 left-pad@^1",
			want: []Package{{Ecosystem: EcosystemNPM, Name: "@types/node", Spec: "20.1.0", Version: "20.1.0"},
				{Ecosystem: EcosystemNPM, Name: "left-pad", Spec: "^1"}}, installs: true},
		{name: "npm alias", command: "npm add react-old@npm:react@17.0.2",
			want: []Package{{Ecosystem: EcosystemNPM, Name: "react", Spec: "17.0.2", Version: "17.0.2"}}, installs: true},
		{name: "npm install from the manifest", command: "npm install", installs: false},
		{name: "npm ci", command: "npm ci", installs: false},
		{name: "pnpm add after cd", command: "cd web && pnpm add zod@3.22.4",
			want: []Package{{Ecosystem: EcosystemNPM, Name: "zod", Spec: "3.22.4", Version: "3.22.4"}}, installs: true},
		{name: "yarn add with tag", command: "yarn add next@canary",
			want: []Package{{Ecosystem: EcosystemNPM, Name: "next", Spec: "canary"}}, installs: true},
		{name: "npm git source", command: "npm install github:evil/pkg",
			want: []Package{{Ecosystem: EcosystemNPM, Name: "github:evil/pkg", Problem: problemNotRegistry}}, installs: true},
		{name: "npm local folder", command: "npm install ./packages/ui", installs: false},
		{name: "pip pinned and extras", command: "pip install 'requests[socks]==2.31.0' flask",
			want: []Package{{Ecosystem: EcosystemPyPI, Name: "requests", Spec: "==2.31.0", Version: "2.31.0"},
				{Ecosystem: EcosystemPyPI, Name: "flask"}}, installs: true},
		{name: "pip requirements file only", command: "pip3 install -r requirements.txt", installs: false},
		{name: "python -m pip", command: "python3 -m pip install --user 'django>=4,<5'",
			want: []Package{{Ecosystem: EcosystemPyPI, Name: "django", Spec: ">=4,<5"}}, installs: true},
		{name: "pip with the pytorch index", command: "pip install torch==2.3.0 --index-url https://download.pytorch.org/whl/cu121",
			want: []Package{{Ecosystem: EcosystemPyTorch, Name: "torch", Spec: "==2.3.0", Version: "2.3.0"}}, installs: true},
		{name: "uv add", command: "uv add httpx",
			want: []Package{{Ecosystem: EcosystemPyPI, Name: "httpx"}}, installs: true},
		{name: "uv pip install", command: "uv pip install rich==13.7.1",
			want: []Package{{Ecosystem: EcosystemPyPI, Name: "rich", Spec: "==13.7.1", Version: "13.7.1"}}, installs: true},
		{name: "poetry add caret", command: "poetry add pendulum@^2.0.5",
			want: []Package{{Ecosystem: EcosystemPyPI, Name: "pendulum", Spec: "^2.0.5"}}, installs: true},
		{name: "conda install with channel", command: "conda install -c conda-forge numpy=1.26 scipy==1.11.4",
			want: []Package{{Ecosystem: EcosystemConda, Name: "numpy", Spec: "=1.26"},
				{Ecosystem: EcosystemConda, Name: "scipy", Spec: "==1.11.4", Version: "1.11.4"}}, installs: true},
		{name: "go install", command: "go install golang.org/x/tools/gopls@v0.15.0",
			want: []Package{{Ecosystem: EcosystemGo, Name: "golang.org/x/tools/gopls", Spec: "v0.15.0", Version: "v0.15.0"}}, installs: true},
		{name: "go install local", command: "go install ./cmd/cli", installs: false},
		{name: "cargo add", command: "cargo add serde@1.0.200",
			want: []Package{{Ecosystem: EcosystemCargo, Name: "serde", Spec: "1.0.200", Version: "1.0.200"}}, installs: true},
		{name: "gem install with version flag", command: "gem install rails -v 7.1.3",
			want: []Package{{Ecosystem: EcosystemGem, Name: "rails", Spec: "7.1.3", Version: "7.1.3"}}, installs: true},
		{name: "sudo env wrapper", command: "sudo -E env CI=1 npm install -g typescript@5.4.5",
			want: []Package{{Ecosystem: EcosystemNPM, Name: "typescript", Spec: "5.4.5", Version: "5.4.5"}}, installs: true},
		{name: "sh -c script", command: `bash -c "pip install requests"`,
			want: []Package{{Ecosystem: EcosystemPyPI, Name: "requests"}}, installs: true},
		{name: "name from a variable", command: "npm install $PKG",
			want: []Package{{Ecosystem: EcosystemNPM, Name: "(a name made when the command runs)", Problem: problemDynamic}}, installs: true},
		{name: "not an install", command: "go test ./...", installs: false},
		{name: "unparsed install", command: "npm install lodash $(",
			want: []Package{{Name: "npm install lodash $(", Problem: problemUnparsed}}, installs: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, installs := ParseCommand(tt.command)

			require.Equal(t, tt.installs, installs)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestParseSpec(t *testing.T) {
	tests := []struct {
		spec    string
		want    Package
		wantErr error
	}{
		{spec: "npm:lodash@4.17.21", want: Package{Ecosystem: EcosystemNPM, Name: "lodash", Spec: "4.17.21", Version: "4.17.21"}},
		{spec: "npm:@types/node", want: Package{Ecosystem: EcosystemNPM, Name: "@types/node"}},
		{spec: "pypi:requests@2.31.0", want: Package{Ecosystem: EcosystemPyPI, Name: "requests", Spec: "==2.31.0", Version: "2.31.0"}},
		{spec: "pip:requests==2.31.0", want: Package{Ecosystem: EcosystemPyPI, Name: "requests", Spec: "==2.31.0", Version: "2.31.0"}},
		{spec: "cargo:serde@1.0.0", want: Package{Ecosystem: EcosystemCargo, Name: "serde", Spec: "1.0.0", Version: "1.0.0"}},
		{spec: "lodash", wantErr: ErrInvalidSpec},
		{spec: "maven:junit@4", wantErr: ErrUnknownEcosystem},
	}
	for _, tt := range tests {
		t.Run(tt.spec, func(t *testing.T) {
			got, err := ParseSpec(tt.spec)

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestVersionRanges(t *testing.T) {
	versions := []string{"0.9.0", "1.0.0", "1.2.3", "1.2.9", "1.3.0", "1.9.9", "2.0.0-beta.1", "2.0.0", "2.1.0", "3.0.0rc1"}
	tests := []struct {
		eco       Ecosystem
		spec      string
		preferred string
		want      string
	}{
		{eco: EcosystemNPM, spec: "^1.2.3", preferred: "2.1.0", want: "1.9.9"},
		{eco: EcosystemNPM, spec: "~1.2.3", preferred: "2.1.0", want: "1.2.9"},
		{eco: EcosystemNPM, spec: "1.x", preferred: "2.1.0", want: "1.9.9"},
		{eco: EcosystemNPM, spec: ">=1.0.0 <1.3", preferred: "2.1.0", want: "1.2.9"},
		{eco: EcosystemNPM, spec: "^2", preferred: "2.1.0", want: "2.1.0"},
		{eco: EcosystemNPM, spec: "^0.9.0 || ^1.0.0", preferred: "2.1.0", want: "1.9.9"},
		{eco: EcosystemNPM, spec: "1.0.0 - 1.2", preferred: "2.1.0", want: "1.2.9"},
		{eco: EcosystemPyPI, spec: ">=1.2,<2", preferred: "2.1.0", want: "1.9.9"},
		{eco: EcosystemPyPI, spec: "~=1.2.3", preferred: "2.1.0", want: "1.2.9"},
		{eco: EcosystemPyPI, spec: "==1.2.*", preferred: "2.1.0", want: "1.2.9"},
		{eco: EcosystemPyPI, spec: "!=2.1.0", preferred: "2.1.0", want: "2.0.0"},
		{eco: EcosystemPyPI, spec: "^1.2", preferred: "2.1.0", want: "1.9.9"},
		{eco: EcosystemConda, spec: "=1.2", preferred: "2.1.0", want: "1.2.9"},
		{eco: EcosystemPyPI, spec: ">5", preferred: "2.1.0", want: ""},
	}
	for _, tt := range tests {
		t.Run(string(tt.eco)+" "+tt.spec, func(t *testing.T) {
			r, ok := rangeFor(tt.eco, tt.spec)
			require.True(t, ok)

			got, _ := r.pick(versions, tt.preferred)

			require.Equal(t, tt.want, got)
		})
	}
}
