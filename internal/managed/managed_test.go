package managed

import (
	"context"
	"os"
	"os/user"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func readFixtures(t *testing.T, names []string) []rawFile {
	t.Helper()
	files := make([]rawFile, 0, len(names))
	for _, name := range names {
		path := filepath.Join("testdata", name)
		data, err := os.ReadFile(path)
		require.NoError(t, err)
		files = append(files, rawFile{path: path, data: data})
	}
	return files
}

// withoutOrigins returns a copy of s without the origins, which TestBuild checks with Origin.
func withoutOrigins(s *Settings) *Settings {
	if s == nil {
		return nil
	}
	c := *s
	c.origins = nil
	return &c
}

func TestBuild(t *testing.T) {
	base, security, host := filepath.Join("testdata", "base.json"), filepath.Join("testdata", "10-security.json"),
		filepath.Join("testdata", "20-host.json")
	timeout := 30
	tests := []struct {
		name    string
		files   []string
		want    *Settings
		origins map[string]string
		wantErr error
	}{
		{
			name:  "no files",
			files: nil,
			want:  &Settings{origins: map[string]string{}},
		},
		{
			name:  "base file only",
			files: []string{"base.json"},
			want: &Settings{
				Host: "acme.nullify.ai", Org: "acme", MinimumVersion: "0.34.0", CABundle: "/etc/ssl/corp-ca.pem",
				Permissions: Permissions{Allow: []string{"Bash(npm test)"}, Deny: []string{"Read(./.env)"}, DefaultMode: "default"},
				Hooks: map[string][]Group{"PreToolUse": {{Matcher: "shell", Hooks: []Command{{Type: "command",
					Command: "/usr/local/bin/acme-policy-check", Timeout: &timeout}}}}},
				RequiredGuardrails:   Guardrails{PackagePolicy: true, GitHooks: []string{"pre-commit"}},
				RequiredIntegrations: []string{"claude-code"},
				Files:                []string{base},
			},
			origins: map[string]string{"host": base, "permissions.defaultMode": base, "permissions.disableBypassPermissionsMode": ""},
		},
		{
			name:  "fragments join lists without duplicates and a later file wins a single value",
			files: []string{"base.json", "10-security.json", "20-host.json"},
			want: &Settings{
				Host: "acme-eu.nullify.ai", Org: "acme", MinimumVersion: "0.34.0", CABundle: "/etc/ssl/corp-ca.pem",
				Permissions: Permissions{Allow: []string{"Bash(npm test)"}, Deny: []string{"Read(./.env)", "Read(~/.aws/**)"},
					DefaultMode: "default", DisableBypassPermissionsMode: DisableBypass},
				AllowManagedPermissionRulesOnly: true,
				Hooks: map[string][]Group{"PreToolUse": {{Matcher: "shell", Hooks: []Command{{Type: "command",
					Command: "/usr/local/bin/acme-policy-check", Timeout: &timeout}}}}},
				RequiredGuardrails: Guardrails{PackagePolicy: true, PackagePolicyUnavailable: UnavailableDeny,
					GitHooks: []string{"pre-commit", "pre-push"}},
				RequiredIntegrations: []string{"claude-code", "codex"},
				Files:                []string{base, security, host},
				Unknown:              []string{"futureKey", "permissions.futureMode"},
			},
			origins: map[string]string{"host": host, "org": base, "permissions.deny": security,
				"permissions.disableBypassPermissionsMode": security, "requiredGuardrails.gitHooks": security},
		},
		{name: "a file that does not parse", files: []string{"base.json", "broken.json"}, wantErr: ErrInvalid},
		{name: "acceptEdits with bypass modes off", files: []string{"bad-mode.json"}, wantErr: ErrInvalid},
		{name: "a value of the wrong type", files: []string{"bad-type.json"}, wantErr: ErrInvalid},
		{name: "a CA bundle with a relative path", files: []string{"bad-ca-bundle.json"}, wantErr: ErrInvalid},
		{name: "an unknown integration", files: []string{"bad-integration.json"}, wantErr: ErrInvalid},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := build(readFixtures(t, tt.files))

			require.ErrorIs(t, err, tt.wantErr)
			for key, path := range tt.origins {
				require.Equal(t, path, got.Origin(key), key)
			}
			require.Equal(t, withoutOrigins(tt.want), withoutOrigins(got))
		})
	}
}

func TestLockedMessage(t *testing.T) {
	s, err := build(readFixtures(t, []string{"base.json", "10-security.json"}))
	require.NoError(t, err)

	tests := []struct {
		key     string
		wantErr error
	}{
		{key: "host", wantErr: &LockedError{Key: "host", Path: filepath.Join("testdata", "base.json")}},
		{key: "permissions.disableBypassPermissionsMode", wantErr: &LockedError{Key: "permissions.disableBypassPermissionsMode",
			Path: filepath.Join("testdata", "10-security.json")}},
		{key: "allowManagedHooksOnly", wantErr: nil},
	}
	for _, tt := range tests {
		t.Run(tt.key, func(t *testing.T) {
			require.Equal(t, tt.wantErr, s.Locked(tt.key))
		})
	}
	require.EqualError(t, s.Locked("host"), "Your organisation manages host on this device (testdata/base.json). You cannot change it here.")
}

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	userFile := filepath.Join(dir, "managed-settings.json")
	require.NoError(t, os.WriteFile(userFile, []byte(`{"host":"acme.nullify.ai"}`), 0o644))
	userFragments := filepath.Join(dir, "managed-settings.d")
	require.NoError(t, os.Mkdir(userFragments, 0o755))

	tests := []struct {
		name    string
		paths   Paths
		present bool
		wantErr error
	}{
		{name: "nothing deployed", paths: Paths{File: filepath.Join(dir, "missing.json"), Fragments: filepath.Join(dir, "missing.d"),
			Plists: []string{filepath.Join(dir, "missing.plist")}}},
		{name: "a file that the user owns is refused", paths: Paths{File: userFile}, wantErr: ErrUnsafe},
		{name: "a fragments folder that the user owns is refused", paths: Paths{Fragments: userFragments}, wantErr: ErrUnsafe},
		{name: "a plist that the user owns is refused", paths: Paths{Plists: []string{userFile}}, wantErr: ErrUnsafe},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Load(context.Background(), tt.paths)

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.present, got.Present())
		})
	}
}

func TestPinning(t *testing.T) {
	s, err := build(readFixtures(t, []string{"base.json", "10-security.json"}))
	require.NoError(t, err)
	none, err := build(nil)
	require.NoError(t, err)
	base := filepath.Join("testdata", "base.json")
	security := filepath.Join("testdata", "10-security.json")

	hosts := []struct {
		name     string
		settings *Settings
		given    []string
		want     string
		wantErr  error
	}{
		{name: "no flag or variable uses the managed host", settings: s, given: []string{"", ""}, want: "acme.nullify.ai"},
		{name: "the same host in another form is allowed", settings: s, given: []string{"https://acme.nullify.ai", ""}, want: "acme.nullify.ai"},
		{name: "--host with another host is refused", settings: s, given: []string{"evil.nullify.ai", ""},
			wantErr: &LockedError{Key: "host", Path: base}},
		{name: "NULLIFY_HOST with another host is refused", settings: s, given: []string{"", "other.nullify.ai"},
			wantErr: &LockedError{Key: "host", Path: base}},
		{name: "no managed settings pins nothing", settings: none, given: []string{"other.nullify.ai"}, want: ""},
	}
	for _, tt := range hosts {
		t.Run(tt.name, func(t *testing.T) {
			got, err := tt.settings.PinHost(tt.given...)

			require.Equal(t, tt.wantErr, err)
			require.Equal(t, tt.want, got)
		})
	}

	orgs := []struct {
		name    string
		flag    string
		want    string
		wantErr error
	}{
		{name: "no flag uses the managed organisation", flag: "", want: "acme"},
		{name: "the same name in another case is allowed", flag: "ACME", want: "acme"},
		{name: "another organisation is refused", flag: "globex", wantErr: &LockedError{Key: "org", Path: base}},
	}
	for _, tt := range orgs {
		t.Run(tt.name, func(t *testing.T) {
			got, err := s.PinOrg(tt.flag)

			require.Equal(t, tt.wantErr, err)
			require.Equal(t, tt.want, got)
		})
	}

	modes := []struct {
		mode    string
		wantErr error
	}{
		{mode: "", wantErr: nil},
		{mode: "default", wantErr: nil},
		{mode: "acceptEdits", wantErr: &LockedError{Key: "permissions.disableBypassPermissionsMode", Path: security}},
		{mode: "plan", wantErr: &LockedError{Key: "permissions.defaultMode", Path: base}},
	}
	for _, tt := range modes {
		t.Run("mode "+tt.mode, func(t *testing.T) {
			require.Equal(t, tt.wantErr, s.CheckMode(tt.mode))
		})
	}
}

func TestDefaultPathsOnMacOSReadOnlyManagedPreferences(t *testing.T) {
	p, err := DefaultPaths("darwin")
	require.NoError(t, err)
	u, err := user.Current()
	require.NoError(t, err)

	require.Equal(t, []string{
		filepath.Join("/Library/Managed Preferences", u.Username, "ai.nullify.cli.plist"),
		"/Library/Managed Preferences/ai.nullify.cli.plist",
	}, p.Plists)
}

func TestWindowsPathsIgnoreTheEnvironment(t *testing.T) {
	tests := []struct {
		name         string
		programFiles string
		programData  string
	}{
		{name: "environment variables that point at an empty folder", programFiles: `C:\empty`, programData: `C:\empty`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("ProgramFiles", tt.programFiles)
			t.Setenv("ProgramData", tt.programData)

			p, err := DefaultPaths("windows")
			integrations, integrationsErr := DefaultIntegrationPaths("windows", `C:\Users\u`)

			require.ErrorIs(t, err, nil)
			require.ErrorIs(t, integrationsErr, nil)
			require.Equal(t, filepath.Join(`C:\Program Files`, "Nullify", "managed-settings.json"), p.File)
			require.Equal(t, filepath.Join(`C:\Program Files`, "Nullify", "managed-settings.d"), p.Fragments)
			require.Equal(t, filepath.Join(`C:\Program Files`, "ClaudeCode"), integrations.ClaudeDir)
			require.Equal(t, filepath.Join(`C:\ProgramData`, "OpenAI", "Codex", "requirements.toml"), integrations.CodexRequirements)
		})
	}
}

func TestPackageGateway(t *testing.T) {
	s := Settings{RequiredGuardrails: Guardrails{PackageGateway: "tenant.example"}}
	require.Error(t, s.validate())
	s.Permissions.DisableBypassPermissionsMode = DisableBypass
	s.RequiredGuardrails.PackagePolicy = true
	s.RequiredGuardrails.PackagePolicyUnavailable = UnavailableDeny
	require.NoError(t, s.validate())
	for _, host := range []string{"https://tenant.example", "tenant.example/path", "user@tenant.example", "-option", "example..com"} {
		s.RequiredGuardrails.PackageGateway = host
		require.Error(t, s.validate())
	}
}

func TestManagedDefaults(t *testing.T) {
	s, err := build([]rawFile{
		{"base", []byte(`{"defaults":{"host":"acme.nullify.ai","org":"acme","backend":"codex","permissionMode":"plan"}}`)},
		{"fragment", []byte(`{"defaults":{"backend":"claude-code"},"backend":"websocket"}`)},
	})
	require.NoError(t, err)
	require.Empty(t, s.Unknown)
	require.Equal(t, Defaults{Host: "acme.nullify.ai", Org: "acme", Backend: "claude-code", PermissionMode: "plan"}, s.Defaults)
	require.NoError(t, s.Locked("host"))
	require.ErrorIs(t, s.Locked("backend"), ErrLocked)
	require.Equal(t, "fragment", s.Origin("backend"))
	require.Equal(t, "base", s.Origin("defaults.org"))

	for _, tt := range []string{
		`{"defaults":{"host":"http://bad host"}}`,
		`{"defaults":{"permissionMode":"acceptEdits"}}`,
		`{"defaults":{"backend":"invalid"}}`,
		`{"backend":null}`, `{"backend":""}`, `{"backend":"adapter"}`,
		`{"backend":"codex","requiredGuardrails":{"packagePolicy":true}}`,
	} {
		t.Run(tt, func(t *testing.T) {
			_, err := build([]rawFile{{"policy", []byte(tt)}})
			require.ErrorIs(t, err, ErrInvalid)
		})
	}
}
