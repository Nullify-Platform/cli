// Package managed reads the managed settings that an organisation deploys to a device with MDM or configuration
// management, see docs/managed-settings.md. A user can override values in defaults.
package managed

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/nullify-platform/cli/internal/lib"
	"github.com/nullify-platform/cli/internal/sessions"
)

var managerName = regexp.MustCompile("^[a-z][a-z0-9-]{0,31}$")

// maxFileBytes is the largest managed settings file that Load reads.
const maxFileBytes = 1 << 20

// plistTimeout bounds the conversion of a managed preferences file.
const plistTimeout = 10 * time.Second

// Values of the settings.
const (
	// DisableBypass is the value of permissions.disableBypassPermissionsMode that turns off the modes that skip
	// approval.
	DisableBypass = "disable"
	// UnavailableWarn, UnavailableAsk and UnavailableDeny are the values of
	// requiredGuardrails.packagePolicyUnavailable. Warn is the default.
	UnavailableWarn = "warn"
	UnavailableAsk  = "ask"
	UnavailableDeny = "deny"
)

// Integrations are the values of requiredIntegrations.
var Integrations = []string{"claude-code", "codex", "cursor", "vscode", "windsurf", "jetbrains"}

// GitHooks are the values of requiredGuardrails.gitHooks.
var GitHooks = []string{"pre-commit", "commit-msg", "pre-push"}

// Defaults apply when the user has made no choice.
type Defaults struct {
	Host           string `json:"host,omitempty"`
	Org            string `json:"org,omitempty"`
	Backend        string `json:"backend,omitempty"`
	PermissionMode string `json:"permissionMode,omitempty"`
}

// Settings are the merged managed settings of the device.
type Settings struct {
	AllowedSessionServers           []string           `json:"allowedSessionServers,omitempty"`
	Defaults                        Defaults           `json:"defaults,omitempty"`
	Backend                         string             `json:"backend,omitempty"`
	Host                            string             `json:"host,omitempty"`
	Org                             string             `json:"org,omitempty"`
	MinimumVersion                  string             `json:"minimumVersion,omitempty"`
	CABundle                        string             `json:"caBundle,omitempty"`
	Permissions                     Permissions        `json:"permissions"`
	AllowManagedPermissionRulesOnly bool               `json:"allowManagedPermissionRulesOnly,omitempty"`
	Hooks                           map[string][]Group `json:"hooks,omitempty"`
	AllowManagedHooksOnly           bool               `json:"allowManagedHooksOnly,omitempty"`
	RequiredGuardrails              Guardrails         `json:"requiredGuardrails"`
	RequiredIntegrations            []string           `json:"requiredIntegrations,omitempty"`

	// Files are the files that were read, in the order of precedence: a later file wins.
	Files []string `json:"-"`
	// Unknown are the keys that this CLI does not know, as dotted paths. They have no effect.
	Unknown []string `json:"-"`

	origins map[string]string
}

// Permissions are the managed permission rules and modes.
type Permissions struct {
	Allow                        []string `json:"allow,omitempty"`
	Ask                          []string `json:"ask,omitempty"`
	Deny                         []string `json:"deny,omitempty"`
	DefaultMode                  string   `json:"defaultMode,omitempty"`
	DisableBypassPermissionsMode string   `json:"disableBypassPermissionsMode,omitempty"`
}

// Group is one matcher of a hook event, in the shape of the hooks key of the user settings.
type Group struct {
	Matcher string    `json:"matcher,omitempty"`
	Hooks   []Command `json:"hooks"`
}

// Command is one hook command.
type Command struct {
	Type    string `json:"type"`
	Command string `json:"command"`
	Timeout *int   `json:"timeout,omitempty"`
}

// Guardrails are the guardrails that the user cannot turn off.
type Guardrails struct {
	ManagedTools             bool              `json:"managedTools,omitempty"`
	ToolCatalog              string            `json:"toolCatalog,omitempty"`
	ToolCatalogKey           string            `json:"toolCatalogKey,omitempty"`
	ToolDirectory            string            `json:"toolDirectory,omitempty"`
	PackageGateway           string            `json:"packageGateway,omitempty"`
	PackageManagerPaths      map[string]string `json:"packageManagerPaths,omitempty"`
	PackagePolicy            bool              `json:"packagePolicy,omitempty"`
	PackagePolicyUnavailable string            `json:"packagePolicyUnavailable,omitempty"`
	SecretsWithholding       bool              `json:"secretsWithholding,omitempty"`
	GitHooks                 []string          `json:"gitHooks,omitempty"`
}

// ToolKey validates the machine trust settings and returns the Ed25519 verification key.
func (g Guardrails) ToolKey() (ed25519.PublicKey, error) {
	u, err := url.Parse(g.ToolCatalog)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "" || u.ForceQuery || !strings.HasPrefix(u.Path, "/") {
		return nil, errors.New("toolCatalog requires an HTTPS URL without credentials, query or fragment")
	}
	key, err := base64.StdEncoding.Strict().DecodeString(g.ToolCatalogKey)
	if err != nil || len(key) != ed25519.PublicKeySize || base64.StdEncoding.EncodeToString(key) != g.ToolCatalogKey {
		return nil, errors.New("toolCatalogKey requires a base64-encoded Ed25519 public key")
	}
	dir := g.ToolDirectory
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || dir == filepath.Dir(dir) || strings.HasPrefix(dir, `\`) || strings.ContainsAny(dir, "\x00\r\n") {
		return nil, errors.New("toolDirectory requires an absolute local machine directory")
	}
	return ed25519.PublicKey(key), nil
}

// Present reports whether any managed settings file was read.
func (s *Settings) Present() bool {
	return s != nil && len(s.Files) > 0
}

// Origin returns the file that set key, a dotted path such as "permissions.defaultMode", or "" when no file set it.
// For an object key, such as "hooks", it is the last file that set a key inside it.
func (s *Settings) Origin(key string) string {
	if s == nil {
		return ""
	}
	if path, ok := s.origins[key]; ok {
		return path
	}
	found := ""
	for _, file := range s.Files {
		for k, path := range s.origins {
			if path == file && strings.HasPrefix(k, key+".") {
				found = file
			}
		}
	}
	return found
}

// Has reports whether a managed settings file set key.
func (s *Settings) Has(key string) bool {
	return s.Origin(key) != ""
}

// Locked returns a *LockedError for key when a managed settings file set it, and nil otherwise.
func (s *Settings) Locked(key string) error {
	path := s.Origin(key)
	if path == "" {
		return nil
	}
	return &LockedError{Key: key, Path: path}
}

// HooksJSON returns the managed hooks in the shape of the hooks key of the user settings, or nil when there are none.
func (s *Settings) HooksJSON() json.RawMessage {
	if s == nil || len(s.Hooks) == 0 {
		return nil
	}
	data, err := json.Marshal(s.Hooks)
	if err != nil {
		return nil
	}
	return data
}

// NoBypass reports whether the managed settings turn off the modes that skip approval.
func (s *Settings) NoBypass() bool {
	return s != nil && s.Permissions.DisableBypassPermissionsMode == DisableBypass
}

// Paths are the places where Load looks for managed settings.
type Paths struct {
	// File is the base managed-settings.json.
	File string
	// Fragments is the managed-settings.d folder.
	Fragments string
	// Plists are the macOS managed preferences files that MDM delivers, in /Library/Managed Preferences only: the
	// user-level file, then the computer-level file. A later file wins, so the computer-level file wins.
	Plists []string
}

// DefaultPaths returns the paths of goos, see docs/managed-settings.md section 1. On Windows the folder is under the
// Program Files folder that the system gives, not %ProgramFiles%, which a user can change.
func DefaultPaths(goos string) (Paths, error) {
	switch goos {
	case "darwin":
		dir := "/Library/Application Support/Nullify"
		u, err := user.Current()
		if err != nil {
			return Paths{}, fmt.Errorf("find the user for the managed preferences: %w", err)
		}
		return Paths{
			File:      filepath.Join(dir, "managed-settings.json"),
			Fragments: filepath.Join(dir, "managed-settings.d"),
			Plists: []string{
				filepath.Join("/Library/Managed Preferences", u.Username, "ai.nullify.cli.plist"),
				"/Library/Managed Preferences/ai.nullify.cli.plist",
			},
		}, nil
	case "windows":
		root, _, err := windowsFolders()
		if err != nil {
			return Paths{}, err
		}
		dir := filepath.Join(root, "Nullify")
		return Paths{File: filepath.Join(dir, "managed-settings.json"), Fragments: filepath.Join(dir, "managed-settings.d")}, nil
	default:
		return Paths{File: "/etc/nullify/managed-settings.json", Fragments: "/etc/nullify/managed-settings.d"}, nil
	}
}

// source is the content of one managed settings file.
type source struct {
	path   string
	values map[string]any
}

// rawFile is one managed settings file as JSON: a plist is already converted.
type rawFile struct {
	path string
	data []byte
}

// Load reads the managed settings at p: the base file, the fragments in lexical order of file name (hidden files
// and files that do not end in .json are skipped), then the managed preferences files. A missing file or folder is
// skipped. A file that does not parse, or that a standard user can change, returns a *FileError. With no file,
// Load returns settings for which Present is false.
func Load(ctx context.Context, p Paths) (*Settings, error) {
	var files []rawFile

	if p.File != "" {
		data, ok, err := readFile(p.File)
		if err != nil {
			return nil, err
		}
		if ok {
			files = append(files, rawFile{path: p.File, data: data})
		}
	}

	if p.Fragments != "" {
		fragments, err := readFragments(p.Fragments)
		if err != nil {
			return nil, err
		}
		files = append(files, fragments...)
	}

	for _, plist := range p.Plists {
		data, ok, err := readPlist(ctx, plist)
		if err != nil {
			return nil, err
		}
		if ok {
			files = append(files, rawFile{path: plist, data: data})
		}
	}
	return build(files)
}

// build parses the files and merges them in order.
func build(files []rawFile) (*Settings, error) {
	sources := make([]source, 0, len(files))
	for _, f := range files {
		src, err := parse(f.path, f.data)
		if err != nil {
			return nil, err
		}
		sources = append(sources, src)
	}
	return merge(sources)
}

func readFragments(dir string) ([]rawFile, error) {
	info, err := os.Stat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, &FileError{Path: dir, Err: fmt.Errorf("%w: %w", ErrInvalid, err)}
	}
	if err := checkOwner(dir, info); err != nil {
		return nil, &FileError{Path: dir, Err: err}
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, &FileError{Path: dir, Err: fmt.Errorf("%w: %w", ErrInvalid, err)}
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, ".") || !strings.HasSuffix(name, ".json") || e.IsDir() {
			continue
		}
		names = append(names, name)
	}
	sort.Strings(names)

	var out []rawFile
	for _, name := range names {
		path := filepath.Join(dir, name)
		data, ok, err := readFile(path)
		if err != nil {
			return nil, err
		}
		if ok {
			out = append(out, rawFile{path: path, data: data})
		}
	}
	return out, nil
}

// readFile checks the owner of path and reads it. ok is false when the file does not exist.
func readFile(path string) (data []byte, ok bool, err error) {
	info, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, &FileError{Path: path, Err: fmt.Errorf("%w: %w", ErrInvalid, err)}
	}
	if !info.Mode().IsRegular() {
		return nil, false, &FileError{Path: path, Err: fmt.Errorf("%w: not a regular file", ErrInvalid)}
	}
	if err := checkOwner(path, info); err != nil {
		return nil, false, &FileError{Path: path, Err: err}
	}

	f, err := os.Open(path)
	if err != nil {
		return nil, false, &FileError{Path: path, Err: fmt.Errorf("%w: %w", ErrInvalid, err)}
	}
	defer func() { _ = f.Close() }()
	data, err = io.ReadAll(io.LimitReader(f, maxFileBytes+1))
	if err != nil {
		return nil, false, &FileError{Path: path, Err: fmt.Errorf("%w: %w", ErrInvalid, err)}
	}
	if len(data) > maxFileBytes {
		return nil, false, &FileError{Path: path, Err: fmt.Errorf("%w: larger than %d bytes", ErrInvalid, maxFileBytes)}
	}
	return data, true, nil
}

// readPlist checks the owner of a managed preferences file and converts it to JSON with plutil, which every macOS
// has. ok is false when the file does not exist.
func readPlist(ctx context.Context, path string) ([]byte, bool, error) {
	if _, ok, err := readFile(path); err != nil || !ok {
		return nil, ok, err
	}
	ctx, cancel := context.WithTimeout(ctx, plistTimeout)
	defer cancel()
	var stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, "/usr/bin/plutil", "-convert", "json", "-o", "-", "--", path)
	cmd.Stderr = &stderr
	data, err := cmd.Output()
	if err != nil {
		reason := strings.TrimSpace(stderr.String())
		if reason == "" {
			reason = err.Error()
		}
		return nil, false, &FileError{Path: path, Err: fmt.Errorf("%w: plutil cannot convert it to JSON: %s", ErrInvalid, reason)}
	}
	return data, true, nil
}

// parse decodes one managed settings file and checks the types and values of the keys that this CLI knows.
func parse(path string, data []byte) (source, error) {
	var values map[string]any
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(&values); err != nil {
		return source{}, &FileError{Path: path, Err: fmt.Errorf("%w: %w", ErrInvalid, err)}
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return source{}, &FileError{Path: path, Err: fmt.Errorf("%w: extra data after the settings object", ErrInvalid)}
	}
	if values == nil {
		return source{}, &FileError{Path: path, Err: fmt.Errorf("%w: the file must hold a JSON object", ErrInvalid)}
	}

	if value, ok := values["backend"]; ok && (value == nil || value == "") {
		return source{}, &FileError{Path: path, Err: fmt.Errorf("%w: backend needs a value", ErrInvalid)}
	}
	var s Settings
	if err := json.Unmarshal(data, &s); err != nil {
		return source{}, &FileError{Path: path, Err: fmt.Errorf("%w: %w", ErrInvalid, err)}
	}
	if err := s.validate(); err != nil {
		return source{}, &FileError{Path: path, Err: fmt.Errorf("%w: %w", ErrInvalid, err)}
	}
	return source{path: path, values: values}, nil
}

// validate checks the values that have a fixed set.
func (s *Settings) validate() error {
	for _, server := range s.AllowedSessionServers {
		if !sessions.ValidServer(server) {
			return fmt.Errorf("invalid allowedSessionServers entry %q", server)
		}
	}
	for _, backend := range []string{s.Backend, s.Defaults.Backend} {
		switch backend {
		case "", "websocket", "claude-code", "codex":
		default:
			return fmt.Errorf("invalid managed backend %q, choose websocket, claude-code or codex", backend)
		}
	}
	if s.RequiredGuardrails.PackagePolicy && s.Backend != "" && s.Backend != "websocket" {
		return errors.New("requiredGuardrails.packagePolicy requires the websocket backend")
	}
	if h := s.Defaults.Host; h != "" {
		if _, err := lib.SanitizeNullifyHost(h); err != nil {
			return fmt.Errorf("defaults.host: %w", err)
		}
	}
	if s.CABundle != "" && !filepath.IsAbs(s.CABundle) {
		return errors.New("caBundle requires an absolute path")
	}
	switch s.Defaults.PermissionMode {
	case "", "plan", "default":
	default:
		return errors.New("defaults.permissionMode must be default or plan")
	}
	switch s.Permissions.DefaultMode {
	case "", "default", "plan":
	case "acceptEdits":
		if s.NoBypass() {
			return errors.New(`permissions.defaultMode "acceptEdits" is not allowed with permissions.disableBypassPermissionsMode "disable"`)
		}
	default:
		return fmt.Errorf(`permissions.defaultMode %q: use "default" or "plan"`, s.Permissions.DefaultMode)
	}
	if m := s.Permissions.DisableBypassPermissionsMode; m != "" && m != DisableBypass {
		return fmt.Errorf(`permissions.disableBypassPermissionsMode %q: use "disable"`, m)
	}
	if host := s.RequiredGuardrails.PackageGateway; host != "" {
		if len(host) > 253 || !regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`).MatchString(host) {
			return errors.New("requiredGuardrails.packageGateway requires a lower-case DNS name")
		}
		if !s.RequiredGuardrails.PackagePolicy || s.RequiredGuardrails.PackagePolicyUnavailable != UnavailableDeny || !s.NoBypass() {
			return errors.New("packageGateway requires packagePolicy, packagePolicyUnavailable deny and disableBypassPermissionsMode disable")
		}
	}
	if g := s.RequiredGuardrails; g.ManagedTools {
		if g.PackageGateway == "" {
			return errors.New("managedTools requires a managed packageGateway")
		}
		if g.ToolCatalog != "" || g.ToolCatalogKey != "" || g.ToolDirectory != "" {
			if _, err := g.ToolKey(); err != nil {
				return err
			}
		}
	}
	for name, path := range s.RequiredGuardrails.PackageManagerPaths {
		if s.RequiredGuardrails.PackageGateway == "" || !managerName.MatchString(name) || !filepath.IsAbs(path) ||
			filepath.Clean(path) != path || strings.ContainsAny(path, "\x00\r\n") {
			return errors.New("packageManagerPaths requires a packageGateway and absolute paths for each manager")
		}
	}
	if u := s.RequiredGuardrails.PackagePolicyUnavailable; u != "" && u != UnavailableWarn && u != UnavailableAsk && u != UnavailableDeny {
		return fmt.Errorf(`requiredGuardrails.packagePolicyUnavailable %q: use "warn", "ask" or "deny"`, u)
	}
	for _, h := range s.RequiredGuardrails.GitHooks {
		if !slices.Contains(GitHooks, h) {
			return fmt.Errorf("requiredGuardrails.gitHooks %q: use %s", h, strings.Join(GitHooks, " or "))
		}
	}
	for _, i := range s.RequiredIntegrations {
		if !slices.Contains(Integrations, i) {
			return fmt.Errorf("requiredIntegrations %q: use one of %s", i, strings.Join(Integrations, ", "))
		}
	}
	for event, groups := range s.Hooks {
		for _, g := range groups {
			for _, c := range g.Hooks {
				if c.Type != "command" || strings.TrimSpace(c.Command) == "" {
					return fmt.Errorf(`hooks.%s: each hook needs type "command" and a command`, event)
				}
			}
		}
	}
	return nil
}

// knownKeys are the keys of this CLI. A nil value is a key whose value is not looked into for unknown keys.
var knownKeys = map[string]map[string]bool{
	"allowedSessionServers": nil,
	"defaults":              {"host": true, "org": true, "backend": true, "permissionMode": true}, "backend": nil,
	"host": nil, "org": nil, "minimumVersion": nil, "caBundle": nil, "hooks": nil, "requiredIntegrations": nil,
	"allowManagedPermissionRulesOnly": nil, "allowManagedHooksOnly": nil,
	"permissions":        {"allow": true, "ask": true, "deny": true, "defaultMode": true, "disableBypassPermissionsMode": true},
	"requiredGuardrails": {"managedTools": true, "toolCatalog": true, "toolCatalogKey": true, "toolDirectory": true, "packageGateway": true, "packageManagerPaths": true, "packagePolicy": true, "packagePolicyUnavailable": true, "secretsWithholding": true, "gitHooks": true},
}

// merge joins the sources: a later source wins for a single value, lists are joined without duplicates, and objects
// merge key by key.
func merge(sources []source) (*Settings, error) {
	merged := map[string]any{}
	origins := map[string]string{}
	s := &Settings{origins: origins}
	for _, src := range sources {
		mergeValues(merged, src.values, "", src.path, origins)
		s.Files = append(s.Files, src.path)
	}

	data, err := json.Marshal(merged)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	if err := json.Unmarshal(data, s); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	if err := s.validate(); err != nil {
		path := ""
		if len(s.Files) > 0 {
			path = s.Files[len(s.Files)-1]
		}
		return nil, &FileError{Path: path, Err: fmt.Errorf("%w: %w", ErrInvalid, err)}
	}

	for key, value := range merged {
		known, ok := knownKeys[key]
		switch {
		case !ok:
			s.Unknown = append(s.Unknown, key)
		case known != nil:
			nested, _ := value.(map[string]any)
			for k := range nested {
				if !known[k] {
					s.Unknown = append(s.Unknown, key+"."+k)
				}
			}
		}
	}
	sort.Strings(s.Unknown)
	return s, nil
}

func mergeValues(dst, src map[string]any, prefix, path string, origins map[string]string) {
	for k, v := range src {
		key := k
		if prefix != "" {
			key = prefix + "." + k
		}
		switch value := v.(type) {
		case map[string]any:
			nested, ok := dst[k].(map[string]any)
			if !ok {
				nested = map[string]any{}
				dst[k] = nested
			}
			mergeValues(nested, value, key, path, origins)
		case []any:
			existing, _ := dst[k].([]any)
			dst[k] = dedupe(append(slices.Clone(existing), value...))
			origins[key] = path
		default:
			dst[k] = v
			origins[key] = path
		}
	}
}

// dedupe removes the items that equal an earlier item, compared as JSON.
func dedupe(items []any) []any {
	seen := map[string]bool{}
	out := make([]any, 0, len(items))
	for _, item := range items {
		data, err := json.Marshal(item)
		if err != nil {
			out = append(out, item)
			continue
		}
		if seen[string(data)] {
			continue
		}
		seen[string(data)] = true
		out = append(out, item)
	}
	return out
}
