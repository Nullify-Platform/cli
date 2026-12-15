// Package selfhostedtools runs the commands of `nullify selfhosted` for the
// MCP server and the chat. It runs each command in this process through a new
// command tree, with --output json, and returns the parsed JSON with
// credentials masked. An action that changes the installation runs in two
// steps: a plan, which shows the dry run, and an apply of that plan.
package selfhostedtools

import (
	"fmt"
	"strconv"
	"strings"
	"unicode"
)

// ParamKind is the JSON type of a parameter.
type ParamKind int

const (
	// KindString is a JSON string.
	KindString ParamKind = iota
	// KindBool is a JSON boolean.
	KindBool
	// KindInt is a JSON integer.
	KindInt
)

// Param is one argument of an action. Flag is the command flag that gets
// the value; an empty Flag makes the value a positional argument.
type Param struct {
	Name        string
	Flag        string
	Kind        ParamKind
	Required    bool
	Min, Max    int
	Description string
}

// Action is one operation on a self-hosted installation. Command is the
// path of the command under `nullify selfhosted`.
type Action struct {
	Name        string
	Command     []string
	Write       bool
	Description string
	Params      []Param
	// KeepTail keeps the end of a long output instead of the start.
	KeepTail bool
}

// maxValueBytes is the longest string value of a parameter.
const maxValueBytes = 512

// targetParams select the installation. Every action takes them.
var targetParams = []Param{
	{Name: "install", Flag: "--install", Description: "Name of a saved installation profile. Default: the current profile."},
	{Name: "kube_context", Flag: "--kube-context", Description: "Kubeconfig context of the cluster. Default: the current context."},
	{Name: "namespace", Flag: "--namespace", Description: "Namespace of the release. Default: nullify."},
	{Name: "release", Flag: "--release", Description: "Helm release name. Default: nullify."},
}

var versionParam = Param{Name: "version", Flag: "--to", Kind: KindString, Description: "Target release version, for example 1.42.0."}

var actions = []Action{
	{Name: "status", Command: []string{"status"}, Description: "Release, version, licence and component state."},
	{Name: "version", Command: []string{"version"}, Description: "Installed version, CLI version and whether they are compatible."},
	{Name: "update_check", Command: []string{"update", "check"}, Description: "Whether a newer release is available.",
		Params: []Param{{Name: "offline", Flag: "--offline", Kind: KindBool, Description: "Use the cached release index only."}}},
	{Name: "update_notes", Command: []string{"update", "notes"}, Description: "Release notes between the installed version and a target version.",
		Params: []Param{versionParam}},
	{Name: "doctor", Command: []string{"doctor"}, Description: "Configuration and prerequisite checks, with the fix for each failure."},
	{Name: "health", Command: []string{"health"}, Description: "Health of each component and dependency."},
	{Name: "diagnose", Command: []string{"diagnose"}, Description: "Probable causes of a failing installation."},
	{Name: "license_show", Command: []string{"license", "show"}, Description: "Licence of the installation, or of a licence file: products, limits, expiry and grace. The signature is not checked.",
		Params: []Param{{Name: "file", Kind: KindString, Description: "Path of a licence file to read instead of the installed licence."}}},
	{Name: "migrate_plan", Command: []string{"migrate", "plan"}, Description: "Database migrations that an upgrade to a version would run.",
		Params: []Param{versionParam}},
	{Name: "backup_list", Command: []string{"backup", "list"}, Description: "Backups in a folder on this computer, newest first.",
		Params: []Param{{Name: "dir", Kind: KindString, Required: true, Description: "Folder that holds the backups."}}},
	{Name: "logs", Command: []string{"logs"}, KeepTail: true, Description: "Recent logs of one component, with credentials masked.",
		Params: []Param{
			{Name: "component", Kind: KindString, Required: true, Description: "Component name, for example api or pipelineworker."},
			{Name: "tail", Flag: "--tail", Kind: KindInt, Min: 1, Max: 2000, Description: "Number of recent lines, 1 to 2000. Default 200."},
			{Name: "since", Flag: "--since", Kind: KindString, Description: "Only logs newer than this duration, for example 15m or 2h."},
		}},
	{Name: "events", Command: []string{"events"}, KeepTail: true, Description: "Recent Kubernetes events of the release."},
	{Name: "certs_status", Command: []string{"certs", "status"}, Description: "TLS certificates of the installation and when they expire."},
	{Name: "vulndata_status", Command: []string{"vulndata", "status"}, Description: "Age and version of the vulnerability data."},
	{Name: "maintenance_status", Command: []string{"maintenance", "status"}, Description: "Whether maintenance mode is on, and who holds it."},

	{Name: "upgrade", Command: []string{"upgrade"}, Write: true, Description: "Upgrade the installation to a version. Takes a backup first.",
		Params: []Param{
			{Name: "version", Flag: "--to", Kind: KindString, Required: true, Description: versionParam.Description},
			{Name: "backup_dir", Flag: "--backup-dir", Kind: KindString, Required: true, Description: "Empty folder on this computer for the backup taken before the upgrade."},
			{Name: "backup_recipient", Flag: "--backup-recipient", Kind: KindString, Required: true, Description: "Certificate (PEM) that the key Secrets of the backup are encrypted to."},
		}},
	{Name: "migrate_up", Command: []string{"migrate", "up"}, Write: true, Description: "Run the pending database migrations of the installed version."},
	{Name: "backup_create", Command: []string{"backup", "create"}, Write: true, Description: "Back up the databases and configuration of the installation.",
		Params: []Param{
			{Name: "dir", Flag: "--dir", Kind: KindString, Required: true, Description: "Folder on this computer for the backup. Must be empty or absent."},
			{Name: "recipient", Flag: "--recipient", Kind: KindString, Required: true, Description: "Certificate (PEM) that the key Secrets of the backup are encrypted to."},
		}},
	{Name: "restore", Command: []string{"restore"}, Write: true, Description: "Restore the installation from a backup.",
		Params: []Param{
			{Name: "from", Flag: "--from", Kind: KindString, Required: true, Description: "Backup folder to restore from."},
			{Name: "secrets_key", Flag: "--secrets-key", Kind: KindString, Required: true, Description: "Private key (PEM) of the certificate that the backup was encrypted to."},
		}},
	{Name: "rollback", Command: []string{"rollback"}, Write: true, Description: "Return the installation to the version and data of a backup taken before an upgrade.",
		Params: []Param{{Name: "backup", Flag: "--backup", Kind: KindString, Required: true, Description: "Backup folder of the upgrade to undo."}}},
	{Name: "license_install", Command: []string{"license", "install"}, Write: true, Description: "Install a new or renewed licence file.",
		Params: []Param{{Name: "file", Kind: KindString, Required: true, Description: "Path of the licence file, for example nullify-license.json."}}},
	{Name: "maintenance_on", Command: []string{"maintenance", "on"}, Write: true, Description: "Turn maintenance mode on: stop new scans and drain running work."},
	{Name: "maintenance_off", Command: []string{"maintenance", "off"}, Write: true, Description: "Turn maintenance mode off and resume work."},
	{Name: "pull_secret_refresh", Command: []string{"registry", "pull-secret", "refresh"}, Write: true, Description: "Renew the image pull secret from the licence credential."},
}

// Actions returns every action, reads first.
func Actions() []Action {
	return actions
}

// Lookup returns the action with the name.
func Lookup(name string) (Action, bool) {
	for _, a := range actions {
		if a.Name == name {
			return a, true
		}
	}
	return Action{}, false
}

// AllParams returns the parameters of the action, the target parameters
// first.
func (a Action) AllParams() []Param {
	return append(append([]Param(nil), targetParams...), a.Params...)
}

// Args are the arguments of one call, by parameter name, as JSON decodes them.
type Args map[string]any

// argv returns the command arguments for args, after the action path. It
// refuses an unknown parameter, a missing required one and a value of the
// wrong type. A value never starts with "-", so it never becomes a flag.
func (a Action) argv(args Args) ([]string, error) {
	params := a.AllParams()
	for name := range args {
		if !hasParam(params, name) {
			return nil, fmt.Errorf("%w: %s does not take %q", ErrInvalidArgs, a.Name, name)
		}
	}

	argv := append([]string(nil), a.Command...)
	var positional []string
	for _, p := range params {
		v, ok := args[p.Name]
		if !ok || v == nil {
			if p.Required {
				return nil, fmt.Errorf("%w: %s needs %q", ErrInvalidArgs, a.Name, p.Name)
			}
			continue
		}
		value, set, err := p.format(v)
		if err != nil {
			return nil, fmt.Errorf("%w: %q: %w", ErrInvalidArgs, p.Name, err)
		}
		switch {
		case !set:
		case p.Flag == "":
			positional = append(positional, value)
		default:
			argv = append(argv, p.Flag+"="+value)
		}
	}
	return append(argv, positional...), nil
}

func hasParam(params []Param, name string) bool {
	for _, p := range params {
		if p.Name == name {
			return true
		}
	}
	return false
}

// format returns the command text of v. set is false for a false boolean,
// which adds no flag.
func (p Param) format(v any) (value string, set bool, err error) {
	switch p.Kind {
	case KindBool:
		b, ok := v.(bool)
		if !ok {
			return "", false, errNotBool
		}
		return "true", b, nil
	case KindInt:
		n, ok := v.(float64)
		if !ok || n != float64(int(n)) {
			return "", false, errNotInt
		}
		if int(n) < p.Min || int(n) > p.Max {
			return "", false, fmt.Errorf("%w %d to %d", errOutOfRange, p.Min, p.Max)
		}
		return strconv.Itoa(int(n)), true, nil
	default:
		s, ok := v.(string)
		if !ok {
			return "", false, errNotString
		}
		if err := checkString(s); err != nil {
			return "", false, err
		}
		return s, true, nil
	}
}

func checkString(s string) error {
	switch {
	case strings.TrimSpace(s) == "":
		return errEmpty
	case len(s) > maxValueBytes:
		return fmt.Errorf("%w %d bytes", errTooLong, maxValueBytes)
	case strings.HasPrefix(s, "-"):
		return errLeadingDash
	case strings.ContainsFunc(s, unicode.IsControl):
		return errControl
	}
	return nil
}
