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
	// KindStringList is a JSON array of strings.
	KindStringList
)

// PathKind says whether a parameter names a path on this computer.
type PathKind int

const (
	// NotAPath is a value that is not a local path.
	NotAPath PathKind = iota
	// LocalPath is a file or a folder on this computer. A plan binds the
	// content of the path, so an apply refuses a path that changed.
	LocalPath
)

// Param is one argument of an action. Flag is the command flag that gets
// the value; an empty Flag makes the value a positional argument. Min and Max
// bound an integer, or the number of values of a list.
type Param struct {
	Name        string
	Flag        string
	Kind        ParamKind
	Required    bool
	Min, Max    int
	Description string
	Path        PathKind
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
	// CreatesObjects is set for a read that creates temporary Pods, Jobs or
	// Secrets in the cluster, for example a health probe. It changes no
	// setting of the installation, but it needs the approval of the user.
	CreatesObjects bool
	// Journaled is set for a write that records its steps in the
	// maintenance journal of the release.
	Journaled bool
	// Local is set for an action of the runner itself. It runs no command
	// and takes no target parameters.
	Local bool
	// NewRelease is set for a write that makes a release that does not
	// exist yet. Its plan takes the facts from the data of its own dry run,
	// which must say that the release is not installed.
	NewRelease bool
	// ConfirmRelease is set for a write that cannot be undone. Its apply
	// must give the value that the preview printed.
	ConfirmRelease bool
}

// NeedsApproval reports whether the user must approve the action before it
// runs: a write, or a read that creates objects in the cluster.
func (a Action) NeedsApproval() bool {
	return a.Write || a.CreatesObjects
}

// maxValueBytes is the longest string value of a parameter.
const maxValueBytes = 512

// targetParams select the installation. Every action takes them.
var targetParams = []Param{
	{Name: "install", Flag: "--install", Description: "Name of a saved installation profile. Default: the current profile."},
	{Name: "kube_context", Flag: "--kube-context", Description: "Kubeconfig context of the cluster. Reads default to the current context. A plan needs this, K8S_CONTEXT or an install profile with a kube context, and binds the context to the plan."},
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
	{Name: "doctor", Command: []string{"doctor"}, CreatesObjects: true, Description: "Configuration and prerequisite checks, with the fix for each failure. Creates a temporary licence check Job and Secret, a toolbox Pod, and a Pod that tests the isolation of the sandboxes.",
		Params: []Param{
			{Name: "no_pods", Flag: "--no-pods", Kind: KindBool, Description: "Create no Pod in the cluster. The database, the cloud identities and the isolation of the sandboxes are then not checked."},
			{Name: "in_cluster", Flag: "--in-cluster", Kind: KindBool, Description: "Also probe the database, the object store, Temporal, the sign-in provider, SMTP and the AI provider from inside the cluster."},
		}},
	{Name: "health", Command: []string{"health"}, CreatesObjects: true, Description: "Health of each component and dependency. Creates a temporary toolbox Pod that probes the database, the buckets and Temporal."},
	{Name: "diagnose", Command: []string{"diagnose"}, CreatesObjects: true, Description: "Probable causes of a failing installation. Runs the health checks, which create a temporary toolbox Pod."},
	{Name: "license_show", Command: []string{"license", "show"}, Description: "Licence of the installation, or of a licence file: products, limits, expiry and grace. The signature is not checked.",
		Params: []Param{{Name: "file", Kind: KindString, Path: LocalPath, Description: "Path of a licence file to read instead of the installed licence."}}},
	{Name: "migrate_plan", Command: []string{"migrate", "plan"}, CreatesObjects: true, Description: "Database migrations that an upgrade to a version would run. Creates a temporary Job with the image of the target version.",
		Params: []Param{versionParam}},
	{Name: "backup_list", Command: []string{"backup", "list"}, Description: "Backups in a folder on this computer, newest first.",
		Params: []Param{{Name: "dir", Kind: KindString, Required: true, Path: LocalPath, Description: "Folder that holds the backups."}}},
	{Name: "logs", Command: []string{"logs"}, KeepTail: true, Description: "Recent logs of one component, with credentials masked.",
		Params: []Param{
			{Name: "component", Kind: KindString, Required: true, Description: "Component name, for example api or pipelineworker."},
			{Name: "tail", Flag: "--tail", Kind: KindInt, Min: 1, Max: 2000, Description: "Number of recent lines, 1 to 2000. Default 200."},
			{Name: "since", Flag: "--since", Kind: KindString, Description: "Only logs newer than this duration, for example 15m or 2h."},
		}},
	{Name: "events", Command: []string{"events"}, KeepTail: true, Description: "Recent Kubernetes events of the release."},
	{Name: "certs_status", Command: []string{"certs", "status"}, Description: "TLS certificates of the installation and when they expire."},
	{Name: "domains", Command: []string{"domains"}, Description: "DNS record and served certificate of each host name of the installation, read from this computer."},
	{Name: "vulndata_status", Command: []string{"vulndata", "status"}, Description: "Age and version of the vulnerability data."},
	{Name: "maintenance_status", Command: []string{"maintenance", "status"}, Description: "Whether maintenance mode is on, who holds it, and the state (running, held, failed, interrupted, aborted or done) and steps of the upgrade or maintenance journal in the cluster."},
	{Name: "apply_status", Local: true, Description: "Progress and result of an operation that this assistant session started: an apply, a plan or a long check. A long operation, such as an upgrade, keeps running after the call that started it returns. An apply also gives its maintenance journal state.",
		Params: []Param{{Name: "operation_id", Kind: KindString, Description: "The operation_id that the call returned. Default: the newest operation."}}},

	{Name: "upgrade", Command: []string{"upgrade"}, Write: true, Journaled: true, Description: "Upgrade the installation to a version. Takes and verifies a backup first. When the upgrade or its checks fail, it rolls back to the backup by itself.",
		Params: []Param{
			{Name: "version", Flag: "--to", Kind: KindString, Required: true, Description: versionParam.Description},
			{Name: "backup_dir", Flag: "--backup-dir", Kind: KindString, Path: LocalPath, Description: "Empty folder on this computer for the backup taken before the upgrade. Default: a new folder under ~/.nullify/selfhosted/installs."},
			{Name: "backup_recipient", Flag: "--backup-recipient", Kind: KindString, Path: LocalPath, Description: "Certificate (PEM) that the key Secrets of the backup are encrypted to. Default: the backup certificate that setup made."},
		}},
	{Name: "migrate_up", Command: []string{"migrate", "up"}, Write: true, Journaled: true, Description: "Run the pending database migrations of the installed version."},
	{Name: "backup_create", Command: []string{"backup", "create"}, Write: true, Description: "Back up the databases and configuration of the installation.",
		Params: []Param{
			{Name: "dir", Flag: "--dir", Kind: KindString, Required: true, Path: LocalPath, Description: "Folder on this computer for the backup. Must be empty or absent."},
			{Name: "recipient", Flag: "--recipient", Kind: KindString, Required: true, Path: LocalPath, Description: "Certificate (PEM) that the key Secrets of the backup are encrypted to."},
		}},
	{Name: "restore", Command: []string{"restore"}, Write: true, ConfirmRelease: true, Description: "Restore the installation from a backup. Replaces the databases: the data written since the backup is lost. Its plan preview names the install and the cluster in confirmRelease: show that value to the user before the apply.",
		Params: []Param{
			{Name: "from", Flag: "--from", Kind: KindString, Required: true, Path: LocalPath, Description: "Backup folder to restore from."},
			{Name: "secrets_key", Flag: "--secrets-key", Kind: KindString, Path: LocalPath, Description: "Private key (PEM) of the certificate that the backup was encrypted to. Default: the key that setup saved on this computer."},
		}},
	{Name: "rollback", Command: []string{"rollback"}, Write: true, Journaled: true, ConfirmRelease: true, Description: "Return the installation to the version and data of a backup taken before an upgrade. The data written since the backup is lost. Its plan preview names the install and the cluster in confirmRelease: show that value to the user before the apply.",
		Params: []Param{{Name: "backup", Flag: "--backup", Kind: KindString, Required: true, Path: LocalPath, Description: "Backup folder of the upgrade to undo."}}},
	{Name: "license_install", Command: []string{"license", "install"}, Write: true, Description: "Install a new or renewed licence file.",
		Params: []Param{{Name: "file", Kind: KindString, Required: true, Path: LocalPath, Description: "Path of the licence file, for example nullify-license.json."}}},
	{Name: "maintenance_on", Command: []string{"maintenance", "on"}, Write: true, Journaled: true, Description: "Turn maintenance mode on: stop new scans and drain running work."},
	{Name: "maintenance_off", Command: []string{"maintenance", "off"}, Write: true, Journaled: true, Description: "Turn maintenance mode off and resume work."},
	{Name: "install", Command: []string{"install"}, Write: true, NewRelease: true, Description: "Install a new release from the signed chart that the licence allows. The release must not exist. Makes the namespace and the Secrets, installs the release and runs the smoke test.",
		Params: []Param{
			{Name: "license", Flag: "--license", Kind: KindString, Required: true, Path: LocalPath, Description: "Licence bundle file, for example nullify-license.json."},
			{Name: "values", Flag: "--values", Kind: KindString, Required: true, Path: LocalPath, Description: "Values file of the release, for example from nullify selfhosted config init."},
			{Name: "version", Flag: "--version", Kind: KindString, Description: "Release version to install. Default: the newest release that the licence allows."},
		}},
	{Name: "setup", Command: []string{"setup"}, Write: true, NewRelease: true, Description: "Set up a new installation from the licence file and a values file: check the cluster, the connections, DNS, TLS and the registry, then make the namespace and the Secrets, install the release and verify it. Asks no questions. A setup that stopped continues from the failed step.",
		Params: []Param{
			{Name: "license", Flag: "--license", Kind: KindString, Required: true, Path: LocalPath, Description: "Licence bundle file, for example nullify-license.json."},
			{Name: "values", Flag: "--values", Kind: KindString, Required: true, Path: LocalPath, Description: "Values file of the release, for example from nullify selfhosted config init."},
		}},
	{Name: "config_set", Command: []string{"config", "set"}, Write: true, Description: "Change settings of the installation in one upgrade. Checks them against the licence and the chart, shows the change, upgrades the release with the new values and rolls back when the upgrade fails.",
		Params: []Param{{Name: "settings", Kind: KindStringList, Required: true, Min: 1, Max: 20, Description: "The settings, each as key=value, for example ingress.className=nginx. A value is YAML. Give settings that depend on each other together."}}},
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
// first. A local action has no target parameters.
func (a Action) AllParams() []Param {
	if a.Local {
		return append([]Param(nil), a.Params...)
	}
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
		values, err := p.format(v)
		if err != nil {
			return nil, fmt.Errorf("%w: %q: %w", ErrInvalidArgs, p.Name, err)
		}
		if p.Flag == "" {
			positional = append(positional, values...)
			continue
		}
		for _, value := range values {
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

// format returns the command texts of v: one for each value of a list, and
// none for a false boolean, which adds no flag.
func (p Param) format(v any) ([]string, error) {
	switch p.Kind {
	case KindBool:
		b, ok := v.(bool)
		if !ok {
			return nil, errNotBool
		}
		if !b {
			return nil, nil
		}
		return []string{"true"}, nil
	case KindInt:
		n, ok := v.(float64)
		if !ok || n != float64(int(n)) {
			return nil, errNotInt
		}
		if int(n) < p.Min || int(n) > p.Max {
			return nil, fmt.Errorf("%w %d to %d", errOutOfRange, p.Min, p.Max)
		}
		return []string{strconv.Itoa(int(n))}, nil
	case KindStringList:
		list, ok := v.([]any)
		if !ok {
			return nil, errNotList
		}
		if len(list) < p.Min || len(list) > p.Max {
			return nil, fmt.Errorf("%w %d to %d values", errListLength, p.Min, p.Max)
		}
		values := make([]string, len(list))
		for i, item := range list {
			value, err := stringValue(item)
			if err != nil {
				return nil, err
			}
			values[i] = value
		}
		return values, nil
	default:
		value, err := stringValue(v)
		if err != nil {
			return nil, err
		}
		return []string{value}, nil
	}
}

func stringValue(v any) (string, error) {
	s, ok := v.(string)
	if !ok {
		return "", errNotString
	}
	return s, checkString(s)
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
