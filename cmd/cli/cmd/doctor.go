package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/apierror"
	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/client"
	"github.com/nullify-platform/cli/internal/instance"
	"github.com/nullify-platform/cli/internal/lib"
	"github.com/nullify-platform/cli/internal/logger"
	"github.com/nullify-platform/cli/internal/managed"
	"github.com/nullify-platform/cli/internal/pkgpolicy"
	"github.com/nullify-platform/cli/internal/seccmd"
	"github.com/spf13/cobra"
)

var doctorCmd = &cobra.Command{
	Use:   "doctor",
	Short: "Check the CLI setup: sign-in, network, server features, MCP and repository",
	Long: `Check that the CLI can work: the sign-in and when the token expires, the API host and its latency, the
features of the server, whether MCP clients can start nullify mcp serve, and whether Nullify monitors the
repository of the git remote. Each failed check says what to do. The command exits 1 when a check fails.`,
	Example: "  nullify doctor\n  nullify doctor -o json\n  nullify doctor --managed\n  nullify doctor --managed --report",
	Args:    cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		if cmd.Flags().Changed("shell") && !doctorFirewall {
			return usageError("--shell needs --firewall")
		}
		if cmd.Flags().Changed("no-cache") && !doctorFirewall {
			return usageError("--no-cache needs --firewall")
		}
		if doctorFirewall {
			return runFirewallDoctor(cmd, nil)
		}
		if doctorReport && !doctorManaged {
			return usageError("--report needs --managed")
		}
		if doctorManaged {
			return runDoctorManaged(cmd)
		}
		checks := seccmd.Doctor(cmd.Context(), doctorDeps(cmd.Context()))

		data, err := json.Marshal(checks)
		if err != nil {
			return err
		}
		if doctorJSON {
			if err := writeDoctorJSON(cmd.OutOrStdout(), data); err != nil {
				return err
			}
		} else if err := printView(cmd, data, func() (string, error) { return seccmd.DoctorText(checks), nil }); err != nil {
			return err
		}

		failed := 0
		for _, c := range checks {
			if !c.OK {
				failed++
			}
		}
		if failed > 0 {
			return withExitCode(1, fmt.Errorf("%d of %d checks failed", failed, len(checks)))
		}
		return nil
	},
}

// doctorManaged selects the compliance report of the managed settings, and doctorReport also sends it to Nullify.
var doctorManaged, doctorReport, doctorFirewall, doctorJSON bool

func init() {
	doctorCmd.Flags().BoolVar(&doctorFirewall, "firewall", false, "Check per-user Git and package manager routing and workspace policies")
	doctorCmd.Flags().String("shell", "", "Choose the shell profile to check with --firewall")
	doctorCmd.Flags().Bool("no-cache", false, "Bypass the local 60s firewall policy cache with --firewall")
	doctorCmd.Flags().BoolVar(&doctorJSON, "json", false, "Write the result as JSON (same as -o json)")

	doctorCmd.Flags().BoolVar(&doctorManaged, "managed", false, "Check that this device complies with your organisation's "+
		"managed settings. Exits 0 when it complies, 1 on drift, 2 when the managed settings are missing or not valid")
	doctorCmd.Flags().BoolVar(&doctorReport, "report", false, "With --managed, send the compliance report of this device to "+
		"your organisation in Nullify, as you. It is sent when it changed or once a day. Exits 3 when it cannot be sent and "+
		"the device complies")
	doctorCmd.MarkFlagsMutuallyExclusive("firewall", "managed")
	doctorCmd.MarkFlagsMutuallyExclusive("firewall", "report")
	rootCmd.AddCommand(doctorCmd)
}

func writeDoctorJSON(w interface{ Write([]byte) (int, error) }, raw []byte) error {
	var buf bytes.Buffer
	if err := json.Indent(&buf, raw, "", "  "); err != nil {
		return err
	}
	buf.WriteByte('\n')
	_, err := w.Write(buf.Bytes())
	return err
}

// runDoctorManaged prints the compliance report of the managed settings. It exits 0 when the device complies, 1 on
// drift and 2 when the managed settings are missing or do not parse.
func runDoctorManaged(cmd *cobra.Command) error {
	ctx := cmd.Context()
	settings, loadErr := loadManagedSettings(ctx)
	home, _ := os.UserHomeDir()
	cwd, _ := os.Getwd()

	integrations, err := managed.DefaultIntegrationPaths(runtime.GOOS, home)
	if err != nil {
		return fmt.Errorf("find the system folders of the integrations: %w", err)
	}
	probeHostedMCP := sync.OnceValues(func() (string, string) { return hostedMCP(ctx) })
	cfg := managed.AuditConfig{
		Settings:     settings,
		LoadErr:      loadErr,
		Version:      versionCheck(settings, logger.Version),
		Env:          os.Getenv,
		Packages:     managed.DefaultPackagePaths(runtime.GOOS, home, cwd, os.Getenv),
		Integrations: integrations,
		GatewayHost:  gatewayHost,
		PackageRoute: auditManagedPackageRoute,
		PackageGate: func(ctx context.Context, host, ecosystem string) error {
			eco := pkgpolicy.Ecosystem(ecosystem)
			for _, manager := range auditedGatewayManagers(eco, settings.RequiredGuardrails.PackageManagerPaths) {
				if err := pkgpolicy.CheckManagerGateway(ctx, host, eco, manager); err != nil {
					return err
				}
			}
			return nil
		},
		LookPath:  exec.LookPath,
		GitHooks:  gitHookStates,
		HostedMCP: func(context.Context) (string, string) { return probeHostedMCP() },
	}
	report := managed.Audit(ctx, cfg)

	data, err := json.Marshal(report)
	if err != nil {
		return err
	}
	if doctorJSON {
		if err := writeDoctorJSON(cmd.OutOrStdout(), data); err != nil {
			return err
		}
	} else if err := printView(cmd, data, func() (string, error) { return managedReportText(report), nil }); err != nil {
		return err
	}

	var sendErr error
	if doctorReport {
		sendErr = reportDevice(ctx, cmd, report, settings, cfg)
		if errors.Is(sendErr, errDeviceReportRoute) {
			sendErr = nil
		}
	}
	switch {
	case !report.Present:
		return withExitCode(2, errors.New("the managed settings are missing or not valid"))
	case !report.Compliant():
		return withExitCode(1, errors.New("this device does not comply with the managed settings"))
	case sendErr != nil:
		return withExitCode(ExitNetworkError, sendErr)
	}
	return nil
}

func auditedGatewayManagers(eco pkgpolicy.Ecosystem, paths map[string]string) []string {
	var managers []string
	switch eco {
	case pkgpolicy.EcosystemPyPI:
		if paths["pdm"] != "" {
			managers = append(managers, "pdm")
		}
		if paths["pipenv"] != "" {
			managers = append(managers, "pipenv")
		} else if paths["poetry"] != "" {
			managers = append(managers, "poetry")
		}
	case pkgpolicy.EcosystemConda:
		if paths["pixi"] != "" {
			managers = append(managers, "pixi")
		}
	}
	if len(managers) == 0 {
		return []string{""}
	}
	return managers
}

func auditManagedPackageRoute(settings *managed.Settings, name string) (string, error) {
	eco := string(packageManagers[name])
	if err := validateManagedRun(settings, []string{name}, true, os.Environ()); err != nil {
		return eco, err
	}
	path, err := exec.LookPath(name)
	if err != nil || !filepath.IsAbs(path) || managed.VerifyPackageDirectory(filepath.Dir(path)) != nil {
		return eco, errManagedPackage
	}
	if runtime.GOOS != "windows" {
		path, err = os.Readlink(path)
		if err != nil {
			return eco, errManagedPackage
		}
	}
	if managed.VerifyPackageExecutable(path) != nil {
		return eco, errManagedPackage
	}
	self, err := os.Executable()
	if err != nil {
		return eco, errManagedPackage
	}
	return eco, verifyManagedPackageTarget(self, path, settings.RequiredGuardrails.PackageManagerPaths[name])
}

func verifyManagedPackageTarget(self, path, manager string) error {
	cli, err := os.Stat(self)
	if err != nil {
		return errManagedPackage
	}
	target, err := os.Stat(path)
	if err != nil || !os.SameFile(cli, target) {
		return errManagedPackage
	}
	native, err := os.Stat(manager)
	if err != nil || os.SameFile(cli, native) {
		return errManagedPackage
	}
	return nil
}

// reportDevice signs in as the user and sends the compliance report of this device.
func reportDevice(ctx context.Context, cmd *cobra.Command, report managed.Report, settings *managed.Settings, cfg managed.AuditConfig) error {
	authCtx, err := resolveCommandAuth(ctx)
	if err != nil {
		err = fmt.Errorf("the device report was not sent: %w", err)
		fmt.Fprintln(cmd.ErrOrStderr(), err)
		return err
	}
	return sendDeviceReport(ctx, cmd, report, settings, cfg, apiDeviceReporter{client: authCtx.APIClient()},
		deviceReportDestination(authCtx.DataHost, authCtx.QueryParams))
}

// deviceReportDestination names the API host and the organisation that a device report goes to, so a report to
// another host or organisation is sent at once.
func deviceReportDestination(host string, query map[string]string) string {
	keys := make([]string, 0, len(query))
	for k := range query {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	var b strings.Builder
	b.WriteString(host)
	for _, k := range keys {
		fmt.Fprintf(&b, "\x00%s=%s", k, query[k])
	}
	return b.String()
}

// sendDeviceReport sends the compliance report of this device with reporter to destination, when it changed or once a
// day, and says on stderr what happened.
func sendDeviceReport(ctx context.Context, cmd *cobra.Command, report managed.Report, settings *managed.Settings,
	cfg managed.AuditConfig, reporter managed.DeviceReporter, destination string) error {
	stateDir := chatStateDir()
	if stateDir == "" {
		err := errors.New("the device report cannot be sent: your home folder is unknown")
		fmt.Fprintln(cmd.ErrOrStderr(), err)
		return err
	}
	deviceID, err := managed.LoadDeviceID(filepath.Join(stateDir, "device-id"))
	if err != nil {
		err = fmt.Errorf("the device report cannot be sent: %w", err)
		fmt.Fprintln(cmd.ErrOrStderr(), err)
		return err
	}
	home, _ := os.UserHomeDir()
	hostname, err := os.Hostname()
	if err != nil {
		err = fmt.Errorf("the device report cannot be sent: read the host name: %w", err)
		fmt.Fprintln(cmd.ErrOrStderr(), err)
		return err
	}
	firewall, fwErr := managed.ReadFirewallDevice(managed.FirewallDevicePaths(runtime.GOOS, home, os.Getenv))
	if fwErr != nil {
		report.Checks = append(report.Checks, managed.Check{Name: "Device helper link", Status: managed.StatusUnknown, Detail: fwErr.Error()})
	}

	device := managed.BuildDeviceReport(managed.ReportInput{
		Report: report, Settings: settings, LoadErr: cfg.LoadErr, CLIVersion: logger.Version, Hostname: hostname, GOOS: runtime.GOOS,
		DeviceID: deviceID, Firewall: firewall, Installed: integrationInstalled(home),
		Integrations: managed.AuditIntegrations(ctx, cfg),
	})
	out, err := managed.SendDeviceReport(ctx, reporter, device, destination, filepath.Join(stateDir, "device-report.json"), time.Now())
	switch {
	case errors.Is(err, errDeviceReportRoute):
		fmt.Fprintln(cmd.ErrOrStderr(), "The device report was not sent: your Nullify organisation cannot receive device reports yet (the package firewall is off, or the server does not have the route).")
		return err
	case err != nil:
		err = fmt.Errorf("the device report was not sent: %w", err)
		fmt.Fprintln(cmd.ErrOrStderr(), err)
		return err
	case !out.Sent:
		fmt.Fprintln(cmd.ErrOrStderr(), "The device report was not sent: nothing changed since the last report, less than a day ago.")
	case out.LinkRefused:
		fmt.Fprintf(cmd.ErrOrStderr(), "Sent the device report without the device helper link, because Nullify did not accept "+
			"the device helper credential of this device. Nullify says this device is %s.\n", out.Result.ComplianceState)
	default:
		fmt.Fprintf(cmd.ErrOrStderr(), "Sent the device report. Nullify says this device is %s.\n", out.Result.ComplianceState)
	}
	return nil
}

// integrationInstalled reports whether the tool of an integration is on this device: its program is on PATH, or its
// folder is in the home folder home.
func integrationInstalled(home string) func(target string) bool {
	signs := map[string]struct {
		program string
		dirs    []string
	}{
		"claude-code": {program: "claude", dirs: []string{".claude"}},
		"codex":       {program: "codex", dirs: []string{".codex"}},
		"cursor":      {program: "cursor", dirs: []string{".cursor", "/Applications/Cursor.app"}},
		"vscode":      {program: "code", dirs: []string{".vscode", "/Applications/Visual Studio Code.app"}},
	}
	return func(target string) bool {
		sign := signs[target]
		if _, err := exec.LookPath(sign.program); err == nil {
			return true
		}
		for _, dir := range sign.dirs {
			if !filepath.IsAbs(dir) {
				dir = filepath.Join(home, dir)
			}
			if _, err := os.Stat(dir); err == nil {
				return true
			}
		}
		return false
	}
}

// errDeviceReportRoute is returned when Nullify answers 404, 405 or 501 to a device report: the package firewall is off
// for the organisation, or the server does not have the route yet. A server that has GET /pkgfirewall/devices/{id}
// but not the POST route answers 405.
var errDeviceReportRoute = errors.New("this Nullify organisation cannot receive device reports")

var (
	errDeviceReportRefused = errors.New("the device report was refused. Sign in as yourself with 'nullify auth login': " +
		"an API token cannot send device reports, and your role needs the finding:read permission")
	errDeviceReportLimit = errors.New("you already send reports from 20 devices. A device that has not reported for 90 " +
		"days is removed, which frees a place")
)

// apiDeviceReporter sends device reports with POST /pkgfirewall/devices/checks, signed in as the user.
type apiDeviceReporter struct {
	client *api.Client
}

// ReportDevice implements managed.DeviceReporter.
func (r apiDeviceReporter) ReportDevice(ctx context.Context, report managed.DeviceReport) (managed.DeviceReportResult, error) {
	var res managed.DeviceReportResult
	err := r.client.ReportPkgFirewallDeviceCheck(ctx, report, &res)
	return res, deviceReportError(err, report.FirewallDevice != nil)
}

// deviceReportError turns the API error of a device report into the error that says what to do. linked is set when
// the report carried the device helper credential.
func deviceReportError(err error, linked bool) error {
	var apiErr *apierror.APIError
	if !errors.As(err, &apiErr) {
		return err
	}
	switch {
	case apiErr.StatusCode == http.StatusNotFound, apiErr.StatusCode == http.StatusMethodNotAllowed,
		apiErr.StatusCode == http.StatusNotImplemented:
		return errDeviceReportRoute
	case apiErr.StatusCode == http.StatusForbidden && linked:
		return fmt.Errorf("%w: %w", managed.ErrDeviceLinkRefused, err)
	case apiErr.StatusCode == http.StatusForbidden:
		return fmt.Errorf("%w: %w", errDeviceReportRefused, err)
	case apiErr.StatusCode == http.StatusConflict:
		return fmt.Errorf("%w: %w", errDeviceReportLimit, err)
	}
	return err
}

// versionCheck compares the version of the CLI with the minimumVersion of settings.
func versionCheck(settings *managed.Settings, version string) managed.Check {
	check := managed.Check{Name: "CLI version", Status: managed.StatusOK}
	if !settings.Present() || settings.MinimumVersion == "" {
		check.Detail = "This is version " + version + ". The managed settings set no minimum version."
		return check
	}
	if err := checkMinimumVersion(settings, version); err != nil {
		check.Status, check.Detail = managed.StatusDrift, chat.Sentence(err.Error())
		return check
	}
	check.Detail = fmt.Sprintf("This is version %s, and your organisation requires %s or later.", version, settings.MinimumVersion)
	return check
}

// gatewayHost reads the host of the organisation's package firewall gateway from GET /pkgfirewall/policy. That route
// needs the permission config:read, so for most members it is refused and the gateway cannot be confirmed.
func gatewayHost(ctx context.Context) (string, error) {
	authCtx, err := resolveCommandAuth(ctx)
	if err != nil {
		return "", fmt.Errorf("sign in to read the gateway of your organisation: %w", err)
	}
	c, err := orgAPIClient(ctx, authCtx, authCtx.QueryParams)
	if err != nil {
		return "", err
	}
	out, err := c.ListPkgfirewallPolicy(ctx, api.ListPkgfirewallPolicyInput{})
	if err != nil {
		return "", fmt.Errorf("the firewall settings of your organisation could not be read: %w", err)
	}
	if out.GatewayHost == nil || *out.GatewayHost == "" {
		return "", errors.New("your organisation has no package firewall gateway")
	}
	return *out.GatewayHost, nil
}

// gitHookStates returns the state of each named Nullify git hook in the repository of the working folder.
func gitHookStates(ctx context.Context, names []string) (map[string]string, bool, error) {
	dir, err := gitHooksDir(ctx)
	switch {
	case errors.Is(err, errNotGitRepository):
		return nil, false, nil
	case err != nil:
		return nil, false, err
	}
	states := map[string]string{}
	for _, h := range []gitHook{preCommitHook, commitMsgHook, prePushHook} {
		if slices.Contains(names, h.name) {
			states[h.name] = hookStatus(filepath.Join(dir, h.name), h)
		}
	}
	return states, true, nil
}

// managedReportText returns the compliance report for a person to read.
func managedReportText(r managed.Report) string {
	var b strings.Builder
	for _, c := range r.Checks {
		fmt.Fprintf(&b, "%-8s %-24s %s\n", strings.ToUpper(string(c.Status)), c.Name, chat.SafeLine(c.Detail))
		for _, item := range c.Items {
			fmt.Fprintf(&b, "%34s- %s\n", "", chat.SafeLine(item))
		}
	}
	switch {
	case !r.Present:
		b.WriteString("\nResult: the managed settings are missing or not valid.")
	case r.Compliant():
		b.WriteString("\nResult: this device complies with your organisation's managed settings.")
	default:
		b.WriteString("\nResult: this device does not comply with your organisation's managed settings.")
	}
	return b.String()
}

// doctorDeps builds the dependencies of the checks. A sign-in that fails makes the checks that need it fail with
// the sign-in error; the other checks still run.
func doctorDeps(ctx context.Context) seccmd.DoctorDeps {
	deps := seccmd.DoctorDeps{
		Repo:     lib.DetectRepoFullNameFromGit,
		LookPath: exec.LookPath,
		Hooks:    func(context.Context) error { _, err := loadProjectHooks(); return err },
	}
	if home, err := os.UserHomeDir(); err == nil {
		deps.Home = home
	}

	authCtx, err := resolveCommandAuth(ctx)
	if err != nil {
		deps.Token = func(context.Context) (string, error) { return "", err }
		deps.Capabilities = func(context.Context) (chat.General, error) { return chat.General{}, err }
		deps.Client = func(context.Context) (*api.Client, error) { return nil, err }
		deps.PackageFirewall = func(context.Context) error { return err }
		if hosts, hostErr := resolveCommandHosts(ctx); hostErr == nil {
			deps.BaseURL = instance.BaseURL(hosts.DataHost)
		}
		return deps
	}

	deps.BaseURL = instance.BaseURL(authCtx.DataHost)
	c, clientErr := orgAPIClient(ctx, authCtx, authCtx.QueryParams)
	deps.PackageFirewall = pkgpolicy.NewChecker(pkgpolicy.Config{
		Explainer: pkgpolicy.APIExplainer{Client: func(context.Context) (*api.Client, error) { return c, clientErr }},
		UserAgent: "Nullify-CLI/" + logger.Version,
	}).Probe
	getToken, refreshToken := mcpTokenProviders(authCtx.AuthHost)
	deps.Token = getToken
	deps.Client = func(context.Context) (*api.Client, error) { return authCtx.APIClient(), nil }
	deps.Capabilities = func(ctx context.Context) (chat.General, error) {
		httpClient, err := client.NewRefreshingHTTPClientWithContext(ctx, authCtx.DataHost, getToken, refreshToken)
		if err != nil {
			return chat.General{}, err
		}
		rest := &chat.REST{
			BaseURL:    deps.BaseURL,
			HTTPClient: httpClient,
			Query:      authCtx.QueryParams,
			UserAgent:  "Nullify-CLI/" + logger.Version,
			RetryDelay: 500 * time.Millisecond,
		}
		return rest.EnsureGeneral(ctx)
	}
	return deps
}
