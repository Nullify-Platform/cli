package operator

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"slices"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// IntegrationStatus is one row of integrations list.
type IntegrationStatus struct {
	Name       string `json:"name"`
	Title      string `json:"title"`
	Configured bool   `json:"configured"`
	Detail     string `json:"detail"`
	// Register are the addresses to register in the app of the product.
	Register []string `json:"register,omitempty"`
	Command  string   `json:"command"`
}

// IntegrationPlan is the data of the preview of integrations create and sso
// create. It holds no secret value.
type IntegrationPlan struct {
	Name       string            `json:"name"`
	Register   []string          `json:"register"`
	Steps      []string          `json:"steps,omitempty"`
	Open       string            `json:"open,omitempty"`
	Secret     string            `json:"secret"`
	SecretKeys []string          `json:"secretKeys"`
	Values     map[string]string `json:"values"`
	Missing    []string          `json:"missing,omitempty"`
}

// integrationInput is one answer of an integration: a setting of the values,
// or a key of its Secret.
type integrationInput struct {
	flag   string
	prompt string
	usage  string
	// value is the values key that the answer sets; empty for a secret or
	// for an answer that only the plan reads, such as the Entra tenant id.
	value string
	// secretKey is the key of the Secret that holds the answer; empty for
	// a setting.
	secretKey string
	optional  bool
}

// integrationEnv is what the commands read from the installed release.
type integrationEnv struct {
	values *chartValues
	// computed are the values of the release with the defaults of the chart.
	computed map[string]any
	domain   string
	// api is the API origin, https://<domain>/api.
	api string
	// webhook is the origin of the public webhook host, or "" when the
	// release has none.
	webhook string
}

// webhookURL is the address of path on the public webhook host, with a
// placeholder for a host that the release does not have yet.
func (e integrationEnv) webhookURL(path string) string {
	return firstNonEmpty(e.webhook, "https://<exposure.webhooks.host>") + path
}

// has reports a values key that the release sets to a value that is not
// empty.
func (e integrationEnv) has(path string) bool {
	value, ok := valueTree{e.computed}.get(path)
	if !ok || value == nil {
		return false
	}
	switch v := value.(type) {
	case string:
		return v != ""
	case []any:
		return len(v) > 0
	case map[string]any:
		return len(v) > 0
	}
	return true
}

func (e integrationEnv) value(path string) string {
	value, _ := valueTree{e.computed}.get(path)
	text, _ := value.(string)
	return text
}

// integrationPlan is what one integration registers, asks and sets.
type integrationPlan struct {
	register []string
	steps    []string
	// open is the page of the product where the operator registers the app.
	open string
	// values are the settings besides the answers.
	values map[string]any
	next   string
	// create registers the app itself with --apply (az, the Okta API) and
	// fills the answers.
	create func(ctx context.Context, cmd *cobra.Command, o *integrationOptions) error
	// write runs with --apply before the answers are asked, such as the
	// Forge app files of Jira.
	write func(ctx context.Context, cmd *cobra.Command, s *settings, k *kube) error
}

// integrationSpec is one integration of integrations create or one provider
// of sso create.
type integrationSpec struct {
	name, title, short string
	// secretValue is the values key that names the Secret; defaultSecret is
	// its name when the values name none.
	secretValue, defaultSecret string
	// configured is the values key whose value turns the integration on.
	configured string
	// inbound is true when the product calls the install from the internet,
	// on the public webhook host.
	inbound bool
	inputs  []integrationInput
	flags   func(f *pflag.FlagSet, o *integrationOptions)
	plan    func(e integrationEnv, o *integrationOptions) (integrationPlan, error)
	example string
}

// integrationOptions are the flags of one create command.
type integrationOptions struct {
	apply, noBrowser                            bool
	secretName, testTimeout                     string
	webhookHost, webhookClass, webhookAllowFrom string
	webhookGateway, ingressPeerNamespace        string
	replaceDex                                  bool
	answers                                     map[string]*string
	// known are secret answers by flag that the command got itself, such as
	// the client secret that az made. They are never printed.
	known                                        map[string]string
	useAz                                        bool
	appDir                                       string
	adminGroup, adminSubject, oktaOrg, oktaToken string
}

func (o *integrationOptions) answer(flag string) *string {
	if o.answers == nil {
		o.answers = map[string]*string{}
	}
	if o.answers[flag] == nil {
		o.answers[flag] = new(string)
	}
	return o.answers[flag]
}

func integrationsCommand(s *settings) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "integrations",
		Aliases: []string{"apps"},
		Short:   "Connect Slack, Linear, Microsoft Teams, Jira and the GitLab connect flow to the release",
		Long: "integrations shows the optional integrations of the release and connects each one: create prints the addresses to\n" +
			"register and the steps in the product, opens its page, asks for the client id and the secrets (or takes them from\n" +
			"flags), writes the Secret in the release namespace and sets the values as config set does. Without --apply it\n" +
			"prints a preview and changes nothing. It is safe to run again.",
	}
	create := &cobra.Command{
		Use:   "create <slack|linear|teams|jira|gitlab>",
		Short: "Register an integration and connect it to the release",
	}
	for _, spec := range integrationSpecs {
		create.AddCommand(integrationCreateCommand(s, spec))
	}
	cmd.AddCommand(integrationsListCommand(s), create)
	return cmd
}

func ssoCommand(s *settings) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "sso",
		Short: "Connect your identity provider for sign-in (identity.mode oidc)",
	}
	create := &cobra.Command{
		Use:   "create <entra|okta|google|keycloak|oidc>",
		Short: "Register Nullify at your identity provider and sign people in through it",
		Long: "create prints the redirect URIs and the steps of the provider (with --use-az for Entra ID or an Okta API token,\n" +
			"it registers the application itself), asks for the client id and the client secret, writes the Secret and sets\n" +
			"identity.mode oidc with the issuer, the client, the scopes and the required claims of the provider. It changes how\n" +
			"everybody signs in: keep an administrator (--admin-group or --admin-subject) that the provider signs in.",
	}
	for _, spec := range ssoSpecs {
		create.AddCommand(integrationCreateCommand(s, spec))
	}
	cmd.AddCommand(create)
	return cmd
}

func integrationsListCommand(s *settings) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "Show which integrations the release has, what is missing, and the addresses to register",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			k, err := s.installedRelease(cmd)
			if err != nil {
				return err
			}
			e, err := readIntegrationEnv(cmd.Context(), k)
			if err != nil {
				return err
			}
			var rows []IntegrationStatus
			for _, spec := range append(slices.Clone(integrationSpecs), ssoListSpec) {
				row, err := integrationStatus(cmd.Context(), k, e, spec)
				if err != nil {
					return err
				}
				rows = append(rows, row)
			}
			return emit(cmd, rows, func(w io.Writer) error {
				printIntegrationStatus(w, rows)
				return nil
			})
		},
	}
}

func printIntegrationStatus(w io.Writer, rows []IntegrationStatus) {
	for _, row := range rows {
		state := "not set up"
		if row.Configured {
			state = "set up"
		}
		_, _ = fmt.Fprintf(w, "%-10s %-11s %s\n", row.Name, state, row.Detail)
		for _, line := range row.Register {
			_, _ = fmt.Fprintf(w, "%-10s %-11s   %s\n", "", "", line)
		}
		_, _ = fmt.Fprintf(w, "%-10s %-11s   %s\n", "", "", row.Command)
	}
}

// integrationStatus says whether the release has an integration, and which
// keys its Secret lacks.
func integrationStatus(ctx context.Context, k *kube, e integrationEnv, spec integrationSpec) (IntegrationStatus, error) {
	row := IntegrationStatus{Name: spec.name, Title: spec.title, Command: "nullify selfhosted integrations create " + spec.name}
	if spec.name == ssoListSpec.name {
		row.Command = "nullify selfhosted sso create <entra|okta|google|keycloak|oidc>"
	}
	plan, err := spec.plan(e, &integrationOptions{})
	if err == nil {
		row.Register = plan.register
	}
	setting := e.value(spec.configured)
	secret := e.value(spec.secretValue)
	switch {
	case setting == "":
		row.Detail = spec.title + ": " + spec.configured + " is empty"
		if spec.inbound && e.webhook == "" {
			row.Detail += "; it also needs the public webhook host (exposure.webhooks.host)"
		}
		return row, nil
	case secret == "":
		row.Detail = spec.secretValue + " is empty: it names the Secret with " + strings.Join(spec.secretKeys(), ", ")
		return row, nil
	}
	_, data, found, err := readSecret(ctx, k, secret)
	if err != nil {
		return row, err
	}
	var missing []string
	for _, key := range spec.secretKeys() {
		if len(data[key]) == 0 {
			missing = append(missing, key)
		}
	}
	switch {
	case !found:
		row.Detail = "Secret " + secret + " does not exist"
	case len(missing) > 0:
		row.Detail = "Secret " + secret + " has no key " + strings.Join(missing, ", ")
	case spec.inbound && e.webhook == "":
		row.Detail = spec.title + " calls the install from the internet, and the release has no public webhook host (exposure.webhooks.host)"
	default:
		row.Configured = true
		row.Detail = fmt.Sprintf("%s %s, Secret %s", spec.configured, setting, secret)
	}
	return row, nil
}

func (spec integrationSpec) secretKeys() []string {
	var keys []string
	for _, in := range spec.inputs {
		if in.secretKey != "" {
			keys = append(keys, in.secretKey)
		}
	}
	return keys
}

// readIntegrationEnv reads the domain, the API origin and the public webhook
// host of the installed release.
func readIntegrationEnv(ctx context.Context, k *kube) (integrationEnv, error) {
	values, computed, err := installedValues(ctx, k)
	if err != nil {
		return integrationEnv{}, err
	}
	if release, err := installedRelease(ctx, k); err == nil {
		values = release
	}
	e := integrationEnv{values: values, computed: computed, domain: values.Domain}
	app := values.appURL()
	if app == "" && values.Domain != "" {
		app = "https://" + values.Domain
	}
	if e.domain == "" {
		if parsed, err := url.Parse(app); err == nil {
			e.domain = parsed.Host
		}
	}
	e.api = firstNonEmpty(values.facts.PublicURL["api"], app+"/api")
	if public, ok := values.Exposure.Webhooks.Public.(bool); values.Exposure.Webhooks.Host != "" && (!ok || public) {
		e.webhook = "https://" + values.Exposure.Webhooks.Host
	}
	return e, nil
}

func integrationCreateCommand(s *settings, spec integrationSpec) *cobra.Command {
	o := &integrationOptions{testTimeout: "10m"}
	cmd := &cobra.Command{
		Use:     spec.name,
		Short:   spec.short,
		Example: spec.example,
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, stop := interruptible(cmd.Context())
			defer stop()
			cmd.SetContext(ctx)
			return runIntegration(cmd, s, spec, o)
		},
	}
	f := cmd.Flags()
	for _, in := range spec.inputs {
		usage := in.usage
		if in.secretKey != "" {
			usage += " (file:<path> or env:<variable>; without it, the command asks on the terminal without echo)"
		}
		f.StringVar(o.answer(in.flag), in.flag, "", usage)
	}
	if spec.flags != nil {
		spec.flags(f, o)
	}
	f.StringVar(&o.secretName, "secret-name", "", "Secret of the keys in the release namespace (default "+spec.secretValue+", else "+spec.defaultSecret+")")
	if spec.inbound {
		f.StringVar(&o.webhookHost, "webhook-host", "", "public DNS name of the webhook ingress (exposure.webhooks.host), when the release has none: "+spec.title+" calls the install from the internet")
		f.StringVar(&o.webhookClass, "webhook-ingress-class", "", "IngressClass of your internet-facing ingress controller for the webhook host (exposure.webhooks.className; needed on oke, ack and onprem)")
		f.StringVar(&o.webhookAllowFrom, "webhook-allow-from", "", "CIDRs of the internet-facing load balancer or of the Pods of its controller, comma-separated (exposure.webhooks.allowFrom)")
		f.StringVar(&o.webhookGateway, "webhook-gateway-parent", "", "internet-facing Gateway of the webhook host as namespace/name[/section] (exposure.webhooks.gateway.parentRefs), with ingress.mode gateway")
		f.StringVar(&o.ingressPeerNamespace, "ingress-peer-namespace", "", "namespace of the private ingress controller Pods (ingress.allowFrom), when a public controller of the same kind serves the webhook host (default the usual namespace of the controller)")
	}
	f.BoolVar(&o.noBrowser, "no-browser", false, "print the page of the product instead of opening it in a browser")
	f.BoolVar(&o.apply, "apply", false, "write the Secret and set the values of the release (default: print the preview only)")
	f.StringVar(&o.testTimeout, "test-timeout", o.testTimeout, "helm test timeout of the smoke test after the upgrade")
	return cmd
}

// runIntegration previews an integration, and with --apply registers it,
// asks for its answers, writes its Secret and sets its values through the
// path of config set.
func runIntegration(cmd *cobra.Command, s *settings, spec integrationSpec, o *integrationOptions) error {
	ctx := cmd.Context()
	k, err := s.installedRelease(cmd)
	if err != nil {
		return err
	}
	e, err := readIntegrationEnv(ctx, k)
	if err != nil {
		return err
	}
	p := newPrompter(cmd.InOrStdin(), cmd.ErrOrStderr())
	extra := map[string]any{}
	if spec.inbound && e.webhook == "" {
		if err := askWebhookHost(o, p, e); err != nil {
			return err
		}
		if o.webhookHost == "" {
			return fmt.Errorf("%w: %s calls the install from the internet, and release %s has no public webhook host. Give --webhook-host <public DNS name> "+
				"(exposure.webhooks.host, such as %s). Nothing changed", ErrInvalidOption, spec.title, k.release, webhookHostDefault(e.domain))
		}
		missing, notes, err := webhookRoute(o, e, extra)
		if err != nil {
			return err
		}
		for _, note := range notes {
			_, _ = fmt.Fprintln(cmd.ErrOrStderr(), "NOTE: "+note)
		}
		if len(missing) > 0 {
			return fmt.Errorf("%w: the public webhook host %s needs more of its route on platform %s: give %s. Nothing changed",
				ErrInvalidOption, o.webhookHost, firstNonEmpty(e.values.Platform, "onprem"), strings.Join(missing, ", "))
		}
		e.webhook = "https://" + o.webhookHost
	}
	plan, err := spec.plan(e, o)
	if err != nil {
		return err
	}
	if spec.secretValue == ssoListSpec.secretValue {
		if err := confirmReplaceDex(spec, e, o, p); err != nil {
			return err
		}
	}
	secret := firstNonEmpty(o.secretName, e.value(spec.secretValue), spec.defaultSecret)
	addPlanValues(extra, spec, plan, o, secret)

	out := cmd.OutOrStdout()
	preview := integrationPreview(spec, plan, secret, o, extra)
	printIntegrationPlan(out, spec, preview)
	if !o.apply {
		if len(preview.Missing) == 0 {
			return setIntegrationValues(cmd, s, spec, o, secret, extra, nil)
		}
		_, _ = fmt.Fprintf(out, "With --apply, the command asks for %s on the terminal (or give the flags), writes Secret %s and sets the values. "+
			"Until then, the preview renders only the values that do not need them.\n", strings.Join(preview.Missing, ", "), secret)
		return setIntegrationValues(cmd, s, spec, o, secret, previewValues(extra, spec, o), nil)
	}

	if plan.write != nil {
		if err := plan.write(ctx, cmd, s, k); err != nil {
			return err
		}
	}
	if plan.create != nil {
		if err := plan.create(ctx, cmd, o); err != nil {
			return err
		}
	} else if plan.open != "" && p != nil && !o.noBrowser {
		if err := githubOpenBrowser(plan.open); err != nil {
			_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "Could not open the browser (%v): open the page above yourself.\n", err)
		}
	}
	data, err := askIntegrationInputs(spec, o, p)
	if err != nil {
		return err
	}
	if plan, err = spec.plan(e, o); err != nil {
		return err
	}
	addPlanValues(extra, spec, plan, o, secret)
	if err := setIntegrationValues(cmd, s, spec, o, secret, extra, data); err != nil {
		return err
	}
	if plan.next != "" {
		_, _ = fmt.Fprintf(out, "Next: %s\n", plan.next)
	}
	return nil
}

// addPlanValues adds the values of the plan, of the answers that are
// settings, and the name of the Secret.
func addPlanValues(values map[string]any, spec integrationSpec, plan integrationPlan, o *integrationOptions, secret string) {
	for key, value := range plan.values {
		values[key] = value
	}
	for _, in := range spec.inputs {
		if in.value != "" && *o.answer(in.flag) != "" {
			values[in.value] = *o.answer(in.flag)
		}
	}
	values[spec.secretValue] = secret
}

// askWebhookHost asks for the public webhook host on a terminal with
// --apply when the release has none and no flag gives it.
func askWebhookHost(o *integrationOptions, p *prompter, e integrationEnv) error {
	if o.webhookHost != "" || p == nil || !o.apply {
		return nil
	}
	_, _ = fmt.Fprintln(p.out, "The release has no public webhook host, the only address of the install on the internet (exposure.webhooks.host).")
	answer, err := p.askValid(question{flag: "webhook-host", prompt: "Public DNS name of the webhook ingress", fallback: webhookHostDefault(e.domain)})
	if err != nil {
		return err
	}
	o.webhookHost = answer
	return nil
}

// webhookRoute adds the values of the public webhook route of the flags, as
// setup does: the host, the internet-facing class or Gateway, the peers of
// the webhook port and, when a public controller of the same kind as the
// private one would match the private peers, the namespace of the private
// controller Pods. It returns the flags that the chart needs and that the
// release and the flags do not give, and a line for each default it takes.
func webhookRoute(o *integrationOptions, e integrationEnv, values map[string]any) (missing, notes []string, err error) {
	if err := validateDomainFlag(o.webhookHost); err != nil {
		return nil, nil, fmt.Errorf("--webhook-host: %w", err)
	}
	values["exposure.webhooks.host"] = o.webhookHost

	platform := e.values.Platform
	a := &answers{platform: platform, ingressMode: firstNonEmpty(e.values.Ingress.Mode, "ingress"),
		ingressClass: firstNonEmpty(e.values.Ingress.ClassName, presetIngressClass(platform)),
		webhookClass: firstNonEmpty(o.webhookClass, e.value("exposure.webhooks.className"))}
	switch {
	case a.ingressMode == "gateway":
		if o.webhookGateway != "" {
			values["exposure.webhooks.gateway.parentRefs"] = []any{gatewayParentRef(o.webhookGateway)}
		} else if !e.has("exposure.webhooks.gateway.parentRefs") {
			missing = append(missing, "--webhook-gateway-parent <namespace/name of the internet-facing Gateway>")
		}
	case o.webhookClass != "":
		values["exposure.webhooks.className"] = o.webhookClass
	case a.publicWebhookClass() == "":
		missing = append(missing, "--webhook-ingress-class <IngressClass of your internet-facing ingress controller> (platform "+firstNonEmpty(platform, "onprem")+" has no public class)")
	}

	if o.webhookAllowFrom != "" {
		cidrs, err := nonzeroCIDRs("webhook-allow-from", o.webhookAllowFrom)
		if err != nil {
			return nil, nil, err
		}
		var peers []any
		for _, cidr := range strings.Split(cidrs, ",") {
			peers = append(peers, map[string]any{"ipBlock": map[string]any{"cidr": strings.TrimSpace(cidr)}})
		}
		values["exposure.webhooks.allowFrom"] = peers
	} else if !a.chartDerivesWebhookPeers() && !e.has("exposure.webhooks.allowFrom") {
		missing = append(missing, "--webhook-allow-from <CIDRs of the internet-facing load balancer, or of the Pods of its controller>")
	}

	if pods := anyNamespaceIngressPods[a.ingressClass]; a.ingressMode == "ingress" && pods != "" && len(e.values.Ingress.AllowFrom) == 0 {
		namespace := firstNonEmpty(o.ingressPeerNamespace, ingressNamespaceDefault(platform), pods)
		values["ingress.allowFrom"] = []any{map[string]any{"namespaceSelector": map[string]any{"matchLabels": map[string]any{"kubernetes.io/metadata.name": namespace}}}}
		if o.ingressPeerNamespace == "" {
			notes = append(notes, fmt.Sprintf("The private ingress class %s admits its controller Pods in any namespace, and the public controller would match them too: "+
				"the command admits only namespace %s (ingress.allowFrom). Give --ingress-peer-namespace when your private controller runs in another namespace.", a.ingressClass, namespace))
		}
	}
	return missing, notes, nil
}

// previewValues are the values that a preview renders: all of them, or,
// while a setting of the integration is missing, only the route of the
// install, because the chart checks the settings of an integration together.
func previewValues(values map[string]any, spec integrationSpec, o *integrationOptions) map[string]any {
	if !slices.ContainsFunc(spec.inputs, func(in integrationInput) bool { return in.secretKey == "" && !in.optional && *o.answer(in.flag) == "" }) {
		return values
	}
	route := map[string]any{}
	for key, value := range values {
		if strings.HasPrefix(key, "exposure.") || strings.HasPrefix(key, "ingress.") {
			route[key] = value
		}
	}
	return route
}

// integrationPreview is the plan without secret values: the answers that a
// flag gives and those that --apply asks.
func integrationPreview(spec integrationSpec, plan integrationPlan, secret string, o *integrationOptions, extra map[string]any) IntegrationPlan {
	preview := IntegrationPlan{Name: spec.name, Register: plan.register, Steps: plan.steps, Open: plan.open, Secret: secret, SecretKeys: spec.secretKeys(), Values: map[string]string{}}
	for key, value := range extra {
		preview.Values[key] = valueText(value)
	}
	for _, in := range spec.inputs {
		answer := *o.answer(in.flag)
		if in.value != "" && answer == "" {
			preview.Values[in.value] = "<from --" + in.flag + ">"
		}
		if answer == "" && !in.optional && plan.create == nil {
			preview.Missing = append(preview.Missing, "--"+in.flag)
		}
	}
	return preview
}

func valueText(value any) string {
	if text, ok := value.(string); ok {
		return text
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return fmt.Sprint(value)
	}
	return string(raw)
}

func printIntegrationPlan(w io.Writer, spec integrationSpec, preview IntegrationPlan) {
	_, _ = fmt.Fprintf(w, "%s\n", spec.title)
	if len(preview.Register) > 0 {
		_, _ = fmt.Fprintln(w, "\nRegister these in the app:")
		for _, line := range preview.Register {
			_, _ = fmt.Fprintf(w, "  - %s\n", line)
		}
	}
	if len(preview.Steps) > 0 {
		_, _ = fmt.Fprintln(w, "\nSteps:")
		for i, line := range preview.Steps {
			_, _ = fmt.Fprintf(w, "  %d. %s\n", i+1, line)
		}
	}
	if preview.Open != "" {
		_, _ = fmt.Fprintf(w, "\nPage: %s\n", preview.Open)
	}
	_, _ = fmt.Fprintf(w, "\nSecret %s in the release namespace, keys %s (values never shown).\n", preview.Secret, strings.Join(preview.SecretKeys, ", "))
	_, _ = fmt.Fprintln(w, "Values:")
	for _, key := range sortedKeys(preview.Values) {
		_, _ = fmt.Fprintf(w, "  %s: %s\n", key, preview.Values[key])
	}
	_, _ = fmt.Fprintln(w)
}

// askIntegrationInputs asks for each answer that no flag gives, on a
// terminal (a secret without echo), and returns the Secret data. Without a
// terminal it names the flags that are missing.
func askIntegrationInputs(spec integrationSpec, o *integrationOptions, p *prompter) (map[string][]byte, error) {
	var missing []string
	data := map[string][]byte{}
	for _, in := range spec.inputs {
		answer := o.answer(in.flag)
		if known := o.known[in.flag]; known != "" && *answer == "" {
			data[in.secretKey] = []byte(known)
			continue
		}
		if *answer == "" && p != nil {
			value, err := p.askValid(question{flag: in.flag, prompt: in.prompt, secret: in.secretKey != "", optional: in.optional})
			if err != nil {
				return nil, err
			}
			*answer = value
		}
		if *answer == "" {
			if !in.optional {
				missing = append(missing, "--"+in.flag)
			}
			continue
		}
		if in.secretKey == "" {
			continue
		}
		value, err := resolveSecret(*answer, false)
		if err != nil {
			return nil, fmt.Errorf("--%s: %w", in.flag, err)
		}
		data[in.secretKey] = []byte(value)
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("%w: give %s (on a terminal, the command asks for them). Nothing changed", ErrInvalidOption, strings.Join(missing, ", "))
	}
	return data, nil
}

// setIntegrationValues sets the values through the path of config set: a
// preview of the change without --apply, else the Secret, the upgrade and
// the stored values of setup.
func setIntegrationValues(cmd *cobra.Command, s *settings, spec integrationSpec, o *integrationOptions, secret string, values map[string]any, data map[string][]byte) error {
	keys := sortedKeys(values)
	change := configChangeOptions{apply: o.apply, testTimeout: o.testTimeout}
	if o.apply && len(data) > 0 {
		change.secrets = []secretWrite{{name: secret, data: data}}
	}
	if !o.apply {
		preview := map[string][]byte{}
		for _, key := range spec.secretKeys() {
			preview[key] = nil
		}
		change.secrets = []secretWrite{{name: secret, data: preview}}
	}
	return s.changeConfig(cmd, change, keys, func(current map[string]any) {
		for _, key := range keys {
			setPath(current, key, values[key])
		}
	}, false)
}

// runAz runs the Azure CLI and returns its standard output, which can hold a
// secret: the caller never prints it.
func runAz(ctx context.Context, args ...string) (string, error) {
	if err := requireTools("az"); err != nil {
		return "", err
	}
	out, err := capture(ctx, nil, "az "+args[0]+" "+args[1], "az", args...)
	if err != nil {
		return "", fmt.Errorf("az %s %s: %w", args[0], args[1], err)
	}
	return strings.TrimSpace(string(out)), nil
}

// azTenant returns the tenant of the signed-in Azure CLI.
func azTenant(ctx context.Context) (string, error) {
	tenant, err := runAz(ctx, "account", "show", "--query", "tenantId", "--output", "tsv")
	if err != nil {
		return "", fmt.Errorf("%w. Sign in with az login as a person who can register applications", err)
	}
	return tenant, nil
}

// azCreateApp registers a single-tenant Entra application, makes its service
// principal and a client secret, and returns the application id and the
// secret.
func azCreateApp(ctx context.Context, name string, extra ...string) (string, string, error) {
	args := append([]string{"ad", "app", "create", "--display-name", name, "--sign-in-audience", "AzureADMyOrg", "--query", "appId", "--output", "tsv"}, extra...)
	appID, err := runAz(ctx, args...)
	if err != nil {
		return "", "", err
	}
	if _, err := runAz(ctx, "ad", "sp", "create", "--id", appID, "--query", "id", "--output", "tsv"); err != nil {
		return "", "", fmt.Errorf("application %s is registered, but %w", appID, err)
	}
	secret, err := runAz(ctx, "ad", "app", "credential", "reset", "--id", appID, "--append", "--display-name", "nullify", "--years", "1", "--query", "password", "--output", "tsv")
	if err != nil {
		return "", "", fmt.Errorf("application %s is registered, but %w", appID, err)
	}
	return appID, secret, nil
}
