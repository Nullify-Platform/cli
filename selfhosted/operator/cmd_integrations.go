package operator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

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
	// standIn is the value of the setting in the render check before create;
	// empty for renderStandIn.
	standIn string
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

// connectorsPage is the page of the web app that connects a vendor.
func (e integrationEnv) connectorsPage() string {
	return strings.TrimSuffix(e.api, "/api") + "/settings?tab=connectors"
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

func (e integrationEnv) boolValue(path string) bool {
	value, _ := valueTree{e.computed}.get(path)
	b, _ := value.(bool)
	return b
}

// integrationPlan is what one integration registers, asks and sets.
type integrationPlan struct {
	register []string
	steps    []string
	// open is the page of the product where the operator registers the app.
	open string
	// values are the settings besides the answers.
	values map[string]any
	// next are the steps that stay for a person after the first connection.
	next []string
	// hand are the steps for a person when an answer is missing; empty for
	// steps.
	hand []string
	// asks are the inputs that create does not fill.
	asks []string
	// prepare reads with --apply what the render check before create needs,
	// such as the tenant of az. It changes nothing.
	prepare func(ctx context.Context, o *integrationOptions) error
	// create registers the app itself with --apply through the API or the
	// command-line tool of the vendor and fills the answers. It reuses the
	// app that exists already.
	create func(ctx context.Context, cmd *cobra.Command, o *integrationOptions) error
	// after finishes the app at the vendor when the release runs with its
	// keys, such as the request URL that Slack calls to check it.
	after func(ctx context.Context, cmd *cobra.Command, o *integrationOptions) error
	// sharedSecret is the Secret of another part of the release that holds
	// the keys of the integration: the command then asks for no key and
	// writes no Secret.
	sharedSecret string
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
	// auto says in one line which flag lets the command register the app
	// itself; empty when the vendor has no way to do that.
	auto string
	// rotatePage is the page of the vendor where a person makes new secrets.
	rotatePage string
	// identity marks a sign-in provider: a release has one of them.
	identity bool
	flags    func(f *flagNames, o *integrationOptions)
	plan     func(e integrationEnv, o *integrationOptions) (integrationPlan, error)
	example  string
}

// integrationRun are the flags that all integrations of one run share.
type integrationRun struct {
	apply, noBrowser, rotate                    bool
	testTimeout                                 string
	webhookHost, webhookClass, webhookAllowFrom string
	webhookGateway, ingressPeerNamespace        string
	// prefixed is true when the flags carry the name of the integration, as
	// integrations setup has them.
	prefixed bool
	// client calls the vendors.
	client *http.Client
}

// integrationOptions are the flags and the answers of one integration.
type integrationOptions struct {
	integrationRun
	// app is the name of the integration.
	app        string
	secretName string
	replaceDex bool
	// existing are the keys of the Secret of the integration before the
	// command, and clientID the client id of the release or of the Secret, so
	// that create reuses a client secret only for the same app.
	existing map[string][]byte
	clientID string
	// rotated is true when existing are the keys that an earlier run made
	// with --rotate and that the release does not use yet.
	rotated bool
	// replaced is true when the vendor made a new secret and refuses the
	// earlier one from then on. resumed is true when an earlier run did that,
	// so that the Deployments possibly still have the earlier secret.
	replaced, resumed bool
	// created names the app that create registered or reused, for the error
	// of a later step; rotation says how to rotate a client secret that
	// expires.
	created, rotation string
	// next are the steps that stay for a person after create.
	next []string
	// done is what the command did for the integration.
	done    []IntegrationDone
	answers map[string]*string
	// tokens are the administrator credentials of the vendor by flag. The
	// command uses them once and never stores them.
	tokens map[string]*string
	// known are secret answers by flag that the command got itself, such as
	// the client secret that az made. They are never printed.
	known map[string]string
	// ids are more ids of the app that its Secret keeps for the next run.
	ids                                           map[string]string
	useAz, useTeamsCLI, useForgeCLI               bool
	appDir, jiraSite, googleClientFile            string
	adminGroup, adminSubject, oktaOrg, forgeEmail string
	memberGroup, defaultRole                      string
}

// token is the credential of a flag that create uses once.
func (o *integrationOptions) token(flag string) *string {
	if o.tokens == nil {
		o.tokens = map[string]*string{}
	}
	if o.tokens[flag] == nil {
		o.tokens[flag] = new(string)
	}
	return o.tokens[flag]
}

// flag is the name of a flag of the integration in this run, with the dashes.
func (o *integrationOptions) flag(name string) string {
	return "--" + integrationFlag(o.app, name, o.prefixed)
}

// integrationFlag is the name of a flag of app: integrations setup puts the
// name of the integration before a flag that does not have it.
func integrationFlag(app, name string, prefixed bool) string {
	if !prefixed || strings.Contains(name, app) {
		return name
	}
	return app + "-" + name
}

// flagNames registers the flags of one integration under their names in the
// command.
type flagNames struct {
	*pflag.FlagSet
	app      string
	prefixed bool
}

func (f *flagNames) str(target *string, name, value, usage string) {
	f.StringVar(target, integrationFlag(f.app, name, f.prefixed), value, usage)
}

func (f *flagNames) boolean(target *bool, name, usage string) {
	f.BoolVar(target, integrationFlag(f.app, name, f.prefixed), false, usage)
}

func (f *flagNames) secret(target *string, name, usage string) {
	secretFlag(f.FlagSet, target, integrationFlag(f.app, name, f.prefixed), usage)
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
		Short:   "Connect Slack, Linear, Microsoft Teams, Jira, the GitLab connect flow and your identity provider to the release",
		Long: "integrations shows the optional integrations of the release and connects them. setup does several in one run, and\n" +
			"create does one. Both register the app at the vendor where the vendor allows it, open the page of the vendor\n" +
			"where a person must act, take the client id and the secrets, write them to a Secret of the release namespace and\n" +
			"set the values as config set does, with one upgrade. Then check asks each vendor whether it accepts the keys.\n" +
			"Without --apply they print a preview and change nothing. A run that stops keeps what the vendors gave in the\n" +
			"Secrets of the integrations: run the same command again to continue.",
	}
	create := &cobra.Command{
		Use:   "create <slack|linear|teams|jira|gitlab>",
		Short: "Register an integration and connect it to the release",
	}
	for _, spec := range integrationSpecs {
		create.AddCommand(integrationCreateCommand(s, spec))
	}
	cmd.AddCommand(integrationsListCommand(s), integrationsSetupCommand(s), create, integrationsCheckCommand(s), integrationsManifestCommand(s))
	return cmd
}

const defaultSlackBotScopes = "app_mentions:read,channels:history,channels:manage,channels:read,chat:write,dnd:read,groups:history,groups:read,groups:write,im:history,im:read,im:write,mpim:history,mpim:read,mpim:write,reactions:read,reactions:write,users:read,users:read.email"

func integrationsManifestCommand(s *settings) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "manifest <slack>",
		Short: "Print a ready-to-paste app manifest JSON for an integration",
	}
	cmd.AddCommand(integrationsSlackManifestCommand(s))
	return cmd
}

func integrationsSlackManifestCommand(s *settings) *cobra.Command {
	var domain, webhookHost, scopes string
	cmd := &cobra.Command{
		Use:   "slack",
		Short: "Print a ready-to-paste Slack App Manifest JSON with this install's OAuth, Events, and Interactivity URLs",
		Example: "  nullify selfhosted integrations manifest slack --domain nullify.acme.example\n" +
			"  nullify selfhosted integrations manifest slack --domain nullify.acme.example --webhook-host hooks.nullify.acme.example\n" +
			"  nullify selfhosted integrations manifest slack",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			resolvedDomain := strings.TrimSpace(domain)
			resolvedWebhookHost := strings.TrimSpace(webhookHost)
			resolvedScopes := strings.TrimSpace(scopes)
			redirectURI := ""

			if resolvedDomain == "" {
				k, err := s.installedRelease(cmd)
				if err != nil {
					return fmt.Errorf("%w: --domain is required when no installed release is reachable (%v)", ErrInvalidOption, err)
				}
				e, err := readIntegrationEnv(cmd.Context(), k)
				if err != nil {
					return err
				}
				resolvedDomain = e.domain
				if resolvedWebhookHost == "" {
					if e.webhook != "" {
						if u, parseErr := url.Parse(e.webhook); parseErr == nil && u.Host != "" {
							resolvedWebhookHost = u.Host
						}
					} else if e.values != nil && e.values.Exposure.Webhooks.Host != "" {
						resolvedWebhookHost = e.values.Exposure.Webhooks.Host
					}
				}
				if resolvedScopes == "" {
					resolvedScopes = e.value("advanced.integrations.slack.scopes")
				}
				redirectURI = e.value("advanced.integrations.slack.redirectURI")
			}

			if resolvedDomain == "" {
				return fmt.Errorf("%w: --domain is required", ErrInvalidOption)
			}
			if err := validateDomainFlag(resolvedDomain); err != nil {
				return err
			}
			if resolvedWebhookHost == "" {
				resolvedWebhookHost = webhookHostDefault(resolvedDomain)
			}
			if err := validateDomainFlag(resolvedWebhookHost); err != nil {
				return err
			}
			if resolvedScopes == "" {
				resolvedScopes = defaultSlackBotScopes
			}
			if redirectURI == "" {
				redirectURI = "https://" + resolvedDomain + "/api/admin/integrations/slack/oauth/callback"
			}
			webhookOrigin := "https://" + resolvedWebhookHost
			manifest := slackManifest(redirectURI, webhookOrigin+slackWebhookPath, webhookOrigin+slackInteractivityPath, resolvedScopes)

			return emit(cmd, manifest, func(w io.Writer) error {
				encoded, err := json.MarshalIndent(manifest, "", "  ")
				if err != nil {
					return fmt.Errorf("encode the Slack app manifest: %w", err)
				}
				_, err = fmt.Fprintf(w, "%s\n", encoded)
				return err
			})
		},
	}
	f := cmd.Flags()
	f.StringVar(&domain, "domain", "", "base DNS domain of the Nullify install (default: read from the installed release)")
	f.StringVar(&webhookHost, "webhook-host", "", "public webhook DNS host (default: exposure.webhooks.host, else hooks.<domain>)")
	f.StringVar(&scopes, "scopes", "", "comma-separated Slack bot OAuth scopes (default: Nullify chart defaults)")
	return cmd
}

func ssoCommand(s *settings) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "sso",
		Short: "Connect your identity provider for sign-in",
	}
	create := &cobra.Command{
		Use:   "create <entra|okta|google|keycloak|oidc|saml|ldap>",
		Short: "Register Nullify at your identity provider and sign people in through it",
		Long: "create prints the redirect URIs and the steps of the provider (with --use-az for Entra ID or an Okta API token,\n" +
			"it registers the application itself), asks for the client id and the client secret, writes the Secret and sets\n" +
			"identity.mode oidc with the issuer, the client, the scopes and the required claims of the provider. It changes how\n" +
			"everybody signs in: keep an administrator (--admin-group or --admin-subject) that the provider signs in.\n" +
			"saml and ldap add a connector to the Dex of the release (identity.mode dex) and keep its other connectors.\n" +
			"A person gets a role from --admin-group, --member-group or --default-role: without one, the sign-in is refused.",
	}
	for _, spec := range ssoSpecs {
		create.AddCommand(integrationCreateCommand(s, spec))
	}
	create.AddCommand(ssoSAMLCommand(s), ssoLDAPCommand(s))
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
			rows := []IntegrationStatus{githubStatus(e)}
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
	row := IntegrationStatus{Name: spec.name, Title: spec.title, Command: "nullify selfhosted integrations setup " + spec.name + " --apply"}
	if spec.name == ssoListSpec.name {
		row.Command = "nullify selfhosted integrations setup <entra|okta|google|keycloak|oidc> --apply"
	}
	if spec.auto != "" {
		row.Detail = ". " + spec.auto
	}
	automatic := row.Detail
	plan, err := spec.plan(e, &integrationOptions{})
	if err == nil {
		row.Register = plan.register
	}
	setting := e.value(spec.configured)
	secret := e.value(spec.secretValue)
	switch {
	case setting == "":
		row.Detail = spec.title + ": " + spec.configured + " is empty"
		if e.lacksWebhookHost(spec) {
			row.Detail += "; it also needs the public webhook host (exposure.webhooks.host)"
			row.Command += " --webhook-host " + webhookHostDefault(e.domain)
		}
		row.Detail += automatic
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
	case e.lacksWebhookHost(spec):
		row.Detail = spec.title + " calls the install from the internet, and the release has no public webhook host (exposure.webhooks.host)"
	default:
		row.Configured = true
		row.Command = "nullify selfhosted integrations check " + spec.name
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

// servesWebhooks reports whether the chart gives the integration a route on the
// public webhook host. An air-gapped release has Teams without one: its cards
// then have links and no buttons.
func (e integrationEnv) servesWebhooks(spec integrationSpec) bool {
	return spec.inbound && (spec.name != "teams" || !e.values.Advanced.AirGapped)
}

// lacksWebhookHost reports whether the integration needs the public webhook
// host and the release has none.
func (e integrationEnv) lacksWebhookHost(spec integrationSpec) bool {
	return e.servesWebhooks(spec) && e.webhook == ""
}

func integrationCreateCommand(s *settings, spec integrationSpec) *cobra.Command {
	run := &integrationRun{}
	o := &integrationOptions{app: spec.name}
	cmd := &cobra.Command{
		Use:     spec.name,
		Short:   spec.short,
		Example: spec.example,
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runIntegrations(cmd, s, run, []*integrationItem{{spec: spec, o: o}})
		},
	}
	spec.addFlags(cmd.Flags(), o, false)
	run.addFlags(cmd.Flags(), spec.inbound)
	return cmd
}

// addFlags registers the flags of the integration: its answers, its own
// flags and the name of its Secret.
func (spec integrationSpec) addFlags(set *pflag.FlagSet, o *integrationOptions, prefixed bool) {
	f := &flagNames{FlagSet: set, app: spec.name, prefixed: prefixed}
	for _, in := range spec.inputs {
		if in.secretKey != "" {
			f.secret(o.answer(in.flag), in.flag, in.usage+"; without it, the command asks on a terminal without echo")
			continue
		}
		f.str(o.answer(in.flag), in.flag, "", in.usage)
	}
	if spec.flags != nil {
		spec.flags(f, o)
	}
	f.str(&o.secretName, "secret-name", "", "Secret of the keys in the release namespace (default "+spec.secretValue+", else "+spec.defaultSecret+")")
}

// addFlags registers the flags that the integrations of a run share.
func (run *integrationRun) addFlags(f *pflag.FlagSet, inbound bool) {
	if inbound {
		f.StringVar(&run.webhookHost, "webhook-host", "", "public DNS name of the webhook ingress (exposure.webhooks.host), when the release has none: Slack, Linear, Jira and Teams call the install from the internet")
		f.StringVar(&run.webhookClass, "webhook-ingress-class", "", "IngressClass of your internet-facing ingress controller for the webhook host (exposure.webhooks.className; needed on aks, oke, ack and onprem)")
		f.StringVar(&run.webhookAllowFrom, "webhook-allow-from", "", "CIDRs of the internet-facing load balancer or of the Pods of its controller, comma-separated (exposure.webhooks.allowFrom)")
		f.StringVar(&run.webhookGateway, "webhook-gateway-parent", "", "internet-facing Gateway of the webhook host as namespace/name[/section] (exposure.webhooks.gateway.parentRefs), with ingress.mode gateway")
		f.StringVar(&run.ingressPeerNamespace, "ingress-peer-namespace", "", "namespace of the private ingress controller Pods (ingress.allowFrom), when a public controller of the same kind serves the webhook host (default the usual namespace of the controller)")
	}
	f.BoolVar(&run.rotate, "rotate", false, "replace the secrets: the command makes new ones where the vendor has an API for it, and asks for them elsewhere")
	f.BoolVar(&run.noBrowser, "no-browser", false, "print the page of the vendor instead of opening it in a browser")
	f.BoolVar(&run.apply, "apply", false, "register the apps, write their Secrets and set the values of the release (default: print the preview only)")
	f.StringVar(&run.testTimeout, "test-timeout", "10m", "helm test timeout of the smoke test after the upgrade")
}

// checkBeforeCreate renders the change with a stand-in for each setting that
// create fills, so that a value that the chart refuses stops the command
// before it registers anything at the vendor.
func checkBeforeCreate(ctx context.Context, cmd *cobra.Command, s *settings, e integrationEnv, item *integrationItem, route map[string]any) error {
	if item.plan.prepare != nil {
		if err := item.plan.prepare(ctx, item.o); err != nil {
			return err
		}
		next, err := item.spec.plan(e, item.o)
		if err != nil {
			return err
		}
		item.plan = next
	}
	values := maps.Clone(route)
	addPlanValues(values, item.spec, item.plan, item.o, item.secret)
	for _, in := range item.spec.inputs {
		if in.value != "" && *item.o.answer(in.flag) == "" {
			values[in.value] = firstNonEmpty(in.standIn, renderStandIn)
		}
	}
	keys := sortedKeys(values)
	err := s.changeConfig(cmd, configChangeOptions{checkOnly: true}, keys, func(current map[string]any) {
		for _, key := range keys {
			setPath(current, key, values[key])
		}
	}, false)
	if err != nil {
		return fmt.Errorf("%w. The command registered nothing at the vendor", err)
	}
	return nil
}

// renderStandIn is the value of a setting that create fills, in the render
// check before create.
const renderStandIn = "nullify-render-check"

// withSharedSecret returns the spec without its secret inputs when the plan
// uses the Secret of another part of the release.
func withSharedSecret(spec integrationSpec, plan integrationPlan) integrationSpec {
	if plan.sharedSecret == "" {
		return spec
	}
	spec.inputs = slices.DeleteFunc(slices.Clone(spec.inputs), func(in integrationInput) bool { return in.secretKey != "" })
	return spec
}

// clientIDPath is the values key of the client id of the integration.
func (spec integrationSpec) clientIDPath() string {
	for _, in := range spec.inputs {
		if in.flag == "client-id" {
			return in.value
		}
	}
	return ""
}

// secretFlagValue reads the value that a secret flag refers to.
func secretFlagValue(flag, input string) (string, error) {
	value, err := resolveSecret(input, false)
	if err != nil {
		return "", fmt.Errorf("--%s: %w", flag, err)
	}
	return value, nil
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
func askWebhookHost(run *integrationRun, p *prompter, e integrationEnv) error {
	if run.webhookHost != "" || p == nil || !run.apply {
		return nil
	}
	_, _ = fmt.Fprintln(p.out, "The release has no public webhook host, the only address of the install on the internet (exposure.webhooks.host).")
	answer, err := p.askValid(question{flag: "webhook-host", prompt: "Public DNS name of the webhook ingress", fallback: webhookHostDefault(e.domain)})
	if err != nil {
		return err
	}
	run.webhookHost = answer
	return nil
}

// webhookRoute adds the values of the public webhook route of the flags, as
// setup does: the host, the internet-facing class or Gateway, the peers of
// the webhook port and, when a public controller of the same kind as the
// private one would match the private peers, the namespace of the private
// controller Pods. It returns the flags that the chart needs and that the
// release and the flags do not give, and a line for each default it takes.
func webhookRoute(o *integrationRun, e integrationEnv, values map[string]any) (missing, notes []string, err error) {
	if err := validateDomainFlag(o.webhookHost); err != nil {
		return nil, nil, fmt.Errorf("--webhook-host: %w", err)
	}
	values["exposure.webhooks.host"] = o.webhookHost
	if fmt.Sprint(e.values.Exposure.Webhooks.Public) == "false" {
		values["exposure.webhooks.public"] = "auto"
		notes = append(notes, "exposure.webhooks.public is false on the release, so no public route renders: the command sets it to auto.")
	}

	platform := e.values.Platform
	a := &answers{platform: platform, ingressMode: firstNonEmpty(e.values.Ingress.Mode, "ingress"),
		webhookClass: firstNonEmpty(o.webhookClass, e.value("exposure.webhooks.className"))}
	a.ingressClass = firstNonEmpty(e.values.Ingress.ClassName, a.preset().Ingress)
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

// createdValue stands in a preview for a setting that the command itself gets
// when it registers the app.
const createdValue = "<this command gets it>"

// integrationPreview is the plan without secret values: the answers that a
// flag gives and those that --apply asks.
func integrationPreview(spec integrationSpec, plan integrationPlan, secret string, o *integrationOptions, extra map[string]any) IntegrationPlan {
	preview := IntegrationPlan{Name: spec.name, Register: plan.register, Steps: plan.steps, Open: plan.open, Secret: secret, SecretKeys: spec.secretKeys(), Values: map[string]string{}}
	for key, value := range extra {
		preview.Values[key] = valueText(value)
	}
	for _, in := range spec.inputs {
		answer := *o.answer(in.flag)
		asked := plan.create == nil || slices.Contains(plan.asks, in.flag)
		if in.value != "" && answer == "" {
			preview.Values[in.value] = createdValue
			if asked {
				preview.Values[in.value] = "<from " + o.flag(in.flag) + ">"
			}
		}
		if answer == "" && o.known[in.flag] == "" && !in.optional && asked {
			preview.Missing = append(preview.Missing, o.flag(in.flag))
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
	if len(preview.SecretKeys) == 0 {
		_, _ = fmt.Fprintf(w, "\nSecret %s in the release namespace holds the keys already; the command writes none.\n", preview.Secret)
	} else {
		_, _ = fmt.Fprintf(w, "\nSecret %s in the release namespace, keys %s (values never shown).\n", preview.Secret, strings.Join(preview.SecretKeys, ", "))
	}
	_, _ = fmt.Fprintln(w, "Values:")
	for _, key := range sortedKeys(preview.Values) {
		_, _ = fmt.Fprintf(w, "  %s: %s\n", key, preview.Values[key])
	}
	_, _ = fmt.Fprintln(w)
}

// askIntegrationInputs asks for each answer that no flag and no earlier run
// gives, on a terminal (a secret without echo), and returns the Secret data.
// Without a terminal it returns the data that it has and names the page and
// the flags for a person.
func askIntegrationInputs(spec integrationSpec, plan integrationPlan, o *integrationOptions, p *prompter) (map[string][]byte, error) {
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
				return data, err
			}
			if in.secretKey != "" && value != "" {
				data[in.secretKey] = []byte(value)
				continue
			}
			*answer = value
		}
		if *answer == "" {
			if !in.optional {
				missing = append(missing, o.missingFlag(in))
			}
			continue
		}
		if in.secretKey == "" {
			continue
		}
		value, err := secretFlagValue(strings.TrimPrefix(o.flag(in.flag), "--"), *answer)
		if err != nil {
			return data, err
		}
		data[in.secretKey] = []byte(value)
	}
	if len(missing) > 0 {
		steps := plan.hand
		if len(steps) == 0 {
			steps = plan.steps
		}
		return data, &personNeeded{text: spec.title + ": " + strings.Join(steps, " "), do: steps, register: plan.register, page: plan.open, flags: strings.Join(missing, " ")}
	}
	return data, nil
}

// missingFlag is a flag to give in the next command, with the form of its
// value.
func (o *integrationOptions) missingFlag(in integrationInput) string {
	if in.secretKey != "" {
		return o.flag(in.flag) + " file:<path>"
	}
	return o.flag(in.flag) + " <" + in.flag + ">"
}

// setIntegrationValues sets the values through the path of config set: a
// preview of the change without --apply, else the Secrets, the upgrade and
// the stored values of setup.
func setIntegrationValues(cmd *cobra.Command, s *settings, run *integrationRun, values map[string]any, secrets []secretWrite) error {
	keys := sortedKeys(values)
	return s.changeConfig(cmd, configChangeOptions{apply: run.apply, brief: run.apply && s.g.yes, testTimeout: run.testTimeout, secrets: secrets}, keys, func(current map[string]any) {
		for _, key := range keys {
			setPath(current, key, values[key])
		}
	}, false)
}

// runAz runs the Azure CLI and returns its standard output, which can hold a
// secret: the caller never prints it.
func runAz(ctx context.Context, args ...string) (string, error) {
	return vendorTool(ctx, "", "Install the Azure CLI: https://learn.microsoft.com/cli/azure/install-azure-cli", nil, "az", args...)
}

// azTenant returns the tenant of the signed-in Azure CLI.
func azTenant(ctx context.Context) (string, error) {
	tenant, err := runAz(ctx, "account", "show", "--query", "tenantId", "--output", "tsv")
	switch {
	case errors.Is(err, ErrToolMissing):
		return "", err
	case err != nil:
		return "", &personNeeded{text: fmt.Sprintf("az is not signed in (%v). Run az login, or az login --use-device-code on a machine without a browser, as a person who can register applications", err)}
	}
	return tenant, nil
}

// azApp is an Entra application that the Azure CLI registered or found,
// with its client secret.
type azApp struct {
	id string
	// principal is the object id of its service principal.
	principal string
	secret    string
	reused    bool
	// expires is the end of a client secret that the command made; zero
	// when it reused the secret of the release.
	expires time.Time
}

// azEnsureApp returns the single-tenant Entra application with exactly the
// name and the web redirect URIs: the one that exists, else a new one. It
// refuses an application that is not of the release and lacks the first
// redirect URI, because another install can use it. It keeps the other redirect URIs
// of an application, because two installs can share one. It makes the
// service principal when the application has none, and a client secret that
// expires after one year, unless the release already has the secret of this
// application (clientID and secret of the release).
func azEnsureApp(ctx context.Context, name, clientID string, secret []byte, redirects ...string) (azApp, error) {
	found, err := runAz(ctx, "ad", "app", "list", "--filter", "displayName eq '"+strings.ReplaceAll(name, "'", "''")+"'", "--query", "[].appId", "--output", "tsv")
	if err != nil {
		return azApp{}, err
	}
	var app azApp
	switch ids := strings.Fields(found); len(ids) {
	case 0:
		args := append([]string{"ad", "app", "create", "--display-name", name, "--sign-in-audience", "AzureADMyOrg", "--query", "appId", "--output", "tsv", "--web-redirect-uris"}, redirects...)
		if app.id, err = runAz(ctx, args...); err != nil {
			return azApp{}, err
		}
	case 1:
		app.id, app.reused = ids[0], true
		answer, err := runAz(ctx, "ad", "app", "show", "--id", app.id, "--query", "web.redirectUris[]", "--output", "tsv")
		if err != nil {
			return azApp{}, err
		}
		registered := strings.Fields(answer)
		if app.id != clientID && !slices.Contains(registered, redirects[0]) {
			return azApp{}, fmt.Errorf("%w: Entra application %s is named %q and has other redirect URIs, which another install can use. Add the web redirect URI %s to it if it is of this release, else make an application for this release and give --client-id and --client-secret, without --use-az. Nothing changed",
				ErrInvalidOption, app.id, name, redirects[0])
		}
		redirects = append(redirects, slices.DeleteFunc(registered, func(uri string) bool { return slices.Contains(redirects, uri) })...)
		if _, err := runAz(ctx, append([]string{"ad", "app", "update", "--id", app.id, "--web-redirect-uris"}, redirects...)...); err != nil {
			return azApp{}, fmt.Errorf("application %s exists, but %w", app.id, err)
		}
	default:
		return azApp{}, fmt.Errorf("%w: %d Entra applications are named %q (%s): give --client-id and --client-secret of the one to use, without --use-az. Nothing changed",
			ErrInvalidOption, len(ids), name, strings.Join(ids, ", "))
	}

	principal, err := runAz(ctx, "ad", "sp", "list", "--filter", "appId eq '"+app.id+"'", "--query", "[].id", "--output", "tsv")
	if err != nil {
		return azApp{}, fmt.Errorf("application %s is registered, but %w", app.id, err)
	}
	if app.principal = principal; principal == "" {
		if app.principal, err = runAz(ctx, "ad", "sp", "create", "--id", app.id, "--query", "id", "--output", "tsv"); err != nil {
			return azApp{}, fmt.Errorf("application %s is registered, but %w", app.id, err)
		}
	}
	if app.reused && clientID == app.id && len(secret) > 0 {
		app.secret = string(secret)
		return app, nil
	}
	if app.secret, err = runAz(ctx, "ad", "app", "credential", "reset", "--id", app.id, "--append", "--display-name", "nullify", "--years", "1", "--query", "password", "--output", "tsv"); err != nil {
		return azApp{}, fmt.Errorf("application %s is registered, but %w", app.id, err)
	}
	app.expires = time.Now().AddDate(1, 0, 0)
	return app, nil
}

// useAzApp takes the application and its secret as the answers, and says
// what the command did, with the date and the rotation of a new secret.
func useAzApp(w io.Writer, o *integrationOptions, app azApp, tenant, what string) {
	*o.answer("tenant-id"), *o.answer("client-id") = tenant, app.id
	o.setKnown("client-secret", app.secret)
	o.created = "Entra application " + app.id
	verb := "Created"
	if app.reused {
		verb = "Reused"
	}
	secret := "the client secret of the release"
	if !app.expires.IsZero() {
		secret = "a new client secret (not shown) that expires on " + app.expires.Format(time.DateOnly)
		o.rotation = rotationText(o, app)
	}
	o.did(w, verb, "the Entra application %s in tenant %s%s, with %s.", app.id, tenant, what, secret)
}

// rotationText says when the client secret of the application expires and
// which command replaces it.
func rotationText(o *integrationOptions, app azApp) string {
	return fmt.Sprintf("The client secret of Entra application %s expires on %s, and the integration stops then. Before that date, run: nullify selfhosted integrations setup %s --rotate %s --apply",
		app.id, app.expires.Format(time.DateOnly), o.app, integrationFlagText(o.app, "use-az"))
}

// integrationFlagText is a flag of integrations setup, with the dashes.
func integrationFlagText(app, name string) string {
	return "--" + integrationFlag(app, name, true)
}
