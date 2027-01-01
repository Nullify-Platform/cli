package operator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

// integrationItem is one integration of a run.
type integrationItem struct {
	spec   integrationSpec
	o      *integrationOptions
	plan   integrationPlan
	secret string
	// stored are the keys of the Secret before the run, and data the keys
	// that the upgrade writes to it.
	stored, data map[string][]byte
	// liveID is the client id that the release uses, or "".
	liveID string
	// connected is true when the upgrade gave the release the keys of data,
	// and again until the steps after it are done, so that the same command
	// must run again. rotated is true when the release had the app before a
	// run with --rotate. person is the step that stops the integration.
	connected, again, rotated bool
	person                    *personNeeded
}

// allIntegrationSpecs are the integrations and the sign-in providers.
func allIntegrationSpecs() []integrationSpec {
	return append(slices.Clone(integrationSpecs), ssoSpecs...)
}

func integrationsSetupCommand(s *settings) *cobra.Command {
	run := &integrationRun{prefixed: true}
	items := map[string]*integrationItem{}
	var names []string
	cmd := &cobra.Command{
		Use:   "setup [name]...",
		Short: "Connect several integrations and your sign-in provider in one run, with one upgrade",
		Long: "setup connects the integrations that you name; on a terminal it asks for the names when you give none. For each one it registers the app at the vendor when you give\n" +
			"the credential or the command-line tool of the vendor (see the flags), opens the page of the vendor where a\n" +
			"person must act, and takes the keys. Then it upgrades the release once and checks each app at its vendor.\n\n" +
			"Without a terminal it asks nothing: it connects the integrations that are complete, and ends with exit code 5\n" +
			"and the page and the flags for the others. Every key that a vendor gave stays in the Secret of the integration,\n" +
			"so the same command continues where it stopped.",
		Example: "  nullify selfhosted integrations setup slack linear\n" +
			"  nullify selfhosted integrations setup slack teams entra --slack-config-token env:SLACK_CONFIG_TOKEN --use-teams-cli --entra-use-az \\\n" +
			"    --entra-admin-group nullify-admins --webhook-host hooks.nullify.example.com --apply\n" +
			"  nullify selfhosted integrations setup slack --rotate --apply",
		Args: cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			args, err := askIntegrationNames(args, names, newPrompter(cmd.InOrStdin(), cmd.ErrOrStderr()))
			if err != nil {
				return err
			}
			chosen, err := chosenIntegrations(args, items, names)
			if err != nil {
				return err
			}
			return runIntegrations(cmd, s, run, chosen)
		},
	}
	for _, spec := range allIntegrationSpecs() {
		item := &integrationItem{spec: spec, o: &integrationOptions{app: spec.name}}
		items[spec.name] = item
		names = append(names, spec.name)
		spec.addFlags(cmd.Flags(), item.o, true)
	}
	run.addFlags(cmd.Flags(), true)
	cmd.ValidArgs = names
	return cmd
}

// askIntegrationNames asks for the integrations on a terminal when the
// command line names none.
func askIntegrationNames(args, names []string, p *prompter) ([]string, error) {
	if len(args) > 0 {
		return args, nil
	}
	if p == nil {
		return nil, fmt.Errorf("%w: name the integrations to set up: %s. Nothing changed", ErrInvalidOption, strings.Join(names, ", "))
	}
	answer, err := p.askValid(question{flag: "name", prompt: "Integrations to set up, separated by spaces (" + strings.Join(names, ", ") + ")"})
	return strings.Fields(strings.ReplaceAll(answer, ",", " ")), err
}

// chosenIntegrations are the integrations of the arguments, each one once.
// The sign-in provider comes last, because the release has only one.
func chosenIntegrations(args []string, items map[string]*integrationItem, names []string) ([]*integrationItem, error) {
	var chosen, providers []*integrationItem
	for _, name := range names {
		switch item := items[name]; {
		case !slices.Contains(args, name):
		case item.spec.identity:
			providers = append(providers, item)
		default:
			chosen = append(chosen, item)
		}
	}
	for _, name := range args {
		if items[name] == nil {
			return nil, fmt.Errorf("%w: %q is not an integration: choose from %s (nullify selfhosted github create makes the GitHub App). Nothing changed", ErrInvalidOption, name, strings.Join(names, ", "))
		}
	}
	if len(providers) > 1 {
		return nil, fmt.Errorf("%w: a release signs people in through one provider: choose one of %s and %s. Nothing changed", ErrInvalidOption, providers[0].spec.name, providers[1].spec.name)
	}
	return append(chosen, providers...), nil
}

// runIntegrations previews the integrations, and with --apply registers each
// one, takes its answers and keeps them in its Secret, then upgrades the
// release once for all of them, finishes them at the vendors and checks them.
// An integration that needs a person, or whose vendor fails, does not stop
// the others.
func runIntegrations(cmd *cobra.Command, s *settings, run *integrationRun, items []*integrationItem) error {
	ctx, stop := interruptible(cmd.Context())
	defer stop()
	cmd.SetContext(ctx)
	for _, item := range items {
		item.o.integrationRun = *run
	}
	k, err := s.installedRelease(cmd)
	if err != nil {
		return err
	}
	e, err := readIntegrationEnv(ctx, k)
	if err != nil {
		return err
	}
	run.client = s.opts.vendorClientFor(ctx, k, e.values)
	p := newPrompter(cmd.InOrStdin(), cmd.ErrOrStderr())
	if p != nil {
		p.interrupted = ctx.Done()
	}
	route, err := runWebhookRoute(cmd, run, p, &e, items)
	if err != nil {
		return err
	}
	for _, item := range items {
		item.o.integrationRun = *run
		if err := item.prepare(ctx, k, e, p); err != nil {
			return err
		}
	}
	if !run.apply {
		return previewIntegrations(cmd, s, run, route, items)
	}
	// The upgrade asks for the release name after the vendors made the apps.
	willUpgrade := slices.ContainsFunc(items, func(item *integrationItem) bool {
		return item.plan.create != nil || len(item.o.missingInputs(item.spec)) == 0
	})
	if willUpgrade && p == nil && !s.g.yes {
		return fmt.Errorf("%w: without a terminal, pass --yes with --apply; nothing changed, and the command registered nothing at a vendor", ErrNotConfirmed)
	}
	if err := refuseLostKeys(ctx, k, e.values); err != nil {
		return err
	}
	if err := checkReleaseFree(ctx, k, time.Now()); err != nil {
		return fmt.Errorf("%w. Nothing changed, and the command registered nothing at a vendor", err)
	}

	checks, err := applyIntegrations(ctx, cmd, s, run, k, e, p, route, items)
	result := run.result(cmd, items, checks)
	if len(route) > 0 && slices.ContainsFunc(items, func(item *integrationItem) bool { return item.connected }) {
		result.Done = append([]IntegrationDone{{Integration: "webhooks", Action: "updated", Detail: "The public webhook host of the release is " + run.webhookHost + "."}}, result.Done...)
	}
	setData(cmd.OutOrStdout(), result)
	if !jsonMode(cmd) {
		result.print(cmd.OutOrStdout(), err != nil)
	}
	return err
}

// applyIntegrations registers the integrations, upgrades the release once and
// checks each app at its vendor. It returns the rows of the checks.
func applyIntegrations(ctx context.Context, cmd *cobra.Command, s *settings, run *integrationRun, k *kube, e integrationEnv, p *prompter, route map[string]any, items []*integrationItem) ([]checkResult, error) {
	var ready []*integrationItem
	var stopped []error
	for _, item := range items {
		if err := item.register(ctx, cmd, s, k, e, p, route); err != nil {
			stopped = append(stopped, item.stopped(err))
			if ctx.Err() != nil {
				stopped = append(stopped, keepReplaced(ctx, cmd, s, k, e, items))
				return nil, fmt.Errorf("%w. The upgrade did not start. The apps stay at the vendors and their keys in the Secrets: run the same command again, which reuses them", joinStopped(stopped))
			}
			continue
		}
		ready = append(ready, item)
	}
	var checks []checkResult
	if len(ready) > 0 {
		values := maps.Clone(route)
		var secrets []secretWrite
		for _, item := range ready {
			addPlanValues(values, item.spec, item.plan, item.o, item.secret)
			if len(item.data) > 0 {
				secrets = append(secrets, secretWrite{name: item.secret, data: item.data})
			}
		}
		upgradeErr := setIntegrationValues(cmd, s, run, values, secrets)
		if upgradeErr != nil && !needsAction(upgradeErr) {
			upgradeErr = errors.Join(fmt.Errorf("%w. The apps stay at the vendors and their keys in the Secrets: run the same command again, which reuses them", upgradeErr),
				keepReplaced(ctx, cmd, s, k, e, ready))
			return nil, joinStopped(append([]error{upgradeErr}, stopped...))
		}
		if upgradeErr != nil {
			stopped = append(stopped, upgradeErr)
		}
		for _, item := range ready {
			item.connect(k, e)
		}
		if slices.ContainsFunc(ready, func(item *integrationItem) bool { return item.o.resumed && item.live(e) }) {
			if err := restartDeployments(ctx, k, cmd.ErrOrStderr(), s.timeoutValue()); err != nil {
				return nil, joinStopped(append(stopped, err))
			}
		}
		var err error
		checks, err = finishIntegrations(ctx, cmd, k, ready)
		if err != nil {
			stopped = append(stopped, err)
		}
	}
	return checks, joinStopped(stopped)
}

// connect records that the release uses the integration. e is the release
// before the run.
func (item *integrationItem) connect(k *kube, e integrationEnv) {
	values := map[string]any{}
	addPlanValues(values, item.spec, item.plan, item.o, item.secret)
	item.connected, item.again = true, true
	item.rotated = item.o.rotate && e.value(item.spec.configured) != ""
	item.o.done = append(item.o.done, IntegrationDone{Integration: item.spec.name, Action: "connected",
		Detail: fmt.Sprintf("Release %s in namespace %s uses the client id %s and Secret %s (%s).", k.release, k.namespace, *item.o.answer("client-id"), item.secret, strings.Join(sortedKeys(values), ", "))})
}

// keepReplaced gives the release the new secret of each rotated app whose
// vendor refuses the earlier one: the rollback of a failed upgrade brought
// that one back. It writes no secret beside the client id of another app.
func keepReplaced(ctx context.Context, cmd *cobra.Command, s *settings, k *kube, e integrationEnv, items []*integrationItem) error {
	ctx = context.WithoutCancel(ctx)
	var names []string
	for _, item := range items {
		if !item.o.replaced || !item.live(e) || string(item.data["client-id"]) != item.liveID {
			continue
		}
		if err := patchSecret(ctx, k, item.secret, item.data); err != nil {
			return fmt.Errorf("%s accepts only the new client secret, and Secret %s has the earlier one: %w", item.spec.title, item.secret, err)
		}
		names = append(names, item.secret)
	}
	if len(names) == 0 {
		return nil
	}
	_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "Secret %s keeps the new client secret, because the vendor refuses the earlier one.\n", strings.Join(names, ", "))
	return restartDeployments(ctx, k, cmd.ErrOrStderr(), s.timeoutValue())
}

// joinStopped is the error of the integrations that did not finish. When
// every one waits for a person, the error is one personNeeded. Beside a
// failure, the wait for a person is only text, so that the exit code is the
// one of the failure. An upgrade that needs an action has its own exit code
// only when nothing else stopped.
func joinStopped(stopped []error) error {
	var texts []string
	var failed []error
	stopped = slices.DeleteFunc(slices.Clone(stopped), func(err error) bool { return err == nil })
	if len(stopped) == 1 {
		return stopped[0]
	}
	for _, err := range stopped {
		var person *personNeeded
		if needsAction(err) {
			texts = append(texts, err.Error())
			continue
		}
		if !errors.As(err, &person) {
			failed = append(failed, err)
			continue
		}
		texts = append(texts, person.text)
	}
	person := &personNeeded{text: strings.Join(texts, "\n")}
	switch {
	case len(texts) == 0:
		return errors.Join(failed...)
	case len(failed) == 0:
		return person
	}
	return fmt.Errorf("%w\n%s", errors.Join(failed...), person.Error())
}

// runWebhookRoute returns the values of the public webhook host when an
// integration needs it and the release has none, and sets it in e.
func runWebhookRoute(cmd *cobra.Command, run *integrationRun, p *prompter, e *integrationEnv, items []*integrationItem) (map[string]any, error) {
	route := map[string]any{}
	inbound := slices.IndexFunc(items, func(item *integrationItem) bool { return e.servesWebhooks(item.spec) })
	if inbound < 0 {
		return route, nil
	}
	if e.values != nil && e.values.Exposure.Webhooks.ProviderRanges {
		route["exposure.webhooks.providerRanges"] = false
		_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "NOTE: exposure.webhooks.providerRanges is true on the release, which restricts the public webhook host to GitHub and GitLab IP ranges and blocks %s webhooks: the command sets exposure.webhooks.providerRanges to false.\n", items[inbound].spec.title)
	}
	if e.webhook != "" {
		return route, nil
	}
	if err := askWebhookHost(run, p, *e); err != nil {
		return nil, err
	}
	if run.webhookHost == "" {
		return nil, fmt.Errorf("%w: %s calls the install from the internet, and the release has no public webhook host. Give --webhook-host <public DNS name> "+
			"(exposure.webhooks.host, such as %s). Nothing changed", ErrInvalidOption, items[inbound].spec.title, webhookHostDefault(e.domain))
	}
	missing, notes, err := webhookRoute(run, *e, route)
	if err != nil {
		return nil, err
	}
	for _, note := range notes {
		_, _ = fmt.Fprintln(cmd.ErrOrStderr(), "NOTE: "+note)
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("%w: the public webhook host %s needs more of its route on platform %s: give %s. Nothing changed",
			ErrInvalidOption, run.webhookHost, firstNonEmpty(e.values.Platform, "onprem"), strings.Join(missing, ", "))
	}
	e.webhook = "https://" + run.webhookHost
	return route, nil
}

// prepare reads the Secret of the integration, takes the answers of an
// earlier run and makes the plan. It changes nothing.
func (item *integrationItem) prepare(ctx context.Context, k *kube, e integrationEnv, p *prompter) error {
	o := item.o
	item.secret = firstNonEmpty(o.secretName, e.value(item.spec.secretValue), item.spec.defaultSecret)
	current, data, _, err := readSecret(ctx, k, item.secret)
	if err != nil {
		return err
	}
	if err := refuseManagedSecret(current, k.release, item.secret, []string{item.spec.unusedKey()}); err != nil {
		return fmt.Errorf("%w. Nothing changed", err)
	}
	item.stored, item.liveID = data, firstNonEmpty(e.value(item.spec.clientIDPath()), string(data["client-id"]))
	unused, err := unusedKeys(item.spec, data, o.rotate)
	if err != nil {
		return fmt.Errorf("read Secret %s: %w", item.secret, err)
	}
	o.existing, o.rotated, o.replaced, o.resumed = unused.keys, unused.rotated, unused.replaced, unused.replaced
	takeStoredAnswers(item.spec, e, o)
	if item.plan, err = item.spec.plan(e, o); err != nil {
		return err
	}
	if item.spec.identity {
		if err := confirmReplaceDex(item.spec, e, o, p); err != nil {
			return err
		}
	}
	if o.rotate && item.plan.create == nil && o.clientID != "" {
		item.plan.open, item.plan.register, item.plan.hand = item.spec.rotatePage, nil, nil
		item.plan.steps = []string{"Open the app with the client id " + o.clientID + " at " + item.spec.title + ", make a new secret, and give it to this command. The other settings of the app stay as they are."}
	}
	item.spec = withSharedSecret(item.spec, item.plan)
	if item.plan.sharedSecret != "" {
		item.secret = item.plan.sharedSecret
	}
	return nil
}

// integrationKey is the key of the Secret of an integration that names it,
// so that a sign-in provider does not take the answers of another one.
const integrationKey = "integration"

// unusedKeyPrefix starts the name of the key that holds the unused keys of an
// integration.
const unusedKeyPrefix = "next-"

// rotatedKey marks the unused keys that a run with --rotate made, and
// replacedKey those whose earlier secret the vendor refuses.
const (
	rotatedKey  = "rotated"
	replacedKey = "replaced"
)

// storedKeys are the keys that a run starts with.
type storedKeys struct {
	keys              map[string][]byte
	rotated, replaced bool
}

// unusedKey is the key of the Secret that holds, as one JSON object, what a
// run got for the integration until the release uses it. The keys of one app
// stay together there, and the keys that the release uses do not change
// before the upgrade.
func (spec integrationSpec) unusedKey() string { return unusedKeyPrefix + spec.name }

// unusedKeys returns the keys that an earlier run left for the release, else
// the keys that the release uses. A run without --rotate does not take a
// rotation that stopped before every new secret was there.
func unusedKeys(spec integrationSpec, data map[string][]byte, rotate bool) (storedKeys, error) {
	raw := data[spec.unusedKey()]
	if len(raw) == 0 {
		return storedKeys{keys: data}, nil
	}
	var text map[string]string
	if err := json.Unmarshal(raw, &text); err != nil {
		return storedKeys{}, fmt.Errorf("%w: the key %s is not the JSON object of an earlier run. Remove this key", ErrInvalidOption, spec.unusedKey())
	}
	if len(text) == 0 {
		return storedKeys{keys: data}, nil
	}
	keys := map[string][]byte{}
	for key, value := range text {
		keys[key] = []byte(value)
	}
	_, rotated := keys[rotatedKey]
	_, replaced := keys[replacedKey]
	delete(keys, rotatedKey)
	delete(keys, replacedKey)
	incomplete := slices.ContainsFunc(spec.inputs, func(in integrationInput) bool {
		return in.secretKey != "" && !in.optional && len(keys[in.secretKey]) == 0
	})
	if rotated && !rotate && incomplete {
		return storedKeys{keys: data}, nil
	}
	return storedKeys{keys: keys, rotated: rotated, replaced: replaced}, nil
}

// appIDKeys are the keys of the Secret with the ids of the app at the
// vendor, besides the answers.
var appIDKeys = []string{"app-id", "teams-app-id", "jira-site"}

// takeStoredAnswers fills the answers that no flag gives from the Secret of
// an earlier run and from the values of the release. The secrets belong to
// the client id beside them: with another --client-id, or with --rotate, the
// command does not take them.
func takeStoredAnswers(spec integrationSpec, e integrationEnv, o *integrationOptions) {
	stored := string(o.existing[integrationKey])
	if spec.identity && stored != "" && stored != spec.name {
		o.existing = nil
		return
	}
	storedID := firstNonEmpty(string(o.existing["client-id"]), e.value(spec.clientIDPath()))
	o.clientID = storedID
	given := *o.answer("client-id")
	if given != "" && storedID != "" && given != storedID {
		o.replaced, o.resumed = false, false
		return
	}
	if spec.identity && stored == "" {
		// The Secret does not say which provider its keys are from: create
		// compares the client id with the application that it finds.
		return
	}
	for _, key := range appIDKeys {
		if value := string(o.existing[key]); value != "" {
			o.setID(key, value)
		}
	}
	o.known = map[string]string{}
	for _, in := range spec.inputs {
		answer := o.answer(in.flag)
		switch {
		case *answer != "":
		case in.secretKey != "":
			if value := string(o.reusable(in.secretKey)); value != "" {
				o.known[in.flag] = value
			}
		default:
			*answer = firstNonEmpty(string(o.existing[in.flag]), e.value(in.value))
		}
	}
}

func (item *integrationItem) preview(route map[string]any) IntegrationPlan {
	values := maps.Clone(route)
	addPlanValues(values, item.spec, item.plan, item.o, item.secret)
	return integrationPreview(item.spec, item.plan, item.secret, item.o, values)
}

// previewIntegrations prints what each integration registers and asks, and
// the change of the release that is known so far.
func previewIntegrations(cmd *cobra.Command, s *settings, run *integrationRun, route map[string]any, items []*integrationItem) error {
	out := cmd.OutOrStdout()
	values := maps.Clone(route)
	var secrets []secretWrite
	var plans []IntegrationPlan
	for _, item := range items {
		preview := item.preview(route)
		plans = append(plans, preview)
		printIntegrationPlan(out, item.spec, preview)
		if len(preview.Missing) > 0 {
			_, _ = fmt.Fprintf(out, "With --apply, the command asks for %s on the terminal (or give the flags).\n\n", strings.Join(preview.Missing, ", "))
		}
		own := map[string]any{}
		addPlanValues(own, item.spec, item.plan, item.o, item.secret)
		maps.Copy(values, previewValues(own, item.spec, item.o))
		keys := map[string][]byte{}
		for _, key := range item.spec.secretKeys() {
			keys[key] = nil
		}
		if len(keys) > 0 {
			secrets = append(secrets, secretWrite{name: item.secret, data: keys})
		}
	}
	err := setIntegrationValues(cmd, s, run, values, secrets)
	setData(out, plans)
	return err
}

// register gets the app of the integration and its keys: it writes the files
// of the app, registers the app at the vendor or opens the page of the
// vendor, takes the answers, and keeps them in the Secret.
func (item *integrationItem) register(ctx context.Context, cmd *cobra.Command, s *settings, k *kube, e integrationEnv, p *prompter, route map[string]any) error {
	o := item.o
	if item.plan.write != nil {
		if err := item.plan.write(ctx, cmd, s, k); err != nil {
			return err
		}
	}
	if item.plan.create != nil {
		if err := checkBeforeCreate(ctx, cmd, s, e, item, route); err != nil {
			return err
		}
		// The vendor shows some keys only once: make sure that this account
		// can write the Secret before the vendor makes them.
		if err := item.checkWrite(ctx, k); err != nil {
			return fmt.Errorf("%w. The command registered nothing at the vendor", err)
		}
		if err := item.plan.create(ctx, cmd, o); err != nil {
			return joinStopped([]error{err, item.keepMade(ctx, k)})
		}
	}
	if p != nil && len(o.missingInputs(item.spec)) > 0 {
		printIntegrationPlan(cmd.ErrOrStderr(), item.spec, item.preview(route))
		if item.plan.create == nil && item.plan.open != "" && !o.noBrowser {
			if err := githubOpenBrowser(item.plan.open); err != nil {
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "Could not open the browser (%v): open the page above yourself.\n", err)
			}
		}
	}
	data, askErr := askIntegrationInputs(item.spec, item.plan, o, p)
	if err := item.keep(ctx, k, data); err != nil {
		if created := o.created; created != "" {
			o.created = ""
			err = fmt.Errorf("%w. The keys of %s are not in the cluster, and the vendor does not show them again: delete it at the vendor, then run the same command again", err, created)
		}
		return joinStopped([]error{askErr, err})
	}
	if askErr != nil {
		return askErr
	}
	var err error
	item.plan, err = item.spec.plan(e, o)
	return err
}

// missingInputs are the inputs that no flag and no earlier run answers.
func (o *integrationOptions) missingInputs(spec integrationSpec) []string {
	var missing []string
	for _, in := range spec.inputs {
		if !in.optional && *o.answer(in.flag) == "" && o.known[in.flag] == "" {
			missing = append(missing, in.flag)
		}
	}
	return missing
}

// live reports that the release uses the Secret of the integration.
func (item *integrationItem) live(e integrationEnv) bool {
	return e.value(item.spec.configured) != "" && e.value(item.spec.secretValue) == item.secret
}

// checkWrite writes the unused keys again as they are, which shows that this
// account can write the Secret.
func (item *integrationItem) checkWrite(ctx context.Context, k *kube) error {
	unused := item.stored[item.spec.unusedKey()]
	if len(unused) == 0 {
		unused = []byte("{}")
	}
	return upsertSecret(ctx, k, item.secret, map[string][]byte{item.spec.unusedKey(): unused}, false, true)
}

// keepMade keeps what the vendor gave before create failed, because it shows
// a secret only once.
func (item *integrationItem) keepMade(ctx context.Context, k *kube) error {
	data := map[string][]byte{}
	for _, in := range item.spec.inputs {
		if known := item.o.known[in.flag]; known != "" {
			data[in.secretKey] = []byte(known)
		}
	}
	if len(data) == 0 {
		return nil
	}
	return item.keep(ctx, k, data)
}

// keep takes data and the ids of the app as the keys of the Secret, and
// writes them at once as its unused keys: a run that stops later then
// continues with them. The upgrade writes the keys that the release uses, and
// can roll them back. A key of another app is emptied there.
func (item *integrationItem) keep(ctx context.Context, k *kube, data map[string][]byte) error {
	if item.plan.sharedSecret != "" {
		return nil
	}
	item.data = maps.Clone(data)
	item.data[integrationKey] = []byte(item.spec.name)
	for _, in := range item.spec.inputs {
		if value := *item.o.answer(in.flag); in.secretKey == "" && value != "" {
			item.data[in.flag] = []byte(value)
		}
	}
	for key, value := range item.o.ids {
		item.data[key] = []byte(value)
	}
	text := map[string]string{}
	for key, value := range item.data {
		text[key] = string(value)
	}
	if item.o.rotate {
		text[rotatedKey] = "true"
	}
	if item.o.replaced {
		text[replacedKey] = "true"
	}
	unused, err := json.Marshal(text)
	if err != nil {
		return fmt.Errorf("encode the keys of Secret %s: %w", item.secret, err)
	}
	if string(item.data["client-id"]) != item.liveID {
		for _, key := range append(item.spec.secretKeys(), appIDKeys...) {
			if _, ok := item.data[key]; !ok && len(item.stored[key]) > 0 {
				item.data[key] = []byte{}
			}
		}
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	return upsertSecret(ctx, k, item.secret, map[string][]byte{item.spec.unusedKey(): unused}, false, true)
}

// dropUnused removes the unused keys, which the release uses now.
func (item *integrationItem) dropUnused(ctx context.Context, k *kube) error {
	if item.plan.sharedSecret != "" {
		return nil
	}
	return mergePatchSecret(context.WithoutCancel(ctx), k, item.secret, map[string]any{"data": map[string]any{item.spec.unusedKey(): nil}})
}

// stopped names the integration and its app in the error of a step. The step
// for a person goes to the result, and the error only names the integration.
func (item *integrationItem) stopped(err error) error {
	var person *personNeeded
	switch {
	case errors.As(err, &person):
		item.person = person
		return &personNeeded{text: item.spec.title + " waits. The steps are at the end of the result"}
	case item.o.created != "":
		return fmt.Errorf("%s: %w. %s stays registered: run the same command again, which reuses it", item.spec.name, err, item.o.created)
	}
	return fmt.Errorf("%s: %w", item.spec.name, err)
}

// finishIntegrations does the steps at the vendors that need the running
// release, and checks each app.
func finishIntegrations(ctx context.Context, cmd *cobra.Command, k *kube, items []*integrationItem) ([]checkResult, error) {
	for _, item := range items {
		if err := item.dropUnused(ctx, k); err != nil {
			return nil, err
		}
	}
	e, err := readIntegrationEnv(ctx, k)
	if err != nil {
		return nil, err
	}
	r := &report{out: io.Discard}
	for _, item := range items {
		item.again = false
		if item.plan.after != nil {
			if err := item.plan.after(ctx, cmd, item.o); err != nil {
				item.again = true
				r.add(checkResult{check: item.spec.name + " app", status: statusFail, detail: err.Error(), fix: "run the command at the end again"})
			}
		}
		checkIntegration(ctx, k, item.o.client, e, item.spec, r)
	}
	return r.results, r.result()
}

// githubStatus is the row of the GitHub App in integrations list.
func githubStatus(e integrationEnv) IntegrationStatus {
	row := IntegrationStatus{Name: "github", Title: "GitHub App", Detail: "github.enabled is false", Command: "nullify selfhosted github create --apply"}
	if e.values.GitHub.Enabled {
		row.Configured, row.Detail = true, "github.enabled is true"
		row.Command = "nullify selfhosted github verify, and nullify selfhosted github repair when it finds a problem"
	}
	return row
}

// vendorClientFor calls the vendors of the integrations. It trusts what this
// machine trusts, --ca-bundle, and advanced.trust.caBundle and caConfigMap of
// the release, for a GitLab or an identity provider with a certificate of a
// private CA.
func (o Options) vendorClientFor(ctx context.Context, k *kube, values *chartValues) *http.Client {
	if o.VendorClient != nil {
		return o.VendorClient
	}
	return &http.Client{Timeout: time.Minute, Transport: clusterTrustTransport(ctx, k, values)}
}

func integrationsCheckCommand(s *settings) *cobra.Command {
	return &cobra.Command{
		Use:   "check [name]...",
		Short: "Ask each vendor whether it accepts the keys of the integrations of the release",
		Long: "check reads the Secret of each integration and asks its vendor, from this machine, whether it accepts the client\n" +
			"id and the secret. For Slack it also sends a signed test event to the public webhook host, as Slack does, and\n" +
			"for Linear, Jira and Microsoft Teams an event without a signature. For Microsoft Teams it compares the\n" +
			"permissions of the app with those that the product uses, but it does not read the messaging endpoint of the bot.\n" +
			"It changes nothing.",
		Args: cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			k, err := s.installedRelease(cmd)
			if err != nil {
				return err
			}
			e, err := readIntegrationEnv(cmd.Context(), k)
			if err != nil {
				return err
			}
			r := &report{out: cmd.OutOrStdout()}
			checkIntegrations(cmd.Context(), k, s.opts.vendorClientFor(cmd.Context(), k, e.values), e, args, r)
			return r.result()
		},
	}
}
