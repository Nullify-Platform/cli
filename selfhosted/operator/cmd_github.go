package operator

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/spf13/cobra"
)

const (
	githubAppManifestDescription = "Security scanning, triage and fixes for this organization's repositories."
	maxGitHubAppNameLength       = 34
)

var (
	githubInstallPollInterval    = 2 * time.Second
	githubManifestHandoffTimeout = 10 * time.Minute
	githubOpenBrowser            = openBrowserURL
)

var githubSecretCanonicalKeys = []string{
	"private-key",
	"webhook-secret",
	"client-secret",
	"app-id",
	"app-slug",
	"client-id",
	"owner-id",
	"owner-login",
	"owner-type",
}

type githubAppManifest struct {
	Name               string               `json:"name"`
	URL                string               `json:"url"`
	Description        string               `json:"description"`
	SetupURL           string               `json:"setup_url"`
	HookAttributes     githubHookAttributes `json:"hook_attributes"`
	RedirectURL        string               `json:"redirect_url"`
	CallbackURLs       []string             `json:"callback_urls,omitempty"`
	Public             bool                 `json:"public"`
	DefaultPermissions map[string]string    `json:"default_permissions"`
	DefaultEvents      []string             `json:"default_events"`
}

type githubHookAttributes struct {
	URL    string `json:"url"`
	Active bool   `json:"active"`
}

type githubManifestConversion struct {
	ID            int64  `json:"id"`
	Slug          string `json:"slug"`
	Name          string `json:"name"`
	ClientID      string `json:"client_id"`
	ClientSecret  string `json:"client_secret"`
	WebhookSecret string `json:"webhook_secret"`
	PEM           string `json:"pem"`
	HTMLURL       string `json:"html_url"`
	Owner         struct {
		ID    int64  `json:"id"`
		Login string `json:"login"`
		Type  string `json:"type"`
	} `json:"owner"`
}

// GitHubCreateSummary is the non-secret result of `nullify selfhosted github create`.
type GitHubCreateSummary struct {
	Apply          bool     `json:"apply"`
	GitHubBaseURL  string   `json:"githubBaseURL"`
	Org            string   `json:"org,omitempty"`
	AppName        string   `json:"appName"`
	Public         bool     `json:"public"`
	AppID          string   `json:"appId,omitempty"`
	AppSlug        string   `json:"appSlug,omitempty"`
	ClientID       string   `json:"clientId,omitempty"`
	OwnerID        string   `json:"ownerId,omitempty"`
	OwnerLogin     string   `json:"ownerLogin,omitempty"`
	OwnerType      string   `json:"ownerType,omitempty"`
	InstallationID string   `json:"installationId,omitempty"`
	InstallURL     string   `json:"installURL,omitempty"`
	WebhookURL     string   `json:"webhookURL"`
	WebhooksMode   string   `json:"webhooksMode"`
	IdentityMode   string   `json:"identityMode"`
	DexCallbackURL string   `json:"dexCallbackURL,omitempty"`
	SecretName     string   `json:"secretName"`
	SecretKeys     []string `json:"secretKeys"`
	SecretExists   *bool    `json:"secretExists,omitempty"`
	DexSecretName  string   `json:"dexSecretName,omitempty"`
	DexSecretKey   string   `json:"dexSecretKey,omitempty"`
	ValuesOutput   string   `json:"valuesOutput,omitempty"`
	Permissions    []string `json:"permissions,omitempty"`
	Events         []string `json:"events,omitempty"`
}

type githubCreateOptions struct {
	org           string
	name          string
	githubBaseURL string
	domain        string
	webhookHost   string
	webhooks      string
	identityMode  string
	secretName    string
	dexSecretName string
	scmCAFile     string
	valuesOutput  string
	listen        string
	noBrowser     bool
	code          string
	pageFile      string
	waitBrowser   time.Duration
	replace       bool
	// replaceDay is the day of a run with replace.
	replaceDay  string
	waitInstall bool
	apply       bool
}

func githubCommand(s *settings) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "github",
		Short: "Create and verify the private GitHub App for a self-hosted install",
	}
	cmd.AddCommand(githubCreateCommand(s), githubVerifyCommand(s), githubRepairCommand(s))
	return cmd
}

const githubAppNameUsage = "name of the GitHub App, which must be free on all of GitHub (at most 34 characters; default Nullify and the organization, else Nullify and the domain)"

func githubCreateCommand(s *settings) *cobra.Command {
	o := githubCreateOptions{
		listen:      "127.0.0.1:0",
		waitInstall: true,
		pageFile:    "nullify-github-app.html",
	}
	cmd := &cobra.Command{
		Use:   "create",
		Short: "Create a private GitHub App via the manifest flow and store its Kubernetes Secret",
		Long: "create builds a private GitHub App manifest, opens a local loopback handoff page to register the\n" +
			"App on GitHub.com or GitHub Enterprise Server, converts the callback code into App credentials,\n" +
			"and writes the canonical keys into the Kubernetes Secret (and Dex connector Secret when\n" +
			"--identity-mode=dex). Without --apply it prints a preview and changes nothing.\n\n" +
			"A person must confirm the App on GitHub and then install it. The browser can be on another machine: the\n" +
			"command writes a page (--page-file) to open there. After the person confirms, the browser goes to an address\n" +
			"on 127.0.0.1 that does not load; run the same command with --code and that address. Without a terminal the\n" +
			"command does not wait: it ends with exit code 5 and the next command. A second run continues with the App\n" +
			"whose keys are in the Secret.",
		Example: "  nullify selfhosted github create --org acme --domain nullify.acme.example --webhook-host hooks.acme.example\n" +
			"  nullify selfhosted github create --org acme -f values.yaml --values-output values.yaml --apply --kube-context prod\n" +
			"  nullify selfhosted github create --org acme -f values.yaml --no-browser --apply --kube-context prod\n" +
			"  nullify selfhosted github create --org acme -f values.yaml --code file:callback-url.txt --apply --kube-context prod",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, stop := interruptible(cmd.Context())
			defer stop()
			return runGitHubCreate(ctx, cmd, s, &o)
		},
	}

	f := cmd.Flags()
	f.StringVar(&o.org, "org", "", "GitHub organization login that will own the private App (omit to create under your personal account)")
	f.StringVar(&o.name, "name", "", githubAppNameUsage)
	f.StringVar(&o.githubBaseURL, "github-base-url", "", "GitHub origin URL (default from values, else https://github.com)")
	f.StringVar(&o.domain, "domain", "", "DNS domain of the Nullify install (default from values)")
	f.StringVar(&o.webhookHost, "webhook-host", "", "public DNS host for direct webhooks (default from values; required for github.com with --webhooks direct; not used with GitHub Enterprise Server, which calls the private host)")
	f.StringVar(&o.webhooks, "webhooks", "", "webhook delivery mode: direct or relay (default from values, else direct)")
	f.StringVar(&o.identityMode, "identity-mode", "", "sign-in mode: dex or oidc (default from values, else dex)")
	f.StringVar(&o.secretName, "secret-name", "", "Kubernetes Secret name for GitHub App credentials (default from values, else "+githubAppSecret+")")
	f.StringVar(&o.dexSecretName, "dex-secret-name", "", "Kubernetes Secret name for Dex connector credentials (default from values, else "+dexConnectorSecret+")")
	f.StringVar(&o.scmCAFile, "scm-ca-file", "", "extra PEM CA bundle for GitHub Enterprise Server")
	f.StringVar(&o.valuesOutput, "values-output", "", "YAML values file to update with non-secret github: settings")
	f.StringVar(&o.listen, "listen", o.listen, "local loopback listen address for the manifest callback server")
	f.BoolVar(&o.noBrowser, "no-browser", false, "print the local start URL instead of opening a browser; also accepts a pasted callback URL on stdin")
	secretFlag(f, &o.code, "code", "the address that the browser shows after a person confirmed the App: it works once, for one hour")
	f.StringVar(&o.pageFile, "page-file", o.pageFile, "HTML page to write, which a person opens on any machine to confirm the App")
	f.DurationVar(&o.waitBrowser, "wait-browser", 0, "how long to wait for the person in the browser (default 10m on a terminal; without one the command writes --page-file and ends with the next command)")
	f.BoolVar(&o.replace, "replace", false, "allow overwriting an existing private-key in --secret-name; the default --name then also has the day, because the old App still has its name")
	f.BoolVar(&o.waitInstall, "wait-install", o.waitInstall, "wait for the installation of the GitHub App on the owner account, for as long as --wait-browser")
	f.BoolVar(&o.apply, "apply", false, "create the GitHub App and write the Kubernetes Secrets")
	return cmd
}

func githubVerifyCommand(s *settings) *cobra.Command {
	var baseURL, domain, webhookHost, webhooks, identityMode, secretName, dexSecretName, scmCAFile string
	cmd := &cobra.Command{
		Use:   "verify",
		Short: "Verify the GitHub App Secret, Dex alignment, permissions, webhook configuration, installation and recent deliveries",
		Long: "verify checks the GitHub App Secret in Kubernetes, confirms Dex client-secret alignment when Dex\n" +
			"is used, authenticates to GitHub with an App JWT, verifies permissions, events, webhook URL and\n" +
			"webhook secret presence, checks the installation, and inspects recent webhook deliveries.",
		Example: "  nullify selfhosted github verify\n" +
			"  nullify selfhosted github verify -f values.yaml\n" +
			"  nullify selfhosted github verify --secret-name nullify-github-app --domain nullify.acme.example",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, stop := interruptible(cmd.Context())
			defer stop()

			k, err := s.kube(cmd)
			if err != nil {
				return err
			}
			values, err := loadGitHubCommandValues(ctx, k, s)
			if err != nil {
				return err
			}
			if values == nil {
				values = &chartValues{}
				values.GitHub.Enabled = true
				values.GitHub.ExistingSecret = githubAppSecret
				values.Identity.Mode = "dex"
			}
			if baseURL != "" {
				origin, err := normalizeHTTPSOrigin(baseURL)
				if err != nil {
					return err
				}
				values.GitHub.BaseURL = origin
			}
			if domain != "" {
				if err := validateDomainFlag(domain); err != nil {
					return err
				}
				values.Domain = domain
			}
			if webhookHost != "" {
				if err := validateDomainFlag(webhookHost); err != nil {
					return err
				}
				values.Exposure.Webhooks.Host = webhookHost
				noteUnusedWebhookHost(cmd.ErrOrStderr(), webhookHost, values.GitHub.BaseURL)
			}
			if webhooks != "" {
				if webhooks != "direct" && webhooks != "relay" {
					return fmt.Errorf("%w: --webhooks %q (use direct or relay)", ErrInvalidOption, webhooks)
				}
				values.Webhooks = webhooks
			}
			if identityMode != "" {
				if identityMode != "dex" && identityMode != "oidc" {
					return fmt.Errorf("%w: --identity-mode %q (use dex or oidc)", ErrInvalidOption, identityMode)
				}
				values.Identity.Mode = identityMode
			}
			if secretName != "" {
				values.GitHub.ExistingSecret = secretName
			}
			if dexSecretName != "" {
				values.Identity.Dex.ConnectorSecret = dexSecretName
			}

			r := &report{out: k.stdout}
			if !values.GitHub.Enabled {
				r.add(checkResult{
					check:  githubAppCheck,
					status: statusFail,
					detail: "github.enabled is false in the resolved values",
					fix:    "enable github.enabled in your values file or run nullify selfhosted github create --apply",
				})
				return r.result()
			}
			checkGitHubAppWithOptions(ctx, k, values, githubVerifyOptions{scmCAFile: scmCAFile}, r)
			return r.result()
		},
	}

	f := cmd.Flags()
	f.StringVar(&baseURL, "github-base-url", "", "GitHub origin URL override")
	f.StringVar(&domain, "domain", "", "DNS domain of the Nullify install override")
	f.StringVar(&webhookHost, "webhook-host", "", "public webhook DNS host override (not used with GitHub Enterprise Server)")
	f.StringVar(&webhooks, "webhooks", "", "webhook delivery mode override: direct or relay")
	f.StringVar(&identityMode, "identity-mode", "", "sign-in mode override: dex or oidc")
	f.StringVar(&secretName, "secret-name", "", "GitHub App Secret name override")
	f.StringVar(&dexSecretName, "dex-secret-name", "", "Dex connector Secret name override")
	f.StringVar(&scmCAFile, "scm-ca-file", "", "extra PEM CA bundle for GitHub Enterprise Server")
	return cmd
}

func loadGitHubCommandValues(ctx context.Context, k *kube, s *settings) (*chartValues, error) {
	if len(s.values) > 0 {
		raw, err := readValuesFiles(s.values)
		if err != nil {
			return nil, err
		}
		values, err := decodeValues(raw)
		if err != nil {
			return nil, err
		}
		if _, hasEnabled := valuesAt(raw, "github.enabled"); !hasEnabled {
			values.GitHub.Enabled = true
		}
		if _, hasIdentityMode := valuesAt(raw, "identity.mode"); !hasIdentityMode && values.Identity.Mode == "" {
			values.Identity.Mode = "dex"
		}
		return values, nil
	}
	return installedGitHubValues(ctx, k)
}

// installedGitHubValues returns the values of the installed release, or nil when
// there is none.
func installedGitHubValues(ctx context.Context, k *kube) (*chartValues, error) {
	if k == nil {
		return nil, nil
	}
	record, err := k.installRecord(ctx)
	if err != nil || record == recordNone {
		return nil, err
	}
	if values, err := installedRelease(ctx, k); err == nil {
		return values, nil
	}
	values, _, err := installedValues(ctx, k)
	return values, err
}

func runGitHubCreate(ctx context.Context, cmd *cobra.Command, s *settings, o *githubCreateOptions) error {
	var k *kube
	var kubeErr error
	if o.apply {
		k, kubeErr = s.kube(cmd)
		if kubeErr != nil {
			return kubeErr
		}
	} else {
		k, kubeErr = s.kube(cmd)
		if kubeErr != nil && (s.kubeContext != "" || s.kubeconfig != "") {
			return kubeErr
		}
	}

	values, err := loadGitHubCommandValues(ctx, k, s)
	if err != nil && (o.apply || len(s.values) > 0) {
		return fmt.Errorf("%w. Nothing changed", err)
	}
	release := values
	if o.apply && len(s.values) > 0 {
		if release, err = installedGitHubValues(ctx, k); err != nil {
			return fmt.Errorf("%w. Nothing changed", err)
		}
	}

	if o.replace {
		o.replaceDay = s.now().Format(time.DateOnly)
	}
	resolved, err := resolveGitHubCreateConfig(o, values)
	if err != nil {
		return err
	}
	if o.apply {
		if err := checkReleaseSignIn(release, resolved); err != nil {
			return fmt.Errorf("%w. Nothing changed", err)
		}
	}
	noteUnusedWebhookHost(cmd.ErrOrStderr(), o.webhookHost, resolved.baseURL)

	var secretExists *bool
	var existingPrivateKey bool
	var existing *githubManifestConversion
	if k != nil {
		current, data, found, err := readSecret(ctx, k, resolved.secretName)
		if err != nil {
			if o.apply {
				return err
			}
		} else {
			secretExists = &found
			existingPrivateKey = found && len(bytes.TrimSpace(data["private-key"])) > 0
			existing = githubAppOfSecret(data)
			if existing == nil || o.replace {
				if err := refuseManagedSecret(current, k.release, resolved.secretName, githubSecretCanonicalKeys); err != nil {
					return fmt.Errorf("%w. Nothing changed", err)
				}
			}
		}
	}
	if k != nil && resolved.identityMode == "dex" {
		current, _, _, err := readSecret(ctx, k, resolved.dexSecretName)
		if err != nil && o.apply {
			return err
		}
		if err := refuseManagedSecret(current, k.release, resolved.dexSecretName, []string{resolved.dexSecretKey()}); err != nil {
			return fmt.Errorf("%w. Nothing changed", err)
		}
	}

	manifestPreview := buildGitHubAppManifest(resolved, "http://127.0.0.1:<port>/callback")
	summary := GitHubCreateSummary{
		Apply:         o.apply,
		GitHubBaseURL: resolved.baseURL,
		Org:           resolved.org,
		AppName:       resolved.name,
		Public:        false,
		WebhookURL:    manifestPreview.HookAttributes.URL,
		WebhooksMode:  resolved.webhooks,
		IdentityMode:  resolved.identityMode,
		SecretName:    resolved.secretName,
		SecretKeys:    slices.Clone(githubSecretCanonicalKeys),
		SecretExists:  secretExists,
		ValuesOutput:  resolved.valuesOutput,
		Permissions:   formatPermissionsList(manifestPreview.DefaultPermissions),
		Events:        slices.Clone(manifestPreview.DefaultEvents),
	}
	if resolved.identityMode == "dex" {
		summary.DexCallbackURL = resolved.dexCallbackURL()
		summary.DexSecretName = resolved.dexSecretName
		summary.DexSecretKey = resolved.dexSecretKey()
	}

	if !o.apply {
		return emit(cmd, summary, func(w io.Writer) error {
			return printGitHubCreatePreview(w, summary, existingPrivateKey)
		})
	}

	if existingPrivateKey && !o.replace && existing == nil {
		return fmt.Errorf("%w: Secret %s already has a private-key; pass --replace to overwrite it", ErrInvalidOption, resolved.secretName)
	}

	if resolved.valuesOutput != "" {
		if _, err := githubValuesFile(resolved.valuesOutput, summary); err != nil {
			return fmt.Errorf("%w. Nothing changed", err)
		}
	}
	client, err := githubHTTPClient(ctx, k, values, resolved.scmCAFile)
	if err != nil {
		return err
	}

	handoff := githubHandoff{codeFlag: "--code", waitFlag: "--wait-browser", nameFlag: "--name", listen: o.listen, noBrowser: o.noBrowser, code: o.code, pageFile: o.pageFile, wait: browserWait(o.waitBrowser, cmd.InOrStdin())}
	conv := existing
	if conv == nil || o.replace {
		if conv, err = newGitHubApp(ctx, cmd, k, client, resolved, handoff, o.replace); err != nil {
			return err
		}
		if err := setGitHubWebhook(ctx, client, resolved.baseURL, conv, resolved.webhookOrigin()+githubWebhookPath); err != nil {
			_, _ = fmt.Fprintln(cmd.ErrOrStderr(), webhookNotSet(conv.Slug, err))
		}
	} else {
		if err := validateManifestConversion(conv, resolved.org); err != nil {
			return fmt.Errorf("the App of Secret %s: %w. Pass --replace to make another App", resolved.secretName, err)
		}
		_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "Secret %s holds GitHub App %s (id %d): the command continues with it. --replace makes another App.\n", resolved.secretName, conv.Slug, conv.ID)
	}
	if resolved.identityMode == "dex" {
		dexData := map[string][]byte{
			resolved.dexSecretKey(): []byte(conv.ClientSecret),
		}
		if err := upsertSecret(ctx, k, resolved.dexSecretName, dexData, false, true); err != nil {
			return appSaved(conv, err, o.replace)
		}
	}

	installURL := githubAppInstallURL(resolved.baseURL, conv.Slug, conv.HTMLURL)
	summary.AppID = strconv.FormatInt(conv.ID, 10)
	summary.AppSlug = conv.Slug
	summary.AppName = firstNonEmpty(conv.Name, conv.Slug)
	summary.ClientID = conv.ClientID
	summary.OwnerID = strconv.FormatInt(conv.Owner.ID, 10)
	summary.OwnerLogin = conv.Owner.Login
	summary.OwnerType = conv.Owner.Type
	summary.InstallURL = installURL
	existsNow := true
	summary.SecretExists = &existsNow

	if resolved.valuesOutput != "" {
		if err := updateValuesOutputGitHub(resolved.valuesOutput, summary); err != nil {
			return appSaved(conv, err, o.replace)
		}
	}

	if o.waitInstall {
		_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "Install the private GitHub App on %s: %s\n%s\nWaiting for the installation (up to %s)...\n", conv.Owner.Login, installURL, githubInstallNote, handoff.wait)
		instID, err := waitForGitHubInstallation(ctx, client, resolved.baseURL, conv, handoff.wait)
		if err != nil {
			err = appSaved(conv, cmp.Or(interruption(ctx), err), o.replace)
			if sink, ok := jsonOutput(cmd); ok {
				sink.data, sink.hasData = summary, true
				return err
			}
			return errors.Join(err, printGitHubCreateResult(cmd.OutOrStdout(), summary))
		}
		if instID > 0 {
			summary.InstallationID = strconv.FormatInt(instID, 10)
			if resolved.valuesOutput != "" {
				if err := updateValuesOutputGitHub(resolved.valuesOutput, summary); err != nil {
					return appSaved(conv, err, o.replace)
				}
			}
		}
	}

	verifyValues := buildPostCreateVerifyValues(values, resolved, summary)
	var verifyBuf bytes.Buffer
	verifyReport := &report{out: &verifyBuf}
	if sink, ok := jsonOutput(cmd); ok {
		verifyReport.out = sink
	}
	checkGitHubAppWithOptions(ctx, k, verifyValues, githubVerifyOptions{
		scmCAFile:           resolved.scmCAFile,
		client:              client,
		skipInstallRequired: !o.waitInstall,
	}, verifyReport)

	if err := emit(cmd, summary, func(w io.Writer) error {
		if err := printGitHubCreateResult(w, summary); err != nil {
			return err
		}
		if verifyBuf.Len() > 0 {
			_, _ = fmt.Fprintln(w)
			_, _ = w.Write(verifyBuf.Bytes())
		}
		return nil
	}); err != nil {
		return err
	}

	open := adoptGitHubApp(s, release, summary, noTerminal(cmd.InOrStdin()))
	if failed := verifyReport.result(); failed != nil {
		verify := "nullify selfhosted github verify" + s.targetFlags()
		failed = fmt.Errorf("GitHub App %s exists and its keys are saved, but its checks did not pass: %w. Fix them, then run %s", conv.Slug, failed, verify)
		if open == nil {
			return &githubAppPending{err: failed, next: verify}
		}
		open.err = errors.Join(open.err, failed)
	}
	if open != nil {
		return open
	}
	return nil
}

// githubHandoff is how a person confirms the App in a browser.
type githubHandoff struct {
	// codeFlag is the flag of the command that takes the address of the
	// browser, and waitFlag the one that waits for a browser, or "".
	codeFlag, waitFlag string
	// nameFlag is the flag of the command that names the App.
	nameFlag  string
	listen    string
	noBrowser bool
	// code is the conversion code, or the callback URL, of an App that a
	// person confirmed already.
	code string
	// pageFile is the page that a person can open on another machine.
	pageFile string
	// wait is how long to wait for the person. Zero does not wait.
	wait time.Duration
}

// nameTaken says what to do when GitHub refuses the name. GitHub says so on
// its own page, and the command does not learn of it.
func (h githubHandoff) nameTaken() string {
	return "When GitHub says that the name is already taken, change it in the name field of that page, or run the same command again with " + h.nameFlag + " <another name>"
}

// browserWait returns how long to wait for a person: given, else ten minutes
// when somebody is at the terminal.
func browserWait(given time.Duration, in io.Reader) time.Duration {
	if given > 0 || noTerminal(in) {
		return given
	}
	return githubManifestHandoffTimeout
}

// webhookNotSet says how to set the webhook of a new App that GitHub refused
// to change. The App and its keys are good, so the command continues.
func webhookNotSet(slug string, err error) string {
	return fmt.Sprintf("NOTE: GitHub App %s exists and its keys are saved, but its webhook is not set (%v). When the release is installed, run nullify selfhosted github repair --apply", slug, err)
}

// personNeeded stops a command that a person must continue. It has the next
// command.
type personNeeded struct {
	text string
	// flags are the flags to add to the same command, and without is a flag
	// to leave out of it.
	flags, without string
	// do, register and page are the text as single instructions, settings
	// and the page of the vendor, for a step of the integrations.
	do, register []string
	page         string
}

func (e *personNeeded) Error() string {
	text := ErrPersonNeeded.Error() + ": " + e.text
	if e.flags != "" {
		text += "\nThen run the same command again and add: " + e.flags
	}
	return text
}

// ExitCode is the exit code of a command that a person must continue.
func (e *personNeeded) ExitCode() int { return ExitNeedsPerson }

func (e *personNeeded) Unwrap() error { return ErrPersonNeeded }

// githubAppOfSecret returns the App whose keys and ids a Secret of github
// create holds, or nil.
func githubAppOfSecret(data map[string][]byte) *githubManifestConversion {
	id, err := strconv.ParseInt(strings.TrimSpace(string(data["app-id"])), 10, 64)
	owner, ownerErr := strconv.ParseInt(strings.TrimSpace(string(data["owner-id"])), 10, 64)
	if err != nil || ownerErr != nil {
		return nil
	}
	conv := &githubManifestConversion{ID: id, Slug: string(data["app-slug"]), ClientID: string(data["client-id"]),
		ClientSecret: string(data["client-secret"]), WebhookSecret: string(data["webhook-secret"]), PEM: string(data["private-key"])}
	conv.Owner.ID, conv.Owner.Login, conv.Owner.Type = owner, string(data["owner-login"]), string(data["owner-type"])
	return conv
}

// registerGitHubApp registers a private GitHub App through the manifest flow
// and returns its credentials as GitHub gives them. The code comes from the browser on this
// machine, or from a person who confirmed the App on another one.
func registerGitHubApp(ctx context.Context, cmd *cobra.Command, client *http.Client, cfg resolvedGitHubCreate, handoff githubHandoff) (*githubManifestConversion, error) {
	code := strings.TrimSpace(handoff.code)
	var err error
	if code != "" {
		if code, err = secretFlagValue("code", code); err != nil {
			return nil, err
		}
		if code, err = checkedManifestCode(code, handoff.pageFile); err != nil {
			return nil, err
		}
	} else if code, err = runManifestHandoff(ctx, cmd, cfg, handoff); err != nil {
		return nil, err
	}

	conv, err := convertGitHubAppManifest(ctx, client, cfg.baseURL, code)
	if err != nil {
		return nil, err
	}
	_ = os.Remove(handoff.pageFile)
	return conv, nil
}

// manifestPageState finds the state in the page that github create wrote.
var manifestPageState = regexp.MustCompile(`[?&;]state=([0-9a-f]{64})"`)

// handoffState returns the state of an earlier page at path, or "".
func handoffState(path string) string {
	page, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	match := manifestPageState.FindSubmatch(page)
	if match == nil {
		return ""
	}
	return string(match[1])
}

// checkedManifestCode returns the code of a callback address whose state is
// the state of the page that this machine wrote. Without that check, an
// address of somebody else could give the install the App of that person.
func checkedManifestCode(address, pageFile string) (string, error) {
	code, state, err := parseManifestCodeInput(address)
	if err != nil {
		return "", err
	}
	want := handoffState(pageFile)
	switch {
	case want == "":
		return "", fmt.Errorf("%w: %s, the page of this App, is not here, so --code cannot be checked. Run the command without --code first, or give --page-file. Nothing changed", ErrInvalidOption, pageFile)
	case state == "":
		return "", fmt.Errorf("%w: --code needs the whole address of the browser, with code and state, not the code alone. Nothing changed", ErrInvalidOption)
	case !sameState(state, want):
		return "", fmt.Errorf("%w: the address of --code does not belong to the page %s: its state differs. Nothing changed", ErrInvalidOption, pageFile)
	}
	return code, nil
}

func sameState(got, want string) bool {
	return len(got) == len(want) && subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

// githubAppSecretData is the data of the GitHub App Secret of a new App: the
// canonical keys that the chart and github verify read.
func githubAppSecretData(conv *githubManifestConversion) map[string][]byte {
	return map[string][]byte{
		"private-key":    []byte(conv.PEM),
		"webhook-secret": []byte(conv.WebhookSecret),
		"client-secret":  []byte(conv.ClientSecret),
		"app-id":         []byte(strconv.FormatInt(conv.ID, 10)),
		"app-slug":       []byte(conv.Slug),
		"client-id":      []byte(conv.ClientID),
		"owner-id":       []byte(strconv.FormatInt(conv.Owner.ID, 10)),
		"owner-login":    []byte(conv.Owner.Login),
		"owner-type":     []byte(conv.Owner.Type),
	}
}

type resolvedGitHubCreate struct {
	dexHost       string
	org           string
	name          string
	baseURL       string
	domain        string
	webhookHost   string
	webhooks      string
	identityMode  string
	secretName    string
	dexSecretName string
	dexKeyName    string
	scmCAFile     string
	valuesOutput  string
}

func (r resolvedGitHubCreate) dexSecretKey() string {
	if r.dexKeyName != "" {
		return r.dexKeyName
	}
	if !strings.EqualFold(r.baseURL, githubCom) {
		return "GHES_CLIENT_SECRET"
	}
	return "GITHUB_CLIENT_SECRET"
}

// noteUnusedWebhookHost says that the flag --webhook-host has no effect: GitHub
// Enterprise Server sends its events to the private host.
func noteUnusedWebhookHost(w io.Writer, webhookHost, baseURL string) {
	if webhookHost != "" && !isHostedGitHub(baseURL) {
		_, _ = fmt.Fprintf(w, "Note: --webhook-host %s is not used: GitHub Enterprise Server at %s sends its events to the private host of the release.\n", webhookHost, baseURL)
	}
}

// dexCallbackURL is where GitHub sends a person back after the sign-in through Dex.
func (r resolvedGitHubCreate) dexCallbackURL() string {
	return "https://" + r.dexHost + "/dex/callback"
}

// webhookOrigin is where GitHub sends the events: the public webhook host
// for GitHub.com in direct mode, and the private host for relay mode or
// GitHub Enterprise Server.
func (r resolvedGitHubCreate) webhookOrigin() string {
	if r.webhooks == "direct" && r.webhookHost != "" && isHostedGitHub(r.baseURL) {
		return "https://" + r.webhookHost
	}
	return "https://" + r.domain
}

// githubAppName returns the name of the App: given, else "Nullify" and the
// organization, else "Nullify" and the domain of the install. An App name is
// unique on all of GitHub, so the product name alone is taken. The App that a new
// one replaces still has its name, so the new one adds the day.
func githubAppName(given, org, domain, replaceDay string) (string, error) {
	if given = strings.TrimSpace(given); given != "" {
		if count := utf8.RuneCountInString(given); count > maxGitHubAppNameLength {
			return "", fmt.Errorf("%w: the GitHub App name %q has %d characters (GitHub allows at most %d)", ErrInvalidOption, given, count, maxGitHubAppNameLength)
		}
		return given, nil
	}

	owner := firstNonEmpty(org, strings.ReplaceAll(strings.TrimPrefix(strings.ToLower(domain), "nullify."), ".", "-"))
	day := ""
	if replaceDay != "" {
		day = " " + replaceDay
	}
	name := "Nullify " + owner
	if limit := maxGitHubAppNameLength - len(day); len(name) > limit {
		name = name[:limit]
	}
	return strings.TrimRight(name, " -") + day, nil
}

func resolveGitHubCreateConfig(o *githubCreateOptions, values *chartValues) (resolvedGitHubCreate, error) {
	var v chartValues
	if values != nil {
		v = *values
	}

	domainFromValues := v.Domain
	if domainFromValues == "" {
		if u, err := url.Parse(v.appURL()); err == nil && u.Host != "" {
			domainFromValues = u.Host
		}
	}

	baseURLRaw := firstNonEmpty(o.githubBaseURL, v.GitHub.BaseURL, githubCom)
	baseURL, err := normalizeHTTPSOrigin(baseURLRaw)
	if err != nil {
		return resolvedGitHubCreate{}, err
	}

	org := strings.TrimSpace(o.org)
	if org != "" && (strings.ContainsAny(org, "/?#@ \t\r\n") || org == "." || org == "..") {
		return resolvedGitHubCreate{}, fmt.Errorf("%w: --org %q is not a valid GitHub organization login", ErrInvalidOption, org)
	}

	domain := strings.TrimSpace(firstNonEmpty(o.domain, domainFromValues))
	if domain == "" && !v.routed() && v.Advanced.PublicURL.App != "" {
		domain, err = githubPublicHost("advanced.publicURL.app", v.Advanced.PublicURL.App)
		if err != nil {
			return resolvedGitHubCreate{}, err
		}
	}
	if domain == "" {
		return resolvedGitHubCreate{}, fmt.Errorf("%w: --domain is required (or provide it via -f values.yaml or an installed release)", ErrInvalidOption)
	}
	if err := validateDomainFlag(domain); err != nil {
		return resolvedGitHubCreate{}, err
	}

	name, err := githubAppName(o.name, org, domain, o.replaceDay)
	if err != nil {
		return resolvedGitHubCreate{}, err
	}

	webhooks := strings.TrimSpace(firstNonEmpty(o.webhooks, v.Webhooks, "direct"))
	if webhooks != "direct" && webhooks != "relay" {
		return resolvedGitHubCreate{}, fmt.Errorf("%w: --webhooks %q (use direct or relay)", ErrInvalidOption, webhooks)
	}

	webhookHost := strings.TrimSpace(firstNonEmpty(o.webhookHost, v.Exposure.Webhooks.Host))
	if webhookHost != "" {
		if err := validateDomainFlag(webhookHost); err != nil {
			return resolvedGitHubCreate{}, err
		}
	}
	if webhooks == "direct" && isHostedGitHub(baseURL) && webhookHost == "" {
		return resolvedGitHubCreate{}, fmt.Errorf("%w: --webhook-host is required for %s with --webhooks direct (or pass --webhooks relay)", ErrInvalidOption, baseURL)
	}

	identityMode := strings.TrimSpace(firstNonEmpty(o.identityMode, v.Identity.Mode, "dex"))
	if identityMode != "dex" && identityMode != "oidc" {
		return resolvedGitHubCreate{}, fmt.Errorf("%w: --identity-mode %q (use dex or oidc)", ErrInvalidOption, identityMode)
	}

	secretName := strings.TrimSpace(firstNonEmpty(o.secretName, v.GitHub.ExistingSecret, githubAppSecret))
	dexSecretName := strings.TrimSpace(firstNonEmpty(o.dexSecretName, v.Identity.Dex.ConnectorSecret, dexConnectorSecret))
	dexKeyName := ""
	if identityMode == "dex" {
		if key, ok := dexGitHubConnectorKey(v.Identity.Dex.Connectors, !strings.EqualFold(baseURL, githubCom)); ok {
			dexKeyName = key
		}
	}

	dexHost := firstNonEmpty(v.Ingress.Hosts["dex"], "dex."+domain)
	if rawDex := v.dexURL(); identityMode == "dex" && rawDex != "" {
		dexHost, err = githubPublicHost("publicURL.dex", rawDex)
		if err != nil {
			return resolvedGitHubCreate{}, err
		}
	}

	return resolvedGitHubCreate{
		org:           org,
		name:          name,
		baseURL:       baseURL,
		domain:        domain,
		dexHost:       dexHost,
		webhookHost:   webhookHost,
		webhooks:      webhooks,
		identityMode:  identityMode,
		secretName:    secretName,
		dexSecretName: dexSecretName,
		dexKeyName:    dexKeyName,
		scmCAFile:     strings.TrimSpace(o.scmCAFile),
		valuesOutput:  strings.TrimSpace(o.valuesOutput),
	}, nil
}

func githubPublicHost(key, raw string) (string, error) {
	origin, err := normalizeHTTPSOrigin(raw)
	if err != nil {
		return "", fmt.Errorf("%w: %s must be an HTTPS origin without a path, query or fragment", ErrInvalidOption, key)
	}
	return strings.TrimPrefix(origin, "https://"), nil
}

func normalizeHTTPSOrigin(raw string) (string, error) {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" {
		return "", fmt.Errorf("%w: --github-base-url %q must be an https:// origin", ErrInvalidOption, raw)
	}
	if parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", fmt.Errorf("%w: --github-base-url %q must be an origin without credentials, query, or fragment", ErrInvalidOption, raw)
	}
	if parsed.Path != "" && parsed.Path != "/" {
		return "", fmt.Errorf("%w: --github-base-url %q must be an origin without a path", ErrInvalidOption, raw)
	}
	return "https://" + strings.ToLower(parsed.Host), nil
}

func validateDomainFlag(domain string) error {
	if strings.Contains(domain, "://") || strings.ContainsAny(domain, "/?#@ \t\r\n") {
		return fmt.Errorf("%w: %q must be a DNS host name without scheme or path", ErrInvalidOption, domain)
	}
	return nil
}

func validateLoopbackListen(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("%w: --listen %q must be host:port (for example 127.0.0.1:0)", ErrInvalidOption, addr)
	}
	if host == "localhost" {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("%w: --listen %q must bind to a loopback address (127.0.0.1, ::1, or localhost)", ErrInvalidOption, addr)
	}
	return nil
}

func buildGitHubAppManifest(cfg resolvedGitHubCreate, redirectURL string) githubAppManifest {
	appOrigin := "https://" + cfg.domain
	events := slices.Clone(githubAppEvents)
	manifest := githubAppManifest{
		Name:        cfg.name,
		URL:         appOrigin,
		Description: githubAppManifestDescription,
		SetupURL:    appOrigin,
		HookAttributes: githubHookAttributes{
			URL:    cfg.webhookOrigin() + githubWebhookPath,
			Active: true,
		},
		RedirectURL:        redirectURL,
		Public:             false,
		DefaultPermissions: requiredGitHubPermissions(cfg.identityMode == "dex"),
		DefaultEvents:      events,
	}
	if cfg.identityMode == "dex" {
		manifest.CallbackURLs = []string{cfg.dexCallbackURL()}
	}
	return manifest
}

func githubManifestRegisterURL(baseURL, org, state string) string {
	path := "/settings/apps/new"
	if org != "" {
		path = "/organizations/" + url.PathEscape(org) + "/settings/apps/new"
	}
	return baseURL + path + "?state=" + url.QueryEscape(state)
}

// writeManifestPage writes the page that posts the manifest to GitHub. It
// holds no secret.
func writeManifestPage(w io.Writer, cfg resolvedGitHubCreate, state string, manifestJSON []byte) error {
	target := cfg.baseURL
	if cfg.org != "" {
		target = cfg.baseURL + "/organizations/" + cfg.org
	}
	return githubManifestStartPage.Execute(w, struct {
		AppName      string
		Target       string
		ActionURL    string
		ManifestJSON string
	}{
		AppName:      cfg.name,
		Target:       target,
		ActionURL:    githubManifestRegisterURL(cfg.baseURL, cfg.org, state),
		ManifestJSON: string(manifestJSON),
	})
}

var githubManifestStartPage = template.Must(template.New("start").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Create Private GitHub App</title>
<style>
body { font-family: system-ui, -apple-system, sans-serif; max-width: 560px; margin: 4rem auto; padding: 0 1.25rem; color: #111827; }
button { background: #111827; color: #fff; border: 0; border-radius: 6px; padding: 0.75rem 1.25rem; font-size: 1rem; cursor: pointer; }
code { background: #f3f4f6; padding: 0.15rem 0.35rem; border-radius: 4px; }
</style>
</head>
<body>
<h1>Create Private GitHub App</h1>
<p>App name: <code>{{.AppName}}</code> (private). The name must be free on all of GitHub: when GitHub says that it is taken, change it in the name field of the next page.</p>
<p>Target: <code>{{.Target}}</code></p>
<form method="post" action="{{.ActionURL}}">
<input type="hidden" name="manifest" value="{{.ManifestJSON}}">
<button type="submit">Continue to GitHub</button>
</form>
</body>
</html>
`))

func allowedLoopbackHosts(listenAddr, boundAddr string) map[string]struct{} {
	allowed := map[string]struct{}{
		strings.ToLower(boundAddr): {},
	}
	boundHost, port, err := net.SplitHostPort(boundAddr)
	if err != nil || port == "" {
		return allowed
	}
	listenHost, _, _ := net.SplitHostPort(listenAddr)
	if strings.EqualFold(listenHost, "localhost") || boundHost == "127.0.0.1" || boundHost == "::1" {
		allowed[strings.ToLower(net.JoinHostPort("localhost", port))] = struct{}{}
	}
	return allowed
}

func isAllowedLoopbackHost(reqHost string, allowed map[string]struct{}) bool {
	_, ok := allowed[strings.ToLower(strings.TrimSpace(reqHost))]
	return ok
}

func newManifestHandoffHandler(cfg resolvedGitHubCreate, state, listenAddr, boundAddr string, manifestJSON []byte, deliver func(string) bool) http.Handler {
	allowedHosts := allowedLoopbackHosts(listenAddr, boundAddr)
	startCSP := fmt.Sprintf("default-src 'none'; style-src 'unsafe-inline'; form-action %s; frame-ancestors 'none'; base-uri 'none'", cfg.baseURL)

	mux := http.NewServeMux()
	mux.HandleFunc("/start", func(w http.ResponseWriter, r *http.Request) {
		if !isAllowedLoopbackHost(r.Host, allowedHosts) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", startCSP)
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		_ = writeManifestPage(w, cfg, state, manifestJSON)
	})

	mux.HandleFunc("/callback", func(w http.ResponseWriter, r *http.Request) {
		if !isAllowedLoopbackHost(r.Host, allowedHosts) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		q := r.URL.Query()
		if len(q["state"]) != 1 || len(q["code"]) != 1 {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, "<html><body><h1>Invalid callback</h1><p>Expected single state and code query parameters.</p></body></html>")
			return
		}
		gotState := q["state"][0]
		if !sameState(gotState, state) {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, "<html><body><h1>Invalid state</h1><p>Manifest callback state did not match.</p></body></html>")
			return
		}
		code := strings.TrimSpace(q["code"][0])
		if code == "" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, "<html><body><h1>Missing code</h1><p>Manifest callback did not include a code.</p></body></html>")
			return
		}
		if !deliver(code) {
			w.WriteHeader(http.StatusConflict)
			_, _ = io.WriteString(w, "<html><body><h1>Already used</h1><p>Manifest callback has already been processed.</p></body></html>")
			return
		}
		_, _ = io.WriteString(w, "<html><body><h1>GitHub App registered</h1><p>You can close this tab and return to your terminal.</p></body></html>")
	})

	return mux
}

// runManifestHandoff lets a person confirm the App and returns the code. The
// person uses the browser of this machine, or opens the page file on another
// one. The wait ends with the command that continues.
func runManifestHandoff(ctx context.Context, cmd *cobra.Command, cfg resolvedGitHubCreate, handoff githubHandoff) (string, error) {
	listenAddr := handoff.listen
	if err := validateLoopbackListen(listenAddr); err != nil {
		return "", err
	}
	state := handoffState(handoff.pageFile)
	if state == "" {
		stateBytes := make([]byte, 32)
		if _, err := rand.Read(stateBytes); err != nil {
			return "", fmt.Errorf("generate manifest state: %w", err)
		}
		state = hex.EncodeToString(stateBytes)
	}

	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return "", fmt.Errorf("listen on %s: %w", listenAddr, err)
	}
	defer func() { _ = ln.Close() }()

	boundAddr := ln.Addr().String()
	startURL := "http://" + boundAddr + "/start"
	redirectURL := "http://" + boundAddr + "/callback"

	manifest := buildGitHubAppManifest(cfg, redirectURL)
	manifestJSON, err := json.Marshal(manifest)
	if err != nil {
		return "", fmt.Errorf("encode GitHub App manifest: %w", err)
	}
	stopped, err := writeHandoffPage(handoff, cfg, state, redirectURL, manifestJSON)
	if err != nil {
		return "", err
	}
	if handoff.wait <= 0 {
		return "", stopped
	}

	var consumed atomic.Bool
	codeCh := make(chan string, 1)
	deliver := func(code string) bool {
		if !consumed.CompareAndSwap(false, true) {
			return false
		}
		codeCh <- code
		return true
	}

	server := &http.Server{
		Handler:           newManifestHandoffHandler(cfg, state, listenAddr, boundAddr, manifestJSON, deliver),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		_ = server.Serve(ln)
	}()
	defer func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdownCtx)
	}()

	errOut := cmd.ErrOrStderr()
	_, _ = fmt.Fprintf(errOut, "The name of the App is %s. %s.\n", cfg.name, handoff.nameTaken())
	_, port, _ := net.SplitHostPort(boundAddr)
	remote := fmt.Sprintf("On another machine: open the file %s there, or run ssh -L %s:%s <this machine> and open the URL.", handoff.pageFile, port, boundAddr)
	if handoff.noBrowser {
		_, _ = fmt.Fprintf(errOut, "A person must open this URL in a browser and confirm the private GitHub App:\n  %s\n%s\n", startURL, remote)
		_, _ = fmt.Fprintf(errOut, "Waiting for the browser for %s (or paste the address that the browser shows at the end and press Enter)...\n", handoff.wait)
		go readManifestCodeFromStdin(cmd.InOrStdin(), state, errOut, deliver)
	} else {
		_, _ = fmt.Fprintf(errOut, "Opening the browser, where a person confirms the private GitHub App (waiting %s): %s\n%s\n", handoff.wait, startURL, remote)
		if err := githubOpenBrowser(startURL); err != nil {
			_, _ = fmt.Fprintf(errOut, "Could not open browser automatically (%v); open this URL manually:\n  %s\n", err, startURL)
		}
	}

	timer := time.NewTimer(handoff.wait)
	defer timer.Stop()
	select {
	case code := <-codeCh:
		return code, nil
	case <-timer.C:
		return "", stopped
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

// writeHandoffPage writes the page and returns the stop that tells a person
// how to continue with it.
func writeHandoffPage(handoff githubHandoff, cfg resolvedGitHubCreate, state, redirectURL string, manifestJSON []byte) (*personNeeded, error) {
	var page bytes.Buffer
	if err := writeManifestPage(&page, cfg, state, manifestJSON); err != nil {
		return nil, fmt.Errorf("make the GitHub App page: %w", err)
	}
	if err := os.WriteFile(handoff.pageFile, page.Bytes(), 0o600); err != nil {
		return nil, fmt.Errorf("write --page-file: %w", err)
	}
	full, err := filepath.Abs(handoff.pageFile)
	if err != nil {
		full = handoff.pageFile
	}
	text := fmt.Sprintf("nobody confirmed the GitHub App yet, and nothing changed. (1) Copy %s to a machine with a browser that is signed in to GitHub, and open it there. "+
		"(2) Confirm the App; GitHub can ask for a passkey or a password. %s. (3) The browser then goes to %s?code=..., which does not load: this is expected. "+
		"Save that address from the address bar in a file. (4) Within one hour, run the same command again with %s file:<that file>", full, handoff.nameTaken(), redirectURL, handoff.codeFlag)
	if handoff.waitFlag != "" {
		text += ". When this machine has a browser, run it with " + handoff.waitFlag + " 10m instead: nothing is copied then"
	}
	return &personNeeded{text: text}, nil
}

func readManifestCodeFromStdin(in io.Reader, expectedState string, errOut io.Writer, deliver func(string) bool) {
	if in == nil {
		return
	}
	scanner := bufio.NewScanner(in)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		code, gotState, err := parseManifestCodeInput(line)
		if err != nil {
			_, _ = fmt.Fprintf(errOut, "Invalid input: %v\n", err)
			continue
		}
		if !sameState(gotState, expectedState) {
			_, _ = fmt.Fprintf(errOut, "This is not the whole address that the browser shows for this App (its state differs). Paste it again.\n")
			continue
		}
		deliver(code)
		return
	}
}

func parseManifestCodeInput(raw string) (code, state string, err error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", "", fmt.Errorf("%w: manifest code is empty", ErrInvalidOption)
	}
	if strings.Contains(trimmed, "://") || strings.Contains(trimmed, "?") {
		u, parseErr := url.Parse(trimmed)
		if parseErr != nil {
			return "", "", fmt.Errorf("%w: the callback URL does not parse", ErrInvalidOption)
		}
		q := u.Query()
		c := strings.TrimSpace(q.Get("code"))
		if c == "" {
			return "", "", fmt.Errorf("%w: callback URL has no code query parameter", ErrInvalidOption)
		}
		return c, q.Get("state"), nil
	}
	if strings.ContainsAny(trimmed, " \t\r\n/") {
		return "", "", fmt.Errorf("%w: invalid manifest conversion code", ErrInvalidOption)
	}
	return trimmed, "", nil
}

func convertGitHubAppManifest(ctx context.Context, client *http.Client, baseURL, code string) (*githubManifestConversion, error) {
	api := githubAPIURL(baseURL)
	endpoint := api + "/app-manifests/" + url.PathEscape(code) + "/conversions"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, nil)
	if err != nil {
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			err = urlErr.Err
		}
		return nil, fmt.Errorf("build GitHub App manifest conversion request for %s: %w", api, err)
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")

	resp, err := client.Do(req)
	if err != nil {
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			err = urlErr.Err
		}
		return nil, fmt.Errorf("convert GitHub App manifest at %s: %w", api, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GitHub manifest conversion returned HTTP %d", resp.StatusCode)
	}

	var conv githubManifestConversion
	if err := json.NewDecoder(resp.Body).Decode(&conv); err != nil {
		return nil, fmt.Errorf("decode GitHub App manifest conversion response: %w", err)
	}
	return &conv, nil
}

func validateManifestConversion(conv *githubManifestConversion, expectedOrg string) error {
	if conv == nil {
		return errors.New("empty GitHub App manifest conversion response")
	}
	if conv.ID <= 0 {
		return errors.New("GitHub App conversion response has no App ID")
	}
	if strings.TrimSpace(conv.Slug) == "" {
		return errors.New("GitHub App conversion response has no App slug")
	}
	if strings.TrimSpace(conv.ClientID) == "" {
		return errors.New("GitHub App conversion response has no client_id")
	}
	if strings.TrimSpace(conv.ClientSecret) == "" {
		return errors.New("GitHub App conversion response has no client_secret")
	}
	if strings.TrimSpace(conv.WebhookSecret) == "" {
		return errors.New("GitHub App conversion response has no webhook_secret")
	}
	if _, err := parseGitHubAppKey([]byte(conv.PEM)); err != nil {
		return fmt.Errorf("GitHub App conversion response returned an invalid private key: %w", err)
	}
	if conv.Owner.ID <= 0 || strings.TrimSpace(conv.Owner.Login) == "" || strings.TrimSpace(conv.Owner.Type) == "" {
		return errors.New("GitHub App conversion response has incomplete owner metadata")
	}
	if expectedOrg != "" && !strings.EqualFold(conv.Owner.Login, expectedOrg) {
		return fmt.Errorf("%w: GitHub App was created under %s (%s), expected organization %s", ErrInvalidOption, conv.Owner.Login, conv.Owner.Type, expectedOrg)
	}
	return nil
}

func upsertSecret(ctx context.Context, k *kube, secretName string, data map[string][]byte, guardPrivateKey, replace bool) error {
	current, existing, found, err := readSecret(ctx, k, secretName)
	if err != nil {
		return err
	}
	if !found {
		return createSecret(ctx, k, secretPlan{name: secretName, secretType: "Opaque"}, data)
	}
	if err := refuseManagedSecret(current, k.release, secretName, sortedKeys(data)); err != nil {
		return err
	}
	if guardPrivateKey && len(bytes.TrimSpace(existing["private-key"])) > 0 && !replace {
		return fmt.Errorf("%w: Secret %s already has a private-key; pass --replace to overwrite it", ErrInvalidOption, secretName)
	}
	return patchSecret(ctx, k, secretName, data)
}

// githubInstallNote says what surprises a person on the installation page.
const githubInstallNote = `GitHub preselects "All repositories": choose "Only select repositories" to give Nullify fewer. ` +
	"After you click Install, the browser opens the address of Nullify. An error there is normal until Nullify runs and its DNS name works: the App is installed."

func waitForGitHubInstallation(ctx context.Context, client *http.Client, baseURL string, conv *githubManifestConversion, wait time.Duration) (int64, error) {
	key, err := parseGitHubAppKey([]byte(conv.PEM))
	if err != nil {
		return 0, err
	}
	api := githubAPIURL(baseURL)
	appID := strconv.FormatInt(conv.ID, 10)

	waitCtx, cancel := context.WithTimeout(ctx, max(wait, githubInstallPollInterval))
	defer cancel()

	last := fmt.Errorf("GitHub did not answer: %w", context.DeadlineExceeded)
	checkOnce := func() (int64, bool, error) {
		token, err := githubAppJWT(key, appID, time.Now())
		if err != nil {
			return 0, false, err
		}
		var installations []githubInstallation
		status, err := githubGet(waitCtx, client, api+"/app/installations?per_page=100", token, &installations)
		if err != nil {
			// The end of the wait can cut a request off: that says nothing
			// about GitHub.
			if waitCtx.Err() == nil {
				last = err
			}
			return 0, false, nil
		}
		if status != http.StatusOK {
			last = fmt.Errorf("GET %s/app/installations answered HTTP %d", api, status)
			return 0, false, nil
		}
		last = nil
		for _, inst := range installations {
			if inst.Account.ID == conv.Owner.ID {
				return inst.ID, true, nil
			}
		}
		return 0, false, nil
	}

	if id, ok, err := checkOnce(); err != nil || ok {
		return id, err
	}
	ticker := time.NewTicker(githubInstallPollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-waitCtx.Done():
			if ctx.Err() != nil {
				return 0, ctx.Err()
			}
			if last != nil {
				return 0, fmt.Errorf("read the installations of GitHub App %s: %w", conv.Slug, last)
			}
			return 0, &personNeeded{text: fmt.Sprintf("GitHub App %s exists and its keys are saved, but nobody installed it on %s yet. A person with rights on %s must open %s, "+
				"choose the repositories and confirm. %s Then run the same command again: it continues with this App", conv.Slug, conv.Owner.Login, conv.Owner.Login, githubAppInstallURL(baseURL, conv.Slug, conv.HTMLURL), githubInstallNote)}
		case <-ticker.C:
			if id, ok, err := checkOnce(); err != nil || ok {
				return id, err
			}
		}
	}
}

func buildPostCreateVerifyValues(base *chartValues, cfg resolvedGitHubCreate, summary GitHubCreateSummary) *chartValues {
	v := &chartValues{}
	if base != nil {
		*v = *base
	}
	v.Domain = cfg.domain
	v.Webhooks = cfg.webhooks
	v.Exposure.Webhooks.Host = cfg.webhookHost
	v.Identity.Mode = cfg.identityMode
	if cfg.identityMode == "dex" {
		v.Identity.Dex.ConnectorSecret = cfg.dexSecretName
	}
	if connectors, changed := dexConnectorsOf(v, summary.ClientID); changed {
		v.Identity.Dex.Connectors = connectors
	}
	v.GitHub.Enabled = true
	v.GitHub.BaseURL = cfg.baseURL
	v.GitHub.AppID = scalar(summary.AppID)
	v.GitHub.AppSlug = summary.AppSlug
	v.GitHub.ClientID = summary.ClientID
	v.GitHub.ExistingSecret = cfg.secretName
	v.GitHub.OwnerID = scalar(summary.OwnerID)
	v.GitHub.OwnerType = summary.OwnerType
	return v
}

func formatPermissionsList(perms map[string]string) []string {
	out := make([]string, 0, len(perms))
	for k, v := range perms {
		out = append(out, k+":"+v)
	}
	slices.Sort(out)
	return out
}

func printGitHubCreatePreview(w io.Writer, summary GitHubCreateSummary, existingPrivateKey bool) error {
	_, _ = fmt.Fprintln(w, "GitHub App creation preview (no changes made; pass --apply to create):")
	_, _ = fmt.Fprintf(w, "  GitHub origin:   %s\n", summary.GitHubBaseURL)
	if summary.Org != "" {
		_, _ = fmt.Fprintf(w, "  Owner org:       %s\n", summary.Org)
	} else {
		_, _ = fmt.Fprintln(w, "  Owner:           personal account")
	}
	_, _ = fmt.Fprintf(w, "  App name:        %s (private)\n", summary.AppName)
	_, _ = fmt.Fprintf(w, "  Webhook URL:     %s (%s)\n", summary.WebhookURL, summary.WebhooksMode)
	if summary.DexCallbackURL != "" {
		_, _ = fmt.Fprintf(w, "  Dex callback:    %s\n", summary.DexCallbackURL)
	}
	secretState := "unknown (cluster not queried)"
	if summary.SecretExists != nil {
		if *summary.SecretExists {
			if existingPrivateKey {
				secretState = "exists (has private-key; requires --replace to overwrite)"
			} else {
				secretState = "exists (will merge keys)"
			}
		} else {
			secretState = "does not exist (will create)"
		}
	}
	_, _ = fmt.Fprintf(w, "  Secret:          %s (%s)\n", summary.SecretName, secretState)
	_, _ = fmt.Fprintf(w, "  Secret keys:     %s\n", strings.Join(summary.SecretKeys, ", "))
	if summary.DexSecretName != "" {
		_, _ = fmt.Fprintf(w, "  Dex secret:      %s (key %s)\n", summary.DexSecretName, summary.DexSecretKey)
	}
	if summary.ValuesOutput != "" {
		_, _ = fmt.Fprintf(w, "  Values output:   %s (non-secret github: fields only)\n", summary.ValuesOutput)
	}
	_, _ = fmt.Fprintf(w, "  Permissions:     %s\n", strings.Join(summary.Permissions, ", "))
	_, _ = fmt.Fprintf(w, "  Events:          %s\n", strings.Join(summary.Events, ", "))
	return nil
}

func printGitHubCreateResult(w io.Writer, summary GitHubCreateSummary) error {
	_, _ = fmt.Fprintf(w, "Created private GitHub App %s (%s)\n", summary.AppSlug, summary.AppID)
	_, _ = fmt.Fprintf(w, "  Owner:           %s (%s, id %s)\n", summary.OwnerLogin, summary.OwnerType, summary.OwnerID)
	_, _ = fmt.Fprintf(w, "  Client ID:       %s\n", summary.ClientID)
	if summary.InstallationID != "" {
		_, _ = fmt.Fprintf(w, "  Installation ID: %s\n", summary.InstallationID)
	} else if summary.InstallURL != "" {
		_, _ = fmt.Fprintf(w, "  Install URL:     %s\n", summary.InstallURL)
	}
	_, _ = fmt.Fprintf(w, "  Webhook URL:     %s (%s)\n", summary.WebhookURL, summary.WebhooksMode)
	_, _ = fmt.Fprintf(w, "  Secret updated:  %s (%d keys)\n", summary.SecretName, len(summary.SecretKeys))
	if summary.DexSecretName != "" {
		_, _ = fmt.Fprintf(w, "  Dex secret:      %s (synced %s)\n", summary.DexSecretName, summary.DexSecretKey)
	}
	if summary.ValuesOutput != "" {
		_, _ = fmt.Fprintf(w, "  Values updated:  %s\n", summary.ValuesOutput)
	}
	return nil
}

func openBrowserURL(target string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", target)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", target)
	default:
		cmd = exec.Command("xdg-open", target)
	}
	return cmd.Start()
}
