package operator

import (
	"bufio"
	"bytes"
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
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"
)

const (
	githubAppManifestDescription = "Security scanning, triage and fixes for this organization's repositories."
	maxGitHubAppNameLength       = 34
)

var (
	githubInstallPollInterval    = 2 * time.Second
	githubInstallWaitTimeout     = 10 * time.Minute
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
	replace       bool
	waitInstall   bool
	apply         bool
}

func githubCommand(s *settings) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "github",
		Short: "Create and verify the private GitHub App for a self-hosted install",
	}
	cmd.AddCommand(githubCreateCommand(s), githubVerifyCommand(s))
	return cmd
}

func githubCreateCommand(s *settings) *cobra.Command {
	o := githubCreateOptions{
		name:        "Nullify",
		listen:      "127.0.0.1:0",
		waitInstall: true,
	}
	cmd := &cobra.Command{
		Use:   "create",
		Short: "Create a private GitHub App via the manifest flow and store its Kubernetes Secret",
		Long: "create builds a private GitHub App manifest, opens a local loopback handoff page to register the\n" +
			"App on GitHub.com or GitHub Enterprise Server, converts the callback code into App credentials,\n" +
			"and writes the canonical keys into the Kubernetes Secret (and Dex connector Secret when\n" +
			"--identity-mode=dex). Without --apply it prints a preview and changes nothing.",
		Example: "  nullify selfhosted github create --org acme --domain nullify.acme.example --webhook-host hooks.acme.example\n" +
			"  nullify selfhosted github create --org acme -f values.yaml --values-output values.yaml --apply --kube-context prod\n" +
			"  nullify selfhosted github create --org acme -f values.yaml --no-browser --apply --kube-context prod",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, stop := interruptible(cmd.Context())
			defer stop()
			return runGitHubCreate(ctx, cmd, s, &o)
		},
	}

	f := cmd.Flags()
	f.StringVar(&o.org, "org", "", "GitHub organization login that will own the private App (omit to create under your personal account)")
	f.StringVar(&o.name, "name", o.name, "GitHub App name (at most 34 characters)")
	f.StringVar(&o.githubBaseURL, "github-base-url", "", "GitHub origin URL (default from values, else https://github.com)")
	f.StringVar(&o.domain, "domain", "", "DNS domain of the Nullify install (default from values)")
	f.StringVar(&o.webhookHost, "webhook-host", "", "public DNS host for direct webhooks (default from values; required for github.com with --webhooks direct)")
	f.StringVar(&o.webhooks, "webhooks", "", "webhook delivery mode: direct or relay (default from values, else direct)")
	f.StringVar(&o.identityMode, "identity-mode", "", "sign-in mode: dex or oidc (default from values, else dex)")
	f.StringVar(&o.secretName, "secret-name", "", "Kubernetes Secret name for GitHub App credentials (default from values, else "+githubAppSecret+")")
	f.StringVar(&o.dexSecretName, "dex-secret-name", "", "Kubernetes Secret name for Dex connector credentials (default from values, else "+dexConnectorSecret+")")
	f.StringVar(&o.scmCAFile, "scm-ca-file", "", "extra PEM CA bundle for GitHub Enterprise Server")
	f.StringVar(&o.valuesOutput, "values-output", "", "YAML values file to update with non-secret github: settings")
	f.StringVar(&o.listen, "listen", o.listen, "local loopback listen address for the manifest callback server")
	f.BoolVar(&o.noBrowser, "no-browser", false, "print the local start URL instead of opening a browser; also accepts a pasted callback URL or code on stdin")
	f.StringVar(&o.code, "code", "", "manifest conversion code (or callback URL containing ?code=...) for headless/SSH registration")
	f.BoolVar(&o.replace, "replace", false, "allow overwriting an existing private-key in --secret-name")
	f.BoolVar(&o.waitInstall, "wait-install", o.waitInstall, "wait for the GitHub App to be installed on the owner account after creation")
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
	f.StringVar(&webhookHost, "webhook-host", "", "public webhook DNS host override")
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
		return values, nil
	}
	if k == nil {
		return nil, nil
	}
	installed, err := k.releaseInstalled(ctx)
	if err != nil || !installed {
		return nil, nil
	}
	if values, err := installedRelease(ctx, k); err == nil {
		return values, nil
	}
	values, _, err := installedValues(ctx, k)
	if err != nil {
		return nil, nil
	}
	return values, nil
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
	if err != nil {
		return err
	}

	resolved, err := resolveGitHubCreateConfig(o, values)
	if err != nil {
		return err
	}

	var secretExists *bool
	var existingPrivateKey bool
	if k != nil {
		_, data, found, err := readSecret(ctx, k, resolved.secretName)
		if err != nil {
			if o.apply {
				return err
			}
		} else {
			secretExists = &found
			existingPrivateKey = found && len(bytes.TrimSpace(data["private-key"])) > 0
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
		summary.DexCallbackURL = "https://dex." + resolved.domain + "/dex/callback"
		summary.DexSecretName = resolved.dexSecretName
		summary.DexSecretKey = resolved.dexSecretKey()
	}

	if !o.apply {
		return emit(cmd, summary, func(w io.Writer) error {
			return printGitHubCreatePreview(w, summary, existingPrivateKey)
		})
	}

	if existingPrivateKey && !o.replace {
		return fmt.Errorf("%w: Secret %s already has a private-key; pass --replace to overwrite it", ErrInvalidOption, resolved.secretName)
	}

	client, err := githubHTTPClient(ctx, k, values, resolved.scmCAFile)
	if err != nil {
		return err
	}

	conv, err := registerGitHubApp(ctx, cmd, client, resolved, o.listen, o.noBrowser, o.code)
	if err != nil {
		return err
	}
	if err := upsertSecret(ctx, k, resolved.secretName, githubAppSecretData(conv), true, o.replace); err != nil {
		return err
	}
	if resolved.identityMode == "dex" {
		dexData := map[string][]byte{
			resolved.dexSecretKey(): []byte(conv.ClientSecret),
		}
		if err := upsertSecret(ctx, k, resolved.dexSecretName, dexData, false, true); err != nil {
			return err
		}
	}

	installURL := resolved.baseURL + "/apps/" + url.PathEscape(conv.Slug) + "/installations/new"
	summary.AppID = strconv.FormatInt(conv.ID, 10)
	summary.AppSlug = conv.Slug
	summary.ClientID = conv.ClientID
	summary.OwnerID = strconv.FormatInt(conv.Owner.ID, 10)
	summary.OwnerLogin = conv.Owner.Login
	summary.OwnerType = conv.Owner.Type
	summary.InstallURL = installURL
	existsNow := true
	summary.SecretExists = &existsNow

	if o.waitInstall {
		_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "Install the private GitHub App on %s: %s\nWaiting for installation...\n", conv.Owner.Login, installURL)
		instID, err := waitForGitHubInstallation(ctx, client, resolved.baseURL, conv)
		if err != nil {
			return err
		}
		if instID > 0 {
			summary.InstallationID = strconv.FormatInt(instID, 10)
		}
	}

	if resolved.valuesOutput != "" {
		if err := updateValuesOutputGitHub(resolved.valuesOutput, summary, !strings.EqualFold(resolved.baseURL, githubCom)); err != nil {
			return err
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
		created:             true,
	}, verifyReport)

	return emit(cmd, summary, func(w io.Writer) error {
		if err := printGitHubCreateResult(w, summary); err != nil {
			return err
		}
		if verifyBuf.Len() > 0 {
			_, _ = fmt.Fprintln(w)
			_, _ = w.Write(verifyBuf.Bytes())
		}
		return nil
	})
}

// registerGitHubApp registers a private GitHub App through the manifest flow
// and returns its credentials. code is a conversion code (or callback URL)
// that the operator gives for a registration without the local handoff, or
// "" for the browser handoff.
func registerGitHubApp(ctx context.Context, cmd *cobra.Command, client *http.Client, cfg resolvedGitHubCreate, listen string, noBrowser bool, code string) (*githubManifestConversion, error) {
	code = strings.TrimSpace(code)
	var err error
	if code != "" {
		if code, _, err = parseManifestCodeInput(code); err != nil {
			return nil, err
		}
	} else if code, err = runManifestHandoff(ctx, cmd, cfg, listen, noBrowser); err != nil {
		return nil, err
	}

	conv, err := convertGitHubAppManifest(ctx, client, cfg.baseURL, code)
	if err != nil {
		return nil, err
	}
	if err := validateManifestConversion(conv, cfg.org); err != nil {
		return nil, err
	}
	return conv, nil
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

func (r resolvedGitHubCreate) webhookOrigin() string {
	if r.webhookHost != "" {
		return "https://" + r.webhookHost
	}
	return "https://" + r.domain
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

	name := strings.TrimSpace(firstNonEmpty(o.name, "Nullify"))
	if name == "" {
		return resolvedGitHubCreate{}, fmt.Errorf("%w: --name must not be empty", ErrInvalidOption)
	}
	if len(name) > maxGitHubAppNameLength {
		return resolvedGitHubCreate{}, fmt.Errorf("%w: --name %q is %d characters (GitHub allows at most %d)", ErrInvalidOption, name, len(name), maxGitHubAppNameLength)
	}

	org := strings.TrimSpace(o.org)
	if org != "" && (strings.ContainsAny(org, "/?#@ \t\r\n") || org == "." || org == "..") {
		return resolvedGitHubCreate{}, fmt.Errorf("%w: --org %q is not a valid GitHub organization login", ErrInvalidOption, org)
	}

	domain := strings.TrimSpace(firstNonEmpty(o.domain, domainFromValues))
	if domain == "" {
		return resolvedGitHubCreate{}, fmt.Errorf("%w: --domain is required (or provide it via -f values.yaml or an installed release)", ErrInvalidOption)
	}
	if err := validateDomainFlag(domain); err != nil {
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
	if webhooks == "direct" && strings.EqualFold(baseURL, githubCom) && webhookHost == "" {
		return resolvedGitHubCreate{}, fmt.Errorf("%w: --webhook-host is required for %s with --webhooks direct (or pass --webhooks relay)", ErrInvalidOption, githubCom)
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

	return resolvedGitHubCreate{
		org:           org,
		name:          name,
		baseURL:       baseURL,
		domain:        domain,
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
		manifest.CallbackURLs = []string{"https://dex." + cfg.domain + "/dex/callback"}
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
<p>App name: <code>{{.AppName}}</code> (private)</p>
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
	actionURL := githubManifestRegisterURL(cfg.baseURL, cfg.org, state)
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
		target := cfg.baseURL
		if cfg.org != "" {
			target = cfg.baseURL + "/organizations/" + cfg.org
		}
		_ = githubManifestStartPage.Execute(w, struct {
			AppName      string
			Target       string
			ActionURL    string
			ManifestJSON string
		}{
			AppName:      cfg.name,
			Target:       target,
			ActionURL:    actionURL,
			ManifestJSON: string(manifestJSON),
		})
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
		if len(gotState) != len(state) || subtle.ConstantTimeCompare([]byte(gotState), []byte(state)) != 1 {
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

func runManifestHandoff(ctx context.Context, cmd *cobra.Command, cfg resolvedGitHubCreate, listenAddr string, noBrowser bool) (string, error) {
	if err := validateLoopbackListen(listenAddr); err != nil {
		return "", err
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, githubManifestHandoffTimeout)
		defer cancel()
	}
	stateBytes := make([]byte, 32)
	if _, err := rand.Read(stateBytes); err != nil {
		return "", fmt.Errorf("generate manifest state: %w", err)
	}
	state := hex.EncodeToString(stateBytes)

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
	if noBrowser {
		_, _ = fmt.Fprintf(errOut, "Open this URL in your browser to create the private GitHub App:\n  %s\n", startURL)
		_, _ = fmt.Fprintf(errOut, "Waiting for the local callback (or paste the callback URL or code and press Enter)...\n")
		go readManifestCodeFromStdin(cmd.InOrStdin(), state, errOut, deliver)
	} else {
		_, _ = fmt.Fprintf(errOut, "Opening browser to create the private GitHub App: %s\n", startURL)
		if err := githubOpenBrowser(startURL); err != nil {
			_, _ = fmt.Fprintf(errOut, "Could not open browser automatically (%v); open this URL manually:\n  %s\n", err, startURL)
		}
	}

	select {
	case code := <-codeCh:
		return code, nil
	case <-ctx.Done():
		return "", ctx.Err()
	}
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
		if gotState != "" && (len(gotState) != len(expectedState) || subtle.ConstantTimeCompare([]byte(gotState), []byte(expectedState)) != 1) {
			_, _ = fmt.Fprintf(errOut, "Callback state mismatch; ignoring input.\n")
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
			return "", "", fmt.Errorf("%w: parse callback URL: %w", ErrInvalidOption, parseErr)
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
	_, existing, found, err := readSecret(ctx, k, secretName)
	if err != nil {
		return err
	}
	if !found {
		return createSecret(ctx, k, secretPlan{name: secretName, secretType: "Opaque"}, data)
	}
	if guardPrivateKey && len(bytes.TrimSpace(existing["private-key"])) > 0 && !replace {
		return fmt.Errorf("%w: Secret %s already has a private-key; pass --replace to overwrite it", ErrInvalidOption, secretName)
	}
	return patchSecret(ctx, k, secretName, data)
}

func waitForGitHubInstallation(ctx context.Context, client *http.Client, baseURL string, conv *githubManifestConversion) (int64, error) {
	key, err := parseGitHubAppKey([]byte(conv.PEM))
	if err != nil {
		return 0, err
	}
	api := githubAPIURL(baseURL)
	appID := strconv.FormatInt(conv.ID, 10)

	waitCtx, cancel := context.WithTimeout(ctx, githubInstallWaitTimeout)
	defer cancel()

	checkOnce := func() (int64, bool, error) {
		token, err := githubAppJWT(key, appID, time.Now())
		if err != nil {
			return 0, false, err
		}
		var installations []githubInstallation
		status, err := githubGet(waitCtx, client, api+"/app/installations?per_page=100", token, &installations)
		if err != nil || status != http.StatusOK {
			return 0, false, nil
		}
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
			return 0, fmt.Errorf("timed out waiting for GitHub App %s to be installed on %s: %w", conv.Slug, conv.Owner.Login, waitCtx.Err())
		case <-ticker.C:
			if id, ok, err := checkOnce(); err != nil || ok {
				return id, err
			}
		}
	}
}

func updateValuesOutputGitHub(path string, summary GitHubCreateSummary, includeBaseURL bool) error {
	doc := map[string]any{}
	if raw, err := os.ReadFile(path); err == nil {
		if len(bytes.TrimSpace(raw)) > 0 {
			if err := yaml.Unmarshal(raw, &doc); err != nil {
				return fmt.Errorf("decode %s: %w", path, err)
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read %s: %w", path, err)
	}

	gh, _ := doc["github"].(map[string]any)
	if gh == nil {
		gh = map[string]any{}
	}
	gh["enabled"] = true
	gh["appId"] = summary.AppID
	gh["appSlug"] = summary.AppSlug
	gh["clientId"] = summary.ClientID
	gh["existingSecret"] = summary.SecretName
	gh["ownerId"] = summary.OwnerID
	gh["ownerType"] = summary.OwnerType
	if includeBaseURL {
		gh["baseURL"] = summary.GitHubBaseURL
	} else {
		delete(gh, "baseURL")
	}
	if summary.InstallationID != "" {
		gh["installationId"] = summary.InstallationID
	}
	doc["github"] = gh

	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(doc); err != nil {
		return fmt.Errorf("encode %s: %w", path, err)
	}
	if err := enc.Close(); err != nil {
		return fmt.Errorf("encode %s: %w", path, err)
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("create directory for %s: %w", path, err)
		}
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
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
	v.GitHub.Enabled = true
	v.GitHub.BaseURL = cfg.baseURL
	v.GitHub.AppID = scalar(summary.AppID)
	v.GitHub.AppSlug = summary.AppSlug
	v.GitHub.ClientID = summary.ClientID
	v.GitHub.ExistingSecret = cfg.secretName
	v.GitHub.OwnerID = scalar(summary.OwnerID)
	v.GitHub.OwnerType = summary.OwnerType
	if summary.InstallationID != "" {
		v.GitHub.InstallationID = scalar(summary.InstallationID)
	}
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
