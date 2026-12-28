package operator

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type fakeGitHubDoctorServer struct {
	key           *rsa.PrivateKey
	appID         string
	app           githubApp
	hook          githubHookConfig
	hookStatus    int
	installations []githubInstallation
	deliveries    []githubHookDelivery
}

func (f *fakeGitHubDoctorServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err != nil || rsa.VerifyPKCS1v15(&f.key.PublicKey, crypto.SHA256, digest[:], sig) != nil {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	rawClaims, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var claims struct {
		Iss string `json:"iss"`
	}
	if json.Unmarshal(rawClaims, &claims) != nil || claims.Iss != f.appID {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}

	switch r.URL.Path {
	case "/api/v3/app":
		_ = json.NewEncoder(w).Encode(f.app)
	case "/api/v3/app/hook/config":
		if f.hookStatus != 0 && f.hookStatus != http.StatusOK {
			w.WriteHeader(f.hookStatus)
			return
		}
		_ = json.NewEncoder(w).Encode(f.hook)
	case "/api/v3/app/installations":
		_ = json.NewEncoder(w).Encode(f.installations)
	case "/api/v3/app/hook/deliveries":
		_ = json.NewEncoder(w).Encode(f.deliveries)
	default:
		if strings.HasPrefix(r.URL.Path, "/api/v3/app/installations/") {
			id := strings.TrimPrefix(r.URL.Path, "/api/v3/app/installations/")
			for _, inst := range f.installations {
				if id == string(scalar(itoa64(inst.ID))) {
					_ = json.NewEncoder(w).Encode(inst)
					return
				}
			}
		}
		w.WriteHeader(http.StatusNotFound)
	}
}

func itoa64(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func encodeRSAKeyPEM(t *testing.T, key *rsa.PrivateKey) string {
	t.Helper()
	return string(pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(key),
	}))
}

func secretGetResponse(name string, data map[string]string) response {
	encoded := make(map[string]string, len(data))
	for k, v := range data {
		encoded[k] = base64.StdEncoding.EncodeToString([]byte(v))
	}
	body, _ := json.Marshal(map[string]any{"metadata": map[string]string{"name": name}, "data": encoded})
	return response{
		match: "kubectl*get secret " + name + " --ignore-not-found -o json",
		out:   string(body),
	}
}

func secretNotFoundResponse(name string) response {
	return response{
		match: "kubectl*get secret " + name + " --ignore-not-found -o json",
		out:   "",
	}
}

func configMapResponse(name, caPEM string) response {
	body, _ := json.Marshal(map[string]any{
		"data": map[string]string{"ca.crt": caPEM},
	})
	return response{
		match: "kubectl*get configmap " + name + " -o json",
		out:   string(body),
	}
}

func writeServerCAPEM(t *testing.T, srv *httptest.Server) (string, string) {
	t.Helper()
	certPEM := string(pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: srv.Certificate().Raw,
	}))
	path := filepath.Join(t.TempDir(), "ghes-ca.pem")
	require.NoError(t, os.WriteFile(path, []byte(certPEM), 0o600))
	return path, certPEM
}

func findCheck(t *testing.T, r *report, name string) checkResult {
	t.Helper()
	for _, res := range r.results {
		if res.check == name {
			return res
		}
	}
	t.Fatalf("check %q not found in %+v", name, r.results)
	return checkResult{}
}

func TestCheckGitHubApp_FullPassWithCustomCAAndDexSync(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	keyPEM := encodeRSAKeyPEM(t, key)

	perms := requiredGitHubPermissions(true)
	inst := githubInstallation{ID: 777, Permissions: perms}
	inst.Account.ID, inst.Account.Login, inst.Account.Type = 42, "acme", "Organization"

	fake := &fakeGitHubDoctorServer{
		key:   key,
		appID: "12345",
		app: githubApp{
			Slug:        "nullify-acme",
			ClientID:    "Iv1.acme",
			Permissions: perms,
			Events:      githubAppEvents,
		},
		hook: githubHookConfig{
			URL:         "https://nullify.acme.example/api/core/github/webhook",
			ContentType: "json",
			Secret:      "********",
		},
		installations: []githubInstallation{inst},
		deliveries: []githubHookDelivery{
			{ID: 1, Event: "push", Status: "OK", StatusCode: 200},
		},
	}
	srv := httptest.NewTLSServer(fake)
	defer srv.Close()
	caFile, _ := writeServerCAPEM(t, srv)

	const (
		webhookSecret = "whsec-example-secret-value"
		clientSecret  = "ghcs-example-secret-value"
	)
	fakeTools(t, []response{
		secretGetResponse(githubAppSecret, map[string]string{
			"private-key":    keyPEM,
			"webhook-secret": webhookSecret,
			"client-secret":  clientSecret,
			"app-id":         "12345",
			"app-slug":       "nullify-acme",
			"client-id":      "Iv1.acme",
			"owner-id":       "42",
		}),
		secretGetResponse(dexConnectorSecret, map[string]string{
			"GHES_CLIENT_SECRET": clientSecret,
		}),
	})

	values := &chartValues{Domain: "nullify.acme.example", Webhooks: "direct"}
	values.Exposure.Webhooks.Host = "hooks.acme.example"
	values.Identity.Mode = "dex"
	values.Identity.Dex.ConnectorSecret = dexConnectorSecret
	values.GitHub.Enabled = true
	values.GitHub.BaseURL = srv.URL
	values.GitHub.AppID = "12345"
	values.GitHub.AppSlug = "nullify-acme"
	values.GitHub.ClientID = "Iv1.acme"
	values.GitHub.ExistingSecret = githubAppSecret
	values.GitHub.OwnerID = "42"

	var out bytes.Buffer
	k := &kube{namespace: "nullify", release: "nullify", stdout: &out, stderr: &bytes.Buffer{}}
	r := &report{out: &out}

	checkGitHubAppWithOptions(t.Context(), k, values, githubVerifyOptions{
		scmCAFile: caFile,
		now:       time.Now(),
	}, r)

	for _, name := range []string{githubSecretCheck, githubDexSecretCheck, githubAppCheck, githubWebhookCheck, githubInstallationCheck, githubDeliveriesCheck} {
		res := findCheck(t, r, name)
		require.Equal(t, statusPass, res.status, "check %s: %+v", name, res)
	}
	require.NotContains(t, out.String(), webhookSecret)
	require.NotContains(t, out.String(), clientSecret)
	require.NotContains(t, out.String(), "PRIVATE KEY")
}

// TestWarnGitHubWebhook changes the webhook values of a release to direct.
func TestWarnGitHubWebhook(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	tests := []struct {
		name string
		mode string
		hook string
		want string
	}{
		{name: "the App of another address", mode: "direct", hook: "https://other.example/api/core/github/webhook",
			want: "Warning: github webhook: the App sends webhooks to https://other.example/api/core/github/webhook, not to https://nullify.acme.example/api/core/github/webhook. " +
				"With direct webhooks the release gets events only from a GitHub App that sends them to https://nullify.acme.example/api/core/github/webhook. " +
				"Fix: set the Webhook URL of the App to https://nullify.acme.example/api/core/github/webhook (App settings, General, Webhook).\n"},
		{name: "the App of this release", mode: "direct", hook: "https://nullify.acme.example/api/core/github/webhook"},
		{name: "the relay", mode: "relay", hook: "https://other.example/api/core/github/webhook"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(&fakeGitHubDoctorServer{key: key, appID: "12345",
				app:  githubApp{Slug: "nullify-acme", Permissions: requiredGitHubPermissions(false), Events: githubAppEvents},
				hook: githubHookConfig{URL: tt.hook, ContentType: "json", Secret: "********"}})
			defer srv.Close()
			_, ca := writeServerCAPEM(t, srv)
			fakeTools(t, []response{secretGetResponse(githubAppSecret, map[string]string{"private-key": encodeRSAKeyPEM(t, key), "webhook-secret": "hook", "client-secret": "client"})})
			plan := &helmPlan{Manifest: "kind: ConfigMap\nmetadata: {name: nullify-operator}\ndata: {facts.json: '{}'}\n", Config: map[string]any{
				"domain":   "nullify.acme.example",
				"webhooks": tt.mode,
				"exposure": map[string]any{"webhooks": map[string]any{"host": "hooks.acme.example"}},
				"github":   map[string]any{"enabled": true, "appId": "12345", "baseURL": srv.URL, "existingSecret": githubAppSecret},
				"advanced": map[string]any{"trust": map[string]any{"caBundle": ca}},
			}}
			var out bytes.Buffer

			warnGitHubWebhook(t.Context(), testKube(), plan, &out)

			require.Equal(t, tt.want, out.String())
		})
	}
}

func TestCheckGitHubApp_WebhookSecretMismatch401And403(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	keyPEM := encodeRSAKeyPEM(t, key)

	for _, code := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		t.Run("HTTP "+itoa64(int64(code)), func(t *testing.T) {
			perms := requiredGitHubPermissions(false)
			inst := githubInstallation{ID: 55, Permissions: perms}
			inst.Account.ID, inst.Account.Login, inst.Account.Type = 42, "acme", "Organization"

			fake := &fakeGitHubDoctorServer{
				key:   key,
				appID: "12345",
				app: githubApp{
					Slug:        "nullify-acme",
					ClientID:    "Iv1.acme",
					Permissions: perms,
					Events:      githubAppEvents,
				},
				hook: githubHookConfig{
					URL:         "https://nullify.acme.example/api/core/github/webhook",
					ContentType: "json",
					Secret:      "********",
				},
				installations: []githubInstallation{inst},
				deliveries: []githubHookDelivery{
					{ID: 9, Event: "pull_request", Status: "Invalid signature", StatusCode: code},
				},
			}
			srv := httptest.NewTLSServer(fake)
			defer srv.Close()
			_, caPEM := writeServerCAPEM(t, srv)

			fakeTools(t, []response{
				secretGetResponse(githubAppSecret, map[string]string{
					"private-key":    keyPEM,
					"webhook-secret": "whsec-local",
					"client-secret":  "ghcs-local",
					"app-id":         "12345",
				}),
				configMapResponse("custom-ca", caPEM),
			})

			values := &chartValues{Domain: "nullify.acme.example", Webhooks: "direct"}
			values.Identity.Mode = "oidc"
			values.GitHub.Enabled = true
			values.GitHub.BaseURL = srv.URL
			values.GitHub.AppID = "12345"
			values.GitHub.ExistingSecret = githubAppSecret
			values.GitHub.OwnerID = "42"
			values.Advanced.Trust.CAConfigMap = "custom-ca"

			k := &kube{namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}
			r := &report{table: true}

			checkGitHubApp(t.Context(), k, values, r)

			deliv := findCheck(t, r, githubDeliveriesCheck)
			require.Equal(t, statusFail, deliv.status)
			require.Contains(t, deliv.detail, "webhook-secret")
			require.Contains(t, deliv.detail, githubAppSecret)
		})
	}
}

func TestCheckGitHubApp_Webhook404AndEmptySecretAndRelayDeliveries(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	keyPEM := encodeRSAKeyPEM(t, key)
	perms := requiredGitHubPermissions(false)
	inst := githubInstallation{ID: 55, Permissions: perms}
	inst.Account.ID, inst.Account.Login, inst.Account.Type = 42, "acme", "Organization"

	t.Run("direct 404 delivery and missing hook secret", func(t *testing.T) {
		fake := &fakeGitHubDoctorServer{
			key:           key,
			appID:         "12345",
			app:           githubApp{Slug: "nullify-acme", ClientID: "Iv1.acme", Permissions: perms, Events: githubAppEvents},
			hook:          githubHookConfig{URL: "https://nullify.acme.example/api/core/github/webhook", ContentType: "json", Secret: ""},
			installations: []githubInstallation{inst},
			deliveries:    []githubHookDelivery{{ID: 2, Event: "push", Status: "Not Found", StatusCode: 404}},
		}
		srv := httptest.NewTLSServer(fake)
		defer srv.Close()
		caFile, _ := writeServerCAPEM(t, srv)

		fakeTools(t, []response{
			secretGetResponse(githubAppSecret, map[string]string{
				"private-key":    keyPEM,
				"webhook-secret": "whsec-local",
				"client-secret":  "ghcs-local",
			}),
		})
		values := &chartValues{Domain: "nullify.acme.example", Webhooks: "direct"}
		values.Identity.Mode = "oidc"
		values.GitHub.Enabled = true
		values.GitHub.BaseURL = srv.URL
		values.GitHub.AppID = "12345"
		values.GitHub.ExistingSecret = githubAppSecret

		k := &kube{namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}
		r := &report{table: true}
		checkGitHubAppWithOptions(t.Context(), k, values, githubVerifyOptions{scmCAFile: caFile}, r)

		hookRes := findCheck(t, r, githubWebhookCheck)
		require.Equal(t, statusFail, hookRes.status)
		require.Contains(t, hookRes.detail, "no secret")

		delivRes := findCheck(t, r, githubDeliveriesCheck)
		require.Equal(t, statusFail, delivRes.status)
		require.Contains(t, delivRes.detail, githubWebhookPath)
	})

	t.Run("relay mode does not false-fail on unreachable direct delivery", func(t *testing.T) {
		fake := &fakeGitHubDoctorServer{
			key:           key,
			appID:         "12345",
			app:           githubApp{Slug: "nullify-acme", ClientID: "Iv1.acme", Permissions: perms, Events: githubAppEvents},
			hook:          githubHookConfig{URL: "https://nullify.acme.example/api/core/github/webhook", ContentType: "json", Secret: "********"},
			installations: []githubInstallation{inst},
			deliveries:    []githubHookDelivery{{ID: 3, Event: "push", Status: "Failed to connect", StatusCode: 0}},
		}
		srv := httptest.NewTLSServer(fake)
		defer srv.Close()
		caFile, _ := writeServerCAPEM(t, srv)

		fakeTools(t, []response{
			secretGetResponse(githubAppSecret, map[string]string{
				"private-key":    keyPEM,
				"webhook-secret": "whsec-local",
				"client-secret":  "ghcs-local",
			}),
		})
		values := &chartValues{Domain: "nullify.acme.example", Webhooks: "relay"}
		values.Identity.Mode = "oidc"
		values.GitHub.Enabled = true
		values.GitHub.BaseURL = srv.URL
		values.GitHub.AppID = "12345"
		values.GitHub.ExistingSecret = githubAppSecret

		k := &kube{namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}
		r := &report{table: true}
		checkGitHubAppWithOptions(t.Context(), k, values, githubVerifyOptions{scmCAFile: caFile}, r)

		require.Equal(t, statusPass, findCheck(t, r, githubWebhookCheck).status)
		delivRes := findCheck(t, r, githubDeliveriesCheck)
		require.Equal(t, statusPass, delivRes.status)
		require.Contains(t, delivRes.detail, "relay")
	})
}

func TestCheckGitHubApp_DexSecretMismatchNeverLeaksSecret(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	keyPEM := encodeRSAKeyPEM(t, key)

	const (
		appClientSecret = "super-secret-app-client-123"
		dexClientSecret = "super-secret-dex-client-999"
	)

	fakeTools(t, []response{
		secretGetResponse(githubAppSecret, map[string]string{
			"private-key":    keyPEM,
			"webhook-secret": "whsec-123",
			"client-secret":  appClientSecret,
			"app-id":         "12345",
		}),
		secretGetResponse(dexConnectorSecret, map[string]string{
			"GITHUB_CLIENT_SECRET": dexClientSecret,
		}),
	})

	values := &chartValues{Domain: "nullify.acme.example", Webhooks: "relay"}
	values.Identity.Mode = "dex"
	values.Identity.Dex.ConnectorSecret = dexConnectorSecret
	values.GitHub.Enabled = true
	values.GitHub.BaseURL = githubCom
	values.GitHub.ExistingSecret = githubAppSecret
	values.Advanced.AirGapped = true

	var out bytes.Buffer
	k := &kube{namespace: "nullify", release: "nullify", stdout: &out, stderr: &bytes.Buffer{}}
	r := &report{out: &out}

	checkGitHubApp(t.Context(), k, values, r)

	dexRes := findCheck(t, r, githubDexSecretCheck)
	require.Equal(t, statusFail, dexRes.status)
	require.Contains(t, dexRes.detail, "GITHUB_CLIENT_SECRET")
	require.NotContains(t, out.String(), appClientSecret)
	require.NotContains(t, out.String(), dexClientSecret)
	require.NotContains(t, dexRes.detail, appClientSecret)
	require.NotContains(t, dexRes.detail, dexClientSecret)

	// Air-gapped + github.com skips live API checks.
	appRes := findCheck(t, r, githubAppCheck)
	require.Equal(t, statusSkip, appRes.status)
}

func TestCheckGitHubApp_AirGappedGHESDegradesUnreachableToWarn(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	keyPEM := encodeRSAKeyPEM(t, key)

	closed := httptest.NewTLSServer(http.NotFoundHandler())
	closedURL := closed.URL
	closed.Close()

	fakeTools(t, []response{
		secretGetResponse(githubAppSecret, map[string]string{
			"private-key":    keyPEM,
			"webhook-secret": "whsec-123",
			"client-secret":  "ghcs-123",
			"app-id":         "12345",
		}),
	})

	values := &chartValues{Domain: "nullify.acme.example", Webhooks: "direct"}
	values.Identity.Mode = "oidc"
	values.GitHub.Enabled = true
	values.GitHub.BaseURL = closedURL
	values.GitHub.ExistingSecret = githubAppSecret
	values.Advanced.AirGapped = true

	k := &kube{namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}
	r := &report{table: true}

	checkGitHubApp(t.Context(), k, values, r)

	appRes := findCheck(t, r, githubAppCheck)
	require.Equal(t, statusWarn, appRes.status)
	require.Contains(t, appRes.detail, "cannot reach")
}

func TestGitHubHTTPClient_PreservesDefaultTransportRootCAs(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	otherSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer otherSrv.Close()
	otherCAFile, _ := writeServerCAPEM(t, otherSrv)

	origTransport := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = origTransport })

	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	cloned := origTransport.(*http.Transport).Clone()
	cloned.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	http.DefaultTransport = cloned

	// Loading an extra --scm-ca-file must preserve existing DefaultTransport RootCAs.
	client, err := githubHTTPClient(t.Context(), nil, nil, otherCAFile)
	require.NoError(t, err)

	resp1, err := client.Get(srv.URL)
	require.NoError(t, err)
	_ = resp1.Body.Close()
	require.Equal(t, http.StatusOK, resp1.StatusCode)

	resp2, err := client.Get(otherSrv.URL)
	require.NoError(t, err)
	_ = resp2.Body.Close()
	require.Equal(t, http.StatusOK, resp2.StatusCode)
}

func TestSetupCheckGitHubApp_EmptyHookSecretFails(t *testing.T) {
	appKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	goodApp := githubApp{Slug: "nullify-acme", ClientID: "Iv1.acme", Permissions: requiredGitHubPermissions(false), Events: githubAppEvents}
	fake := &fakeGitHubDoctorServer{
		key:   appKey,
		appID: "123",
		app:   goodApp,
		hook:  githubHookConfig{URL: "https://nullify.acme.example/api/core/github/webhook", ContentType: "json", Secret: ""},
	}
	srv := httptest.NewTLSServer(fake)
	defer srv.Close()
	caFile, _ := writeServerCAPEM(t, srv)

	keyPath := writeRSAKey(t, appKey)
	a := &answers{
		scm:            scmGitHubEnterprise,
		githubBaseURL:  srv.URL,
		githubAppID:    "123",
		githubAppSlug:  "nullify-acme",
		githubClientID: "Iv1.acme",
		scmCAFile:      caFile,
		webhooks:       "direct",
		secretInputs:   map[string]*string{"github-private-key": &keyPath},
	}
	values := &chartValues{Webhooks: "direct", facts: chartFacts{PublicURL: map[string]string{"ui": "https://nullify.acme.example"}}}
	r := &report{table: true}
	c := &setupCheck{a: a, values: values, now: time.Now()}
	c.checkGitHubAppCredentials(t.Context(), r)

	res := findCheck(t, r, githubAppCheck)
	require.Equal(t, statusFail, res.status)
	require.Contains(t, res.detail, "no secret")
}

func TestCheckGitHubApp_RelayModePassesOn401_403_404Deliveries(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	keyPEM := encodeRSAKeyPEM(t, key)
	perms := requiredGitHubPermissions(false)
	inst := githubInstallation{ID: 55, Permissions: perms}
	inst.Account.ID, inst.Account.Login, inst.Account.Type = 42, "acme", "Organization"

	for _, code := range []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound} {
		t.Run("relay HTTP "+itoa64(int64(code)), func(t *testing.T) {
			fake := &fakeGitHubDoctorServer{
				key:           key,
				appID:         "12345",
				app:           githubApp{Slug: "nullify-acme", ClientID: "Iv1.acme", Permissions: perms, Events: githubAppEvents},
				hook:          githubHookConfig{URL: "https://nullify.acme.example/api/core/github/webhook", ContentType: "json", Secret: "********"},
				installations: []githubInstallation{inst},
				deliveries:    []githubHookDelivery{{ID: 11, Event: "push", Status: "Blocked by proxy", StatusCode: code}},
			}
			srv := httptest.NewTLSServer(fake)
			defer srv.Close()
			caFile, _ := writeServerCAPEM(t, srv)

			fakeTools(t, []response{
				secretGetResponse(githubAppSecret, map[string]string{
					"private-key":    keyPEM,
					"webhook-secret": "whsec-local",
					"client-secret":  "ghcs-local",
				}),
			})

			values := &chartValues{Domain: "nullify.acme.example", Webhooks: "relay"}
			values.Identity.Mode = "oidc"
			values.GitHub.Enabled = true
			values.GitHub.BaseURL = srv.URL
			values.GitHub.AppID = "12345"
			values.GitHub.ExistingSecret = githubAppSecret

			k := &kube{namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}
			r := &report{table: true}
			checkGitHubAppWithOptions(t.Context(), k, values, githubVerifyOptions{scmCAFile: caFile}, r)

			delivRes := findCheck(t, r, githubDeliveriesCheck)
			require.Equal(t, statusPass, delivRes.status)
			require.Contains(t, delivRes.detail, "relay mode")
		})
	}
}

func TestCheckGitHubApp_EmptyExistingSecretUsesReleaseDefault(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	keyPEM := encodeRSAKeyPEM(t, key)

	fakeTools(t, []response{
		secretGetResponse("nullify-github", map[string]string{
			"private-key":    keyPEM,
			"webhook-secret": "whsec-default",
			"client-secret":  "ghcs-default",
			"app-id":         "12345",
		}),
	})

	values := &chartValues{Domain: "nullify.acme.example", Webhooks: "relay"}
	values.Identity.Mode = "oidc"
	values.GitHub.Enabled = true
	values.GitHub.BaseURL = "https://GITHUB.COM"
	values.Advanced.AirGapped = true

	k := &kube{namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}
	r := &report{table: true}
	checkGitHubApp(t.Context(), k, values, r)

	secRes := findCheck(t, r, githubSecretCheck)
	require.Equal(t, statusPass, secRes.status)
	require.Contains(t, secRes.detail, "nullify-github")

	// Uppercase https://GITHUB.COM is recognized as github.com and skipped in air-gapped mode.
	appRes := findCheck(t, r, githubAppCheck)
	require.Equal(t, statusSkip, appRes.status)
}

func TestGitHubHTTPClient_MultiKeyConfigMapAndInlineCABundle(t *testing.T) {
	srv1 := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv1.Close()
	_, caPEM1 := writeServerCAPEM(t, srv1)

	srv2 := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv2.Close()
	_, caPEM2 := writeServerCAPEM(t, srv2)

	cmBody, _ := json.Marshal(map[string]any{
		"data": map[string]string{"ghes.pem": caPEM1},
	})
	fakeTools(t, []response{
		{match: "kubectl*get configmap multi-ca -o json", out: string(cmBody)},
	})

	values := &chartValues{}
	values.Advanced.Trust.CAConfigMap = "multi-ca"
	values.Advanced.Trust.CABundle = caPEM2

	k := &kube{namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}
	client, err := githubHTTPClient(t.Context(), k, values, "")
	require.NoError(t, err)

	resp1, err := client.Get(srv1.URL)
	require.NoError(t, err)
	_ = resp1.Body.Close()
	require.Equal(t, http.StatusOK, resp1.StatusCode)

	resp2, err := client.Get(srv2.URL)
	require.NoError(t, err)
	_ = resp2.Body.Close()
	require.Equal(t, http.StatusOK, resp2.StatusCode)
}

func TestCheckGitHubApp_SkipInstallRequiredWarnsInsteadOfFail(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	keyPEM := encodeRSAKeyPEM(t, key)
	perms := requiredGitHubPermissions(false)

	fake := &fakeGitHubDoctorServer{
		key:           key,
		appID:         "12345",
		app:           githubApp{Slug: "nullify-acme", ClientID: "Iv1.acme", Permissions: perms, Events: githubAppEvents},
		hook:          githubHookConfig{URL: "https://nullify.acme.example/api/core/github/webhook", ContentType: "json", Secret: "********"},
		installations: []githubInstallation{},
		deliveries:    []githubHookDelivery{},
	}
	srv := httptest.NewTLSServer(fake)
	defer srv.Close()
	caFile, _ := writeServerCAPEM(t, srv)

	fakeTools(t, []response{
		secretGetResponse(githubAppSecret, map[string]string{
			"private-key":    keyPEM,
			"webhook-secret": "whsec-local",
			"client-secret":  "ghcs-local",
		}),
	})

	values := &chartValues{Domain: "nullify.acme.example", Webhooks: "direct"}
	values.Identity.Mode = "oidc"
	values.GitHub.Enabled = true
	values.GitHub.BaseURL = srv.URL
	values.GitHub.AppID = "12345"
	values.GitHub.ExistingSecret = githubAppSecret

	k := &kube{namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}
	r := &report{table: true}
	checkGitHubAppWithOptions(t.Context(), k, values, githubVerifyOptions{
		scmCAFile:           caFile,
		skipInstallRequired: true,
	}, r)

	instRes := findCheck(t, r, githubInstallationCheck)
	require.Equal(t, statusWarn, instRes.status)
	require.Contains(t, instRes.detail, "not installed yet")
}

func TestCheckGitHubApp_MissingEmailsPermissionFixAndInstallationMessage(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	keyPEM := encodeRSAKeyPEM(t, key)

	runCase := func(t *testing.T, appPerms, instPerms map[string]string) *report {
		t.Helper()
		inst := githubInstallation{ID: 777, Permissions: instPerms}
		inst.Account.ID, inst.Account.Login, inst.Account.Type = 42, "acme", "Organization"
		fake := &fakeGitHubDoctorServer{
			key:   key,
			appID: "12345",
			app: githubApp{
				Slug:        "nullify-acme",
				ClientID:    "Iv1.acme",
				Permissions: appPerms,
				Events:      githubAppEvents,
			},
			hook: githubHookConfig{
				URL:         "https://nullify.acme.example/api/core/github/webhook",
				ContentType: "json",
				Secret:      "********",
			},
			installations: []githubInstallation{inst},
			deliveries:    []githubHookDelivery{{ID: 1, Event: "push", Status: "OK", StatusCode: 200}},
		}
		srv := httptest.NewTLSServer(fake)
		t.Cleanup(srv.Close)
		caFile, _ := writeServerCAPEM(t, srv)

		fakeTools(t, []response{
			secretGetResponse(githubAppSecret, map[string]string{
				"private-key":    keyPEM,
				"webhook-secret": "whsec-local",
				"client-secret":  "ghcs-local",
				"app-id":         "12345",
			}),
			secretGetResponse(dexConnectorSecret, map[string]string{
				"GHES_CLIENT_SECRET": "ghcs-local",
			}),
		})

		values := &chartValues{Domain: "nullify.acme.example", Webhooks: "direct"}
		values.Exposure.Webhooks.Host = "hooks.acme.example"
		values.Identity.Mode = "dex"
		values.Identity.Dex.ConnectorSecret = dexConnectorSecret
		values.GitHub.Enabled = true
		values.GitHub.BaseURL = srv.URL
		values.GitHub.AppID = "12345"
		values.GitHub.ExistingSecret = githubAppSecret
		values.GitHub.OwnerID = "42"

		k := &kube{namespace: "nullify", release: "nullify", stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}
		r := &report{table: true}
		checkGitHubAppWithOptions(t.Context(), k, values, githubVerifyOptions{scmCAFile: caFile, now: time.Now()}, r)
		return r
	}

	t.Run("missing only emails=read mentions Account permissions and scopes installation detail", func(t *testing.T) {
		r := runCase(t, requiredGitHubPermissions(false), requiredGitHubPermissions(false))
		appRes := findCheck(t, r, githubAppCheck)
		require.Equal(t, statusFail, appRes.status)
		require.Contains(t, appRes.detail, "emails=read")
		require.Contains(t, appRes.fix, "Account permissions -> Email addresses (Read-only)")
		require.NotContains(t, appRes.fix, "accept them in the installation")

		instRes := findCheck(t, r, githubInstallationCheck)
		require.Equal(t, statusPass, instRes.status)
		require.Contains(t, instRes.detail, "with required repository/organization permissions")
	})

	t.Run("dex passes when installation omits account emails permission", func(t *testing.T) {
		r := runCase(t, requiredGitHubPermissions(true), requiredGitHubPermissions(false))
		appRes := findCheck(t, r, githubAppCheck)
		require.Equal(t, statusPass, appRes.status)
		instRes := findCheck(t, r, githubInstallationCheck)
		require.Equal(t, statusPass, instRes.status)
		require.Contains(t, instRes.detail, "with required repository/organization permissions")
	})

	t.Run("missing emails=read and repo permission mentions both and avoids false installation claim", func(t *testing.T) {
		appPerms := requiredGitHubPermissions(false)
		delete(appPerms, "contents")
		r := runCase(t, appPerms, appPerms)

		appRes := findCheck(t, r, githubAppCheck)
		require.Equal(t, statusFail, appRes.status)
		require.Contains(t, appRes.detail, "contents=write")
		require.Contains(t, appRes.detail, "emails=read")
		require.Contains(t, appRes.fix, "Account permissions -> Email addresses (Read-only)")
		require.Contains(t, appRes.fix, "accept them in the installation")

		instRes := findCheck(t, r, githubInstallationCheck)
		require.Equal(t, statusPass, instRes.status)
		require.NotContains(t, instRes.detail, "with required repository/organization permissions")
		require.Contains(t, instRes.detail, "repository/organization permissions not checked")
	})
}

// TestCheckGitHubAppOfEachOrganization has one App for Acme and Labs, and an own
// App of Research.
func TestCheckGitHubAppOfEachOrganization(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	appSecret := map[string]string{"private-key": encodeRSAKeyPEM(t, key), "webhook-secret": "hook", "client-secret": "client", "app-id": "12345", "app-slug": "nullify-acme"}
	install := func(id, owner int64, login string) githubInstallation {
		inst := installationOn(id, owner, login, "Organization")
		inst.Permissions = requiredGitHubPermissions(false)
		return inst
	}
	acme, labs, research := install(1, 42, "acme"), install(2, 43, "labs"), install(3, 44, "research")
	pass := map[string]string{"github installation (Acme)": statusPass, "github installation (Labs)": statusPass, "github app secret (Research)": statusPass, "github installation (Research)": statusPass}
	with := func(changed map[string]string) map[string]string {
		want := maps.Clone(pass)
		maps.Copy(want, changed)
		return want
	}
	tests := []struct {
		name          string
		installations []githubInstallation
		want          map[string]string
	}{
		{name: "every organization installed its App", installations: []githubInstallation{acme, labs, research}, want: pass},
		{name: "the second organization did not install the App", installations: []githubInstallation{acme, research},
			want: with(map[string]string{"github installation (Labs)": statusFail})},
		{name: "the organization with its own App did not install it", installations: []githubInstallation{acme, labs},
			want: with(map[string]string{"github installation (Research)": statusFail})},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(&fakeGitHubDoctorServer{key: key, appID: "12345", installations: tt.installations,
				app:  githubApp{Slug: "nullify-acme", Permissions: requiredGitHubPermissions(false), Events: githubAppEvents},
				hook: githubHookConfig{URL: "https://nullify.acme.example/api/core/github/webhook", ContentType: "json", Secret: "********"}})
			t.Cleanup(srv.Close)
			caFile, _ := writeServerCAPEM(t, srv)
			fakeTools(t, []response{secretGetResponse(githubAppSecret, appSecret), secretGetResponse(githubAppSecret+"-github-44", appSecret)})
			values := &chartValues{Domain: "nullify.acme.example", Webhooks: "direct"}
			values.Identity.Mode = "oidc"
			values.GitHub.Enabled, values.GitHub.BaseURL, values.GitHub.ExistingSecret = true, srv.URL, githubAppSecret
			values.Advanced.Tenants = []tenantEntry{
				{Provider: "GitHub", DisplayName: "Acme", GitHubOwnerID: "42"},
				{Provider: "GitHub", DisplayName: "Labs", GitHubOwnerID: "43"},
				{Provider: "GitHub", DisplayName: "Research", GitHubOwnerID: "44", OwnGitHubApp: true},
			}
			r := &report{table: true}

			checkGitHubAppWithOptions(t.Context(), testKube(), values, githubVerifyOptions{scmCAFile: caFile}, r)

			got := map[string]string{}
			for name := range tt.want {
				got[name] = findCheck(t, r, name).status
			}
			require.Equal(t, tt.want, got)
		})
	}
}
