package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/nullify-platform/cli/internal/instance"
	"github.com/nullify-platform/cli/internal/logger"
)

var httpClient = &http.Client{Timeout: 30 * time.Second}

// authBaseURL builds the API origin for the auth endpoints. It is a var so
// tests can point the auth calls at an httptest server.
var authBaseURL = instance.BaseURL

// authClient is httpClient without redirects. Session, redeem and refresh
// carry secrets, and a 307 would replay them to wherever it points.
func authClient() *http.Client {
	c := *httpClient
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	c.Transport = userAgentTransport{next: c.Transport}
	return &c
}

// userAgentTransport names the CLI and its version on the auth requests, as
// the API client does on every other request.
type userAgentTransport struct {
	next http.RoundTripper
}

func (t userAgentTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("User-Agent", "Nullify-CLI/"+logger.Version)
	next := t.next
	if next == nil {
		next = http.DefaultTransport
	}
	return next.RoundTrip(r)
}

type cliSessionResponse struct {
	SessionID string `json:"session_id"`
	AuthURL   string `json:"auth_url"`
}

type cliTokenResponse struct {
	AccessToken     string            `json:"access_token,omitempty"`
	RefreshToken    string            `json:"refresh_token,omitempty"`
	ExpiresIn       int               `json:"expires_in,omitempty"`
	Error           string            `json:"error,omitempty"`
	QueryParameters map[string]string `json:"query_parameters,omitempty"`
}

// LoginOptions controls browser sign-in and which personal preferences the login can change.
type LoginOptions struct {
	// PreserveHost leaves the personal host unchanged when policy supplies the login host.
	PreserveHost bool
	// PreserveOrg leaves the personal organization unchanged when policy selects it.
	PreserveOrg bool
	// NoBrowser prints the sign-in address and does not open a browser, for a session on another computer, such as
	// over SSH.
	NoBrowser bool
	// In, when set, is where the user can paste the address that the browser shows after sign-in, if that page
	// does not load on this computer. The organization prompt reads from it too.
	In io.Reader
}

func (opts LoginOptions) configHost(host string) string {
	if opts.PreserveHost {
		return ""
	}
	return host
}

// Login signs in for host in the browser. It is LoginWith with no options.
func Login(ctx context.Context, host string, picker InstallationPicker) error {
	return LoginWith(ctx, host, picker, LoginOptions{})
}

// LoginWith signs in for host in the browser. A router host signs in at that
// router. A tenant host is asked where its CLI login runs: a tenant on a
// router signs in at the router, which then covers every tenant it lists for
// the user, and picker chooses the org among those on host; any other
// tenant signs in itself.
func LoginWith(ctx context.Context, host string, picker InstallationPicker, opts LoginOptions) error {
	// The login is saved across credentials and hosts; an unreadable hosts
	// file would fail the second write after the first, so it fails first.
	if _, err := LoadHosts(); err != nil {
		return fmt.Errorf("%w - remove the file and log in again", err)
	}

	router, onRouter := RouterFor(host)
	tenant := ""
	authHost := router.AuthHost
	if !onRouter {
		discovered, err := DiscoverAuthHost(ctx, host)
		if err != nil {
			return fmt.Errorf("failed to find the login host: %w", err)
		}
		authHost = discovered
		router, onRouter = RouterFor(authHost)
		if onRouter {
			tenant = CredentialKey(host)
			fmt.Printf("%s signs in through %s.\n", host, authHost)
		}
	}

	var feed *LoginInput
	if opts.In != nil {
		feed = NewLoginInput(opts.In)
		picker.In = feed
	}
	tokenResp, err := browserLogin(ctx, authHost, opts.NoBrowser, feed)
	if err != nil {
		return err
	}

	if onRouter {
		return saveRouterLogin(ctx, router, tenant, tokenResp, picker, opts)
	}
	org, err := pickTenantOrg(ctx, host, tokenResp.AccessToken, picker)
	if err != nil {
		return err
	}
	if err := saveTenantLogin(host, tokenResp, opts); err != nil {
		return err
	}
	if org == nil || opts.PreserveOrg {
		return nil
	}
	if err := RememberOrg(*org); err != nil {
		return fmt.Errorf("signed in, but could not save %s as the organization - run 'nullify org use %s': %w", org.Name, org.Name, err)
	}
	fmt.Printf("Using %s on %s\n", org, org.DataHost())
	return nil
}

// pickTenantOrg finds the org --org names on an instance that signs in
// itself, before the login is saved, so a wrong name saves nothing. It
// returns nil when --org is not set: the instance's default org applies.
func pickTenantOrg(ctx context.Context, host, token string, picker InstallationPicker) (*Org, error) {
	if picker.Name == "" {
		return nil, nil
	}
	list, err := ListOrgs(ctx, host, host, token)
	if err != nil {
		return nil, fmt.Errorf("signed in, but could not list the organizations on %s to choose %q: %w", host, picker.Name, err)
	}
	org, err := findInstallation(list.Orgs, picker.Name)
	if err != nil {
		return nil, err
	}
	return &org, nil
}

// browserLogin runs the browser sign-in at authHost. With noBrowser set it only prints the sign-in address. feed,
// when set, takes a pasted callback address when the browser cannot reach this computer.
func browserLogin(ctx context.Context, authHost string, noBrowser bool, feed *LoginInput) (*cliTokenResponse, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("failed to start local server: %w", err)
	}
	port := listener.Addr().(*net.TCPAddr).Port

	sessionResp, err := createCLISession(ctx, authHost, port)
	if err != nil {
		listener.Close()
		return nil, fmt.Errorf("failed to create auth session: %w", err)
	}

	sessionCh := make(chan cliCallback, 1)
	errCh := make(chan error, 1)
	mux := http.NewServeMux()
	mux.Handle("/callback", newLoginCallbackHandler(sessionResp.SessionID, sessionCh))

	server := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		if serveErr := server.Serve(listener); serveErr != nil && serveErr != http.ErrServerClosed {
			errCh <- serveErr
		}
	}()
	defer server.Close()

	if err := verifyAuthURL(sessionResp.AuthURL, authHost); err != nil {
		return nil, err
	}

	fmt.Println(signInHelp(authHost))
	pasteHelp := noBrowser
	if noBrowser {
		fmt.Printf("\nOpen this private link in your browser to sign in:\n  %s\n\n", sessionResp.AuthURL)
	} else {
		fmt.Printf("\nOpening browser to authenticate...\n")
		fmt.Printf("If the browser doesn't open, use this private link:\n  %s\n\n", sessionResp.AuthURL)
		if err := openBrowser(sessionResp.AuthURL); err != nil {
			logger.L(ctx).Debug("could not open browser automatically", logger.Err(err))
			fmt.Printf("Could not open a browser on this computer (%s). Open the address above in a browser.\n", err)
			pasteHelp = true
		}
	}

	var pasted <-chan string
	if feed != nil {
		pasted = feed.lines
	}
	if pasted == nil && noBrowser {
		fmt.Println("Without an interactive terminal, open the link on this computer so the browser can reach the CLI.")
	}
	if pasted != nil && pasteHelp {
		fmt.Println("If the last page fails to load, paste its full 127.0.0.1 URL here and press Enter.")
		fmt.Println("Keep that URL private. It completes your sign-in.")
	}

	fmt.Println("Return here after sign-in to choose an organization if prompted. Ctrl+C cancels sign-in.")

	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	timeout := time.After(10 * time.Minute)

	var callback cliCallback
waitLoop:
	for {
		select {
		case callback = <-sessionCh:
			break waitLoop
		case line, ok := <-pasted:
			if !ok {
				pasted = nil
				continue
			}
			cb, err := parsePastedCallback(line, sessionResp.SessionID, port)
			if err == nil {
				callback = cb
				break waitLoop
			}
			fmt.Printf("%s. Paste the full 127.0.0.1 address from the browser's address bar.\n", err)
		case err := <-errCh:
			return nil, fmt.Errorf("local server error: %w", err)
		case <-ctx.Done():
			return nil, fmt.Errorf("authentication cancelled")
		case <-timeout:
			return nil, fmt.Errorf("authentication timed out — the session has expired")
		case <-ticker.C:
			fmt.Println("Still waiting for authentication...")
		}
	}

	tokenResp, err := fetchCLIToken(ctx, authHost, callback.SessionID, callback.RedemptionSecret)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch tokens: %w", err)
	}
	if tokenResp.Error != "" {
		return nil, fmt.Errorf("authentication failed: %s", tokenResp.Error)
	}
	if tokenResp.AccessToken == "" || tokenResp.ExpiresIn <= 0 {
		return nil, errors.New("authentication failed: the server returned no usable token")
	}
	return tokenResp, nil
}

func signInHelp(host string) string {
	if router, ok := RouterFor(host); ok {
		return fmt.Sprintf("Choose the same sign-in method you use at %s. Then return to this terminal.", router.AppURL)
	}
	return fmt.Sprintf("Sign in with your organization's identity provider for %s.", instance.BaseURL(host))
}

// verifyAuthURL is checkAuthURL, a var so tests can open a local callback.
var verifyAuthURL = checkAuthURL

// checkAuthURL confines sign-in to the HTTPS origin that created the session.
// The server builds the URL from the host
// the request reached; the URL is handed to the OS to open, and on Windows
// the opener runs more than web URLs.
func checkAuthURL(raw, authHost string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("the server returned an invalid sign-in URL: %w", err)
	}
	if !instance.IsAPIOrigin(authHost, u) {
		return fmt.Errorf("the server returned a sign-in URL that is not on %s: %q", apiHost(authHost), raw)
	}
	return nil
}

// saveTenantLogin stores a login a tenant ran itself. The query parameters it
// returned are the server's default org, kept only for older CLI versions
// reading this file; this version never takes them as the user's choice.
func saveTenantLogin(host string, tokenResp *cliTokenResponse, opts LoginOptions) error {
	err := saveLogin(opts.configHost(host), func(creds Credentials, hosts Hosts) {
		key := CredentialKey(host)
		creds[key] = HostCredentials{
			AccessToken:     tokenResp.AccessToken,
			RefreshToken:    tokenResp.RefreshToken,
			ExpiresAt:       time.Now().Add(time.Duration(tokenResp.ExpiresIn) * time.Second).Unix(),
			QueryParameters: tokenResp.QueryParameters,
		}
		hc := hosts[key]
		hc.AuthHost = apiHost(host)
		hosts[key] = hc
	})
	if err != nil {
		return fmt.Errorf("failed to save login: %w", err)
	}

	fmt.Println("\nAuthenticated successfully!")
	return nil
}

// saveRouterLogin stores a router login and the org it starts with. Every
// tenant the router lists for the user is bound to the router, and a login a
// listed tenant ran itself before is removed: the router's covers it now.
// tenant, when set, limits the starting org to that tenant's. Nothing is
// saved when no org can be selected.
func saveRouterLogin(ctx context.Context, router Router, tenant string, tokenResp *cliTokenResponse, picker InstallationPicker, opts LoginOptions) error {
	orgs, err := fetchOrgs(ctx, router.AuthHost, tokenResp.AccessToken)
	if err != nil {
		return err
	}
	routed := routedOrgs(orgs)

	choices := routed
	if tenant != "" {
		choices = orgsOn(routed, tenant)
	}
	if picker.Name == "" && picker.Remembered == nil {
		picker.Remembered = rememberedPick(router, tenant)
	}
	org, err := picker.Pick(choices)
	if err != nil {
		if tenant != "" {
			return fmt.Errorf("signed in through %s, but none of your organizations on %s can be used: %w", router.Key, tenant, err)
		}
		return err
	}

	hostCreds := withSelection(HostCredentials{
		AccessToken:  tokenResp.AccessToken,
		RefreshToken: tokenResp.RefreshToken,
		ExpiresAt:    time.Now().Add(time.Duration(tokenResp.ExpiresIn) * time.Second).Unix(),
	}, org)

	tenants := map[string]bool{}
	for _, o := range routed {
		tenants[o.DataHost()] = true
	}

	err = saveLogin(opts.configHost(router.Key), func(creds Credentials, hosts Hosts) {
		for t := range tenants {
			if t != router.Key {
				delete(creds, t)
			}
			hc := hosts[t]
			hc.AuthHost = router.AuthHost
			hosts[t] = hc
		}
		if opts.PreserveOrg {
			prior := creds[router.Key]
			if hc := hosts[prior.DataHost]; prior.DataHost != "" && hc.Org == nil {
				if pick := prior.legacyPick(); pick != nil {
					hc.Org = pick
					hosts[prior.DataHost] = hc
				}
			}
			if tenant == "" && tenants[prior.DataHost] {
				hostCreds.DataHost = prior.DataHost
				hostCreds.Installation = prior.Installation
			}
			hostCreds.QueryParameters = nil
		} else {
			hc := hosts[org.DataHost()]
			hc.Org = pickOf(org)
			hosts[org.DataHost()] = hc
		}
		creds[router.Key] = hostCreds
	})
	if err != nil {
		return fmt.Errorf("failed to save login: %w", err)
	}

	fmt.Printf("Using %s on %s\n", org, org.DataHost())
	fmt.Println("\nAuthenticated successfully!")
	return nil
}

// rememberedPick is the org last chosen on tenant, or on the router's
// selected data host when no tenant is named.
func rememberedPick(router Router, tenant string) *OrgPick {
	if tenant == "" {
		creds, err := LoadCredentials()
		if err != nil {
			return nil
		}
		tenant = creds[router.Key].DataHost
		if tenant == "" {
			return nil
		}
	}
	hosts, err := LoadHosts()
	if err != nil {
		return nil
	}
	return hosts[CredentialKey(tenant)].Org
}

func pickOf(org Org) *OrgPick {
	return &OrgPick{Name: org.Name, Key: org.Key, ID: org.ID}
}

// withSelection records org as the router login's selected installation, in
// the fields CLI v0.26.0 reads too.
func withSelection(hostCreds HostCredentials, org Org) HostCredentials {
	hostCreds.DataHost = org.DataHost()
	hostCreds.Installation = org.Name
	hostCreds.QueryParameters = org.Query()
	return hostCreds
}

// RememberOrg makes org the default for its data host without moving the
// default host: a router login's selection follows only when it is already
// on that data host.
func RememberOrg(org Org) error {
	return saveOrg(org, false)
}

// SelectOrg makes org the default for its data host and, for a router login,
// moves the router's selected data host to it and makes the router the
// default host. The login picker, 'nullify org use' and 'nullify auth switch
// --installation' save through here; the prompt uses RememberOrg, which does
// not move the default host.
func SelectOrg(org Org) error {
	dataHost := org.DataHost()
	if dataHost == "" {
		return fmt.Errorf("%s is not served by a Nullify host yet", org.Name)
	}
	return saveOrg(org, true)
}

func saveOrg(org Org, switchHost bool) error {
	return withStoreLock(func() error {
		hosts, err := LoadHosts()
		if err != nil {
			return err
		}
		dataHost := org.DataHost()
		key := CredentialKey(dataHost)
		hc := hosts[key]
		hc.Org = pickOf(org)
		hosts[key] = hc

		authHost := hc.AuthHost
		if authHost == "" {
			authHost = dataHost
		}
		router, onRouter := RouterFor(authHost)
		if !onRouter {
			return saveHosts(hosts)
		}

		creds, err := credentialsForUpdate()
		if err != nil {
			return err
		}
		if !switchHost && creds[router.Key].DataHost != dataHost {
			return saveHosts(hosts)
		}
		creds[router.Key] = withSelection(creds[router.Key], org)
		files := []authFile{{hostsPath, hosts}, {credentialsPath, creds}}
		if switchHost {
			cfg, err := configForUpdate()
			if err != nil {
				return err
			}
			cfg.Host = router.Key
			files = append(files, authFile{configPath, cfg})
		}
		return saveAuthFiles(files...)
	})
}

// SwitchInstallation selects the named org among the router login's and makes the router the default host.
func SwitchInstallation(ctx context.Context, router Router, name string) (Org, error) {
	token, err := GetValidToken(ctx, router.Key)
	if err != nil {
		return Org{}, err
	}

	orgs, err := fetchOrgs(ctx, router.AuthHost, token)
	if err != nil {
		return Org{}, err
	}
	org, err := InstallationPicker{Name: name}.Pick(routedOrgs(orgs))
	if err != nil {
		return Org{}, err
	}
	if err := BindTenant(org.DataHost(), router); err != nil {
		return Org{}, err
	}
	return org, SelectOrg(org)
}

// BindTenant records that tenant signs in through router, unless it already does.
func BindTenant(tenant string, router Router) error {
	if authHost, err := AuthHostFor(tenant); err == nil && authHost == router.AuthHost {
		return nil
	}
	return UpdateHostConfig(tenant, func(hc HostConfig) HostConfig {
		hc.AuthHost = router.AuthHost
		return hc
	})
}

// DataHost returns the host that serves data for the credentials stored under authHost.
func DataHost(authHost string) (string, error) {
	router, onRouter := RouterFor(authHost)
	if !onRouter {
		return authHost, nil
	}

	creds, err := LoadCredentials()
	if err != nil {
		if os.IsNotExist(err) {
			return "", ErrNoDataHost
		}
		return "", fmt.Errorf("load credentials: %w", err)
	}
	dataHost := creds[router.Key].DataHost
	if dataHost == "" {
		return "", ErrNoDataHost
	}
	return dataHost, nil
}

// CheckSession returns an error unless host has a valid token and, for the router, a selected installation.
func CheckSession(ctx context.Context, host string) error {
	if _, err := GetValidToken(ctx, host); err != nil {
		return err
	}
	_, err := DataHost(host)
	return err
}

// RevokeLogin asks the auth host to revoke the refresh tokens stored for
// host, so a copied credentials file stops working at logout instead of
// living out the refresh token's lifetime. It changes nothing locally: call
// Logout after it whatever it returns.
func RevokeLogin(ctx context.Context, host string) error {
	host = normalizeHost(host)
	authHost, err := AuthHostFor(host)
	if err != nil {
		return err
	}
	creds, err := LoadCredentials()
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var errs []error
	token := creds[CredentialKey(authHost)].RefreshToken
	if token != "" {
		errs = append(errs, revokeRefreshToken(ctx, authHost, token))
	}
	// A login from before the auth host was recorded sits under host itself.
	if legacy := creds[CredentialKey(host)].RefreshToken; legacy != "" && legacy != token {
		errs = append(errs, revokeRefreshToken(ctx, host, legacy))
	}
	return errors.Join(errs...)
}

// revokeRefreshToken calls GET /auth/logout with the refresh token as its
// cookie, which revokes it at Cognito.
func revokeRefreshToken(ctx context.Context, authHost, token string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, authBaseURL(authHost)+"/auth/logout", nil)
	if err != nil {
		return err
	}
	req.AddCookie(&http.Cookie{Name: "refresh_token", Value: token})

	resp, err := authClient().Do(req)
	if err != nil {
		return fmt.Errorf("revoke the login at %s: %w", apiHost(authHost), err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("revoke the login at %s: status %d", apiHost(authHost), resp.StatusCode)
	}
	return nil
}

// Logout removes the credentials that serve host. On a router tenant those
// are the router login, shared with every other tenant signed in through it.
func Logout(host string) error {
	host = normalizeHost(host)
	authHost, err := AuthHostFor(host)
	if err != nil {
		return err
	}
	if err := DeleteHostCredentials(authHost); err != nil {
		return err
	}
	// A login from before the auth host was recorded sits under host itself.
	return DeleteHostCredentials(host)
}

// storedCredentials returns the credentials that serve the API host and the
// auth host that issued them, which is where they must be refreshed.
func storedCredentials(host string) (HostCredentials, string, error) {
	hostCreds, authHost, ok, err := LookupCredentials(normalizeHost(host))
	if errors.Is(err, os.ErrNotExist) {
		return HostCredentials{}, "", fmt.Errorf("not authenticated - run 'nullify auth login'")
	}
	if err != nil {
		return HostCredentials{}, "", fmt.Errorf("read stored credentials: %w", err)
	}
	if !ok {
		return HostCredentials{}, "", fmt.Errorf("not authenticated for %s - run 'nullify auth login --host %s'", host, host)
	}
	return hostCreds, authHost, nil
}

func GetValidToken(ctx context.Context, host string) (string, error) {
	hostCreds, _, err := storedCredentials(host)
	if err != nil {
		return "", err
	}
	if !expired(hostCreds) {
		return hostCreds.AccessToken, nil
	}
	return refreshOnce(ctx, host, false)
}

// expiryLeeway is how long before its recorded expiry a refreshable token
// counts as expired. It is longer than the MCP server's token cache, so a
// token the cache serves for its whole lifetime is never past its expiry.
const expiryLeeway = 6 * time.Minute

// expired reports whether hostCreds' token should be replaced. Only a token
// that can be refreshed is replaced early: one with no refresh token is used
// until it really expires, since nothing can replace it.
func expired(hostCreds HostCredentials) bool {
	if hostCreds.ExpiresAt <= 0 {
		return false
	}
	now := time.Now()
	if hostCreds.RefreshToken != "" {
		now = now.Add(expiryLeeway)
	}
	return now.Unix() >= hostCreds.ExpiresAt
}

// ErrLoginExpired reports that the stored login has expired and cannot be
// refreshed: the user must sign in again.
var ErrLoginExpired = errors.New("token expired")

// errRefreshRefused reports that the auth host refused the refresh token.
var errRefreshRefused = errors.New("refresh failed")

// ErrNotRefreshable reports that the stored credentials for a host carry no
// refresh token, so no amount of retrying will produce a new access token.
var ErrNotRefreshable = errors.New("no refresh token stored")

// ForceRefreshToken exchanges the stored refresh token for a new access token
// regardless of the recorded expiry. GetValidToken only refreshes once
// ExpiresAt has elapsed, which leaves callers no way to recover from a token
// the server rejects while the CLI still believes it is valid -- revocation, a
// killed session, or a local clock running behind the server's.
func ForceRefreshToken(ctx context.Context, host string) (string, error) {
	return refreshOnce(ctx, host, true)
}

// refreshReuse is how long a refresh answers every caller that was waiting on
// it, so concurrent calls rejected with the same token refresh once.
var refreshReuse = 30 * time.Second

type refreshState struct {
	mu sync.Mutex
	at time.Time
}

var refreshes sync.Map

// refreshOnce refreshes host's token at its auth host, one refresh at a time
// per auth host in this process.
func refreshOnce(ctx context.Context, host string, force bool) (string, error) {
	_, authHost, err := storedCredentials(host)
	if err != nil {
		return "", err
	}
	dir, err := configDir()
	if err != nil {
		return "", err
	}
	v, _ := refreshes.LoadOrStore(dir+"|"+CredentialKey(authHost), &refreshState{})
	state := v.(*refreshState)
	state.mu.Lock()
	defer state.mu.Unlock()

	hostCreds, authHost, err := storedCredentials(host)
	if err != nil {
		return "", err
	}
	if !expired(hostCreds) && (!force || time.Since(state.at) < refreshReuse) {
		return hostCreds.AccessToken, nil
	}
	if hostCreds.RefreshToken == "" {
		if force {
			return "", ErrNotRefreshable
		}
		return "", fmt.Errorf("%w - run 'nullify auth login'", ErrLoginExpired)
	}

	logger.L(ctx).Debug("refreshing access token", logger.String("authHost", authHost))
	token, err := refreshToken(ctx, authHost, hostCreds)
	if err != nil {
		switch {
		case force:
			return "", err
		case errors.Is(err, errRefreshRefused):
			return "", fmt.Errorf("%w and refresh failed - run 'nullify auth login': %w", ErrLoginExpired, err)
		}
		return "", fmt.Errorf("token expired and refresh failed - run 'nullify auth login': %w", err)
	}
	state.at = time.Now()
	return token, nil
}

// routerAuthHost reports whether host is a router API host a tenant may hand
// its CLI login to. The CLI sends the user's login and refresh token wherever
// the tenant says, so any other answer is refused rather than followed.
func routerAuthHost(host string) bool {
	for _, r := range routers {
		if host == r.AuthHost {
			return true
		}
	}
	return false
}

// DiscoverAuthHost asks host where its CLI login runs (GET /auth/cli/config).
// A stack that predates the endpoint answers 404 and logs in on its own host.
// A self-hosted install always logs in on its own host: it names the
// authority of its API, and the login runs under the API path of host.
// Any other failure, or an answer that is neither this tenant nor a known
// router, is an error: credentials never go to a host the CLI did not expect,
// and a failed discovery is never retried on another host.
func DiscoverAuthHost(ctx context.Context, host string) (string, error) {
	own := apiHost(host)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, authBaseURL(host)+"/auth/cli/config", nil)
	if err != nil {
		return "", err
	}

	resp, err := authClient().Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return own, nil
	default:
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return "", fmt.Errorf("auth config request returned status %d: %s", resp.StatusCode, string(body))
	}

	var config struct {
		AuthHost string `json:"auth_host"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<10)).Decode(&config); err != nil {
		if instance.IsSelfHosted(host) {
			return "", fmt.Errorf("%s did not answer as a Nullify API. For the default Kubernetes ingress, include /api (https://nullify.example.com/api). For a dedicated API host, use its root (https://api.nullify.example.com): %w", instance.BaseURL(host), err)
		}
		return "", fmt.Errorf("decode auth config: %w", err)
	}

	authHost := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(config.AuthHost)), ":443")
	switch {
	case authHost == instance.Authority(host):
		return own, nil
	case routerAuthHost(authHost) && !instance.IsSelfHosted(host):
		return authHost, nil
	default:
		return "", fmt.Errorf("%s names %q as its login host, which is neither this tenant nor a Nullify router", own, config.AuthHost)
	}
}

func createCLISession(ctx context.Context, host string, port int) (*cliSessionResponse, error) {
	url := authBaseURL(host) + "/auth/cli/session"

	bodyData, err := json.Marshal(map[string]int{"port": port})
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, strings.NewReader(string(bodyData)))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := authClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return nil, fmt.Errorf("session request returned status %d: %s", resp.StatusCode, string(body))
	}

	var sessionResp cliSessionResponse
	err = json.NewDecoder(resp.Body).Decode(&sessionResp)
	if err != nil {
		return nil, err
	}

	return &sessionResp, nil
}

func fetchCLIToken(ctx context.Context, host string, sessionID string, redemptionSecret string) (*cliTokenResponse, error) {
	url := authBaseURL(host) + "/auth/cli/token"

	bodyData, err := json.Marshal(cliCallback{SessionID: sessionID, RedemptionSecret: redemptionSecret})
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, strings.NewReader(string(bodyData)))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := authClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return nil, fmt.Errorf("token request returned status %d: %s", resp.StatusCode, string(body))
	}

	var tokenResp cliTokenResponse
	err = json.NewDecoder(resp.Body).Decode(&tokenResp)
	if err != nil {
		return nil, err
	}

	return &tokenResp, nil
}

// errLoginReplaced reports that the login a refresh started from was removed
// or replaced while it ran, so its result must not be saved over the new one.
var errLoginReplaced = errors.New("the stored login changed during the refresh - run the command again")

// refreshToken exchanges stored's refresh token at authHost and saves the new
// access token over it. The org scope the server returns is not saved: it is
// the server's default (the lowest org id), not a choice the user made. The
// result is saved only if the stored login is still the one it started from.
func refreshToken(ctx context.Context, authHost string, stored HostCredentials) (string, error) {
	refreshURL := authBaseURL(authHost) + "/auth/refresh_token"

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, refreshURL, nil)
	if err != nil {
		return "", err
	}
	req.AddCookie(&http.Cookie{Name: "refresh_token", Value: stored.RefreshToken})

	resp, err := authClient().Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	// The auth host refuses a refresh token with 400, 401 or 403. Any other
	// failure, such as 429 or a 5xx, can pass on a new try.
	switch {
	case resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return "", fmt.Errorf("%w with status %d", errRefreshRefused, resp.StatusCode)
	case resp.StatusCode != http.StatusOK:
		return "", fmt.Errorf("refresh failed with status %d", resp.StatusCode)
	}

	var result struct {
		AccessToken string `json:"accessToken"`
		ExpiresIn   int    `json:"expiresIn"`
	}

	err = json.NewDecoder(resp.Body).Decode(&result)
	if err != nil {
		return "", err
	}

	// The refresh endpoint returns its token in Set-Cookie, not the JSON body.
	if result.AccessToken == "" {
		for _, c := range resp.Cookies() {
			if c.Name != "access_token" || c.Value == "" {
				continue
			}
			result.AccessToken = c.Value
			if result.ExpiresIn == 0 {
				result.ExpiresIn = cookieLifetime(c)
			}
			break
		}
	}

	if result.AccessToken == "" {
		return "", fmt.Errorf("refresh returned empty access token")
	}

	expiresAt := time.Now().Add(time.Duration(result.ExpiresIn) * time.Second).Unix()
	replaced := false
	err = updateCredentials(func(creds Credentials) Credentials {
		current, ok := creds[CredentialKey(authHost)]
		if !ok || current.RefreshToken != stored.RefreshToken {
			replaced = true
			return creds
		}
		next := maps.Clone(creds)
		current.AccessToken = result.AccessToken
		current.ExpiresAt = expiresAt
		next[CredentialKey(authHost)] = current
		return next
	})
	if err != nil {
		logger.L(ctx).Warn("failed to save refreshed credentials", logger.Err(err))
	}
	if replaced {
		return "", errLoginReplaced
	}

	return result.AccessToken, nil
}

// cookieLifetime returns a cookie's remaining lifetime in seconds, preferring
// Max-Age and falling back to Expires. Returns 0 when the cookie carries
// neither, which refreshToken stores as an already-elapsed ExpiresAt: an
// unknown lifetime forces a refresh on next use rather than being trusted.
// Storing 0 instead would read as "never expires" in GetValidToken, which
// only checks an expiry it was actually given.
func cookieLifetime(c *http.Cookie) int {
	if c.MaxAge > 0 {
		return c.MaxAge
	}
	if !c.Expires.IsZero() {
		if secs := int(time.Until(c.Expires).Seconds()); secs > 0 {
			return secs
		}
	}
	return 0
}

// apiHost returns the API of host without the scheme; see instance.APIHost.
func apiHost(host string) string {
	return instance.APIHost(host)
}

// openBrowser is OpenBrowser, a var so tests can stand in for the user.
var openBrowser = OpenBrowser

// browserWait is how long OpenBrowser waits for the opener to fail before it takes the browser as opened.
const browserWait = 2 * time.Second

// OpenBrowser opens the given URL in the user's default browser. It returns an error when the opener cannot start,
// or stops with an error within a short time, for example when no browser is installed.
func OpenBrowser(url string) error {
	var cmd *exec.Cmd

	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", url)
	case "linux":
		cmd = exec.Command("xdg-open", url)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	default:
		return fmt.Errorf("unsupported platform")
	}

	return runOpener(cmd, browserWait)
}

// runOpener starts cmd and waits up to wait for it to end. An opener that is still running after wait counts as a
// success; it is left to end on its own.
func runOpener(cmd *exec.Cmd, wait time.Duration) error {
	if err := cmd.Start(); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()

	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case err := <-done:
		if err != nil {
			return fmt.Errorf("%s: %w", filepath.Base(cmd.Path), err)
		}
		return nil
	case <-timer.C:
		return nil
	}
}

// RemoteSession reports whether the CLI seems to run where no browser can open: over SSH, or on Linux with no
// display.
func RemoteSession(getenv func(string) string, goos string) bool {
	if getenv("SSH_CONNECTION") != "" || getenv("SSH_TTY") != "" {
		return true
	}
	return goos == "linux" && getenv("DISPLAY") == "" && getenv("WAYLAND_DISPLAY") == ""
}
