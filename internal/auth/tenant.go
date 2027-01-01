package auth

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"

	"github.com/nullify-platform/cli/internal/instance"
)

// tenantSeparator parts the host and the tenant in the key of an install login. It is never part of a host.
const tenantSeparator = "#"

// processTenants has the install tenant that this process uses in place of the remembered one, by config folder and
// host.
var processTenants sync.Map

// UseTenant makes this process use the login of tenant on host, whatever another process remembers later.
func UseTenant(host, tenant string) error {
	dir, err := configDir()
	if err != nil {
		return err
	}
	processTenants.Store(dir+"|"+CredentialKey(host), tenant)
	return nil
}

// SelectedTenant returns the tenant of the login that serves host, or "" when host is not an install or has no login
// with a tenant.
func SelectedTenant(host string) (string, error) {
	hosts, err := LoadHosts()
	if err != nil {
		return "", err
	}
	return selectedTenant(host, hosts), nil
}

func selectedTenant(host string, hosts Hosts) string {
	if !instance.IsSelfHosted(host) {
		return ""
	}
	key := CredentialKey(host)
	if dir, err := configDir(); err == nil {
		if tenant, ok := processTenants.Load(dir + "|" + key); ok {
			return tenant.(string)
		}
	}
	return hosts[key].Tenant
}

// loginKey is the key in credentials.json of the login that serves authHost.
func loginKey(authHost string, hosts Hosts) string {
	return tenantLoginKey(authHost, selectedTenant(authHost, hosts))
}

func tenantLoginKey(host, tenant string) string {
	if tenant == "" {
		return CredentialKey(host)
	}
	return CredentialKey(host) + tenantSeparator + tenant
}

// loginHost is the host of a key in credentials.json.
func loginHost(key string) string {
	host, _, _ := strings.Cut(key, tenantSeparator)
	return host
}

// StoredOrgs returns the organizations of the install host that have a stored login, sorted by name.
func StoredOrgs(host string) ([]Org, error) {
	creds, err := LoadCredentials()
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	var orgs []Org
	for _, key := range slices.Sorted(maps.Keys(creds)) {
		tenant, ok := strings.CutPrefix(key, CredentialKey(host)+tenantSeparator)
		if !ok {
			continue
		}
		param := orgKey("", creds[key].QueryParameters)
		orgs = append(orgs, Org{
			Name: creds[key].Installation, Provider: providerOf(param), Key: param, ID: creds[key].QueryParameters[param],
			Tenant: tenant, Host: strings.ToLower(apiHost(host)), SignedIn: true,
		})
	}
	slices.SortStableFunc(orgs, func(a, b Org) int { return cmp.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)) })
	return orgs, nil
}

func providerOf(param string) string {
	for provider, key := range providerKeys {
		if key == param {
			return provider
		}
	}
	return ""
}

// StoredOrg returns the one organization of the install host that ref names and that has a stored login.
func StoredOrg(host, ref string) (Org, bool, error) {
	orgs, err := StoredOrgs(host)
	if err != nil {
		return Org{}, false, err
	}
	orgs = slices.DeleteFunc(orgs, func(o Org) bool { return !o.Matches(ref) })
	if len(orgs) != 1 {
		return Org{}, false, nil
	}
	return orgs[0], true, nil
}

// ErrOrgNotSignedIn reports an organization of an install that needs its own sign-in first.
type ErrOrgNotSignedIn struct {
	Host string
	Org  Org
}

func (e *ErrOrgNotSignedIn) Error() string {
	return fmt.Sprintf("sign in to %s first: nullify auth login --host %s --org %q", e.Org.Name, instance.BaseURL(e.Host), e.Org.Name)
}

// ListInstallOrgs returns the organizations of the install host that the person of token can sign in to. Each of
// them has its own login.
func ListInstallOrgs(ctx context.Context, host, token string) (OrgList, error) {
	orgs, _, err := fetchInstallOrgs(ctx, host, token)
	if err != nil {
		return OrgList{}, err
	}
	stored, err := StoredOrgs(host)
	if err != nil {
		return OrgList{}, err
	}
	for i := range orgs {
		orgs[i].SignedIn = slices.ContainsFunc(stored, func(o Org) bool { return o.Tenant == orgs[i].Tenant })
	}
	return sortOrgs(host, host, orgs), nil
}

// fetchInstallOrgs also returns the organization that token belongs to.
func fetchInstallOrgs(ctx context.Context, host, token string) (orgs []Org, current Org, err error) {
	return fetchInstallOrgsWithFallback(ctx, host, token, nil)
}

func fetchInstallOrgsWithFallback(ctx context.Context, host, token string, fallbackQuery map[string]string) (orgs []Org, current Org, err error) {
	var out struct {
		Tenants []struct {
			ID              string            `json:"id"`
			DisplayName     string            `json:"displayName"`
			Current         bool              `json:"current"`
			QueryParameters map[string]string `json:"queryParameters"`
		} `json:"tenants"`
	}
	if err := getOrgs(ctx, host, "/auth/tenants", token, &out); err != nil {
		return nil, Org{}, err
	}

	for _, tenant := range out.Tenants {
		params := tenant.QueryParameters
		if len(params) == 0 && tenant.Current {
			params = fallbackQuery
		}
		key := orgKey("", params)
		if key == "" || tenant.ID == "" {
			continue
		}
		org := Org{
			Name: tenant.DisplayName, Provider: providerOf(key), Key: key, ID: params[key],
			Tenant: tenant.ID, Host: strings.ToLower(apiHost(host)),
		}
		orgs = append(orgs, org)
		if tenant.Current {
			current = org
		}
	}
	return orgs, current, nil
}

// loginInstall signs in to one organization of the install host and stores that login next to the logins of the
// other organizations. name is the organization to sign in to; the person chooses one in the browser without it.
func loginInstall(ctx context.Context, host, name string, feed *LoginInput, opts LoginOptions) error {
	signIn := func(tenant string, final func(Org) bool) ([]Org, Org, error) {
		tokenResp, err := browserLogin(ctx, apiHost(host), tenant, opts.NoBrowser, feed)
		if err != nil {
			return nil, Org{}, err
		}
		orgs, org, err := fetchInstallOrgsWithFallback(ctx, host, tokenResp.AccessToken, tokenResp.QueryParameters)
		if err != nil {
			return nil, Org{}, fmt.Errorf("signed in, but could not list the organizations on %s: %w", host, err)
		}
		if org.Tenant == "" {
			return nil, Org{}, fmt.Errorf("signed in, but %s did not say to which organization", host)
		}
		return orgs, org, saveInstallLogin(host, tokenResp, org, final(org), opts)
	}
	wanted := func(org Org) bool { return name == "" || org.Matches(name) }

	orgs, org, err := signIn(knownTenant(ctx, host, name), wanted)
	if err != nil {
		return err
	}
	if !wanted(org) {
		target, err := findInstallation(orgs, name)
		if err != nil {
			return fmt.Errorf("signed in to %s: %w", org.Name, err)
		}
		fmt.Printf("You signed in to %s. Sign in once more for %s.\n", org.Name, target.Name)
		if _, org, err = signIn(target.Tenant, wanted); err != nil {
			return err
		}
		if !wanted(org) {
			return fmt.Errorf("signed in to %s, not to %s", org.Name, target.Name)
		}
	}
	fmt.Printf("Using %s on %s\n", org, org.DataHost())
	return nil
}

// knownTenant returns the tenant that name names, when a stored login of host can tell it, so that one sign-in is
// enough. It returns "" when it cannot tell.
func knownTenant(ctx context.Context, host, name string) string {
	if name == "" {
		return ""
	}
	if org, ok, err := StoredOrg(host, name); err == nil && ok {
		return org.Tenant
	}
	token, err := GetValidToken(ctx, host)
	if err != nil {
		return ""
	}
	orgs, _, err := fetchInstallOrgs(ctx, host, token)
	if err != nil {
		return ""
	}
	org, err := findInstallation(orgs, name)
	if err != nil {
		return ""
	}
	return org.Tenant
}

// saveInstallLogin stores the login of org. With selected set, commands use org from now on, unless policy selects
// the organization.
func saveInstallLogin(host string, tokenResp *cliTokenResponse, org Org, selected bool, opts LoginOptions) error {
	login := newHostCredentials(tokenResp)
	login.Installation, login.QueryParameters = org.Name, org.Query()

	err := saveLogin(opts.configHost(host), func(creds Credentials, hosts Hosts) {
		creds[tenantLoginKey(host, org.Tenant)] = login
		hc := hosts[CredentialKey(host)]
		hc.AuthHost = apiHost(host)
		choose := selected && !opts.PreserveOrg
		if choose || hc.Tenant == "" {
			hc.Tenant = org.Tenant
		}
		if choose {
			hc.Org = pickOf(org)
		}
		hosts[CredentialKey(host)] = hc
	})
	if err != nil {
		return fmt.Errorf("failed to save login: %w", err)
	}

	fmt.Println("\nAuthenticated successfully!")
	if !selected {
		return nil
	}
	return UseTenant(host, org.Tenant)
}

// withTenant adds the tenant to sign in to to the sign-in address of an install.
func withTenant(authURL, tenant string) (string, error) {
	if tenant == "" {
		return authURL, nil
	}
	u, err := url.Parse(authURL)
	if err != nil {
		return "", err
	}
	query := u.Query()
	query.Set("tenant", tenant)
	u.RawQuery = query.Encode()
	return u.String(), nil
}
