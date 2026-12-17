package operator

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
)

const oidcIssuerCheck = "oidc issuer"

// oidcDocument is what setup reads of an OIDC discovery document.
type oidcDocument struct {
	Issuer                string   `json:"issuer"`
	AuthorizationEndpoint string   `json:"authorization_endpoint"`
	TokenEndpoint         string   `json:"token_endpoint"`
	ScopesSupported       []string `json:"scopes_supported"`
}

// checkAdministrator refuses a Microsoft Entra ID install whose only
// administrator is admin.email: Entra sends no email_verified claim, and the
// release makes an administrator only from a verified email, a group or the
// object id of a person in admin.subject.
func (c *setupCheck) checkAdministrator(r *report) {
	if c.values == nil || c.values.Identity.Mode != "oidc" || !entraIssuer(c.values.Identity.IssuerURL) {
		return
	}
	for _, mapping := range c.values.Identity.RoleMapping {
		if mapping.Role == "admin" {
			r.pass("administrator", "a group of Microsoft Entra ID has the admin role")
			return
		}
	}
	if c.values.Admin.Subject != "" {
		if c.values.Identity.Claims.Subject != "oid" {
			r.add(checkResult{check: "administrator", status: statusFail,
				detail: "admin.subject names no person of Microsoft Entra ID without identity.claims.subject: oid, because the default subject of Entra is another value",
				fix:    "set identity.claims.subject: oid in the values file that sets admin.subject, and give admin.subject the object id of the person"})
			return
		}
		r.pass("administrator", "admin.subject names a person of Microsoft Entra ID by object id")
		return
	}
	r.add(checkResult{check: "administrator", status: statusFail,
		detail: "Microsoft Entra ID does not say that an email is verified, so --admin-email alone makes no administrator and nobody could manage the install",
		fix: "in the Entra app registration, add the groups claim to the ID token (Token configuration, Add groups claim, Security groups), " +
			"then pass --admin-group <object id of a group that the administrators are in>. Or, for a release that has admin.subject, " +
			"set admin.subject: <object id of the person> and identity.claims.subject: oid in a values file and pass it with -f"})
}

// checkEntraScopes refuses the scope groups with Microsoft Entra ID. Entra
// shows this error only after a person signs in, so signInRequest does not
// find it.
func (c *setupCheck) checkEntraScopes(r *report) {
	if c.values == nil || c.values.Identity.Mode != "oidc" || !entraIssuer(c.values.Identity.IssuerURL) || !slices.Contains(c.values.Identity.Scopes, "groups") {
		return
	}
	r.add(checkResult{check: "oidc scopes", status: statusFail,
		detail: "identity.scopes has groups, which is not a scope of Microsoft Entra ID: every sign-in would fail",
		fix:    "set identity.scopes: [openid, email, profile] in a values file and pass it with -f. The groups come from the groups claim of the app registration"})
}

// checkSessionScopes adds the row of sessionScopes. An issuer that this
// machine cannot read adds no row.
func checkSessionScopes(ctx context.Context, values *chartValues, r *report) {
	if !values.oidcIssuer() || !needsOfflineAccess(values.Identity.IssuerURL) {
		return
	}
	document, err := (&setupCheck{a: &answers{oidcIssuer: values.Identity.IssuerURL}, values: values}).discoverIssuer(ctx)
	if err != nil {
		return
	}
	if result, found := sessionScopes(values, document); found {
		r.add(result)
	}
}

// needsOfflineAccess reports an issuer that gives a refresh token only for
// the scope offline_access: Microsoft Entra ID and Okta. Others, such as
// Keycloak, give one without it, and the scope then makes a session that a
// sign-out does not end.
func needsOfflineAccess(issuer string) bool {
	host := strings.ToLower(hostOf(issuer))
	return entraIssuer(issuer) || slices.ContainsFunc([]string{".okta.com", ".oktapreview.com", ".okta-emea.com"}, func(domain string) bool { return strings.HasSuffix(host, domain) })
}

// sessionScopes warns when identity.scopes leaves out offline_access and an
// issuer that needs it lists it. The release then gets no refresh token,
// cannot ask the issuer about a person again, and ends the session after
// uncheckedTTL.
func sessionScopes(values *chartValues, document oidcDocument) (checkResult, bool) {
	identity, ttl := values.Identity, values.Advanced.Identity.Session.UncheckedTTL
	if ttl == "" || len(identity.Scopes) == 0 || slices.Contains(identity.Scopes, offlineAccess) ||
		!needsOfflineAccess(identity.IssuerURL) || !slices.Contains(document.ScopesSupported, offlineAccess) {
		return checkResult{}, false
	}
	scopes := append(slices.Clone(identity.Scopes), offlineAccess)
	return checkResult{check: "oidc scopes", status: statusWarn,
		detail: "identity.scopes has no " + offlineAccess + ", so the issuer gives no refresh token and people sign in again after " + ttl + " (advanced.identity.session.uncheckedTTL)",
		fix: "let the client use refresh tokens at the issuer, then run nullify selfhosted config set 'identity.scopes=[" + strings.Join(scopes, ", ") + "]' --apply and test a sign-in. " +
			"If the issuer refuses the sign-in, set the earlier list again"}, true
}

// offlineAccess is the scope that asks an issuer for a refresh token.
const offlineAccess = "offline_access"

// checkIssuer reads the discovery document of the OIDC issuer, and sends it
// the sign-in request of the release with the client of the answers.
func (c *setupCheck) checkIssuer(ctx context.Context, r *report) {
	if c.a == nil || c.a.identityMode != "oidc" {
		return
	}
	if c.a.oidcIssuer == "" {
		r.skip(oidcIssuerCheck, notTestedFromValues)
		return
	}

	document, err := c.discoverIssuer(ctx)
	if err != nil {
		r.add(checkResult{check: oidcIssuerCheck, status: statusFail, detail: err.Error(),
			fix: privateCAFix(err, "check --oidc-issuer: it must serve /.well-known/openid-configuration")})
		return
	}
	if document.Issuer != c.a.oidcIssuer {
		r.add(checkResult{check: oidcIssuerCheck, status: statusFail, detail: fmt.Sprintf("the issuer calls itself %q, not %q: every sign-in would fail", document.Issuer, c.a.oidcIssuer),
			fix: "pass --oidc-issuer " + document.Issuer})
		return
	}
	if result, blocked := c.blockedPrivateAddress(ctx, oidcIssuerCheck, c.a.oidcIssuer); blocked {
		r.add(result)
	} else {
		r.pass(oidcIssuerCheck, c.a.oidcIssuer+" serves its discovery document")
	}

	if c.values == nil {
		return
	}
	client, err := c.privateClient()
	if err != nil {
		r.fail(oidcIssuerCheck, err.Error())
		return
	}
	for _, path := range []string{"/api/auth/oidc/callback", "/api/auth/cli/callback"} {
		r.add(c.signInRequest(ctx, client, document, strings.TrimSuffix(c.values.appURL(), "/")+path))
	}
	c.checkClientSecret(ctx, client, document, r)
}

// discoverIssuer reads the discovery document of the OIDC issuer.
func (c *setupCheck) discoverIssuer(ctx context.Context) (oidcDocument, error) {
	var document oidcDocument
	discovery := strings.TrimSuffix(c.a.oidcIssuer, "/") + "/.well-known/openid-configuration"
	client, err := c.privateClient()
	if err != nil {
		return document, err
	}
	status, err := getJSON(ctx, client, discovery, &document)
	if err == nil && status != http.StatusOK {
		err = fmt.Errorf("status %d", status)
	}
	if err != nil {
		return document, fmt.Errorf("%s: %w", discovery, err)
	}
	return document, nil
}

// signInRequest sends the authorization request of the release to the issuer
// without signing in. An issuer answers a wrong client id, redirect URI or
// scope at once, and otherwise shows its sign-in page.
func (c *setupCheck) signInRequest(ctx context.Context, client *http.Client, document oidcDocument, redirectURI string) checkResult {
	check := "oidc sign-in " + redirectURI[strings.Index(redirectURI, "/api/"):]
	target, err := url.Parse(document.AuthorizationEndpoint)
	if err != nil || target.Host == "" {
		return checkResult{check: check, status: statusWarn, detail: "the discovery document names no authorization endpoint, so the sign-in request is not tested"}
	}
	scopes := c.values.Identity.Scopes
	if len(scopes) == 0 {
		scopes = supportedScopes(document)
	}
	query := target.Query()
	for key, value := range map[string]string{
		"client_id": c.values.Identity.ClientID, "redirect_uri": redirectURI, "response_type": "code", "scope": strings.Join(scopes, " "),
		"state": rand.Text(), "nonce": rand.Text(), "code_challenge": rand.Text() + rand.Text()[:17], "code_challenge_method": "S256",
	} {
		query.Set(key, value)
	}
	target.RawQuery = query.Encode()

	request, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return checkResult{check: check, status: statusWarn, detail: err.Error()}
	}
	direct := *client
	direct.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	response, err := direct.Do(request)
	if err != nil {
		return checkResult{check: check, status: statusWarn, detail: "the sign-in request is not tested: " + err.Error()}
	}
	defer func() { _ = response.Body.Close() }()

	if location, err := response.Location(); err == nil && strings.HasPrefix(location.String(), redirectURI) {
		if code := location.Query().Get("error"); code != "" {
			return c.refusedSignIn(check, code, location.Query().Get("error_description"), document)
		}
	}
	if response.StatusCode == http.StatusBadRequest {
		return checkResult{check: check, status: statusFail,
			detail: fmt.Sprintf("the issuer refuses the sign-in request of client %q with HTTP 400", c.values.Identity.ClientID),
			fix:    "check --oidc-client-id, and register the redirect URI " + redirectURI + " at the issuer"}
	}
	if response.StatusCode > http.StatusBadRequest {
		return checkResult{check: check, status: statusWarn, detail: fmt.Sprintf("the issuer answers the sign-in request with HTTP %d", response.StatusCode),
			fix: "check that client " + c.values.Identity.ClientID + " has the redirect URI " + redirectURI}
	}
	return checkResult{check: check, status: statusPass, detail: fmt.Sprintf("the issuer does not refuse the sign-in request of client %q", c.values.Identity.ClientID)}
}

// refusedSignIn explains the error that an issuer sent back to the release.
func (c *setupCheck) refusedSignIn(check, code, description string, document oidcDocument) checkResult {
	result := checkResult{check: check, status: statusFail, detail: "the issuer refuses the sign-in request: " + code,
		fix: "correct the client " + c.values.Identity.ClientID + " at the issuer"}
	if description != "" {
		result.detail += " (" + description + ")"
	}
	if code == "invalid_scope" {
		result.fix = "set identity.scopes: [" + strings.Join(supportedScopes(document), ", ") + "] in a values file and pass it with -f, or define the refused scope at the issuer"
	}
	return result
}

// checkClientSecret asks the token endpoint of the issuer for a token with a
// code that does not exist. An issuer that accepts the client refuses the
// code (invalid_grant), and one that does not refuses the client.
func (c *setupCheck) checkClientSecret(ctx context.Context, client *http.Client, document oidcDocument, r *report) {
	const check = "oidc client secret"
	input := *c.a.secretInput("oidc-client-secret")
	if input == "" || document.TokenEndpoint == "" {
		r.skip(check, "setup has no client secret to test")
		return
	}
	secret, err := resolveSecret(input, false)
	if err != nil {
		r.fail(check, err.Error())
		return
	}

	clientID := c.values.Identity.ClientID
	form := url.Values{"grant_type": {"authorization_code"}, "code": {"nullify-setup-check"}, "redirect_uri": {strings.TrimSuffix(c.values.appURL(), "/") + "/api/auth/oidc/callback"}, "code_verifier": {rand.Text() + rand.Text()}}
	inBody := url.Values{"client_id": {clientID}, "client_secret": {secret}}
	for key, value := range form {
		inBody[key] = value
	}
	code := ""
	for _, attempt := range []struct {
		form  url.Values
		basic bool
	}{{form, true}, {inBody, false}} {
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, document.TokenEndpoint, strings.NewReader(attempt.form.Encode()))
		if err != nil {
			r.warn(check, "not tested: "+err.Error())
			return
		}
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if attempt.basic {
			request.SetBasicAuth(url.QueryEscape(clientID), url.QueryEscape(secret))
		}
		response, err := client.Do(request)
		if err != nil {
			r.warn(check, "not tested: "+withoutSecrets(err.Error(), []string{secret}))
			return
		}
		var answer struct {
			Error string `json:"error"`
		}
		_ = json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&answer)
		_ = response.Body.Close()

		code = answer.Error
		if code == "invalid_grant" {
			r.pass(check, "the issuer accepts the secret of client "+clientID)
			return
		}
	}
	if code == "invalid_client" || code == "unauthorized_client" {
		r.add(checkResult{check: check, status: statusFail, detail: fmt.Sprintf("the issuer refuses client %q with this secret: %s", clientID, code),
			fix: "give --oidc-client-secret the current secret of the client, and make the client confidential (client authentication on) at the issuer"})
		return
	}
	r.warn(check, fmt.Sprintf("not tested: the token endpoint answers %q to a test code", code))
}

// supportedScopes returns the scopes that the release asks the issuer for:
// the scopes of the standard, and groups only when the issuer advertises it.
func supportedScopes(document oidcDocument) []string {
	scopes := []string{"openid", "email", "profile"}
	if slices.Contains(document.ScopesSupported, "groups") {
		scopes = append(scopes, "groups")
	}
	return scopes
}

// privateClient returns an HTTP client that trusts the CAs that the release
// trusts: the public ones, --private-ca-file, --scm-ca-file and
// advanced.trust.caBundle. It does not use the CA bundle of this command,
// which the release never sees. With a ConfigMap of the customer, whose CAs
// are not read here, it trusts what this machine trusts.
func (c *setupCheck) privateClient() (*http.Client, error) {
	client := &http.Client{Timeout: probeTimeout}
	var bundle, configMap string
	if c.values != nil {
		bundle, configMap = c.values.Advanced.Trust.CABundle, c.values.Advanced.Trust.CAConfigMap
	}
	var files []string
	for _, file := range []string{c.a.privateCAFile, c.a.scmCAFile} {
		if file != "" {
			files = append(files, file)
		}
	}
	if configMap != "" && len(files) == 0 {
		return client, nil
	}

	pool, err := x509.SystemCertPool()
	if err != nil {
		pool = x509.NewCertPool()
	}
	pool.AppendCertsFromPEM([]byte(bundle))
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			return nil, fmt.Errorf("read the CA file: %w", err)
		}
		pool.AppendCertsFromPEM(raw)
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	client.Transport = transport
	return client, nil
}

// privateCAFix returns the fix for a server whose certificate comes from a
// CA that this machine does not trust, or other for another error.
func privateCAFix(err error, other string) string {
	var unknown x509.UnknownAuthorityError
	if errors.As(err, &unknown) {
		return "pass --private-ca-file with the PEM file of the CA that signed the certificate, so that the install trusts it too"
	}
	return other
}

// blockedPrivateAddress reports a server on a private address that the
// NetworkPolicies of the release block. With a proxy the Pods do not connect
// to the server, and a name that this machine cannot resolve is not judged.
func (c *setupCheck) blockedPrivateAddress(ctx context.Context, check, target string) (checkResult, bool) {
	if c.values == nil || !c.values.Advanced.NetworkPolicy.Enabled || c.values.Advanced.Proxy.HTTPSProxy != "" {
		return checkResult{}, false
	}
	names, err := c.net.LookupHost(ctx, hostOf(target))
	if err != nil {
		return checkResult{}, false
	}

	var addrs []netip.Addr
	for _, name := range names {
		if addr, err := netip.ParseAddr(name); err == nil {
			addrs = append(addrs, addr)
		}
	}
	blocked := uncoveredAddresses(addrs, c.values.Advanced.NetworkPolicy.AllowedEgressCIDRs)
	if len(blocked) == 0 {
		return checkResult{}, false
	}
	cidrs := make([]string, len(blocked))
	for i, addr := range blocked {
		cidrs[i] = netip.PrefixFrom(addr, addr.BitLen()).String()
	}
	return checkResult{check: check, status: statusFail,
		detail: fmt.Sprintf("%s is on the private address %s, which the NetworkPolicies of the release block", hostOf(target), addressList(blocked)),
		fix: "pass --private-cidrs with the CIDRs of your identity provider and AI gateway, such as " + strings.Join(cidrs, ",") +
			" (advanced.networkPolicy.allowedEgressCIDRs in your values files)"}, true
}

// getJSON sends GET url and decodes a 200 answer in out, when out is not nil.
func getJSON(ctx context.Context, client *http.Client, url string, out any) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK || out == nil {
		return resp.StatusCode, nil
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out); err != nil {
		return resp.StatusCode, fmt.Errorf("read the answer of %s: %w", url, err)
	}
	return resp.StatusCode, nil
}
