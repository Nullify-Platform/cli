package operator

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// samlSigningCertificate returns the DER of a new self-signed certificate.
func samlSigningCertificate(t *testing.T) []byte {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "saml signing"}, NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &private.PublicKey, private)
	require.NoError(t, err)
	return der
}

// The metadata has the form of each provider. CERT is the place of the signing
// certificate.
const (
	entraMetadata = `<?xml version="1.0" encoding="utf-8"?><EntityDescriptor ID="_1" entityID="https://sts.windows.net/00000000-0000-0000-0000-000000000001/" xmlns="urn:oasis:names:tc:SAML:2.0:metadata">` +
		`<Signature xmlns="http://www.w3.org/2000/09/xmldsig#"><KeyInfo><X509Data><X509Certificate>CERT</X509Certificate></X509Data></KeyInfo></Signature>` +
		`<RoleDescriptor xsi:type="fed:SecurityTokenServiceType" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:fed="http://docs.oasis-open.org/wsfed/federation/200706"/>` +
		`<IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><KeyDescriptor use="signing"><KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><X509Data><X509Certificate>CERT</X509Certificate></X509Data></KeyInfo></KeyDescriptor>` +
		`<SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://login.microsoftonline.com/1/saml2"/>` +
		`<SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://login.microsoftonline.com/1/redirect"/>` +
		`<SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://login.microsoftonline.com/1/saml2"/></IDPSSODescriptor></EntityDescriptor>`
	oktaMetadata = `<md:EntityDescriptor entityID="http://www.okta.com/exk1" xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"><md:IDPSSODescriptor WantAuthnRequestsSigned="false">` +
		"<md:KeyDescriptor use=\"signing\"><ds:KeyInfo xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><ds:X509Data><ds:X509Certificate>\nCERT\n</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>" +
		`<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://example.okta.com/app/exk1/sso/saml"/>` +
		`<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://example.okta.com/app/exk1/sso/saml"/></md:IDPSSODescriptor></md:EntityDescriptor>`
)

func TestParseSAMLMetadata(t *testing.T) {
	der := samlSigningCertificate(t)
	federation := func(entities ...string) string {
		return `<md:EntitiesDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata">` + strings.Join(entities, "") + `</md:EntitiesDescriptor>`
	}
	for _, tt := range []struct {
		name, metadata string
		want           samlProvider
		wantErr        error
		wantText       string
	}{
		{name: "Entra ID", metadata: entraMetadata, want: samlProvider{entityID: "https://sts.windows.net/00000000-0000-0000-0000-000000000001/", ssoURL: "https://login.microsoftonline.com/1/saml2"}},
		{name: "Okta", metadata: oktaMetadata, want: samlProvider{entityID: "http://www.okta.com/exk1", ssoURL: "https://example.okta.com/app/exk1/sso/saml"}},
		{name: "a provider beside a service", metadata: federation(oktaMetadata, `<md:EntityDescriptor entityID="https://app.example.com"><md:SPSSODescriptor/></md:EntityDescriptor>`),
			want: samlProvider{entityID: "http://www.okta.com/exk1", ssoURL: "https://example.okta.com/app/exk1/sso/saml"}},
		{name: "two providers", metadata: federation(oktaMetadata, strings.ReplaceAll(oktaMetadata, "exk1", "exk2")), wantErr: ErrInvalidOption, wantText: "it has 2 (http://www.okta.com/exk1, http://www.okta.com/exk2)"},
		{name: "HTTP-Redirect only", metadata: strings.ReplaceAll(oktaMetadata, "HTTP-POST", "HTTP-Redirect"), wantErr: ErrInvalidOption, wantText: "HTTP-POST"},
		{name: "no signing certificate", metadata: strings.ReplaceAll(oktaMetadata, `use="signing"`, `use="encryption"`), wantErr: ErrInvalidOption, wantText: "no signing certificate"},
		{name: "a sign-in address without TLS", metadata: strings.ReplaceAll(oktaMetadata, "https://example.okta.com", "http://example.okta.com"), wantErr: ErrInvalidOption, wantText: "is not https"},
		{name: "a web page", metadata: "<!DOCTYPE html><html><body><p>sign in<br></body></html>", wantErr: ErrInvalidOption, wantText: "not SAML metadata"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseSAMLMetadata([]byte(strings.ReplaceAll(tt.metadata, "CERT", base64.StdEncoding.EncodeToString(der))))

			require.ErrorIs(t, err, tt.wantErr)
			require.Contains(t, errorText(err), tt.wantText)
			require.Equal(t, err == nil, bytes.Contains(got.certificates, []byte("BEGIN CERTIFICATE")))
			got.certificates = nil
			require.Equal(t, tt.want, got)
		})
	}
}

func TestReadMetadata(t *testing.T) {
	file := filepath.Join(t.TempDir(), "metadata.xml")
	require.NoError(t, os.WriteFile(file, []byte("metadata"), 0o600))
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/metadata.xml" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte("metadata"))
	}))
	t.Cleanup(server.Close)
	for _, tt := range []struct {
		name, source, want string
		wantErr            error
	}{
		{name: "a file", source: file, want: "metadata"},
		{name: "a URL", source: server.URL + "/metadata.xml", want: "metadata"},
		{name: "a URL without the metadata", source: server.URL + "/other", wantErr: ErrInvalidOption},
		{name: "a URL without TLS", source: "http://idp.example.com/metadata.xml", wantErr: ErrInvalidOption},
		{name: "a missing file", source: file + ".missing", wantErr: ErrInvalidOption},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := readMetadata(t.Context(), server.Client(), tt.source)

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, string(got))
		})
	}
}

func TestDexConnectorValues(t *testing.T) {
	github := map[string]any{"type": "github", "id": "github", "name": "GitHub"}
	earlier := map[string]any{"type": "ldap", "id": "ldap", "name": "Old directory"}
	security := map[string]any{"group": "security", "role": "member"}
	ldap := ldapOptions{dexOptions: dexOptions{id: "ldap", title: "Corporate directory"}, host: "ldap.corp.example:636", directory: "active-directory", bindDN: "cn=svc", userBaseDN: "ou=users", groupBaseDN: "ou=groups"}
	connector := map[string]any{"type": "ldap", "id": "ldap", "name": "Corporate directory", "config": map[string]any{
		"host": "ldap.corp.example:636", "bindDN": "cn=svc", "bindPW": "$LDAP_BIND_PW", "usernamePrompt": "Username",
		"userSearch": map[string]any{"baseDN": "ou=users", "filter": "(&(objectCategory=person)(objectClass=user)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))",
			"username": "sAMAccountName", "idAttr": "sAMAccountName", "emailAttr": "mail", "nameAttr": "cn"},
		"groupSearch": map[string]any{"baseDN": "ou=groups", "filter": "(objectClass=group)", "nameAttr": "cn", "userMatchers": []any{map[string]any{"userAttr": "DN", "groupAttr": "member"}}},
	}}
	for _, tt := range []struct {
		name      string
		installed []any
		roles     roleOptions
		want      map[string]any
		wantErr   error
	}{
		{name: "the GitHub connector stays", installed: []any{github}, want: map[string]any{"identity.mode": "dex", "identity.dex.connectors": []any{github, connector}}},
		{name: "the connector of an earlier run is replaced", installed: []any{earlier, github}, want: map[string]any{"identity.mode": "dex", "identity.dex.connectors": []any{connector, github}}},
		{name: "roles", roles: roleOptions{adminGroup: "admins", memberGroup: "developers", defaultRole: "viewer"}, want: map[string]any{"identity.mode": "dex", "identity.dex.connectors": []any{connector},
			"identity.defaultRole": "viewer", roleMappingPath: []any{security, map[string]any{"group": "admins", "role": "admin"}, map[string]any{"group": "developers", "role": "member"}}}},
		{name: "no default role", roles: roleOptions{defaultRole: defaultRoleNone}, want: map[string]any{"identity.mode": "dex", "identity.dex.connectors": []any{connector}, "identity.defaultRole": ""}},
		{name: "a default role of everybody as administrator", roles: roleOptions{defaultRole: "admin"}, wantErr: ErrInvalidOption},
	} {
		t.Run(tt.name, func(t *testing.T) {
			e := testIntegrationEnv("dex")
			setPath(e.computed, "identity.dex.connectors", tt.installed)
			ldap.roles = tt.roles

			got, err := ldap.values(e, ldap.connector())

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestLDAPOptionsCheck(t *testing.T) {
	for _, tt := range []struct {
		name    string
		change  func(*ldapOptions)
		wantErr error
	}{
		{name: "LDAPS", change: func(*ldapOptions) {}},
		{name: "LDAPS of the global catalog", change: func(o *ldapOptions) { o.host = "ldap.corp.example:3269" }},
		{name: "StartTLS", change: func(o *ldapOptions) { o.host, o.startTLS = "ldap.corp.example:389", true }},
		{name: "clear text", change: func(o *ldapOptions) { o.host = "ldap.corp.example:389" }, wantErr: ErrInvalidOption},
		{name: "no port", change: func(o *ldapOptions) { o.host = "ldap.corp.example" }, wantErr: ErrInvalidOption},
		{name: "an unknown directory", change: func(o *ldapOptions) { o.directory = "novell" }, wantErr: ErrInvalidOption},
		{name: "no bind account", change: func(o *ldapOptions) { o.bindDN = "" }, wantErr: ErrInvalidOption},
	} {
		t.Run(tt.name, func(t *testing.T) {
			o := &ldapOptions{host: "ldap.corp.example:636", directory: "openldap", bindDN: "cn=svc", userBaseDN: "ou=users", groupBaseDN: "ou=groups"}
			tt.change(o)

			require.ErrorIs(t, o.check(), tt.wantErr)
		})
	}
}

// TestSSOCreateDex previews both connectors on a release: the chart takes the
// values, and a private directory needs its range.
func TestSSOCreateDex(t *testing.T) {
	const values = `{"domain":"nullify.example.com","admin":{"email":"admin@example.com"},"identity":{"mode":"dex"},"platform":"onprem","webhooks":"direct","postgresql":{"mode":"external","external":{"host":"db.example.com"}},` +
		`"objectStore":{"mode":"external"},"observability":{"mode":"off"},"advanced":{"install":{"testInstall":true},"networkPolicy":{"enabled":true,"allowedEgressCIDRs":["10.20.0.0/16"]}}}`
	metadata := filepath.Join(t.TempDir(), "metadata.xml")
	require.NoError(t, os.WriteFile(metadata, []byte(strings.ReplaceAll(oktaMetadata, "CERT", base64.StdEncoding.EncodeToString(samlSigningCertificate(t)))), 0o600))
	ldap := []string{"ldap", "--directory", "openldap", "--bind-dn", "cn=svc", "--user-base-dn", "ou=users", "--group-base-dn", "ou=groups", "--ldap-host"}
	for _, tt := range []struct {
		name     string
		args     []string
		wantErr  error
		wantText string
	}{
		{name: "SAML", args: []string{"saml", "--metadata", metadata}, wantText: "https://dex.nullify.example.com/dex/callback"},
		{name: "SAML without metadata", args: []string{"saml"}, wantErr: ErrInvalidOption, wantText: "--metadata"},
		{name: "a directory inside the admitted range", args: append(ldap[:len(ldap):len(ldap)], "10.20.0.9:636"), wantText: "--bind-password"},
		{name: "a directory outside the admitted range", args: append(ldap[:len(ldap):len(ldap)], "10.30.0.9:636"), wantErr: ErrInvalidOption, wantText: "advanced.networkPolicy.allowedEgressCIDRs"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			testHome(t)
			fakeToolsWithInput(t, append([]response{{match: "helm*get manifest*", out: "kind: ConfigMap\nmetadata: {name: nullify-operator}\ndata: {facts.json: '{}'}\n"}}, healthyRelease(t, values)...))

			stdout, stderr, err := runSelfhosted(t, Options{Network: literalNetwork{}}, append([]string{"--kube-context", "prod", "sso", "create", "--chart", "/chart"}, tt.args...)...)

			require.ErrorIs(t, err, tt.wantErr)
			require.Contains(t, stdout+stderr+errorText(err), tt.wantText)
		})
	}
}

// literalNetwork resolves an address to itself.
type literalNetwork struct{ unresolvedNetwork }

func (literalNetwork) LookupHost(_ context.Context, host string) ([]string, error) {
	return []string{host}, nil
}
