package operator

import (
	"bytes"
	"cmp"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

// dexOptions are the flags of sso create that each connector of Dex has.
type dexOptions struct {
	apply       bool
	testTimeout string
	id, title   string
	roles       roleOptions
}

// roleOptions are the flags that give people a role at their sign-in.
type roleOptions struct {
	adminGroup, memberGroup, defaultRole string
}

func (o *dexOptions) addFlags(cmd *cobra.Command, id, title string) {
	f := cmd.Flags()
	f.StringVar(&o.id, "id", id, "id of the connector in identity.dex.connectors: a connector with this id is replaced, and the others stay")
	f.StringVar(&o.title, "name", title, "name of the provider on the sign-in page")
	f.StringVar(&o.roles.adminGroup, "admin-group", "", "group whose members are administrators (adds it to identity.roleMapping with role admin)")
	f.StringVar(&o.roles.memberGroup, "member-group", "", memberGroupUsage)
	f.StringVar(&o.roles.defaultRole, "default-role", "", defaultRoleUsage)
	f.BoolVar(&o.apply, "apply", false, "write the Secret and set the values of the release (default: print the preview only)")
	f.StringVar(&o.testTimeout, "test-timeout", "10m", "helm test timeout of the smoke test after the upgrade")
}

const (
	memberGroupUsage = "group whose members get the role member (adds it to identity.roleMapping)"
	defaultRoleUsage = "role of a person of no mapped group at the first sign-in (identity.defaultRole): viewer or member; none removes it"
)

// values returns the settings of the flags for a release with the computed values.
func (o roleOptions) values(computed map[string]any) (map[string]any, error) {
	values := map[string]any{}
	mapping, _ := valueTree{computed}.get(roleMappingPath)
	list, _ := mapping.([]any)
	for _, m := range []groupRole{{group: o.adminGroup, role: "admin"}, {group: o.memberGroup, role: "member"}} {
		if m.group != "" {
			list = roleMappingWith(list, m.group, m.role)
			values[roleMappingPath] = list
		}
	}
	switch {
	case o.defaultRole == "":
	case !slices.Contains(defaultRoles, o.defaultRole):
		return nil, fmt.Errorf("%w: --default-role %q must be one of %s", ErrInvalidOption, o.defaultRole, strings.Join(defaultRoles, ", "))
	case o.defaultRole == defaultRoleNone:
		values["identity.defaultRole"] = ""
	default:
		values["identity.defaultRole"] = o.defaultRole
	}
	return values, nil
}

// dexCallback is the address at which Dex takes the answer of a provider.
func (e integrationEnv) dexCallback() string {
	return firstNonEmpty(e.values.facts.PublicURL["dex"], "https://dex."+e.domain) + "/dex/callback"
}

// values returns the settings that add connector to the connectors of the
// release. A connector with the same id is replaced.
func (o *dexOptions) values(e integrationEnv, connector map[string]any) (map[string]any, error) {
	values, err := o.roles.values(e.computed)
	if err != nil {
		return nil, err
	}
	installed, _ := valueTree{e.computed}.get("identity.dex.connectors")
	list, _ := installed.([]any)
	list = slices.Clone(list)
	if i := slices.IndexFunc(list, func(item any) bool { return asMap(item)["id"] == connector["id"] }); i >= 0 {
		list[i] = connector
	} else {
		list = append(list, connector)
	}
	values["identity.mode"], values["identity.dex.connectors"] = "dex", list
	return values, nil
}

// connect changes the release as config set does. It says before that an OIDC
// sign-in of the release ends.
func (o *dexOptions) connect(cmd *cobra.Command, s *settings, e integrationEnv, values map[string]any, secrets []secretWrite) error {
	if e.values.Identity.Mode == "oidc" {
		_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "WARNING: the release signs people in through %s now. This command sets identity.mode dex: at the upgrade, that sign-in stops and everybody signs in through Dex.\n", e.values.Identity.IssuerURL)
	}
	return setIntegrationValues(cmd, s, &integrationRun{apply: o.apply, testTimeout: o.testTimeout}, values, secrets)
}

// samlOptions are the flags of sso create saml.
type samlOptions struct {
	dexOptions
	metadata                        string
	nameAttr, emailAttr, groupsAttr string
}

func ssoSAMLCommand(s *settings) *cobra.Command {
	o := &samlOptions{}
	cmd := &cobra.Command{
		Use:   "saml",
		Short: "Sign people in through your SAML 2.0 provider, with Dex",
		Long: "saml reads the metadata of your provider: the address of the sign-in with the binding HTTP-POST and the signing\n" +
			"certificates. It adds a SAML connector to the Dex of the release, and prints the address to register at the provider.\n" +
			"The other connectors stay. Give the attribute names that your provider sends.",
		Example: "  nullify selfhosted sso create saml --metadata https://idp.example.com/metadata.xml --admin-group nullify-admins --apply",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if o.metadata == "" {
				return fmt.Errorf("%w: give --metadata <file or https URL> with the metadata of your provider", ErrInvalidOption)
			}
			k, err := s.installedRelease(cmd)
			if err != nil {
				return err
			}
			e, err := readIntegrationEnv(cmd.Context(), k)
			if err != nil {
				return err
			}
			raw, err := readMetadata(cmd.Context(), http.DefaultClient, o.metadata)
			if err != nil {
				return err
			}
			provider, err := parseSAMLMetadata(raw)
			if err != nil {
				return err
			}

			values, err := o.values(e, o.connector(provider, e.dexCallback()))
			if err != nil {
				return err
			}
			_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "Register at your provider %s:\n  Assertion consumer service URL: %s\n  Entity id (audience): %s\n  Attributes: %s, %s and %s\n",
				provider.entityID, e.dexCallback(), e.dexCallback(), o.nameAttr, o.emailAttr, o.groupsAttr)
			return o.connect(cmd, s, e, values, nil)
		},
	}
	o.addFlags(cmd, "saml", "SAML")
	cmd.Flags().StringVar(&o.metadata, "metadata", "", "metadata of the provider: a file, or an https URL that this machine reads")
	cmd.Flags().StringVar(&o.nameAttr, "name-attr", "name", "attribute with the name of the person")
	cmd.Flags().StringVar(&o.emailAttr, "email-attr", "email", "attribute with the email of the person")
	cmd.Flags().StringVar(&o.groupsAttr, "groups-attr", "groups", "attribute with the groups of the person")
	return cmd
}

func (o *samlOptions) connector(provider samlProvider, callback string) map[string]any {
	return map[string]any{"type": "saml", "id": o.id, "name": o.title, "config": map[string]any{
		"ssoURL":       provider.ssoURL,
		"ssoIssuer":    provider.entityID,
		"caData":       base64.StdEncoding.EncodeToString(provider.certificates),
		"entityIssuer": callback,
		"usernameAttr": o.nameAttr,
		"emailAttr":    o.emailAttr,
		"groupsAttr":   o.groupsAttr,
	}}
}

// maxMetadata is the most bytes of SAML metadata that the command reads. The
// metadata of a federation of many providers is larger, and no single one.
const maxMetadata = 4 << 20

// readMetadata reads a file or an https URL.
func readMetadata(ctx context.Context, client *http.Client, source string) ([]byte, error) {
	if !strings.Contains(source, "://") {
		raw, err := os.ReadFile(source)
		if err != nil {
			return nil, fmt.Errorf("%w: --metadata: %w", ErrInvalidOption, err)
		}
		return raw, nil
	}
	if !strings.HasPrefix(source, "https://") {
		return nil, fmt.Errorf("%w: --metadata must be a file or an https URL: the signing certificates in it decide who can sign in", ErrInvalidOption)
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, source, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: --metadata: %w", ErrInvalidOption, err)
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("%w: read --metadata: %w. Save the metadata to a file and give the file", ErrInvalidOption, err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK || response.Request.URL.Scheme != "https" {
		return nil, fmt.Errorf("%w: %s answered %d to --metadata. Save the metadata to a file and give the file", ErrInvalidOption, response.Request.URL.Host, response.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxMetadata))
	if err != nil {
		return nil, fmt.Errorf("read --metadata: %w", err)
	}
	return raw, nil
}

// samlProvider is what Dex needs of the metadata of a provider. certificates are
// PEM.
type samlProvider struct {
	entityID, ssoURL string
	certificates     []byte
}

// samlPOST is the only binding that Dex uses.
const samlPOST = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"

type samlEntity struct {
	EntityID string `xml:"entityID,attr"`
	IDP      []struct {
		Keys []struct {
			Use          string   `xml:"use,attr"`
			Certificates []string `xml:"KeyInfo>X509Data>X509Certificate"`
		} `xml:"KeyDescriptor"`
		SSO []struct {
			Binding  string `xml:"Binding,attr"`
			Location string `xml:"Location,attr"`
		} `xml:"SingleSignOnService"`
	} `xml:"IDPSSODescriptor"`
}

// parseSAMLMetadata reads the one identity provider of the metadata.
func parseSAMLMetadata(raw []byte) (samlProvider, error) {
	var document struct {
		samlEntity
		Entities []samlEntity `xml:"EntityDescriptor"`
	}
	if err := xml.Unmarshal(raw, &document); err != nil {
		return samlProvider{}, fmt.Errorf("%w: --metadata is not SAML metadata: %w", ErrInvalidOption, err)
	}
	entities := slices.DeleteFunc(append(document.Entities, document.samlEntity), func(e samlEntity) bool { return len(e.IDP) == 0 })
	if len(entities) != 1 {
		var ids []string
		for _, entity := range entities {
			ids = append(ids, entity.EntityID)
		}
		return samlProvider{}, fmt.Errorf("%w: --metadata must have one identity provider, and it has %d (%s). Give the metadata of your provider only", ErrInvalidOption, len(entities), strings.Join(ids, ", "))
	}

	entity := entities[0]
	provider := samlProvider{entityID: entity.EntityID}
	var pems [][]byte
	for _, idp := range entity.IDP {
		for _, sso := range idp.SSO {
			if sso.Binding == samlPOST && provider.ssoURL == "" {
				provider.ssoURL = sso.Location
			}
		}
		for _, key := range idp.Keys {
			if cmp.Or(key.Use, "signing") != "signing" {
				continue
			}
			for _, text := range key.Certificates {
				certificate, err := samlCertificate(text)
				if err != nil {
					return samlProvider{}, fmt.Errorf("%w: a signing certificate of %s: %w", ErrInvalidOption, entity.EntityID, err)
				}
				if !slices.ContainsFunc(pems, func(other []byte) bool { return bytes.Equal(other, certificate) }) {
					pems = append(pems, certificate)
				}
			}
		}
	}
	switch {
	case provider.ssoURL == "":
		return samlProvider{}, fmt.Errorf("%w: %s has no sign-in address with the binding HTTP-POST, which Dex needs. Turn it on at the provider", ErrInvalidOption, entity.EntityID)
	case !strings.HasPrefix(provider.ssoURL, "https://"):
		return samlProvider{}, fmt.Errorf("%w: the sign-in address %s of the provider is not https", ErrInvalidOption, provider.ssoURL)
	case len(pems) == 0:
		return samlProvider{}, fmt.Errorf("%w: %s has no signing certificate, so Dex cannot check who signed an answer", ErrInvalidOption, entity.EntityID)
	}
	provider.certificates = bytes.Join(pems, nil)
	return provider, nil
}

// samlCertificate returns the PEM of a certificate of SAML metadata: base64 with
// line breaks.
func samlCertificate(text string) ([]byte, error) {
	der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(text), ""))
	if err != nil {
		return nil, fmt.Errorf("decode the certificate: %w", err)
	}
	if _, err := x509.ParseCertificate(der); err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
}

// ldapOptions are the flags of sso create ldap.
type ldapOptions struct {
	dexOptions
	host, directory, bindDN, bindPassword string
	userBaseDN, groupBaseDN               string
	startTLS                              bool
}

// ldapDirectory holds the searches of one kind of directory.
type ldapDirectory struct {
	userFilter, username, idAttr string
	groupFilter                  string
}

// ldapDirectories are the answers of --directory. The filter of Active Directory
// leaves out disabled accounts, because Dex checks only that it finds the person.
var ldapDirectories = map[string]ldapDirectory{
	"active-directory": {userFilter: "(&(objectCategory=person)(objectClass=user)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))", username: "sAMAccountName", idAttr: "sAMAccountName", groupFilter: "(objectClass=group)"},
	"openldap":         {userFilter: "(objectClass=person)", username: "uid", idAttr: "uid", groupFilter: "(objectClass=groupOfNames)"},
}

func ssoLDAPCommand(s *settings) *cobra.Command {
	o := &ldapOptions{}
	cmd := &cobra.Command{
		Use:   "ldap",
		Short: "Sign people in with your LDAP directory or Active Directory, with Dex",
		Long: "ldap adds an LDAP connector to the Dex of the release, with the searches of Active Directory or OpenLDAP, and writes\n" +
			"the password of the bind account to the Secret of the connectors. The other connectors stay. The bind account needs only\n" +
			"search access. With --apply it first opens a connection to the directory from a Pod of the release.",
		Example: "  nullify selfhosted sso create ldap --directory active-directory --ldap-host ldap.corp.example:636 \\\n" +
			"    --bind-dn 'cn=svc-nullify,ou=services,dc=corp,dc=example' --bind-password env:BIND_PASSWORD \\\n" +
			"    --user-base-dn 'ou=users,dc=corp,dc=example' --group-base-dn 'ou=groups,dc=corp,dc=example' --admin-group nullify-admins --apply",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := o.check(); err != nil {
				return err
			}
			k, err := s.installedRelease(cmd)
			if err != nil {
				return err
			}
			e, err := readIntegrationEnv(cmd.Context(), k)
			if err != nil {
				return err
			}
			if err := o.checkReach(cmd.Context(), cmd.ErrOrStderr(), k, e.values); err != nil {
				return err
			}

			secret := firstNonEmpty(e.values.Identity.Dex.ConnectorSecret, dexConnectorSecret)
			writes, err := o.secretWrites(cmd.Context(), k, secret, newPrompter(cmd.InOrStdin(), cmd.ErrOrStderr()))
			if err != nil {
				return err
			}
			values, err := o.values(e, o.connector())
			if err != nil {
				return err
			}
			values["identity.dex.connectorSecret"] = secret
			return o.connect(cmd, s, e, values, writes)
		},
	}
	o.addFlags(cmd, "ldap", "Corporate directory")
	f := cmd.Flags()
	f.StringVar(&o.host, "ldap-host", "", "directory server as host:port. The connection uses LDAPS, or StartTLS with --start-tls")
	f.BoolVar(&o.startTLS, "start-tls", false, "connect without TLS and start it before the first request, usually on port 389")
	f.StringVar(&o.directory, "directory", "", "searches to use: "+strings.Join(sortedKeys(ldapDirectories), " or "))
	f.StringVar(&o.bindDN, "bind-dn", "", "distinguished name of the account that searches the directory")
	secretFlag(f, &o.bindPassword, "bind-password", "password of the bind account; without it, the command asks on a terminal without echo")
	f.StringVar(&o.userBaseDN, "user-base-dn", "", "where the search for people starts")
	f.StringVar(&o.groupBaseDN, "group-base-dn", "", "where the search for groups starts")
	return cmd
}

// check refuses missing answers and a port that takes no TLS.
func (o *ldapOptions) check() error {
	var missing []string
	for _, flag := range []struct{ name, value string }{{"ldap-host", o.host}, {"directory", o.directory}, {"bind-dn", o.bindDN}, {"user-base-dn", o.userBaseDN}, {"group-base-dn", o.groupBaseDN}} {
		if flag.value == "" {
			missing = append(missing, "--"+flag.name)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("%w: give %s", ErrInvalidOption, strings.Join(missing, ", "))
	}
	if _, known := ldapDirectories[o.directory]; !known {
		return fmt.Errorf("%w: --directory %q must be one of %s", ErrInvalidOption, o.directory, strings.Join(sortedKeys(ldapDirectories), ", "))
	}
	host, port, err := net.SplitHostPort(o.host)
	if err != nil || host == "" || port == "" {
		return fmt.Errorf("%w: --ldap-host %q must be host:port, such as ldap.corp.example:636", ErrInvalidOption, o.host)
	}
	if !o.startTLS && slices.Contains([]string{"389", "3268"}, port) {
		return fmt.Errorf("%w: port %s of a directory takes no LDAPS, and passwords do not go in clear text. Use port 636, or add --start-tls", ErrInvalidOption, port)
	}
	return nil
}

var notEnvName = regexp.MustCompile(`[^A-Z0-9]+`)

// passwordKey is the key of the bind password in the Secret of the connectors.
// Dex reads the Secret as its environment, so the key is a name of a variable.
func (o *ldapOptions) passwordKey() string {
	return notEnvName.ReplaceAllString(strings.ToUpper(o.id), "_") + "_BIND_PW"
}

func (o *ldapOptions) connector() map[string]any {
	directory := ldapDirectories[o.directory]
	config := map[string]any{
		"host":           o.host,
		"bindDN":         o.bindDN,
		"bindPW":         "$" + o.passwordKey(),
		"usernamePrompt": "Username",
		"userSearch": map[string]any{
			"baseDN": o.userBaseDN, "filter": directory.userFilter, "username": directory.username,
			"idAttr": directory.idAttr, "emailAttr": "mail", "nameAttr": "cn",
		},
		"groupSearch": map[string]any{
			"baseDN": o.groupBaseDN, "filter": directory.groupFilter, "nameAttr": "cn",
			"userMatchers": []any{map[string]any{"userAttr": "DN", "groupAttr": "member"}},
		},
	}
	if o.startTLS {
		config["startTLS"] = true
	}
	return map[string]any{"type": "ldap", "id": o.id, "name": o.title, "config": config}
}

// secretWrites returns the write of the bind password. A run without a password
// keeps the one that the Secret has.
func (o *ldapOptions) secretWrites(ctx context.Context, k *kube, name string, p *prompter) ([]secretWrite, error) {
	key := o.passwordKey()
	current, data, _, err := readSecret(ctx, k, name)
	if err != nil {
		return nil, err
	}
	if err := refuseManagedSecret(current, k.release, name, []string{key}); err != nil {
		return nil, fmt.Errorf("%w. Nothing changed", err)
	}
	password := ""
	if o.bindPassword != "" {
		if password, err = secretFlagValue("bind-password", o.bindPassword); err != nil {
			return nil, err
		}
	}
	if password == "" && len(data[key]) > 0 {
		return nil, nil
	}
	if password == "" && o.apply && p != nil {
		if password, err = p.ask(question{flag: "bind-password", prompt: "Password of " + o.bindDN, secret: true}); err != nil {
			return nil, err
		}
	}
	if password == "" {
		if !o.apply {
			_, _ = fmt.Fprintf(k.stderr, "NOTE: --apply needs --bind-password file:<path> or env:<name>, for key %s of Secret %s.\n", key, name)
			return nil, nil
		}
		return nil, fmt.Errorf("%w: Secret %s has no key %s: give --bind-password file:<path> or env:<name>. Nothing changed", ErrInvalidOption, name, key)
	}
	return []secretWrite{{name: name, data: map[string][]byte{key: []byte(password)}}}, nil
}

// checkReach refuses a directory that Dex cannot reach: a private address that no
// range of the values admits, and with --apply a server that no Pod connects to.
func (o *ldapOptions) checkReach(ctx context.Context, errOut io.Writer, k *kube, values *chartValues) error {
	host, port, err := net.SplitHostPort(o.host)
	if err != nil {
		return fmt.Errorf("%w: --ldap-host: %w", ErrInvalidOption, err)
	}
	inCluster := strings.HasSuffix(host, ".svc") || strings.HasSuffix(host, ".svc.cluster.local")
	if values.Advanced.NetworkPolicy.Enabled && !inCluster {
		resolved, err := k.opts.network().LookupHost(ctx, host)
		if err != nil {
			_, _ = fmt.Fprintf(errOut, "NOTE: this machine does not resolve %s (%v), so the address is not compared with advanced.networkPolicy.allowedEgressCIDRs.\n", host, err)
		}
		var addresses []netip.Addr
		for _, text := range resolved {
			if address, err := netip.ParseAddr(text); err == nil {
				addresses = append(addresses, address.Unmap())
			}
		}
		if uncovered := uncoveredAddresses(addresses, values.Advanced.NetworkPolicy.AllowedEgressCIDRs); len(uncovered) > 0 {
			return fmt.Errorf("%w: %s has the private address %s, and the NetworkPolicies do not let Dex reach it. Add its range to advanced.networkPolicy.allowedEgressCIDRs with nullify selfhosted config set. Nothing changed",
				ErrInvalidOption, host, addressList(uncovered))
		}
	}
	if !o.apply {
		return nil
	}

	var deployment struct {
		Spec struct {
			Template podTemplate `json:"template"`
		} `json:"spec"`
	}
	if err := k.getJSON(ctx, &deployment, "deployment", name(k.release, "api")); err != nil {
		return fmt.Errorf("read the api Deployment for the connection test: %w", err)
	}
	manifest, err := egressProbeManifest(k.release, deployment.Spec.Template, values)
	if err != nil {
		return err
	}
	box, notStarted := startEgressProbe(ctx, k, values.managedPullRegistry(), manifest)
	if box == nil {
		_, _ = fmt.Fprintf(errOut, "WARNING: the connection to %s is not tested: %s\n", o.host, notStarted.detail)
		return nil
	}
	defer box.stop(ctx)
	_, err = box.dial(ctx, host, port)
	if errors.Is(err, ErrConnectionLost) {
		_, _ = fmt.Fprintf(errOut, "WARNING: the connection to %s is not tested: %v\n", o.host, err)
		return nil
	}
	if err != nil {
		return fmt.Errorf("%w: no TCP connection from a Pod of the release to %s: check the name, the firewall and advanced.networkPolicy.allowedEgressCIDRs. Nothing changed", ErrChecksFailed, o.host)
	}
	return nil
}
