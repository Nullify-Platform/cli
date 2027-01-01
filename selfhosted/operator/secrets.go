package operator

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"
)

// keepAnnotation keeps a Secret when helm uninstalls the release or an
// upgrade no longer renders it.
const keepAnnotation = "helm.sh/resource-policy"

// The annotations that keep an object that Argo CD finds by its labels and that
// Git does not have: the label tracking of Argo CD uses instanceLabel.
const (
	argoSyncAnnotation    = "argocd.argoproj.io/sync-options"
	argoCompareAnnotation = "argocd.argoproj.io/compare-options"
)

const (
	alphanumeric      = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	lowerAlphanumeric = "abcdefghijklmnopqrstuvwxyz0123456789"
	certificateLife   = 10 * 365 * 24 * time.Hour
)

// keyGroup is one key, or keys that must agree with each other (a private key
// and its public half, a certificate and its key). make returns every key of
// the group from the keys that exist; it never changes an existing key.
type keyGroup struct {
	keys []string
	make func(existing map[string][]byte) (map[string][]byte, error)
	// optional is true for keys that the release works without: their absence
	// is no problem, and secrets init adds them to an owned Secret.
	optional bool
}

// secretPlan is a Secret that the chart reads and that the release must have.
// The CLI makes and extends an owned Secret; a Secret that the values name
// (option) belongs to the operator, and the CLI only checks it.
type secretPlan struct {
	name       string
	option     string
	owned      bool
	secretType string
	groups     []keyGroup
	// equal lists pairs of keys that must hold the same value.
	equal [][2]string
	// exact lists keys that must hold a fixed value.
	exact map[string]string
	// annotations are added to those of every Secret of the release.
	annotations map[string]string
}

// keys lists every key of the plan.
func (p secretPlan) keys() []string {
	var keys []string
	for _, group := range p.groups {
		keys = append(keys, group.keys...)
	}
	return keys
}

// missing fills absent keys and corrects the legacy CloudNativePG username
// on owned Secrets. It preserves existing passwords.
func (p secretPlan) missing(existing map[string][]byte) (map[string][]byte, error) {
	added := map[string][]byte{}
	for _, group := range p.groups {
		var absent []string
		for _, key := range group.keys {
			if len(existing[key]) == 0 {
				absent = append(absent, key)
			}
		}
		if len(absent) == 0 {
			continue
		}
		values, err := group.make(existing)
		if err != nil {
			return nil, fmt.Errorf("secret %s: %w", p.name, err)
		}
		for _, key := range absent {
			added[key] = values[key]
		}
	}
	if p.owned && p.exact["username"] == "postgres" && string(existing["username"]) == "nullify_owner" {
		added["username"] = []byte("postgres")
	}
	return added, nil
}

// problems lists what is wrong with the data of a Secret of the plan. It
// names keys only, never their values.
func (p secretPlan) problems(data map[string][]byte) []string {
	var problems []string
	for _, group := range p.groups {
		for _, key := range group.keys {
			if len(data[key]) == 0 && !group.optional {
				problems = append(problems, "no key "+key)
			}
		}
	}
	for _, pair := range p.equal {
		if len(data[pair[0]]) > 0 && len(data[pair[1]]) > 0 && string(data[pair[0]]) != string(data[pair[1]]) {
			problems = append(problems, "the "+pair[1]+" key differs from the "+pair[0]+" key: set "+pair[1]+" to the value of "+pair[0])
		}
	}
	for _, key := range slices.Sorted(maps.Keys(p.exact)) {
		want := p.exact[key]
		if len(data[key]) > 0 && string(data[key]) != want {
			problems = append(problems, "the "+key+" key must be "+want+": set "+key+" to "+want)
		}
	}
	if value, ok := data[guestKey]; ok && slices.Contains(p.keys(), guestKey) && !guestKeyPattern.Match(value) {
		problems = append(problems, "the "+guestKey+" key must be 32 or more ASCII letters and digits: rotate it")
	}
	return problems
}

// encryptionKeys are the keys of the install keys Secret that encrypt stored
// data. New values of them cannot read the data that the old ones wrote.
var encryptionKeys = []string{
	"integrations-encryption-key",
	"package-registry-encryption-key",
	"cloud-connections-encryption-key",
	"threat-destinations-encryption-key",
	"wrapping-key-k1",
}

// workerKeys are the keys of the generated Secret that only the pipeline
// worker reads: they derive the tokens of the sandbox guests and sign the
// task tokens.
var workerKeys = []string{guestKey, "task-token-key"}

// generatedKeys are the keys of the install keys Secret (<release>-generated)
// that are random text of a given length.
var generatedKeys = []struct {
	key    string
	length int
}{
	{"service-auth-token", 48},
	{guestKey, 48},
	{"task-token-key", 48},
	{"ai-gateway-jwt-secret", 48},
	{"job-token-key", 48},
	{"integrations-encryption-key", 32},
	{"package-registry-encryption-key", 32},
	{"cloud-connections-encryption-key", 32},
	{"threat-destinations-encryption-key", 32},
	{"oidc-client-secret", 40},
	{"vulndb-operator-verify", 48},
	{"vulndb-research-verify", 48},
	{"vulndb-analyzer-write-verify", 48},
	{"vulndb-discovery-leads-verify", 48},
}

// postgresRoleKeys are the role passwords of the bundled PostgreSQL Secret.
var postgresRoleKeys = []string{"owner-password", "app-password", "readonly-password", "vulndb-app-password", "vulndb-readonly-password", "temporal-password"}

// secretPlans lists the Secrets the release reads that the install makes:
// the install keys, and the credentials of the bundled PostgreSQL, MinIO and
// Grafana unless the values name Secrets of the operator.
func secretPlans(values *chartValues, release, namespace string) []secretPlan {
	var plans []secretPlan

	generated := secretPlan{name: name(release, "generated"), owned: true, secretType: "Opaque", groups: generatedGroups()}
	if custom := values.Advanced.Secrets.GeneratedSecret; custom != "" {
		generated.name, generated.option, generated.owned = custom, "advanced.secrets.generatedSecret", false
	}
	plans = append(plans, generated)

	if values.UsesInClusterPostgres() {
		postgres := secretPlan{name: name(release, "postgresql"), owned: true, secretType: "Opaque", groups: postgresGroups(values.workloadRoles(), values.UsesCNPG())}
		if values.UsesCNPG() {
			postgres.equal = [][2]string{{"owner-password", "password"}}
			postgres.exact = map[string]string{"username": "postgres"}
		}
		custom, option := values.PostgreSQL.Internal.ExistingSecret, "postgresql.internal.existingSecret"
		if values.UsesCNPG() {
			custom, option = values.PostgreSQL.CloudNativePG.ExistingSecret, "postgresql.cloudnativepg.existingSecret"
		}
		if custom != "" {
			postgres.name, postgres.option, postgres.owned = custom, option, false
			for i, group := range postgres.groups {
				if values.dexHasDatabase() && slices.Contains(group.keys, values.Advanced.PostgreSQL.Roles.Dex+"-password") {
					postgres.groups[i] = dexPassword(values)
				}
			}
		}
		plans = append(plans, postgres)
	}
	if custom := values.PostgreSQL.External.ExistingSecret; values.UsesExternalPostgres() && custom != "" && values.dexHasDatabase() {
		plans = append(plans, secretPlan{name: custom, option: "postgresql.external.existingSecret",
			groups: []keyGroup{dexPassword(values)}})
	}
	if values.bundledPostgresTLS() {
		tls := secretPlan{name: name(release, "postgresql-tls"), owned: true, secretType: "kubernetes.io/tls",
			groups: []keyGroup{serverCertificate("postgresql", serviceNames(values, name(release, "postgresql"), namespace))}}
		if custom := values.PostgreSQL.Internal.TLS.ExistingSecret; custom != "" {
			tls.name, tls.option, tls.owned = custom, "postgresql.internal.tls.existingSecret", false
		}
		plans = append(plans, tls)
	}

	if values.objectStoreInternal() {
		minio := secretPlan{name: name(release, "minio"), owned: true, secretType: "Opaque", groups: []keyGroup{
			randomKey("access-key-id", 20, alphanumeric),
			randomKey("secret-access-key", 40, alphanumeric),
		}}
		if custom := values.ObjectStore.Internal.ExistingSecret; custom != "" {
			minio.name, minio.option, minio.owned = custom, "objectStore.internal.existingSecret", false
		}
		plans = append(plans, minio)

		if values.ObjectStore.Internal.TLS.Enabled {
			tls := secretPlan{name: name(release, "minio-tls"), owned: true, secretType: "kubernetes.io/tls",
				groups: []keyGroup{serverCertificate("minio", minioNames(values, release, namespace))}}
			if custom := values.ObjectStore.Internal.TLS.ExistingSecret; custom != "" {
				tls.name, tls.option, tls.owned = custom, "objectStore.internal.tls.existingSecret", false
			}
			plans = append(plans, tls)
		}
	}

	if tls := values.Advanced.Temporal.Bundled.TLS; values.temporalBundled() && tls.Enabled && tls.Certificates == "secrets" {
		plans = append(plans, secretPlan{name: name(release, "temporal-tls"), owned: true, secretType: "kubernetes.io/tls",
			groups: []keyGroup{temporalCertificates(temporalNames(values, release, namespace), name(release, "temporal-client"))}})
	}

	if tls := values.Advanced.InternalTLS; tls.Enabled && tls.Certificates == "secrets" {
		internal := secretPlan{name: name(release, "internal-tls"), owned: true, secretType: "kubernetes.io/tls",
			groups: []keyGroup{serverCertificate("internal", internalNames(values, release, namespace))}}
		if tls.ExistingSecret != "" {
			internal.name, internal.option, internal.owned = tls.ExistingSecret, "advanced.internalTLS.existingSecret", false
		}
		plans = append(plans, internal)
	}

	if values.Observability.Mode == "bundled" {
		grafana := secretPlan{name: name(release, "grafana"), owned: true, secretType: "Opaque", groups: []keyGroup{
			{keys: []string{"admin-user"}, make: func(map[string][]byte) (map[string][]byte, error) {
				return map[string][]byte{"admin-user": []byte("admin")}, nil
			}},
			randomKey("admin-password", 32, alphanumeric),
			alertStatusToken(),
		}}
		if custom := values.Advanced.Observability.Bundled.Grafana.AdminSecret; custom != "" {
			grafana.name, grafana.option, grafana.owned = custom, "advanced.observability.bundled.grafana.adminSecret", false
		}
		plans = append(plans, grafana)
	}
	return plans
}

// dexPassword is the password of the role of Dex in a Secret of the operator.
// Dex keeps its sessions in its database and does not start without it.
func dexPassword(values *chartValues) keyGroup {
	return randomKey(values.Advanced.PostgreSQL.Roles.Dex+"-password", 32, alphanumeric)
}

// alertStatusToken is the token that the bundled Grafana sends to the API with
// the state of its alerts. Without it, the checks cannot show the alerts.
func alertStatusToken() keyGroup {
	group := randomKey(alertStatusKey, 48, alphanumeric)
	group.optional = true
	return group
}

// wrappingKey is a key of the fileports layout: 32 random bytes in base64.
func wrappingKey(key string) keyGroup {
	return keyGroup{keys: []string{key}, make: func(map[string][]byte) (map[string][]byte, error) {
		raw := make([]byte, 32)
		if _, err := rand.Read(raw); err != nil {
			return nil, fmt.Errorf("generate %s: %w", key, err)
		}
		return map[string][]byte{key: []byte(base64.StdEncoding.EncodeToString(raw))}, nil
	}}
}

func generatedGroups() []keyGroup {
	groups := make([]keyGroup, 0, len(generatedKeys)+8)
	for _, k := range generatedKeys {
		groups = append(groups, randomKey(k.key, k.length, alphanumeric))
	}
	return append(groups,
		wrappingKey("wrapping-key-k1"),
		wrappingKey("gitmirror-signing-scope-key"),
		randomKey("gitmirror-signing-key", 64, alphanumeric),
		keyGroup{keys: []string{"finding-feedback-signing-keys"}, make: func(map[string][]byte) (map[string][]byte, error) {
			key, err := randomText(64, lowerAlphanumeric)
			if err != nil {
				return nil, err
			}
			data, err := json.Marshal(map[string]any{"current": "k1", "keys": map[string]string{"k1": key}})
			if err != nil {
				return nil, fmt.Errorf("encode finding-feedback-signing-keys: %w", err)
			}
			return map[string][]byte{"finding-feedback-signing-keys": data}, nil
		}},
		rsaKey("service-account-jwt-key"),
		ed25519Pair("ai-gateway-private.pem", "ai-gateway-public.pem"),
		rsaPair("recipes-registry-private.pem", "recipes-registry-public.pem"),
		keyGroup{keys: []string{"install-id"}, make: func(map[string][]byte) (map[string][]byte, error) {
			id, err := installID()
			return map[string][]byte{"install-id": []byte(id)}, err
		}},
		keyGroup{keys: []string{usageSigningKeyName}, make: func(map[string][]byte) (map[string][]byte, error) {
			_, private, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				return nil, fmt.Errorf("generate %s: %w", usageSigningKeyName, err)
			}
			encoded, err := encodePrivateKeyPEM(private)
			return map[string][]byte{usageSigningKeyName: encoded}, err
		}},
	)
}

// workloadRoles are the roles of their own of the workloads: the
// advanced.postgresql.roles.workloads entries, with the git mirror the only
// role that may write its signing keys, which no workload signs in as, with
// the package firewall the role of its gateway (the chart's
// nullify.postgresWorkloadRoles), and in Dex mode the owner of the Dex
// database.
func (v *chartValues) workloadRoles() map[string]string {
	roles := maps.Clone(v.Advanced.PostgreSQL.Roles.Workloads)
	if roles == nil {
		roles = map[string]string{}
	}
	if v.Advanced.Gitmirror.Enabled && v.Advanced.PostgreSQL.Roles.RuntimeParamWriter != "" {
		roles["runtime-param-writer"] = v.Advanced.PostgreSQL.Roles.RuntimeParamWriter
	}
	if v.Features.PackageFirewall && v.Advanced.PostgreSQL.Roles.PkgfirewallGateway != "" {
		roles["pkgfirewall-gateway"] = v.Advanced.PostgreSQL.Roles.PkgfirewallGateway
	}
	if v.dexHasDatabase() {
		roles["dex"] = v.Advanced.PostgreSQL.Roles.Dex
	}
	return roles
}

// dexHasDatabase reports whether Dex keeps its sessions in PostgreSQL (the
// chart's nullify.dex.database). Dex cannot sign in to a server with a cloud
// token.
func (v *chartValues) dexHasDatabase() bool {
	auth := v.PostgreSQL.External.Auth
	tokenAuth := v.UsesExternalPostgres() && auth != "" && auth != "password"
	return v.Identity.Mode == "dex" && v.Advanced.PostgreSQL.Roles.Dex != "" && !tokenAuth
}

// postgresGroups are the role passwords of the bundled PostgreSQL. With
// CloudNativePG the Secret is also the basic-auth Secret of the superuser:
// username is postgres and password is the owner-password value.
func postgresGroups(workloads map[string]string, cloudNativePG bool) []keyGroup {
	var extra []string
	for _, role := range workloads {
		key := role + "-password"
		if role != "" && !slices.Contains(postgresRoleKeys, key) && !slices.Contains(extra, key) {
			extra = append(extra, key)
		}
	}
	slices.Sort(extra)

	groups := make([]keyGroup, 0, len(postgresRoleKeys)+len(extra)+1)
	for _, key := range append(slices.Clone(postgresRoleKeys), extra...) {
		if key == "owner-password" && cloudNativePG {
			groups = append(groups, ownerCredentials())
			continue
		}
		groups = append(groups, randomKey(key, 32, alphanumeric))
	}
	return groups
}

// ownerCredentials is the owner-password key and the basic-auth keys of
// CloudNativePG, which hold the same password. An existing password is never
// changed: a password that differs from owner-password is a problem to fix.
func ownerCredentials() keyGroup {
	return keyGroup{keys: []string{"owner-password", "username", "password"}, make: func(existing map[string][]byte) (map[string][]byte, error) {
		password := existing["owner-password"]
		if len(password) == 0 {
			password = existing["password"]
		}
		if len(password) == 0 {
			generated, err := randomText(32, alphanumeric)
			if err != nil {
				return nil, err
			}
			password = []byte(generated)
		}
		return map[string][]byte{"owner-password": password, "username": []byte("postgres"), "password": password}, nil
	}}
}

// serviceNames are the DNS names of a Service in the cluster.
func serviceNames(values *chartValues, service, namespace string) []string {
	return []string{service, service + "." + namespace, service + "." + namespace + ".svc",
		service + "." + namespace + ".svc." + firstNonEmpty(values.Advanced.Jobs.ClusterDomain, "cluster.local")}
}

// minioNames are the DNS names of the MinIO certificate: its Service names
// and the public blob host.
func minioNames(values *chartValues, release, namespace string) []string {
	names := serviceNames(values, name(release, "minio"), namespace)
	if blob := firstNonEmpty(values.Ingress.Hosts["blob"], prefixed("blob.", values.Domain)); blob != "" {
		names = append(names, blob)
	}
	return names
}

// internalNames are the DNS names of the certificate that the internal servers
// share: their Service names, the Pod names of the git mirror shards, and
// localhost for a client in the Pod of the server (nullify.internalTLS).
func internalNames(values *chartValues, release, namespace string) []string {
	var names []string
	for _, component := range []string{"api", "pipelineworker", "ai-gateway", "vuln-database", "dex", "gitmirror-router", "alloy"} {
		names = append(names, serviceNames(values, name(release, component), namespace)...)
	}
	shard := serviceNames(values, name(release, "gitmirror-shard"), namespace)
	return append(names, "*."+shard[len(shard)-1], "localhost")
}

// temporalNames are the DNS names of the certificate of the bundled Temporal
// services: the frontend Service names that the clients check, and the
// internode name that the services check on each other (nullify.temporalTLS).
func temporalNames(values *chartValues, release, namespace string) []string {
	frontend := name(release, "temporal-frontend")
	return []string{
		frontend + "." + namespace + ".svc",
		frontend, frontend + "." + namespace,
		frontend + "." + namespace + ".svc." + firstNonEmpty(values.Advanced.Jobs.ClusterDomain, "cluster.local"),
		name(release, "temporal-internode") + "." + namespace + ".svc",
	}
}

func prefixed(prefix, domain string) string {
	if domain == "" {
		return ""
	}
	return prefix + domain
}

func randomKey(key string, length int, alphabet string) keyGroup {
	return keyGroup{keys: []string{key}, make: func(map[string][]byte) (map[string][]byte, error) {
		value, err := randomText(length, alphabet)
		return map[string][]byte{key: []byte(value)}, err
	}}
}

// randomText returns length characters of alphabet from crypto/rand.
func randomText(length int, alphabet string) (string, error) {
	limit := big.NewInt(int64(len(alphabet)))
	text := make([]byte, length)
	for i := range text {
		n, err := rand.Int(rand.Reader, limit)
		if err != nil {
			return "", fmt.Errorf("generate random text: %w", err)
		}
		text[i] = alphabet[n.Int64()]
	}
	return string(text), nil
}

// rsaKey is an RSA 4096 key in PKCS #1 PEM, the form Helm genPrivateKey
// "rsa" wrote before.
func rsaKey(key string) keyGroup {
	return keyGroup{keys: []string{key}, make: func(map[string][]byte) (map[string][]byte, error) {
		private, err := rsa.GenerateKey(rand.Reader, 4096)
		if err != nil {
			return nil, fmt.Errorf("generate %s: %w", key, err)
		}
		encoded, err := encodeRSAPrivateKeyPEM(private)
		return map[string][]byte{key: encoded}, err
	}}
}

// rsaPair is an RSA 4096 key in PKCS #1 PEM and its public key (PKIX PEM),
// for a signer that holds the private key and a verifier that holds only
// the public key.
func rsaPair(privateKey, publicKey string) keyGroup {
	generate := func() (*rsa.PrivateKey, error) { return rsa.GenerateKey(rand.Reader, 4096) }
	return keyPair(privateKey, publicKey, generate, parseRSAKeyPEM, encodeRSAPrivateKeyPEM)
}

// ed25519Pair is an Ed25519 private key (PKCS #8 PEM) and its public key
// (PKIX PEM).
func ed25519Pair(privateKey, publicKey string) keyGroup {
	generate := func() (ed25519.PrivateKey, error) {
		_, private, err := ed25519.GenerateKey(rand.Reader)
		return private, err
	}
	return keyPair(privateKey, publicKey, generate, parsePrivateKeyPEM, encodePrivateKeyPEM)
}

// keyPair is a private key and its public key. An existing private key gets
// its public half back.
func keyPair[K crypto.Signer](privateKey, publicKey string, generate func() (K, error), parse func([]byte) (K, error), encode func(K) ([]byte, error)) keyGroup {
	return keyGroup{keys: []string{privateKey, publicKey}, make: func(existing map[string][]byte) (map[string][]byte, error) {
		var private K
		var err error
		switch {
		case len(existing[privateKey]) > 0:
			if private, err = parse(existing[privateKey]); err != nil {
				return nil, fmt.Errorf("read %s: %w", privateKey, err)
			}
		case len(existing[publicKey]) > 0:
			return nil, fmt.Errorf("%w: %s exists without %s; delete %s to make a new pair", ErrSecretIncomplete, publicKey, privateKey, publicKey)
		default:
			if private, err = generate(); err != nil {
				return nil, fmt.Errorf("generate %s: %w", privateKey, err)
			}
		}

		encoded, err := encode(private)
		if err != nil {
			return nil, err
		}
		der, err := x509.MarshalPKIXPublicKey(private.Public())
		if err != nil {
			return nil, fmt.Errorf("encode %s: %w", publicKey, err)
		}
		return map[string][]byte{privateKey: encoded, publicKey: pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})}, nil
	}}
}

// serverCertificate is a self-signed CA (ca.crt) and a certificate of server
// for names (tls.crt, tls.key). tls.crt also has the CA after the certificate, so
// that the server sends the whole chain.
func serverCertificate(server string, names []string) keyGroup {
	group := certificateSet("nullify-"+server+"-ca", []string{"tls.crt", "tls.key", "ca.crt"},
		certificateLeaf{file: "tls", commonName: names[0], dnsNames: names, usage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	issue := group.make
	group.make = func(existing map[string][]byte) (map[string][]byte, error) {
		made, err := issue(existing)
		if err != nil {
			return nil, err
		}
		made["tls.crt"] = slices.Concat(made["tls.crt"], made["ca.crt"])
		return made, nil
	}
	return group
}

// temporalCertificates is the mTLS of the bundled Temporal: a CA (ca.crt,
// ca.key), the certificate of the services for names (tls.crt, tls.key; server
// and client use, as the services call each other) and the certificate of
// every client (client.crt, client.key).
func temporalCertificates(names []string, client string) keyGroup {
	return certificateSet("nullify-temporal-ca", []string{"tls.crt", "tls.key", "ca.crt", "ca.key", "client.crt", "client.key"},
		certificateLeaf{file: "tls", commonName: names[0], dnsNames: names, usage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}},
		certificateLeaf{file: "client", commonName: client, usage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
}

// certificateLeaf is one certificate of a certificateSet, which holds it as
// <file>.crt and <file>.key.
type certificateLeaf struct {
	file       string
	commonName string
	dnsNames   []string
	usage      []x509.ExtKeyUsage
}

// certificateSet is a self-signed CA and the certificates that it signs, all
// ECDSA P-256. keys are the keys of the Secret in the order that messages name
// them. The set holds the key of the CA only when keys has ca.key. A partial set
// cannot be completed without a rotation.
func certificateSet(caName string, keys []string, leaves ...certificateLeaf) keyGroup {
	return keyGroup{keys: keys, make: func(existing map[string][]byte) (map[string][]byte, error) {
		for _, key := range keys {
			if len(existing[key]) > 0 {
				return nil, fmt.Errorf("%w: it has %s but not every one of %s; delete the Secret to make new certificates", ErrSecretIncomplete, key, strings.Join(keys, ", "))
			}
		}

		start := time.Now().Add(-time.Hour)
		end := start.Add(time.Hour + certificateLife)
		ca := &x509.Certificate{
			Subject:   pkix.Name{CommonName: caName},
			NotBefore: start, NotAfter: end,
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
		}
		caKey, caCert, caKeyPEM, err := issueCertificate(ca, ca, nil)
		if err != nil {
			return nil, fmt.Errorf("make %s: %w", caName, err)
		}
		made := map[string][]byte{"ca.crt": caCert}
		if slices.Contains(keys, "ca.key") {
			made["ca.key"] = caKeyPEM
		}
		for _, leaf := range leaves {
			template := &x509.Certificate{
				Subject: pkix.Name{CommonName: leaf.commonName}, DNSNames: leaf.dnsNames,
				NotBefore: start, NotAfter: end,
				KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, ExtKeyUsage: leaf.usage,
			}
			if _, made[leaf.file+".crt"], made[leaf.file+".key"], err = issueCertificate(template, ca, caKey); err != nil {
				return nil, fmt.Errorf("make the certificate %s: %w", leaf.commonName, err)
			}
		}
		return made, nil
	}}
}

// issueCertificate makes an ECDSA P-256 key and signs template for it with
// signer, the key of parent. A nil signer signs template with the new key. It
// returns the key, and the certificate and the key as PEM.
func issueCertificate(template, parent *x509.Certificate, signer *ecdsa.PrivateKey) (key *ecdsa.PrivateKey, certPEM, keyPEM []byte, err error) {
	if template.SerialNumber, err = rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127)); err != nil {
		return nil, nil, nil, fmt.Errorf("generate a certificate serial number: %w", err)
	}
	if key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
		return nil, nil, nil, fmt.Errorf("generate a key: %w", err)
	}
	if signer == nil {
		signer = key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, key.Public(), signer)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("sign a certificate: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("encode a key: %w", err)
	}
	return key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), nil
}

// installID is a random RFC 4122 version 4 UUID.
func installID() (string, error) {
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		return "", fmt.Errorf("generate install-id: %w", err)
	}
	id[6] = id[6]&0x0f | 0x40
	id[8] = id[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", id[0:4], id[4:6], id[6:8], id[8:10], id[10:16]), nil
}

// clusterSecret is the part of a Secret that secrets init reads.
type clusterSecret struct {
	Type     string `json:"type"`
	Metadata struct {
		Labels          map[string]string `json:"labels"`
		Annotations     map[string]string `json:"annotations"`
		ResourceVersion string            `json:"resourceVersion"`
		OwnerReferences []struct {
			Kind string `json:"kind"`
			Name string `json:"name"`
		} `json:"ownerReferences"`
	} `json:"metadata"`
	Data map[string]string `json:"data"`
}

// readSecret reads a Secret of the release namespace. found is false when it
// does not exist.
func readSecret(ctx context.Context, k *kube, secretName string) (clusterSecret, map[string][]byte, bool, error) {
	var secret clusterSecret
	out, err := k.kubectlIn(ctx, "get", "secret", secretName, "--ignore-not-found", "-o", "json")
	if err != nil {
		return secret, nil, false, fmt.Errorf("read Secret %s: %w", secretName, err)
	}
	if len(strings.TrimSpace(string(out))) == 0 {
		return secret, nil, false, nil
	}
	if err := json.Unmarshal(out, &secret); err != nil {
		return secret, nil, false, fmt.Errorf("decode Secret %s: %w", secretName, err)
	}
	data := make(map[string][]byte, len(secret.Data))
	for key, encoded := range secret.Data {
		value, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			return secret, nil, false, fmt.Errorf("decode %s of Secret %s: %w", key, secretName, err)
		}
		data[key] = value
	}
	return secret, data, true, nil
}

// secretChange is what secrets init does to one owned Secret: create it,
// add the keys in added, or only add the keep annotations.
type secretChange struct {
	plan  secretPlan
	found bool
	empty bool
	added map[string][]byte
	patch bool
}

func (c secretChange) pending() bool {
	return !c.found || c.patch
}

// newEncryptionKeys returns the keys of encryptionKeys that the change makes.
func (c secretChange) newEncryptionKeys() []string {
	return slices.DeleteFunc(sortedKeys(c.added), func(key string) bool { return !slices.Contains(encryptionKeys, key) })
}

// newPreservedKeys returns the identity, signing, or bundled datastore keys
// that the change makes.
func (c secretChange) newPreservedKeys() []string {
	isDatastore := isBundledDatastoreSecret(c.plan.name)
	return slices.DeleteFunc(sortedKeys(c.added), func(key string) bool {
		if isDatastore {
			return false
		}
		return !slices.Contains(installedIdentityAndSigningKeys, key)
	})
}

func isBundledDatastoreSecret(secretName string) bool {
	return strings.HasSuffix(secretName, "-postgresql") || strings.HasSuffix(secretName, "-minio")
}

// checkLostKeys refuses to make new values of encryption, identity, signing,
// or bundled datastore keys that the installed release already uses: the
// Secret or the key was deleted, and new values cannot read stored credentials
// or match the installation identity. It accepts a key that the manifest of
// the installed release does not require (including optional: true mounts),
// because this chart is the first that requires it, and every key when
// replaceInstallation names the release. It reports whether the release is
// installed.
func checkLostKeys(ctx context.Context, k *kube, changes []secretChange, replaceInstallation string) (bool, error) {
	needsCheck := false
	for _, change := range changes {
		if len(change.newEncryptionKeys()) > 0 || len(change.newPreservedKeys()) > 0 {
			needsCheck = true
			break
		}
	}
	if !needsCheck {
		return false, nil
	}
	source, err := readInstalledKeySource(ctx, k)
	if err != nil || !source.installed || replaceInstallation == k.release {
		return source.installed, err
	}
	for _, change := range changes {
		if lost := source.lost(change.plan.name, change.newEncryptionKeys()); len(lost) > 0 {
			return true, lostKeysErrorFor(k, change.plan.name, lost)
		}
	}
	for _, change := range changes {
		preserved := change.newPreservedKeys()
		if len(preserved) == 0 {
			continue
		}
		if lost := source.lost(change.plan.name, preserved); len(lost) > 0 {
			return true, lostKeysErrorFor(k, change.plan.name, lost)
		}
		if len(source.requiredSecretKeys[change.plan.name]) > 0 || change.found {
			var identityLost []string
			for _, key := range []string{"install-id", usageSigningKeyName} {
				if slices.Contains(preserved, key) {
					identityLost = append(identityLost, key)
				}
			}
			if len(identityLost) > 0 {
				return true, lostKeysErrorFor(k, change.plan.name, identityLost)
			}
		}
		if isBundledDatastoreSecret(change.plan.name) && change.empty {
			return true, lostKeysErrorFor(k, change.plan.name, preserved)
		}
	}
	return true, nil
}

// installedKeySource holds the parsed manifest or operator facts of an
// installed release to determine which Secret keys it actively requires.
type installedKeySource struct {
	installed          bool
	objects            []map[string]any
	requiredSecretKeys map[string][]string
	failClosed         bool
}

func readInstalledKeySource(ctx context.Context, k *kube) (installedKeySource, error) {
	manifest, err := helmManifest(ctx, k)
	if errors.Is(err, errNoHelmRecord) {
		facts, err := readFacts(ctx, k)
		if errors.Is(err, errNoFacts) {
			return installedKeySource{}, nil
		}
		if err != nil {
			return installedKeySource{}, err
		}
		return installedKeySource{
			installed:          true,
			requiredSecretKeys: facts.RequiredSecretKeys,
			failClosed:         len(facts.RequiredSecretKeys) == 0,
		}, nil
	}
	if err != nil {
		return installedKeySource{}, fmt.Errorf("find out if release %s already uses the encryption keys: %w", k.release, err)
	}
	if strings.TrimSpace(string(manifest)) == "" {
		return installedKeySource{}, nil
	}
	objects, err := decodeManifest[map[string]any](string(manifest))
	if err != nil {
		return installedKeySource{}, fmt.Errorf("decode manifest of release %s: %w", k.release, err)
	}
	return installedKeySource{installed: true, objects: objects}, nil
}

func (s installedKeySource) lost(secretName string, missing []string) []string {
	if !s.installed || len(missing) == 0 {
		return nil
	}
	if s.failClosed {
		return slices.Clone(missing)
	}
	if len(s.requiredSecretKeys) > 0 {
		read := s.requiredSecretKeys[secretName]
		if secretName == "" {
			read = slices.Concat(slices.Collect(maps.Values(s.requiredSecretKeys))...)
		}
		return slices.DeleteFunc(slices.Clone(missing), func(key string) bool { return !slices.Contains(read, key) })
	}
	return slices.DeleteFunc(slices.Clone(missing), func(key string) bool { return !manifestReadsRequiredKey(s.objects, secretName, key) })
}

// manifestReadsRequiredKey reports whether any decoded Kubernetes manifest
// object non-optionally references key of secretName via secretKeyRef,
// secretRef, volume secret, or projected secret.
func manifestReadsRequiredKey(objects []map[string]any, secretName, key string) bool {
	for _, object := range objects {
		if object != nil && readsRequiredKey(object, secretName, key) {
			return true
		}
	}
	return false
}

func readsRequiredKey(value any, secretName, key string) bool {
	switch value := value.(type) {
	case []any:
		return slices.ContainsFunc(value, func(item any) bool { return readsRequiredKey(item, secretName, key) })
	case map[string]any:
		for field, child := range value {
			source, _ := child.(map[string]any)
			if source != nil && (field == "secret" || field == "secretRef" || field == "secretKeyRef") {
				named := secretName == "" || source["name"] == secretName || source["secretName"] == secretName
				if named && !isOptionalSecretSource(source) && sourceHasKey(source, key) {
					return true
				}
			}
			if readsRequiredKey(child, secretName, key) {
				return true
			}
		}
	}
	return false
}

func isOptionalSecretSource(source map[string]any) bool {
	optional, _ := source["optional"].(bool)
	return optional
}

// lostKeys returns the keys of missing that the installed release requires
// from secretName, and whether the release is installed. The manifest that
// helm keeps names them, or the facts of a release that helm does not know.
func lostKeys(ctx context.Context, k *kube, secretName string, missing []string) (bool, []string, error) {
	source, err := readInstalledKeySource(ctx, k)
	if err != nil {
		return false, nil, err
	}
	return source.installed, source.lost(secretName, missing), nil
}

// lostKeysFix is the fix of a check that finds lost encryption keys.
const lostKeysFix = "put the keys back from a backup: nullify selfhosted restore --from <backup> --secrets-key <key> --secrets-only --only-missing --apply. " +
	"Do not restart Pods until then: the Pods that run still have the old keys"

// refuseLostKeys refuses to stop the Pods of an installed release that lost
// encryption keys: the Pods that run hold the last copy of them.
func refuseLostKeys(ctx context.Context, k *kube, values *chartValues) error {
	for _, plan := range secretPlans(values, k.release, k.namespace) {
		if !plan.owned || len(plan.encryptionKeysMissing(nil)) == 0 {
			continue
		}
		_, data, _, err := readSecret(ctx, k, plan.name)
		if err != nil {
			return err
		}
		missing := plan.encryptionKeysMissing(data)
		if len(missing) == 0 {
			continue
		}
		_, lost, err := lostKeys(ctx, k, plan.name, missing)
		if err != nil {
			return err
		}
		if len(lost) > 0 {
			return fmt.Errorf("%w. No Pod was stopped", lostKeysErrorFor(k, plan.name, lost))
		}
	}
	return nil
}

// encryptionKeysMissing returns the encryption keys of the Secret that data
// lacks.
func (p secretPlan) encryptionKeysMissing(data map[string][]byte) []string {
	return slices.DeleteFunc(p.keys(), func(key string) bool {
		return !slices.Contains(encryptionKeys, key) || len(data[key]) > 0
	})
}

func lostKeysErrorFor(k *kube, secretName string, lost []string) error {
	return fmt.Errorf("%w: Secret %s of the installed release %s lacks %s. New keys cannot read the credentials that the release stored, so none were made. Fix: %s. "+
		"Without a backup, ask Nullify support before you restart a Pod. Only when the release never had this Secret, because helm ran before secrets init, "+
		"run nullify selfhosted secrets init --replace-installation %s --apply",
		ErrKeysLost, firstNonEmpty(secretName, name(k.release, "generated")), k.release, strings.Join(lost, ", "), lostKeysFix, k.release)
}

// planSecretsInit reads the Secrets of the release and returns the changes
// that secrets init makes to the owned Secrets, and the problems of every
// Secret that secrets init cannot fix. A Secret of the values in pending is
// one that the command makes before secrets init, so its absence is no
// problem. It changes nothing.
func planSecretsInit(ctx context.Context, k *kube, values *chartValues, pending []string) ([]secretChange, []string, error) {
	var changes []secretChange
	var incomplete []string
	for _, plan := range secretPlans(values, k.release, k.namespace) {
		secret, data, found, err := readSecret(ctx, k, plan.name)
		if err != nil {
			return nil, nil, err
		}

		if !plan.owned {
			switch problems := plan.problems(data); {
			case !found && slices.Contains(pending, plan.name):
			case !found:
				incomplete = append(incomplete, fmt.Sprintf("%s names Secret %s, which does not exist (keys %s)", plan.option, plan.name, strings.Join(plan.keys(), ", ")))
			case len(problems) > 0:
				incomplete = append(incomplete, fmt.Sprintf("Secret %s of %s: %s. Fix: %s", plan.name, plan.option, strings.Join(problems, "; "), addKeysFix(k, values, plan, data)))
			default:
				_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: Secret %s (%s) has every key\n", plan.name, plan.option)
			}
			continue
		}

		if found {
			if writer := secret.writer(k.release); writer != "" {
				if problems := plan.problems(data); len(problems) > 0 {
					incomplete = append(incomplete, fmt.Sprintf("Secret %s is managed by %s: %s. Fix: add the missing keys in %s so it does not overwrite them on refresh",
						plan.name, writer, strings.Join(problems, "; "), writer))
				} else {
					_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: Secret %s is managed by %s and has every key; kept as it is\n", plan.name, writer)
				}
				continue
			}
		}

		added, err := plan.missing(data)
		if err != nil {
			return nil, nil, err
		}
		merged := map[string][]byte{}
		maps.Copy(merged, data)
		maps.Copy(merged, added)
		for _, problem := range plan.problems(merged) {
			incomplete = append(incomplete, "Secret "+plan.name+": "+problem)
		}
		changes = append(changes, secretChange{plan: plan, found: found, empty: len(data) == 0, added: added, patch: needsPatch(secret, added, k.release)})
	}
	return changes, incomplete, nil
}

// initSecrets makes each owned Secret of the release that does not exist, adds
// the keys an owned Secret lacks and keeps every key that exists. It checks
// the Secrets that the values name and fails when one lacks a key.
func initSecrets(ctx context.Context, k *kube, values *chartValues) error {
	return initSecretsChecked(ctx, k, values, keyGuard{})
}

// keyGuard decides whether secrets init may make new encryption keys.
type keyGuard struct {
	// newKeys accepts new keys for a release that is not installed. Nil
	// accepts them.
	newKeys func(context.Context) error
	// replaceInstallation is --replace-installation. The name of the release
	// accepts new keys for an installed release that has lost its keys.
	replaceInstallation string
}

// initSecretsChecked is initSecrets for a release that may not be installed.
// It changes the install keys Secret last, and makes new encryption keys only
// when guard accepts them.
func initSecretsChecked(ctx context.Context, k *kube, values *chartValues, guard keyGuard) error {
	changes, incomplete, err := planSecretsInit(ctx, k, values, nil)
	if err != nil {
		return err
	}
	installed, err := checkLostKeys(ctx, k, changes, guard.replaceInstallation)
	if err != nil {
		return err
	}
	isKeys := func(change secretChange) bool {
		return change.plan.owned && change.plan.name == name(k.release, "generated")
	}
	changes = append(slices.DeleteFunc(slices.Clone(changes), isKeys), slices.DeleteFunc(changes, func(change secretChange) bool { return !isKeys(change) })...)

	for _, change := range changes {
		if guard.newKeys != nil && !installed && isKeys(change) && len(change.newEncryptionKeys()) > 0 {
			if err := guard.newKeys(ctx); err != nil {
				return err
			}
		}
		switch {
		case !change.found:
			if err := createSecret(ctx, k, change.plan, change.added); err != nil {
				return err
			}
			_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: created Secret %s with %d keys\n", change.plan.name, len(change.added))
		case change.pending():
			if err := patchSecret(ctx, k, change.plan.name, change.added); err != nil {
				return err
			}
			_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: Secret %s kept; added %s\n", change.plan.name, firstNonEmpty(strings.Join(sortedKeys(change.added), ", "), "only the keep annotations and the release labels"))
		default:
			_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: Secret %s has every key; kept as it is\n", change.plan.name)
		}
	}
	if len(incomplete) > 0 {
		return fmt.Errorf("%w: %s", ErrSecretIncomplete, strings.Join(incomplete, "; "))
	}
	if err := syncMinioCAConfigMap(ctx, k, values); err != nil {
		return err
	}
	return writeReadonlyURL(ctx, k, values)
}

// syncMinioCAConfigMap writes ConfigMap <release>-minio-ca with ca.crt from the
// MinIO TLS Secret when Gateway API fronts the bundled MinIO BackendTLSPolicy.
func syncMinioCAConfigMap(ctx context.Context, k *kube, values *chartValues) error {
	if values.ObjectStore.Mode != "internal" || !values.ObjectStore.Internal.TLS.Enabled || values.Ingress.Mode != "gateway" {
		return nil
	}
	secretName := firstNonEmpty(values.ObjectStore.Internal.TLS.ExistingSecret, name(k.release, "minio-tls"))
	_, data, found, err := readSecret(ctx, k, secretName)
	if err != nil {
		return err
	}
	if !found || len(data["ca.crt"]) == 0 {
		return nil
	}
	cmName := name(k.release, "minio-ca")
	labels, annotations := secretMetadata(k.release)
	manifest, err := json.Marshal(map[string]any{
		"apiVersion": "v1",
		"kind":       "ConfigMap",
		"metadata": map[string]any{
			"name":        cmName,
			"namespace":   k.namespace,
			"labels":      labels,
			"annotations": annotations,
		},
		"data": map[string]string{"ca.crt": string(data["ca.crt"])},
	})
	if err != nil {
		return fmt.Errorf("encode ConfigMap %s: %w", cmName, err)
	}
	if err := k.apply(ctx, manifest); err != nil {
		return fmt.Errorf("write ConfigMap %s: %w", cmName, err)
	}
	return nil
}

// secretLabels are the labels of every Secret and ConfigMap that the CLI
// makes for release. The release selector of uninstall-purge.sh and the CLI
// selector of export-secrets.sh match them, so a purge deletes them and a
// backup saves them.
func secretLabels(release string) map[string]string {
	return map[string]string{
		"app.kubernetes.io/part-of":    "nullify",
		"app.kubernetes.io/name":       "nullify",
		"app.kubernetes.io/instance":   release,
		"app.kubernetes.io/managed-by": cliManager,
	}
}

// cliManager is the app.kubernetes.io/managed-by label of the Secrets and
// ConfigMaps that the CLI makes, apart from those that helm manages.
const cliManager = "nullify-cli"

// secretsInitFix is the fix of a check that secrets init --apply resolves.
const secretsInitFix = "nullify selfhosted secrets init --apply"

// madeBySecretsInit turns a failed Secret check into a warning when secrets
// init, a later step of the same upgrade, resolves it.
func madeBySecretsInit(result checkResult) checkResult {
	if result.status == statusFail && result.remedy == remedySecretsInit {
		result.status = statusWarn
		result.detail += " (secrets init adds it after the backup)"
	}
	return result
}

// needsPatch reports whether an owned Secret of release lacks keys, or a label
// or an annotation of secretMetadata.
func needsPatch(secret clusterSecret, added map[string][]byte, release string) bool {
	labels, annotations := secretMetadata(release)
	return len(added) > 0 || !holds(secret.Metadata.Labels, labels) || !holds(secret.Metadata.Annotations, annotations)
}

// holds reports whether all has each value of wanted.
func holds(all, wanted map[string]string) bool {
	for key, value := range wanted {
		if all[key] != value {
			return false
		}
	}
	return true
}

// secretMetadata returns the labels and the annotations of every object that the
// CLI makes for release. helm keeps such an object, and Argo CD does not prune it.
func secretMetadata(release string) (map[string]string, map[string]string) {
	return secretLabels(release), map[string]string{
		keepAnnotation:        "keep",
		argoSyncAnnotation:    "Prune=false,Delete=false",
		argoCompareAnnotation: "IgnoreExtraneous",
	}
}

func encodeData(data map[string][]byte) map[string]string {
	encoded := make(map[string]string, len(data))
	for key, value := range data {
		encoded[key] = base64.StdEncoding.EncodeToString(value)
	}
	return encoded
}

// secretDataManifest is the JSON manifest of a Secret of plan with data.
func secretDataManifest(k *kube, plan secretPlan, data map[string][]byte) ([]byte, error) {
	labels, annotations := secretMetadata(k.release)
	maps.Copy(annotations, plan.annotations)
	manifest, err := json.Marshal(map[string]any{
		"apiVersion": "v1",
		"kind":       "Secret",
		"metadata":   map[string]any{"name": plan.name, "labels": labels, "annotations": annotations},
		"type":       plan.secretType,
		"data":       encodeData(data),
	})
	if err != nil {
		return nil, fmt.Errorf("encode Secret %s: %w", plan.name, err)
	}
	return manifest, nil
}

// createSecret creates the Secret from standard input, so no key reaches a
// command line or a last-applied annotation. flags are more flags of kubectl
// create.
func createSecret(ctx context.Context, k *kube, plan secretPlan, data map[string][]byte, flags ...string) error {
	manifest, err := secretDataManifest(k, plan, data)
	if err != nil {
		return err
	}
	if err := k.create(ctx, manifest, flags...); err != nil {
		return fmt.Errorf("create Secret %s: %w", plan.name, err)
	}
	return nil
}

// patchSecret adds keys and the keep annotations to an existing Secret with a
// merge patch, which leaves every other key as it is. The patch goes through
// a private file, so no key reaches a command line.
func patchSecret(ctx context.Context, k *kube, secretName string, added map[string][]byte) error {
	labels, annotations := secretMetadata(k.release)
	patch := map[string]any{"metadata": map[string]any{"labels": labels, "annotations": annotations}}
	if len(added) > 0 {
		patch["data"] = encodeData(added)
	}
	return mergePatchSecret(ctx, k, secretName, patch)
}

// mergePatchSecret applies a JSON merge patch to the Secret from a private
// file, so no key reaches a command line. A key with a null value is
// removed. flags are more flags of kubectl patch.
func mergePatchSecret(ctx context.Context, k *kube, secretName string, patch map[string]any, flags ...string) error {
	encoded, err := json.Marshal(patch)
	if err != nil {
		return fmt.Errorf("encode the patch of Secret %s: %w", secretName, err)
	}

	file, err := os.CreateTemp("", "nullify-secret-patch-*.json")
	if err != nil {
		return fmt.Errorf("write the patch of Secret %s: %w", secretName, err)
	}
	defer func() { _ = os.Remove(file.Name()) }()
	if _, err := file.Write(encoded); err != nil {
		_ = file.Close()
		return fmt.Errorf("write the patch of Secret %s: %w", secretName, err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("write the patch of Secret %s: %w", secretName, err)
	}

	args := append([]string{"patch", "secret", secretName, "--type", "merge", "--patch-file", file.Name()}, flags...)
	if _, err := k.kubectlIn(ctx, args...); err != nil {
		return fmt.Errorf("patch Secret %s: %w", secretName, err)
	}
	return nil
}

// checkSecretPlans checks that every Secret of secretPlans exists with every
// key. A Secret that the values name and that does not exist is reported by
// checkReferences.
func checkSecretPlans(ctx context.Context, k *kube, values *chartValues, r *report) {
	for _, plan := range secretPlans(values, k.release, k.namespace) {
		check := firstNonEmpty(plan.option, "Secret "+plan.name)
		secret, data, found, err := readSecret(ctx, k, plan.name)
		switch {
		case err != nil:
			r.fail(check, err.Error())
		case !found && plan.owned:
			fix, remedy := secretsFix(ctx, k, plan, nil)
			r.add(checkResult{check: check, status: statusFail, detail: "Secret " + plan.name + " does not exist", fix: fix, remedy: remedy})
		case !found:
		case len(plan.problems(data)) > 0:
			fix, remedy := addKeysFix(k, values, plan, data), remedyNone
			if plan.owned {
				if writer := secret.writer(k.release); writer != "" {
					fix = fmt.Sprintf("Secret %s is managed by %s: add the missing keys there so it does not overwrite them on refresh", plan.name, writer)
				} else {
					fix, remedy = secretsFix(ctx, k, plan, data)
				}
			}
			r.add(checkResult{check: check, status: statusFail, detail: "Secret " + plan.name + ": " + strings.Join(plan.problems(data), "; "), fix: fix, remedy: remedy})
		default:
			r.pass(check, fmt.Sprintf("Secret %s has the keys that the release needs", plan.name))
		}
	}
}

// addKeysFix returns the commands that add the keys that data lacks to a Secret of
// the customer. The values go through a file, not through the shell history.
func addKeysFix(k *kube, values *chartValues, plan secretPlan, data map[string][]byte) string {
	missing := slices.DeleteFunc(plan.keys(), func(key string) bool { return len(data[key]) > 0 })
	if values.dexHasDatabase() && slices.Equal(missing, []string{values.Advanced.PostgreSQL.Roles.Dex + "-password"}) {
		return dexPasswordFix(k, values, plan.name)
	}
	return "write the missing keys to a file as stringData: {<key>: <value>}, run " +
		k.kubectlHint("patch secret "+plan.name+" --type merge --patch-file <file>") + ", and delete the file"
}

// dexPasswordFix returns the commands that add the password of the role of Dex
// to a Secret of the operator.
func dexPasswordFix(k *kube, values *chartValues, secret string) string {
	role := values.Advanced.PostgreSQL.Roles.Dex
	patch := fmt.Sprintf(`patch secret %s --type merge --patch-file <(printf '{"data":{"%s-password":"%%s"}}' "$(printf %%s "$(cat <file with the password>)" | base64 | tr -d '\n')")`, secret, role)
	command := k.kubectlHint(patch) + " (in bash or zsh), and delete the file. Do it before the upgrade. After an upgrade, also run "
	restart := k.kubectlHint("rollout restart deployment/" + name(k.release, "dex"))
	if values.UsesExternalPostgres() && !values.PostgreSQL.External.Provision {
		return "create the role " + role + " and its database first (postgresql.external.provision is false), put the password of the role in a file, run " + command + restart
	}
	return "put a new password for the role " + role + " in a file, run " + command + "nullify selfhosted migrate up --apply, which makes the role, and then " + restart
}

// installedIdentityAndSigningKeys are non-encryption keys in <release>-generated
// that identify the installation or sign tokens/usage reports. Regenerating
// them on an already-installed release breaks licence matching or running
// workloads.
var installedIdentityAndSigningKeys = []string{
	"install-id",
	usageSigningKeyName,
	"service-auth-token",
	"ai-gateway-jwt-secret",
	"service-account-jwt-key",
	"ai-gateway-private.pem",
	"recipes-registry-private.pem",
	"gitmirror-signing-key",
	"gitmirror-signing-scope-key",
	"finding-feedback-signing-keys",
}

// installedPreservedKeysMissing returns identity, signing, or bundled datastore
// credential keys that data lacks and that must not be silently regenerated on
// an already-installed release.
func (p secretPlan) installedPreservedKeysMissing(data map[string][]byte) []string {
	isDatastore := strings.HasSuffix(p.name, "-postgresql") || strings.HasSuffix(p.name, "-minio")
	return slices.DeleteFunc(p.keys(), func(key string) bool {
		if len(data[key]) > 0 {
			return true
		}
		if isDatastore {
			return false
		}
		return !slices.Contains(installedIdentityAndSigningKeys, key)
	})
}

// secretsFix returns the fix of an owned Secret that has only data: secrets
// init, or a restore when the installed release already uses an encryption,
// identity, signing, or bundled datastore key that the Secret lacks.
func secretsFix(ctx context.Context, k *kube, plan secretPlan, data map[string][]byte) (string, remedy) {
	missing := plan.encryptionKeysMissing(data)
	preserved := plan.installedPreservedKeysMissing(data)
	if len(missing) == 0 && len(preserved) == 0 {
		return secretsInitFix, remedySecretsInit
	}
	source, err := readInstalledKeySource(ctx, k)
	if err != nil {
		return fmt.Sprintf("make no new keys yet: %v. Run the check again when the cluster answers", err), remedyNone
	}
	if len(source.lost(plan.name, missing)) > 0 {
		return lostKeysFix, remedyRestoreKeys
	}
	if len(source.lost(plan.name, preserved)) > 0 {
		return lostKeysFix, remedyRestoreKeys
	}
	if source.installed && (slices.Contains(preserved, "install-id") || slices.Contains(preserved, usageSigningKeyName) ||
		(isBundledDatastoreSecret(plan.name) && len(data) == 0)) {
		return lostKeysFix, remedyRestoreKeys
	}
	return secretsInitFix, remedySecretsInit
}

// releaseValues reads the values of the installed release, or of the install
// or upgrade that the -f files describe.
func releaseValues(ctx context.Context, k *kube, s *settings) (*chartValues, error) {
	record, err := k.installRecord(ctx)
	if err != nil {
		return nil, err
	}
	if record != recordNone && len(s.values) == 0 {
		values, _, err := installedValues(ctx, k)
		return values, err
	}
	chart, err := resolveChart(s.chart, s.version)
	if err != nil {
		return nil, err
	}
	return plannedRelease(ctx, k, s.releaseOptions(releaseOptions{}, chart), record == recordHelm)
}

func secretsCommand(s *settings) *cobra.Command {
	cmd := &cobra.Command{Use: "secrets", Short: "Make, list and rotate the Secrets that the release reads"}
	var apply bool
	var installKeyFile, replaceInstallation string
	initCmd := &cobra.Command{
		Use:   "init",
		Short: "Make the install keys and the bundled service credentials once; never change a key that exists",
		Long: "secrets init makes <release>-generated (the service token, encryption, wrapping and signing keys, the\n" +
			"install id and the usage signing key) and, for the bundled services, <release>-postgresql,\n" +
			"<release>-postgresql-tls, <release>-minio, <release>-minio-tls, <release>-temporal-tls and <release>-grafana,\n" +
			"and <release>-internal-tls for the TLS between the Pods. It adds only the keys a Secret lacks, never\n" +
			"changes a key that exists, and marks each Secret so that Helm and Argo CD keep it. A Secret that the values\n" +
			"name is yours: secrets init only checks its keys. It then writes <release>-postgres-readonly (key url),\n" +
			"the NULLIFY_POSTGRES_READONLY_URL of the read-only role for nullify context on an operator machine.\n" +
			"nullify selfhosted install and upgrade run it first. Without --apply it prints the Secrets it would make or\n" +
			"change and writes nothing.\n\n" +
			"For an air-gapped licence whose install key Nullify made, give the key file with --install-key-file and\n" +
			"the licence with --license: secrets init checks that the licence names that key, and writes the install id\n" +
			"of the licence and the key into <release>-generated before it makes the other keys.\n\n" +
			"With --apply and an external PostgreSQL, secrets init first asks the databases from a temporary Pod whether\n" +
			"another installation has data there, and then makes no keys: new keys cannot read the credentials in that\n" +
			"data. The Pod needs the database Secret and the image pull Secret (nullify selfhosted license pull-secret),\n" +
			"so make those first. It also makes no new encryption keys for an installed release that lost them.",
		Example: "  nullify selfhosted secrets init -f values.yaml\n" +
			"  nullify selfhosted secrets init -f values.yaml --apply\n" +
			"  nullify selfhosted secrets init -f values.yaml --license nullify-license.json --install-key-file install-key.pem --apply",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			k, err := s.kube(cmd)
			if err != nil {
				return err
			}
			cleanup, err := addSecretsInitLicenseValues(ctx, k, s)
			if err != nil {
				return err
			}
			defer cleanup()
			values, err := releaseValues(ctx, k, s)
			if err != nil {
				return err
			}
			if err := checkReleaseFree(ctx, k, time.Now()); err != nil {
				return err
			}
			var identity installIdentity
			generated := firstNonEmpty(values.Advanced.Secrets.GeneratedSecret, name(k.release, "generated"))
			if installKeyFile != "" {
				lic, err := s.localLicense()
				if err != nil {
					return err
				}
				claims := lic.claims
				if identity, err = readInstallKeyFile(installKeyFile, claims); err != nil {
					return err
				}
				_, _ = fmt.Fprintf(k.stderr, "licence %s names install %s and the install key with fingerprint %s\n",
					claims.ID, identity.ID, keyFingerprint(identity.Key.Public().(ed25519.PublicKey)))
			}
			if !apply {
				if identity.ID != "" {
					_, _ = fmt.Fprintf(k.stdout, "dry run: would write install id %s and its install key to Secret %s, unless it holds them\n", identity.ID, generated)
				}
				return previewSecretsInit(cmd, k, values, replaceInstallation)
			}
			if err := ensureNamespace(ctx, k); err != nil {
				return err
			}
			return underLease(ctx, k, operationSecretsInit, func(ctx context.Context) error {
				if identity.ID != "" {
					if err := seedInstallIdentity(ctx, k, generated, identity); err != nil {
						return err
					}
				}
				return initSecretsChecked(ctx, k, values, keyGuard{replaceInstallation: replaceInstallation, newKeys: func(ctx context.Context) error {
					return s.checkNewKeys(ctx, k, values, replaceInstallation)
				}})
			})
		},
	}
	initCmd.Flags().StringVar(&replaceInstallation, "replace-installation", "", replaceInstallationUsage+"; the release name accepts new keys for an installed release that never had them")
	initCmd.Flags().BoolVar(&apply, "apply", false, "make the Secrets (default: preview only)")
	initCmd.Flags().StringVar(&installKeyFile, "install-key-file", "", "PKCS #8 PEM install key that Nullify made for an air-gapped licence; needs --license")
	cmd.AddCommand(initCmd, secretsListCommand(s), secretsRotateCommand(s))
	return cmd
}

// checkNewKeys refuses new encryption keys for a release that is not
// installed when its external databases hold the data of another installation.
func (s *settings) checkNewKeys(ctx context.Context, k *kube, values *chartValues, replaceInstallation string) error {
	if !values.UsesExternalPostgres() {
		return nil
	}
	chart, err := resolveChart(s.chart, s.version)
	if err != nil {
		return err
	}
	return checkInstallDatabases(ctx, k, values, s.releaseOptions(releaseOptions{}, chart).installArgs(k.release), nil, replaceInstallation)
}

// addSecretsInitLicenseValues adds the values that the licence decides to the
// values files of secrets init, as nullify selfhosted install does, so that
// the chart renders with them on the Helm path. The licence is --license, else
// the licence Secret of the release. A value that the values files already set
// stays; a value that contradicts the licence is refused. It prints the values
// to add for helm, and returns a function that removes the added file.
func addSecretsInitLicenseValues(ctx context.Context, k *kube, s *settings) (func(), error) {
	nothing := func() {}
	if len(s.values) == 0 {
		return nothing, nil
	}
	claims, found, err := secretsInitLicense(ctx, k, s)
	if err != nil || !found {
		return nothing, err
	}
	settings, err := missingLicenseSettings(claims, s.values)
	if err != nil || len(settings) == 0 {
		return nothing, err
	}

	file, cleanup, err := writeLicenseValues(settings)
	if err != nil {
		return nothing, err
	}
	files := s.values
	s.values = append(slices.Clone(files), file)
	raw, err := yaml.Marshal(licenseValues(settings))
	if err != nil {
		cleanup()
		s.values = files
		return nothing, fmt.Errorf("encode the licence values: %w", err)
	}
	_, _ = fmt.Fprintf(k.stderr, "nullify selfhosted: licence %s decides these values, which the values files do not set; add them to the values of helm upgrade:\n%s",
		claims.ID, raw)
	return func() {
		s.values = files
		cleanup()
	}, nil
}

// secretsInitLicense returns the claims of --license, else of the licence
// Secret of the release when it exists.
func secretsInitLicense(ctx context.Context, k *kube, s *settings) (LicenseClaims, bool, error) {
	if s.g.license != "" {
		lic, err := s.localLicense()
		return lic.claims, err == nil, err
	}
	secret := firstNonEmpty(valuesSettingOrEmpty(s.values, []string{"license", "existingSecret"}), name(k.release, "license"))
	_, data, found, err := readSecret(ctx, k, secret)
	if err != nil || !found || len(data[licenseSecretKey]) == 0 {
		return LicenseClaims{}, false, err
	}
	bundle, err := parseLicenseBundle(data[licenseSecretKey])
	if err != nil {
		return LicenseClaims{}, false, err
	}
	claims, err := bundle.claims()
	return claims, err == nil, err
}

func valuesSettingOrEmpty(files []string, path []string) string {
	value, _ := valuesSetting(files, path)
	return value
}

// missingLicenseSettings returns the settings that the licence decides and
// the values files do not set. It refuses a values file that sets one to
// another value.
func missingLicenseSettings(claims LicenseClaims, files []string) ([]licenseSetting, error) {
	settings, err := licenseSettings(claims)
	if err != nil {
		return nil, err
	}
	if err := checkLicenseSettings(settings, files, nil); err != nil {
		return nil, err
	}
	var missing []licenseSetting
	for _, setting := range settings {
		if _, set := valuesSetting(files, setting.path); !set {
			missing = append(missing, setting)
		}
	}
	return missing, nil
}

// SecretsInitPlan is the data of secrets init without --apply.
type SecretsInitPlan struct {
	Apply           bool     `json:"apply"`
	Namespace       string   `json:"namespace"`
	CreateNamespace bool     `json:"createNamespace"`
	Secrets         []string `json:"secrets"`
}

// previewSecretsInit prints the Secrets that secrets init --apply would make
// or change, and fails when secrets init would refuse. It changes nothing.
func previewSecretsInit(cmd *cobra.Command, k *kube, values *chartValues, replaceInstallation string) error {
	ctx := cmd.Context()
	plan := SecretsInitPlan{Namespace: k.namespace, Secrets: []string{}}
	exists, err := namespaceExists(ctx, k, k.namespace)
	if err != nil {
		return err
	}
	if !exists {
		plan.CreateNamespace = true
		_, _ = fmt.Fprintf(k.stdout, "dry run: would create namespace %s\n", k.namespace)
	}
	names, _, err := printSecretsPlan(ctx, k, values, nil, replaceInstallation)
	plan.Secrets = append(plan.Secrets, names...)
	setData(k.stdout, plan)
	if err != nil {
		_, _ = fmt.Fprintln(k.stdout, "dry run: secrets init would stop here; nothing changed")
		return err
	}
	_, _ = fmt.Fprintln(k.stdout, "dry run: nothing changed. Run the same command with --apply to make the Secrets")
	return nil
}
