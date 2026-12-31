package operator

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestSecretPlans(t *testing.T) {
	type planSummary struct {
		Name, Option, Type string
		Owned              bool
		Keys               []string
	}
	generatedKeyNames := []string{
		"service-auth-token", "sandbox-guest-key", "task-token-key", "ai-gateway-jwt-secret", "job-token-key", "integrations-encryption-key", "package-registry-encryption-key",
		"cloud-connections-encryption-key", "threat-destinations-encryption-key", "oidc-client-secret", "vulndb-operator-verify",
		"vulndb-research-verify", "vulndb-analyzer-write-verify", "vulndb-discovery-leads-verify", "wrapping-key-k1",
		"gitmirror-signing-scope-key", "gitmirror-signing-key", "finding-feedback-signing-keys", "service-account-jwt-key", "ai-gateway-private.pem",
		"ai-gateway-public.pem", "recipes-registry-private.pem", "recipes-registry-public.pem", "install-id", "usage-signing-key.pem",
	}
	generated := planSummary{Name: "acme-generated", Type: "Opaque", Owned: true, Keys: generatedKeyNames}
	tests := []struct {
		name   string
		values string
		want   []planSummary
	}{
		{name: "external services need the install keys only",
			values: `{"postgresql":{"mode":"external"},"objectStore":{"mode":"external"},"observability":{"mode":"otlp"}}`,
			want:   []planSummary{generated}},
		{name: "bundled services and per-workload roles",
			values: `{"postgresql":{"mode":"internal","internal":{"tls":{"enabled":true}}},"objectStore":{"mode":"internal","internal":{"tls":{"enabled":true}}},"observability":{"mode":"bundled"},
				"advanced":{"postgresql":{"roles":{"workloads":{"pkgfirewall":"nullify_pkgfirewall","api":"nullify_api","jobs":""}}}}}`,
			want: []planSummary{generated,
				{Name: "acme-postgresql", Type: "Opaque", Owned: true, Keys: []string{"owner-password", "app-password", "readonly-password", "vulndb-app-password",
					"vulndb-readonly-password", "temporal-password", "nullify_api-password", "nullify_pkgfirewall-password"}},
				{Name: "acme-postgresql-tls", Type: "kubernetes.io/tls", Owned: true, Keys: []string{"tls.crt", "tls.key", "ca.crt"}},
				{Name: "acme-minio", Type: "Opaque", Owned: true, Keys: []string{"access-key-id", "secret-access-key"}},
				{Name: "acme-minio-tls", Type: "kubernetes.io/tls", Owned: true, Keys: []string{"tls.crt", "tls.key", "ca.crt"}},
				{Name: "acme-grafana", Type: "Opaque", Owned: true, Keys: []string{"admin-user", "admin-password", "alert-status-token"}},
			}},
		{name: "TLS between the Pods", values: `{"postgresql":{"mode":"external"},"objectStore":{"mode":"external"},"observability":{"mode":"otlp"},"advanced":{"internalTLS":{"enabled":true,"certificates":"secrets"}}}`,
			want: []planSummary{generated, {Name: "acme-internal-tls", Type: "kubernetes.io/tls", Owned: true, Keys: []string{"tls.crt", "tls.key", "ca.crt"}}}},
		{name: "TLS between the Pods with a certificate of the operator",
			values: `{"postgresql":{"mode":"external"},"objectStore":{"mode":"external"},"observability":{"mode":"otlp"},"advanced":{"internalTLS":{"enabled":true,"certificates":"secrets","existingSecret":"corp-tls"}}}`,
			want:   []planSummary{generated, {Name: "corp-tls", Option: "advanced.internalTLS.existingSecret", Type: "kubernetes.io/tls", Keys: []string{"tls.crt", "tls.key", "ca.crt"}}}},
		{name: "TLS between the Pods from cert-manager", values: `{"postgresql":{"mode":"external"},"objectStore":{"mode":"external"},"observability":{"mode":"otlp"},"advanced":{"internalTLS":{"enabled":true,"certificates":"certManager"}}}`,
			want: []planSummary{generated}},
		{name: "the git mirror runtime parameter writer role gets a password",
			values: `{"postgresql":{"mode":"internal"},"objectStore":{"mode":"external"},"observability":{"mode":"otlp"},
				"advanced":{"gitmirror":{"enabled":true},"postgresql":{"roles":{"runtimeParamWriter":"nullify_params_writer","workloads":{"api":"nullify_api"}}}}}`,
			want: []planSummary{generated,
				{Name: "acme-postgresql", Type: "Opaque", Owned: true, Keys: []string{"owner-password", "app-password", "readonly-password", "vulndb-app-password",
					"vulndb-readonly-password", "temporal-password", "nullify_api-password", "nullify_params_writer-password"}},
			}},
		{name: "the Dex owner and the package firewall gateway get a password",
			values: `{"postgresql":{"mode":"internal"},"objectStore":{"mode":"external"},"observability":{"mode":"otlp"},"identity":{"mode":"dex"},"features":{"packageFirewall":true},
				"advanced":{"postgresql":{"roles":{"dex":"nullify_dex","pkgfirewallGateway":"nullify_gateway"}}}}`,
			want: []planSummary{generated,
				{Name: "acme-postgresql", Type: "Opaque", Owned: true, Keys: []string{"owner-password", "app-password", "readonly-password", "vulndb-app-password",
					"vulndb-readonly-password", "temporal-password", "nullify_dex-password", "nullify_gateway-password"}},
			}},
		{name: "OIDC sign-in needs no Dex password",
			values: `{"postgresql":{"mode":"external","external":{"existingSecret":"corp-pg"}},"objectStore":{"mode":"external"},"observability":{"mode":"otlp"},"identity":{"mode":"oidc"},
				"advanced":{"postgresql":{"roles":{"dex":"nullify_dex"}}}}`,
			want: []planSummary{generated}},
		{name: "the Secret of an external PostgreSQL holds the Dex password",
			values: `{"postgresql":{"mode":"external","external":{"auth":"password","existingSecret":"corp-pg"}},"objectStore":{"mode":"external"},"observability":{"mode":"otlp"},"identity":{"mode":"dex"},
				"advanced":{"postgresql":{"roles":{"dex":"nullify_dex"}}}}`,
			want: []planSummary{generated,
				{Name: "corp-pg", Option: "postgresql.external.existingSecret", Keys: []string{"nullify_dex-password"}},
			}},
		{name: "Dex cannot sign in with a cloud token",
			values: `{"postgresql":{"mode":"external","external":{"auth":"rdsIam","existingSecret":"corp-pg"}},"objectStore":{"mode":"external"},"observability":{"mode":"otlp"},"identity":{"mode":"dex"},
				"advanced":{"postgresql":{"roles":{"dex":"nullify_dex"}}}}`,
			want: []planSummary{generated}},
		{name: "bundled Temporal with certificates from secrets init",
			values: `{"postgresql":{"mode":"external"},"objectStore":{"mode":"external"},"observability":{"mode":"otlp"},
				"advanced":{"temporal":{"mode":"bundled","bundled":{"tls":{"enabled":true,"certificates":"secrets"}}}}}`,
			want: []planSummary{generated,
				{Name: "acme-temporal-tls", Type: "kubernetes.io/tls", Owned: true, Keys: []string{"tls.crt", "tls.key", "ca.crt", "ca.key", "client.crt", "client.key"}},
			}},
		{name: "bundled Temporal with certificates from cert-manager",
			values: `{"postgresql":{"mode":"external"},"objectStore":{"mode":"external"},"observability":{"mode":"otlp"},
				"advanced":{"temporal":{"mode":"bundled","bundled":{"tls":{"enabled":true,"certificates":"certManager"}}}}}`,
			want: []planSummary{generated}},
		{name: "Secrets that the values name are checked, not made",
			values: `{"postgresql":{"mode":"cloudnativepg","cloudnativepg":{"existingSecret":"corp-pg"}},"objectStore":{"mode":"internal","internal":{"existingSecret":"corp-minio","tls":{"enabled":false}}},
				"observability":{"mode":"bundled"},"advanced":{"secrets":{"generatedSecret":"corp-keys"},"observability":{"bundled":{"grafana":{"adminSecret":"corp-grafana"}}}}}`,
			want: []planSummary{
				{Name: "corp-keys", Option: "advanced.secrets.generatedSecret", Type: "Opaque", Keys: generatedKeyNames},
				{Name: "corp-pg", Option: "postgresql.cloudnativepg.existingSecret", Type: "Opaque", Keys: []string{"owner-password", "username", "password", "app-password", "readonly-password", "vulndb-app-password",
					"vulndb-readonly-password", "temporal-password"}},
				{Name: "corp-minio", Option: "objectStore.internal.existingSecret", Type: "Opaque", Keys: []string{"access-key-id", "secret-access-key"}},
				{Name: "corp-grafana", Option: "advanced.observability.bundled.grafana.adminSecret", Type: "Opaque", Keys: []string{"admin-user", "admin-password", "alert-status-token"}},
			}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			values, err := decodeValues(mustMap(t, tt.values))
			require.NoError(t, err)

			var got []planSummary
			for _, plan := range secretPlans(values, "acme", "nullify") {
				got = append(got, planSummary{Name: plan.name, Option: plan.option, Type: plan.secretType, Owned: plan.owned, Keys: plan.keys()})
			}
			require.Equal(t, tt.want, got)
		})
	}
}

func TestSecretPlanMissing(t *testing.T) {
	_, private, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	privatePEM, err := encodePrivateKeyPEM(private)
	require.NoError(t, err)

	minio := secretPlan{name: "acme-minio-tls", groups: []keyGroup{
		serverCertificate("minio", []string{"acme-minio"}),
		randomKey("access-key-id", 20, alphanumeric),
	}}
	gateway := secretPlan{name: "acme-generated", groups: []keyGroup{ed25519Pair("ai-gateway-private.pem", "ai-gateway-public.pem")}}
	registry := secretPlan{name: "acme-generated", groups: []keyGroup{rsaPair("recipes-registry-private.pem", "recipes-registry-public.pem")}}
	rsaPrivate, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	rsaPrivatePEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsaPrivate)})
	tests := []struct {
		name      string
		plan      secretPlan
		existing  map[string][]byte
		wantAdded []string
		wantErr   error
	}{
		{name: "an empty Secret gets every key", plan: minio, existing: map[string][]byte{},
			wantAdded: []string{"access-key-id", "ca.crt", "tls.crt", "tls.key"}},
		{name: "existing keys are kept", plan: minio,
			existing:  map[string][]byte{"access-key-id": []byte("KEEP"), "tls.crt": []byte("a"), "tls.key": []byte("b"), "ca.crt": []byte("c")},
			wantAdded: []string{}},
		{name: "a partial certificate is not completed", plan: minio,
			existing: map[string][]byte{"tls.crt": []byte("a")}, wantAdded: []string{}, wantErr: ErrSecretIncomplete},
		{name: "an existing private key gets its public half", plan: gateway,
			existing: map[string][]byte{"ai-gateway-private.pem": privatePEM}, wantAdded: []string{"ai-gateway-public.pem"}},
		{name: "a public key without its private key is not replaced", plan: gateway,
			existing: map[string][]byte{"ai-gateway-public.pem": []byte("p")}, wantAdded: []string{}, wantErr: ErrSecretIncomplete},
		{name: "an existing RSA private key gets its public half", plan: registry,
			existing: map[string][]byte{"recipes-registry-private.pem": rsaPrivatePEM}, wantAdded: []string{"recipes-registry-public.pem"}},
		{name: "an RSA public key without its private key is not replaced", plan: registry,
			existing: map[string][]byte{"recipes-registry-public.pem": []byte("p")}, wantAdded: []string{}, wantErr: ErrSecretIncomplete},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			added, err := tt.plan.missing(tt.existing)
			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantAdded, sortedKeys(added))
		})
	}
}

// TestServerCertificateHoldsItsChain verifies the certificate of the internal
// servers with only what the servers send.
func TestServerCertificateHoldsItsChain(t *testing.T) {
	data, err := serverCertificate("internal", internalNames(&chartValues{}, "acme", "nullify")).make(map[string][]byte{})
	require.NoError(t, err)
	roots := x509.NewCertPool()
	require.True(t, roots.AppendCertsFromPEM(data["tls.crt"]))
	block, _ := pem.Decode(data["tls.crt"])
	cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)

	for _, host := range []string{"acme-api", "acme-pipelineworker.nullify", "acme-ai-gateway.nullify.svc", "acme-vuln-database.nullify.svc.cluster.local",
		"acme-dex.nullify.svc", "acme-gitmirror-router", "acme-alloy.nullify.svc", "acme-gitmirror-shard-0.acme-gitmirror-shard.nullify.svc.cluster.local", "localhost"} {
		_, err := cert.Verify(x509.VerifyOptions{Roots: roots, DNSName: host, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
		require.NoError(t, err, host)
	}
}

func TestTemporalCertificatesChainToTheirCA(t *testing.T) {
	names := temporalNames(&chartValues{}, "acme", "nullify")
	data, err := temporalCertificates(names, "acme-temporal-client").make(map[string][]byte{})
	require.ErrorIs(t, err, nil)
	roots := x509.NewCertPool()
	require.True(t, roots.AppendCertsFromPEM(data["ca.crt"]))
	tests := []struct {
		name    string
		cert    string
		dnsName string
		usage   x509.ExtKeyUsage
	}{
		{name: "the clients reach the frontend", cert: "tls.crt", dnsName: "acme-temporal-frontend.nullify.svc", usage: x509.ExtKeyUsageServerAuth},
		{name: "the services reach each other", cert: "tls.crt", dnsName: "acme-temporal-internode.nullify.svc", usage: x509.ExtKeyUsageServerAuth},
		{name: "a service calls another service", cert: "tls.crt", usage: x509.ExtKeyUsageClientAuth},
		{name: "a client calls the frontend", cert: "client.crt", usage: x509.ExtKeyUsageClientAuth},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			block, _ := pem.Decode(data[tt.cert])
			cert, err := x509.ParseCertificate(block.Bytes)
			require.ErrorIs(t, err, nil)

			_, err = cert.Verify(x509.VerifyOptions{Roots: roots, DNSName: tt.dnsName, KeyUsages: []x509.ExtKeyUsage{tt.usage}})

			require.ErrorIs(t, err, nil)
		})
	}
}

func TestCloudNativePGOwnerCredentials(t *testing.T) {
	values, err := decodeValues(mustMap(t, `{"postgresql":{"mode":"cloudnativepg"}}`))
	require.NoError(t, err)
	plan := secretPlans(values, "acme", "nullify")[1]
	tests := []struct {
		name         string
		existing     map[string][]byte
		wantAdded    []string
		wantUsername string
		wantProblems []string
	}{
		{name: "a new Secret holds one password twice", existing: map[string][]byte{},
			wantAdded: []string{"app-password", "owner-password", "password", "readonly-password", "temporal-password", "username",
				"vulndb-app-password", "vulndb-readonly-password"}, wantUsername: "postgres"},
		{name: "an existing owner password becomes the basic-auth password",
			existing: map[string][]byte{"owner-password": []byte("owner"), "app-password": []byte("a"), "readonly-password": []byte("r"),
				"vulndb-app-password": []byte("va"), "vulndb-readonly-password": []byte("vr"), "temporal-password": []byte("t")},
			wantAdded: []string{"password", "username"}, wantUsername: "postgres"},
		{name: "a password that differs is reported, not changed",
			existing: map[string][]byte{"owner-password": []byte("owner"), "username": []byte("postgres"), "password": []byte("other"),
				"app-password": []byte("a"), "readonly-password": []byte("r"), "vulndb-app-password": []byte("va"),
				"vulndb-readonly-password": []byte("vr"), "temporal-password": []byte("t")},
			wantAdded:    []string{},
			wantProblems: []string{"the password key differs from the owner-password key: set password to the value of owner-password"}},
		{name: "an unknown superuser username is reported, not changed",
			existing: map[string][]byte{"owner-password": []byte("owner"), "username": []byte("other"), "password": []byte("owner"),
				"app-password": []byte("a"), "readonly-password": []byte("r"), "vulndb-app-password": []byte("va"),
				"vulndb-readonly-password": []byte("vr"), "temporal-password": []byte("t")},
			wantAdded:    []string{},
			wantProblems: []string{"the username key must be postgres: set username to postgres"}},
		{name: "legacy nullify_owner username on an owned Secret is migrated to postgres",
			existing: map[string][]byte{"owner-password": []byte("owner"), "username": []byte("nullify_owner"), "password": []byte("owner"),
				"app-password": []byte("a"), "readonly-password": []byte("r"), "vulndb-app-password": []byte("va"),
				"vulndb-readonly-password": []byte("vr"), "temporal-password": []byte("t")},
			wantAdded:    []string{"username"},
			wantUsername: "postgres"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			added, err := plan.missing(tt.existing)
			require.ErrorIs(t, err, nil)
			require.Equal(t, tt.wantAdded, sortedKeys(added))
			require.Equal(t, tt.wantUsername, string(added["username"]))

			merged := map[string][]byte{}
			maps.Copy(merged, tt.existing)
			maps.Copy(merged, added)
			require.Equal(t, tt.wantProblems, plan.problems(merged))
		})
	}
}

func TestSecretKeyFormats(t *testing.T) {
	values, err := decodeValues(mustMap(t, `{"domain":"nullify.acme.example","postgresql":{"mode":"internal","internal":{"tls":{"enabled":true}}},"objectStore":{"mode":"internal","internal":{"tls":{"enabled":true}}},
		"observability":{"mode":"bundled"},"advanced":{"jobs":{"clusterDomain":"cluster.local"}}}`))
	require.NoError(t, err)
	data := map[string][]byte{}
	for _, plan := range secretPlans(values, "acme", "nullify") {
		added, err := plan.missing(map[string][]byte{})
		require.NoError(t, err)
		for key, value := range added {
			data[plan.name+"/"+key] = value
		}
	}
	alphanumericOf := func(length int) func([]byte) error {
		pattern := regexp.MustCompile(fmt.Sprintf("^[A-Za-z0-9]{%d}$", length))
		return func(value []byte) error {
			return matches(pattern, value)
		}
	}
	tests := []struct {
		key   string
		check func([]byte) error
	}{
		{key: "acme-generated/service-auth-token", check: alphanumericOf(48)},
		{key: "acme-generated/job-token-key", check: alphanumericOf(48)},
		{key: "acme-generated/sandbox-guest-key", check: func(value []byte) error { return matches(guestKeyPattern, value) }},
		{key: "acme-generated/integrations-encryption-key", check: alphanumericOf(32)},
		{key: "acme-generated/oidc-client-secret", check: alphanumericOf(40)},
		{key: "acme-generated/wrapping-key-k1", check: func(value []byte) error {
			return decodedLength(value, 32)
		}},
		{key: "acme-generated/gitmirror-signing-scope-key", check: func(value []byte) error {
			return decodedLength(value, 32)
		}},
		{key: "acme-generated/gitmirror-signing-key", check: alphanumericOf(64)},
		{key: "acme-generated/finding-feedback-signing-keys", check: func(value []byte) error {
			var keys struct {
				Current string            `json:"current"`
				Keys    map[string]string `json:"keys"`
			}
			if err := json.Unmarshal(value, &keys); err != nil {
				return err
			}
			return matches(regexp.MustCompile("^k1 [a-z0-9]{64}$"), []byte(keys.Current+" "+keys.Keys["k1"]))
		}},
		{key: "acme-generated/service-account-jwt-key", check: parseRSA},
		{key: "acme-generated/ai-gateway-private.pem", check: func(value []byte) error {
			_, err := parsePrivateKeyPEM(value)
			return err
		}},
		{key: "acme-generated/ai-gateway-public.pem", check: func(value []byte) error {
			block, _ := pem.Decode(value)
			if block == nil || block.Type != "PUBLIC KEY" {
				return fmt.Errorf("no PUBLIC KEY block")
			}
			_, err := x509.ParsePKIXPublicKey(block.Bytes)
			return err
		}},
		{key: "acme-generated/recipes-registry-private.pem", check: parseRSA},
		{key: "acme-generated/recipes-registry-public.pem", check: func(value []byte) error {
			block, _ := pem.Decode(value)
			if block == nil || block.Type != "PUBLIC KEY" {
				return fmt.Errorf("no PUBLIC KEY block")
			}
			_, err := x509.ParsePKIXPublicKey(block.Bytes)
			return err
		}},
		{key: "acme-generated/install-id", check: func(value []byte) error {
			return matches(regexp.MustCompile("^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"), value)
		}},
		{key: "acme-generated/usage-signing-key.pem", check: func(value []byte) error {
			_, err := parsePrivateKeyPEM(value)
			return err
		}},
		{key: "acme-postgresql/readonly-password", check: alphanumericOf(32)},
		{key: "acme-minio/access-key-id", check: alphanumericOf(20)},
		{key: "acme-minio/secret-access-key", check: alphanumericOf(40)},
		{key: "acme-postgresql-tls/tls.crt", check: func(value []byte) error {
			return verifyServer(value, data["acme-postgresql-tls/ca.crt"], []string{"acme-postgresql", "acme-postgresql.nullify",
				"acme-postgresql.nullify.svc", "acme-postgresql.nullify.svc.cluster.local"})
		}},
		{key: "acme-minio-tls/tls.crt", check: func(value []byte) error {
			return verifyServer(value, data["acme-minio-tls/ca.crt"], []string{"acme-minio", "acme-minio.nullify", "acme-minio.nullify.svc",
				"acme-minio.nullify.svc.cluster.local", "blob.nullify.acme.example"})
		}},
		{key: "acme-grafana/admin-user", check: func(value []byte) error { return matches(regexp.MustCompile("^admin$"), value) }},
		{key: "acme-grafana/admin-password", check: alphanumericOf(32)},
	}
	for _, tt := range tests {
		t.Run(tt.key, func(t *testing.T) {
			require.NoError(t, tt.check(data[tt.key]))
		})
	}
}

func matches(pattern *regexp.Regexp, value []byte) error {
	if !pattern.Match(value) {
		return fmt.Errorf("%q does not match %s", value, pattern)
	}
	return nil
}

func decodedLength(value []byte, length int) error {
	decoded, err := base64.StdEncoding.DecodeString(string(value))
	if err != nil {
		return err
	}
	if len(decoded) != length {
		return fmt.Errorf("%d bytes, want %d", len(decoded), length)
	}
	return nil
}

func parseRSA(value []byte) error {
	block, _ := pem.Decode(value)
	if block == nil || block.Type != "RSA PRIVATE KEY" {
		return fmt.Errorf("no RSA PRIVATE KEY block")
	}
	key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		return err
	}
	if key.N.BitLen() != 4096 {
		return fmt.Errorf("%d bits, want 4096", key.N.BitLen())
	}
	return nil
}

func verifyServer(certificate, ca []byte, names []string) error {
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return fmt.Errorf("ca.crt holds no certificate")
	}
	block, _ := pem.Decode(certificate)
	if block == nil {
		return fmt.Errorf("tls.crt holds no certificate")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return err
	}
	for _, dnsName := range names {
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: dnsName}); err != nil {
			return fmt.Errorf("%s: %w", dnsName, err)
		}
	}
	return nil
}

func TestNeedsPatch(t *testing.T) {
	labels, annotations := secretMetadata("nullify")
	otherLabels, _ := secretMetadata("other")
	tests := []struct {
		name        string
		labels      map[string]string
		annotations map[string]string
		added       map[string][]byte
		want        bool
	}{
		{name: "a complete Secret", labels: labels, annotations: annotations, want: false},
		{name: "a Secret with only the part-of label", labels: map[string]string{"app.kubernetes.io/part-of": "nullify"}, annotations: annotations, want: true},
		{name: "a Secret with the labels of another release", labels: otherLabels, annotations: annotations, want: true},
		{name: "a Secret without annotations", labels: labels, want: true},
		{name: "a Secret that Argo CD can prune", labels: labels, annotations: map[string]string{keepAnnotation: "keep"}, want: true},
		{name: "a Secret that lacks a key", labels: labels, annotations: annotations, added: map[string][]byte{"k": []byte("v")}, want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var secret clusterSecret
			secret.Metadata.Labels, secret.Metadata.Annotations = tt.labels, tt.annotations

			require.Equal(t, tt.want, needsPatch(secret, tt.added, "nullify"))
		})
	}
}

// TestArgoCDKeepsTheObjectsOfTheCLI reads the manifests of the objects that have
// the instance label, by which Argo CD can find them.
func TestArgoCDKeepsTheObjectsOfTheCLI(t *testing.T) {
	secret := func(t *testing.T, _ *kube) []byte {
		manifest, err := secretDataManifest(testKube(), secretPlan{name: "nullify-generated", annotations: map[string]string{"a": "b"}}, nil)
		require.NoError(t, err)
		return manifest
	}
	setup := func(t *testing.T, _ *kube) []byte {
		return mustJSON(t, secretManifest(secretSpec{name: "nullify-setup"}, nil, "nullify"))
	}
	written := func(write func(context.Context, *kube) error) func(*testing.T, *kube) []byte {
		return func(t *testing.T, k *kube) []byte {
			require.NoError(t, write(t.Context(), k))
			return mustRead(t, filepath.Join(os.Getenv("FAKE_DIR"), "stdin.last"))
		}
	}
	for _, tt := range []struct {
		name     string
		manifest func(*testing.T, *kube) []byte
	}{
		{name: "a Secret of secrets init", manifest: secret},
		{name: "the Secret of setup", manifest: setup},
		{name: "the maintenance journal", manifest: written(func(ctx context.Context, k *kube) error {
			return (&journal{Operation: operationUpgrade}).write(ctx, k, time.Now())
		})},
		{name: "the maintenance Lease", manifest: written(func(ctx context.Context, k *kube) error {
			_, err := acquireLease(ctx, k, "me@host/run-1", operationUpgrade, time.Now(), "")
			return err
		})},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, nil)
			var object struct {
				Metadata deploymentOwnershipMetadata `json:"metadata"`
			}

			require.NoError(t, json.Unmarshal(tt.manifest(t, testKube()), &object))

			require.Equal(t, "nullify", object.Metadata.Labels[instanceLabel])
			require.Equal(t, "keep", object.Metadata.Annotations["helm.sh/resource-policy"])
			require.Equal(t, "Prune=false,Delete=false", object.Metadata.Annotations["argocd.argoproj.io/sync-options"])
			require.Equal(t, "IgnoreExtraneous", object.Metadata.Annotations["argocd.argoproj.io/compare-options"])
		})
	}
}

func TestInitSecretsCheckedMakesTheInstallKeysLast(t *testing.T) {
	refused := fmt.Errorf("%w: data of install-b", ErrOtherInstallation)
	onlyID := response{match: "kubectl*get secret nullify-generated*", out: `{"metadata":{"name":"nullify-generated"},"data":{"install-id":"aW5zdGFsbC1h"}}`}
	existingIdentity := response{match: "kubectl*get secret nullify-generated*", out: `{"metadata":{"name":"nullify-generated"},"data":{"install-id":"aW5zdGFsbC1h","usage-signing-key.pem":"cGVt"}}`}
	minio := response{match: "kubectl*get secret nullify-minio*", out: `{"metadata":{"name":"nullify-minio"},"data":{"access-key-id":"a2V5","secret-access-key":"c2VjcmV0"}}`}
	absent := response{match: "helm*get manifest*", exit: 1, stderr: "Error: release: not found"}
	namesKeys := response{match: "helm*get manifest*", out: "kind: Deployment\nspec:\n  template:\n    spec:\n      containers:\n        - env:\n            - name: MINIO_KEY\n              valueFrom:\n                secretKeyRef:\n                  name: nullify-minio\n                  key: access-key-id\n            - name: ENC\n              valueFrom:\n                secretKeyRef:\n                  name: nullify-generated\n                  key: integrations-encryption-key\n"}
	namesNoKeys := response{match: "helm*get manifest*", out: "kind: ConfigMap\n"}
	tests := []struct {
		name        string
		responses   []response
		check       error
		replace     string
		wantErr     error
		wantCreated []string
	}{
		{name: "a refused check makes no install keys", responses: []response{absent}, check: refused, wantErr: ErrOtherInstallation,
			wantCreated: []string{"created Secret nullify-minio"}},
		{name: "an accepted check makes the install keys last", responses: []response{absent},
			wantCreated: []string{"created Secret nullify-minio", "created Secret nullify-generated"}},
		{name: "a Secret with only the install id of a license request needs the check", responses: []response{absent, onlyID}, check: refused, wantErr: ErrOtherInstallation,
			wantCreated: []string{"created Secret nullify-minio"}},
		{name: "an installed release that lost its keys Secret gets no new keys", responses: []response{namesKeys}, wantErr: ErrKeysLost},
		{name: "an installed release that lost a key gets no new key", responses: []response{namesKeys, onlyID}, wantErr: ErrKeysLost},
		{name: "a release that helm does not know and that lost a key gets no new key", responses: append(renderedRelease(t, nil), onlyID, minio), wantErr: ErrKeysLost},
		{name: "a schema-2 non-helm release without requiredSecretKeys fails closed on lost keys", responses: []response{
			absent,
			{match: "kubectl*get configmap nullify-operator*", out: `{"data":{"facts.json":"{\"version\":\"1.2.0\",\"factsSchema\":2}"}}`},
			onlyID, minio,
		}, wantErr: ErrKeysLost},
		{name: "--replace-installation accepts new keys for the installed release", responses: []response{namesKeys}, replace: "nullify",
			wantCreated: []string{"created Secret nullify-minio", "created Secret nullify-generated"}},
		{name: "a key that the installed release does not read yet is made without the check", responses: []response{namesNoKeys, existingIdentity, minio}, check: refused},
		{name: "a cluster that cannot tell gets no new keys", responses: []response{minio, {match: "helm*get manifest*", exit: 1, stderr: "Error: Kubernetes cluster unreachable: dial tcp: i/o timeout"}}, wantErr: ErrClusterUnreachable},
	}
	values, err := decodeValues(mustMap(t, `{"postgresql":{"mode":"external"},"objectStore":{"mode":"internal"},"observability":{"mode":"otlp"}}`))
	require.NoError(t, err)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeToolsWithInput(t, tt.responses)
			k := testKube()

			err := initSecretsChecked(t.Context(), k, values, keyGuard{replaceInstallation: tt.replace, newKeys: func(context.Context) error { return tt.check }})

			require.ErrorIs(t, err, tt.wantErr)
			require.Equal(t, tt.wantCreated, regexp.MustCompile(`created Secret \S+`).FindAllString(k.stderr.(*bytes.Buffer).String(), -1))
		})
	}
}

func TestDoctorFixesOfAnInstallKeysSecret(t *testing.T) {
	values, err := decodeValues(mustMap(t, `{"postgresql":{"mode":"external"},"objectStore":{"mode":"external"},"observability":{"mode":"otlp"}}`))
	require.NoError(t, err)
	tests := []struct {
		name     string
		manifest response
		want     []string
	}{
		{name: "the installed release lost its keys", manifest: response{match: "helm*get manifest*", out: "kind: Deployment\nspec:\n  template:\n    spec:\n      containers:\n        - env:\n            - name: WRAP\n              valueFrom:\n                secretKeyRef:\n                  name: nullify-generated\n                  key: wrapping-key-k1\n"}, want: []string{"install-keys"}},
		{name: "a release that is not installed", manifest: response{match: "helm*get manifest*", exit: 1, stderr: "Error: release: not found"}, want: []string{"secrets-init"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{tt.manifest})
			k := testKube()
			r := &report{table: true}
			checkSecretPlans(t.Context(), k, values, r)

			fixes, err := (&settings{}).doctorFixes(t.Context(), k, values, r, false)

			require.NoError(t, err)
			var got []string
			for _, fix := range fixes {
				got = append(got, fix.Name)
			}
			require.Equal(t, tt.want, got)
		})
	}
}

// TestDexPasswordIsNeededInASecretOfTheOperator checks a Secret that has no
// password of Dex. Dex then does not start.
func TestDexPasswordIsNeededInASecretOfTheOperator(t *testing.T) {
	const roles = `"identity":{"mode":"dex"},"advanced":{"postgresql":{"roles":{"dex":"nullify_dex"}}}`
	complete := map[string][]byte{}
	for _, key := range append(slices.Clone(postgresRoleKeys), "nullify_dex-password") {
		complete[key] = []byte("value")
	}
	withoutDex := maps.Clone(complete)
	delete(withoutDex, "nullify_dex-password")
	withoutOwner := maps.Clone(complete)
	delete(withoutOwner, "owner-password")
	external := `{"postgresql":{"mode":"external","external":{"existingSecret":"corp-pg","provision":true}},` + roles + `}`
	unprovisioned := `{"postgresql":{"mode":"external","external":{"existingSecret":"corp-pg"}},` + roles + `}`
	internal := `{"postgresql":{"mode":"internal","internal":{"existingSecret":"corp-pg"}},` + roles + `}`
	for _, tt := range []struct {
		name, values, status string
		data                 map[string][]byte
		incomplete           int
		commands             bool
		fix                  string
	}{
		{name: "external PostgreSQL", values: external, data: withoutDex, status: statusFail, incomplete: 1, commands: true, fix: "migrate up --apply"},
		{name: "external PostgreSQL that the operator provisions", values: unprovisioned, data: withoutDex, status: statusFail, incomplete: 1, commands: true, fix: "create the role nullify_dex and its database first"},
		{name: "external PostgreSQL with the key", values: external, data: complete, status: statusPass},
		{name: "bundled PostgreSQL", values: internal, data: withoutDex, status: statusFail, incomplete: 1, commands: true, fix: "migrate up --apply"},
		{name: "a key that the release needs", values: internal, data: withoutOwner, status: statusFail, incomplete: 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			secret, err := json.Marshal(map[string]any{"metadata": map[string]any{"name": "corp-pg"}, "data": tt.data})
			require.NoError(t, err)
			fakeTools(t, []response{{match: "kubectl*get secret corp-pg*", out: string(secret)}})
			values, err := decodeValues(mustMap(t, tt.values))
			require.NoError(t, err)
			k := testKube()
			r := &report{table: true}

			_, incomplete, err := planSecretsInit(t.Context(), k, values, nil)
			checkSecretPlans(t.Context(), k, values, r)

			require.NoError(t, err)
			require.Len(t, incomplete, tt.incomplete)
			i := slices.IndexFunc(r.results, func(result checkResult) bool { return strings.HasSuffix(result.check, ".existingSecret") })
			require.GreaterOrEqual(t, i, 0)
			require.Equal(t, tt.status, r.results[i].status)
			require.Equal(t, tt.commands, strings.Contains(r.results[i].fix, `patch secret corp-pg --type merge --patch-file <(printf '{"data":{"nullify_dex-password":"%s"}}'`))
			require.Contains(t, r.results[i].fix, tt.fix)
		})
	}
}
