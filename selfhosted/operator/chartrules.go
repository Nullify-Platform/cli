package operator

import (
	"fmt"
	"net/url"
	"reflect"
	"slices"
	"strings"
)

// chartRule is one refusal of templates/validate.yaml of the chart that
// depends only on values. format is the text of the chart's fail message,
// with %s for each of args; the CLI prints the same message.
type chartRule struct {
	format string
	args   []string
	// argsOf gives the arguments of format that the chart computes, in
	// place of args.
	argsOf func(v valueTree) []any
	when   func(v valueTree) bool
}

// chartRules mirror the refusals of the chart that the values alone decide,
// so that setup and config set refuse them before helm runs, with the
// message of the chart. helm still renders the chart, which checks the rest.
var chartRules = []chartRule{
	{format: "advanced.pipelineworker.terminationGracePeriodSeconds must be at least 990 to let the pipeline worker finish its 16-minute shutdown",
		when: func(v valueTree) bool {
			n, ok := v.number("advanced.pipelineworker.terminationGracePeriodSeconds")
			return ok && n < 990
		}},
	{format: "advanced.airGapped requires advanced.networkPolicy.fqdnPolicies=none because Cilium destination rules allow public hosts",
		when: func(v valueTree) bool {
			return v.truthy("advanced.airGapped") && v.text("advanced.networkPolicy.fqdnPolicies") != "none"
		}},
	{format: "advanced.airGapped requires advanced.observability.sigil to be unset",
		when: func(v valueTree) bool {
			return v.truthy("advanced.airGapped") && v.truthy("advanced.observability.sigil.endpoint")
		}},
	{format: "advanced.airGapped requires advanced.networkPolicy.allowExternalEgress=false",
		when: func(v valueTree) bool {
			return v.truthy("advanced.airGapped") && v.truthy("advanced.networkPolicy.allowExternalEgress")
		}},
	{format: "advanced.airGapped requires advanced.jobs.allowExternalEgress=false",
		when: func(v valueTree) bool {
			return v.truthy("advanced.airGapped") && v.truthy("advanced.jobs.allowExternalEgress")
		}},
	{format: "advanced.airGapped requires advanced.networkPolicy.kubeAPICIDRs, the addresses of the Kubernetes API server: without them the Pods that call it reach any address on its ports",
		when: func(v valueTree) bool {
			return v.truthy("advanced.airGapped") && v.truthy("advanced.networkPolicy.enabled") && !v.truthy("advanced.networkPolicy.kubeAPICIDRs")
		}},
	{format: "advanced.airGapped requires advanced.vulnDatabase.toolData.source bundle",
		when: func(v valueTree) bool {
			return v.truthy("advanced.airGapped") && v.text("advanced.vulnDatabase.toolData.source") == "online"
		}},
	{format: "advanced.airGapped requires advanced.vulnDatabase.threatCatalog.source bundle or off",
		when: func(v valueTree) bool {
			return v.truthy("advanced.airGapped") && v.text("advanced.vulnDatabase.threatCatalog.source") == "online"
		}},
	{format: "advanced.airGapped allows only ai.embeddings.provider openaiCompatible or off",
		when: func(v valueTree) bool {
			return v.truthy("advanced.airGapped") && !slices.Contains([]string{"openaiCompatible", "off"}, v.text("ai.embeddings.provider"))
		}},
	{format: "ai.embeddings.provider=openaiCompatible requires ai.embeddings.baseURL and model",
		when: func(v valueTree) bool {
			return v.text("ai.embeddings.provider") == "openaiCompatible" && (!v.truthy("ai.embeddings.baseURL") || !v.truthy("ai.embeddings.model"))
		}},
	{format: "advanced.email.smtp.username requires advanced.email.smtp.passwordSecret",
		when: func(v valueTree) bool {
			return v.text("advanced.email.mode") == "smtp" && v.truthy("advanced.email.smtp.username") &&
				!v.truthy("advanced.email.smtp.passwordSecret") && !v.truthy("advanced.email.mailpit.enabled")
		}},
	{format: "advanced.vulnDatabase.toolData.source=bundle requires advanced.vulnDatabase.toolData.bundleBucket and bundleVersion",
		when: func(v valueTree) bool {
			return v.text("advanced.vulnDatabase.toolData.source") == "bundle" &&
				(!v.truthy("advanced.vulnDatabase.toolData.bundleBucket") || !v.truthy("advanced.vulnDatabase.toolData.bundleVersion"))
		}},
	{format: "advanced.email.smtp.host is required when advanced.email.mode is smtp",
		when: func(v valueTree) bool {
			return v.text("advanced.email.mode") == "smtp" && !v.truthy("advanced.email.mailpit.enabled") && !v.truthy("advanced.email.smtp.host")
		}},
	{format: "advanced.airGapped with features.containers needs advanced.sbom.imageMirror.host: container image SBOMs pull each image from its own registry otherwise, which an air-gapped install cannot reach",
		when: func(v valueTree) bool {
			return v.truthy("advanced.airGapped") && v.truthy("features.containers") && !v.truthy("advanced.sbom.imageMirror.host")
		}},
	{format: "advanced.networkPolicy.enabled=false is not supported: every install runs the SBOM sandbox, and no sandbox guest starts until the NetworkPolicies of the Job namespace isolate sandbox Jobs",
		when: func(v valueTree) bool {
			return v.has("advanced.networkPolicy.enabled") && !v.truthy("advanced.networkPolicy.enabled")
		}},
	{format: "tls.mode=certManager needs tls.certManagerIssuer, the ClusterIssuer that signs the certificate; or use tls.mode=secret with tls.secretName, or tls.mode=upstream when a load balancer ends TLS",
		when: func(v valueTree) bool {
			return v.routed() && v.text("tls.mode") == "certManager" && !v.truthy("tls.certManagerIssuer")
		}},
	{format: "tls.mode=secret needs tls.secretName, a kubernetes.io/tls Secret that covers every host",
		when: func(v valueTree) bool {
			return v.routed() && v.text("tls.mode") == "secret" && !v.truthy("tls.secretName")
		}},
	{format: "ingress.mode=gateway needs ingress.gateway.parentRefs, the Gateway listeners that the routes attach to",
		when: func(v valueTree) bool {
			return v.text("ingress.mode") == "gateway" && !v.truthy("ingress.gateway.parentRefs")
		}},
	{format: "tls.mode=certManager works with ingress.mode=ingress only: with ingress.mode=gateway the Gateway listener holds the certificate, so use tls.mode=upstream",
		when: func(v valueTree) bool {
			return v.text("tls.mode") == "certManager" && v.text("ingress.mode") == "gateway"
		}},
	{format: "objectStore.external.provider=s3Compatible needs objectStore.external.endpoint, the https URL of the store",
		when: func(v valueTree) bool {
			return v.externalStore() && v.text("objectStore.external.provider") == "s3Compatible" && !v.truthy("objectStore.external.endpoint")
		}},
	{format: "objectStore.external.provider=%s needs your own objectStore.bucketPrefix (for example acme-nullify): bucket names are global, so the default prefix nullify is taken",
		args: []string{"objectStore.external.provider"},
		when: func(v valueTree) bool {
			return v.externalStore() && slices.Contains([]string{"s3", "gcs"}, v.text("objectStore.external.provider")) && v.text("objectStore.bucketPrefix") == "nullify"
		}},
	{format: "objectStore.external.provider=s3 needs objectStore.external.region",
		when: func(v valueTree) bool {
			return v.externalStore() && v.text("objectStore.external.provider") == "s3" && !v.truthy("objectStore.external.region")
		}},
	{format: "objectStore.external.auth=accessKey needs objectStore.external.accessKey.existingSecret (access-key-id, secret-access-key)",
		when: func(v valueTree) bool {
			return v.externalStore() && v.text("objectStore.external.auth") == "accessKey" && !v.truthy("objectStore.external.accessKey.existingSecret")
		}},
	{format: "objectStore.external.auth=workloadIdentity needs objectStore.external.createBuckets=false: the bucket Job signs with access keys. Create the buckets first; the preflight hook checks each one",
		when: func(v valueTree) bool {
			return v.externalStore() && v.text("objectStore.external.auth") != "accessKey" && v.truthy("objectStore.external.createBuckets")
		}},
	{format: "postgresql.mode=external needs postgresql.external.host (README, PostgreSQL)",
		when: func(v valueTree) bool { return v.externalPostgres() && !v.truthy("postgresql.external.host") }},
	{format: "postgresql.external.auth=password needs postgresql.external.existingSecret, the Secret with the role passwords (README, PostgreSQL)",
		when: func(v valueTree) bool {
			return v.externalPostgres() && v.text("postgresql.external.auth") == "password" && !v.truthy("postgresql.external.existingSecret")
		}},
	{format: "postgresql.external.auth=%s is not supported yet: every database role would sign in as the one cloud identity of the process. Use auth: password (README, PostgreSQL)",
		args: []string{"postgresql.external.auth"},
		when: func(v valueTree) bool {
			return v.externalPostgres() && slices.Contains([]string{"cloudSqlIam", "azureAd"}, v.text("postgresql.external.auth"))
		}},
	{format: "postgresql.external.provider=%s needs postgresql.external.sslMode=verify-full (now %s): the chart checks the server certificate with the bundled CA of the provider",
		args: []string{"postgresql.external.provider", "postgresql.external.sslMode"},
		when: func(v valueTree) bool {
			return v.externalPostgres() && slices.Contains([]string{"rds", "aurora", "azure"}, v.text("postgresql.external.provider")) &&
				v.text("postgresql.external.sslMode") != "verify-full"
		}},
	{format: "postgresql.external.sslMode=disable sends database credentials in clear text: use verify-full (or require on a private network)",
		when: func(v valueTree) bool {
			return v.externalPostgres() && !v.truthy("advanced.install.testInstall") && v.text("postgresql.external.sslMode") == "disable"
		}},
	{format: "observability.mode=otlp needs observability.otlp.endpoint, the OTLP URL of your collector (for example https://otlp.example.com)",
		when: func(v valueTree) bool {
			return v.text("observability.mode") == "otlp" && !v.truthy("observability.otlp.endpoint")
		}},
	{format: "identity.mode=dex requires an upstream IdP in identity.dex.connectors, or use identity.mode=oidc with your OIDC issuer",
		when: func(v valueTree) bool {
			return v.text("identity.mode") == "dex" && !v.truthy("identity.dex.connectors") && !v.truthy("advanced.install.testInstall")
		}},
	{format: "identity needs admin.email, identity.roleMapping or identity.defaultRole: no person gets a role otherwise, and the api refuses to start",
		when: func(v valueTree) bool {
			return !v.truthy("identity.defaultRole") && !v.truthy("identity.roleMapping") && !v.truthy("admin.email")
		}},
	{format: "advanced.backup.target.endpoint needs advanced.backup.target.existingSecret (access-key-id, secret-access-key)",
		when: func(v valueTree) bool {
			return v.truthy("advanced.backup.enabled") && v.truthy("advanced.backup.target.endpoint") && !v.truthy("advanced.backup.target.existingSecret")
		}},
	{format: "advanced.vulnDatabase.threatCatalog.source=online cannot be used with advanced.vulnDatabase.toolData.source=bundle: an install with offline vulnerability data has no route to the catalog; set threatCatalog.source=off (the offline bundle that Nullify publishes carries no threat catalog)",
		when: func(v valueTree) bool {
			return v.text("advanced.vulnDatabase.threatCatalog.source") == "online" && v.text("advanced.vulnDatabase.toolData.source") == "bundle"
		}},
	{format: "ai.providers: the %s provider uses auth.workloadIdentity, which needs platform eks, gke or aks: use apiKeySecret or credentialsSecret on %s",
		argsOf: func(v valueTree) []any { return []any{v.workloadIdentityProvider(), v.text("platform")} },
		when: func(v valueTree) bool {
			return v.workloadIdentityProvider() != "" && !slices.Contains(identityPlatforms, v.text("platform"))
		}},
	{format: "objectStore.external.auth=workloadIdentity needs AWS, GCP or Azure workload identity: on %s the store signs with an access key (auth: accessKey). README, Platforms",
		args: []string{"platform"},
		when: func(v valueTree) bool {
			return slices.Contains(accessKeyStorePlatforms, v.text("platform")) && v.externalStore() && v.text("objectStore.external.auth") == "workloadIdentity"
		}},
	{format: "postgresql.external.auth=rdsIam needs AWS workload identity: on %s use auth: password",
		args: []string{"platform"},
		when: func(v valueTree) bool {
			return slices.Contains(accessKeyStorePlatforms, v.text("platform")) && v.externalPostgres() && v.text("postgresql.external.auth") == "rdsIam"
		}},
	{format: "objectStore.external.pathStyle must be false for Alibaba Cloud OSS: OSS refuses path-style requests",
		when: func(v valueTree) bool {
			return v.externalStore() && strings.HasSuffix(v.storeHost(), ".aliyuncs.com") && v.pathStyle() == "true"
		}},
	{format: "objectStore.external.pathStyle must be true for the OCI Object Storage endpoint <namespace>.compat.objectstorage.<region>: it serves path-style requests only",
		when: func(v valueTree) bool {
			return v.externalStore() && strings.Contains(v.storeHost(), ".compat.objectstorage.") && v.pathStyle() == "false"
		}},
	{format: "objectStore.external.region must be the OCI region of the endpoint %s (now %s): OCI checks the signing region",
		argsOf: func(v valueTree) []any { return []any{v.storeHost(), v.text("objectStore.external.region")} },
		when: func(v valueTree) bool {
			host := v.storeHost()
			return v.externalStore() && strings.Contains(host, ".compat.objectstorage.") && !strings.Contains(host, "."+v.text("objectStore.external.region")+".")
		}},
}

// identityPlatforms are the platforms where the chart renders the workload
// identity of the cloud.
var identityPlatforms = []string{"eks", "gke", "aks"}

// workloadIdentityProvider returns the type of the first AI provider that
// uses auth.workloadIdentity, or empty.
func (v valueTree) workloadIdentityProvider() string {
	providers, _ := v.get("ai.providers")
	list, _ := providers.([]any)
	for _, item := range list {
		provider := valueTree{values: asMap(item)}
		if provider.truthy("auth.workloadIdentity") {
			return provider.text("type")
		}
	}
	return ""
}

func asMap(value any) map[string]any {
	m, _ := value.(map[string]any)
	return m
}

// storeHost is the host name of objectStore.external.endpoint.
func (v valueTree) storeHost() string {
	endpoint := v.text("objectStore.external.endpoint")
	if endpoint == "" {
		return ""
	}
	parsed, err := url.Parse(endpoint)
	if err != nil {
		return ""
	}
	return parsed.Hostname()
}

// pathStyle is the path-style setting of the store as the chart resolves it
// (nullify.blobPathStyle): true, false, or empty when the chart refuses the
// values for another reason.
func (v valueTree) pathStyle() string {
	if v.text("objectStore.mode") == "internal" {
		return "true"
	}
	if value, ok := v.get("objectStore.external.pathStyle"); ok {
		if b, isBool := value.(bool); isBool {
			return fmt.Sprint(b)
		}
	}
	if slices.Contains([]string{"s3", "gcs", "azureBlob"}, v.text("objectStore.external.provider")) {
		return "false"
	}
	return ""
}

// refuseChartRules returns the message of the first chart rule that the
// values break, as the chart prints it, and nil when they break none.
func refuseChartRules(values map[string]any) error {
	v := valueTree{values}
	for _, rule := range chartRules {
		if !rule.when(v) {
			continue
		}
		args := make([]any, len(rule.args))
		for i, path := range rule.args {
			args[i] = v.text(path)
		}
		if rule.argsOf != nil {
			args = rule.argsOf(v)
		}
		return fmt.Errorf("%w: %s", ErrChartRefuses, fmt.Sprintf(rule.format, args...))
	}
	return nil
}

// valueTree reads values by their dotted path. A backslash keeps the next
// dot in the key.
type valueTree struct {
	values map[string]any
}

func (v valueTree) get(path string) (any, bool) {
	var current any = v.values
	for _, key := range splitPath(path) {
		m, ok := current.(map[string]any)
		if !ok {
			return nil, false
		}
		if current, ok = m[key]; !ok {
			return nil, false
		}
	}
	return current, true
}

func (v valueTree) has(path string) bool {
	_, ok := v.get(path)
	return ok
}

// truthy is the truth of the value in a Helm template: false, 0, "", nil and
// an empty list or map are false.
func (v valueTree) truthy(path string) bool {
	value, ok := v.get(path)
	if !ok || value == nil {
		return false
	}
	r := reflect.ValueOf(value)
	switch r.Kind() {
	case reflect.Bool:
		return r.Bool()
	case reflect.String, reflect.Slice, reflect.Map:
		return r.Len() > 0
	case reflect.Int, reflect.Int64, reflect.Int32:
		return r.Int() != 0
	case reflect.Float64, reflect.Float32:
		return r.Float() != 0
	}
	return true
}

func (v valueTree) text(path string) string {
	value, ok := v.get(path)
	if !ok || value == nil {
		return ""
	}
	return fmt.Sprint(value)
}

func (v valueTree) number(path string) (float64, bool) {
	value, ok := v.get(path)
	if !ok {
		return 0, false
	}
	switch n := value.(type) {
	case float64:
		return n, true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	}
	return 0, false
}

func (v valueTree) routed() bool {
	return v.text("ingress.mode") == "ingress" || v.text("ingress.mode") == "gateway"
}

func (v valueTree) externalStore() bool { return v.text("objectStore.mode") == "external" }

func (v valueTree) externalPostgres() bool {
	return PostgresMode(v.text("postgresql.mode")) == PostgresModeExternal
}
