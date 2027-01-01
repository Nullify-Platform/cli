package operator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/nullify-platform/cli/selfhosted/release"
)

// scalar is a values field that YAML may hold as a number or a string, such
// as github.ownerId.
type scalar string

func (s *scalar) UnmarshalJSON(data []byte) error {
	var text string
	if err := json.Unmarshal(data, &text); err == nil {
		*s = scalar(text)
		return nil
	}
	if string(data) == "null" {
		*s = ""
		return nil
	}
	var number json.Number
	if err := json.Unmarshal(data, &number); err != nil {
		return fmt.Errorf("decode scalar %s: %w", data, err)
	}
	*s = scalar(number.String())
	return nil
}

// alertReceiver names the Secrets of an alert receiver of one severity.
type alertReceiver struct {
	Email              []string `json:"email"`
	SlackWebhookSecret string   `json:"slackWebhookSecret"`
	PagerdutySecret    string   `json:"pagerdutySecret"`
	WebhookSecret      string   `json:"webhookSecret"`
}

func (r alertReceiver) empty() bool {
	return len(r.Email) == 0 && r.SlackWebhookSecret == "" && r.PagerdutySecret == "" && r.WebhookSecret == ""
}

type secretRef struct {
	Name string `json:"name"`
	Key  string `json:"key"`
}

type namedRef struct {
	Name string `json:"name"`
}

// aiProvider is one entry of ai.providers.
type aiProvider struct {
	Type    string    `json:"type"`
	BaseURL string    `json:"baseURL"`
	Region  string    `json:"region"`
	Models  []aiModel `json:"models"`
	Auth    struct {
		APIKeySecret      secretRef `json:"apiKeySecret"`
		CredentialsSecret secretRef `json:"credentialsSecret"`
		WorkloadIdentity  bool      `json:"workloadIdentity"`
	} `json:"auth"`
	HeadersSecret struct {
		Name    string   `json:"name"`
		Headers []string `json:"headers"`
	} `json:"headersSecret"`
}

// maintenanceModeValue is the chart value with the mode of a release, which each
// upgrade keeps.
const maintenanceModeValue = "advanced.maintenance.mode"

// The modes of a release that does not serve as usual.
const (
	// maintenanceStopped runs no workload that uses the databases.
	maintenanceStopped = "stopped"
	// maintenanceRehearsal runs only what reads: the API, which refuses changes,
	// and the vulnerability database.
	maintenanceRehearsal = "rehearsal"
)

// leaveMode is the command that starts the workloads which the mode of the
// values stops.
const leaveMode = "nullify selfhosted config unset " + maintenanceModeValue + " --apply"

// chartValues holds the chart values that the commands read: the computed
// values of the installed release, or of the install or upgrade that helm
// would run. What the chart derives from them is in facts.
type chartValues struct {
	Platform string `json:"platform"`
	Domain   string `json:"domain"`
	Webhooks string `json:"webhooks"`
	Exposure struct {
		AllowPublicApp bool `json:"allowPublicApp"`
		Webhooks       struct {
			// Public is auto, true or false.
			Public    any    `json:"public"`
			Host      string `json:"host"`
			ClassName string `json:"className"`
			// Annotations of the public Ingress win over those of the chart.
			Annotations map[string]string `json:"annotations"`
		} `json:"webhooks"`
	} `json:"exposure"`
	TLS struct {
		Mode              string `json:"mode"`
		CertManagerIssuer string `json:"certManagerIssuer"`
		SecretName        string `json:"secretName"`
	} `json:"tls"`
	Ingress struct {
		Mode        string            `json:"mode"`
		ClassName   string            `json:"className"`
		Hosts       map[string]string `json:"hosts"`
		AllowFrom   []any             `json:"allowFrom"`
		Annotations map[string]string `json:"annotations"`
	} `json:"ingress"`
	Identity struct {
		DefaultRole        string   `json:"defaultRole"`
		Mode               string   `json:"mode"`
		IssuerURL          string   `json:"issuerURL"`
		ClientID           string   `json:"clientId"`
		Scopes             []string `json:"scopes"`
		ClientSecretSecret string   `json:"clientSecretSecret"`
		RoleMapping        []struct {
			Role string `json:"role"`
		} `json:"roleMapping"`
		Claims struct {
			Subject string `json:"subject"`
		} `json:"claims"`
		Dex struct {
			Connectors      []any  `json:"connectors"`
			ConnectorSecret string `json:"connectorSecret"`
		} `json:"dex"`
	} `json:"identity"`
	GitHub struct {
		Enabled        bool   `json:"enabled"`
		BaseURL        string `json:"baseURL"`
		AppID          scalar `json:"appId"`
		AppSlug        string `json:"appSlug"`
		ClientID       string `json:"clientId"`
		ExistingSecret string `json:"existingSecret"`
		OwnerID        scalar `json:"ownerId"`
		OwnerType      string `json:"ownerType"`
		InstallationID scalar `json:"installationId"`
	} `json:"github"`
	Admin struct {
		Email   string `json:"email"`
		Subject string `json:"subject"`
	} `json:"admin"`
	Billing struct {
		Telemetry struct {
			ErrorReports struct {
				Enabled bool `json:"enabled"`
			} `json:"errorReports"`
		} `json:"telemetry"`
	} `json:"billing"`
	PostgreSQL struct {
		Mode     string `json:"mode"`
		Internal struct {
			ExistingSecret string `json:"existingSecret"`
			TLS            struct {
				Enabled        bool   `json:"enabled"`
				ExistingSecret string `json:"existingSecret"`
			} `json:"tls"`
		} `json:"internal"`
		CloudNativePG struct {
			ExistingSecret string `json:"existingSecret"`
			Backup         struct {
				DestinationPath string   `json:"destinationPath"`
				ServerName      string   `json:"serverName"`
				EndpointURL     string   `json:"endpointURL"`
				EndpointCIDRs   []string `json:"endpointCIDRs"`
			} `json:"backup"`
			Recovery struct {
				SourceDestinationPath string `json:"sourceDestinationPath"`
			} `json:"recovery"`
		} `json:"cloudnativepg"`
		External struct {
			Host  string `json:"host"`
			Port  scalar `json:"port"`
			Hosts struct {
				VulnDatabase string `json:"vulnDatabase"`
				Temporal     string `json:"temporal"`
				Runtime      string `json:"runtime"`
			} `json:"hosts"`
			Auth             string `json:"auth"`
			SSLMode          string `json:"sslMode"`
			CAConfigMap      string `json:"caConfigMap"`
			ClientCertSecret string `json:"clientCertSecret"`
			ExistingSecret   string `json:"existingSecret"`
			OwnerUser        string `json:"ownerUser"`
			Provision        bool   `json:"provision"`
			Bootstrap        struct {
				MasterSecret            string `json:"masterSecret"`
				MasterUser              string `json:"masterUser"`
				Database                string `json:"database"`
				MasterPasswordSecretARN string `json:"masterPasswordSecretArn"`
			} `json:"bootstrap"`
		} `json:"external"`
	} `json:"postgresql"`
	ObjectStore struct {
		Mode     string `json:"mode"`
		Internal struct {
			ExistingSecret string `json:"existingSecret"`
			TLS            struct {
				Enabled        bool   `json:"enabled"`
				ExistingSecret string `json:"existingSecret"`
			} `json:"tls"`
		} `json:"internal"`
		External struct {
			Provider  string `json:"provider"`
			Auth      string `json:"auth"`
			AccessKey struct {
				ExistingSecret string `json:"existingSecret"`
			} `json:"accessKey"`
		} `json:"external"`
	} `json:"objectStore"`
	AI struct {
		Enabled   bool              `json:"enabled"`
		Providers []aiProvider      `json:"providers"`
		Roles     map[string]aiRole `json:"roles"`
	} `json:"ai"`
	Observability struct {
		Mode string `json:"mode"`
		OTLP struct {
			Endpoint      string `json:"endpoint"`
			HeadersSecret string `json:"headersSecret"`
			LogSelector   string `json:"logSelector"`
			TLS           struct {
				ClientSecret string `json:"clientSecret"`
			} `json:"tls"`
			Signals map[string]struct {
				HeadersSecret string `json:"headersSecret"`
			} `json:"signals"`
		} `json:"otlp"`
		Alerting struct {
			Enabled   bool                     `json:"enabled"`
			Receivers map[string]alertReceiver `json:"receivers"`
		} `json:"alerting"`
	} `json:"observability"`
	License struct {
		ExistingSecret string `json:"existingSecret"`
	} `json:"license"`
	Features struct {
		DAST            bool `json:"dast"`
		PackageFirewall bool `json:"packageFirewall"`
		SCPM            bool `json:"scpm"`
	} `json:"features"`
	Advanced advancedValues `json:"advanced"`

	facts chartFacts

	// manifest is the rendered manifest of a planned release; an installed
	// release has none.
	manifest string
	// hooks are the rendered hooks of a planned release, such as the
	// migration Job.
	hooks string

	// chartVersion is the version of the chart of a planned release.
	chartVersion string
	// releaseRegistry is advanced.images.registry of the chart of a planned
	// release, without the values of the customer.
	releaseRegistry string

	// config is what the operator set on a planned release, and merged adds
	// the defaults of its chart.
	config, merged map[string]any

	// published is true when values come from facts.json rather than Helm or -f
	// files; secret-bearing fields such as identity.dex.connectors are omitted.
	published bool
}

// tenantEntry is one entry of advanced.tenants.
type tenantEntry struct {
	Provider             string `json:"provider"`
	DisplayName          string `json:"displayName"`
	GitHubOwnerID        scalar `json:"githubOwnerId"`
	GitLabGroupID        scalar `json:"gitlabGroupId"`
	BitbucketWorkspaceID string `json:"bitbucketWorkspaceId"`
	AzureOrganizationID  scalar `json:"azureOrganizationId"`
	// OwnGitHubApp is true for a GitHub tenant with a GitHub App of its own.
	OwnGitHubApp bool `json:"ownGitHubApp"`
	// AzureAppSecret names the Secret of the Azure DevOps app of the tenant.
	AzureAppSecret string `json:"azureAppSecret"`
	SignIn         struct {
		Groups       []string `json:"groups"`
		EmailDomains []string `json:"emailDomains"`
	} `json:"signIn"`
}

// idOption returns the option that names the owner of the tenant, and its
// value.
func (t tenantEntry) idOption() (string, string) {
	switch t.Provider {
	case "GitHub":
		return "githubOwnerId", string(t.GitHubOwnerID)
	case "GitLab":
		return "gitlabGroupId", string(t.GitLabGroupID)
	case "Bitbucket":
		return "bitbucketWorkspaceId", t.BitbucketWorkspaceID
	case "Azure":
		return "azureOrganizationId", string(t.AzureOrganizationID)
	}
	return "", ""
}

// chartImages is advanced.images.
type chartImages struct {
	Registry string `json:"registry"`
	// Mirror is the repository path that replaces the hosts of the
	// third-party images.
	Mirror string `json:"mirror"`
	// Platform is the architecture of the images, or empty for every
	// architecture.
	Platform    string `json:"platform"`
	PullSecrets []struct {
		Name string `json:"name"`
	} `json:"pullSecrets"`
	PullCredentials struct {
		Enabled    bool   `json:"enabled"`
		SecretName string `json:"secretName"`
		// TokenServiceURL is the URL of the service that gives the image
		// pull credential.
		TokenServiceURL string `json:"tokenServiceURL"`
	} `json:"pullCredentials"`
	VerifySignatures struct {
		Mode string `json:"mode"`
	} `json:"verifySignatures"`
	Overrides map[string]any `json:"overrides"`
}

type advancedValues struct {
	AirGapped  bool `json:"airGapped"`
	Migrations struct {
		Mode string `json:"mode"`
	} `json:"migrations"`
	Identity struct {
		Session struct {
			// UncheckedTTL is empty for a chart that does not ask the OIDC
			// issuer about a person again.
			UncheckedTTL string `json:"uncheckedTTL"`
		} `json:"session"`
	} `json:"identity"`
	AI struct {
		FallbackModel string `json:"fallbackModel"`
	} `json:"ai"`
	Images  chartImages `json:"images"`
	Install struct {
		StackName       string `json:"stackName"`
		TerraformModule string `json:"terraformModule"`
		TestInstall     bool   `json:"testInstall"`
	} `json:"install"`
	Tenant struct {
		Provider string `json:"provider"`
		GitLab   struct {
			GroupID scalar `json:"groupId"`
		} `json:"gitlab"`
		Bitbucket struct {
			WorkspaceID string `json:"workspaceId"`
		} `json:"bitbucket"`
		AzureDevOps struct {
			OrganizationID string `json:"organizationId"`
		} `json:"azureDevOps"`
	} `json:"tenant"`
	Tenants []tenantEntry `json:"tenants"`
	SCM     struct {
		GitLab              scmProvider    `json:"gitlab"`
		Bitbucket           scmProvider    `json:"bitbucket"`
		AzureDevOps         scmProvider    `json:"azureDevOps"`
		BitbucketDataCenter privateServers `json:"bitbucketDataCenter"`
		AzureDevOpsServer   privateServers `json:"azureDevOpsServer"`
	} `json:"scm"`
	AIGateway struct {
		SigningKeySecret string `json:"signingKeySecret"`
	} `json:"aiGateway"`
	PostgreSQL struct {
		Databases struct {
			App                string `json:"app"`
			VulnDatabase       string `json:"vulnDatabase"`
			Temporal           string `json:"temporal"`
			TemporalVisibility string `json:"temporalVisibility"`
			Dex                string `json:"dex"`
		} `json:"databases"`
		Roles struct {
			App                string            `json:"app"`
			VulnDatabaseApp    string            `json:"vulnDatabaseApp"`
			Temporal           string            `json:"temporal"`
			PkgfirewallGateway string            `json:"pkgfirewallGateway"`
			Workloads          map[string]string `json:"workloads"`
			RuntimeParamWriter string            `json:"runtimeParamWriter"`
			Dex                string            `json:"dex"`
		} `json:"roles"`
	} `json:"postgresql"`
	EnvSecrets []string `json:"envSecrets"`
	Params     struct {
		ConfigMaps []namedRef `json:"configMaps"`
	} `json:"params"`
	SecretParams struct {
		ExistingSecrets []namedRef `json:"existingSecrets"`
	} `json:"secretParams"`
	Secrets struct {
		ExistingSecrets []namedRef `json:"existingSecrets"`
		GeneratedSecret string     `json:"generatedSecret"`
	} `json:"secrets"`
	Keys struct {
		ExistingSecret string `json:"existingSecret"`
	} `json:"keys"`
	InternalTLS struct {
		Enabled bool `json:"enabled"`
		// Certificates is secrets, where the CLI makes the certificate, or certManager.
		Certificates   string `json:"certificates"`
		ExistingSecret string `json:"existingSecret"`
	} `json:"internalTLS"`
	Backup struct {
		Enabled bool   `json:"enabled"`
		Bucket  string `json:"bucket"`
		Blob    bool   `json:"blob"`
		// Recipient is a certificate (PEM), or empty for the one of setup.
		Recipient string `json:"recipient"`
		Target    struct {
			Endpoint string `json:"endpoint"`
		} `json:"target"`
	} `json:"backup"`
	Maintenance struct {
		// Mode is empty, stopped or rehearsal.
		Mode string `json:"mode"`
	} `json:"maintenance"`
	Temporal struct {
		Mode       string `json:"mode"`
		Namespace  string `json:"namespace"`
		PostgreSQL struct {
			User           string `json:"user"`
			ExistingSecret string `json:"existingSecret"`
		} `json:"postgresql"`
		Bundled struct {
			TLS struct {
				Enabled      bool   `json:"enabled"`
				Certificates string `json:"certificates"`
			} `json:"tls"`
		} `json:"bundled"`
		External struct {
			Address         string `json:"address"`
			TLSSecret       string `json:"tlsSecret"`
			APIKeySecret    string `json:"apiKeySecret"`
			CreateNamespace bool   `json:"createNamespace"`
		} `json:"external"`
	} `json:"temporal"`
	Email struct {
		Mode string `json:"mode"`
		SMTP struct {
			Host           string `json:"host"`
			Port           scalar `json:"port"`
			PasswordSecret string `json:"passwordSecret"`
			CAConfigMap    string `json:"caConfigMap"`
		} `json:"smtp"`
	} `json:"email"`
	Trust struct {
		CAConfigMap string `json:"caConfigMap"`
		CABundle    string `json:"caBundle"`
	} `json:"trust"`
	Proxy struct {
		HTTPSProxy string `json:"httpsProxy"`
		NoProxy    string `json:"noProxy"`
	} `json:"proxy"`
	NetworkPolicy struct {
		Enabled             bool  `json:"enabled"`
		AllowExternalEgress *bool `json:"allowExternalEgress"`
		// CoversNodeAddresses says that Calico or Cilium keeps the sandboxes
		// from the addresses of the nodes and the control plane.
		CoversNodeAddresses bool     `json:"coversNodeAddresses"`
		KubeAPICIDRs        []string `json:"kubeAPICIDRs"`
		AllowedEgressCIDRs  []string `json:"allowedEgressCIDRs"`
	} `json:"networkPolicy"`
	Integrations struct {
		GitLab struct {
			ClientID       string `json:"clientId"`
			ExistingSecret string `json:"existingSecret"`
		} `json:"gitlab"`
	} `json:"integrations"`
	Observability struct {
		Bundled struct {
			Grafana struct {
				AdminSecret string `json:"adminSecret"`
			} `json:"grafana"`
		} `json:"bundled"`
		Scrape struct {
			KubeStateMetrics struct {
				Enabled bool `json:"enabled"`
			} `json:"kubeStateMetrics"`
			Kubelet struct {
				Enabled bool `json:"enabled"`
			} `json:"kubelet"`
		} `json:"scrape"`
	} `json:"observability"`
	DAST struct {
		InboundMail struct {
			Enabled bool `json:"enabled"`
		} `json:"inboundMail"`
	} `json:"dast"`
	Gitmirror struct {
		Enabled bool `json:"enabled"`
	} `json:"gitmirror"`
	Jobs struct {
		// CreateNamespace is false when the operator makes the Job and recipe
		// sandbox namespaces. Nil means the chart default, true.
		CreateNamespace *bool             `json:"createNamespace"`
		ResourceQuota   map[string]scalar `json:"resourceQuota"`
		Namespace       string            `json:"namespace"`
		ClusterDomain   string            `json:"clusterDomain"`
		MaxConcurrent   int               `json:"maxConcurrent"`
		NodeSelector    map[string]string `json:"nodeSelector"`
		Tolerations     []toleration      `json:"tolerations"`
		Resources       jobResources      `json:"resources"`
		TaskClasses     map[string]struct {
			MaxConcurrent int          `json:"maxConcurrent"`
			Resources     jobResources `json:"resources"`
		} `json:"taskClasses"`
		ScratchSize               scalar   `json:"scratchSize"`
		RuntimeClassName          string   `json:"runtimeClassName"`
		SandboxAllowedEgressCIDRs []string `json:"sandboxAllowedEgressCIDRs"`
		Sandbox                   struct {
			RuntimeClassName string            `json:"runtimeClassName"`
			RuntimeClassKind string            `json:"runtimeClassKind"`
			MinimumCPU       scalar            `json:"minimumCPU"`
			NodeSelector     map[string]string `json:"nodeSelector"`
			Tolerations      []toleration      `json:"tolerations"`
			SecurityGroupIDs []string          `json:"securityGroupIds"`
			NodeHeadroom     map[string]scalar `json:"nodeHeadroom"`
			NodeSize         map[string]scalar `json:"nodeSize"`
		} `json:"sandbox"`
	} `json:"jobs"`
	StorageClassName string `json:"storageClassName"`
	WorkloadIdentity struct {
		AWS struct {
			RoleArn string `json:"roleArn"`
		} `json:"aws"`
		GCP struct {
			ServiceAccount string `json:"serviceAccount"`
		} `json:"gcp"`
		Azure struct {
			ClientID string `json:"clientId"`
		} `json:"azure"`
	} `json:"workloadIdentity"`
	Sandbox struct {
		Runtime string `json:"runtime"`
		Recipe  struct {
			RuntimeClassName string `json:"runtimeClassName"`
		} `json:"recipe"`
		DNS struct {
			ClusterIP string `json:"clusterIP"`
		} `json:"dns"`
	} `json:"sandbox"`
	VulnDatabase struct {
		Enabled bool `json:"enabled"`
		Refresh struct {
			Scratch scalar `json:"scratch"`
		} `json:"refresh"`
	} `json:"vulnDatabase"`
	Mocks struct {
		Enabled bool `json:"enabled"`
	} `json:"mocks"`
	PublicURL struct {
		App  string `json:"app"`
		Dex  string `json:"dex"`
		Blob string `json:"blob"`
	} `json:"publicURL"`
}

// privateServers are source control servers of the customer: the ranges and the
// host names that the workloads may reach.
type privateServers struct {
	PrivateCIDRs []string `json:"privateCIDRs"`
	Hosts        []string `json:"hosts"`
}

type scmProvider struct {
	Enabled        bool   `json:"enabled"`
	BaseURL        string `json:"baseURL"`
	ExistingSecret string `json:"existingSecret"`
}

// installedValues reads the computed values of the installed release. For a
// release that helm does not know, they are the values that the chart publishes.
func installedValues(ctx context.Context, k *kube) (*chartValues, map[string]any, error) {
	return revisionValues(ctx, k)
}

// revisionValues returns the values with the defaults of the chart, of the
// revision that flags name, or of the newest one.
func revisionValues(ctx context.Context, k *kube, flags ...string) (*chartValues, map[string]any, error) {
	out, err := k.helm(ctx, append([]string{"get", "values", k.release, "--all", "--output", "json"}, flags...)...)
	if len(flags) == 0 && helmKnowsNoRelease(err) {
		values, raw, factsErr := publishedValues(ctx, k)
		if !errors.Is(factsErr, errNoFacts) {
			return values, raw, factsErr
		}
	}
	if err != nil {
		return nil, nil, fmt.Errorf("read values of release %s: %w", k.release, err)
	}
	var raw map[string]any
	if err := json.Unmarshal(out, &raw); err != nil {
		return nil, nil, fmt.Errorf("decode values of release %s: %w", k.release, err)
	}
	values, err := decodeValues(raw)
	return values, raw, err
}

// publishedValues returns the values that the facts of the release repeat. The
// chart publishes no value that can hold a credential.
func publishedValues(ctx context.Context, k *kube) (*chartValues, map[string]any, error) {
	facts, err := readFacts(ctx, k)
	if err != nil {
		return nil, nil, err
	}
	if len(facts.Values) == 0 {
		return nil, nil, fmt.Errorf("%w: ConfigMap %s has facts schema %d, which holds no values. Update the chart of release %s", release.ErrUnsupportedSchema, name(k.release, "operator"), facts.FactsSchema, k.release)
	}
	values, err := decodeValues(facts.Values)
	if err == nil {
		values.published = true
	}
	return values, facts.Values, err
}

// errNoFacts means that the namespace has no ConfigMap with the facts of the
// release.
var errNoFacts = errors.New("the release has no facts in the cluster")

// readFacts reads the facts of the installed release.
func readFacts(ctx context.Context, k *kube) (chartFacts, error) {
	var configMap manifestObject
	if err := k.getJSON(ctx, &configMap, "configmap", name(k.release, "operator")); err != nil {
		if strings.Contains(err.Error(), "NotFound") {
			err = fmt.Errorf("%w: %w", errNoFacts, err)
		}
		return chartFacts{}, fmt.Errorf("read the facts of release %s: %w", k.release, unreachable(err))
	}
	return configMap.facts()
}

// chartFacts is what the chart derives from its values: facts.json of the
// ConfigMap <release>-operator (templates/operator.yaml).
type chartFacts struct {
	FactsSchema           int    `json:"factsSchema"`
	ReleaseManifestSHA256 string `json:"releaseManifestSHA256"`
	// CLIMinVersion is the oldest CLI that can operate the release. A chart that is not from a release has none.
	CLIMinVersion string `json:"cliMinVersion"`
	// Values are the values that the CLI reads, with the names of values.yaml.
	Values map[string]any `json:"values"`
	// RequiredSecretKeys maps each Secret of the CLI to the keys that the release mounts.
	RequiredSecretKeys map[string][]string `json:"requiredSecretKeys"`
	// LicenseStateSQL keeps the licence state and the counted use of the app
	// database: Keep runs before a restore replaces it, and Merge after.
	LicenseStateSQL struct {
		Keep  string `json:"keep"`
		Merge string `json:"merge"`
	} `json:"licenseStateSQL"`
	// GitHubRelayForwardsDelivered is true when relay of the release also reads
	// the deliveries that another server accepted.
	GitHubRelayForwardsDelivered bool     `json:"githubRelayForwardsDelivered"`
	Products                     []string `json:"products"`
	Version                      string   `json:"version"`
	// TerraformModules maps each platform to the revision of its Terraform module in this release.
	TerraformModules map[string]string `json:"terraformModules"`
	// TerraformModuleNeeded names the module to apply before the release works.
	TerraformModuleNeeded struct {
		Module string `json:"module"`
		Reason string `json:"reason"`
	} `json:"terraformModuleNeeded"`
	BillingMode            string            `json:"billingMode"`
	AIMode                 string            `json:"aiMode"`
	BillingURL             string            `json:"billingURL"`
	PublicURL              map[string]string `json:"publicURL"`
	PostgresHost           string            `json:"postgresHost"`
	PostgresEnv            []any             `json:"postgresEnv"`
	PreflightEnv           []any             `json:"preflightEnv"`
	PreflightChecks        []string          `json:"preflightChecks"`
	SchemaRunnerImage      string            `json:"schemaRunnerImage"`
	SchemaRunnerPullPolicy string            `json:"schemaRunnerPullPolicy"`
	Databases              []string          `json:"databases"`
	// PostgresPasswords names the Secret with the password of each role that
	// signs in with one, and maps its keys to the roles.
	PostgresPasswords struct {
		Secret string            `json:"secret"`
		Items  map[string]string `json:"items"`
	} `json:"postgresPasswords"`
	Blob struct {
		Endpoint  string            `json:"endpoint"`
		Region    string            `json:"region"`
		PathStyle bool              `json:"pathStyle"`
		Secret    string            `json:"secret"`
		TLSSecret string            `json:"tlsSecret"`
		Buckets   map[string]string `json:"buckets"`
		// UsersSecret holds the keys of the in-cluster object store users. The bucket Job fills it.
		UsersSecret string `json:"usersSecret"`
	} `json:"blob"`
	// PostgresTLS names the Secret with the certificate of the bundled PostgreSQL. It is empty without TLS.
	PostgresTLS struct {
		Secret string `json:"secret"`
	} `json:"postgresTLS"`
	ReadonlyPostgres readonlyPostgresFact `json:"readonlyPostgres"`
	TemporalAddress  string               `json:"temporalAddress"`
	KeySecret        string               `json:"keySecret"`
	GeneratedSecret  string               `json:"generatedSecret"`
	MigrationKey     string               `json:"migrationKey"`
	// LicenseCredentialKey is the key of the licence Secret under which the chart reads the install credential.
	LicenseCredentialKey string `json:"licenseCredentialKey"`
	// AlertsTable is true when the bundled Grafana sends the state of its alerts to the API.
	AlertsTable bool `json:"alertsTable"`
	// Workloads are the Deployments and StatefulSets that the values render.
	Workloads []workloadFact `json:"workloads"`
	// TLSSecrets are the Secrets with a certificate that the release mounts.
	TLSSecrets []tlsSecretFact `json:"tlsSecrets"`
	// SandboxesNeeded is false when no feature of the release starts a sandbox.
	SandboxesNeeded *bool `json:"sandboxesNeeded"`
}

// workloadFact is one workload of a release. Versioned is true for a worker whose
// Deployment has the build in its name.
type workloadFact struct {
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	Component string `json:"component"`
	Replicas  *int   `json:"replicas"`
	Versioned bool   `json:"versioned"`
}

// tlsSecretFact is one Secret with a certificate: its keys, what uses it, and what
// makes it (certManager, cloudnativepg, nullify or customer).
type tlsSecretFact struct {
	Secret string   `json:"secret"`
	Keys   []string `json:"keys"`
	Use    string   `json:"use"`
	Source string   `json:"source"`
}

// checkCLI refuses a release that cliVersion cannot operate.
func (f chartFacts) checkCLI(cliVersion string) error {
	m := release.Manifest{Version: f.Version, FactsSchema: f.FactsSchema, CLI: &release.CLIRequirement{MinVersion: f.CLIMinVersion}}
	if err := m.CheckFactsSchema(supportedFactsSchemas...); err != nil {
		return err
	}
	return m.CheckCLI(cliVersion)
}

// manifestObject is the part of a rendered object or ConfigMap that the
// commands read.
type manifestObject struct {
	Kind     string `json:"kind" yaml:"kind"`
	Metadata struct {
		Name   string            `json:"name" yaml:"name"`
		Labels map[string]string `json:"labels" yaml:"labels"`
	} `json:"metadata" yaml:"metadata"`
	Data map[string]string `json:"data" yaml:"data"`
}

func (o manifestObject) facts() (chartFacts, error) {
	var facts chartFacts
	if err := json.Unmarshal([]byte(o.Data["facts.json"]), &facts); err != nil {
		return chartFacts{}, fmt.Errorf("%w: decode facts.json of ConfigMap %s: %w", ErrCommand, o.Metadata.Name, err)
	}
	return facts, nil
}

// PostgresMode identifies where the PostgreSQL databases of a release run.
type PostgresMode string

const (
	// PostgresModeInternal runs the bundled PostgreSQL StatefulSet in the cluster.
	PostgresModeInternal PostgresMode = "internal"
	// PostgresModeCNPG runs a CloudNativePG Cluster in the cluster.
	PostgresModeCNPG PostgresMode = "cloudnativepg"
	// PostgresModeExternal connects to a PostgreSQL server outside the cluster.
	PostgresModeExternal PostgresMode = "external"
)

// PostgresMode returns the configured PostgreSQL mode of the release.
func (v *chartValues) PostgresMode() PostgresMode {
	if v == nil {
		return ""
	}
	return PostgresMode(v.PostgreSQL.Mode)
}

// UsesExternalPostgres reports whether the release connects to an external
// PostgreSQL server.
func (v *chartValues) UsesExternalPostgres() bool {
	return v.PostgresMode() == PostgresModeExternal
}

// UsesCNPG reports whether the release runs PostgreSQL with CloudNativePG.
func (v *chartValues) UsesCNPG() bool {
	return v.PostgresMode() == PostgresModeCNPG
}

// UsesBundledPostgres reports whether the release runs the bundled PostgreSQL
// StatefulSet.
func (v *chartValues) UsesBundledPostgres() bool {
	return v.PostgresMode() == PostgresModeInternal
}

// UsesInClusterPostgres reports whether PostgreSQL runs in the cluster as the
// bundled StatefulSet or a CloudNativePG Cluster.
func (v *chartValues) UsesInClusterPostgres() bool {
	return v.UsesBundledPostgres() || v.UsesCNPG()
}

// UsesRDSIAM reports whether the release connects to an external PostgreSQL
// server with AWS RDS IAM authentication.
func (v *chartValues) UsesRDSIAM() bool {
	return v.UsesExternalPostgres() && v.PostgreSQL.External.Auth == "rdsIam"
}

func (v *chartValues) bundledPostgresTLS() bool {
	return v.UsesBundledPostgres() && v.PostgreSQL.Internal.TLS.Enabled
}

// installedRelease reads the computed values and the facts of the installed
// release.
func installedRelease(ctx context.Context, k *kube) (*chartValues, error) {
	values, _, err := installedValues(ctx, k)
	if err != nil {
		return nil, err
	}
	values.facts, err = readFacts(ctx, k)
	return values, err
}

// helmPlan is the release that helm would create, from a dry run.
type helmPlan struct {
	Manifest string `json:"manifest"`
	Hooks    []struct {
		Manifest string `json:"manifest"`
	} `json:"hooks"`
	Config map[string]any `json:"config"`
	Chart  struct {
		Metadata struct {
			Version string `json:"version"`
		} `json:"metadata"`
		Values map[string]any `json:"values"`
	} `json:"chart"`
}

// dryRun runs helm install or helm upgrade as a dry run with the arguments of
// the real run, so the plan has exactly the values helm would apply. A client
// dry run reads no Secrets of the cluster, which the wizard may create later.
func dryRun(ctx context.Context, k *kube, args ...string) (*helmPlan, error) {
	out, err := k.helm(ctx, append(args, "--dry-run=client", "--output", "json")...)
	if err != nil && strings.Contains(err.Error(), helmBusy) {
		if pending := checkHelmNotPending(ctx, k); pending != nil {
			return nil, pending
		}
	}
	if err != nil {
		return nil, fmt.Errorf("render the chart with the values: %w", err)
	}
	var plan helmPlan
	if err := json.Unmarshal(out, &plan); err != nil {
		return nil, fmt.Errorf("decode helm dry run: %w", err)
	}
	return &plan, nil
}

// merged returns the computed values of the plan: those of the chart with the
// values of the release over them.
func (p *helmPlan) merged() map[string]any {
	merged := map[string]any{}
	mergeValues(merged, p.Chart.Values)
	mergeValues(merged, p.Config)
	return merged
}

// values returns the computed values and the facts of the plan.
func (p *helmPlan) values(release string) (*chartValues, error) {
	merged := p.merged()
	values, err := decodeValues(merged)
	if err != nil {
		return nil, err
	}
	document, err := p.document("ConfigMap", name(release, "operator"))
	if err != nil {
		return nil, err
	}
	var configMap manifestObject
	if err := yaml.Unmarshal(document, &configMap); err != nil {
		return nil, fmt.Errorf("decode rendered ConfigMap: %w", err)
	}
	values.facts, err = configMap.facts()
	values.manifest = p.Manifest
	values.hooks = p.hooks()
	values.chartVersion = p.Chart.Metadata.Version
	values.releaseRegistry, _ = lookupValue(p.Chart.Values, []string{"advanced", "images", "registry"})
	values.config, values.merged = p.Config, merged
	return values, err
}

// hooks returns the rendered hook objects, which helm keeps apart from the
// manifest.
func (p *helmPlan) hooks() string {
	var hooks strings.Builder
	for _, hook := range p.Hooks {
		hooks.WriteString("---\n" + hook.Manifest + "\n")
	}
	return hooks.String()
}

// objects returns all rendered objects of the chart.
func (p *helmPlan) objects() string { return p.Manifest + "\n" + p.hooks() }

// document returns the rendered object with the kind and name.
func (p *helmPlan) document(kind, objectName string) ([]byte, error) {
	documents, err := decodeManifest[yaml.Node](p.Manifest)
	if err != nil {
		return nil, err
	}
	for i := range documents {
		var object manifestObject
		if err := documents[i].Decode(&object); err != nil {
			continue
		}
		if object.Kind == kind && object.Metadata.Name == objectName {
			return yaml.Marshal(&documents[i])
		}
	}
	return nil, fmt.Errorf("%w: the chart renders no %s %s", ErrInvalidOption, kind, objectName)
}

// mergeValues merges the overlay into base in helm's order: maps merge key by
// key, every other value replaces, and null deletes.
func mergeValues(base, overlay map[string]any) {
	for key, value := range overlay {
		if value == nil {
			delete(base, key)
			continue
		}
		next, isMap := value.(map[string]any)
		current, wasMap := base[key].(map[string]any)
		if isMap && wasMap {
			mergeValues(current, next)
			continue
		}
		base[key] = value
	}
}

func decodeValues(raw map[string]any) (*chartValues, error) {
	data, err := json.Marshal(raw)
	if err != nil {
		return nil, fmt.Errorf("encode values: %w", err)
	}
	values := &chartValues{}
	if err := json.Unmarshal(data, values); err != nil {
		return nil, fmt.Errorf("decode values: %w", err)
	}
	return values, nil
}

// name is the chart's nullify.name: <release>-<component>, at most 63
// characters.
func name(release, component string) string {
	full := release + "-" + component
	if len(full) > 63 {
		full = full[:63]
	}
	return strings.TrimSuffix(full, "-")
}

// routed reports whether ingress.mode puts routes in front of the release.
func (v *chartValues) routed() bool {
	return v.Ingress.Mode != "none"
}

func (v *chartValues) jobsNamespace(namespace string) string {
	return firstNonEmpty(v.Advanced.Jobs.Namespace, namespace+"-jobs")
}

// temporalBundled reports a release that runs its own Temporal server.
// runtimeServer returns the separate PostgreSQL server of the runtime tables
// (postgresql.external.hosts.runtime), or "" when the app server holds them.
func (v *chartValues) runtimeServer() string {
	runtime := v.PostgreSQL.External.Hosts.Runtime
	if !v.UsesExternalPostgres() || runtime == "" || runtime == v.PostgreSQL.External.Host {
		return ""
	}
	return runtime
}

// postgresTokenAuth reports whether the workloads sign in to an external
// PostgreSQL with cloud tokens, so that no backup can hold a database dump.
func (v *chartValues) postgresTokenAuth() bool {
	return v.UsesExternalPostgres() && firstNonEmpty(v.PostgreSQL.External.Auth, "password") != "password"
}

func (v *chartValues) temporalBundled() bool {
	return v.Advanced.Temporal.Mode == "bundled"
}

// aiProviderTypes lists the type of each AI provider, the primary first.
func (v *chartValues) aiProviderTypes() []string {
	types := make([]string, 0, len(v.AI.Providers))
	for _, provider := range v.AI.Providers {
		types = append(types, provider.Type)
	}
	return types
}

func (v *chartValues) objectStoreInternal() bool {
	return v.ObjectStore.Mode == "internal"
}

// blobWorkloadIdentity reports an external store that the workloads reach
// with their ServiceAccount identity and no access keys.
func (v *chartValues) blobWorkloadIdentity() bool {
	return !v.objectStoreInternal() && v.ObjectStore.External.Auth == "workloadIdentity"
}

// appURL is the origin of the web app; the API is at <appURL>/api.
func (v *chartValues) appURL() string {
	origins := v.facts.PublicURL
	if app := firstNonEmpty(origins["ui"], origins["app"], v.Advanced.PublicURL.App); app != "" {
		return app
	}

	api := origins["api"]
	if parsed, err := url.Parse(api); err == nil && parsed.Path == "/api" {
		return strings.TrimSuffix(api, "/api")
	}
	return api
}

// dexURL is the public origin of Dex when configured via advanced.publicURL.dex
// or release facts.
func (v *chartValues) dexURL() string {
	return firstNonEmpty(v.facts.PublicURL["dex"], v.Advanced.PublicURL.Dex)
}

// mountedSecretKeys lists the keys of the observability Secrets that the
// values name. The chart mounts each key without optional, so a Pod does not
// start without it: the OTLP headers and client certificate on every
// workload, and the alert receivers on Grafana.
func (v *chartValues) mountedSecretKeys() []sourceSecretKey {
	var keys []sourceSecretKey
	add := func(option, name string, secretKeys ...string) {
		if name == "" {
			return
		}
		for _, key := range secretKeys {
			keys = append(keys, sourceSecretKey{option, secretRef{Name: name, Key: key}})
		}
	}
	o := v.Observability
	if o.Mode == "otlp" {
		add("observability.otlp.headersSecret", o.OTLP.HeadersSecret, "headers")
		for _, signal := range []string{"traces", "metrics", "logs"} {
			add("observability.otlp.signals."+signal+".headersSecret", o.OTLP.Signals[signal].HeadersSecret, "headers")
		}
		add("observability.otlp.tls.clientSecret", o.OTLP.TLS.ClientSecret, "tls.crt", "tls.key")
	}
	if o.Alerting.Enabled {
		for _, severity := range []string{"critical", "warning"} {
			r := o.Alerting.Receivers[severity]
			prefix := "observability.alerting.receivers." + severity + "."
			add(prefix+"slackWebhookSecret", r.SlackWebhookSecret, "url")
			add(prefix+"pagerdutySecret", r.PagerdutySecret, "integration-key")
			add(prefix+"webhookSecret", r.WebhookSecret, "url")
		}
	}
	return keys
}

// referencedSecrets lists the Secrets the values name that the operator
// supplies, by the option that names each one.
func (v *chartValues) referencedSecrets() map[string]string {
	a := v.Advanced
	refs := map[string]string{
		"advanced.keys.existingSecret":                a.Keys.ExistingSecret,
		"advanced.secrets.generatedSecret":            a.Secrets.GeneratedSecret,
		"advanced.temporal.external.tlsSecret":        a.Temporal.External.TLSSecret,
		"advanced.temporal.external.apiKeySecret":     a.Temporal.External.APIKeySecret,
		"advanced.temporal.postgresql.existingSecret": a.Temporal.PostgreSQL.ExistingSecret,
		"advanced.email.smtp.passwordSecret":          a.Email.SMTP.PasswordSecret,
		"identity.clientSecretSecret":                 v.Identity.ClientSecretSecret,
		"identity.dex.connectorSecret":                v.Identity.Dex.ConnectorSecret,
	}
	if v.AI.Enabled {
		refs["advanced.aiGateway.signingKeySecret"] = a.AIGateway.SigningKeySecret
		for i, provider := range v.AI.Providers {
			refs[fmt.Sprintf("ai.providers[%d].auth.apiKeySecret", i)] = provider.Auth.APIKeySecret.Name
			refs[fmt.Sprintf("ai.providers[%d].auth.credentialsSecret", i)] = provider.Auth.CredentialsSecret.Name
		}
	}
	for _, ref := range v.mountedSecretKeys() {
		refs[ref.option] = ref.Name
	}
	for i, secret := range a.Images.PullSecrets {
		refs[fmt.Sprintf("advanced.images.pullSecrets[%d].name", i)] = secret.Name
	}
	for i, tenant := range a.Tenants {
		refs[fmt.Sprintf("advanced.tenants[%d].azureAppSecret", i)] = tenant.AzureAppSecret
	}
	if v.TLS.Mode == "secret" && v.routed() {
		refs["tls.secretName"] = v.TLS.SecretName
	}
	switch v.PostgresMode() {
	case PostgresModeInternal:
		refs["postgresql.internal.existingSecret"] = v.PostgreSQL.Internal.ExistingSecret
		refs["postgresql.internal.tls.existingSecret"] = v.PostgreSQL.Internal.TLS.ExistingSecret
	case PostgresModeCNPG:
		refs["postgresql.cloudnativepg.existingSecret"] = v.PostgreSQL.CloudNativePG.ExistingSecret
	default:
		refs["postgresql.external.existingSecret"] = v.PostgreSQL.External.ExistingSecret
		refs["postgresql.external.clientCertSecret"] = v.PostgreSQL.External.ClientCertSecret
	}
	refs["license.existingSecret"] = v.License.ExistingSecret
	if v.objectStoreInternal() {
		refs["objectStore.internal.existingSecret"] = v.ObjectStore.Internal.ExistingSecret
		refs["objectStore.internal.tls.existingSecret"] = v.ObjectStore.Internal.TLS.ExistingSecret
	} else if !v.blobWorkloadIdentity() {
		refs["objectStore.external.accessKey.existingSecret"] = v.ObjectStore.External.AccessKey.ExistingSecret
	}
	if v.GitHub.Enabled {
		refs["github.existingSecret"] = v.GitHub.ExistingSecret
	}
	for option, provider := range map[string]scmProvider{"advanced.scm.gitlab": a.SCM.GitLab, "advanced.scm.bitbucket": a.SCM.Bitbucket, "advanced.scm.azureDevOps": a.SCM.AzureDevOps} {
		if provider.Enabled {
			refs[option+".existingSecret"] = provider.ExistingSecret
		}
	}
	refs["advanced.integrations.gitlab.existingSecret"] = a.Integrations.GitLab.ExistingSecret
	for i, secret := range a.EnvSecrets {
		refs[fmt.Sprintf("advanced.envSecrets[%d]", i)] = secret
	}
	for i, secret := range a.SecretParams.ExistingSecrets {
		refs[fmt.Sprintf("advanced.secretParams.existingSecrets[%d]", i)] = secret.Name
	}
	for i, secret := range a.Secrets.ExistingSecrets {
		refs[fmt.Sprintf("advanced.secrets.existingSecrets[%d]", i)] = secret.Name
	}
	return refs
}

// referencedConfigMaps lists the ConfigMaps the values name.
func (v *chartValues) referencedConfigMaps() map[string]string {
	refs := map[string]string{
		"advanced.trust.caConfigMap":      v.Advanced.Trust.CAConfigMap,
		"advanced.email.smtp.caConfigMap": v.Advanced.Email.SMTP.CAConfigMap,
	}
	if v.UsesExternalPostgres() {
		refs["postgresql.external.caConfigMap"] = v.PostgreSQL.External.CAConfigMap
	}
	for i, configMap := range v.Advanced.Params.ConfigMaps {
		refs[fmt.Sprintf("advanced.params.configMaps[%d]", i)] = configMap.Name
	}
	return refs
}

func (v *chartValues) imageOverrides() map[string]bool {
	refs := map[string]bool{}
	for _, value := range v.Advanced.Images.Overrides {
		if ref, ok := value.(string); ok && strings.TrimSpace(ref) != "" {
			refs[strings.TrimSpace(ref)] = true
		}
	}
	return refs
}

func (v *chartValues) managedPullRegistry() string {
	if !v.Advanced.Images.PullCredentials.Enabled {
		return ""
	}
	registry, _, _ := strings.Cut(v.Advanced.Images.Registry, "/")
	return registry
}
