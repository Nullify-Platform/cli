package operator

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/mail"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/pflag"
	"golang.org/x/term"
	"gopkg.in/yaml.v3"
)

// bitbucketWorkspaceIDPattern is the workspace id of a Bitbucket Data Center
// tenant, which the chart takes without braces.
var bitbucketWorkspaceIDPattern = regexp.MustCompile(`^[A-Za-z0-9-]+$`)

// Choices of --scm.
const (
	scmGitHub              = "github"
	scmGitHubEnterprise    = "github-enterprise"
	scmGitLab              = "gitlab"
	scmBitbucketDataCenter = "bitbucket-datacenter"
	// scmFromValues is the answer for source control that only the -f values
	// files of setup write: Bitbucket Cloud and Azure DevOps.
	scmFromValues = "values-files"
)

// githubCom is the URL of GitHub.com.
const githubCom = "https://github.com"

// albIngressClass is the class of the AWS Load Balancer Controller. An ALB
// ends TLS with an ACM certificate and cannot use a certificate in a
// Kubernetes Secret.
const albIngressClass = "alb"

// postgresIAMOwner is the default owner role with RDS IAM sign-in. It is not
// postgres, the usual master user: the rds_iam grant stops the password
// sign-in of a role, and the bootstrap Job signs in as the master user.
const postgresIAMOwner = "nullify_owner"

// dexPasswordKey is the key of the password of the role nullify_dex, the
// chart default of advanced.postgresql.roles.dex.
const dexPasswordKey = "nullify_dex-password"

// temporalPasswordKey is the key of the password of the Temporal role.
const temporalPasswordKey = "temporal-password"

// scmCAMountPath is the file of the advanced.trust.caConfigMap CA in the Dex
// Pod.
const scmCAMountPath = "/etc/nullify/ca/ca.crt"

// aiProviderNullify is the --ai-providers answer for the Nullify AI gateway
// of the licence: AI on and no provider of the customer.
const aiProviderNullify = "nullify"

var (
	scaffoldProfiles = []string{"minimal", "production", string(ConnectivityAirgapped)}
	ingressModes     = []string{"ingress", "gateway"}
	webhookModes     = []string{"direct", "relay"}
	tlsModes         = []string{"certManager", "secret", "upstream"}
	identityModes    = []string{"dex", "oidc"}
	ownerTypes       = []string{"Organization", "User"}
	scmModes         = []string{scmGitHub, scmGitHubEnterprise, scmGitLab, scmBitbucketDataCenter}
	dependencyModes  = []string{"internal", "external"}
	postgresSSLModes = []string{"verify-full", "verify-ca", "require"}
	postgresVendors  = []string{"generic", "rds", "aurora", "cloudsql", "alloydb", "azure", "oci", "ibm", "alibaba"}
	storeProviders   = []string{"s3", "s3Compatible"}
	postgresAuths    = []string{"password", "rdsIam"}
	storeAuths       = []string{"accessKey", "workloadIdentity"}
	booleans         = []string{"true", "false"}

	// knownIngressClasses are the classes whose controller Pods the chart
	// admits without ingress.allowFrom.
	knownIngressClasses = []string{"nginx", "nginx-internal", "traefik", "webapprouting.kubernetes.azure.com"}
	observeModes        = []string{"bundled", "otlp", "off"}

	// platformPublicClasses is the internet-facing class of the webhook
	// ingress (exposure.webhooks) that the chart takes for each platform
	// when exposure.webhooks.className is empty. Other platforms need the
	// class.
	platformPublicClasses = map[string]string{"eks": "alb", "gke": "gce", "aks": "nginx-public", "iks": "public-iks-k8s-nginx", "openshift": "openshift-public"}

	// anyNamespaceIngressPods are the classes whose default peers are Pods
	// with one label in any namespace; the value is the usual namespace of
	// the controller. The Pods of a public controller of the same kind match
	// these peers too, so with a public webhook ingress the chart requires
	// ingress.allowFrom.
	anyNamespaceIngressPods = map[string]string{"nginx": "ingress-nginx", "traefik": "traefik"}

	// cloudIngressClasses are the classes of cloud load balancers that send
	// traffic straight to Pod IPs; ingress.allowFrom needs their ranges.
	cloudIngressClasses = []string{"alb", "gce", "gce-internal", "azure-application-gateway", "native-ic-ingress-class"}

	// nullifyGatewayModels are the models that the Nullify AI gateway serves
	// (ai.mode=nullifyGateway in the chart).
	nullifyGatewayModels = []string{"glm-5.3", "glm-5.3-flash", "opus-5.5", "sonnet-5.5"}
	// aiProviderTypeOf maps the --ai-providers names to the ai.providers types.
	aiProviderTypeOf = map[string]string{"anthropic": "anthropic", "fireworks": "fireworks", "bedrock": "bedrock", "openaiCompatible": "openai-compatible"}

	// knownFeatures are the keys of the chart's features value.
	knownFeatures = []string{
		"sast", "sca", "secrets", "containers", "cspm", "scpm", "dast", "prReview", "autofix", "repoContext",
		"threatResearch", "managerChat", "notifications", "ticketing", "selfServePentest", "packageFirewall",
	}
)

// Names of the Secrets and ConfigMaps the generated values refer to.
const (
	githubAppSecret     = "nullify-github-app"
	gitlabSCMSecret     = "nullify-gitlab-scm"
	gitlabOAuthSecret   = "nullify-gitlab-integration"
	dexConnectorSecret  = "nullify-dex-connectors"
	oidcSecret          = "nullify-oidc"
	aiSecret            = "nullify-ai"
	tlsSecretName       = "nullify-tls"
	postgresSecretName  = "nullify-postgres"
	postgresCAConfigMap = "nullify-postgres-ca"
	objectStoreSecret   = "nullify-object-store"
	keysSecretName      = "nullify-keys"
)

// answers are the inputs of nullify selfhosted values init and of the install
// wizard. Both build the values file from them in one way.
type answers struct {
	catalog       *Catalog
	output        string
	force         bool
	keysSecret    string
	createSecrets bool
	// kept names the Secrets and ConfigMaps of the answers that an earlier setup
	// made and that the cluster has: setup asks nothing for them.
	kept map[string]bool

	platform     string
	webhooks     string
	webhookHost  string
	webhookClass string
	// webhookGateway is the internet-facing Gateway of the webhook host, as
	// namespace/name[/section], with ingress.mode gateway.
	webhookGateway string
	// webhookAllowFrom are the CIDRs that reach the webhook port of the api:
	// the subnets of the internet-facing load balancer or the Pods of its
	// controller (exposure.webhooks.allowFrom).
	webhookAllowFrom string
	bedrockRegion    string
	bedrockModelSpec string
	bedrockModels    []any
	sandboxDNSIP     string
	// certManager is true when the wizard finds the cert-manager Certificate
	// API in the cluster: then cert-manager issues the certificates of the
	// bundled Temporal.
	certManager bool
	// certManagerChecked is true when the wizard looked for the cert-manager
	// API in the cluster. Without it there, the TLS question offers secret.
	certManagerChecked   bool
	profile              string
	domain               string
	ingressMode          string
	ingressClass         string
	gatewayParent        string
	ingressPeerNamespace string
	ingressPeerCIDRs     string
	tlsMode              string
	tlsIssuer            string
	identityMode         string
	scm                  string
	gitlabBaseURL        string
	gitlabGroupID        string
	gitlabGroupName      string
	gitlabOAuthClientID  string
	gitlabSigninClientID string
	oidcIssuer           string
	adminGroup           string
	oidcClientID         string
	dexGitHubOrg         string
	githubBaseURL        string
	githubAppID          string
	githubAppSlug        string
	githubClientID       string
	githubOwnerID        string
	githubOwnerType      string
	githubInstallationID string
	adminEmail           string
	postgresMode         string
	postgresProvider     string
	postgresHost         string
	postgresPort         string
	postgresSSLMode      string
	postgresCAFile       string
	postgresProvision    string
	postgresAuth         string
	postgresAWSRegion    string
	postgresOwnerUser    string
	storeMode            string
	storeProvider        string
	storeAuth            string
	storeRegion          string
	storeEndpoint        string
	storePathStyle       string
	bucketPrefix         string
	aiProviders          string
	aiBaseURL            string
	aiModelSpec          string
	modelSmall           string
	modelStandard        string
	modelLarge           string
	observabilityMode    string
	otlpEndpoint         string
	alertReceiver        string
	features             string
	sandboxRuntimeClass  string
	temporalAddress      string
	kubeAPICIDRs         string
	// sandboxSecurityGroups are the security groups of the sandbox Pods on
	// eks. Without one, networkCoversNodes says if Calico or Cilium keeps
	// these Pods from the nodes and the control plane. vpcCNIAlone is true
	// when the cluster shows the Amazon VPC CNI as its only network plugin.
	sandboxSecurityGroups string
	networkCoversNodes    string
	vpcCNIAlone           bool
	// scmCIDRs are the CIDRs of a GitHub Enterprise Server or Bitbucket Data
	// Center server on a private network.
	scmCIDRs  string
	scmCAFile string
	// privateCIDRs and privateCAFile are the CIDRs and the CA of an identity
	// provider or an AI gateway on the customer's network.
	privateCIDRs           string
	privateCAFile          string
	bitbucketWorkspaceID   string
	bitbucketWorkspaceName string
	// licenseAirgapped is set when the licence of the install is air-gapped.
	licenseAirgapped bool
	// licenseAIMode is the ai.mode that the licence decides, or empty.
	licenseAIMode string
	// postgresStorage is the volume size of a database in the release, or
	// empty for the default of the chart.
	postgresStorage string
	// postgresStorageGuess is set when no cluster confirmed postgresStorage.
	postgresStorageGuess bool
	// licensePentests is set when the licence has the pentest product.
	licensePentests bool
	// objectStoreCIDRs are the CIDRs of an external object store that the
	// sandbox guests reach when the release has no public egress.
	objectStoreCIDRs    []string
	imageRegistry       string
	imagePullSecret     string
	awsRoleARN          string
	sbomImageMirror     string
	vulndbBundleVersion string

	// secretInputs are the customer's secret values by flag name: file:<path>,
	// env:<variable>, or the text that the operator typed on the terminal.
	secretInputs map[string]*string
	// valuesAnswered holds the flags of the questions that the -f values
	// files of setup answer. Setup does not ask them.
	valuesAnswered map[string]bool
	// valuesGiven holds the answers that the values files give, by flag. The
	// chart checks them: it takes more choices than the questions offer.
	valuesGiven map[string]string
	// otherConnectors is true when the values files sign people in through
	// Dex connectors other than GitHub and GitLab, such as LDAP. Setup then
	// does not know the keys of the connector Secret.
	otherConnectors bool
	// valuesAIProviders are the AI providers of a values file that also names
	// providers which no --ai-providers answer gives. Setup makes their keys.
	valuesAIProviders []string
	// allowPublicApp and autofixOff are exposure.allowPublicApp true and
	// features.autofix false in a values file.
	allowPublicApp, autofixOff bool
	// postgresMaster is true when setup has the master user of the database
	// server, so that the bootstrap Job of the chart creates the roles.
	postgresMaster bool
	// temporalUser and temporalSecret are the role of the bundled Temporal
	// with IAM sign-in, and the Secret of its password, from a values file.
	temporalUser, temporalSecret string
	// referenced holds the names that the merged values of setup use. When
	// it is set, setup makes only the Secrets that the values name.
	referenced map[string]bool

	// githubCreate is true when setup creates the GitHub App through the
	// manifest flow of github create (--github-create, or yes on the
	// terminal). Until it does, the App questions are not asked.
	githubCreate bool
	// githubOrg is the owner of the App that setup creates (--github-org).
	githubOrg string
	// githubAppName is the name of that App (--github-app-name).
	githubAppName string
	// githubCode is the address of the browser after a person confirmed the
	// App on another machine (--github-code).
	githubCode string
	// githubAppHook runs once when collect comes to the GitHub App
	// questions: setup reads, creates or completes the App there. Nil asks
	// the questions.
	githubAppHook  func() error
	githubHookDone bool
	// knownSecrets are secret values by flag that setup has already: those
	// of the GitHub App that it created, or of the GitHub App Secret in the
	// cluster.
	knownSecrets map[string]string
	// existingSecrets are the Secrets that are in the cluster already, by name.
	existingSecrets map[string]bool

	aiModel map[string]any
}

type question struct {
	field    *string
	flag     string
	prompt   string
	choices  []string
	fallback string
	optional bool
	secret   bool
	usage    string
	// flagOnly is true for an answer that only a flag or a values file
	// gives: the wizard does not ask it.
	flagOnly bool
}

// sandboxNetworkRefusal is the refusal of the chart for an eks install whose
// sandbox Pods can reach the nodes and the control plane.
const sandboxNetworkRefusal = "platform eks needs advanced.jobs.sandbox.securityGroupIds (the sandbox_pod_security_group_id output of infra/eks): the VPC CNI does not apply NetworkPolicy to the addresses of the nodes and the control plane, so no sandbox starts and no dependency scan finishes. With Calico or Cilium as the network policy engine, set advanced.networkPolicy.coversNodeAddresses=true; with the VPC CNI alone this value is not enough. See the page Amazon EKS, Security Groups for Pods"

// vpcCNIAloneRefusal refuses an eks install without sandbox security groups
// on a cluster whose only network plugin is the Amazon VPC CNI.
const vpcCNIAloneRefusal = "the Amazon VPC CNI is the only network plugin of this cluster, and it does not apply NetworkPolicy to the addresses of the nodes and the control plane, " +
	"so advanced.networkPolicy.coversNodeAddresses is not enough and the release refuses to start every sandbox. " +
	"Give the sandbox Pods security groups of their own with --sandbox-security-group-ids (the sandbox_pod_security_group_id output of infra/eks), " +
	"with ENABLE_POD_ENI set to \"true\" in the configuration of the vpc-cni add-on, or install Calico or Cilium as the network policy engine"

var securityGroupID = regexp.MustCompile(`^sg-[0-9a-f]+$`)

// alertSecretOptions maps each kind of --alert-receiver to the chart option
// that names its Secret.
var alertSecretOptions = map[string]string{"slack": "slackWebhookSecret", "pagerduty": "pagerdutySecret", "webhook": "webhookSecret"}

var alertSecretName = regexp.MustCompile(`^[a-z0-9]([-.a-z0-9]{0,251}[a-z0-9])?$`)

// alertReceiverSecret returns the chart option and the Secret name of
// --alert-receiver, and false when the answer is empty or not valid.
func (a *answers) alertReceiverSecret() (option, secret string, ok bool) {
	kind, secret, _ := strings.Cut(a.alertReceiver, ":")
	option = alertSecretOptions[kind]
	return option, secret, option != "" && alertSecretName.MatchString(secret)
}

func (a *answers) external(mode string) bool { return mode == "external" }

func (a *answers) usesInternalPostgres() bool {
	return PostgresMode(a.postgresMode) == PostgresModeInternal
}

func (a *answers) usesExternalPostgres() bool {
	return PostgresMode(a.postgresMode) == PostgresModeExternal
}

// externalStore reports an external object store that the questions write. The
// values files of setup write the others (Google Cloud Storage, Azure Blob).
func (a *answers) externalStore() bool {
	return a.external(a.storeMode) && (a.storeProvider == "" || slices.Contains(storeProviders, a.storeProvider))
}

func (a *answers) applyInstallProfile(p InstallProfile) {
	a.licenseAirgapped = p.IsAirgapped()
	a.licenseAIMode = string(p.AIMode)
}

func (a *answers) installProfile() InstallProfile {
	p := InstallProfile{
		AIMode: AIMode(a.licenseAIMode),
	}
	if a.profile == string(ConnectivityAirgapped) || a.licenseAirgapped {
		p.Connectivity = ConnectivityAirgapped
		p.BillingMode = BillingModeOffline
	}
	return p
}

// airgapped reports an air-gapped install: the airgapped profile or an
// air-gapped licence.
func (a *answers) airgapped() bool { return a.installProfile().IsAirgapped() }

// githubApp reports a GitHub App install: GitHub.com or GitHub Enterprise
// Server.
func (a *answers) githubApp() bool {
	return a.scm == "" || a.scm == scmGitHub || a.scm == scmGitHubEnterprise
}

// privateServer reports a source control server on the customer's network:
// GitHub Enterprise Server, Bitbucket Data Center or GitLab Self-Managed.
func (a *answers) privateServer() bool {
	return a.scm == scmGitHubEnterprise || a.scm == scmBitbucketDataCenter || a.selfManagedGitLab()
}

func (a *answers) selfManagedGitLab() bool {
	return a.scm == scmGitLab && a.gitlabBaseURL != "" && hostOf(a.gitlabBaseURL) != "gitlab.com"
}

// managedCloud reports a managed Kubernetes service of a cloud, which has
// managed databases and buckets.
func (a *answers) managedCloud() bool {
	for _, platform := range managedPlatformOfCloud {
		if a.platform == platform {
			return true
		}
	}
	return false
}

// scmCAConfigMap is the ConfigMap of the CA of the source control server.
func (a *answers) scmCAConfigMap() string {
	if a.scm == scmBitbucketDataCenter {
		return "bitbucket-ca"
	}
	if a.scm == scmGitLab {
		return "gitlab-ca"
	}
	return "ghes-ca"
}

func (a *answers) aiProviderList() []string {
	if a.aiProviders == "" || a.aiProviders == "off" {
		return nil
	}
	return strings.Split(a.aiProviders, ",")
}

func (a *answers) gateway() bool { return a.aiProviders == "openaiCompatible" }

// nullifyGateway reports that the models come from the Nullify AI gateway of
// the licence, with no provider of the customer.
func (a *answers) nullifyGateway() bool { return a.aiProviders == aiProviderNullify }

// dataStoreHint tells the customer of a managed cloud what internal means.
func (a *answers) dataStoreHint(service string) string {
	if !a.managedCloud() {
		return ""
	}
	return ": external (the " + service + " of your cloud; with the Nullify Terraform module, stop and pass -f values-infra.yaml), or internal (in the cluster, for a trial only)"
}

// questions lists the answers in the order they are asked. Later questions
// depend on earlier answers, so the list is built again after each answer.
func (a *answers) questions() []question {
	profileDefault := func(minimal, other string) string {
		if a.profile == "minimal" || a.valuesAnswered["profile"] {
			return minimal
		}
		return other
	}
	storeDefault := profileDefault("internal", "external")
	if a.managedCloud() && storeDefault == "internal" {
		storeDefault = ""
	}
	p := a.installProfile()
	aiDefault := "anthropic,fireworks"
	switch {
	case p.UsesNullifyGateway():
		aiDefault = aiProviderNullify
	case p.IsAirgapped() || p.UsesCustomerGateway():
		aiDefault = "openaiCompatible"
	}

	qs := []question{
		{field: &a.platform, flag: "platform", prompt: "Platform of the cluster", choices: platforms,
			usage: "eks, gke, aks, oke, iks, ack, openshift or onprem (nullify selfhosted setup detects it): the defaults of the ingress class, storage class, sandbox runtime class and workload identity"},
		{field: &a.scm, flag: "scm", prompt: "Source control system", choices: scmModes, fallback: scmGitHub,
			usage: "github (a GitHub App on GitHub.com), github-enterprise (a GitHub App on GitHub Enterprise Server), gitlab (a self-managed GitLab or GitLab.com; " +
				"the tenant is one top-level group) or bitbucket-datacenter (Bitbucket Data Center or Server; an admin connects it in the web app after the install)"},
		{field: &a.sandboxDNSIP, flag: "sandbox-dns-ip", prompt: "Fixed ClusterIP of the sandbox DNS resolver (empty: the cluster assigns one)", optional: true,
			usage: "optional fixed ClusterIP of the sandbox DNS resolver, a free IP address of the Service CIDR; required only with Firecracker sandboxes (advanced.sandbox.runtime firecracker)", flagOnly: true},
		{field: &a.profile, flag: "profile", prompt: "Profile", choices: scaffoldProfiles, fallback: "minimal",
			usage: "minimal (internal PostgreSQL and object store), production (your PostgreSQL and object store) or airgapped"},
		{field: &a.domain, flag: "domain", prompt: "Base DNS name (the app and the API at <domain>, the object store at blob.<domain>)"},
		{field: &a.webhooks, flag: "webhooks", prompt: "Webhooks of GitHub and the other git servers", choices: webhookModes, fallback: "direct",
			usage: "direct (the git servers send webhooks to the install; GitHub.com and GitLab.com reach a public webhook ingress of its own, --webhook-host) " +
				"or relay (they cannot: the install reads the GitHub deliveries and the changes of each relay connection itself, and nothing is public)"},
		{field: &a.ingressMode, flag: "ingress-mode", prompt: "Routing", choices: ingressModes, fallback: "ingress", usage: "ingress (an Ingress) or gateway (Gateway API HTTPRoutes)"},
	}
	tlsDefault, tlsChoices := "certManager", tlsModes
	if a.certManagerChecked && !a.certManager {
		tlsDefault = "secret"
	}
	if a.ingressMode == "gateway" {
		gatewayNamespace, _, _ := strings.Cut(a.gatewayParent, "/")
		tlsDefault = "upstream"
		qs = append(qs,
			question{field: &a.gatewayParent, flag: "gateway-parent", prompt: "Gateway as namespace/name[/section]"},
			question{field: &a.ingressPeerCIDRs, flag: "ingress-peer-cidrs", optional: true,
				prompt: "Address ranges of the Gateway load balancer, comma-separated, only when it runs outside the cluster, such as a GKE Gateway (empty: the Gateway has proxy Pods)", usage: ingressPeerCIDRsUsage})
		if a.ingressPeerCIDRs == "" {
			qs = append(qs, question{field: &a.ingressPeerNamespace, flag: "ingress-peer-namespace", prompt: "Namespace of the Gateway proxy Pods, which the NetworkPolicy admits",
				fallback: gatewayNamespace, usage: "namespace of the ingress controller or Gateway proxy Pods, which the NetworkPolicy admits"})
		}
	} else if a.ingressMode != "none" {
		qs = append(qs, question{field: &a.ingressClass, flag: "ingress-class", prompt: "IngressClass of your private ingress controller", fallback: a.ingressClassDefault(),
			usage: "IngressClass of your private ingress controller, for the web app and the API. On openshift, openshift-<name> of an IngressController with scope Internal: the default one has a public load balancer on most clouds"})
		if a.usesALB() {
			tlsDefault = "upstream"
			if a.tlsMode == "" {
				tlsChoices = []string{"upstream"}
			}
		}
		switch {
		case anyNamespaceIngressPods[a.ingressClass] != "" && a.saasWebhooks():
			qs = append(qs, question{field: &a.ingressPeerNamespace, flag: "ingress-peer-namespace", prompt: "Namespace of the private ingress controller Pods, which the NetworkPolicy admits",
				fallback: firstNonEmpty(ingressNamespaceDefault(a.platform), anyNamespaceIngressPods[a.ingressClass]),
				usage:    "namespace of the ingress controller or Gateway proxy Pods, which the NetworkPolicy admits"})
		case a.chartAdmitsIngressClass():
		case slices.Contains(cloudIngressClasses, a.ingressClass):
			qs = append(qs, question{field: &a.ingressPeerCIDRs, flag: "ingress-peer-cidrs",
				prompt: "Address ranges of the cloud load balancers that send traffic to the Pods, comma-separated, which the NetworkPolicy admits" + a.loadBalancerSubnets(),
				usage:  ingressPeerCIDRsUsage})
		default:
			qs = append(qs, question{field: &a.ingressPeerNamespace, flag: "ingress-peer-namespace", prompt: "Namespace of the ingress controller Pods, which the NetworkPolicy admits",
				fallback: ingressNamespaceDefault(a.platform),
				usage:    "namespace of the ingress controller or Gateway proxy Pods, which the NetworkPolicy admits"})
		}
	}
	qs = append(qs, question{field: &a.tlsMode, flag: "tls-mode", prompt: "TLS", choices: tlsChoices, fallback: tlsDefault,
		usage: "certManager (a ClusterIssuer issues the certificate; ingress mode only), secret (the Secret nullify-tls) or upstream (a load balancer or the Gateway listener ends TLS; the only choice with an AWS ALB, which takes its certificate from ACM)"})
	if a.tlsMode == "certManager" {
		qs = append(qs, question{field: &a.tlsIssuer, flag: "tls-issuer", prompt: "cert-manager ClusterIssuer"})
	}

	identityDefault := "dex"
	if a.scm == scmBitbucketDataCenter {
		identityDefault = "oidc"
	}
	qs = append(qs, question{field: &a.identityMode, flag: "identity-mode", prompt: "Sign-in", choices: identityModes, fallback: identityDefault,
		usage: "dex (people sign in with GitHub or GitLab through Dex) or oidc (your OIDC issuer; the only choice with bitbucket-datacenter)"})
	switch {
	case a.identityMode == "oidc":
		qs = append(qs,
			question{field: &a.oidcIssuer, flag: "oidc-issuer", prompt: "OIDC issuer URL"},
			question{field: &a.oidcClientID, flag: "oidc-client-id", prompt: "OIDC client id", fallback: "nullify"},
			question{field: &a.adminGroup, flag: "admin-group", prompt: adminGroupPrompt(a.oidcIssuer), optional: !entraIssuer(a.oidcIssuer),
				usage: "group of the OIDC issuer whose members are administrators (identity.roleMapping); with Microsoft Entra ID, the object id of the group, and required"})
	case a.scm == scmGitLab:
		qs = append(qs, question{field: &a.gitlabSigninClientID, flag: "gitlab-signin-client-id", prompt: "Client id of the GitLab OAuth application for sign-in (Dex)"})
	case a.githubApp():
		qs = append(qs, question{field: &a.dexGitHubOrg, flag: "dex-github-org", prompt: "GitHub organization whose members may sign in"})
	}

	switch a.scm {
	case scmFromValues:
	case scmBitbucketDataCenter:
		qs = append(qs,
			question{field: &a.bitbucketWorkspaceID, flag: "bitbucket-workspace-id", prompt: "Workspace id of the tenant: a stable id that you choose (letters, digits and dashes; the tenant is Bitbucket-<id>)"},
			question{field: &a.bitbucketWorkspaceName, flag: "bitbucket-workspace-name", prompt: "Display name of the tenant", fallback: a.bitbucketWorkspaceID},
			question{field: &a.scmCIDRs, flag: "scm-cidrs", prompt: "Private CIDRs of the Bitbucket Data Center server, comma-separated (RFC 1918, /16 or narrower)",
				usage: "CIDRs of the GitHub Enterprise Server, GitLab Self-Managed or Bitbucket Data Center server, comma-separated (Bitbucket Data Center: RFC 1918, /16 or narrower)"},
			question{field: &a.scmCAFile, flag: "scm-ca-file", prompt: "PEM file of the CA that signed the server certificate (empty: a public CA)", optional: true,
				usage: "PEM file of the CA that signed the certificate of the GitHub Enterprise Server, GitLab Self-Managed or Bitbucket Data Center server"},
		)
	case scmGitLab:
		qs = append(qs,
			question{field: &a.gitlabBaseURL, flag: "gitlab-base-url", prompt: "GitLab URL (https; the external_url of GitLab)"},
			question{field: &a.gitlabGroupID, flag: "gitlab-group-id", prompt: "Numeric id of the top-level GitLab group (the tenant)"},
			question{field: &a.gitlabGroupName, flag: "gitlab-group-name", prompt: "Path of the top-level GitLab group"},
			question{field: &a.gitlabOAuthClientID, flag: "gitlab-oauth-client-id", prompt: "Client id of the GitLab OAuth application of the connect flow (empty: the token path only)", optional: true},
		)
		if a.selfManagedGitLab() {
			qs = append(qs,
				question{field: &a.scmCIDRs, flag: "scm-cidrs", prompt: "CIDRs of the GitLab server, comma-separated (empty: on a public address)", optional: !a.airgapped()},
				question{field: &a.scmCAFile, flag: "scm-ca-file", prompt: "PEM file of the CA that signed the server certificate (empty: a public CA)", optional: true})
		}
	default:
		baseURL := question{field: &a.githubBaseURL, flag: "github-base-url", prompt: "GitHub URL", fallback: githubCom,
			usage: "GitHub Enterprise Server URL (https origin; --scm github-enterprise)"}
		if a.scm == scmGitHubEnterprise {
			baseURL.prompt, baseURL.fallback = "GitHub Enterprise Server URL (https origin)", ""
		}
		app := []question{
			{field: &a.githubAppID, flag: "github-app-id", prompt: "GitHub App id"},
			{field: &a.githubAppSlug, flag: "github-app-slug", prompt: "GitHub App slug (the name in its URL)", optional: true},
			{field: &a.githubClientID, flag: "github-client-id", prompt: "GitHub App client id", optional: a.identityMode == "oidc" && a.valuesAnswered["github-app-id"]},
			{field: &a.githubOwnerID, flag: "github-owner-id", prompt: "GitHub owner id of the organization or user (the tenant)"},
			{field: &a.githubOwnerType, flag: "github-owner-type", prompt: "GitHub owner type", choices: ownerTypes, fallback: "Organization"},
			{field: &a.githubInstallationID, flag: "github-installation-id", prompt: "GitHub App installation id (install the App on the organization first; the id ends its settings URL, .../settings/installations/<id>)",
				usage: "GitHub App installation id: install the App on the organization first; the id ends the URL of its settings page (.../settings/installations/<id>). The release does not start without it"},
		}
		if a.githubCreatePlanned() {
			for i := range app {
				app[i].optional, app[i].flagOnly = true, true
			}
		}
		qs = append(append(qs, baseURL), app...)
		if a.scm == scmGitHubEnterprise {
			qs = append(qs,
				question{field: &a.scmCIDRs, flag: "scm-cidrs", prompt: "CIDRs of GitHub Enterprise Server, comma-separated (empty: on a public address)", optional: !a.airgapped()},
				question{field: &a.scmCAFile, flag: "scm-ca-file", prompt: "PEM file of the CA that signed the server certificate (empty: a public CA)", optional: true})
		}
	}
	qs = append(qs,
		question{field: &a.adminEmail, flag: "admin-email", prompt: "Email of the first administrator", optional: a.identityMode == "oidc" && a.adminGroup != ""},
		question{field: &a.postgresMode, flag: "postgres-mode", prompt: "PostgreSQL" + a.dataStoreHint("database"), choices: dependencyModes, fallback: storeDefault,
			usage: "internal (a PostgreSQL StatefulSet in the release) or external (your server)"},
	)
	if a.usesExternalPostgres() {
		qs = append(qs,
			question{field: &a.postgresProvider, flag: "postgres-provider", prompt: "PostgreSQL provider", choices: postgresVendors, fallback: "generic"},
		)
		ownerDefault := "postgres"
		if a.awsDatabase() {
			qs = append(qs, question{field: &a.postgresAuth, flag: "postgres-auth", prompt: "PostgreSQL sign-in: password, or rdsIam (an RDS IAM token from the workload identity)",
				choices: postgresAuths, fallback: awsDefault(a.platform, "rdsIam", "password")})
			if a.postgresAuth == "rdsIam" {
				ownerDefault = postgresIAMOwner
				qs = append(qs, question{field: &a.postgresAWSRegion, flag: "postgres-aws-region", prompt: "AWS region of the database"})
			}
		}
		qs = append(qs,
			question{field: &a.postgresHost, flag: "postgres-host", prompt: "PostgreSQL host"},
			question{field: &a.postgresPort, flag: "postgres-port", prompt: "PostgreSQL port", fallback: "5432"},
			question{field: &a.postgresSSLMode, flag: "postgres-ssl-mode", prompt: "PostgreSQL sslmode", choices: a.sslModeChoices(), fallback: "verify-full"},
			question{field: &a.postgresCAFile, flag: "postgres-ca-file", prompt: "PEM file of the PostgreSQL server CA (empty uses the bundled CA of rds, aurora and azure; with a generic server, sslmode require needs none)",
				optional: !a.needsPostgresCA()},
			question{field: &a.postgresOwnerUser, flag: "postgres-owner-user", prompt: "PostgreSQL owner role", fallback: ownerDefault},
		)
		if !a.postgresTokenAuth() {
			qs = append(qs, question{field: &a.postgresProvision, flag: "postgres-provision", prompt: "Owner role creates the databases, roles and extensions", choices: booleans, fallback: "true",
				usage: "true: the owner role creates the databases, the roles and the extensions; false: you create them first. Only with password sign-in: with rdsIam, --postgres-master-password of setup creates them, or you do"})
		}
	}

	qs = append(qs, question{field: &a.storeMode, flag: "object-store-mode", prompt: "Object store" + a.dataStoreHint("buckets"), choices: dependencyModes, fallback: storeDefault,
		usage: "internal (MinIO in the release) or external (Amazon S3 or an S3-compatible store)"})
	if a.external(a.storeMode) {
		qs = append(qs,
			question{field: &a.storeProvider, flag: "object-store-provider", prompt: "Object store provider", choices: storeProviders, fallback: storeProviderDefault(a.platform)})
	}
	if a.externalStore() {
		qs = append(qs,
			question{field: &a.storeRegion, flag: "object-store-region", prompt: "Object store region (oke: the OCI region; iks: the COS region; ack: the region id such as cn-hangzhou)", fallback: "us-east-1"})
		if a.storeProvider == "s3" {
			qs = append(qs, question{field: &a.storeAuth, flag: "object-store-auth", prompt: "Object store sign-in: accessKey (a key in a Secret), or workloadIdentity (the IAM role of the ServiceAccounts)",
				choices: storeAuths, fallback: awsDefault(a.platform, "workloadIdentity", "accessKey")})
		}
		if a.storeProvider == "s3Compatible" {
			qs = append(qs,
				question{field: &a.storeEndpoint, flag: "object-store-endpoint", prompt: "Object store endpoint URL" + storeEndpointHint(a.platform)},
				question{field: &a.storePathStyle, flag: "object-store-path-style", prompt: "Path-style addressing", choices: booleans, fallback: storePathStyleDefault(a.platform)})
		}
	}
	if a.external(a.storeMode) {
		qs = append(qs, question{field: &a.bucketPrefix, flag: "bucket-prefix", prompt: "Bucket name prefix (bucket names are global on S3: use your own)"})
	} else {
		qs = append(qs, question{field: &a.bucketPrefix, flag: "bucket-prefix", prompt: "Bucket name prefix", fallback: "nullify"})
	}

	qs = append(qs,
		question{field: &a.aiProviders, flag: "ai-providers", prompt: "AI providers: anthropic, bedrock, fireworks, comma-separated with the primary first, openaiCompatible alone, nullify (the Nullify AI gateway of the licence) alone, or off", fallback: aiDefault})
	if slices.Contains(a.aiProviderList(), "bedrock") {
		qs = append(qs,
			question{field: &a.bedrockRegion, flag: "bedrock-region", prompt: "AWS region of Amazon Bedrock"},
			question{field: &a.bedrockModelSpec, flag: "bedrock-models", prompt: "Bedrock models as id=wire:inputUSD:outputUSD per million tokens, comma-separated; wire is the model id or inference profile, e.g. sonnet-5.5=us.anthropic.claude-sonnet-5-5-v1:0:3:15",
				usage: "Bedrock models as id=wire:inputUSD:outputUSD, comma-separated: the Nullify model id, the Bedrock model id or inference profile, and the prices of your AWS agreement per million tokens"})
	}
	if a.awsIdentity() {
		qs = append(qs, question{field: &a.awsRoleARN, flag: "aws-role-arn", prompt: "ARN of the IAM role of the ServiceAccounts, for IRSA (empty: EKS Pod Identity associations)", optional: true,
			usage: "ARN of the IAM role that the ServiceAccounts of the release use for Amazon S3, Amazon RDS or Amazon Bedrock, for IRSA (advanced.workloadIdentity.aws.roleArn); empty with EKS Pod Identity"})
	}
	if a.gateway() {
		qs = append(qs,
			question{field: &a.aiBaseURL, flag: "ai-base-url", prompt: "OpenAI-compatible gateway base URL"},
			question{field: &a.aiModelSpec, flag: "ai-model", prompt: "Gateway model as id:inputUSD:outputUSD per million tokens; the id is a Nullify model id, e.g. sonnet-5.5:3:15"})
	}
	if a.identityMode == "oidc" || a.gateway() {
		qs = append(qs,
			question{field: &a.privateCIDRs, flag: "private-cidrs", prompt: "CIDRs of your identity provider and AI gateway, comma-separated (empty: on public addresses)", optional: true,
				usage: "CIDRs of the OIDC issuer and the AI gateway when they are on your network, comma-separated (advanced.networkPolicy.allowedEgressCIDRs): the release NetworkPolicies admit no other private address"},
			question{field: &a.privateCAFile, flag: "private-ca-file", prompt: "PEM file of the CA that signed the certificates of your identity provider and AI gateway (empty: a public CA)", optional: true,
				usage: "PEM file of the private CA that signed the certificate of the OIDC issuer or the AI gateway; setup puts it in a ConfigMap that the release trusts"})
	}
	if a.aiProviderList() != nil {
		modelPrompt := "Model of the %s tier (empty keeps each agent's model; e.g. glm-5.3-flash, sonnet-5.5, opus-5.5)"
		qs = append(qs,
			question{field: &a.modelSmall, flag: "model-small", prompt: fmt.Sprintf(modelPrompt, "small"), optional: true},
			question{field: &a.modelStandard, flag: "model-standard", prompt: fmt.Sprintf(modelPrompt, "standard"), optional: true},
			question{field: &a.modelLarge, flag: "model-large", prompt: fmt.Sprintf(modelPrompt, "large"), optional: true})
	}

	if a.platform == "eks" {
		qs = append(qs, question{field: &a.sandboxSecurityGroups, flag: "sandbox-security-group-ids", optional: true,
			prompt: "Security group IDs of the sandbox Pods, comma-separated; they need ENABLE_POD_ENI set to \"true\" in the vpc-cni add-on (empty: Calico or Cilium is the network policy engine)",
			usage: "security group IDs of the sandbox Pods on eks, comma-separated: the sandbox_pod_security_group_id output of the Terraform module (advanced.jobs.sandbox.securityGroupIds); " +
				"they need ENABLE_POD_ENI set to \"true\" in the configuration of the vpc-cni add-on"})
		if a.sandboxSecurityGroups == "" {
			qs = append(qs, question{field: &a.networkCoversNodes, flag: "network-policy-covers-nodes", choices: []string{"true", "false"},
				prompt: "Is Calico or Cilium the network policy engine, and does it keep the sandbox Pods from the addresses of the nodes and the control plane (with the VPC CNI alone, answer false and give security groups)",
				usage: "true says that Calico or Cilium is the network policy engine on eks and keeps the sandbox Pods from the addresses of the nodes and the control plane " +
					"(advanced.networkPolicy.coversNodeAddresses); with the VPC CNI alone it is not enough; needed without --sandbox-security-group-ids"})
		}
	}

	observeDefault := "bundled"
	qs = append(qs, question{field: &a.observabilityMode, flag: "observability-mode", prompt: "Observability", choices: observeModes, fallback: observeDefault,
		usage: "bundled (Grafana, Loki, Tempo, Prometheus in the release), otlp (your OTLP endpoint) or off"})
	if a.observabilityMode == "otlp" {
		qs = append(qs, question{field: &a.otlpEndpoint, flag: "otlp-endpoint", prompt: "OTLP/HTTP endpoint URL"})
	}
	if a.observabilityMode == "bundled" {
		qs = append(qs, question{field: &a.alertReceiver, flag: "alert-receiver", prompt: "Where critical alerts go, as slack:SECRET, pagerduty:SECRET or webhook:SECRET with a Secret of the release namespace (empty: nobody is told, set it later)", optional: true,
			usage: "where critical alerts go, as slack:SECRET, pagerduty:SECRET or webhook:SECRET (observability.alerting.receivers.critical); make the Secret in the release namespace first: key url for slack and webhook, key integration-key for pagerduty"})
	}
	qs = append(qs,
		question{field: &a.kubeAPICIDRs, flag: "kube-api-cidrs", prompt: "CIDRs of the Kubernetes API server, comma-separated (the kubernetes Service IP and its endpoints)"},
		question{field: &a.features, flag: "features", prompt: "Feature changes as name=true|false, comma-separated (empty keeps the defaults)", optional: true},
		question{field: &a.sandboxRuntimeClass, flag: "sandbox-runtime-class", prompt: "RuntimeClass of the sandbox Jobs (empty: the class of the platform)", optional: true},
		question{field: &a.imageRegistry, flag: "image-registry", prompt: "Registry that mirrors the Nullify images (empty: the published registry)", optional: true,
			usage: "registry that nullify selfhosted images mirror --to filled: setup takes the Nullify images from it, and the third-party images from <registry>/nullify/third-party"},
	)
	if a.imageRegistry != "" {
		qs = append(qs, question{field: &a.imagePullSecret, flag: "image-pull-secret", prompt: "Image pull Secret of your registry (empty: the nodes sign in to it)", optional: true,
			usage: "name of a Secret of type kubernetes.io/dockerconfigjson for --image-registry; make it in the release namespace before the install, and in the Job namespace after the install made that namespace"})
	}
	if a.profile != "minimal" {
		qs = append(qs, question{field: &a.temporalAddress, flag: "temporal-address", prompt: "Temporal frontend host:port (empty: Temporal in the release)", optional: true})
	}
	if a.airgapped() {
		qs = append(qs,
			question{field: &a.vulndbBundleVersion, flag: "vulndb-bundle-version", prompt: "Version of the offline vulnerability data bundle"},
			question{field: &a.sbomImageMirror, flag: "sbom-image-mirror", prompt: "Registry mirror host[:port] for container image SBOMs (empty turns container scanning off)", optional: true})
	}
	if a.saasWebhooks() {
		qs = append(qs, question{field: &a.webhookHost, flag: "webhook-host", prompt: "Public DNS name of the webhook ingress, the only address on the internet",
			fallback: webhookHostDefault(a.domain),
			usage:    "public DNS name of the webhook ingress (exposure.webhooks.host), for example hooks.example.com: the only public address, for the webhooks of GitHub.com or GitLab.com; every other address stays private"})
		if a.ingressMode == "gateway" {
			qs = append(qs, question{field: &a.webhookGateway, flag: "webhook-gateway-parent", prompt: "Internet-facing Gateway of the webhook host as namespace/name[/section]",
				usage: "internet-facing Gateway of the webhook host as namespace/name[/section] (exposure.webhooks.gateway.parentRefs), with --ingress-mode gateway"})
		} else if platformPublicClasses[a.platform] == "" {
			qs = append(qs, question{field: &a.webhookClass, flag: "webhook-ingress-class", prompt: "IngressClass of your internet-facing ingress controller, for the webhook ingress",
				usage: "IngressClass of the internet-facing controller for the webhook ingress (exposure.webhooks.className); eks, gke, aks, iks and openshift have a default"})
		}
		if !a.chartDerivesWebhookPeers() {
			qs = append(qs, question{field: &a.webhookAllowFrom, flag: "webhook-allow-from", prompt: "CIDRs that reach the webhook port: the subnets of the internet-facing load balancer, or the Pods of its controller, comma-separated",
				usage: "CIDRs of the subnets of the internet-facing load balancer, or of the Pods of its controller, comma-separated (exposure.webhooks.allowFrom). They are NetworkPolicy peers: the load balancer, not GitHub.com or GitLab.com, opens the connection to the api. They do not limit the senders: the webhook secret proves each delivery. To also limit the senders to the published ranges of GitHub.com and GitLab.com, set exposure.webhooks.providerRanges: true in a values file; with --ingress-mode gateway, limit the senders on your Gateway or its load balancer, because the chart refuses these ranges there"})
		}
	}
	if a.createSecrets {
		qs = append(qs, a.secretQuestions()...)
	}
	return qs
}

// publicIngressClasses are the classes whose load balancer faces the
// internet. The chart refuses them for the web app and the API.
var publicIngressClasses = []string{"gce", "webapprouting.kubernetes.azure.com", "public-iks-k8s-nginx", "openshift-default"}

// refusedPublicClass reports a public class that no values file allows.
func (a *answers) refusedPublicClass(class string) bool {
	return !a.allowPublicApp && slices.Contains(publicIngressClasses, class)
}

// ingressClassDefault is the class of the platform, or empty when that class
// is public: the operator then names a private one.
func (a *answers) ingressClassDefault() string {
	preset := presetIngressClass(a.platform)
	if a.refusedPublicClass(preset) {
		return ""
	}
	return preset
}

// bundledPostgresCA reports a provider whose CA the chart carries. The chart
// then takes sslmode verify-full only.
func (a *answers) bundledPostgresCA() bool {
	return slices.Contains([]string{"rds", "aurora", "azure"}, a.postgresProvider)
}

// needsPostgresCA reports that the chart refuses the database without the CA
// of the server.
func (a *answers) needsPostgresCA() bool {
	if a.postgresProvider == "generic" {
		return a.postgresSSLMode == "verify-full" || a.postgresSSLMode == "verify-ca"
	}
	return !a.bundledPostgresCA()
}

func (a *answers) sslModeChoices() []string {
	if a.bundledPostgresCA() && a.postgresSSLMode == "" {
		return []string{"verify-full"}
	}
	return postgresSSLModes
}

// usesALB reports an ALB for the private ingress or for the public webhook
// ingress. An ALB takes its certificate from ACM, so tls.mode is upstream.
func (a *answers) usesALB() bool {
	return a.ingressClass == albIngressClass || (a.saasWebhooks() && a.publicWebhookClass() == albIngressClass)
}

// publicWebhookClass is the class of the public webhook ingress: the answer,
// or the class that the chart takes for the platform.
func (a *answers) publicWebhookClass() string {
	return firstNonEmpty(a.webhookClass, platformPublicClasses[a.platform])
}

// chartAdmitsIngressClass reports that the chart admits the controller Pods
// of the ingress class without ingress.allowFrom: a known class, or the class
// openshift-<name> of an OpenShift IngressController. The nginx controller of
// ACK does not have the labels that the chart expects.
func (a *answers) chartAdmitsIngressClass() bool {
	if a.platform == "ack" && a.ingressClass == "nginx" {
		return false
	}
	return slices.Contains(knownIngressClasses, a.ingressClass) || strings.HasPrefix(a.ingressClass, "openshift-")
}

// ingressNamespaceDefault is the namespace of the ingress controller that the
// provider manages.
func ingressNamespaceDefault(platform string) string {
	if platform == "ack" || platform == "iks" {
		return "kube-system"
	}
	return ""
}

func webhookHostDefault(domain string) string {
	if domain == "" {
		return ""
	}
	return "hooks." + domain
}

// exposureValues returns the exposure values: the public webhook ingress
// when source control on the internet sends webhooks direct.
func (a *answers) exposureValues() map[string]any {
	if !a.saasWebhooks() || a.webhookHost == "" {
		return nil
	}
	webhooks := map[string]any{"host": a.webhookHost}
	if a.webhookClass != "" {
		webhooks["className"] = a.webhookClass
	}
	if a.webhookGateway != "" {
		webhooks["gateway"] = map[string]any{"parentRefs": []any{gatewayParentRef(a.webhookGateway)}}
	}
	if a.webhookAllowFrom != "" {
		var peers []any
		for _, cidr := range strings.Split(a.webhookAllowFrom, ",") {
			peers = append(peers, map[string]any{"ipBlock": map[string]any{"cidr": cidr}})
		}
		webhooks["allowFrom"] = peers
	}
	return map[string]any{"webhooks": webhooks}
}

// chartDerivesWebhookPeers is true when the chart knows the peers of the
// public webhook class: the Google load balancer ranges for gce, and the
// router Pods for an OpenShift IngressController. Every other class needs
// exposure.webhooks.allowFrom, or the chart refuses the render.
func (a *answers) chartDerivesWebhookPeers() bool {
	class := a.publicWebhookClass()
	return class == "gce" || strings.HasPrefix(class, "openshift-")
}

// secretItem is one key of a Secret or ConfigMap that the values name.
type secretItem struct {
	key string
	// flag names the customer's secret input; empty with generate.
	flag     string
	prompt   string
	file     bool
	generate bool
	// env names the variable that the printed kubectl command reads.
	env string
	// path is the local file of a file key without a flag.
	path string
}

// secretSpec is a Secret (or the ConfigMap of a CA) that the values file
// names and the install needs.
type secretSpec struct {
	name      string
	configMap bool
	tls       bool
	keys      []secretItem
}

// secretFlags are the secret inputs, by flag name, with their usage.
var secretFlags = []struct{ flag, usage string }{
	{"github-private-key", "GitHub App private key PEM file"},
	{"github-webhook-secret", "GitHub App webhook secret"},
	{"github-client-secret", "GitHub App client secret"},
	{"gitlab-token", "GitLab group or personal access token with the api scope"},
	{"gitlab-client-secret", "secret of the GitLab OAuth application of the connect flow"},
	{"gitlab-signin-client-secret", "secret of the GitLab OAuth application for sign-in through Dex"},
	{"oidc-client-secret", "OIDC client secret"},
	{"anthropic-api-key", "Anthropic API key"},
	{"fireworks-api-key", "Fireworks API key"},
	{"ai-gateway-api-key", "API key of the OpenAI-compatible gateway"},
	{"tls-cert", "certificate PEM file for every host (tls-mode secret)"},
	{"tls-key", "private key PEM file of the certificate (tls-mode secret)"},
	{"postgres-owner-password", "password of the PostgreSQL owner role"},
	{"postgres-app-password", "password of the app role (postgres-provision false)"},
	{"postgres-readonly-password", "password of the readonly role (postgres-provision false)"},
	{"postgres-vulndb-app-password", "password of the vulnerability database app role (postgres-provision false)"},
	{"postgres-vulndb-readonly-password", "password of the vulnerability database readonly role (postgres-provision false)"},
	{"postgres-dex-password", "password of the role nullify_dex, which owns the sign-in sessions of Dex (postgres-provision false)"},
	{"postgres-temporal-password", "password of the role of the bundled Temporal (with IAM sign-in and no --postgres-master-password, or postgres-provision false)"},
	{"object-store-access-key-id", "object store access key id"},
	{"object-store-secret-access-key", "object store secret access key"},
}

// secrets lists the Secrets and ConfigMaps that the values file names, with
// the source of each key. Nullify generates the values it owns.
func (a *answers) secrets() []secretSpec {
	var specs []secretSpec
	switch {
	case a.scm == scmGitLab:
		specs = append(specs, secretSpec{name: gitlabSCMSecret, keys: []secretItem{
			{key: "token", flag: "gitlab-token", prompt: "GitLab access token", env: "GITLAB_TOKEN"},
			{key: "webhook-secret", generate: true},
		}})
		if a.gitlabOAuthClientID != "" {
			specs = append(specs, secretSpec{name: gitlabOAuthSecret, keys: []secretItem{
				{key: "client-secret", flag: "gitlab-client-secret", prompt: "secret of the GitLab OAuth application of the connect flow", env: "GITLAB_CLIENT_SECRET"},
			}})
		}
	case a.githubApp():
		specs = append(specs, secretSpec{name: githubAppSecret, keys: []secretItem{
			{key: "private-key", flag: "github-private-key", prompt: "GitHub App private key PEM file", file: true},
			{key: "webhook-secret", flag: "github-webhook-secret", prompt: "GitHub App webhook secret"},
			{key: "client-secret", flag: "github-client-secret", prompt: "GitHub App client secret"},
		}})
	}
	switch {
	case a.identityMode != "oidc" && a.otherConnectors:
	case a.identityMode == "oidc":
		specs = append(specs, secretSpec{name: oidcSecret, keys: []secretItem{{key: "client-secret", flag: "oidc-client-secret", prompt: "OIDC client secret"}}})
	case a.scm == scmGitLab:
		specs = append(specs, secretSpec{name: dexConnectorSecret, keys: []secretItem{
			{key: "GITLAB_CLIENT_SECRET", flag: "gitlab-signin-client-secret", prompt: "secret of the GitLab OAuth application for sign-in", env: "GITLAB_SIGNIN_CLIENT_SECRET"},
		}})
	case a.scm == scmGitHubEnterprise:
		specs = append(specs, secretSpec{name: dexConnectorSecret, keys: []secretItem{{key: "GHES_CLIENT_SECRET", flag: "github-client-secret", prompt: "GitHub App client secret"}}})
	case a.githubApp():
		specs = append(specs, secretSpec{name: dexConnectorSecret, keys: []secretItem{{key: "GITHUB_CLIENT_SECRET", flag: "github-client-secret", prompt: "GitHub App client secret"}}})
	}
	specs = append(specs, a.caSecrets()...)
	var aiKeys []secretItem
	for _, provider := range append(a.aiProviderList(), a.valuesAIProviders...) {
		switch provider {
		case "anthropic":
			aiKeys = append(aiKeys, secretItem{key: "anthropic-api-key", flag: "anthropic-api-key", prompt: "Anthropic API key"})
		case "fireworks":
			aiKeys = append(aiKeys, secretItem{key: "fireworks-api-key", flag: "fireworks-api-key", prompt: "Fireworks API key"})
		case "openaiCompatible":
			aiKeys = append(aiKeys, secretItem{key: "gateway-api-key", flag: "ai-gateway-api-key", prompt: "API key of the gateway"})
		}
	}
	if len(aiKeys) > 0 {
		specs = append(specs, secretSpec{name: aiSecret, keys: aiKeys})
	}
	if a.tlsMode == "secret" {
		specs = append(specs, secretSpec{name: tlsSecretName, tls: true, keys: []secretItem{
			{key: "tls.crt", flag: "tls-cert", prompt: "certificate PEM file for every host", file: true},
			{key: "tls.key", flag: "tls-key", prompt: "private key PEM file of the certificate", file: true},
		}})
	}
	if a.usesExternalPostgres() && !a.postgresTokenAuth() {
		owned := a.postgresProvision != "false"
		role := func(key, flag, prompt string) secretItem {
			return secretItem{key: key, flag: flag, prompt: prompt, generate: owned}
		}
		keys := []secretItem{
			{key: "owner-password", flag: "postgres-owner-password", prompt: "password of the PostgreSQL owner role"},
			role("app-password", "postgres-app-password", "password of the app role"),
			role("readonly-password", "postgres-readonly-password", "password of the readonly role"),
			role("vulndb-app-password", "postgres-vulndb-app-password", "password of the vulnerability database app role"),
			role("vulndb-readonly-password", "postgres-vulndb-readonly-password", "password of the vulnerability database readonly role"),
		}
		if a.identityMode != "oidc" {
			keys = append(keys, role(dexPasswordKey, "postgres-dex-password", "password of the role nullify_dex, which owns the sign-in sessions of Dex"))
		}
		if a.bundledTemporal() {
			keys = append(keys, role(temporalPasswordKey, "postgres-temporal-password", "password of the role of the bundled Temporal"))
		}
		specs = append(specs, secretSpec{name: postgresSecretName, keys: keys})
	}
	if a.createsTemporalSecret() {
		given := *a.secretInput("postgres-temporal-password") != ""
		specs = append(specs, secretSpec{name: a.temporalSecretName(), keys: []secretItem{
			{key: temporalPasswordKey, flag: "postgres-temporal-password", prompt: "password of the role " + a.temporalRole() + " of the bundled Temporal, as you set it in PostgreSQL",
				generate: a.postgresMaster && !given},
		}})
	}
	if a.usesExternalPostgres() && a.postgresCAFile != "" {
		specs = append(specs, secretSpec{name: postgresCAConfigMap, configMap: true, keys: []secretItem{{key: "ca.crt", file: true, path: a.postgresCAFile}}})
	}
	if a.externalStore() && !a.storeWorkloadIdentity() {
		specs = append(specs, secretSpec{name: objectStoreSecret, keys: []secretItem{
			{key: "access-key-id", flag: "object-store-access-key-id", prompt: "object store access key id"},
			{key: "secret-access-key", flag: "object-store-secret-access-key", prompt: "object store secret access key"},
		}})
	}
	if a.referenced != nil {
		specs = slices.DeleteFunc(specs, func(spec secretSpec) bool { return !a.referenced[spec.name] })
	}
	return slices.DeleteFunc(specs, func(spec secretSpec) bool { return a.kept[spec.name] })
}

// findSecrets records the keys of the Secrets that exist already. Setup keeps
// such a Secret, so it does not ask for its keys. It stops when an existing
// Secret has no value for a key that the install needs.
func (a *answers) findSecrets(ctx context.Context, k *kube) error {
	for _, spec := range a.secrets() {
		if spec.configMap {
			continue
		}
		_, secret, found, err := readSecret(ctx, k, spec.name)
		if err != nil {
			return err
		}
		if !found {
			continue
		}
		var missing []string
		for _, key := range spec.keys {
			if len(secret[key.key]) == 0 {
				missing = append(missing, key.key)
			}
		}
		if len(missing) > 0 {
			return fmt.Errorf("%w: Secret %s exists without the keys %s, and setup does not change a Secret that it did not make. Add the keys to it, or delete it so that setup makes it: %s",
				ErrSecretIncomplete, spec.name, strings.Join(missing, ", "), k.kubectlHint("delete secret "+spec.name))
		}
		if a.existingSecrets == nil {
			a.existingSecrets = map[string]bool{}
		}
		a.existingSecrets[spec.name] = true
	}
	return nil
}

// secretQuestions asks for each secret input the Secrets need once.
func (a *answers) secretQuestions() []question {
	var qs []question
	asked := map[string]bool{}
	for _, spec := range a.secrets() {
		if a.existingSecrets[spec.name] {
			continue
		}
		for _, key := range spec.keys {
			if key.flag == "" || key.generate || asked[key.flag] || a.secretKnown(key.flag) {
				continue
			}
			asked[key.flag] = true
			qs = append(qs, question{field: a.secretInput(key.flag), flag: key.flag, prompt: key.prompt, secret: !key.file})
		}
	}
	return qs
}

// githubSecretFlags are the secret inputs of the GitHub App.
var githubSecretFlags = []string{"github-private-key", "github-webhook-secret", "github-client-secret"}

// githubCreatePlanned is true when setup creates the GitHub App and has not
// created it yet.
func (a *answers) githubCreatePlanned() bool {
	return a.githubCreate && a.githubAppID == ""
}

// secretKnown reports a secret input that the operator does not give: setup
// has its value already, or gets it when it creates the GitHub App.
func (a *answers) secretKnown(flag string) bool {
	if *a.secretInput(flag) != "" {
		return false
	}
	return a.knownSecrets[flag] != "" || (a.githubCreatePlanned() && slices.Contains(githubSecretFlags, flag))
}

// githubPrivateKey returns the PEM of the GitHub App key: the key that setup
// has already, else the one of --github-private-key. It returns "" when
// neither gives a key.
func (a *answers) githubPrivateKey() (string, error) {
	input := *a.secretInput("github-private-key")
	if input == "" {
		return a.knownSecrets["github-private-key"], nil
	}
	return resolveSecret(input, true)
}

func (a *answers) secretInput(flag string) *string {
	if a.secretInputs == nil {
		a.secretInputs = map[string]*string{}
	}
	if a.secretInputs[flag] == nil {
		a.secretInputs[flag] = new(string)
	}
	return a.secretInputs[flag]
}

// prompter asks questions on a terminal. A nil prompter asks nothing.
type prompter struct {
	reader *bufio.Reader
	out    io.Writer
	fd     int
	// interrupted ends the wait for an answer. A nil channel never does.
	interrupted <-chan struct{}
}

func newPrompter(in io.Reader, out io.Writer) *prompter {
	file, isFile := in.(*os.File)
	if !isFile || !term.IsTerminal(int(file.Fd())) {
		return nil
	}
	return &prompter{reader: bufio.NewReader(in), out: out, fd: int(file.Fd())}
}

func (p *prompter) ask(q question) (string, error) {
	prompt := q.prompt
	if q.choices != nil {
		prompt += " [" + strings.Join(q.choices, "|") + "]"
	}
	if q.fallback != "" {
		prompt += " (" + q.fallback + ")"
	}
	_, _ = fmt.Fprintf(p.out, "%s: ", prompt)
	if q.secret {
		line, err := p.read(func() (string, error) {
			password, err := term.ReadPassword(p.fd)
			return string(password), err
		})
		_, _ = fmt.Fprintln(p.out)
		if err != nil {
			return "", fmt.Errorf("read answer: %w", err)
		}
		return strings.TrimSpace(line), nil
	}
	line, err := p.read(func() (string, error) { return p.reader.ReadString('\n') })
	if errors.Is(err, io.EOF) && line == "" {
		return "", fmt.Errorf("read answer of --%s: %w: the input ended", q.flag, ErrInvalidOption)
	}
	if err != nil && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("read answer: %w", err)
	}
	return strings.TrimSpace(line), nil
}

// read returns the line of next, or ErrInterrupted when the command stops
// before somebody types it. It then gives the terminal its echo again.
func (p *prompter) read(next func() (string, error)) (string, error) {
	state, stateErr := term.GetState(p.fd)
	line := make(chan string, 1)
	err := untilDone(p.interrupted, func() error {
		typed, err := next()
		line <- typed
		return err
	})
	if errors.Is(err, ErrInterrupted) {
		if stateErr == nil {
			_ = term.Restore(p.fd, state)
		}
		return "", err
	}
	return <-line, err
}

// askValid asks q until the answer is valid: a required question without a
// default is asked again after an empty answer, and a choice, number, IP
// address, DNS name or email that is not valid is asked again with the
// reason. The answers typed before stay.
func (p *prompter) askValid(q question) (string, error) {
	for {
		answer, err := p.ask(q)
		if err != nil {
			return "", err
		}
		answer = q.choice(answer)
		problem := answerProblem(q, answer)
		if problem == "" {
			return answer, nil
		}
		_, _ = fmt.Fprintf(p.out, "  %s. Type the answer again (Ctrl-C stops).\n", problem)
	}
}

// choice returns the choice that a typed answer names, in any case. y and n
// are yes and no.
func (q question) choice(answer string) string {
	i := slices.IndexFunc(q.choices, func(choice string) bool {
		return strings.EqualFold(choice, answer) || (strings.EqualFold(answer, "y") && choice == "yes") || (strings.EqualFold(answer, "n") && choice == "no")
	})
	if i < 0 {
		return answer
	}
	return q.choices[i]
}

const ingressPeerCIDRsUsage = "address ranges (CIDRs, comma-separated) of the load balancers that send traffic to the Pods from outside the cluster, which the NetworkPolicy admits: " +
	"the subnets of a cloud load balancer (alb, gce-internal, OKE), or the ranges of a Gateway such as a GKE Gateway. Leave it out when the controller or the Gateway has proxy Pods in the cluster"

// loadBalancerSubnets says how to find the subnets of the load balancers.
func (a *answers) loadBalancerSubnets() string {
	if !a.usesALB() {
		return ""
	}
	return ". Private load balancers use the subnets with the tag kubernetes.io/role/internal-elb: " +
		"aws ec2 describe-subnets --filters Name=tag-key,Values=kubernetes.io/role/internal-elb --query 'Subnets[].[VpcId,CidrBlock]' --output text"
}

// answerProblem returns why answer does not answer q, or "". An empty answer
// is valid when q is optional or has a default.
func answerProblem(q question, answer string) string {
	if answer == "" {
		if q.optional || q.fallback != "" {
			return ""
		}
		return "an answer is needed"
	}
	switch {
	case q.choices != nil && !slices.Contains(q.choices, answer):
		return fmt.Sprintf("%q is not one of %s", answer, strings.Join(q.choices, ", "))
	case slices.Contains([]string{"github-owner-id", "github-app-id", "github-installation-id", "postgres-port"}, q.flag):
		if _, err := strconv.ParseUint(answer, 10, 64); err != nil {
			return fmt.Sprintf("%q is not a number", answer)
		}
	case q.flag == "domain" && (strings.Contains(answer, "://") || strings.Contains(answer, "/")):
		return fmt.Sprintf("%q is a URL: type the DNS name only, such as nullify.example.com", answer)
	case q.flag == "admin-email":
		if _, err := mail.ParseAddress(answer); err != nil {
			return fmt.Sprintf("%q is not an email address", answer)
		}
	case q.flag == "sandbox-dns-ip" && net.ParseIP(answer) == nil:
		return fmt.Sprintf("%q is not an IP address", answer)
	}
	return ""
}

// githubAppSteps tells how to create the GitHub App before the install: its
// ids are answers of setup, and they exist only after the App is installed
// on the organization. GitHub does not call the addresses at that time.
func (a *answers) githubAppSteps() string {
	planned := *a
	if planned.saasWebhooks() && planned.webhookHost == "" {
		planned.webhookHost = webhookHostDefault(a.domain)
	}
	app := "https://" + a.domain

	webhook := "webhook URL " + planned.webhookOrigin(app) + githubWebhookPath
	if planned.saasWebhooks() && a.webhookHost == "" {
		webhook += " (or the host that you give as --webhook-host)"
	}
	if a.webhooks == "relay" {
		webhook = relayWebhookSetting(app + githubWebhookPath)
	}
	callback := ""
	if a.identityMode != "oidc" {
		callback = ", callback URL https://dex." + a.domain + "/dex/callback"
	}
	return "Run nullify selfhosted github create --apply to create the private GitHub App and its Secret, " +
		"or create the GitHub App and install it on the organization before you continue: Nullify does not have to run for that. " +
		"Give the App: " + webhook + callback + ", and the permissions and events of the source control guide"
}

// readFromGitHubApp are the flags whose answers GitHub gives for an App id
// and its private key.
var readFromGitHubApp = []string{"--github-app-slug", "--github-client-id", "--github-owner-id", "--github-owner-type", "--github-installation-id"}

// collect asks for every answer that no flag gave when p is a terminal,
// fills defaults and checks the answers.
func (a *answers) collect(p *prompter) error {
	if err := a.refuseMixedSourceControl(); err != nil {
		return err
	}
	var missing []string
	for i := 0; i < len(a.questions()); i++ {
		q := a.questions()[i]
		if *q.field == "" && a.valuesAnswered[q.flag] {
			continue
		}
		if q.flag == "github-app-id" && a.githubAppHook != nil && !a.githubHookDone {
			a.githubHookDone = true
			if err := a.githubAppHook(); err != nil {
				return err
			}
			q = a.questions()[i]
		}
		if *q.field == "" && p != nil && !q.flagOnly {
			if q.flag == "github-app-id" {
				_, _ = fmt.Fprintf(p.out, "%s.\n", a.githubAppSteps())
			}
			answer, err := p.askValid(q)
			if err != nil {
				return err
			}
			*q.field = answer
		}
		if *q.field == "" {
			*q.field = q.fallback
		}
		if *q.field == "" && !q.optional {
			missing = append(missing, "--"+q.flag)
		}
		if *q.field != "" && q.choices != nil && !slices.Contains(q.choices, *q.field) && *q.field != a.valuesGiven[q.flag] {
			return fmt.Errorf("%w: --%s %q (one of %s)", ErrInvalidOption, q.flag, *q.field, strings.Join(q.choices, ", "))
		}
		if q.flag == "sandbox-security-group-ids" {
			if err := a.validateSandboxNetwork(); err != nil {
				return err
			}
		}
	}
	if len(missing) == 0 {
		if err := a.askObjectStoreCIDRs(p); err != nil {
			return err
		}
	}
	if len(missing) > 0 {
		hint := ""
		if slices.Contains(missing, "--github-app-id") {
			found := slices.DeleteFunc(slices.Clone(missing), func(flag string) bool { return !slices.Contains(readFromGitHubApp, flag) })
			missing = slices.DeleteFunc(missing, func(flag string) bool { return slices.Contains(found, flag) })
			if len(found) > 0 {
				hint = ". Setup reads " + strings.Join(found, ", ") + " from GitHub when it has --github-app-id and --github-private-key"
			}
		}
		if slices.ContainsFunc(missing, func(flag string) bool { return strings.HasPrefix(flag, "--github-") || flag == "--dex-github-org" }) {
			hint += ". The questions write a GitHub.com install by default. For GitLab, pass --scm gitlab; for GitHub Enterprise Server, --scm github-enterprise; " +
				"for Bitbucket Data Center, --scm bitbucket-datacenter. For Bitbucket Cloud or Azure DevOps, write the values by hand " +
				"(the chart README and the source control guide), create their Secrets and run nullify selfhosted doctor -f and nullify selfhosted install -f <values> --apply"
		}
		if slices.Contains(missing, "--github-app-id") && a.domain != "" {
			hint += ". " + a.githubAppSteps()
		}
		if a.managedCloud() && (slices.Contains(missing, "--postgres-mode") || slices.Contains(missing, "--object-store-mode")) {
			hint += ". On " + a.platform + ", say where the data goes: pass the values file of the Nullify Terraform module (-f values-infra.yaml), " +
				"or --postgres-mode external and --object-store-mode external with your own database and buckets. " +
				"For a trial only, --postgres-mode internal --object-store-mode internal keeps the data in the cluster"
		}
		if slices.Contains(missing, "--postgres-temporal-password") {
			hint += ". With IAM sign-in the bundled Temporal needs a role with a password: pass --postgres-master-password so that setup makes it, " +
				"or make the role " + a.temporalRole() + " with a password and give the password with --postgres-temporal-password"
		}
		if slices.Contains(missing, "--network-policy-covers-nodes") {
			hint += ". " + sandboxNetworkRefusal + ". The flags are --sandbox-security-group-ids and --network-policy-covers-nodes"
		}
		return fmt.Errorf("%w: set %s%s", ErrInvalidOption, strings.Join(missing, ", "), hint)
	}
	return a.validate()
}

// validateSandboxNetwork refuses an eks install whose sandbox Pods can reach
// the nodes and the control plane.
func (a *answers) validateSandboxNetwork() error {
	if a.platform != "eks" {
		return nil
	}
	if a.sandboxSecurityGroups == "" {
		switch {
		case a.vpcCNIAlone:
			return fmt.Errorf("%w: %s", ErrInvalidOption, vpcCNIAloneRefusal)
		case a.networkCoversNodes == "false":
			return fmt.Errorf("%w: %s", ErrInvalidOption, sandboxNetworkRefusal)
		}
		return nil
	}

	groups := strings.Split(a.sandboxSecurityGroups, ",")
	for i, group := range groups {
		groups[i] = strings.TrimSpace(group)
		if !securityGroupID.MatchString(groups[i]) {
			return fmt.Errorf("%w: --sandbox-security-group-ids %q (want IDs such as sg-0123456789abcdef0, comma-separated)", ErrInvalidOption, group)
		}
	}
	a.sandboxSecurityGroups = strings.Join(groups, ",")
	return nil
}

// needsObjectStoreCIDRs reports an external object store on the airgapped
// profile: the sandbox guests have no public egress and reach the store
// only at its CIDRs.
func (a *answers) needsObjectStoreCIDRs() bool {
	return a.airgapped() && a.externalStore()
}

// objectStoreEndpoint is the address of the external object store, as the
// chart names it.
func (a *answers) objectStoreEndpoint() string {
	if a.storeEndpoint != "" {
		return strings.TrimSuffix(a.storeEndpoint, "/")
	}
	return "https://s3." + a.storeRegion + ".amazonaws.com"
}

// askObjectStoreCIDRs asks for the CIDRs of the object store on a terminal
// when the store needs them and no --object-store-cidr gave them.
func (a *answers) askObjectStoreCIDRs(p *prompter) error {
	if !a.needsObjectStoreCIDRs() || len(a.objectStoreCIDRs) > 0 || p == nil {
		return nil
	}
	answer, err := p.ask(question{flag: "object-store-cidr", prompt: "CIDRs of the object store " + a.objectStoreEndpoint() +
		", comma-separated (the sandbox guests have no public egress and reach it only at these addresses)"})
	if err != nil {
		return err
	}
	if answer != "" {
		a.objectStoreCIDRs = []string{answer}
	}
	return nil
}

// parseCIDRs reads the comma-separated CIDRs of flag and normalizes them.
func parseCIDRs(flag, value string) ([]string, error) {
	var cidrs []string
	for _, cidr := range strings.Split(value, ",") {
		if cidr = strings.TrimSpace(cidr); cidr == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(cidr)
		if err != nil || prefix.Addr().Is4In6() {
			return nil, fmt.Errorf("%w: %s contains an invalid CIDR %q", ErrInvalidOption, flag, cidr)
		}
		if prefix.Bits() == 0 {
			return nil, fmt.Errorf("%w: %s requires a nonzero prefix for %q", ErrInvalidOption, flag, cidr)
		}
		cidrs = append(cidrs, prefix.Masked().String())
	}
	return cidrs, nil
}

// validateObjectStoreCIDRs refuses an external object store without public
// egress and without CIDRs, with the message of the chart, and normalizes
// the CIDRs.
func (a *answers) validateObjectStoreCIDRs() error {
	cidrs, err := parseCIDRs("--object-store-cidr", strings.Join(a.objectStoreCIDRs, ","))
	if err != nil {
		return err
	}
	a.objectStoreCIDRs = cidrs
	if a.needsObjectStoreCIDRs() && len(cidrs) == 0 {
		return fmt.Errorf("%w: sandbox guests cannot reach the object store %s: no public egress and no address for it: "+
			"set advanced.sandbox.proxy.cidrs or advanced.jobs.sandboxAllowedEgressCIDRs (--object-store-cidr)", ErrInvalidOption, a.objectStoreEndpoint())
	}
	return nil
}

// refuseMixedSourceControl refuses the flags of another source control
// system than --scm names, and Bitbucket Cloud, which the questions do not
// write.
func (a *answers) refuseMixedSourceControl() error {
	if a.scm == "bitbucket" || a.scm == "bitbucket-cloud" {
		return fmt.Errorf("%w: --scm %s: the questions do not write Bitbucket Cloud, and an air-gapped install cannot use it. "+
			"For Bitbucket Data Center, pass --scm bitbucket-datacenter. For Bitbucket Cloud, write advanced.scm.bitbucket by hand (the source control guide)", ErrInvalidOption, a.scm)
	}
	github := map[string]string{
		"github-base-url": a.githubBaseURL, "github-app-id": a.githubAppID, "github-app-slug": a.githubAppSlug, "github-client-id": a.githubClientID,
		"github-owner-id": a.githubOwnerID, "github-owner-type": a.githubOwnerType, "github-installation-id": a.githubInstallationID, "dex-github-org": a.dexGitHubOrg,
	}
	for _, flag := range []string{"github-private-key", "github-webhook-secret", "github-client-secret"} {
		github[flag] = *a.secretInput(flag)
	}
	gitlab := map[string]string{
		"gitlab-base-url": a.gitlabBaseURL, "gitlab-group-id": a.gitlabGroupID, "gitlab-group-name": a.gitlabGroupName,
		"gitlab-oauth-client-id": a.gitlabOAuthClientID, "gitlab-signin-client-id": a.gitlabSigninClientID,
	}
	for _, flag := range []string{"gitlab-token", "gitlab-client-secret", "gitlab-signin-client-secret"} {
		gitlab[flag] = *a.secretInput(flag)
	}
	families := []struct {
		name    string
		flags   map[string]string
		allowed bool
	}{
		{"GitHub", github, a.githubApp()},
		{"GitLab", gitlab, a.scm == scmGitLab},
		{"Bitbucket Data Center", map[string]string{"bitbucket-workspace-id": a.bitbucketWorkspaceID, "bitbucket-workspace-name": a.bitbucketWorkspaceName},
			a.scm == scmBitbucketDataCenter},
		{"private server", map[string]string{"scm-cidrs": a.scmCIDRs, "scm-ca-file": a.scmCAFile}, a.privateServer()},
	}
	for _, family := range families {
		if family.allowed {
			continue
		}
		var set []string
		for flag, value := range family.flags {
			if value != "" {
				set = append(set, "--"+flag)
			}
		}
		if len(set) > 0 {
			slices.Sort(set)
			return fmt.Errorf("%w: %s set %s flags, but --scm is %s: one install uses one source control system. Remove the flags, or change --scm",
				ErrInvalidOption, strings.Join(set, ", "), family.name, firstNonEmpty(a.scm, scmGitHub))
		}
	}
	return nil
}

// validatePrivateServer checks the answers of GitHub Enterprise Server and
// Bitbucket Data Center, and normalizes the server CIDRs.
func (a *answers) validatePrivateServer() error {
	if a.scm == scmGitHubEnterprise {
		parsed, err := url.Parse(a.githubBaseURL)
		switch {
		case err != nil || parsed.Host == "" || parsed.User != nil || strings.TrimSuffix(parsed.Path, "/") != "" || parsed.RawQuery != "" || parsed.Fragment != "":
			return fmt.Errorf("%w: --github-base-url %q is not an https origin (want https://github.example.com)", ErrInvalidOption, a.githubBaseURL)
		case parsed.Scheme != "https":
			return fmt.Errorf("%w: --github-base-url %q must be https: Nullify sends the App credentials to it", ErrInvalidOption, a.githubBaseURL)
		case parsed.Hostname() == "github.com" || parsed.Hostname() == "www.github.com":
			return fmt.Errorf("%w: --github-base-url %q is GitHub.com: use --scm github", ErrInvalidOption, a.githubBaseURL)
		}
		a.githubBaseURL = "https://" + parsed.Host
	}
	if a.scm == scmBitbucketDataCenter {
		if a.identityMode != "oidc" {
			return fmt.Errorf("%w: --scm bitbucket-datacenter has no Dex sign-in: use --identity-mode oidc", ErrInvalidOption)
		}
		if !bitbucketWorkspaceIDPattern.MatchString(a.bitbucketWorkspaceID) {
			return fmt.Errorf("%w: --bitbucket-workspace-id %q (letters, digits and dashes)", ErrInvalidOption, a.bitbucketWorkspaceID)
		}
	}

	cidrs, err := parseCIDRs("--scm-cidrs", a.scmCIDRs)
	if err != nil {
		return err
	}
	for _, cidr := range cidrs {
		prefix := netip.MustParsePrefix(cidr)
		if a.scm == scmBitbucketDataCenter && (!prefix.Addr().Is4() || !prefix.Addr().IsPrivate() || prefix.Bits() < 16) {
			return fmt.Errorf("%w: --scm-cidrs %q: Bitbucket Data Center takes private (RFC 1918) IPv4 ranges of /16 or narrower", ErrInvalidOption, cidr)
		}
	}
	if a.privateServer() && a.airgapped() && len(cidrs) == 0 && !a.valuesAnswered["scm-cidrs"] {
		return fmt.Errorf("%w: an air-gapped install reaches the source control server only at its addresses: set --scm-cidrs", ErrInvalidOption)
	}
	a.scmCIDRs = strings.Join(cidrs, ",")
	return nil
}

// refuseSaaSSourceControl refuses GitHub.com and GitLab.com on an air-gapped
// install, as the chart does.
func (a *answers) refuseSaaSSourceControl() error {
	if !a.airgapped() {
		return nil
	}
	if a.scm == "" || a.scm == scmGitHub {
		return fmt.Errorf("%w: an air-gapped install needs a source control server inside your network, and GitHub.com is on the internet: "+
			"use --scm github-enterprise, gitlab (self-managed) or bitbucket-datacenter", ErrInvalidOption)
	}
	if a.scm == scmGitLab && a.gitlabHost() == "gitlab.com" {
		return fmt.Errorf("%w: an air-gapped install needs a source control server inside your network, and GitLab.com is on the internet: "+
			"set --gitlab-base-url to your GitLab self-managed server", ErrInvalidOption)
	}
	return nil
}

// validateGitLab checks the GitLab answers.
func (a *answers) validateGitLab() error {
	parsed, err := url.Parse(a.gitlabBaseURL)
	switch {
	case err != nil || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "":
		return fmt.Errorf("%w: --gitlab-base-url %q is not a URL (want https://gitlab.example.com, the external_url of GitLab)", ErrInvalidOption, a.gitlabBaseURL)
	case parsed.Scheme != "https":
		return fmt.Errorf("%w: --gitlab-base-url %q must be https: Nullify sends the access token and the webhook secret to it. Put TLS on GitLab "+
			"(give its CA with --scm-ca-file)", ErrInvalidOption, a.gitlabBaseURL)
	}
	if id, err := strconv.ParseUint(a.gitlabGroupID, 10, 64); err != nil || id == 0 {
		return fmt.Errorf("%w: --gitlab-group-id %q is not the numeric id of a top-level group (GitLab, the group page, Settings, General, Group ID)", ErrInvalidOption, a.gitlabGroupID)
	}
	if strings.Contains(a.gitlabGroupName, "/") {
		return fmt.Errorf("%w: --gitlab-group-name %q is a top-level group: it has no /", ErrInvalidOption, a.gitlabGroupName)
	}
	return nil
}

// validate checks the answers that a choice list cannot.
func (a *answers) validate() error {
	invalid := func(format string, args ...any) error {
		return fmt.Errorf("%w: "+format, append([]any{ErrInvalidOption}, args...)...)
	}
	if a.scm == scmGitLab {
		if err := a.validateGitLab(); err != nil {
			return err
		}
	}
	if a.scm == scmGitHub && strings.TrimSuffix(a.githubBaseURL, "/") != githubCom {
		return invalid("--github-base-url %q is not GitHub.com: for GitHub Enterprise Server, pass --scm github-enterprise", a.githubBaseURL)
	}
	if err := a.validatePrivateServer(); err != nil {
		return err
	}
	if err := a.refuseSaaSSourceControl(); err != nil {
		return err
	}
	if a.awsIdentity() && a.awsRoleARN != "" && !awsRoleARN.MatchString(a.awsRoleARN) {
		return invalid("--aws-role-arn %q is not the ARN of an IAM role (want arn:aws:iam::<account id>:role/<name>)", a.awsRoleARN)
	}
	if strings.Contains(a.domain, "://") || strings.Contains(a.domain, "/") {
		return invalid("--domain %q is a DNS name, not a URL", a.domain)
	}
	if _, err := mail.ParseAddress(a.adminEmail); err != nil && (a.adminEmail != "" || !a.valuesAnswered["admin-email"]) {
		return invalid("--admin-email %q is not an email address", a.adminEmail)
	}
	for flag, number := range map[string]string{"github-owner-id": a.githubOwnerID, "github-app-id": a.githubAppID, "github-installation-id": a.githubInstallationID, "postgres-port": a.postgresPort} {
		if _, err := strconv.ParseUint(number, 10, 64); number != "" && err != nil {
			return invalid("--%s %q is not a number", flag, number)
		}
	}
	if a.ingressMode == "gateway" {
		for flag, spec := range map[string]string{"gateway-parent": a.gatewayParent, "webhook-gateway-parent": a.webhookGateway} {
			if spec == "" {
				continue
			}
			if parts := strings.Split(spec, "/"); len(parts) < 2 || len(parts) > 3 || parts[0] == "" || parts[1] == "" {
				return invalid("--%s %q (want namespace/name or namespace/name/section)", flag, spec)
			}
		}
		if a.tlsMode == "certManager" {
			return invalid("--tls-mode certManager works with --ingress-mode ingress only: the Gateway listener holds the certificate, so use upstream")
		}
	}
	if a.ingressMode == "ingress" && a.refusedPublicClass(a.ingressClass) {
		return invalid("--ingress-class %s has a load balancer on the internet, and the web app and the API stay in your network. "+
			"Name the class of a private controller (on openshift, openshift-<name> of an IngressController with scope Internal), "+
			"or set exposure.allowPublicApp: true in a -f values file to accept a public web app", a.ingressClass)
	}
	if a.usesExternalPostgres() && a.bundledPostgresCA() && a.postgresSSLMode != "verify-full" {
		return invalid("--postgres-ssl-mode %s does not work with provider %s: the chart checks the server with the bundled CA of the provider, so use verify-full", a.postgresSSLMode, a.postgresProvider)
	}
	if a.ingressMode == "ingress" && a.tlsMode != "upstream" && a.usesALB() {
		return invalid("--tls-mode %s does not work with the ingress class alb: an ALB takes its certificate from ACM and ignores Kubernetes TLS Secrets. "+
			"Use --tls-mode upstream, with an ACM certificate for each host", a.tlsMode)
	}
	if ip := net.ParseIP(a.sandboxDNSIP); a.sandboxDNSIP != "" && ip == nil {
		return invalid("--sandbox-dns-ip %q is not an IP address", a.sandboxDNSIP)
	}
	cidrs := strings.Split(a.kubeAPICIDRs, ",")
	for i, cidr := range cidrs {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(cidr))
		if err != nil || prefix.Addr().Is4In6() {
			return invalid("--kube-api-cidrs contains an invalid CIDR %q", cidr)
		}
		if prefix.Bits() == 0 {
			return invalid("--kube-api-cidrs requires a nonzero prefix for %q", cidr)
		}
		cidrs[i] = prefix.Masked().String()
	}
	a.kubeAPICIDRs = strings.Join(cidrs, ",")
	if err := a.validateSandboxNetwork(); err != nil {
		return err
	}
	privateCIDRs, err := parseCIDRs("--private-cidrs", a.privateCIDRs)
	if err != nil {
		return err
	}
	a.privateCIDRs = strings.Join(privateCIDRs, ",")
	if a.privateCAFile != "" {
		if _, err := certPool(a.privateCAFile); err != nil {
			return fmt.Errorf("--private-ca-file: %w", err)
		}
	}
	if err := a.validateObjectStoreCIDRs(); err != nil {
		return err
	}

	if a.alertReceiver != "" {
		if a.observabilityMode != "bundled" {
			return invalid("--alert-receiver needs --observability-mode bundled: the Grafana of the release sends the alerts")
		}
		if _, _, ok := a.alertReceiverSecret(); !ok {
			return invalid("--alert-receiver %q (want slack:SECRET, pagerduty:SECRET or webhook:SECRET, where SECRET is the name of a Secret and not the URL or the key)", a.alertReceiver)
		}
	}

	for _, cidr := range strings.Split(a.ingressPeerCIDRs, ",") {
		if _, _, err := net.ParseCIDR(strings.TrimSpace(cidr)); a.ingressPeerCIDRs != "" && err != nil {
			return invalid("--ingress-peer-cidrs %q (want CIDRs such as 10.0.0.0/16, comma-separated)", a.ingressPeerCIDRs)
		}
	}
	if a.saasWebhooks() {
		if a.webhookHost == a.domain && a.domain != "" {
			return invalid("--webhook-host %q is also --domain: the webhook ingress needs a DNS name of its own, for example hooks.%s", a.webhookHost, a.domain)
		}
		if class := a.publicWebhookClass(); a.ingressMode == "ingress" && class != "" && class == a.ingressClass && class != albIngressClass {
			return invalid("--webhook-ingress-class %s is also the class of the private ingress: name an internet-facing class of its own", class)
		}
	}
	if a.webhookAllowFrom != "" {
		cidrs, err := nonzeroCIDRs("webhook-allow-from", a.webhookAllowFrom)
		if err != nil {
			return err
		}
		a.webhookAllowFrom = cidrs
	}
	if a.postgresTokenAuth() && a.postgresProvision == "true" {
		return invalid("--postgres-provision true needs password sign-in: with IAM sign-in the owner role cannot create the databases. " +
			"Remove the answer, and give setup --postgres-master-password so that it creates them, or create them first")
	}
	if err := a.validateAI(); err != nil {
		return err
	}
	features, err := a.featureValues()
	if err != nil {
		return err
	}
	if slices.Equal(a.aiProviderList(), []string{"bedrock"}) && !a.autofixOff && features["autofix"] != false {
		add := "Add one (--ai-providers bedrock,fireworks or bedrock,anthropic)"
		if a.licensePentests && features[productPentest] != false {
			add = "Add Fireworks (--ai-providers bedrock,fireworks), which then receives the pentest prompts. " +
				"bedrock,anthropic is enough for autofix but not for pentests: their attack steps never run on a Claude model"
		}
		return invalid("--ai-providers bedrock alone cannot run autofix: its sandboxes reach the model through a gateway that needs a provider with an API key. " +
			add + ". Or turn autofix off with --features autofix=false")
	}
	return nil
}

func (a *answers) validateAI() error {
	providers := a.aiProviderList()
	seen := map[string]bool{}
	for _, provider := range providers {
		alone := provider == "openaiCompatible" || provider == aiProviderNullify
		if !slices.Contains([]string{"anthropic", "bedrock", "fireworks", "openaiCompatible", aiProviderNullify}, provider) || (alone && len(providers) > 1) || seen[provider] {
			return fmt.Errorf("%w: --ai-providers %q (anthropic, bedrock, fireworks, each once, openaiCompatible alone, nullify alone, or off)", ErrInvalidOption, a.aiProviders)
		}
		seen[provider] = true
	}
	p := a.installProfile()
	switch {
	case p.UsesNullifyGateway() && !a.nullifyGateway():
		return fmt.Errorf("%w: --ai-providers %q: the licence takes the models from the Nullify AI gateway (ai.mode=nullifyGateway), which needs AI on and no provider of your own. Use --ai-providers nullify", ErrInvalidOption, a.aiProviders)
	case a.nullifyGateway() && !p.UsesNullifyGateway():
		return fmt.Errorf("%w: --ai-providers nullify needs a licence whose AI source is the Nullify AI gateway: give that licence with --license, or choose your own providers", ErrInvalidOption)
	case p.UsesCustomerGateway() && providers != nil && !a.gateway():
		return fmt.Errorf("%w: --ai-providers %q: the licence allows only your own gateway (ai.mode=customerGateway). Use --ai-providers openaiCompatible or off", ErrInvalidOption, a.aiProviders)
	}
	if slices.Contains(providers, "bedrock") && a.platform != "eks" {
		return fmt.Errorf("%w: --ai-providers bedrock signs in with the workload identity of eks (IRSA or EKS Pod Identity); on %s use a gateway (openaiCompatible) in front of Bedrock", ErrInvalidOption, a.platform)
	}
	if p.IsAirgapped() && providers != nil && !a.gateway() {
		return fmt.Errorf("%w: the airgapped profile reaches only an in-network gateway: --ai-providers openaiCompatible or off", ErrInvalidOption)
	}

	catalog := a.catalog
	if catalog == nil {
		catalog = DefaultCatalog()
	}
	allowed := catalog.BYOKModelIDs
	if a.nullifyGateway() {
		allowed = nullifyGatewayModels
	}
	if a.gateway() && (a.aiModelSpec != "" || !a.valuesAnswered["ai-model"]) {
		model, err := parseModel(a.aiModelSpec)
		if err != nil {
			return err
		}
		id := model["id"].(string)
		if !slices.Contains(allowed, id) && a.aiModelSpec != a.valuesGiven["ai-model"] {
			return fmt.Errorf("%w: --ai-model %q (the id is one of %s)", ErrInvalidOption, id, strings.Join(allowed, ", "))
		}
		a.aiModel = model
		allowed = []string{id}
	}
	if slices.Contains(providers, "bedrock") && (a.bedrockModelSpec != "" || !a.valuesAnswered["bedrock-models"]) {
		models, err := parseBedrockModels(a.bedrockModelSpec, allowed)
		if err != nil {
			return err
		}
		a.bedrockModels = models
	}
	for flag, model := range map[string]string{"model-small": a.modelSmall, "model-standard": a.modelStandard, "model-large": a.modelLarge} {
		if model != "" && !slices.Contains(allowed, model) && model != a.valuesGiven[flag] {
			return fmt.Errorf("%w: --%s %q (one of %s)", ErrInvalidOption, flag, model, strings.Join(allowed, ", "))
		}
	}
	return nil
}

// featureValues reads --features: name=true|false pairs.
func (a *answers) featureValues() (map[string]any, error) {
	features := map[string]any{}
	if a.features == "" {
		return features, nil
	}
	for _, pair := range strings.Split(a.features, ",") {
		feature, state, _ := strings.Cut(strings.TrimSpace(pair), "=")
		on, err := strconv.ParseBool(state)
		if err != nil || !slices.Contains(knownFeatures, feature) {
			return nil, fmt.Errorf("%w: --features %q (name=true|false with names %s)", ErrInvalidOption, pair, strings.Join(knownFeatures, ", "))
		}
		features[feature] = on
	}
	return features, nil
}

// values renders the answers as chart values.
func (a *answers) values() map[string]any {
	advanced := map[string]any{"jobs": map[string]any{}}
	if a.sandboxRuntimeClass != "" {
		advanced["jobs"] = map[string]any{"sandbox": map[string]any{"runtimeClassName": a.sandboxRuntimeClass}}
	}
	if a.sandboxDNSIP != "" {
		advanced["sandbox"] = map[string]any{"dns": map[string]any{"clusterIP": a.sandboxDNSIP}}
	}
	values := map[string]any{
		"platform": a.platform,
		"domain":   a.domain,
		"webhooks": a.webhooks,
		"tls":      a.tlsValues(),
		"ingress":  a.ingressValues(),
		"identity": a.identityValues(),
		"github":   a.githubValues(),
		"admin":    map[string]any{"email": a.adminEmail},
		"postgresql": map[string]any{
			"mode": a.postgresMode,
		},
		"objectStore":   a.objectStoreValues(),
		"ai":            a.aiValues(),
		"observability": map[string]any{"mode": a.observabilityMode},
		"advanced":      advanced,
	}
	if a.usesInternalPostgres() && a.postgresStorage != "" {
		setPath(values, "postgresql.internal.storage", a.postgresStorage)
	}
	if a.usesExternalPostgres() {
		external := map[string]any{
			"provider":       a.postgresProvider,
			"host":           a.postgresHost,
			"port":           mustAtoi(a.postgresPort),
			"sslMode":        a.postgresSSLMode,
			"existingSecret": postgresSecretName,
			"ownerUser":      a.postgresOwnerUser,
			"provision":      a.postgresProvision == "true" && !a.postgresTokenAuth(),
		}
		if a.postgresCAFile != "" {
			external["caConfigMap"] = postgresCAConfigMap
		}
		if a.postgresTokenAuth() {
			delete(external, "existingSecret")
		}
		if a.awsDatabase() && a.postgresAuth == "rdsIam" {
			external["auth"], external["awsRegion"] = "rdsIam", a.postgresAWSRegion
		}
		values["postgresql"].(map[string]any)["external"] = external
	}
	if a.observabilityMode == "otlp" {
		values["observability"].(map[string]any)["otlp"] = map[string]any{"endpoint": a.otlpEndpoint}
	}
	if option, secret, ok := a.alertReceiverSecret(); ok {
		setPath(values, "observability.alerting.receivers.critical."+option, secret)
	}
	features, _ := a.featureValues()
	if a.airgapped() && a.sbomImageMirror == "" {
		features["containers"] = false
	}
	if len(features) > 0 {
		values["features"] = features
	}

	if registry := strings.TrimRight(a.imageRegistry, "/"); registry != "" {
		images := map[string]any{"registry": registry, "mirror": registry + "/nullify/third-party"}
		if a.imagePullSecret != "" {
			images["pullSecrets"] = []any{map[string]any{"name": a.imagePullSecret}}
		}
		advanced["images"] = images
	}
	if a.awsIdentity() && a.awsRoleARN != "" {
		advanced["workloadIdentity"] = map[string]any{"aws": map[string]any{"roleArn": a.awsRoleARN}}
	}
	if a.keysSecret != "" {
		advanced["keys"] = map[string]any{"existingSecret": keysSecretName}
	}
	switch {
	case a.temporalAddress != "":
		advanced["temporal"] = map[string]any{"mode": "external", "external": map[string]any{"address": a.temporalAddress}}
	case a.certManager:
		advanced["temporal"] = map[string]any{"bundled": map[string]any{"tls": map[string]any{"certificates": "certManager"}}}
	}
	if a.temporalPasswordRole() {
		temporal, _ := advanced["temporal"].(map[string]any)
		if temporal == nil {
			temporal = map[string]any{}
		}
		temporal["postgresql"] = map[string]any{"user": a.temporalRole(), "existingSecret": a.temporalSecretName()}
		advanced["temporal"] = temporal
	}
	if a.scm == scmGitLab {
		a.gitlabAdvanced(advanced)
	}
	if a.profile != "minimal" && a.chartBackup() {
		advanced["backup"] = map[string]any{"enabled": true, "bucket": a.bucketPrefix + "-backups"}
	}
	networkPolicy := map[string]any{"kubeAPICIDRs": strings.Split(a.kubeAPICIDRs, ",")}
	advanced["networkPolicy"] = networkPolicy
	if a.platform == "eks" && a.sandboxSecurityGroups != "" {
		setPath(advanced, "jobs.sandbox.securityGroupIds", strings.Split(a.sandboxSecurityGroups, ","))
	} else if a.platform == "eks" && a.networkCoversNodes == "true" {
		networkPolicy["coversNodeAddresses"] = true
	}
	sandboxCIDRs := slices.Clone(a.objectStoreCIDRs)
	if a.privateServer() {
		serverCIDRs := a.serverCIDRs()
		sandboxCIDRs = append(sandboxCIDRs, serverCIDRs...)
		if a.scmCAFile != "" {
			advanced["trust"] = map[string]any{"caConfigMap": a.scmCAConfigMap()}
		}
		if a.scm == scmBitbucketDataCenter {
			a.bitbucketDataCenterAdvanced(advanced, serverCIDRs)
		} else if len(serverCIDRs) > 0 {
			networkPolicy["allowedEgressCIDRs"] = serverCIDRs
		}
	}
	if a.privateCAFile != "" {
		configMap, _ := a.privateCA()
		advanced["trust"] = map[string]any{"caConfigMap": configMap}
	}
	if a.privateCIDRs != "" {
		allowed, _ := networkPolicy["allowedEgressCIDRs"].([]string)
		networkPolicy["allowedEgressCIDRs"] = uniqueCIDRs(append(slices.Clone(allowed), strings.Split(a.privateCIDRs, ",")...))
	}
	if sandboxCIDRs = uniqueCIDRs(sandboxCIDRs); len(sandboxCIDRs) > 0 {
		advanced["jobs"].(map[string]any)["sandboxAllowedEgressCIDRs"] = sandboxCIDRs
	}
	if a.airgapped() {
		values["billing"] = map[string]any{"mode": string(BillingModeOffline)}
		advanced["airGapped"] = true
		networkPolicy["allowExternalEgress"] = false
		advanced["jobs"].(map[string]any)["allowExternalEgress"] = false
		advanced["vulnDatabase"] = map[string]any{"toolData": map[string]any{
			"source": "bundle", "bundleBucket": a.bucketPrefix + toolDataBucketSuffix, "bundleVersion": a.vulndbBundleVersion,
		}}
		if a.sbomImageMirror != "" {
			advanced["sbom"] = map[string]any{"imageMirror": map[string]any{"host": a.sbomImageMirror}}
		}
	}
	if exposure := a.exposureValues(); exposure != nil {
		values["exposure"] = exposure
	}
	return values
}

// privateCA returns the ConfigMap and the key of the CA of --private-ca-file.
// The release reads one ConfigMap of CAs, so the CA of the source control
// server and this one share it.
func (a *answers) privateCA() (configMap, key string) {
	if a.privateServer() && a.scmCAFile != "" {
		return a.scmCAConfigMap(), "private-ca.crt"
	}
	return "private-ca", "ca.crt"
}

// caSecrets lists the ConfigMap of the private CAs that the release trusts.
func (a *answers) caSecrets() []secretSpec {
	var keys []secretItem
	name := a.scmCAConfigMap()
	if a.privateServer() && a.scmCAFile != "" {
		keys = append(keys, secretItem{key: "ca.crt", file: true, path: a.scmCAFile})
	}
	if a.privateCAFile != "" {
		var key string
		name, key = a.privateCA()
		keys = append(keys, secretItem{key: key, file: true, path: a.privateCAFile})
	}
	if len(keys) == 0 {
		return nil
	}
	return []secretSpec{{name: name, configMap: true, keys: keys}}
}

// uniqueCIDRs drops the repeated CIDRs and keeps the order.
func uniqueCIDRs(cidrs []string) []string {
	var unique []string
	for _, cidr := range cidrs {
		if !slices.Contains(unique, cidr) {
			unique = append(unique, cidr)
		}
	}
	return unique
}

// serverCIDRs are the CIDRs of the source control server.
func (a *answers) serverCIDRs() []string {
	if a.scmCIDRs == "" {
		return nil
	}
	return strings.Split(a.scmCIDRs, ",")
}

// bitbucketDataCenterAdvanced adds the tenant and the private ranges of a
// Bitbucket Data Center server to advanced. The chart holds no Bitbucket
// credential: an admin connects the server in the web app.
func (a *answers) bitbucketDataCenterAdvanced(advanced map[string]any, cidrs []string) {
	workspace := map[string]any{"workspaceId": a.bitbucketWorkspaceID}
	if a.bitbucketWorkspaceName != "" {
		workspace["workspaceName"] = a.bitbucketWorkspaceName
	}
	advanced["tenant"] = map[string]any{"provider": "Bitbucket", "bitbucket": workspace}
	advanced["scm"] = map[string]any{"bitbucketDataCenter": map[string]any{"privateCIDRs": cidrs}}
}

// gitlabAdvanced adds the tenant, the token path and the connect flow of
// GitLab to advanced.
func (a *answers) gitlabAdvanced(advanced map[string]any) {
	advanced["tenant"] = map[string]any{
		"provider": "GitLab",
		"gitlab":   map[string]any{"groupId": a.gitlabGroupID, "groupName": a.gitlabGroupName},
	}
	advanced["scm"] = map[string]any{"gitlab": map[string]any{"enabled": true, "baseURL": a.gitlabBaseURL, "existingSecret": gitlabSCMSecret}}
	if a.gitlabOAuthClientID != "" {
		advanced["integrations"] = map[string]any{"gitlab": map[string]any{"clientId": a.gitlabOAuthClientID, "existingSecret": gitlabOAuthSecret}}
	}
}

func mustAtoi(number string) int {
	value, _ := strconv.Atoi(number)
	return value
}

func (a *answers) tlsValues() map[string]any {
	tls := map[string]any{"mode": a.tlsMode}
	switch a.tlsMode {
	case "certManager":
		tls["certManagerIssuer"] = a.tlsIssuer
	case "secret":
		tls["secretName"] = tlsSecretName
	}
	return tls
}

func (a *answers) ingressValues() map[string]any {
	ingress := map[string]any{"mode": a.ingressMode}
	var peers []any
	if a.ingressPeerNamespace != "" {
		peers = append(peers, map[string]any{"namespaceSelector": map[string]any{
			"matchLabels": map[string]any{"kubernetes.io/metadata.name": a.ingressPeerNamespace},
		}})
	}
	if a.ingressPeerCIDRs != "" {
		for _, cidr := range strings.Split(a.ingressPeerCIDRs, ",") {
			peers = append(peers, map[string]any{"ipBlock": map[string]any{"cidr": strings.TrimSpace(cidr)}})
		}
	}
	if len(peers) > 0 {
		ingress["allowFrom"] = peers
	}

	if a.ingressMode == "gateway" {
		ingress["gateway"] = map[string]any{"parentRefs": []any{gatewayParentRef(a.gatewayParent)}}
		return ingress
	}
	if a.ingressClass != "" && a.ingressClass != presetIngressClass(a.platform) {
		ingress["className"] = a.ingressClass
	}
	return ingress
}

// gatewayParentRef is the parentRefs entry of namespace/name[/section].
func gatewayParentRef(spec string) map[string]any {
	parts := strings.Split(spec, "/")
	parent := map[string]any{"namespace": parts[0], "name": parts[1]}
	if len(parts) == 3 {
		parent["sectionName"] = parts[2]
	}
	return parent
}

func (a *answers) identityValues() map[string]any {
	if a.identityMode == "oidc" {
		identity := map[string]any{"mode": "oidc", "issuerURL": a.oidcIssuer, "clientId": a.oidcClientID, "clientSecretSecret": oidcSecret}
		if a.adminGroup != "" {
			identity["roleMapping"] = []any{map[string]any{"group": a.adminGroup, "role": "admin"}}
		}
		return identity
	}
	if a.scm == scmFromValues || a.otherConnectors {
		return map[string]any{"mode": "dex"}
	}
	if a.scm == scmGitLab {
		return map[string]any{"mode": "dex", "dex": map[string]any{
			"connectorSecret": dexConnectorSecret,
			"connectors": []any{map[string]any{"type": "gitlab", "id": "gitlab", "name": "GitLab", "config": map[string]any{
				"baseURL":      a.gitlabBaseURL,
				"clientID":     a.gitlabSigninClientID,
				"clientSecret": "$GITLAB_CLIENT_SECRET",
				"groups":       []any{a.gitlabGroupName},
			}}},
		}}
	}
	config := map[string]any{
		"clientID":     a.githubClientID,
		"clientSecret": "$GITHUB_CLIENT_SECRET",
		"orgs":         []any{map[string]any{"name": a.dexGitHubOrg}},
	}
	connector := map[string]any{"type": "github", "id": "github", "name": "GitHub", "config": config}
	if a.scm == scmGitHubEnterprise {
		connector["id"], connector["name"] = "ghes", "GitHub Enterprise"
		config["clientSecret"] = "$GHES_CLIENT_SECRET"
		config["hostName"] = strings.TrimPrefix(a.githubBaseURL, "https://")
		if a.scmCAFile != "" {
			config["rootCA"] = scmCAMountPath
		}
	}
	return map[string]any{"mode": "dex", "dex": map[string]any{
		"connectorSecret": dexConnectorSecret,
		"connectors":      []any{connector},
	}}
}

func (a *answers) githubValues() map[string]any {
	if !a.githubApp() {
		return map[string]any{"enabled": false}
	}
	github := map[string]any{
		"appId":          a.githubAppID,
		"clientId":       a.githubClientID,
		"existingSecret": githubAppSecret,
		"ownerId":        a.githubOwnerID,
		"ownerType":      a.githubOwnerType,
	}
	if a.scm == scmGitHubEnterprise {
		github["baseURL"] = a.githubBaseURL
	}
	if a.githubAppSlug != "" {
		github["appSlug"] = a.githubAppSlug
	}
	if a.githubInstallationID != "" {
		github["installationId"] = a.githubInstallationID
	}
	return github
}

func (a *answers) objectStoreValues() map[string]any {
	store := map[string]any{"mode": a.storeMode, "bucketPrefix": a.bucketPrefix}
	if !a.externalStore() {
		return store
	}
	external := map[string]any{"provider": a.storeProvider, "region": a.storeRegion, "auth": "accessKey", "accessKey": map[string]any{"existingSecret": objectStoreSecret}}
	if a.storeWorkloadIdentity() {
		external = map[string]any{"provider": a.storeProvider, "region": a.storeRegion, "auth": "workloadIdentity", "createBuckets": false}
	}
	if a.storeProvider == "s3Compatible" {
		external["endpoint"] = a.storeEndpoint
		external["pathStyle"] = a.storePathStyle == "true"
	}
	store["external"] = external
	return store
}

// aiValues writes ai.providers in the order of --ai-providers, the primary
// first, each with its key in the Secret nullify-ai, and the model of each
// role that an answer sets.
func (a *answers) aiValues() map[string]any {
	providers := a.aiProviderList()
	if a.aiProviders == "" {
		return map[string]any{}
	}
	if providers == nil {
		return map[string]any{"enabled": false}
	}
	list := make([]any, 0, len(providers))
	for _, provider := range providers {
		if provider == aiProviderNullify {
			continue
		}
		entry := map[string]any{"type": aiProviderTypeOf[provider]}
		switch provider {
		case "anthropic":
			entry["auth"] = map[string]any{"apiKeySecret": map[string]any{"name": aiSecret, "key": "anthropic-api-key"}}
		case "fireworks":
			entry["auth"] = map[string]any{"apiKeySecret": map[string]any{"name": aiSecret, "key": "fireworks-api-key"}}
		case "openaiCompatible":
			entry["baseURL"] = a.aiBaseURL
			entry["auth"] = map[string]any{"apiKeySecret": map[string]any{"name": aiSecret, "key": "gateway-api-key"}}
			entry["models"] = []any{a.aiModel}
		case "bedrock":
			entry["region"] = a.bedrockRegion
			entry["auth"] = map[string]any{"workloadIdentity": true}
			entry["models"] = a.bedrockModels
		}
		list = append(list, entry)
	}
	ai := map[string]any{"enabled": true, "providers": list}
	if a.nullifyGateway() {
		ai["mode"] = string(AIModeNullifyGateway)
	}

	roles := map[string]any{}
	for role, model := range map[string]string{"small": a.modelSmall, "standard": a.modelStandard, "large": a.modelLarge} {
		if model != "" {
			roles[role] = map[string]any{"model": model}
		}
	}
	if len(roles) > 0 {
		ai["roles"] = roles
	}
	return ai
}

// writeValues writes the values file of the answers.
func (a *answers) writeValues() error {
	if !a.force {
		if _, err := os.Stat(a.output); err == nil {
			return fmt.Errorf("%w: %s (--force overwrites it)", ErrOutputExists, a.output)
		}
	}
	data, err := yaml.Marshal(a.values())
	if err != nil {
		return fmt.Errorf("encode values: %w", err)
	}
	header := fmt.Sprintf("# Nullify values (%s profile), written by nullify selfhosted.\n"+
		"# Every option: the chart README and values.yaml. Check with nullify selfhosted doctor -f %s.\n", a.profile, a.output)
	if a.usesInternalPostgres() && a.postgresStorageGuess {
		header += "# " + postgresSizeNote + "\n"
	}
	if err := os.WriteFile(a.output, append([]byte(header), data...), 0o600); err != nil {
		return fmt.Errorf("write %s: %w", a.output, err)
	}
	return nil
}

// valuesInit asks for the answers that no flag gave when p is a terminal,
// then writes the values file and prints the Secrets to create.
func valuesInit(k *kube, p *prompter, out io.Writer, a *answers) error {
	if !a.force {
		if _, err := os.Stat(a.output); err == nil {
			return fmt.Errorf("%w: %s (--force overwrites it)", ErrOutputExists, a.output)
		}
	}
	if err := a.collect(p); err != nil {
		return err
	}
	if a.keysSecret != "" {
		if err := writeKeysSecret(a.keysSecret); err != nil {
			return err
		}
	}
	if err := a.writeValues(); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(out, "wrote %s\n\n%s", a.output, a.nextSteps(k))
	return nil
}

// nextSteps prints the commands that create the namespace and the Secrets of
// the values file; nullify selfhosted install --create-secrets runs the same steps.
func (a *answers) nextSteps(k *kube) string {
	lines := []string{
		"Create the namespace and these Secrets (or run nullify selfhosted install --create-secrets --apply), then nullify selfhosted secrets init -f " + a.output +
			" --apply (the install keys; nullify selfhosted install runs it too) and nullify selfhosted doctor -f " + a.output + ":",
		"  kubectl" + k.clusterFlags("--context") + " create namespace " + k.namespace,
		"  kubectl" + k.clusterFlags("--context") + " label namespace " + k.namespace + " pod-security.kubernetes.io/enforce=restricted",
	}
	for _, spec := range a.secrets() {
		var sources []string
		for _, key := range spec.keys {
			switch {
			case spec.tls:
				sources = append(sources, "--"+strings.TrimPrefix(key.key, "tls.")+"=<"+key.prompt+">")
			case key.file && key.flag == "":
				sources = append(sources, "--from-file="+key.key+"="+key.path)
			case key.file:
				sources = append(sources, "--from-file="+key.key+"=<"+key.prompt+">")
			case key.generate:
				sources = append(sources, "--from-file="+key.key+"=<(openssl rand -hex 32 | tr -d '\\n')")
			case key.env != "":
				sources = append(sources, "--from-file="+key.key+`=<(printf %s "$`+key.env+`")`)
			default:
				sources = append(sources, "--from-file="+key.key+"=<file with the "+key.prompt+">")
			}
		}
		kind := "secret generic"
		switch {
		case spec.configMap:
			kind = "configmap"
		case spec.tls:
			kind = "secret tls"
		}
		lines = append(lines, "  "+k.kubectlHint("create "+kind+" "+spec.name+" "+strings.Join(sources, " ")))
	}
	if a.keysSecret != "" {
		lines = append(lines, "  "+k.kubectlHint("apply -f "+a.keysSecret)+"   # the wrapping key; keep a copy offline")
	}
	if a.storeWorkloadIdentity() {
		lines = append(lines, "Amazon S3: the release makes no buckets and no IAM role. Before the install, make them; the preview of nullify selfhosted setup -f "+a.output+" lists the bucket names.")
		if a.platform == "eks" && a.awsRoleARN == "" {
			lines = append(lines, "  --aws-role-arn is empty: make an EKS Pod Identity association for each ServiceAccount of the release, or set the role for IRSA.")
		}
	}
	app := "https://" + a.domain
	switch a.scm {
	case scmGitLab:
		return strings.Join(append(lines, a.gitlabSteps(k, app)...), "\n") + "\n"
	case scmBitbucketDataCenter:
		return strings.Join(append(lines, a.bitbucketDataCenterSteps(app)...), "\n") + "\n"
	}
	webhook := "webhook URL " + a.webhookOrigin(app) + githubWebhookPath
	if a.webhooks == "relay" {
		webhook = relayWebhookSetting(app + githubWebhookPath)
	}
	if a.identityMode == "oidc" {
		lines = append(lines, "GitHub App: "+webhook+".",
			"Identity provider "+a.oidcIssuer+": register the redirect URIs "+app+"/api/auth/oidc/callback and "+app+"/api/auth/cli/callback.")
	} else {
		lines = append(lines, "GitHub App: "+webhook+", callback URL https://dex."+a.domain+"/dex/callback (people sign in through Dex).")
	}
	if a.scm == scmGitHubEnterprise {
		lines = append(lines, "GitHub Enterprise Server must trust the CA of "+app+" to deliver webhooks. Source control guide: GitHub, Trust, in both directions.")
	}
	return strings.Join(lines, "\n") + "\n"
}

// bitbucketDataCenterSteps are the steps after the install of a Bitbucket
// Data Center tenant.
func (a *answers) bitbucketDataCenterSteps(app string) []string {
	hook := "direct webhooks go to " + app + "/api/core/bitbucket-datacenter/webhook"
	if a.webhooks == "relay" {
		hook = "choose relay for the connection: the relay polls the server"
	}
	return []string{
		"Bitbucket Data Center: after the install, sign in as " + a.adminEmail + " and connect the server in the web app (Settings, Connectors, Source control connections) " +
			"with its https URL, an HTTP access token and the project keys; " + hook + ".",
		"Bitbucket must trust the CA of " + app + " to deliver webhooks. Source control guide: Bitbucket, Trust, in both directions.",
	}
}

// gitlabSteps are the steps in GitLab and the notes on trust and egress that
// follow the Secrets of a GitLab install.
func (a *answers) gitlabSteps(k *kube, app string) []string {
	steps := []string{
		"The commands read the values from the shell variables GITLAB_TOKEN and the other names shown, not from the command line; run them in bash.",
	}
	if a.identityMode == "dex" {
		steps = append(steps, "GitLab sign-in application (Admin area, Applications, or the Applications of the group): redirect URI https://dex."+a.domain+
			"/dex/callback, scopes read_user and openid, confidential. Its id is --gitlab-signin-client-id; its secret goes in Secret "+dexConnectorSecret+".")
	}
	if a.gitlabOAuthClientID != "" {
		steps = append(steps, "GitLab connect-flow application: redirect URI "+app+"/api/admin/integrations/gitlab/connect/callback, scopes api, read_repository and "+
			"write_repository, confidential. Its id is --gitlab-oauth-client-id; its secret goes in Secret "+gitlabOAuthSecret+". "+
			"After the install, an Owner of group "+a.gitlabGroupName+" opens Settings, Connectors, GitLab in the web app and authorizes it.")
	}
	hook := "GitLab webhook (token path) on each project of group " + a.gitlabGroupName + ", or on the group with GitLab Premium or Ultimate: URL " + a.webhookOrigin(app) + "/api/core/gitlab/webhook, secret token = the value of key webhook-secret: " +
		k.kubectlHint("get secret "+gitlabSCMSecret+" -o jsonpath='{.data.webhook-secret}' | base64 -d")
	if a.webhooks == "relay" {
		hook = "Webhooks relay reads only the connections of the connect flow: the token path gets no webhook in relay mode."
	}
	steps = append(steps, hook)
	steps = append(steps, "Onboarding: the install requires a source control connection and one active administrator (advanced.onboarding.requirements: scm, team_access); "+
		"sign in as "+a.adminEmail+" and finish onboarding.")
	if host := a.gitlabHost(); host != "gitlab.com" {
		steps = append(steps, "GitLab at "+host+": if its certificate comes from a private CA, put the CA in a ConfigMap with the key ca.crt "+
			"("+k.kubectlHint("create configmap gitlab-ca --from-file=ca.crt=<ca.pem>")+") and set advanced.trust.caConfigMap: gitlab-ca. "+
			"If it is on a private address, list it in advanced.networkPolicy.allowedEgressCIDRs and advanced.jobs.sandboxAllowedEgressCIDRs. "+
			"GitLab must trust the CA of "+app+" to deliver webhooks. Source control guide: Trust, in both directions.")
	}
	return steps
}

// webhookOrigin is the origin that source control sends webhooks to: the
// public webhook ingress, else the app.
// githubWebhookPath is the route of GitHub App webhooks. The webhook ingress
// (exposure.webhooks) serves only the /api/core routes of the senders.
const githubWebhookPath = "/api/core/github/webhook"

func (a *answers) webhookOrigin(app string) string {
	if a.exposureValues() != nil {
		return "https://" + a.webhookHost
	}
	return app
}

func (a *answers) gitlabHost() string {
	parsed, err := url.Parse(a.gitlabBaseURL)
	if err != nil {
		return a.gitlabBaseURL
	}
	return parsed.Hostname()
}

// writeKeysSecret writes a Secret manifest with a new random 32-byte
// wrapping key as version 1 of key id k1.
func writeKeysSecret(path string) error {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return fmt.Errorf("generate wrapping key: %w", err)
	}
	manifest := map[string]any{
		"apiVersion": "v1",
		"kind":       "Secret",
		"metadata":   map[string]any{"name": keysSecretName},
		"type":       "Opaque",
		"stringData": map[string]any{"k1-1": base64.StdEncoding.EncodeToString(key)},
	}
	data, err := yaml.Marshal(manifest)
	if err != nil {
		return fmt.Errorf("encode keys Secret: %w", err)
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("create %s: %w", path, err)
	}
	_, writeErr := file.Write(data)
	if err := errors.Join(writeErr, file.Close()); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

// parseModel reads id:inputUSD:outputUSD, the priced model of an
// OpenAI-compatible gateway. Budget admission prices every call with it.
// parseBedrockModels reads --bedrock-models: id=wire:inputUSD:outputUSD,
// comma-separated. The wire (a Bedrock model id or inference profile) can
// contain colons, so the prices are the last two fields.
func parseBedrockModels(spec string, allowed []string) ([]any, error) {
	var models []any
	for _, item := range strings.Split(spec, ",") {
		id, rest, ok := strings.Cut(strings.TrimSpace(item), "=")
		fields := strings.Split(rest, ":")
		if !ok || id == "" || len(fields) < 3 {
			return nil, fmt.Errorf("%w: --bedrock-models %q (want id=wire:inputUSD:outputUSD, comma-separated)", ErrInvalidOption, item)
		}
		if !slices.Contains(allowed, id) {
			return nil, fmt.Errorf("%w: --bedrock-models %q (the id is one of %s)", ErrInvalidOption, id, strings.Join(allowed, ", "))
		}
		wire := strings.Join(fields[:len(fields)-2], ":")
		in, inErr := strconv.ParseFloat(fields[len(fields)-2], 64)
		out, outErr := strconv.ParseFloat(fields[len(fields)-1], 64)
		if wire == "" || inErr != nil || outErr != nil || in <= 0 || out <= 0 {
			return nil, fmt.Errorf("%w: --bedrock-models %q needs a wire and positive prices", ErrInvalidOption, item)
		}
		models = append(models, map[string]any{"id": id, "wire": wire, "pricing": map[string]any{"input": in, "output": out}})
	}
	return models, nil
}

// nonzeroCIDRs checks a comma-separated CIDR list of --flag and returns it
// masked, without spaces.
func nonzeroCIDRs(flag, list string) (string, error) {
	cidrs := strings.Split(list, ",")
	for i, cidr := range cidrs {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(cidr))
		if err != nil || prefix.Addr().Is4In6() {
			return "", fmt.Errorf("%w: --%s contains an invalid CIDR %q", ErrInvalidOption, flag, cidr)
		}
		if prefix.Bits() == 0 {
			return "", fmt.Errorf("%w: --%s requires a nonzero prefix for %q", ErrInvalidOption, flag, cidr)
		}
		cidrs[i] = prefix.Masked().String()
	}
	return strings.Join(cidrs, ","), nil
}

func parseModel(spec string) (map[string]any, error) {
	parts := strings.Split(spec, ":")
	if len(parts) != 3 || parts[0] == "" {
		return nil, fmt.Errorf("%w: --ai-model %q (want id:inputUSD:outputUSD)", ErrInvalidOption, spec)
	}
	in, inErr := strconv.ParseFloat(parts[1], 64)
	out, outErr := strconv.ParseFloat(parts[2], 64)
	if inErr != nil || outErr != nil || in <= 0 || out <= 0 {
		return nil, fmt.Errorf("%w: --ai-model %q needs positive prices", ErrInvalidOption, spec)
	}
	return map[string]any{"id": parts[0], "pricing": map[string]any{"input": in, "output": out}}, nil
}

// secretData resolves the data of a Secret: generated values for the keys
// Nullify owns, else the customer's input (a literal, file:<path> or
// env:<variable>; a path for a file key).
func (a *answers) secretData(spec secretSpec) (map[string]string, error) {
	data := map[string]string{}
	for _, key := range spec.keys {
		if key.generate {
			random := make([]byte, 32)
			if _, err := rand.Read(random); err != nil {
				return nil, fmt.Errorf("generate %s of %s: %w", key.key, spec.name, err)
			}
			data[key.key] = hex.EncodeToString(random)
			continue
		}
		input := key.path
		if key.flag != "" {
			input = *a.secretInput(key.flag)
		}
		if known := a.knownSecrets[key.flag]; input == "" && known != "" {
			data[key.key] = known
			continue
		}
		value, err := resolveSecret(input, key.file)
		if err != nil {
			return nil, fmt.Errorf("%s of %s (--%s): %w", key.key, spec.name, key.flag, err)
		}
		data[key.key] = value
	}
	return data, nil
}

func secretFromEnv(variable string) (string, error) {
	value := os.Getenv(variable)
	if value == "" {
		return "", fmt.Errorf("%w: environment variable %s is empty", ErrInvalidOption, variable)
	}
	return value, nil
}

func resolveSecret(input string, file bool) (string, error) {
	if variable, ok := strings.CutPrefix(input, "env:"); ok {
		return secretFromEnv(variable)
	}
	path, isFile := strings.CutPrefix(input, "file:")
	if isFile || file {
		data, err := os.ReadFile(path)
		if err != nil {
			return "", fmt.Errorf("read %s: %w", path, err)
		}
		if file {
			return string(data), nil
		}
		return strings.TrimSpace(string(data)), nil
	}
	if input == "" {
		return "", fmt.Errorf("%w: empty", ErrInvalidOption)
	}
	return input, nil
}

// answerFlags adds a flag for every answer that values init and the install
// wizard share.
func answerFlags(f *pflag.FlagSet, a *answers) {
	for _, q := range a.allQuestions() {
		if f.Lookup(q.flag) != nil {
			continue
		}
		usage := firstNonEmpty(q.usage, q.prompt)
		if q.choices != nil && q.usage == "" {
			usage += ": " + strings.Join(q.choices, ", ")
		}
		f.StringVar(q.field, q.flag, "", usage)
	}
	if f.Lookup("object-store-cidr") == nil {
		f.StringArrayVar(&a.objectStoreCIDRs, "object-store-cidr", nil, "CIDR of the object store that the sandbox guests reach when there is no public egress (airgapped profile with an external store); "+
			"repeat the flag or separate with commas")
	}
}

// allQuestions is the questions of every branch, with fields that point into
// a. It leaves the answers as they were.
func (a *answers) allQuestions() []question {
	saved := *a
	a.platform, a.profile, a.ingressMode, a.tlsMode, a.identityMode = "eks", string(ConnectivityAirgapped), "gateway", "certManager", "oidc"
	a.postgresMode, a.storeMode, a.storeProvider = string(PostgresModeExternal), "external", "s3Compatible"
	a.aiProviders, a.observabilityMode, a.createSecrets = "openaiCompatible", "otlp", false
	a.imageRegistry = "registry.example.com"
	all := a.questions()
	a.postgresProvider, a.postgresAuth, a.storeProvider, a.aiProviders = "aurora", "rdsIam", "s3", "bedrock"
	all = append(all, a.questions()...)
	a.ingressMode, a.identityMode, a.postgresMode, a.storeMode = "ingress", "dex", string(PostgresModeInternal), "internal"
	a.ingressClass = "alb"
	all = append(all, a.questions()...)
	a.ingressClass = "haproxy"
	all = append(all, a.questions()...)
	a.platform, a.profile, a.observabilityMode = "onprem", "minimal", "bundled"
	all = append(all, a.questions()...)
	for _, scm := range []string{scmGitLab, scmGitHubEnterprise, scmBitbucketDataCenter} {
		a.scm = scm
		all = append(all, a.questions()...)
	}
	a.scm, a.githubBaseURL, a.webhooks, a.licenseAirgapped, a.ingressMode = scmGitHub, "", "direct", false, "gateway"
	all = append(all, a.questions()...)
	*a = saved
	return all
}

// secretInputFlags adds a flag for every secret input of the install wizard.
func secretInputFlags(f *pflag.FlagSet, a *answers) {
	for _, input := range secretFlags {
		secretFlag(f, a.secretInput(input.flag), input.flag, input.usage)
	}
}

// presetIngressClass is the IngressClass that the chart takes for the
// platform when ingress.className is empty.
func presetIngressClass(platform string) string {
	preset, _ := presetOf(platform)
	return preset.ingressClass
}

// awsDatabase is true for a database on RDS or Aurora, which can take RDS IAM
// sign-in.
func (a *answers) awsDatabase() bool {
	return a.usesExternalPostgres() && slices.Contains([]string{"rds", "aurora"}, a.postgresProvider)
}

// postgresTokenAuth is true when the release signs in to PostgreSQL with an
// IAM token of the cloud. Then the release has no password Secret, and advanced.backup
// is off: the chart backs up only with password sign-in.
func (a *answers) postgresTokenAuth() bool {
	return (a.awsDatabase() && a.postgresAuth == "rdsIam") || a.postgresValuesAuth()
}

// chartBackup reports that the backup Job of the chart can run: it signs in
// to PostgreSQL with a password and to the object store with access keys.
func (a *answers) chartBackup() bool {
	return !a.postgresTokenAuth() && (!a.externalStore() || !a.storeWorkloadIdentity())
}

// bundledTemporal reports the Temporal of the release.
func (a *answers) bundledTemporal() bool { return a.temporalAddress == "" }

// temporalPasswordRole reports that the bundled Temporal needs a password
// role of its own: the release signs in with an IAM token, and Temporal
// Server signs in only with a password.
func (a *answers) temporalPasswordRole() bool {
	return a.bundledTemporal() && a.postgresTokenAuth()
}

// createsTemporalSecret reports that setup makes the Secret of that role. A
// Secret that a values file names is the customer's (the Terraform module
// for EKS keeps its password), unless setup creates the role too or has the
// password.
func (a *answers) createsTemporalSecret() bool {
	return a.temporalPasswordRole() &&
		(a.temporalSecret == "" || a.postgresMaster || *a.secretInput("postgres-temporal-password") != "")
}

func (a *answers) temporalRole() string { return firstNonEmpty(a.temporalUser, "nullify_temporal") }

func (a *answers) temporalSecretName() string {
	return firstNonEmpty(a.temporalSecret, "nullify-temporal-postgres")
}

// postgresValuesAuth reports token sign-in that only the -f values files of
// setup write: Cloud SQL IAM and Microsoft Entra ID.
func (a *answers) postgresValuesAuth() bool {
	return a.usesExternalPostgres() && slices.Contains([]string{"cloudSqlIam", "azureAd"}, a.valuesGiven["postgres-auth"])
}

// storeWorkloadIdentity is true when the release signs in to Amazon S3 with
// the IAM role of its ServiceAccounts (advanced.workloadIdentity, which the
// eks infra overlay sets), not with an access key.
func (a *answers) storeWorkloadIdentity() bool {
	return a.external(a.storeMode) && a.storeProvider == "s3" && a.storeAuth == "workloadIdentity"
}

// awsRoleARN matches the ARN of an IAM role in each AWS partition.
var awsRoleARN = regexp.MustCompile(`^arn:aws[a-z-]*:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]+$`)

// awsIdentity reports an EKS release whose ServiceAccounts call AWS: Amazon S3,
// Amazon RDS with IAM sign-in, or Amazon Bedrock.
func (a *answers) awsIdentity() bool {
	return a.platform == "eks" && (a.storeWorkloadIdentity() || a.awsDatabase() && a.postgresAuth == "rdsIam" || slices.Contains(a.aiProviderList(), "bedrock"))
}

// awsDefault is onEKS on the platform eks, where the infra module gives the
// release a workload identity, and other elsewhere.
func awsDefault(platform, onEKS, other string) string {
	if platform == "eks" {
		return onEKS
	}
	return other
}

// storeProviderDefault is the object store provider that the questions
// offer first: s3Compatible on the platforms whose store has an
// S3-compatible API with access keys (OCI Object Storage, IBM Cloud Object
// Storage, OSS and the OpenShift Data Foundation store), s3 elsewhere.
func storeProviderDefault(platform string) string {
	if slices.Contains([]string{"oke", "iks", "ack", "openshift"}, platform) {
		return "s3Compatible"
	}
	return "s3"
}

// storePathStyleDefault is false on ack: OSS refuses path-style requests.
func storePathStyleDefault(platform string) string {
	if platform == "ack" {
		return "false"
	}
	return "true"
}

// storeEndpointHint is the form of the S3-compatible endpoint of the platform.
func storeEndpointHint(platform string) string {
	switch platform {
	case "oke":
		return " (https://<namespace>.compat.objectstorage.<region>.oci.customer-oci.com)"
	case "iks":
		return " (https://s3.direct.<region>.cloud-object-storage.appdomain.cloud)"
	case "ack":
		return " (https://s3.oss-<region>-internal.aliyuncs.com)"
	}
	return ""
}

// entraHosts are the sign-in hosts of Microsoft Entra ID in each cloud.
var entraHosts = []string{"login.microsoftonline.com", "sts.windows.net", "login.microsoftonline.us", "login.partner.microsoftonline.cn"}

func entraIssuer(issuer string) bool {
	return slices.Contains(entraHosts, strings.ToLower(hostOf(issuer)))
}

func adminGroupPrompt(issuer string) string {
	if entraIssuer(issuer) {
		return "Object id of the Microsoft Entra ID group whose members are administrators (Entra does not verify emails, so an email alone makes no administrator)"
	}
	return "Group whose members are administrators (empty: only the first administrator)"
}

// infraValuesFile is the values file that the Nullify Terraform modules write.
const infraValuesFile = "values-infra.yaml"

// unusedInfraValues reports a values file of the Nullify Terraform module in
// the current folder that no -f names.
func unusedInfraValues(files []string) bool {
	found, err := os.Stat(infraValuesFile)
	if err != nil {
		return false
	}
	return !slices.ContainsFunc(files, func(file string) bool {
		given, err := os.Stat(file)
		return err == nil && os.SameFile(found, given)
	})
}
