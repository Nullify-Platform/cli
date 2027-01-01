package operator

import (
	"cmp"
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/nullify-platform/cli/selfhosted/release"
)

// SetupOutbound is one address that a firewall must let the install reach.
type SetupOutbound struct {
	Host string `json:"host"`
	Port string `json:"port"`
	// From says who opens the connection: this machine, the cluster, or both.
	From string `json:"from"`
	Use  string `json:"use"`
}

// Openers of an outbound connection.
const (
	fromMachine = "this machine"
	fromCluster = "the cluster"
	fromBoth    = "this machine and the cluster"
)

// outboundDocs is the page that lists every outbound destination.
const outboundDocs = "https://docs.nullify.ai/self-hosted/network-and-data-flow"

// outboundDownloads says what comes from the download host. The cluster reads
// the snapshot; without it, the first import reads the public feeds.
const outboundDownloads = "the release files, and the snapshot of the first vulnerability data import"

// ecrRegistry matches the host of an Amazon ECR registry and gives its
// AWS region and the DNS suffix of its partition.
var ecrRegistry = regexp.MustCompile(`^\d+\.dkr\.ecr(?:-fips)?\.([a-z0-9-]+)\.(amazonaws\.com(?:\.cn)?)$`)

// outboundAddresses lists the hosts that the customer's firewall must allow
// for the planned release: the Nullify services of the licence region, the
// image registry, the AI providers and the source control system. It uses the
// addresses that the CLI and the egress checks call.
// downloads is the host of a download link of the release, or empty.
func (c *setupCheck) outboundAddresses(downloads string) []SetupOutbound {
	var list []SetupOutbound
	add := func(address, from, use string) {
		host, port, err := hostPort(address)
		if err != nil || host == "" || strings.HasSuffix(host, ".svc") || loopbackHost(host) {
			return
		}
		for i, known := range list {
			if known.Host == host && known.Port == port {
				if known.From != from {
					list[i].From = fromBoth
				}
				return
			}
		}
		list = append(list, SetupOutbound{Host: host, Port: port, From: from, Use: use})
	}

	if c.s.installProfileFor(c.lic.claims).CanCallDistribution() {
		if dist, err := c.s.distributionFor(c.lic.claims, c.values); err == nil {
			add(dist.url, fromMachine, useDistribution)
		}
		add(outboundDownloadHost, fromMachine, outboundDownloads)
	}
	if downloads != "" {
		add("https://"+downloads, fromBoth, outboundDownloads)
	}
	for _, target := range c.egressTargets() {
		add(target.url, fromCluster, target.use)
	}
	if c.values.GitHub.Enabled {
		githubBase := strings.TrimSuffix(firstNonEmpty(c.values.GitHub.BaseURL, githubCom), "/")
		if githubBase == githubCom {
			add(githubCom, fromCluster, "repository clones")
			add("https://codeload.github.com", fromCluster, "repository archives")
		} else if isGitHubCom(githubBase) {
			add(githubBase, fromCluster, "repository clones")
			if ghHost := hostOf(githubBase); ghHost != "" {
				add("https://codeload."+ghHost, fromCluster, "repository archives")
			}
		}
	}

	images := c.values.Advanced.Images
	if host := registryHost(images.Registry); host != "" {
		from := fromCluster
		if images.PullCredentials.Enabled {
			from = fromBoth
		}
		add("https://"+host, from, "the images of the release")
		if match := ecrRegistry.FindStringSubmatch(host); match != nil {
			add(fmt.Sprintf("https://prod-%s-starport-layer-bucket.s3.%s.%s", match[1], match[1], match[2]), from, "the image layers, which Amazon ECR serves from Amazon S3")
		}
	}
	if c.values.Identity.Mode == "oidc" {
		add(c.values.Identity.IssuerURL, fromCluster, "sign-in at the identity provider")
	}
	return list
}

// downloadHost returns the host of the download links of release version. It
// reads a real link, because the name of the bucket can change, and returns
// only the host: the rest of the link is a temporary credential. It is
// empty when the distribution service gives no link.
func (s *settings) downloadHost(ctx context.Context, lic parsedLicense, version string) string {
	if !s.installProfileFor(lic.claims).CanCallDistribution() || version == "" || s.chart != "" {
		return ""
	}
	channel, err := s.channel(ctx, lic, forOperation)
	if err != nil || channel.Client == nil {
		return ""
	}
	links, err := channel.Client.Downloads(ctx, version, release.ArtifactRelease)
	if err != nil || len(links) == 0 {
		return ""
	}
	return hostOf(links[0].URL)
}

// objectStoreSteps tells the operator what the release needs in the object store of
// the cloud when it signs in with a cloud identity: the release makes neither the
// buckets nor the access of the identity.
func objectStoreSteps(a *answers, values *chartValues) []string {
	if !a.storeWorkloadIdentity() {
		return nil
	}
	buckets := make([]string, 0, len(values.facts.Blob.Buckets))
	for _, bucket := range values.facts.Blob.Buckets {
		buckets = append(buckets, bucket)
	}
	slices.Sort(buckets)

	names, identity := strings.Join(slices.Compact(buckets), ", "), values.Advanced.WorkloadIdentity
	switch a.storeProvider {
	case "gcs":
		return []string{fmt.Sprintf("Make these Cloud Storage buckets in %s, if your Terraform does not: %s", cmp.Or(a.storeRegion, "your region"), names),
			"Give the Google service account " + identity.GCP.ServiceAccount + " roles/storage.objectAdmin on them, roles/iam.serviceAccountTokenCreator on itself for the download links, " +
				"and roles/iam.workloadIdentityUser for the ServiceAccounts of the release."}
	case "azureBlob":
		return []string{fmt.Sprintf("Make these containers in the storage account %s, if your Terraform does not: %s", a.azureStorageAccount, names),
			"Give the managed identity " + identity.Azure.ClientID + " the roles Storage Blob Data Contributor and Storage Blob Delegator on the account, " +
				"and a federated credential for each ServiceAccount of the release."}
	}

	steps := []string{fmt.Sprintf("Make these S3 buckets in %s, if your Terraform does not: %s", cmp.Or(a.storeRegion, "your region"), names)}
	if role := identity.AWS.RoleArn; role != "" {
		return append(steps, "Let the role "+role+" read and write them. Its trust policy names the ServiceAccounts of the release (IRSA).")
	}
	return append(steps, "Give the ServiceAccounts of the release access to them: pass --aws-role-arn for IRSA, or make an EKS Pod Identity association for each ServiceAccount.")
}
