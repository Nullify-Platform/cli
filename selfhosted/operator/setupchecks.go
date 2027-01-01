package operator

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	ggcrname "github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"

	"github.com/nullify-platform/cli/selfhosted/release"
)

// saasSourceControlHosts are the hosts of the source control services that
// Nullify does not run in the customer network. Their webhooks come from the
// internet.
var saasSourceControlHosts = []string{"github.com", "gitlab.com", "bitbucket.org"}

// setupCheck holds what the setup checks read.
type setupCheck struct {
	k       *kube
	s       *settings
	a       *answers
	values  *chartValues
	lic     *installLicenseFile
	cluster detectedCluster
	net     NetworkProber
	now     time.Time
	// installed is true when the release exists: the names must then point
	// at its load balancer.
	installed bool
	// roots are the certificate authorities that sign public certificates;
	// nil means those of this machine.
	roots *x509.CertPool
	// bootstrap is true when setup creates the databases with the master
	// user, or when --postgres-databases-exist says that they exist.
	bootstrap bool
}

// run runs every setup check that applies.
func (c *setupCheck) run(ctx context.Context, r *report) {
	c.checkLicense(r)
	c.checkInstallIdentity(ctx, r)
	c.checkRegistry(ctx, r)
	c.checkImageSignatures(ctx, r)
	c.checkEgress(ctx, r)
	c.checkNames(ctx, r)
	c.checkCertificate(ctx, r)
	c.checkLoadBalancer(ctx, r)
	c.checkPostgres(ctx, r)
	c.checkPostgresDatabases(r)
	c.checkObjectStore(ctx, r)
	c.checkAdministrator(r)
	c.checkEntraScopes(r)
	c.checkIssuer(ctx, r)
	c.checkIngressController(ctx, r)
	c.checkSourceControl(ctx, r)
	c.checkGitHubAppCredentials(ctx, r)
	c.checkAIGateway(ctx, r)
	c.checkAIKeyInputs(ctx, r)
	checkPentestModel(c.values, c.k.catalog(), c.lic.claims, r)
}

func (c *setupCheck) checkLicense(r *report) {
	r.add(c.licenseResult())
	for _, refusal := range refusedSources(c.lic.claims.SCMProviders(), c.values) {
		r.add(refusedSourceResult(refusal))
	}
}

func (c *setupCheck) licenseResult() checkResult {
	claims := c.lic.claims
	lp := InstallProfileFromLicense(claims)
	detail := fmt.Sprintf("%s for %s: %s, region %s, products %s", claims.ID, claims.Customer,
		lp.EffectiveConnectivity(), firstNonEmpty(lp.Region, "au"), strings.Join(claims.Products, ", "))
	if allowed := claims.SCMProviders(); len(allowed) > 0 {
		detail += ", source control " + strings.Join(allowed, ", ")
	}
	if !claims.ExpiresAt.IsZero() {
		grace := claims.ExpiresAt.AddDate(0, 0, claims.GraceDays)
		switch {
		case c.now.After(grace):
			return checkResult{check: "licence", status: statusFail, detail: detail + fmt.Sprintf("; expired on %s", claims.ExpiresAt.Format(time.DateOnly)),
				fix: "ask Nullify for a renewed licence file, then run setup again with it"}
		case c.now.After(claims.ExpiresAt):
			return checkResult{check: "licence", status: statusWarn, detail: detail + fmt.Sprintf("; expired on %s, grace ends %s", claims.ExpiresAt.Format(time.DateOnly), grace.Format(time.DateOnly)),
				fix: "ask Nullify for a renewed licence file, then run nullify selfhosted license install <file> --apply"}
		case c.now.Add(30 * 24 * time.Hour).After(claims.ExpiresAt):
			detail += fmt.Sprintf("; expires on %s", claims.ExpiresAt.Format(time.DateOnly))
			return checkResult{check: "licence", status: statusWarn, detail: detail, fix: "ask Nullify for a renewal before it expires"}
		}
		detail += fmt.Sprintf("; expires on %s", claims.ExpiresAt.Format(time.DateOnly))
	}
	return checkResult{check: "licence", status: statusPass, detail: detail}
}

// checkInstallIdentity checks that the licence names the install of this
// cluster: its install id and install key are in the generated Secret, which
// secrets init makes once. A licence for another install never starts the
// workloads that check it.
func (c *setupCheck) checkInstallIdentity(ctx context.Context, r *report) {
	const check = "licence install"
	claims := c.lic.claims
	if claims.InstallID == "" {
		r.add(checkResult{check: check, status: statusFail, detail: downloadLicense(claims), fix: c.k.installLicenseFix()})
		return
	}
	secret := firstNonEmpty(c.values.Advanced.Secrets.GeneratedSecret, name(c.k.release, "generated"))
	request := c.k.licenseRequestCommand()
	_, data, found, err := readSecret(ctx, c.k, secret)
	if err != nil {
		r.fail(check, err.Error())
		return
	}
	installID := strings.TrimSpace(string(data["install-id"]))
	keyFix := fmt.Sprintf("if Nullify made the install key of this licence, give it: nullify selfhosted secrets init --kube-context %s --namespace %s --release %s --license <licence file> --install-key-file <key file> --apply, and run setup again", shellWord(c.k.context), c.k.namespace, c.k.release)
	if !found || installID == "" {
		fix := fmt.Sprintf("run %s, send Nullify the token, and run setup again with the licence file that Nullify sends for it", request)
		if claims.InstallPublicKey != "" {
			fix = keyFix + "; else " + fix
		}
		r.add(checkResult{check: check, status: statusFail,
			detail: fmt.Sprintf("the licence is for install %s, and this cluster has no install id yet (Secret %s): a licence works only on the install that it names", claims.InstallID, secret),
			fix:    fix})
		return
	}
	if installID != claims.InstallID {
		r.add(checkResult{check: check, status: statusFail,
			detail: fmt.Sprintf("the licence is for install %s, and this cluster is install %s: a licence works only on the install that it names", claims.InstallID, installID),
			fix:    fmt.Sprintf("send Nullify the token of %s and run setup again with the licence file that Nullify sends for it, or use the cluster that the licence names", request)})
		return
	}
	if claims.InstallPublicKey != "" {
		key, err := parsePrivateKeyPEM(data[usageSigningKeyName])
		if err != nil {
			r.fail(check, fmt.Sprintf("read the install key of Secret %s: %v", secret, err))
			return
		}
		if public := encodePublicKey(key.Public().(ed25519.PublicKey)); public != claims.InstallPublicKey {
			r.add(checkResult{check: check, status: statusFail,
				detail: fmt.Sprintf("the licence names install key %s, and the install key of this cluster is %s", claims.InstallPublicKey, public),
				fix:    fmt.Sprintf("send Nullify the token of %s and run setup again with the licence file that Nullify sends for it; an install never changes its install key", request)})
			return
		}
	}
	r.pass(check, "the licence names install "+installID+", the install of this cluster")
}

// checkRegistry checks that the images of the release are in the registry of
// the values: with the licence credential in the Nullify registry, which the
// chart was already pulled from, else with the image pull Secrets.
func (c *setupCheck) checkRegistry(ctx context.Context, r *report) {
	if c.values.managedPullRegistry() == "" {
		addReleaseImages(ctx, c.k, c.values, r)
		return
	}
	if c.s.chart != "" {
		r.skip("registry pull", "--chart names your chart: no signed release.json lists its images; the Pods pull them from the registry of the chart values")
		return
	}
	m, _, err := c.s.cachedRelease(c.values.chartVersion)
	if err != nil {
		r.add(checkResult{check: "registry pull", status: statusFail, detail: "read release.json of the chart: " + err.Error(),
			fix: "run nullify selfhosted release download " + c.values.chartVersion})
		return
	}
	token, _, err := c.s.registryToken(ctx, nil, c.values)
	if err != nil {
		r.add(checkResult{check: "registry pull", status: statusFail, detail: "get a registry login with the licence credential: " + err.Error(),
			fix: distributionFix(err)})
		return
	}
	registry := release.RegistryFromToken(token)
	if c.s.opts.Distribution != nil && c.s.opts.Distribution.Registry != nil {
		registry = c.s.opts.Distribution.Registry(token)
	}
	for _, image := range m.Images {
		ref := firstNonEmpty(image.Reference, token.Registry+"/nullify/"+image.Name)
		if !strings.Contains(ref, "@") {
			ref += "@" + image.Digest
		}
		digest, err := ggcrname.NewDigest(ref, registry.NameOptions()...)
		if err == nil {
			_, err = remote.Head(digest, registry.RemoteOptions(ctx)...)
		}
		if err != nil {
			r.add(checkResult{check: "registry pull", status: statusFail, detail: fmt.Sprintf("image %s: %v", image.Name, err),
				fix: "the licence credential cannot pull the images of release " + m.Version + ": ask Nullify to check the licence, or mirror the images with nullify selfhosted images mirror"})
			return
		}
	}
	r.pass("registry pull", fmt.Sprintf("chart %s and %d images of %s with the licence credential", m.Version, len(m.Images), token.Registry))
}

// checkEgress checks the HTTPS addresses of Nullify that a connected
// install calls, from this machine.
func (c *setupCheck) checkEgress(ctx context.Context, r *report) {
	p := c.s.installProfileFor(c.lic.claims)
	if p.IsAirgapped() {
		r.skip("egress to Nullify", "air-gapped: the cluster never calls Nullify")
		return
	}
	endpoints, err := c.lic.claims.Endpoints()
	if err != nil {
		r.fail("egress to Nullify", err.Error())
		return
	}
	targets := []string{endpoints.BillingURL}
	machine := map[string]bool{}
	given := map[string]string{}
	if dist, err := c.s.distributionFor(c.lic.claims, c.values); err == nil {
		targets = append(targets, dist.url)
		machine[dist.url] = true
		if !dist.region {
			given[dist.url] = dist.source
		}
	}
	if p.UsesNullifyGateway() && endpoints.GatewayURL != "" {
		targets = append(targets, endpoints.GatewayURL)
	}
	for _, target := range slices.Compact(targets) {
		if target == "" {
			continue
		}
		if _, err := c.net.Get(ctx, target); err != nil {
			dnsErr := (*net.DNSError)(nil)
			unresolved := errors.As(err, &dnsErr) && dnsErr.IsNotFound
			if source := given[target]; unresolved && source != "" {
				r.add(checkResult{check: "egress " + hostOf(target), status: statusFail,
					detail: fmt.Sprintf("%s gives %s, and the name %s does not resolve", source, target, hostOf(target)),
					fix:    "correct the address in " + source + ", or check the DNS of this machine and of the cluster"})
				continue
			}
			if unresolved {
				r.add(checkResult{check: "egress " + hostOf(target), status: statusFail,
					detail: fmt.Sprintf("the licence sends this install to %s, and the name %s does not resolve", target, hostOf(target)),
					fix: "check the DNS of this machine and of the cluster. If the name resolves nowhere, the Nullify service of the licence region is not open yet: " +
						"ask Nullify for a licence that names the service URLs to use"})
				continue
			}
			r.add(egressFailure(target, err, c.values, !machine[target]))
			continue
		}
		r.pass("egress "+hostOf(target), target+" answers from this machine; the cluster must reach it too")
	}
}

// egressFailure is the row of an address of Nullify that this machine cannot
// reach. The probe goes through $HTTPS_PROXY of this shell. An address that
// only the cluster calls (billing, the AI gateway) is a warning: the probe
// Pod of step preflight of setup --apply tests it from the cluster. An
// address that this machine calls itself (the distribution service) is a
// FAIL.
func egressFailure(target string, err error, values *chartValues, clusterOnly bool) checkResult {
	host := hostOf(target)
	clusterProxy := "If the cluster needs a proxy, set advanced.proxy.httpsProxy: <proxy URL> in a values file and pass it with -f"
	if !clusterOnly {
		return checkResult{check: "egress " + host, status: statusFail, detail: fmt.Sprintf("this machine cannot reach %s: %v", target, err),
			fix: "allow HTTPS (443) to " + host + " from this machine and from the cluster nodes. If this machine needs a proxy, set HTTPS_PROXY=<proxy URL> in this shell and run setup again. " + clusterProxy}
	}
	result := checkResult{check: "egress " + host, status: statusWarn,
		detail: fmt.Sprintf("this machine cannot reach %s: %v; only the cluster calls it, and step preflight of setup --apply tests it from a Pod in the release namespace", target, err),
		fix:    "allow HTTPS (443) from the cluster nodes to " + host + ". " + clusterProxy}
	if values != nil && values.Advanced.Proxy.HTTPSProxy != "" {
		result.detail += fmt.Sprintf("; the release reaches it through the proxy %s", values.Advanced.Proxy.HTTPSProxy)
		result.fix = "allow the proxy " + values.Advanced.Proxy.HTTPSProxy + " to reach " + host + " on HTTPS (443)"
	}
	return result
}

// publicHosts are the host names of the release, by role.
func (c *setupCheck) publicHosts() (map[string]string, map[string]bool) {
	hosts, public := map[string]string{}, map[string]bool{}
	for _, e := range endpoints(c.values, c.a) {
		if host := hostOf(e.URL); host != "" {
			hosts[e.Name], public[e.Name] = host, e.Exposure == exposurePublic
		}
	}
	if len(hosts) == 0 && c.values.Domain != "" {
		hosts["app"] = c.values.Domain
	}
	return hosts, public
}

// checkNames resolves the host names of the release. Before the install a
// name that does not resolve is a warning: it must point at the load
// balancer that the install makes.
func (c *setupCheck) checkNames(ctx context.Context, r *report) {
	hosts, public := c.publicHosts()
	publicHost := map[string]bool{}
	for role, host := range hosts {
		publicHost[host] = publicHost[host] || public[role]
	}
	var loadBalancers hostAddresses
	if c.installed {
		loadBalancers = ingressAddresses(ctx, c.k)
	}

	checked := map[string]bool{}
	for _, role := range sortedKeys(hosts) {
		host := hosts[role]
		if checked[host] {
			continue
		}
		checked[host] = true
		addresses, err := c.net.LookupHost(ctx, host)
		check := "dns " + host
		switch {
		case err != nil && c.installed:
			r.add(checkResult{check: check, status: statusFail, detail: fmt.Sprintf("%s does not resolve: %v", host, err),
				fix: "create a DNS record for " + host + " that points at " + firstNonEmpty(loadBalancers.of(host),
					"the address of the ingress load balancer ("+c.addressCommand()+" shows it)")})
		case err != nil:
			r.add(checkResult{check: check, status: statusWarn, detail: fmt.Sprintf("%s does not resolve yet", host),
				fix: "after the install, point " + host + " at the address of the ingress load balancer; setup prints it"})
		case !publicHost[host] && anyPublic(addresses):
			r.add(checkResult{check: check, status: statusWarn, detail: fmt.Sprintf("%s resolves to the public address %s, but it should stay in your network", host, strings.Join(addresses, ", ")),
				fix: "point " + host + " at a private load balancer address"})
		case c.pointsElsewhere(ctx, addresses, loadBalancers.of(host)):
			r.add(checkResult{check: check, status: statusWarn, detail: fmt.Sprintf("%s resolves to %s, but the load balancer of this install is %s", host, strings.Join(addresses, ", "), loadBalancers.of(host)),
				fix: "point " + host + " at " + loadBalancers.of(host) + ". Nothing to do when a proxy of yours at that address sends the traffic on"})
		default:
			r.pass(check, strings.Join(addresses, ", "))
		}
	}
}

// pointsElsewhere reports whether none of the addresses of a host is an address
// of the load balancer. It is false when the cluster shows no load balancer, or
// when the name of the load balancer does not resolve.
func (c *setupCheck) pointsElsewhere(ctx context.Context, addresses []string, loadBalancer string) bool {
	if loadBalancer == "" {
		return false
	}
	want := []string{loadBalancer}
	if _, err := netip.ParseAddr(loadBalancer); err != nil {
		if want, err = c.net.LookupHost(ctx, loadBalancer); err != nil {
			return false
		}
	}
	return !slices.ContainsFunc(addresses, func(address string) bool { return slices.Contains(want, address) })
}

// addressCommand is the command that shows the address of the load balancer.
func (c *setupCheck) addressCommand() string {
	if c.values != nil && c.values.Ingress.Mode == "gateway" {
		return "kubectl get gateway --all-namespaces"
	}
	return "kubectl --namespace " + c.k.namespace + " get ingress"
}

// exposedRole reports whether the host of the role must be public: only
// the API host, which carries the webhook paths, when a source control
// service outside the network sends webhooks to it.
func exposedRole(role string, a *answers) bool {
	return role == "api" && a != nil && a.saasWebhooks()
}

// saasWebhooks reports whether a source control service on the internet
// sends webhooks to the install.
func (a *answers) saasWebhooks() bool {
	if a.webhooks == "relay" || a.ingressMode == "none" || a.airgapped() {
		return false
	}
	switch a.scm {
	case scmGitHubEnterprise:
		return isGitHubDataResidency(a.githubBaseURL)
	case scmGitHub, "":
		return isHostedGitHub(a.githubBaseURL)
	case scmBitbucketCloud, scmAzureDevOps:
		return true
	case scmGitLab:
		return slices.Contains(saasSourceControlHosts, hostOf(a.gitlabBaseURL))
	}
	return false
}

func anyPublic(addresses []string) bool {
	for _, address := range addresses {
		ip, err := netip.ParseAddr(address)
		if err == nil && !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() {
			return true
		}
	}
	return false
}

// checkCertificate checks the certificate of tls.mode secret, or that the
// cert-manager ClusterIssuer is ready.
func (c *setupCheck) checkCertificate(ctx context.Context, r *report) {
	switch c.values.TLS.Mode {
	case "secret":
		input := ""
		if c.a != nil {
			input = *c.a.secretInput("tls-cert")
		}
		if input == "" {
			r.skip("tls certificate", "the Secret "+c.values.TLS.SecretName+" exists or you create it; nullify selfhosted certs status checks it after the install")
			return
		}
		raw, err := resolveSecret(input, true)
		if err != nil {
			r.fail("tls certificate", err.Error())
			return
		}
		hosts, _ := c.publicHosts()
		r.add(certificateFileResult([]byte(raw), mapValues(hosts), c.now, c.roots))
	case "certManager":
		issuer := c.values.TLS.CertManagerIssuer
		var object struct {
			Status struct {
				Conditions []struct {
					Type    string `json:"type"`
					Status  string `json:"status"`
					Message string `json:"message"`
				} `json:"conditions"`
			} `json:"status"`
		}
		if err := c.k.getAny(ctx, &object, "clusterissuer", issuer); err != nil {
			fix := "create the ClusterIssuer " + issuer + " (cert-manager), or answer --tls-mode secret with your certificate"
			if c.a != nil && c.a.ingressClass == albIngressClass {
				fix = "answer --tls-mode upstream: an ALB ends TLS with an ACM certificate for the hosts, and cannot use a certificate that cert-manager writes to a Secret"
			}
			r.add(checkResult{check: "tls issuer", status: statusFail, detail: fmt.Sprintf("ClusterIssuer %s: %v", issuer, err), fix: fix})
			return
		}
		for _, condition := range object.Status.Conditions {
			if condition.Type == "Ready" && condition.Status == "True" {
				r.pass("tls issuer", "ClusterIssuer "+issuer+" is ready")
				return
			}
		}
		r.add(checkResult{check: "tls issuer", status: statusFail, detail: "ClusterIssuer " + issuer + " is not ready",
			fix: "kubectl describe clusterissuer " + issuer + " shows why"})
	default:
		if hosts := c.albHosts(); len(hosts) > 0 {
			for _, annotation := range sortedKeys(hosts) {
				r.add(albCertificateResult(ctx, c.k, hosts[annotation], annotation))
			}
			return
		}
		r.skip("tls certificate", "tls.mode "+c.values.TLS.Mode+": the load balancer or Gateway holds the certificate")
	}
}

// albHosts returns the host names of the release that an AWS load balancer
// serves, by the certificate annotation of their Ingress. As in the chart, the
// webhook Ingress uses the certificate of the private one unless it names its own.
func (c *setupCheck) albHosts() map[string][]string {
	hosts, public := c.publicHosts()
	private := c.values.Ingress.ClassName == albIngressClass
	webhook := firstNonEmpty(c.values.Exposure.Webhooks.ClassName, c.k.catalog().Platforms[c.values.Platform].PublicIngress) == albIngressClass
	privateCertificate := c.values.Ingress.Annotations[albCertificateAnnotation]
	webhookCertificate := firstNonEmpty(c.values.Exposure.Webhooks.Annotations[albCertificateAnnotation], privateCertificate)

	served := map[string][]string{}
	for _, role := range sortedKeys(hosts) {
		host, onALB, certificate := hosts[role], private, privateCertificate
		if public[role] {
			onALB = webhook
		}
		if role == "webhooks" {
			certificate = webhookCertificate
		}
		if onALB && !slices.Contains(served[certificate], host) {
			served[certificate] = append(served[certificate], host)
		}
	}
	return served
}

func mapValues(m map[string]string) []string {
	values := make([]string, 0, len(m))
	for _, key := range sortedKeys(m) {
		values = append(values, m[key])
	}
	return values
}

// certificateFileResult checks a PEM certificate chain: it is valid now and for
// 14 more days, the leaf covers every host, and a CA of roots signed the
// chain. Another CA is a warning: a private CA is correct when everything that
// connects to the install trusts it.
func certificateFileResult(raw []byte, hosts []string, now time.Time, roots *x509.CertPool) checkResult {
	const check = "tls certificate"
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" {
		return checkResult{check: check, status: statusFail, detail: "the file has no PEM certificate", fix: "give --tls-cert the PEM file of the certificate chain"}
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return checkResult{check: check, status: statusFail, detail: "read the certificate: " + err.Error(), fix: "give --tls-cert the PEM file of the certificate chain"}
	}
	switch {
	case now.Before(leaf.NotBefore):
		return checkResult{check: check, status: statusFail, detail: "the certificate is valid only from " + leaf.NotBefore.Format(time.RFC3339), fix: "use a certificate that is valid now"}
	case now.After(leaf.NotAfter):
		return checkResult{check: check, status: statusFail, detail: "the certificate expired on " + leaf.NotAfter.Format(time.DateOnly), fix: "renew the certificate"}
	}
	var missing []string
	for _, host := range hosts {
		if leaf.VerifyHostname(host) != nil {
			missing = append(missing, host)
		}
	}
	if len(missing) > 0 {
		return checkResult{check: check, status: statusFail, detail: "the certificate does not cover " + strings.Join(missing, ", "),
			fix: "issue a certificate that names each of these hosts: " + strings.Join(hosts, ", ") + ". A wildcard covers one label only: *.example.com covers app.example.com, not dex.app.example.com"}
	}
	intermediates := x509.NewCertPool()
	intermediates.AppendCertsFromPEM(rest)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, CurrentTime: now}); err != nil {
		return checkResult{check: check, status: statusWarn,
			detail: fmt.Sprintf("this machine does not trust the certificate (issuer %s): %v", leaf.Issuer, err),
			fix: "with a public CA, put the intermediate certificates after the certificate in the --tls-cert file. With a private CA, make the browsers, the source control server and the CLI trust it " +
				"(--ca-bundle or NULLIFY_CA_BUNDLE for the CLI)"}
	}
	if now.Add(14 * 24 * time.Hour).After(leaf.NotAfter) {
		return checkResult{check: check, status: statusWarn, detail: "the certificate expires on " + leaf.NotAfter.Format(time.DateOnly), fix: "renew the certificate soon"}
	}
	return checkResult{check: check, status: statusPass, detail: fmt.Sprintf("covers %s until %s", strings.Join(hosts, ", "), leaf.NotAfter.Format(time.DateOnly))}
}

func parentDomain(host string) string {
	_, parent, _ := strings.Cut(host, ".")
	return parent
}

// checkLoadBalancer checks that the cluster has a load balancer with a
// private address for the private endpoints of the install.
func (c *setupCheck) checkLoadBalancer(ctx context.Context, r *report) {
	const check = "private load balancer"
	if c.values.Ingress.Mode == "none" {
		r.skip(check, "ingress.mode none: your proxy serves the install")
		return
	}
	var list struct {
		Items []loadBalancerService `json:"items"`
	}
	if err := c.k.getAny(ctx, &list, "services", "--all-namespaces", "--field-selector", "spec.type=LoadBalancer"); err != nil {
		r.warn(check, "list the Services of type LoadBalancer: "+err.Error())
		return
	}
	var internal, public []string
	for _, service := range list.Items {
		if service.internal() {
			internal = append(internal, service.String())
		} else {
			public = append(public, service.String())
		}
	}
	switch {
	case len(internal) > 0:
		r.pass(check, "private: "+strings.Join(internal, ", "))
	case slices.Contains(cloudIngressClasses, c.values.Ingress.ClassName) || (c.values.Ingress.ClassName == "" && slices.Contains([]string{"eks", "gke", "oke"}, c.values.Platform)):
		r.pass(check, "the cloud ingress class makes the load balancer at the install")
	case len(public) > 0:
		r.add(checkResult{check: check, status: statusWarn, detail: "only public load balancers: " + strings.Join(public, ", "),
			fix: "give the ingress controller a Service with the internal load balancer annotation of your cloud, so the install stays in your network"})
	default:
		r.add(checkResult{check: check, status: statusWarn, detail: "no Service of type LoadBalancer",
			fix: "install an ingress controller with a private load balancer, or answer --ingress-mode gateway with your Gateway"})
	}
}

// notTestedFromValues is the detail of an external dependency that setup
// cannot test from its answers.
const notTestedFromValues = "external, from your values files: setup does not test this connection"

const notTestedFix = "make sure that the cluster nodes reach it"

// checkIngressController checks that the namespace of the ingress controller
// has Pods: the NetworkPolicy admits that namespace only, so with a wrong
// one nobody reaches the web app after the install.
func (c *setupCheck) checkIngressController(ctx context.Context, r *report) {
	if c.a == nil || c.a.ingressPeerNamespace == "" || c.a.ingressMode == "none" {
		return
	}
	const check = "ingress controller"
	namespace := c.a.ingressPeerNamespace
	fix := "name the namespace of the ingress controller or Gateway Pods with --ingress-peer-namespace (kubectl get pods --all-namespaces lists them)"
	if c.a.ingressMode == "gateway" {
		fix += ". A Gateway whose load balancer runs outside the cluster, such as a GKE Gateway, has no Pods: give its address ranges with --ingress-peer-cidrs"
	}

	out, err := c.k.kubectl(ctx, "get", "pods", "--namespace", namespace, "--field-selector", "status.phase=Running", "--output", "name")
	switch {
	case err != nil:
		r.add(checkResult{check: check, status: statusWarn, detail: "list the Pods of namespace " + namespace + ": " + err.Error(), fix: fix})
	case strings.TrimSpace(string(out)) == "":
		r.add(checkResult{check: check, status: statusFail, fix: fix,
			detail: "namespace " + namespace + " has no running Pods, and the NetworkPolicy of the release admits only the ingress controller there"})
	default:
		r.pass(check, "the NetworkPolicy admits the Pods of namespace "+namespace)
	}
}

// rdsSignInNote names the IAM permission that setup cannot test: a server that
// refuses the sign-in shows first at the migrations.
const rdsSignInNote = "the IAM sign-in is not tested before the install: the IAM role of the release needs rds-db:connect on this server. " +
	"For a server that you made yourself, set database_resource_id in the Nullify Terraform module, which else gives no permission, and the migrations then fail"

// checkPostgresDatabases fails when nothing in the install creates the
// databases: the migration Job runs only the schema migrations. Setup cannot
// sign in to look for them.
func (c *setupCheck) checkPostgresDatabases(r *report) {
	const check = "postgresql databases"
	if c.values == nil || c.installed || !c.values.UsesExternalPostgres() || c.values.PostgreSQL.External.Provision {
		return
	}
	if c.values.UsesRDSIAM() {
		if c.bootstrap || c.values.PostgreSQL.External.Bootstrap.MasterSecret != "" {
			r.skip(check, rdsSignInNote)
			return
		}
		r.add(checkResult{check: check, status: statusFail,
			detail: "with postgresql.external.provision false the install does not create the databases, the extensions and the roles, and stops at the migrations when they do not exist",
			fix:    "pass --postgres-master-password (and --postgres-master-user) so that setup creates them, or pass --postgres-databases-exist when you created them"})
		return
	}
	if c.bootstrap {
		r.skip(check, "you created the databases and roles beforehand (--postgres-databases-exist)")
		return
	}
	r.add(checkResult{check: check, status: statusFail,
		detail: "with postgresql.external.provision false the install does not create the databases, the extensions and the roles, and stops at the migrations when they do not exist",
		fix:    "create the databases, extensions and roles beforehand and pass --postgres-databases-exist, or set postgresql.external.provision: true (--postgres-provision true)"})
}

// checkPostgres connects to an external PostgreSQL server and checks its
// TLS certificate as the sslmode of the answers does.
func (c *setupCheck) checkPostgres(ctx context.Context, r *report) {
	const check = "postgresql"
	if c.a == nil && c.values != nil && c.values.UsesExternalPostgres() {
		r.notChecked(check, notTestedFromValues, notTestedFix)
		return
	}
	if c.a == nil || !c.a.usesExternalPostgres() {
		r.skip(check, "in the cluster")
		return
	}
	if c.a.postgresCAFile == "" && c.a.valuesAnswered["postgres-ca-file"] {
		r.notChecked(check, notTestedFromValues+" (the server CA is in the ConfigMap of your values files)", notTestedFix)
		return
	}
	address := net.JoinHostPort(c.a.postgresHost, firstNonEmpty(c.a.postgresPort, "5432"))
	config := &tls.Config{ServerName: c.a.postgresHost, MinVersion: tls.VersionTLS12}
	if c.a.postgresCAFile != "" {
		pool, err := certPool(c.a.postgresCAFile)
		if err != nil {
			r.add(checkResult{check: check, status: statusFail, detail: err.Error(), fix: "give --postgres-ca-file the PEM file of the server CA"})
			return
		}
		config.RootCAs = pool
	}
	note := ""
	switch {
	case c.a.postgresSSLMode == "require":
		config.InsecureSkipVerify = true
	case c.a.postgresCAFile == "" && slices.Contains([]string{"rds", "aurora", "azure"}, c.a.postgresProvider):
		config.InsecureSkipVerify, note = true, "; the chart checks the certificate with the bundled CA of "+c.a.postgresProvider
	case c.a.postgresSSLMode == "verify-ca":
		config.InsecureSkipVerify = true
		config.VerifyConnection = verifyChain(config.RootCAs)
	}
	if err := c.net.PostgresTLS(ctx, address, config); notReached(err) {
		r.add(notReachedFromHere(check, address, err))
		return
	} else if err != nil {
		r.add(checkResult{check: check, status: statusFail, detail: fmt.Sprintf("TLS connection to %s from this machine: %v", address, err),
			fix: "check the host, the port, the firewall rules from the cluster and this machine, and --postgres-ca-file"})
		return
	}
	r.pass(check, fmt.Sprintf("%s accepts TLS (sslmode %s) from this machine%s", address, firstNonEmpty(c.a.postgresSSLMode, "verify-full"), note))
}

// notReached reports an error before the server answered: the name does not
// resolve, or no connection opens.
func notReached(err error) bool {
	var dns *net.DNSError
	var op *net.OpError
	return errors.As(err, &dns) || errors.As(err, &op) && op.Op == "dial"
}

// notReachedFromHere is the row of a database or object store that this
// machine cannot reach. That is usual for one in a private network: only the
// cluster must reach it, and the cluster egress probe tests that.
func notReachedFromHere(check, target string, err error) checkResult {
	return checkResult{check: check, status: statusWarn,
		detail: fmt.Sprintf("this machine cannot reach %s: %v. Only the cluster must reach it", target, err),
		fix:    "check the host and the port; setup --apply tests the connection from a Pod in the cluster before it installs"}
}

// verifyChain checks the certificate chain of a connection against roots
// without the host name, as sslmode verify-ca does.
func verifyChain(roots *x509.CertPool) func(tls.ConnectionState) error {
	return func(state tls.ConnectionState) error {
		if len(state.PeerCertificates) == 0 {
			return errors.New("the server sent no certificate")
		}
		intermediates := x509.NewCertPool()
		for _, cert := range state.PeerCertificates[1:] {
			intermediates.AddCert(cert)
		}
		_, err := state.PeerCertificates[0].Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates})
		return err
	}
}

func certPool(path string) (*x509.CertPool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read the CA file: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(raw) {
		return nil, fmt.Errorf("%w: %s has no PEM certificate", ErrInvalidOption, path)
	}
	return pool, nil
}

// checkObjectStore calls an external object store, and on an air-gapped
// install checks that its addresses are in the CIDRs that the sandbox
// guests may reach.
func (c *setupCheck) checkObjectStore(ctx context.Context, r *report) {
	const check = "object store"
	if c.a == nil && c.values != nil && c.values.ObjectStore.Mode == "external" {
		r.notChecked(check, notTestedFromValues, notTestedFix)
		return
	}
	if c.a == nil || !c.a.external(c.a.storeMode) {
		r.skip(check, "in the cluster")
		return
	}
	if !c.a.externalStore() {
		r.notChecked(check, notTestedFromValues, notTestedFix)
		return
	}
	endpoint := c.a.objectStoreEndpoint()
	if err := c.getWithPrivateCA(ctx, endpoint); notReached(err) {
		r.add(notReachedFromHere(check, endpoint, err))
		return
	} else if err != nil {
		r.add(checkResult{check: check, status: statusFail, detail: fmt.Sprintf("%s does not answer from this machine: %v", endpoint, err),
			fix: privateCAFix(err, "check --object-store-endpoint or --object-store-region and the firewall rules")})
		return
	}
	if len(c.a.objectStoreCIDRs) > 0 {
		if result, ok := c.addressesIn(ctx, check, endpoint, c.a.objectStoreCIDRs, "--object-store-cidr"); ok {
			r.add(result)
			return
		}
	}
	r.pass(check, endpoint+" answers from this machine")
}

// addressesIn checks that the host of target resolves only to addresses in
// cidrs. ok is false when the host does not resolve.
func (c *setupCheck) addressesIn(ctx context.Context, check, target string, cidrs []string, flag string) (checkResult, bool) {
	addresses, err := c.net.LookupHost(ctx, hostOf(target))
	if err != nil {
		return checkResult{}, false
	}
	var outside []string
	for _, address := range addresses {
		ip, err := netip.ParseAddr(address)
		if err != nil || !slices.ContainsFunc(cidrs, func(cidr string) bool {
			prefix, err := netip.ParsePrefix(cidr)
			return err == nil && prefix.Contains(ip)
		}) {
			outside = append(outside, address)
		}
	}
	if len(outside) > 0 {
		return checkResult{check: check, status: statusFail, detail: fmt.Sprintf("%s resolves to %s, outside %s %s", hostOf(target), strings.Join(outside, ", "), flag, strings.Join(cidrs, ",")),
			fix: "add the CIDRs of " + hostOf(target) + " to " + flag}, true
	}
	return checkResult{check: check, status: statusPass, detail: fmt.Sprintf("%s answers, and its addresses %s are in %s", target, strings.Join(addresses, ", "), strings.Join(cidrs, ","))}, true
}

// checkSourceControl calls a source control server in the network, and
// checks that it resolves into --scm-cidrs.
func (c *setupCheck) checkSourceControl(ctx context.Context, r *report) {
	if c.a == nil {
		return
	}
	target := ""
	switch c.a.scm {
	case scmGitHubEnterprise:
		target = c.a.githubBaseURL
	case scmGitLab:
		target = c.a.gitlabBaseURL
	case scmAzureDevOpsServer:
		target = c.a.azureCollectionURL
	case scmBitbucketDataCenter:
		if hosts := splitList(c.a.scmHosts); len(hosts) > 0 {
			target = "https://" + hosts[0]
		}
	}
	if target == "" {
		return
	}
	check := "source control " + hostOf(target)
	if c.a.scmCAFile != "" {
		c.checkSourceControlTLS(ctx, r, check, target)
		return
	}
	if err := c.getWithPrivateCA(ctx, target); notReached(err) {
		r.add(notReachedFromHere(check, target, err))
		return
	} else if err != nil {
		r.add(checkResult{check: check, status: statusFail, detail: fmt.Sprintf("%s does not answer from this machine: %v", target, err),
			fix: privateCAFix(err, "check the URL and the firewall rules")})
		return
	}
	if cidrs := splitList(c.a.scmCIDRs); len(cidrs) > 0 {
		if result, ok := c.addressesIn(ctx, check, target, cidrs, "--scm-cidrs"); ok {
			r.add(result)
			return
		}
	}
	r.pass(check, target+" answers from this machine")
}

// checkSourceControlTLS connects to a source control server whose
// certificate comes from the private CA of --scm-ca-file. The install trusts
// that CA, and this machine may not: the check trusts it too.
func (c *setupCheck) checkSourceControlTLS(ctx context.Context, r *report, check, target string) {
	pool, err := x509.SystemCertPool()
	if err != nil {
		pool = x509.NewCertPool()
	}
	raw, err := os.ReadFile(c.a.scmCAFile)
	if err != nil {
		r.add(checkResult{check: check, status: statusFail, detail: "read --scm-ca-file: " + err.Error(), fix: "give --scm-ca-file the PEM file of the CA that signed the server certificate"})
		return
	}
	if !pool.AppendCertsFromPEM(raw) {
		r.add(checkResult{check: check, status: statusFail, detail: c.a.scmCAFile + " has no PEM certificate", fix: "give --scm-ca-file the PEM file of the CA that signed the server certificate"})
		return
	}
	u, err := url.Parse(target)
	if err != nil {
		r.fail(check, err.Error())
		return
	}
	address := net.JoinHostPort(u.Hostname(), firstNonEmpty(u.Port(), "443"))
	config := &tls.Config{ServerName: u.Hostname(), RootCAs: pool, MinVersion: tls.VersionTLS12}
	if err := c.net.TLS(ctx, address, config); notReached(err) {
		r.add(notReachedFromHere(check, target, err))
		return
	} else if err != nil {
		r.add(checkResult{check: check, status: statusFail, detail: fmt.Sprintf("TLS connection to %s from this machine with the CA of --scm-ca-file: %v", address, err),
			fix: "check the URL and the firewall rules, and that --scm-ca-file is the CA that signed the server certificate"})
		return
	}
	if cidrs := splitList(c.a.scmCIDRs); len(cidrs) > 0 {
		if result, ok := c.addressesIn(ctx, check, target, cidrs, "--scm-cidrs"); ok {
			r.add(result)
			return
		}
	}
	r.pass(check, target+" answers from this machine with a certificate of the CA of --scm-ca-file")
}

// checkAIGateway calls each AI gateway of the answers.
func (c *setupCheck) checkAIGateway(ctx context.Context, r *report) {
	if c.a == nil {
		return
	}
	for _, id := range c.a.aiKindIDs() {
		if address := c.a.ai[id].url; aiKinds[id].private && address != "" {
			r.add(c.aiGatewayResult(ctx, address, aiKinds[id].flag("url")))
		}
	}
}

func (c *setupCheck) aiGatewayResult(ctx context.Context, address, flag string) checkResult {
	const check = "ai gateway"
	if host := hostOf(address); isClusterHost(host) {
		return checkResult{check: check, status: statusWarn, detail: host + " is a Service of the cluster: this machine cannot test it, and the NetworkPolicies of the release block private addresses",
			fix: "pass --private-cidrs with the Pod and Service CIDRs of the gateway"}
	}
	client, err := c.privateClient()
	if err == nil {
		_, err = getJSON(ctx, client, address, nil)
	}
	if notReached(err) {
		return notReachedFromHere(check, address, err)
	}
	if err != nil {
		return checkResult{check: check, status: statusFail, detail: fmt.Sprintf("%s does not answer from this machine: %v", address, err),
			fix: privateCAFix(err, "check --"+flag+" and the firewall rules")}
	}
	if result, blocked := c.blockedPrivateAddress(ctx, check, address); blocked {
		return result
	}
	return checkResult{check: check, status: statusPass, detail: address + " answers from this machine"}
}

func (c *setupCheck) hasPrivateCA() bool {
	if c.a != nil && (c.a.privateCAFile != "" || c.a.scmCAFile != "") {
		return true
	}
	return c.values != nil && c.values.Advanced.Trust.CABundle != ""
}

func (c *setupCheck) getWithPrivateCA(ctx context.Context, target string) error {
	if !c.hasPrivateCA() && c.net != nil {
		if _, isReal := c.net.(netProber); !isReal {
			_, err := c.net.Get(ctx, target)
			return err
		}
	}
	client, err := c.privateClient()
	if err != nil {
		return err
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	_, err = getJSON(ctx, client, target, nil)
	return err
}

func splitList(value string) []string {
	var items []string
	for _, item := range strings.Split(value, ",") {
		if item = strings.TrimSpace(item); item != "" {
			items = append(items, item)
		}
	}
	return items
}

// hostOf returns the host name of a URL, or the value when it is no URL.
func hostOf(value string) string {
	if !strings.Contains(value, "://") {
		host, _, err := net.SplitHostPort(value)
		if err == nil {
			return host
		}
		return value
	}
	u, err := url.Parse(value)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

// errNoLicense is returned when setup runs without a licence.
var errNoLicense = errors.New("setup needs the licence file that Nullify sent: nullify selfhosted setup --license " + LicenseFileName)
