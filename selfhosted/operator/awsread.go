package operator

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// awsJSON runs a read-only AWS CLI command with the AWS sign-in of the
// operator and decodes its answer into out.
func awsJSON(ctx context.Context, out any, args ...string) error {
	data, err := capture(ctx, nil, "aws "+strings.Join(args[:2], " "), "aws", append(args, "--output", "json", "--no-cli-pager")...)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("decode aws %s: %w", strings.Join(args[:2], " "), err)
	}
	return nil
}

// awsRegion returns the AWS region of the nodes, or "".
func awsRegion(ctx context.Context, k *kube) string {
	var nodes nodeList
	if err := k.getAny(ctx, &nodes, "nodes"); err != nil {
		return ""
	}
	for _, n := range nodes.Items {
		if region := n.Metadata.Labels["topology.kubernetes.io/region"]; region != "" {
			return region
		}
	}
	return ""
}

// securityGroupRule is one rule of an AWS security group.
type securityGroupRule struct {
	IsEgress       bool   `json:"IsEgress"`
	Protocol       string `json:"IpProtocol"`
	FromPort       int    `json:"FromPort"`
	ToPort         int    `json:"ToPort"`
	CIDR           string `json:"CidrIpv4"`
	CIDR6          string `json:"CidrIpv6"`
	PrefixList     string `json:"PrefixListId"`
	ReferencedInfo struct {
		GroupID string `json:"GroupId"`
	} `json:"ReferencedGroupInfo"`
}

// sharedAddresses is the range of RFC 6598, which clusters use for Pods and
// nodes.
var sharedAddresses = netip.MustParsePrefix("100.64.0.0/10")

// peer is the side that the rule opens: another security group, or a range with
// private addresses. It is "" for the others, which can be the internet, a cloud
// service or the network of the cluster.
func (r securityGroupRule) peer() string {
	if r.ReferencedInfo.GroupID != "" {
		return r.ReferencedInfo.GroupID
	}
	cidr := firstNonEmpty(r.CIDR, r.CIDR6)
	prefix, err := netip.ParsePrefix(cidr)
	if err != nil || cidr == "::/0" || (prefix.Bits() > 0 && !prefix.Addr().IsPrivate() && !sharedAddresses.Contains(prefix.Addr())) {
		return ""
	}
	return cidr
}

// sandboxPort is a port of the cluster that the sandbox Pods need. number is
// the IP protocol number that AWS can return in place of the name.
type sandboxPort struct {
	egress           bool
	protocol, number string
	port             int
}

func (p sandboxPort) String() string {
	if !p.egress {
		return fmt.Sprintf("ingress %s %d", p.protocol, p.port)
	}
	return fmt.Sprintf("%s %d", p.protocol, p.port)
}

// neededSandboxPorts are DNS (53), sandbox resolver (5353), the job port of
// the API (8084), the object store (9000) when the release runs it, and
// ingress port 62780 when DAST is enabled.
func neededSandboxPorts(values *chartValues) []sandboxPort {
	ports := []sandboxPort{
		{egress: true, protocol: "udp", number: "17", port: 53},
		{egress: true, protocol: "tcp", number: "6", port: 53},
		{egress: true, protocol: "tcp", number: "6", port: 5353},
		{egress: true, protocol: "tcp", number: "6", port: 8084},
	}
	if values.objectStoreInternal() {
		ports = append(ports, sandboxPort{egress: true, protocol: "tcp", number: "6", port: 9000})
	}
	if values.Features.DAST {
		ports = append(ports, sandboxPort{egress: false, protocol: "tcp", number: "6", port: 62780})
	}
	return ports
}

// joinPorts writes the ports as a list in a sentence.
func joinPorts(ports []sandboxPort) string {
	names := make([]string, 0, len(ports))
	for _, port := range ports {
		names = append(names, port.String())
	}
	last := len(names) - 1
	return strings.Join(names[:last], ", ") + " and " + names[last]
}

// closedSandboxPorts returns the ports that no matching rule opens to the
// cluster, and the peers of the rules that open the others. public has the ranges
// and prefix lists that rules open for each closed port, "" for none.
func closedSandboxPorts(rules []securityGroupRule, needed []sandboxPort) (closed, peers, public []string) {
	for _, want := range needed {
		open := false
		var reached []string
		for _, rule := range rules {
			protocol := rule.Protocol == "-1" || ((rule.Protocol == want.protocol || rule.Protocol == want.number) && rule.FromPort <= want.port && want.port <= rule.ToPort)
			if rule.IsEgress != want.egress || !protocol {
				continue
			}
			peer := rule.peer()
			if peer == "" {
				reached = append(reached, firstNonEmpty(rule.CIDR, rule.CIDR6, rule.PrefixList))
				continue
			}
			open = true
			if !slices.Contains(peers, peer) {
				peers = append(peers, peer)
			}
		}
		if !open {
			closed = append(closed, want.String())
			public = append(public, strings.Join(reached, ", "))
		}
	}
	return closed, peers, public
}

// sandboxGroupResult reads the rules of the security groups of the sandbox
// Pods, for values that do not say which Terraform module made them. It
// states only what AWS answers. required turns an unreadable security group
// into a failure when the release requires an updated Terraform module.
func sandboxGroupResult(ctx context.Context, k *kube, groups []string, needed []sandboxPort, required bool, check string) checkResult {
	names := strings.Join(groups, ", ")
	ports := joinPorts(needed)
	setValue := "Set advanced.install.terraformModule to the value in the values_overlay output of the module (terraform output -raw values_overlay). " +
		"When you made the security group yourself, open " + ports + " to the security group of the nodes and set it to none"

	var answer struct {
		Rules []securityGroupRule `json:"SecurityGroupRules"`
	}
	region := awsRegion(ctx, k)
	args := []string{"ec2", "describe-security-group-rules", "--region", region, "--filters", "Name=group-id,Values=" + strings.Join(groups, ",")}
	if err := awsJSON(ctx, &answer, args...); err != nil {
		status := statusWarn
		if required {
			status = statusFail
		}
		return checkResult{check: check, status: status,
			detail: "not known: the values do not say which Terraform module made security group " + names + " of the sandbox Pods, and its rules could not be read: " + err.Error(),
			fix:    "Sign in to AWS with ec2:DescribeSecurityGroupRules and run this command again, so that it reads the rules. Or: " + setValue}
	}
	if len(answer.Rules) == 0 {
		return checkResult{check: check, status: statusFail, detail: fmt.Sprintf("AWS returns no rule for security group %s in region %s", names, firstNonEmpty(region, "?")),
			fix: "check the id and the AWS account of your sign-in. " + setValue}
	}

	closed, peers, public := closedSandboxPorts(answer.Rules, needed)
	if len(closed) > 0 && !slices.Contains(public, "") {
		slices.Sort(public)
		return checkResult{check: check, status: statusWarn,
			detail: fmt.Sprintf("security group %s of the sandbox Pods opens %s only to %s (read from AWS). It is not known if the nodes of the cluster have addresses there", names, strings.Join(closed, ", "), strings.Join(slices.Compact(public), ", ")),
			fix:    "nothing, when the nodes are there. Else add these rules, with the security group of the nodes as the peer"}
	}
	if len(closed) > 0 {
		return checkResult{check: check, status: statusFail,
			detail: fmt.Sprintf("security group %s of the sandbox Pods does not open %s to the cluster (read from AWS), so the sandboxes resolve no name, or do not reach the API or the object store", names, strings.Join(closed, ", ")),
			fix:    "add these rules, with the security group of the nodes as the peer, or apply the Terraform module of this release"}
	}
	return checkResult{check: check, status: statusPass,
		detail: fmt.Sprintf("security group %s of the sandbox Pods opens %s to %s (read from AWS). Not proved: that this is where the nodes of the cluster are", names, ports, strings.Join(peers, ", "))}
}

// acmCertificate is a certificate of AWS Certificate Manager.
type acmCertificate struct {
	ARN    string   `json:"CertificateArn"`
	Domain string   `json:"DomainName"`
	Names  []string `json:"SubjectAlternativeNameSummaries"`
	More   bool     `json:"HasAdditionalSubjectAlternativeNames"`
}

const albCertificateAnnotation = "alb.ingress.kubernetes.io/certificate-arn"

// acmKeyTypes are all the key types of ACM: list-certificates leaves out most
// of them unless the command names them.
const acmKeyTypes = "keyTypes=RSA_1024,RSA_2048,RSA_3072,RSA_4096,EC_prime256v1,EC_secp384r1,EC_secp521r1"

// certificatesOfALB returns the names of the certificates that an ALB of the
// release can take: those of the annotation, else each issued certificate of
// the region.
func certificatesOfALB(ctx context.Context, region, annotation string) ([]string, error) {
	var arns, names []string
	for _, arn := range strings.Split(annotation, ",") {
		if arn = strings.TrimSpace(arn); arn != "" {
			arns = append(arns, arn)
		}
	}
	if len(arns) == 0 {
		var list struct {
			Certificates []acmCertificate `json:"CertificateSummaryList"`
		}
		if err := awsJSON(ctx, &list, "acm", "list-certificates", "--region", region, "--certificate-statuses", "ISSUED", "--includes", acmKeyTypes); err != nil {
			return nil, err
		}
		for _, certificate := range list.Certificates {
			names = append(append(names, certificate.Domain), certificate.Names...)
			if certificate.More {
				arns = append(arns, certificate.ARN)
			}
		}
	}
	for _, arn := range arns {
		var answer struct {
			Certificate struct {
				Status string   `json:"Status"`
				Domain string   `json:"DomainName"`
				Names  []string `json:"SubjectAlternativeNames"`
			} `json:"Certificate"`
		}
		if err := awsJSON(ctx, &answer, "acm", "describe-certificate", "--region", region, "--certificate-arn", arn); err != nil {
			return nil, err
		}
		if answer.Certificate.Status == "ISSUED" {
			names = append(append(names, answer.Certificate.Domain), answer.Certificate.Names...)
		}
	}
	return names, nil
}

// certificateCovers reports whether a certificate name covers the host. A
// wildcard covers one label.
func certificateCovers(name, host string) bool {
	return strings.EqualFold(name, host) || strings.EqualFold(name, "*."+parentDomain(host))
}

// albCertificateResult checks that a certificate of ACM covers each host. The
// AWS Load Balancer Controller makes no load balancer when one host has none.
func albCertificateResult(ctx context.Context, k *kube, hosts []string, annotation string) checkResult {
	const check = "tls certificate"
	region := awsRegion(ctx, k)
	names, err := certificatesOfALB(ctx, region, annotation)
	if err != nil {
		return checkResult{check: check, status: statusWarn, detail: "not checked: the certificates of AWS Certificate Manager could not be read: " + err.Error(),
			fix: "sign in to AWS with acm:ListCertificates and acm:DescribeCertificate and run this command again, or check that an issued certificate covers " + strings.Join(hosts, ", ")}
	}

	var missing []string
	for _, host := range hosts {
		if !slices.ContainsFunc(names, func(name string) bool { return certificateCovers(name, host) }) {
			missing = append(missing, host)
		}
	}
	if len(missing) == 0 {
		return checkResult{check: check, status: statusPass, detail: "issued ACM certificates of region " + region + " cover " + strings.Join(hosts, ", ")}
	}
	place := "region " + region
	if annotation != "" {
		place = "the annotation " + albCertificateAnnotation
	}
	request := "aws acm request-certificate --region " + region + " --validation-method DNS --domain-name " + missing[0]
	if len(missing) > 1 {
		request += " --subject-alternative-names " + strings.Join(missing[1:], " ")
	}
	return checkResult{check: check, status: statusFail,
		detail: fmt.Sprintf("no issued ACM certificate of %s covers %s: the AWS Load Balancer Controller then makes no load balancer, and nobody can sign in", place, strings.Join(missing, ", ")),
		fix:    request + ", then add the DNS records that ACM shows (a person with access to the DNS zone does this) and run this command again when the certificate is issued"}
}
