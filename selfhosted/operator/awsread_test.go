package operator

import (
	"testing"

	"github.com/stretchr/testify/require"
)

const awsNodes = `{"items":[{"metadata":{"name":"n1","labels":{"topology.kubernetes.io/region":"eu-west-1"}}}]}`

func TestCheckTerraformModuleReadsTheSandboxSecurityGroup(t *testing.T) {
	egressRule := func(protocol, port string) string {
		return `{"IsEgress":true,"IpProtocol":"` + protocol + `","FromPort":` + port + `,"ToPort":` + port + `,"ReferencedGroupInfo":{"GroupId":"sg-nodes"}}`
	}
	ingressRule := func(protocol, port string) string {
		return `{"IsEgress":false,"IpProtocol":"` + protocol + `","FromPort":` + port + `,"ToPort":` + port + `,"ReferencedGroupInfo":{"GroupId":"sg-nodes"}}`
	}
	dns := egressRule("udp", "53") + "," + egressRule("tcp", "53") + "," + egressRule("tcp", "5353")
	api := egressRule("tcp", "8084")
	dast := ingressRule("tcp", "62780")
	for _, tt := range []struct {
		name, rules  string
		dast         bool
		neededModule string
		exit         int
		wantStatus   string
		wantDetail   string
	}{
		{name: "every port is open", rules: dns + "," + api, neededModule: "eks", wantStatus: statusPass,
			wantDetail: "security group sg-1 of the sandbox Pods opens udp 53, tcp 53, tcp 5353 and tcp 8084 to sg-nodes (read from AWS). Not proved: that this is where the nodes of the cluster are"},
		{name: "DAST requires ingress 62780", rules: dns + "," + api, dast: true, neededModule: "eks", wantStatus: statusFail,
			wantDetail: "does not open ingress tcp 62780 to the cluster"},
		{name: "DAST passes when ingress 62780 is open", rules: dns + "," + api + "," + dast, dast: true, neededModule: "eks", wantStatus: statusPass,
			wantDetail: "opens udp 53, tcp 53, tcp 5353, tcp 8084 and ingress tcp 62780 to sg-nodes"},
		{name: "sandbox resolver 5353 is closed", rules: egressRule("udp", "53") + "," + egressRule("tcp", "53") + "," + api, neededModule: "eks", wantStatus: statusFail,
			wantDetail: "does not open tcp 5353 to the cluster"},
		{name: "DNS is closed", rules: api, neededModule: "eks", wantStatus: statusFail,
			wantDetail: "security group sg-1 of the sandbox Pods does not open udp 53, tcp 53, tcp 5353 to the cluster (read from AWS), so the sandboxes resolve no name, or do not reach the API or the object store"},
		{name: "only a public range is open", rules: `{"IsEgress":true,"IpProtocol":"-1","FromPort":-1,"ToPort":-1,"CidrIpv4":"8.0.0.0/7"}`, neededModule: "eks", wantStatus: statusWarn,
			wantDetail: "security group sg-1 of the sandbox Pods opens udp 53, tcp 53, tcp 5353, tcp 8084 only to 8.0.0.0/7 (read from AWS). It is not known if the nodes of the cluster have addresses there"},
		{name: "a public range opens only some ports", rules: `{"IsEgress":true,"IpProtocol":"tcp","FromPort":0,"ToPort":65535,"CidrIpv4":"8.0.0.0/7"}`, neededModule: "eks", wantStatus: statusFail,
			wantDetail: "does not open udp 53, tcp 53, tcp 5353, tcp 8084 to the cluster"},
		{name: "the shared range of Pods and nodes", rules: `{"IsEgress":true,"IpProtocol":"-1","FromPort":-1,"ToPort":-1,"CidrIpv4":"100.64.0.0/16"}`, neededModule: "eks", wantStatus: statusPass, wantDetail: "to 100.64.0.0/16"},
		{name: "a private IPv6 range", rules: `{"IsEgress":true,"IpProtocol":"-1","FromPort":-1,"ToPort":-1,"CidrIpv6":"fd00::/8"}`, neededModule: "eks", wantStatus: statusPass, wantDetail: "to fd00::/8"},
		{name: "a prefix list", rules: `{"IsEgress":true,"IpProtocol":"-1","FromPort":-1,"ToPort":-1,"PrefixListId":"pl-1"}`, neededModule: "eks", wantStatus: statusWarn, wantDetail: "only to pl-1"},
		{name: "each IPv6 address", rules: `{"IsEgress":true,"IpProtocol":"-1","FromPort":-1,"ToPort":-1,"CidrIpv6":"::/0"}`, neededModule: "eks", wantStatus: statusWarn, wantDetail: "only to ::/0"},
		{name: "no such group", neededModule: "eks", wantStatus: statusFail, wantDetail: "AWS returns no rule for security group sg-1 in region eu-west-1"},
		{name: "no access to AWS when module required fails", neededModule: "eks", exit: 254, wantStatus: statusFail, wantDetail: "not known: the values do not say which Terraform module made security group sg-1"},
		{name: "no access to AWS when module not required warns", exit: 254, wantStatus: statusWarn, wantDetail: "not known: the values do not say which Terraform module made security group sg-1"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{
				{match: "kubectl*get nodes*", out: awsNodes},
				{match: "aws ec2 describe-security-group-rules --region eu-west-1 --filters Name=group-id,Values=sg-1*", out: `{"SecurityGroupRules":[` + tt.rules + `]}`, exit: tt.exit, stderr: ""},
			})
			values := &chartValues{}
			values.Features.DAST = tt.dast
			values.Advanced.Jobs.Sandbox.SecurityGroupIDs = []string{"sg-1"}
			values.facts.TerraformModuleNeeded.Module = tt.neededModule
			if tt.neededModule != "" {
				values.facts.TerraformModuleNeeded.Reason = "the security group of the sandbox Pods does not open port 53"
			}
			r := &report{table: true}

			checkTerraformModule(t.Context(), testKube(), values, r)

			require.Len(t, r.results, 1)
			require.Equal(t, tt.wantStatus, r.results[0].status)
			require.Contains(t, r.results[0].detail, tt.wantDetail)
		})
	}
}

func TestALBCertificateResult(t *testing.T) {
	hosts := []string{"nullify.acme.example", "dex.nullify.acme.example", "blob.nullify.acme.example"}
	for _, tt := range []struct {
		name, annotation, list, certificate string
		exit                                int
		wantStatus, wantDetail              string
	}{
		{name: "a wildcard and the domain", list: `{"CertificateSummaryList":[{"DomainName":"nullify.acme.example","SubjectAlternativeNameSummaries":["*.nullify.acme.example"]}]}`,
			wantStatus: statusPass, wantDetail: "issued ACM certificates of region eu-west-1 cover nullify.acme.example, dex.nullify.acme.example, blob.nullify.acme.example"},
		{name: "a wildcard covers one label", list: `{"CertificateSummaryList":[{"DomainName":"*.acme.example"}]}`, wantStatus: statusFail,
			wantDetail: "no issued ACM certificate of region eu-west-1 covers dex.nullify.acme.example, blob.nullify.acme.example"},
		{name: "the certificate of the annotation", annotation: "arn:aws:acm:eu-west-1:000000000000:certificate/a", certificate: `{"Certificate":{"Status":"ISSUED","DomainName":"nullify.acme.example"}}`,
			wantStatus: statusFail, wantDetail: "no issued ACM certificate of the annotation " + albCertificateAnnotation + " covers dex.nullify.acme.example"},
		{name: "a certificate that is not issued", annotation: "arn:aws:acm:eu-west-1:000000000000:certificate/a", certificate: `{"Certificate":{"Status":"PENDING_VALIDATION","DomainName":"*.nullify.acme.example"}}`,
			wantStatus: statusFail, wantDetail: "covers nullify.acme.example, dex.nullify.acme.example"},
		{name: "no access to AWS", exit: 254, wantStatus: statusWarn, wantDetail: "not checked: "},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{
				{match: "kubectl*get nodes*", out: awsNodes},
				{match: "aws acm list-certificates --region eu-west-1*", out: tt.list, exit: tt.exit},
				{match: "aws acm describe-certificate --region eu-west-1*", out: tt.certificate},
			})

			got := albCertificateResult(t.Context(), testKube(), hosts, tt.annotation)

			require.Equal(t, tt.wantStatus, got.status)
			require.Contains(t, got.detail, tt.wantDetail)
		})
	}
}

func TestCheckTerraformModuleNeedsThePortOfTheInReleaseObjectStore(t *testing.T) {
	const ports = `{"IsEgress":true,"IpProtocol":"udp","FromPort":53,"ToPort":53,"CidrIpv4":"10.0.0.0/8"},{"IsEgress":true,"IpProtocol":"tcp","FromPort":53,"ToPort":8084,"CidrIpv4":"10.0.0.0/8"}`
	for _, tt := range []struct {
		name, mode, rules      string
		wantStatus, wantDetail string
	}{
		{name: "an external store", mode: "external", rules: ports, wantStatus: statusPass, wantDetail: "opens udp 53, tcp 53, tcp 5353 and tcp 8084 to 10.0.0.0/8"},
		{name: "no rule for the store", mode: "internal", rules: ports, wantStatus: statusFail, wantDetail: "does not open tcp 9000 to the cluster"},
		{name: "a rule for the store", mode: "internal", rules: ports + `,{"IsEgress":true,"IpProtocol":"tcp","FromPort":9000,"ToPort":9000,"CidrIpv4":"10.0.0.0/8"}`,
			wantStatus: statusPass, wantDetail: "opens udp 53, tcp 53, tcp 5353, tcp 8084 and tcp 9000 to 10.0.0.0/8"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{
				{match: "kubectl*get nodes*", out: awsNodes},
				{match: "aws ec2 describe-security-group-rules*", out: `{"SecurityGroupRules":[` + tt.rules + `]}`},
			})
			values := &chartValues{}
			values.ObjectStore.Mode = tt.mode
			values.Advanced.Jobs.Sandbox.SecurityGroupIDs = []string{"sg-1"}
			r := &report{table: true}

			checkTerraformModule(t.Context(), testKube(), values, r)

			require.Len(t, r.results, 1)
			require.Equal(t, tt.wantStatus, r.results[0].status)
			require.Contains(t, r.results[0].detail, tt.wantDetail)
		})
	}
}

func TestSetupReadsTheCertificateOfEachIngress(t *testing.T) {
	const app, hooks = "arn:aws:acm:eu-west-1:000000000000:certificate/app", "arn:aws:acm:eu-west-1:000000000000:certificate/hooks"
	for _, tt := range []struct {
		name        string
		annotations map[string]string
		publicApp   bool
		want        []string
	}{
		{name: "one certificate for both", want: []string{statusFail}},
		{name: "a certificate for the webhook host", annotations: map[string]string{albCertificateAnnotation: hooks}, want: []string{statusPass, statusPass}},
		{name: "a public app keeps its certificate", annotations: map[string]string{albCertificateAnnotation: hooks}, publicApp: true, want: []string{statusPass, statusPass}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fakeTools(t, []response{
				{match: "kubectl*get nodes*", out: awsNodes},
				{match: "aws acm describe-certificate*" + app + "*", out: `{"Certificate":{"Status":"ISSUED","DomainName":"nullify.acme.example"}}`},
				{match: "aws acm describe-certificate*" + hooks + "*", out: `{"Certificate":{"Status":"ISSUED","DomainName":"hooks.acme.example"}}`},
			})
			values := &chartValues{Platform: "eks"}
			values.TLS.Mode, values.Ingress.ClassName = "upstream", albIngressClass
			values.Ingress.Annotations = map[string]string{albCertificateAnnotation: app}
			values.Exposure.AllowPublicApp = tt.publicApp
			values.Exposure.Webhooks.Host, values.Exposure.Webhooks.Annotations = "hooks.acme.example", tt.annotations
			values.facts.PublicURL = map[string]string{"api": "https://nullify.acme.example/api"}
			r := &report{table: true}

			(&setupCheck{k: testKube(), a: &answers{}, values: values}).checkCertificate(t.Context(), r)

			var got []string
			for _, result := range r.results {
				got = append(got, result.status)
			}
			require.Equal(t, tt.want, got)
		})
	}
}
