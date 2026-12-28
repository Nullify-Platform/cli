package operator

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestOutboundAddressesNameTheHostThePortAndTheOpener(t *testing.T) {
	values := &chartValues{}
	values.GitHub.Enabled, values.GitHub.BaseURL = true, githubCom
	values.Advanced.Images.Registry = "111122223333.dkr.ecr.eu-west-1.amazonaws.com/nullify"
	values.Advanced.Images.PullCredentials.Enabled = true
	values.Identity.Mode, values.Identity.IssuerURL = "oidc", "https://login.example.com/realms/acme"
	values.Observability.Mode, values.Observability.OTLP.Endpoint = "otlp", "https://otlp.example.com:4318"
	values.AI.Enabled = true
	values.AI.Providers = []aiProvider{{Type: "anthropic"}, {Type: "bedrock", Region: "eu-west-1"}}
	c := &setupCheck{k: &kube{}, s: &settings{}, a: &answers{}, values: values, lic: &installLicenseFile{parsedLicense: parsedLicense{claims: LicenseClaims{Region: "eu"}}}}

	require.ElementsMatch(t, []SetupOutbound{
		{Host: "distribution.eu.nullify.ai", Port: "443", From: fromBoth, Use: useDistribution},
		{Host: "billing.eu.nullify.ai", Port: "443", From: fromCluster, Use: "licence sync, usage reports and billing"},
		{Host: "api.github.com", Port: "443", From: fromCluster, Use: useSourceControl},
		{Host: "downloads.nullify.ai", Port: "443", From: fromBoth, Use: outboundDownloads},
		{Host: "downloads.example.com", Port: "443", From: fromBoth, Use: outboundDownloads},
		{Host: "login.example.com", Port: "443", From: fromCluster, Use: "sign-in at the identity provider"},
		{Host: "otlp.example.com", Port: "4318", From: fromCluster, Use: "traces, metrics and logs"},
		{Host: "github.com", Port: "443", From: fromCluster, Use: "repository clones"},
		{Host: "codeload.github.com", Port: "443", From: fromCluster, Use: "repository archives"},
		{Host: "111122223333.dkr.ecr.eu-west-1.amazonaws.com", Port: "443", From: fromBoth, Use: "the images of the release"},
		{Host: "prod-eu-west-1-starport-layer-bucket.s3.eu-west-1.amazonaws.com", Port: "443", From: fromBoth, Use: "the image layers, which Amazon ECR serves from Amazon S3"},
		{Host: "api.anthropic.com", Port: "443", From: fromCluster, Use: "AI provider anthropic"},
		{Host: "bedrock-runtime.eu-west-1.amazonaws.com", Port: "443", From: fromCluster, Use: "AI provider bedrock"},
	}, c.outboundAddresses("downloads.example.com"))
}

func TestECRRegistryGivesTheRegionAndThePartition(t *testing.T) {
	require.Equal(t, []string{"cn-north-1", "amazonaws.com.cn"}, ecrRegistry.FindStringSubmatch("111122223333.dkr.ecr.cn-north-1.amazonaws.com.cn")[1:])
	require.Equal(t, []string{"eu-west-1", "amazonaws.com"}, ecrRegistry.FindStringSubmatch("111122223333.dkr.ecr-fips.eu-west-1.amazonaws.com")[1:])
	require.Nil(t, ecrRegistry.FindStringSubmatch("registry.example.com"))
}

func TestSetupNamesTheBucketsAndTheRoleOfAmazonS3(t *testing.T) {
	values := &chartValues{}
	values.facts.Blob.Buckets = map[string]string{"BUCKET_NAME": "acme-admin", "DAST_BUCKET_NAME": "acme-dast", "DAST_S3_BUCKET": "acme-dast"}
	a := &answers{platform: "eks", storeMode: "external", storeProvider: "s3", storeAuth: "workloadIdentity", storeRegion: "eu-west-1"}

	steps := strings.Join(objectStoreSteps(a, values), "\n")
	require.Contains(t, steps, "in eu-west-1")
	require.Contains(t, steps, ": acme-admin, acme-dast")
	require.Contains(t, steps, "--aws-role-arn")

	values.Advanced.WorkloadIdentity.AWS.RoleArn = "arn:aws:iam::111122223333:role/nullify"
	require.Contains(t, strings.Join(objectStoreSteps(a, values), "\n"), "Let the role arn:aws:iam::111122223333:role/nullify")

	a.storeAuth = "accessKey"
	require.Empty(t, objectStoreSteps(a, values))
}

func TestTheAWSRoleIsAskedOnlyWhenTheReleaseCallsAWS(t *testing.T) {
	const role = "arn:aws:iam::111122223333:role/nullify"
	tests := []struct {
		name string
		a    answers
		want bool
	}{
		{name: "S3 on EKS", a: answers{platform: "eks", storeMode: "external", storeProvider: "s3", storeAuth: "workloadIdentity"}, want: true},
		{name: "RDS with IAM sign-in on EKS", a: answers{platform: "eks", postgresMode: "external", postgresProvider: "rds", postgresAuth: "rdsIam"}, want: true},
		{name: "Bedrock on EKS", a: answers{platform: "eks", aiProviders: "bedrock"}, want: true},
		{name: "S3 with a key on EKS", a: answers{platform: "eks", storeMode: "external", storeProvider: "s3", storeAuth: "accessKey"}},
		{name: "another platform", a: answers{platform: "onprem", aiProviders: "bedrock"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.a.awsRoleARN, tt.a.postgresPort = role, "5432"
			var flags []string
			for _, q := range tt.a.questions() {
				flags = append(flags, q.flag)
			}

			identity := asMap(asMap(tt.a.values()["advanced"])["workloadIdentity"])

			if !tt.want {
				require.NotContains(t, flags, "aws-role-arn")
				require.Empty(t, identity)
				return
			}
			require.Contains(t, flags, "aws-role-arn")
			require.Equal(t, role, asMap(identity["aws"])["roleArn"])
		})
	}
}

func TestTheAWSRoleMustBeAnARNOfARole(t *testing.T) {
	for role, valid := range map[string]bool{
		"arn:aws:iam::111122223333:role/nullify":             true,
		"arn:aws-us-gov:iam::111122223333:role/team/nullify": true,
		"nullify": false,
		"arn:aws:iam::111122223333:policy/nullify": false,
		"arn:aws:iam::111122223333:role/nullify ":  false,
	} {
		a := &answers{platform: "eks", scm: scmGitHub, githubBaseURL: githubCom, storeMode: "external", storeProvider: "s3", storeAuth: "workloadIdentity", awsRoleARN: role}

		err := a.validate()

		if valid {
			require.NotContains(t, fmt.Sprint(err), "--aws-role-arn", role)
		} else {
			require.ErrorContains(t, err, "--aws-role-arn", role)
		}
	}
}
