package rules

import (
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"strings"
)

var sampleDigest = sha512.Sum512([]byte("Nullify synthetic credential fixture"))
var sampleHex = hex.EncodeToString(sampleDigest[:])
var sampleStorageKey = base64.StdEncoding.EncodeToString(sampleDigest[:])

func sampleBody(n int) string {
	return strings.NewReplacer("+", "x", "/", "y").Replace(sampleStorageKey)[:n]
}

func sampleJWT() string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"HS256"}`)) + "." + enc([]byte(`{"sub":"synthetic","exp":1}`)) + "." + enc(sampleDigest[:32])
}

const shuffledCredentialExampleBody = "q7B2mP9xR4aK8vT1zN6cD3sW0fH5jL2uE9gY4bQ7rM1pX8kC6dV3nA0tF5hJ"
const lowercaseCredentialExampleBody = "q7m2p9x4a8v1z6c3s0f5j2u9g4b7r1k8"
const azureDevOpsPATExampleBody = "q7m2p5x3a6v4z7c2s5f3j6u4g7b2r5k3n6d4t7w2y5h3e6k2p7s4"
const slackConfigTokenBody = shuffledCredentialExampleBody + shuffledCredentialExampleBody

var nativeExamples = map[string][]string{
	"npm-registry-auth":                       {"_authToken=" + shuffledCredentialExampleBody[:24]},
	"generic-hex-secret":                      {"WEBHOOK_SIGNING_KEY=" + "706b76d7377d6ef7aa57cd1370dc9665"},
	"aws-access-key-id":                       {"AKIA" + "Q7B2MP9XR4AK8VT1"},
	"aws-session-token":                       {"FwoG" + shuffledCredentialExampleBody + shuffledCredentialExampleBody},
	"github-personal-access-token":            {"ghp_" + "wWPw5k4aXcaT4fNP0UcnZwJUVFk6LO0pINUx"},
	"github-oauth-token":                      {"gho_" + "16C7e42F292c6912E7710c838347Ae178B4a"},
	"github-fine-grained-pat":                 {"github_pat_" + shuffledCredentialExampleBody + shuffledCredentialExampleBody[:24]},
	"gitlab-personal-access-token":            {"glpat-" + "ABCDEF1234567890abcd"},
	"bitbucket-data-center-http-access-token": {"BITBUCKET_TOKEN=BBDC-" + sampleStorageKey[:44]},
	"google-api-key":                          {"AIza" + "SyDabc123DEF456ghi789JKL012mno345PQRS"},
	"google-oauth-client-secret":              {"GOCSPX-" + shuffledCredentialExampleBody[:32]},
	"google-oauth-client-id":                  {"1234567890-" + lowercaseCredentialExampleBody + ".apps.googleusercontent.com"},
	"slack-bot-token":                         {"xoxb-" + "1234567890-1234567890123-ABCDEFGHIJKLMNOPQRSTUVWX"},
	"slack-user-token":                        {"xoxp-" + "1234567890-1234567890-1234567890-abcdef0123456789abcdef0123456789"},
	"slack-webhook-url": {
		"https://hooks.slack.com/services/TTEST/BTEST/" + sampleBody(24),
		"https://hooks.slack.com/triggers/TTEST/BTEST/" + sampleBody(32),
	},
	"slack-app-token": {"xapp-1-TEST-123-" + sampleHex[:32]},
	"slack-config-access-token": {
		"xoxe.xoxp-1-" + slackConfigTokenBody,
		"xoxe.xoxb-1-" + slackConfigTokenBody,
	},
	"slack-config-refresh-token": {"xoxe-1-" + slackConfigTokenBody},
	"stripe-secret-key": {
		"sk_live_" + "4eC39HqLyjWDarjtT1zdp7dc",
		"sk_prod_" + "4eC39HqLyjWDarjtT1zdp7dc",
	},
	"openai-api-key":         {"sk-" + "abcdefghijklmnopqrstT3BlbkFJabcdefghijklmnopqrst"},
	"openai-project-api-key": {"sk-proj-" + "Abc1234xKz8mNpQrStUvWx9yBcDeFgHiJkLmNoPq5"},
	"anthropic-api-key": {
		"sk-ant-api03-" + shuffledCredentialExampleBody + shuffledCredentialExampleBody[:24],
		"sk-ant-admin01-" + shuffledCredentialExampleBody + shuffledCredentialExampleBody[:24],
	},
	"npm-access-token":             {"npm_" + shuffledCredentialExampleBody[:36]},
	"twilio-account-sid":           {"TWILIO_ACCOUNT_SID=AC" + "0123456789abcdef0123456789abcdef"},
	"twilio-api-key":               {"TWILIO_API_KEY=SK" + "0123456789abcdef0123456789abcdef"},
	"sendgrid-api-key":             {"SG." + shuffledCredentialExampleBody[:22] + "." + shuffledCredentialExampleBody},
	"digitalocean-token":           {"dop_v1_" + "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"},
	"shopify-access-token":         {"shpat_" + "0123456789abcdef0123456789abcdef"},
	"square-access-token":          {"sq0atp-" + "0123456789abcdef01234567"},
	"xai-api-key":                  {"xai-" + "W5zbfUkzlXedo7qD42AbBLlRSsyJrOW5zbfUkzlXedo7qD42Ab"},
	"groq-api-key":                 {"gsk_" + "Iw23uPOzcF3U9lY6snmaWGdyb3FY7rFwT2FFaGHtkUxnszs6TiYs"},
	"replicate-api-key":            {"r8_" + "7DTl1j7Nsy6dpc3GGwkd8qsWFl33hy4ICtNzH"},
	"sonarqube-token":              {"sqp_" + "7f3a91b2c8d4e6f0a1b5c9d3e7f2a4b6c8d0e2f4a6b8c0d2e4f6a8b0c2d4e6"},
	"pypi-api-token":               {"pypi-AgEI" + "cHlwaS5vcmcCJDM4YjJhNGU2LTk3ZDEtNGM1Yy1i"},
	"terraform-cloud-token":        {"atlasv1-" + "KxN7vTqR4mJbW2pL8gYcDfA5hZnE9sUoP3wXiV6dBjQ"},
	"firebase-cloud-messaging-key": {"AAAAtRk9wXM:APA91b" + "GkVf2eN8cjLqMRTzKv4a7xBnSf0j3dYcWpQ1A9r8KmVZxHnNpLqW7sYtDvBcJfEgHiKlMnOpQrStUvWxYz0123456789abcdef"},
	"sentry-dsn":                   {"https://abc123def4560000@o123456.ingest.sentry.io/789012"},
	"azure-storage-account-key": {
		"AccountKey=" + sampleStorageKey,
		"AZURE_STORAGE_KEY=" + sampleStorageKey,
		`AZURE_STORAGE_ACCOUNT_KEY="` + sampleStorageKey + `"`,
	},
	"jwt": {sampleJWT()},
	"private-key": {
		"-----BEGIN RSA PRIVATE KEY-----\n" + sampleStorageKey + "\n-----END RSA PRIVATE KEY-----",
	},
	"github-app-token":                 {"ghs_" + "16C7e42F292c6912E7710c838347Ae178B4a"},
	"github-refresh-token":             {"ghr_" + shuffledCredentialExampleBody + shuffledCredentialExampleBody[:16]},
	"huggingface-token":                {"hf_" + shuffledCredentialExampleBody[:36]},
	"vixverify-greenid-api-code":       {"GREEN_ID_API_CODE=AbC-dEf-GhI-jKl", "greenIdApiCode: 'AbC-dEf-GhI-jKl'"},
	"gcp-oauth-access-token":           {"ya29." + "a0AfH6SMBx3n8mK2pQrStUvWxYz0123456789abcdefghij"},
	"gcp-service-account-key":          {`{"type": "service_account", "project_id": "p", "private_key": "-----BEGIN PRIVATE KEY-----\n` + sampleStorageKey + `\n-----END PRIVATE KEY-----"}`},
	"sentry-auth-token":                {"sntrys_" + shuffledCredentialExampleBody},
	"telegram-bot-token":               {"123456789:AAE" + shuffledCredentialExampleBody[:32]},
	"hashicorp-vault-service-token":    {"hvs." + shuffledCredentialExampleBody[:32]},
	"hashicorp-vault-batch-token":      {"hvb." + "CAESIabcdefghijklmnopqrstuvwx"},
	"notion-integration-token":         {"ntn_" + sampleBody(50)},
	"supabase-access-token":            {"sbp_" + "0123456789abcdef0123456789abcdef01234567"},
	"gitlab-pipeline-trigger-token":    {"glptt-" + "0123456789abcdef0123456789abcdef01234567"},
	"gitlab-runner-registration-token": {"GR1348941" + "abcdefghij0123456789"},
	"stripe-webhook-secret":            {"whsec_" + shuffledCredentialExampleBody[:36]},
	"dockerhub-pat":                    {"dckr_pat_" + shuffledCredentialExampleBody[:28]},
	"databricks-token":                 {"dapi" + "0123456789abcdef0123456789abcdef"},
	"url-embedded-credentials": {
		"postgres://svc_user:s3cr3tPassw0rd@db.internal:5432/app",
		"redis://:Jn5kQr8mXv@cache.internal:6379/0",
	},
	"aws-secret-access-key": {
		`aws_secret_access_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"`,
		`{"aws_secret_access_key":"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}`,
		`  aws_secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"`,
	},
	"aws-static-credentials-secret": {
		"credentials.NewStaticCredentialsProvider(\n\t\"AKIA" + "VRQOCDMCTS2QHWLF\",\n\t\"wJcm9L1hPk3nRdQvU5gAzEbYfXoSi7TaN0OpH4le\",\n)",
	},
	"client-secret-proximity":   {`client_secret = "K8s~Qm3xR7wVn2pL9jHfT5zA.dYcE4gBu6kN0rS1"`},
	"facebook-app-secret":       {`{"facebook": {"enabled": true, "appSecret": "a8f3b2c1d9e7f4a6b0c5d8e1f3a7b9c2"}}`},
	"session-signing-secret":    {`SESSION_SECRET=a8f3b2c1d9e7f4a6b0c5d8e1f3a7b9c2d4e6f8a0b1c3d5e7f9a2b4c6d8e0f1`},
	"encryption-key-assignment": {`ENCRYPTION_KEY=7d4a9f2b5c8e1d3f6a0b7c4d9e2f5a8b1c6d3e0f7a4b9c2d5e8f1a3b6c9d0e2`},
	"new-relic-license-key":     {`NEW_RELIC_LICENSE_KEY=eu01xx8f3a2b1c9d4e7f6a0b5c8d1e3f5a7b9c2dNRAL`},
	"supabase-service-role-key": {"SUPABASE_SERVICE_KEY =\n  \"" +
		base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`)) + ".fixture.invalid\""},
	"softlayer-api-key":     {`--softlayer-api-key "abcd1234abcd1234abcd1234abcd1234abcd1234"`, `sl_api_key=abcd1234abcd1234abcd1234abcd1234abcd1234`},
	"ibm-cloud-iam-key":     {"ibm-cloud_api_key: abcd1234abcd1234abcd1234ABCD1234ABCD1234--__"},
	"artifactory-api-token": {`artifactory_token = "AKCp8kqX9vT2mLb3nR7wZ4yD6"`},
	"artifactory-password":  {`artifactory_password = "AP6xxxxxxxxxx"`},
	"datadog-api-key": {
		"DD_API_KEY=abcdef1234567890abcdef1234567890",
		"monitoring:\n  datadog:\n    site: datadoghq.eu\n    api_key: 0123456789abcdef0123456789abcdef",
	},
	"datadog-app-key": {
		"DD_APP_KEY=f9e8d7c6b5a4f9e8d7c6b5a4f9e8d7c6b5a4f9e8",
		"datadog:\n  app_key: f9e8d7c6b5a4f9e8d7c6b5a4f9e8d7c6b5a4f9e8",
	},
	"llm-provider-sk-key":        {`OPENAI_API_KEY = "sk-proj-` + `Abc1234xKz8mNpQrStUvWx9yBcDeFgHiJkLmNoPq5RsTu"`},
	"google-oauth-refresh-token": {"1//0" + sampleBody(50)},
	"mailchimp-api-key":          {`mailchimp_key = "` + sampleHex[:32] + `-us10"`},
	"twilio-auth-token": {
		`TWILIO_AUTH_TOKEN = "8f4a2d6e1b9c73054ae8df120b67c9a3"`,
		"sms:\n  twilio:\n    account_sid: AC8d4f2a6b0c9e1d3f5a7b9c2d4e6f8a0\n    auth_token: 9a7b5c3d1e0f8a6b4c2d0e9f7a5b3c1d",
		`{"twilio":{"auth_token":"8f4a2d6e1b9c73054ae8df120b67c9a3"}}`,
	},
	"jwt-signing-secret": {
		`const JWT_SECRET = 'Kj8$mNp2qR!x9wL5'`,
		"auth:\n  jwt:\n    algorithm: HS256\n    secret: Kj8$mNp2qR!x9wL5",
	},
	"circleci-token":               {"Circle-Token: cc4f2d7a91e83b6f0a5d9c1e47k3m8n2p6q0r5s9t"},
	"discord-bot-token":            {`discord_token = "Mzk4MjIyNDIyMjMwMTQ4NDgz.GtabcD.` + shuffledCredentialExampleBody[:32] + `"`},
	"hashicorp-vault-legacy-token": {`vault_token = "s.aBcDeFgHiJkLmNoPqRsTuVwX"`},
	"cloudflare-api-token":         {`cloudflare_api_token = "aBcDeFgHiJ0123456789KLMNOPQRSTUVWXYZabcd"`},
	"okta-api-token":               {"OKTA_API_TOKEN=00aBcDeFgHiJ0123456789KLMNOPQRSTUVWXYZabcd"},
	"notion-internal-secret":       {"NOTION_TOKEN=secret_" + sampleBody(43)},
	"azure-devops-pat":             {"AZURE_DEVOPS_PAT=" + azureDevOpsPATExampleBody},
}
