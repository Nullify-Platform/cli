package redact

import (
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCredentialsAreMaskedAndUsefulNarrationRemains(t *testing.T) {
	for _, tt := range []struct{ name, input, canary string }{
		{"nested input", `{"endpoint":"/login","credentials":{"password":"private-canary"}}`, "private-canary"},
		{"inline JSON credential", `msg="login" body={"user":"a","password":"private-canary"}`, "private-canary"},
		{"inline JSON escaped credential", `body={"pass\u0077ord":"before\"private-canary","endpoint":"/login"}`, "private-canary"},
		{"serialized JSON in log text", `msg="{\"password\":\"private-canary\"}"`, "private-canary"},
		{"serialized escaped key and value", `body={\"pass\\u0077ord\":\"before\\\"private-canary\",\"endpoint\":\"/login\"}`, "private-canary"},
		{"authorization", "GET /login Authorization: Bearer private-canary", "private-canary"},
		{"bearer token after a tab", "the proxy sent Bearer\tprivate-canary", "private-canary"},
		{"basic credential on the next line", "the proxy sent Basic\n  private-canary", "private-canary"},
		{"authorization of another scheme", "GET /login Authorization: ApiKey private-canary", "private-canary"},
		{"token authorization", "authorization: Token private-canary", "private-canary"},
		{"proxy authorization", "Proxy-Authorization: Negotiate private-canary", "private-canary"},
		{"otlp headers of an ApiKey scheme", "Authorization=ApiKey private-canary,X-Scope-OrgID=42", "private-canary"},
		{"quoted authorization", `Authorization='SSWS private-canary'`, "private-canary"},
		{"cookie", "Set-Cookie: session=private-canary", "private-canary"},
		{"multiple cookies", "GET /login Cookie: csrf=safe-value; session=private-canary", "private-canary"},
		{"quoted cookie", `Cookie: session="private-canary"; csrf=safe-value`, "private-canary"},
		{"credential flag", `curl --password private-canary https://example.test/login`, "private-canary"},
		{"basic auth flag", `curl -u 'alice:private-canary' https://example.test/login`, "private-canary"},
		{"labelled narration", "Trying password is private-canary for /login", "private-canary"},
		{"url userinfo", "Fetching https://alice:private-canary@example.test/login", "private-canary"},
		{"url parameter", "Fetching https://example.test/login?api_key=private-canary", "private-canary"},
		{"token format", "Received ghp_privatecanaryabcdefghijklmn from /login", "ghp_privatecanaryabcdefghijklmn"},
		{"nested serialized data", `{"argsSummary":"{\"password\":\"private-canary\"}"}`, "private-canary"},
		{"indented serialized data", `{"argsSummary":"  {\"password\":\"private-canary\"}"}`, "private-canary"},
		{"source key", `const signingKey = "private-canary"`, "private-canary"},
		{"environment credential", "AWS_SECRET_ACCESS_KEY=private-canary", "private-canary"},
		{"private key", "key:\n-----BEGIN PRIVATE KEY-----\nprivate-canary\n-----END PRIVATE KEY-----", "private-canary"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := Text(tt.input)
			require.NotContains(t, got, tt.canary)
			require.NotEqual(t, tt.input, got)
		})
	}
	require.Equal(t, `{"repositoryId":9223372036854775807}`, Text(`{"repositoryId":9223372036854775807}`))
	narration := "The login endpoint returned 401; checking whether the account is locked."
	require.Equal(t, narration, Text(narration))
	require.Equal(t, `msg="{\"password\":\"[REDACTED]\",\"endpoint\":\"/login\"}"`, Text(`msg="{\"password\":\"private-canary\",\"endpoint\":\"/login\"}"`))
	require.JSONEq(t, `{"inputTokens":200,"endpoint":"/login"}`, Text(`{"inputTokens":200,"endpoint":"/login"}`))
}

func TestSensitiveKey(t *testing.T) {
	tests := []struct {
		key  string
		want bool
	}{
		{key: "passphrase", want: true},
		{key: "client_secret", want: true},
		{key: "X-Access-Key", want: true},
		{key: "db.connectionString", want: true},
		{key: "Set-Cookie", want: true},
		{key: "role", want: false},
		{key: "q", want: false},
		{key: "user_name", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.key, func(t *testing.T) {
			require.Equal(t, tt.want, SensitiveKey(tt.key))
		})
	}
}

func TestVendorTokenShapesAreMasked(t *testing.T) {
	alnum := func(n int) string { return strings.Repeat("a1B2", n/4+1)[:n] }
	for _, tt := range []struct{ name, input, canary string }{
		{"stripe live secret key", "STRIPE=" + "sk_" + "live_" + alnum(24), "sk_" + "live_" + alnum(24)},
		{"stripe restricted key", "using " + "rk_" + "live_" + alnum(24), "rk_" + "live_" + alnum(24)},
		{"stripe test secret key", "using " + "sk_" + "test_" + alnum(24), "sk_" + "test_" + alnum(24)},
		{"gitlab personal access token", "clone with " + "glpat-" + alnum(20), "glpat-" + alnum(20)},
		{"nullify session access token", "token " + "nxa_" + alnum(24), "nxa_" + alnum(24)},
		{"gitlab runner token", "runner " + "glrt-" + alnum(20), "glrt-" + alnum(20)},
		{"gitlab deploy token", "deploy " + "gldt-" + alnum(20), "gldt-" + alnum(20)},
		{"vault service token", "vault " + "hvs." + alnum(24), "hvs." + alnum(24)},
		{"vault batch token", "vault " + "hvb." + alnum(24), "hvb." + alnum(24)},
		{"linear api key", "linear " + "lin_api_" + alnum(24), "lin_api_" + alnum(24)},
		{"fireworks api key", "call fireworks failed: key " + "fw_" + alnum(22) + " rejected", "fw_" + alnum(22)},
		{"npm token", "//registry.npmjs.org/:_authToken " + "npm_" + alnum(36), "npm_" + alnum(36)},
		{"google api key", "maps key " + "AIza" + alnum(35), "AIza" + alnum(35)},
		{"slack webhook url", "posting to https://hooks.slack.com/services/T0000/B0000/" + alnum(24), alnum(24)},
		{"labelled aws secret access key", "aws_secret_access_key = " + alnum(40), alnum(40)},
		{"labelled aws secret access key in yaml", `AWS_SECRET_ACCESS_KEY: "` + alnum(40) + `"`, alnum(40)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := Text(tt.input)
			require.NotContains(t, got, tt.canary)
			require.Contains(t, got, replacement)
		})
	}

	unlabelled := "commit " + strings.Repeat("ab12", 10) + " built"
	require.Equal(t, unlabelled, Text(unlabelled), "an unlabelled 40-character value is not a credential")
	slackDocs := "see https://api.slack.com/messaging/webhooks for setup"
	require.Equal(t, slackDocs, Text(slackDocs))
}

func TestReviewRoundShapesAreMasked(t *testing.T) {
	alnum := func(n int) string { return strings.Repeat("a1B2", n/4+1)[:n] }
	canary := "private-canary"
	for _, tt := range []struct{ name, input, canary string }{
		{"unparseable url userinfo", "Fetching https://alice:" + canary + "%zz@example.test/x", canary},
		{"url userinfo with a bad port", "Fetching https://alice:" + canary + "@example.test:99999999999/x", canary},
		{"url password with a slash", "dial postgres://nullify:ab/" + canary + "+c=@db.example.test:5432/nullify failed", canary},
		{"url password with a slash and an at sign", "postgres://nullify:a@b/" + canary + "@db.example.test/nullify", canary},
		{"url password of digits and a slash", "postgres://admin:2024/" + canary + "@db.example.test:5432/app", canary},
		{"url password of digits and a question mark", "postgres://admin:12345?" + canary + "@db.example.test/app", canary},
		{"url of a short host name with a port and an at sign in the path", "GET http://nullify-api:8080/v1/users/" + canary + "@example.test", canary},
		{"npmrc auth token", "//registry.npmjs.org/:_authToken=" + canary, canary},
		{"camel auth token", "authToken=" + canary, canary},
		{"camel api token", "apiToken: " + canary, canary},
		{"camel access token", "accessToken=" + canary, canary},
		{"camel client secret", "myClientSecret=" + canary, canary},
		{"azure account key", "DefaultEndpointsProtocol=https;AccountName=acme;AccountKey=" + canary + ";EndpointSuffix=core.windows.net", canary},
		{"azure shared access key", "Endpoint=sb://acme.servicebus.windows.net/;SharedAccessKeyName=root;SharedAccessKey=" + canary, canary},
		{"docker config auth in text", `registry: {"auth": "` + canary + `"}, done`, canary},
		{"docker config auth as json", `{"auths":{"registry.example.com":{"auth":"` + canary + `"}}}`, canary},
		{"docker login -p", "docker login -u ci -p " + canary + " registry.example.com", canary},
		{"secret flag", "vault write --secret " + canary, canary},
		{"auth token flag", "cli --auth-token=" + canary, canary},
		{"access token flag", "cli --access-token " + canary, canary},
		{"pgp private key", "-----BEGIN PGP PRIVATE KEY BLOCK-----\n" + canary + "\n-----END PGP PRIVATE KEY BLOCK-----", canary},
		{"private key without its first line", "0123456789abcdefghij0123456789\nprivatecanary0123456789==\n-----END RSA PRIVATE KEY-----\nmore", "privatecanary"},
		{"private key of a Pod without its first line", "[pod/a/b] 0123456789abcdefghij\n[pod/a/b] privatecanary0123456789\n[pod/a/b] -----END PRIVATE KEY-----", "privatecanary"},
		{"private key with a time before each line", "10:00 INFO 0123456789abcdefghij\n10:00 INFO privatecanary0123456789\n10:00 INFO -----END PRIVATE KEY-----", "privatecanary"},
		{"indented private key without its first line", "  0123456789abcdefghij\n  privatecanary0123456789\n  -----END PRIVATE KEY-----", "privatecanary"},
		{"PGP private key without its first line", "0123456789abcdefghij\nprivatecanary\n=a1B2\n-----END PGP PRIVATE KEY BLOCK-----", "privatecanary"},
		{"unterminated private key", "log line\n-----BEGIN RSA PRIVATE KEY-----\n" + canary + "\nmore", canary},
		{"sigv4 signature", "Authorization: AWS4-HMAC-SHA256 Credential=AKID/20261027/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=" + strings.Repeat("ab12", 16), strings.Repeat("ab12", 16)},
		{"stripe key beside a label", "STRIPE=" + "sk_" + "live_" + alnum(24), alnum(24)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := Text(tt.input)
			require.NotContains(t, got, tt.canary)
		})
	}

	for _, kept := range []string{
		"docker run -p 8080:80 nginx",
		"ssh -p 2222 host",
		"tokenizer: ready",
		`{"inputTokens":200,"oauth":{"provider":"github"}}`,
		"primaryKey=id sortKey=name",
		"the login page loaded",
	} {
		require.Equal(t, kept, Text(kept), kept)
	}
}

func TestWebhookAndRegistryTokensAreMasked(t *testing.T) {
	alnum := func(n int) string { return strings.Repeat("a1B2", n/4+1)[:n] }
	for _, tt := range []struct{ name, input, canary string }{
		{"stripe webhook secret", "verifying with " + "whsec_" + alnum(32), alnum(32)},
		{"pypi token", "twine upload -p " + "pypi-" + alnum(60), alnum(60)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			require.NotContains(t, Text(tt.input), tt.canary)
		})
	}
	for _, kept := range []string{
		"pip install --index-url https://example.test/pypi-simple/ requests",
		"whsec_short is too short to be a secret",
	} {
		require.Equal(t, kept, Text(kept), kept)
	}
}

func TestHarmlessKeysAreNotMasked(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{name: "licence show", input: `{"verified":false,"hasCredential":true,"license":{"license_id":"lic-1"}}`,
			want: `{"verified":false,"hasCredential":true,"license":{"license_id":"lic-1"}}`},
		{name: "licence install preview", input: `{"apply":false,"secretName":"nullify-license","hasCredential":false}`,
			want: `{"apply":false,"secretName":"nullify-license","hasCredential":false}`},
		{name: "chart values", input: `{"existingSecret":"nullify-postgres","pullCredentials":{"enabled":true,"secretName":"nullify-registry"}}`,
			want: `{"existingSecret":"nullify-postgres","pullCredentials":{"enabled":true,"secretName":"nullify-registry"}}`},
		{name: "a credential under a harmless key is masked", input: `{"pullCredentials":{"password":"private-canary"}}`,
			want: `{"pullCredentials":{"password":"[REDACTED]"}}`},
		{name: "a token shape under a harmless key is masked", input: `{"secretName":"ghp_privatecanaryabcdefghijklmn"}`,
			want: `{"secretName":"[REDACTED]"}`},
		{name: "the credential itself is masked", input: `{"credential":"private-canary","hasCredential":true}`,
			want: `{"credential":"[REDACTED]","hasCredential":true}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.JSONEq(t, tt.want, Text(tt.input))
		})
	}
	require.Equal(t, `log {"hasCredential":"yes","password":"[REDACTED]"}`, Text(`log {"hasCredential":"yes","password":"private-canary"}`))
}

func TestURLsWithoutPasswordsAreKept(t *testing.T) {
	for _, text := range []string{
		"npm install from https://registry.npmjs.org/@scope/pkg",
		"see https://example.test/users/@alice/profile",
		"posted to https://example.test/a?b=c@d",
		"GET https://api.example.test:8443/v1/users/alice@example.test",
		"pull oci://registry.example.test:5000/charts/nullify@sha256:0123abcd",
		"GET http://[::1]:8080/a@b",
	} {
		require.Equal(t, text, Text(text))
	}
}

func TestURLsWithADottedUserAndADigitPasswordReadAsAHostAndPort(t *testing.T) {
	for _, text := range []string{
		"dial postgres://first.last:2024/kept@db.example.test/app",
		"dial postgres://svc.user:5432?kept@db.example.test/app",
	} {
		require.Equal(t, text, Text(text))
	}
}

func TestTextMasksEachCredential(t *testing.T) {
	const canary = "a1B2a1B2a1B2a1B2"
	for i, tt := range []struct{ input, want string }{
		{"password=ab," + canary, "password=[REDACTED]"},
		{"password=ab;" + canary, "password=[REDACTED]"},
		{"password=ab}" + canary, "password=[REDACTED]"},
		{"dbPassword: ab,;}" + canary + ", then", "dbPassword: [REDACTED], then"},
		{"password=," + canary, "password=[REDACTED]"},
		{"password=" + canary + ",user=bob", "password=[REDACTED],user=bob"},
		{"password=ab,token=" + canary, "password=[REDACTED],token=[REDACTED]"},
		{"password=ab,token= " + canary, "password=[REDACTED],token= [REDACTED]"},
		{"AccountName=acme;AccountKey=" + canary + ";EndpointSuffix=core.windows.net", "AccountName=acme;AccountKey=[REDACTED];EndpointSuffix=core.windows.net"},
		{"{user: bob, password: " + canary + "}", "{user: bob, password: [REDACTED]}"},
		{`{"msg":"password=` + canary + `","level":"info"} done`, `{"msg":"password=[REDACTED],"level":"info"} done`},
		{"password=ab,token = " + canary, "password=[REDACTED],token = [REDACTED]"},
		{"token=ab;password is " + canary, "token=[REDACTED];password is [REDACTED]"},
		{"password=,secret = " + canary, "password=,secret = [REDACTED]"},
		{"password=ab,/token: " + canary, "password=[REDACTED]"},
		{`password=ab,/token="a ` + canary + `"`, "password=[REDACTED]"},
		{"password='ab,token= " + canary, "password=[REDACTED],token= [REDACTED]"},
		{`password="a\"` + canary + `" done`, "password=[REDACTED] done"},
		{"token=" + canary + "},{user:bob}", "token=[REDACTED]},{user:bob}"},
		{"password=,user=bob", "password=,user=bob"},
		{"password=ab,dbPassword = " + canary, "password=[REDACTED],dbPassword = [REDACTED]"},
		{"token=ab;myApiKey : " + canary, "token=[REDACTED];myApiKey : [REDACTED]"},
		{"password=ab&token = " + canary, "password=[REDACTED]"},
		{`password="my ` + canary + `\" done`, "password=[REDACTED] done"},
		{`password="ab\",token="my ` + canary + `" done`, "password=[REDACTED] done"},
		{`password="ab,` + canary + `",user=bob`, "password=[REDACTED],user=bob"},
		{"password=ab&newpassword=" + canary, "password=[REDACTED]"},
		{"token=ab&DB_PASS=" + canary, "token=[REDACTED]"},
		{"password=ab&PGPASSWORD = " + canary, "password=[REDACTED]"},
		{"password=ab,/PGPASSWORD = " + canary, "password=[REDACTED]"},
		{"password=ab,(DB_PASS = " + canary + ")", "password=[REDACTED]"},
		{"DB_PASS=ab|token: " + canary, "DB_PASS=[REDACTED]"},
		{"DB_PASS= token = " + canary, "DB_PASS= [REDACTED]"},
		{"password=token=" + canary, "password=[REDACTED]"},
		{"password=" + canary + "_token=x", "password=[REDACTED]"},
		{"password=" + canary + "-api-key: x", "password=[REDACTED]"},
		{"token=" + canary + ".client_secret=y,user=bob", "token=[REDACTED],user=bob"},
		{"secret=" + canary + "Password=1", "secret=[REDACTED]"},
	} {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			require.Equal(t, tt.want, Text(tt.input))
		})
	}
}

func TestTextMasksMoreCredentials(t *testing.T) {
	const canary = "a1B2a1B2a1B2a1B2"
	for i, address := range []string{
		"https://acme.webhook.office.com/webhookb2/11111111-2222@33333333-4444/IncomingWebhook/" + canary + "/55555555-6666",
		"https://outlook.office.com/webhook/11111111-2222@33333333-4444/IncomingWebhook/" + canary + "/55555555-6666",
		"https://prod-1.westus.logic.azure.com:443/workflows/a/triggers/manual/paths/invoke?api-version=1&sig=" + canary,
		"https://discord.com/api/webhooks/123456/" + canary,
		"https://discordapp.com/api/v10/webhooks/123456/" + canary,
		"https://hooks.slack-gov.com/services/T0000/B0000/" + canary,
		"https://api.telegram.org/bot123456:" + canary + "/sendMessage",
		"https://API.telegram.org/bot123456%3A" + canary + "/sendMessage",
		"https://api.telegram.org/file/bot123456:" + canary + "/a.jpg",
		"https://discord.com:443/api/webhooks/123456/" + canary,
		`https:\/\/discord.com\/api\/webhooks\/123456\/` + canary,
		`https:\/\/acme.webhook.office.com\/webhookb2\/1111-2222@3333\/IncomingWebhook\/` + canary + `\/5555`,
		`https:\/\/hooks.slack.com\/services\/T0000\/B0000\/` + canary,
		"https://discord.com/api/webhooks/123456/abc?signature=" + canary,
	} {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			got := Text("post " + address + " failed: 404")
			require.NotContains(t, got, canary)
			require.Contains(t, got, " failed: 404")
		})
	}
	for _, kept := range []string{
		"see https://learn.microsoft.com/en-us/microsoftteams/platform/webhooks for setup",
		"see https://discord.com/developers/docs/resources/webhook for setup",
	} {
		require.Equal(t, kept, Text(kept))
	}
}

func TestTextMasksNullifyInstallCredentials(t *testing.T) {
	got := Text("sync failed using nlc1_AbCdEf0123456789_-xyz against billing")
	require.Equal(t, "sync failed using [REDACTED] against billing", got)
}

// BenchmarkText has lines of 5 MiB without a space.
func BenchmarkText(b *testing.B) {
	for i, field := range []string{"token=a,x=1,", "password="} {
		line := strings.Repeat(field, 5<<20/len(field))
		b.Run(strconv.Itoa(i), func(b *testing.B) {
			for b.Loop() {
				Text(line)
			}
		})
	}
}
