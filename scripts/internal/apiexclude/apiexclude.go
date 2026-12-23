// Package apiexclude lists the API bundle operations that the CLI does not
// generate commands for, and why. The command generator and the
// compatibility check both read this list.
package apiexclude

import "strings"

// Prefix is a path prefix whose operations are all kept out of the CLI.
type Prefix struct {
	Prefix string
	Reason string
}

// Prefixes are paths the published bundle carries but that are not useful
// CLI commands. Internal endpoints are kept out of the published bundle at
// the source, so they never reach this list.
var Prefixes = []Prefix{
	{"/auth/", "auth handshake that the CLI drives through its sign-in"},
	{"/core/bitbucket/", "integration webhook or descriptor"},
	{"/core/jira/", "integration webhook or descriptor"},
	{"/public/", "unauthenticated browser flow"},
	// Staff and operator routes. The bundle filter drops only routes tagged
	// Private, and these are registered with OperatorAuth or StaffAuth but
	// not tagged. Remove an entry once the route is tagged Private at source.
	{"/admin/operator/", "staff only: OperatorAuth or StaffAuth"},
	{"/dast/runs/{kind}/{runId}/changes", "staff only: OperatorAuth or StaffAuth"},
}

// Operations are single operations, as "METHOD /path", kept out of the CLI
// while their siblings stay in. Each is staff-only, service-only, a deprecated alias of
// another route the CLI already has, or a call that only one client can make.
var Operations = map[string]string{
	"DELETE /admin/me/push-devices":                                   "mobile app only: needs the push token of the phone",
	"GET /admin/me/push-devices":                                      "mobile app only: lists the phones that get push notifications",
	"PUT /admin/me/push-devices":                                      "mobile app only: needs the push token of the phone",
	"POST /admin/git-firewall/events":                                 "audit event that the Git firewall records itself",
	"DELETE /admin/support-access":                                    "staff only: the handler admits only staff",
	"GET /admin/support-access":                                       "staff only: the handler admits only staff",
	"POST /admin/support-access":                                      "staff only: the handler admits only staff",
	"POST /admin/integrations/cloud/gcp/access-token":                 "service only: the handler admits only Nullify services",
	"GET /dast/pentest/scans/{scanId}/report/download":                "staff only: the handler refuses customer requests; GET /dast/pentest/scans/{scanId}/report is the customer route",
	"POST /context/azure-connector-pr/runs/{runId}/recover":           "staff only: OperatorAuth",
	"POST /context/cloud-connector-pr/runs/{runId}/recover":           "staff only: OperatorAuth",
	"POST /context/gcp-connector-pr/runs/{runId}/recover":             "staff only: OperatorAuth",
	"POST /context/waf-allowlist-pr/runs/{runId}/recover":             "staff only: OperatorAuth",
	"POST /dast/credentials/migration/census":                         "staff only: the handler admits only staff",
	"POST /dast/credentials/{credentialId}/migration/{operation}":     "staff only: the handler admits only staff",
	"POST /dast/credentials/{credentialId}/login-reset":               "staff only: the handler admits only staff",
	"POST /dast/credentials/{credentialId}/recorded-login":            "staff only: the handler admits only staff",
	"GET /dast/credentials/{credentialId}/recorded-logins/{uploadId}": "staff only: the handler admits only staff",
	"POST /scpm/containers/analyze":                                   "staff only: OperatorAuth",
	"POST /scpm/dependencies/analyze":                                 "staff only: OperatorAuth",
	"POST /secrets/findings/allowlist":                                "deprecated alias of POST /secrets/credentials/findings/allowlist",
	"POST /secrets/findings/unallowlist":                              "deprecated alias of POST /secrets/credentials/findings/unallowlist",
}

// PathReason returns the reason for the prefix in Prefixes that path starts
// with. It returns false when no prefix matches.
func PathReason(path string) (string, bool) {
	for _, p := range Prefixes {
		if strings.HasPrefix(path, p.Prefix) {
			return p.Reason, true
		}
	}
	return "", false
}

// Reason returns why the CLI has no command for the operation method path.
// It returns false when the CLI generates a command for it.
func Reason(method, path string) (string, bool) {
	if reason, ok := PathReason(path); ok {
		return reason, true
	}
	reason, ok := Operations[strings.ToUpper(method)+" "+path]
	return reason, ok
}
