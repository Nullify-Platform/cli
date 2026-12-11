package apierror

import (
	"fmt"
	"net/http"
	"regexp"
	"strings"
)

// insufficientPermissions is the error text of the API when the role or the token scopes of the caller do not hold
// the permission of a route. The body does not name the permission, so the CLI finds it from the route.
const insufficientPermissions = "insufficient permissions"

// Permission is a permission that a route of the Nullify API requires.
type Permission struct {
	// Name is the permission key, for example finding:write.
	Name string
	// Roles are the built-in roles that hold the permission.
	Roles string
	// Action says what the permission lets the caller do, for example "allowlist findings".
	Action string
}

var (
	findingWrite = Permission{Name: "finding:write", Roles: "editor or admin"}
	findingRead  = Permission{Name: "finding:read", Roles: "viewer, editor or admin"}
	findingList  = Permission{Name: "finding:list", Roles: "viewer, editor or admin"}
	configRead   = Permission{Name: "config:read", Roles: "viewer, editor or admin"}
)

type routePermission struct {
	method     string
	path       *regexp.Regexp
	permission Permission
	action     string
}

// routePermissions are the routes whose permission the server declares where it registers them.
var routePermissions = []routePermission{
	{http.MethodPost, regexp.MustCompile(`/findings/[^/]+/allowlist$`), findingWrite, "allowlist findings"},
	{http.MethodPost, regexp.MustCompile(`/dast/(pentest|bughunt)/findings/allowlist$`), findingWrite, "allowlist findings"},
	{http.MethodPost, regexp.MustCompile(`/findings/[^/]+/ticket$`), findingWrite, "create tickets for findings"},
	{http.MethodPost, regexp.MustCompile(`/findings/[^/]+/autofix/fix$`), findingWrite, "start an autofix"},
	{http.MethodPost, regexp.MustCompile(`/dast/pentest/(start|applications/[^/]+/preflight)$`), findingWrite, "request a pentest"},
	{http.MethodPost, regexp.MustCompile(`/manager/campaigns$`), findingWrite, "create campaigns"},
	{http.MethodGet, regexp.MustCompile(`/findings/[^/]+/autofix/cache/diff$`), findingRead, "read autofix changes"},
	{http.MethodPut, regexp.MustCompile(`/manager/chat/general$`), findingRead, "use the Nullify chat"},
	{http.MethodGet, regexp.MustCompile(`/manager/campaigns(/[^/]+)?$`), findingRead, "read campaigns"},
	{http.MethodPost, regexp.MustCompile(`/admin/findings$`), findingList, "list findings"},
	{http.MethodGet, regexp.MustCompile(`/sca/vulnerabilities/[^/]+(/findings|/packages)?$`), findingList, "look up vulnerabilities"},
	{http.MethodGet, regexp.MustCompile(`/admin/metrics/usage/ledger$`), configRead, "read usage and cost"},
	{http.MethodGet, regexp.MustCompile(`/context/memories(/type)?$`), configRead, "read memories"},
	{http.MethodPost, regexp.MustCompile(`/context/memories/search$`), configRead, "read memories"},
	{http.MethodGet, regexp.MustCompile(`/admin/integrations/(catalog|jira|notifications)$`), configRead, "read integrations"},
}

// RequiredPermission returns the permission that the route of method and path requires, and false when the CLI does
// not know it.
func RequiredPermission(method, path string) (Permission, bool) {
	for _, r := range routePermissions {
		if r.method == method && r.path.MatchString(path) {
			p := r.permission
			p.Action = r.action
			return p, true
		}
	}
	return Permission{}, false
}

// IsPermissionDenied reports whether the API refused the request because the role or the token scopes of the caller
// do not allow it.
func (e *APIError) IsPermissionDenied() bool {
	return e.StatusCode == http.StatusForbidden && strings.EqualFold(strings.TrimSpace(e.Message), insufficientPermissions)
}

// permissionHint says which permission the caller needs, or which route the role does not allow when the CLI does
// not know the permission of the route.
func (e *APIError) permissionHint() string {
	if p, ok := RequiredPermission(e.Method, e.Path); ok {
		return fmt.Sprintf("You need the %s permission (role %s) to %s. Ask an organisation admin. An API token also needs the permission in its scopes.", p.Name, p.Roles, p.Action)
	}
	return fmt.Sprintf("Your role does not allow %s %s. Ask an organisation admin.", e.Method, e.Path)
}
