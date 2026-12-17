package apierror

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
)

// gatewayForbiddenMessage is the body API Gateway sends when the tenant
// authorizer denies a request. The authorizer denies an expired, revoked or
// malformed token this way, with 403 rather than 401.
const gatewayForbiddenMessage = "Forbidden"

// gatewayNotFoundMessage is the body API Gateway sends for a route that the API does not have. A handler's 404, such
// as a disabled feature or a missing record, has an "error" body instead.
const gatewayNotFoundMessage = "Not Found"

// IsGatewayForbidden reports whether status and body are API Gateway's own
// 403 for a token the authorizer rejected: exactly {"message":"Forbidden"}.
// A handler's 403, such as a missing permission, has another body and is
// not a token problem, so a refresh would not help.
func IsGatewayForbidden(status int, body []byte) bool {
	return status == http.StatusForbidden && gatewayMessage(body) == gatewayForbiddenMessage
}

// IsGatewayRouteMissing reports whether status and body are API Gateway's own 404 for a route that this Nullify
// server does not have: exactly {"message":"Not Found"}.
func IsGatewayRouteMissing(status int, body []byte) bool {
	return status == http.StatusNotFound && gatewayMessage(body) == gatewayNotFoundMessage
}

// routerNotFoundBody is the plain body a service router sends for a path that it does not serve. A handler's 404 has
// an "error" body instead.
const routerNotFoundBody = "404 page not found"

// IsRouteMissing reports whether the error is a 404 for a route that this Nullify server does not have: API Gateway's
// {"message":"Not Found"}, or the plain "404 page not found" of a service router.
func (e *APIError) IsRouteMissing() bool {
	if e.StatusCode == http.StatusNotFound && strings.TrimSpace(e.Message) == routerNotFoundBody {
		return true
	}
	return IsGatewayRouteMissing(e.StatusCode, []byte(e.Message))
}

// gatewayMessage returns the message of a body that is exactly {"message":"..."}, or "".
func gatewayMessage(body []byte) string {
	var out map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(body), &out); err != nil || len(out) != 1 {
		return ""
	}
	msg, _ := out["message"].(string)
	return msg
}
