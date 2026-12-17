package operator

import (
	"bytes"
	"context"
	"fmt"
	"strings"
)

const (
	tokenExpiryCheck = "api token expiry"
	// tokenExpiryListed is the number of tokens that the row names.
	tokenExpiryListed = 5
)

// tokenTableQuery reports whether the release has Nullify API tokens: an
// older release has no table for them.
const tokenTableQuery = `SELECT to_regclass('admin_service_account_tokens') IS NOT NULL`

// tokenExpiryQuery lists the active Nullify API tokens of the tenant that
// expire within 7 days. It selects no token material. The application sends
// its expiry emails for the same window, but a token stays in this list after
// its email.
const tokenExpiryQuery = `SELECT CASE WHEN t.owner_user_id IS NULL THEN 'service account' ELSE 'personal' END
  || ' token ' || t.id || ' of ' || regexp_replace(a.name, '[[:cntrl:]]', ' ', 'g')
  || ' expires at ' || to_char(t.expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI') || ' UTC'
FROM admin_service_account_tokens t
JOIN admin_service_accounts a ON a.tenant_id = t.tenant_id AND a.id = t.service_account_id
WHERE t.tenant_id = :'tenant' AND t.revoked_at IS NULL
  AND t.expires_at > now() AND t.expires_at <= now() + interval '7 days'
ORDER BY t.expires_at, t.id;
`

// checkTokenExpiry warns about the Nullify API tokens that expire soon. An
// install that sends no email tells nobody else about them.
func checkTokenExpiry(ctx context.Context, box *toolbox, tenant string, r *report) {
	read := func(query string) (string, error) {
		var out bytes.Buffer
		err := box.psql(ctx, strings.NewReader(query), &out, "-XAtq", "-v", "ON_ERROR_STOP=1", "-v", "tenant="+tenant)
		return strings.TrimSpace(out.String()), err
	}

	exists, err := read(tokenTableQuery)
	if err != nil {
		r.warn(tokenExpiryCheck, "not checked: "+err.Error())
		return
	}
	if exists != "t" {
		return
	}

	out, err := read(tokenExpiryQuery)
	if err != nil {
		r.warn(tokenExpiryCheck, "not checked: "+err.Error())
		return
	}
	if out == "" {
		r.pass(tokenExpiryCheck, "no API token expires within 7 days")
		return
	}

	tokens := strings.Split(out, "\n")
	listed := tokens
	if len(tokens) > tokenExpiryListed {
		listed = append(tokens[:tokenExpiryListed:tokenExpiryListed], fmt.Sprintf("%d more", len(tokens)-tokenExpiryListed))
	}
	r.add(checkResult{check: tokenExpiryCheck, status: statusWarn,
		detail: fmt.Sprintf("tokens that expire within 7 days (%d): %s", len(tokens), strings.Join(listed, "; ")),
		fix:    "create a new token in the application under Settings, replace the old one where it is used, then revoke the old one"})
}
