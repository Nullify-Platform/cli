package auth

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sync"
)

type cliCallback struct {
	SessionID        string `json:"session_id"`
	RedemptionSecret string `json:"redemption_secret"`
	// Error is the code of a refused sign-in, which has no redemption secret.
	Error string `json:"-"`
}

var refusalCode = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)

// callbackResult reads the one redemption secret or the one refusal code of a callback.
func callbackResult(query url.Values, sessionID string) (cliCallback, bool) {
	secrets, codes := query["redemption_secret"], query["error"]
	switch {
	case len(secrets) == 1 && len(codes) == 0 && validRedemptionSecret(secrets[0]):
		return cliCallback{SessionID: sessionID, RedemptionSecret: secrets[0]}, true
	case len(secrets) == 0 && len(codes) == 1 && refusalCode.MatchString(codes[0]):
		return cliCallback{SessionID: sessionID, Error: codes[0]}, true
	}
	return cliCallback{}, false
}

// ErrSignInRefused reports that the server or the identity provider refused the sign-in.
var ErrSignInRefused = errors.New("sign-in refused")

var refusalTexts = map[string]string{
	"access_denied":        "the sign-in was cancelled at the identity provider",
	"provider_refused":     "the identity provider refused the sign-in. Ask your administrator to check its configuration",
	"auth_failed":          "the sign-in did not finish. Try again",
	"session_expired":      "the sign-in took too long. Try again",
	"no_access":            "your account has no access to Nullify. Ask your administrator for access",
	"not_activated":        "this installation has no licence yet. Ask your administrator to install one",
	"groups_overage":       "the identity provider did not send your groups. Ask your administrator to limit the groups in the sign-in",
	"licence_expired":      "the licence of this installation expired, so only administrators can sign in",
	"licence_read_only":    "the licence of this installation is read-only, so only administrators can sign in",
	"licence_tenant_limit": "the licence of this installation does not cover this organization",
	"sign_in_unavailable":  "sign-in is not available now. Try again later",
}

func signInRefusal(code string) error {
	if text, ok := refusalTexts[code]; ok {
		return fmt.Errorf("%w: %s", ErrSignInRefused, text)
	}
	return fmt.Errorf("%w: %s", ErrSignInRefused, code)
}

func newLoginCallbackHandler(sessionID string, callbacks chan<- cliCallback) http.Handler {
	var once sync.Once
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		query := r.URL.Query()
		if sessionID == "" || len(query["session_id"]) != 1 || query.Get("session_id") != sessionID {
			http.Error(w, "invalid session", http.StatusForbidden)
			return
		}
		callback, ok := callbackResult(query, sessionID)
		if !ok {
			http.Error(w, "invalid redemption secret", http.StatusBadRequest)
			return
		}
		once.Do(func() { callbacks <- callback })
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("Callback received. Return to your terminal to check authentication completed. You can close this tab."))
	})
}

func validRedemptionSecret(secret string) bool {
	if len(secret) != 64 {
		return false
	}
	for _, c := range secret {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
