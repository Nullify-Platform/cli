package mcpremote

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// fakeHosted stands in for the hosted MCP server and its authorization
// server. Every token, code and verifier in it is minted by the test.
type fakeHosted struct {
	t   *testing.T
	srv *httptest.Server

	mu            sync.Mutex
	resource      map[string]any
	metadata      map[string]any
	registrations []map[string]any
	registerReply map[string]any
	authorizes    []url.Values
	tokenForms    []url.Values
	tokenType     string
	expiresIn     int64
	refuseRefresh bool
	issued        int
	live          string
	challenge     string
	code          string
	mcpCalls      []http.Header
	mcpStatus     int
	sse           bool
	redirectHits  int
}

func newFakeHosted(t *testing.T) *fakeHosted {
	f := &fakeHosted{t: t, tokenType: "Bearer", expiresIn: 3600}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)

	issuer := f.srv.URL + "/auth/mcp"
	f.resource = map[string]any{"resource": f.srv.URL + "/mcp", "authorization_servers": []string{issuer}}
	f.metadata = map[string]any{
		"issuer":                                         issuer,
		"authorization_endpoint":                         issuer + "/authorize",
		"token_endpoint":                                 issuer + "/token",
		"registration_endpoint":                          issuer + "/register",
		"code_challenge_methods_supported":               []string{"S256"},
		"token_endpoint_auth_methods_supported":          []string{"none"},
		"authorization_response_iss_parameter_supported": true,
	}
	return f
}

func (f *fakeHosted) issuer() string { return f.srv.URL + "/auth/mcp" }

func (f *fakeHosted) allowed(u *url.URL) error {
	if u.Scheme != "http" || u.Host != strings.TrimPrefix(f.srv.URL, "http://") {
		return fmt.Errorf("%s is not the test server", u)
	}
	return nil
}

func (f *fakeHosted) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()

	switch r.URL.Path {
	case "/.well-known/oauth-protected-resource/mcp":
		writeJSON(w, http.StatusOK, f.resource)
	case "/.well-known/oauth-authorization-server/auth/mcp":
		writeJSON(w, http.StatusOK, f.metadata)
	case "/auth/mcp/register":
		var body map[string]any
		require.NoError(f.t, json.NewDecoder(r.Body).Decode(&body))
		f.registrations = append(f.registrations, body)
		reply := map[string]any{"client_id": fmt.Sprintf("client-%d", len(f.registrations))}
		for k, v := range f.registerReply {
			reply[k] = v
		}
		writeJSON(w, http.StatusCreated, reply)
	case "/auth/mcp/token":
		f.token(w, r)
	case "/mcp":
		f.mcp(w, r)
	case "/elsewhere":
		f.redirectHits++
		w.WriteHeader(http.StatusOK)
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeHosted) token(w http.ResponseWriter, r *http.Request) {
	require.NoError(f.t, r.ParseForm())
	form := r.PostForm
	f.tokenForms = append(f.tokenForms, form)

	switch form.Get("grant_type") {
	case "authorization_code":
		sum := sha256.Sum256([]byte(form.Get("code_verifier")))
		if form.Get("code") != f.code || base64.RawURLEncoding.EncodeToString(sum[:]) != f.challenge {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_grant"})
			return
		}
	case "refresh_token":
		if f.refuseRefresh || !strings.HasPrefix(form.Get("refresh_token"), "test-refresh-") {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_grant"})
			return
		}
	default:
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "unsupported_grant_type"})
		return
	}

	f.issued++
	f.live = fmt.Sprintf("test-access-%d", f.issued)
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token":  f.live,
		"token_type":    f.tokenType,
		"refresh_token": fmt.Sprintf("test-refresh-%d", f.issued),
		"expires_in":    f.expiresIn,
	})
}

func (f *fakeHosted) mcp(w http.ResponseWriter, r *http.Request) {
	f.mcpCalls = append(f.mcpCalls, r.Header.Clone())
	if f.mcpStatus == http.StatusFound {
		http.Redirect(w, r, f.srv.URL+"/elsewhere", http.StatusFound)
		return
	}
	if f.mcpStatus != 0 {
		w.WriteHeader(f.mcpStatus)
		return
	}
	if r.Header.Get("Authorization") != "Bearer "+f.live || f.live == "" {
		w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+f.srv.URL+`/.well-known/oauth-protected-resource/mcp"`)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}

	var msg struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
		Params json.RawMessage `json:"params"`
	}
	require.NoError(f.t, json.NewDecoder(r.Body).Decode(&msg))
	if len(msg.ID) == 0 {
		w.WriteHeader(http.StatusAccepted)
		return
	}

	var result any
	switch msg.Method {
	case "initialize":
		w.Header().Set("Mcp-Session-Id", "test-session")
		result = map[string]any{"protocolVersion": "2025-06-18", "serverInfo": map[string]any{"name": "nullify"}}
	case "tools/list":
		result = map[string]any{"tools": []map[string]any{{"name": "nullify_find_findings"}, {"name": "nullify_get_finding"}}}
	case "tools/call":
		result = map[string]any{"content": []map[string]any{{"type": "text", "text": string(msg.Params)}}}
	}
	reply := map[string]any{"jsonrpc": "2.0", "id": msg.ID, "result": result}

	if f.sse {
		data, _ := json.MarshalIndent(reply, "", "  ")
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprintf(w, "event: message\n")
		for _, line := range strings.Split(string(data), "\n") {
			fmt.Fprintf(w, "data: %s\n", line)
		}
		fmt.Fprint(w, "\n")
		return
	}
	writeJSON(w, http.StatusOK, reply)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// browser acts as the user's browser: it records the authorization request
// and returns to the relay's callback as the authorization server would.
// redirect, when set, changes the callback query first.
func (f *fakeHosted) browser(redirect func(url.Values)) func(string) error {
	return func(raw string) error {
		u, err := url.Parse(raw)
		require.NoError(f.t, err)
		query := u.Query()

		f.mu.Lock()
		f.authorizes = append(f.authorizes, query)
		f.challenge = query.Get("code_challenge")
		f.code = fmt.Sprintf("test-code-%d", len(f.authorizes))
		back := url.Values{"code": {f.code}, "state": {query.Get("state")}, "iss": {f.issuer()}}
		f.mu.Unlock()

		if redirect != nil {
			redirect(back)
		}
		go func() {
			resp, err := http.Get(query.Get("redirect_uri") + "?" + back.Encode())
			if err == nil {
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
			}
		}()
		return nil
	}
}

func (f *fakeHosted) client(t *testing.T, store Store, prompt io.Writer) *Client {
	server, err := ParseServerURL(f.srv.URL+"/mcp", f.allowed)
	require.NoError(t, err)
	return &Client{
		Server:      server,
		Allowed:     f.allowed,
		HTTP:        NewHTTPClient(10 * time.Second),
		Store:       store,
		OpenBrowser: f.browser(nil),
		Prompt:      prompt,
		SignInWait:  5 * time.Second,
	}
}

func tempStore(t *testing.T) Store {
	return Store{Path: filepath.Join(t.TempDir(), "mcp-remote.json")}
}
