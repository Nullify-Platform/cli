package mcpremote

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	callbackPath       = "/callback"
	defaultSignInWait  = 5 * time.Minute
	tokenExpiryLeeway  = 30 * time.Second
	maxTokenReplyBytes = 1 << 20
	clientName         = "Nullify CLI MCP relay"
)

// errSignInRefused is a token or refresh request that the authorization
// server refused, as opposed to one that did not reach it.
var errSignInRefused = errors.New("sign-in refused")

// StaticTokenEnv names the environment variable that gives the relay a
// fixed bearer token instead of a browser sign-in.
const StaticTokenEnv = "NULLIFY_MCP_TOKEN"

var errStaticTokenRefused = errors.New("the hosted Nullify MCP server refused the token in " + StaticTokenEnv + " (HTTP 401)")

var oauthErrorCode = regexp.MustCompile(`^[a-z_]{1,64}$`)

// Client holds the relay's sign-in to one hosted server. It never sends the
// CLI's own login to that server: it registers its own OAuth client there.
type Client struct {
	Server  *url.URL
	Allowed HostPolicy
	// HTTP must not follow redirects.
	HTTP  *http.Client
	Store Store
	// StaticToken, when set, is the only token sent to the server. The
	// client then never signs in, refreshes or writes to Store.
	StaticToken string
	// OpenBrowser opens the sign-in page. The URL is also written to Prompt.
	OpenBrowser func(string) error
	// Prompt receives sign-in instructions. It must not be the MCP channel.
	Prompt     io.Writer
	SignInWait time.Duration
	Now        func() time.Time

	mu sync.Mutex
}

// NewHTTPClient returns an HTTP client that never follows a redirect, so a
// token or code cannot be sent to a host the relay did not check.
func NewHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func (c *Client) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// Token returns an access token for the server. It refreshes or signs in
// again when the stored token is expired or is refused, the token that the
// server answered with HTTP 401.
func (c *Client) Token(ctx context.Context, refused string) (string, error) {
	if c.StaticToken != "" {
		if c.StaticToken == refused {
			return "", errStaticTokenRefused
		}
		return c.StaticToken, nil
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	session, err := c.Store.Load(c.Server.String())
	if err != nil {
		return "", err
	}
	if session.AccessToken != "" && session.AccessToken != refused &&
		(session.ExpiresAt.IsZero() || c.now().Add(tokenExpiryLeeway).Before(session.ExpiresAt)) {
		return session.AccessToken, nil
	}

	server, err := c.discover(ctx)
	if err != nil {
		return "", err
	}
	if session.Issuer != server.Issuer {
		session = Session{}
	}

	if session.RefreshToken != "" {
		session, err = c.refresh(ctx, server, session)
		if err == nil {
			return session.AccessToken, nil
		}
		if !errors.Is(err, errSignInRefused) {
			return "", err
		}
	}

	session, err = c.signIn(ctx, server, session)
	if err != nil {
		return "", err
	}
	return session.AccessToken, nil
}

// SignIn signs in through the browser even when a stored token is valid.
func (c *Client) SignIn(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	server, err := c.discover(ctx)
	if err != nil {
		return err
	}
	session, err := c.Store.Load(c.Server.String())
	if err != nil {
		return err
	}
	if session.Issuer != server.Issuer {
		session = Session{}
	}
	_, err = c.signIn(ctx, server, session)
	return err
}

func (c *Client) refresh(ctx context.Context, server *authServer, session Session) (Session, error) {
	form := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {session.RefreshToken},
		"client_id":     {session.ClientID},
		"resource":      {c.Server.String()},
	}
	reply, err := c.requestToken(ctx, server, form)
	if err != nil {
		return session, err
	}
	if reply.RefreshToken == "" {
		reply.RefreshToken = session.RefreshToken
	}
	return c.saveTokens(session, reply)
}

func (c *Client) signIn(ctx context.Context, server *authServer, session Session) (Session, error) {
	listener, err := c.listen(session)
	if err != nil {
		return session, err
	}
	defer listener.Close()

	redirect := fmt.Sprintf("http://%s%s", listener.Addr(), callbackPath)
	if session.ClientID == "" || session.RedirectURI != redirect {
		clientID, err := c.register(ctx, server, redirect)
		if err != nil {
			return session, err
		}
		session = Session{Issuer: server.Issuer, ClientID: clientID, RedirectURI: redirect}
		if err := c.Store.Save(c.Server.String(), session); err != nil {
			return session, err
		}
	}

	verifier, err := randomString()
	if err != nil {
		return session, err
	}
	state, err := randomString()
	if err != nil {
		return session, err
	}
	challenge := sha256.Sum256([]byte(verifier))

	authorize, err := url.Parse(server.AuthorizationEndpoint)
	if err != nil {
		return session, err
	}
	query := authorize.Query()
	query.Set("response_type", "code")
	query.Set("client_id", session.ClientID)
	query.Set("redirect_uri", redirect)
	query.Set("state", state)
	query.Set("code_challenge", base64.RawURLEncoding.EncodeToString(challenge[:]))
	query.Set("code_challenge_method", "S256")
	query.Set("resource", c.Server.String())
	authorize.RawQuery = query.Encode()

	codes := make(chan callbackResult, 1)
	srv := &http.Server{
		Handler:           callbackHandler(server, state, codes),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() { _ = srv.Serve(listener) }()
	defer srv.Close()

	fmt.Fprintf(c.Prompt, "Sign in to the Nullify MCP server %s in your browser:\n%s\n", c.Server.Redacted(), authorize)
	if c.OpenBrowser != nil {
		_ = c.OpenBrowser(authorize.String())
	}

	wait := c.SignInWait
	if wait == 0 {
		wait = defaultSignInWait
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()

	var result callbackResult
	select {
	case result = <-codes:
	case <-timer.C:
		return session, errors.New("sign-in timed out: the browser did not return to the CLI")
	case <-ctx.Done():
		return session, ctx.Err()
	}
	if result.err != nil {
		return session, result.err
	}

	reply, err := c.requestToken(ctx, server, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {result.code},
		"redirect_uri":  {redirect},
		"client_id":     {session.ClientID},
		"code_verifier": {verifier},
		"resource":      {c.Server.String()},
	})
	if err != nil {
		return session, err
	}
	session, err = c.saveTokens(session, reply)
	if err != nil {
		return session, err
	}

	fmt.Fprintln(c.Prompt, "Signed in to the Nullify MCP server.")
	return session, nil
}

// listen opens the loopback callback on the port of the registered redirect
// URI, so it still matches exactly, or on a new port when that one is busy.
func (c *Client) listen(session Session) (net.Listener, error) {
	if session.RedirectURI != "" {
		if u, err := url.Parse(session.RedirectURI); err == nil && u.Hostname() == "127.0.0.1" {
			if l, err := net.Listen("tcp", u.Host); err == nil {
				return l, nil
			}
		}
	}
	return net.Listen("tcp", "127.0.0.1:0")
}

type callbackResult struct {
	code string
	err  error
}

func callbackHandler(server *authServer, state string, results chan<- callbackResult) http.Handler {
	var once sync.Once
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != callbackPath || r.Method != http.MethodGet {
			http.NotFound(w, r)
			return
		}

		query := r.URL.Query()
		result := callbackResult{code: query.Get("code")}
		got := query.Get("state")
		switch {
		case subtle.ConstantTimeCompare([]byte(got), []byte(state)) != 1:
			result.err = errors.New("sign-in failed: the browser returned an unexpected state")
		case query.Has("error"):
			result.err = fmt.Errorf("sign-in failed: the authorization server returned %s", safeErrorCode(query.Get("error")))
		case (server.IssParameterSupported || query.Has("iss")) && query.Get("iss") != server.Issuer:
			result.err = errors.New("sign-in failed: the browser returned a code from another issuer")
		case result.code == "":
			result.err = errors.New("sign-in failed: the browser returned no authorization code")
		}

		if result.err != nil {
			http.Error(w, "Sign-in failed. Return to your terminal.", http.StatusBadRequest)
		} else {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			_, _ = io.WriteString(w, "Signed in to the Nullify MCP server. You can close this window.")
		}
		once.Do(func() { results <- result })
	})
}

func (c *Client) register(ctx context.Context, server *authServer, redirect string) (string, error) {
	if server.RegistrationEndpoint == "" {
		return "", errors.New("authorization server does not support client registration")
	}
	body, err := json.Marshal(map[string]any{
		"client_name":                clientName,
		"redirect_uris":              []string{redirect},
		"token_endpoint_auth_method": "none",
		"grant_types":                []string{"authorization_code", "refresh_token"},
		"response_types":             []string{"code"},
	})
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, server.RegistrationEndpoint, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := c.HTTP.Do(req)
	if err != nil {
		return "", fmt.Errorf("register the MCP relay: %w", err)
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxTokenReplyBytes))
	if err != nil {
		return "", fmt.Errorf("register the MCP relay: %w", err)
	}
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("register the MCP relay: HTTP %d%s", resp.StatusCode, oauthErrorSuffix(data))
	}

	var reply struct {
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
	}
	if err := json.Unmarshal(data, &reply); err != nil || reply.ClientID == "" {
		return "", errors.New("register the MCP relay: the reply has no client_id")
	}
	if reply.ClientSecret != "" {
		return "", errors.New("register the MCP relay: the server registered a confidential client")
	}
	return reply.ClientID, nil
}

type tokenReply struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int64  `json:"expires_in"`
}

func (c *Client) requestToken(ctx context.Context, server *authServer, form url.Values) (tokenReply, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, server.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return tokenReply{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := c.HTTP.Do(req)
	if err != nil {
		return tokenReply{}, fmt.Errorf("token request: %w", err)
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxTokenReplyBytes))
	if err != nil {
		return tokenReply{}, fmt.Errorf("token request: %w", err)
	}
	switch {
	case resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusUnauthorized:
		return tokenReply{}, fmt.Errorf("%w: HTTP %d%s", errSignInRefused, resp.StatusCode, oauthErrorSuffix(data))
	case resp.StatusCode != http.StatusOK:
		return tokenReply{}, fmt.Errorf("token request: HTTP %d", resp.StatusCode)
	}

	var reply tokenReply
	if err := json.Unmarshal(data, &reply); err != nil {
		return tokenReply{}, errors.New("token request: the reply is not JSON")
	}
	if reply.AccessToken == "" {
		return tokenReply{}, errors.New("token request: the reply has no access token")
	}
	if !strings.EqualFold(reply.TokenType, "bearer") {
		return tokenReply{}, errors.New("token request: the reply is not a bearer token")
	}
	return reply, nil
}

func (c *Client) saveTokens(session Session, reply tokenReply) (Session, error) {
	session.AccessToken = reply.AccessToken
	session.RefreshToken = reply.RefreshToken
	session.ExpiresAt = time.Time{}
	if reply.ExpiresIn > 0 {
		session.ExpiresAt = c.now().Add(time.Duration(reply.ExpiresIn) * time.Second)
	}
	return session, c.Store.Save(c.Server.String(), session)
}

func oauthErrorSuffix(data []byte) string {
	var reply struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(data, &reply) != nil || reply.Error == "" {
		return ""
	}
	return " (" + safeErrorCode(reply.Error) + ")"
}

// safeErrorCode keeps an OAuth error code that is a plain word, so a reply
// cannot write arbitrary text to the terminal.
func safeErrorCode(code string) string {
	if oauthErrorCode.MatchString(code) {
		return code
	}
	return "an error"
}

func randomString() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
