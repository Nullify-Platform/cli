package gateway

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/textproto"
	"net/url"
	"strings"
	"sync"
	"time"
)

const maxProxyRetryBodyBytes = 10 << 20

// ProxyConfig configures the loopback AI Gateway reverse proxy.
type ProxyConfig struct {
	// Tokens mints and refreshes upstream Nullify AI Gateway JWTs.
	Tokens *TokenManager
	// ListenAddr defaults to "127.0.0.1:0". Non-loopback addresses are rejected.
	ListenAddr string
	// Transport is the upstream HTTP RoundTripper. Defaults to an HTTP/2-capable transport.
	Transport http.RoundTripper
	// UsageSource sets the X-Nullify-Usage-Source header on upstream requests. Defaults to "cli_proxy".
	UsageSource string
}

// Proxy exposes a loopback-only HTTP proxy authenticated with a random per-process
// secret. It strips the local secret, attaches a fresh Nullify AI Gateway JWT from
// TokenManager, retries once on upstream 401 after refreshing the JWT, and streams
// responses without buffering.
type Proxy struct {
	addr        string
	secret      string
	tokens      *TokenManager
	usageSource string
	server      *http.Server
	done        chan struct{}
	closeOnce   sync.Once
}

// StartProxy binds a loopback listener and starts serving AI Gateway reverse-proxy requests.
func StartProxy(ctx context.Context, cfg ProxyConfig) (*Proxy, error) {
	if cfg.Tokens == nil {
		return nil, fmt.Errorf("gateway proxy requires TokenManager")
	}

	listenAddr := strings.TrimSpace(cfg.ListenAddr)
	if listenAddr == "" {
		listenAddr = "127.0.0.1:0"
	}
	if err := validateLoopbackAddr(listenAddr); err != nil {
		return nil, err
	}

	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, fmt.Errorf("generate gateway proxy secret: %w", err)
	}
	secret := hex.EncodeToString(raw)

	listener, err := new(net.ListenConfig).Listen(ctx, "tcp4", listenAddr)
	if err != nil {
		return nil, fmt.Errorf("listen for gateway proxy: %w", err)
	}

	transport := cfg.Transport
	if transport == nil {
		t := http.DefaultTransport.(*http.Transport).Clone()
		t.ForceAttemptHTTP2 = true
		t.ResponseHeaderTimeout = 60 * time.Second
		transport = t
	}

	usageSource := strings.TrimSpace(cfg.UsageSource)
	if usageSource == "" {
		usageSource = defaultUsageSourceProxy
	}

	p := &Proxy{
		addr:        listener.Addr().String(),
		secret:      secret,
		tokens:      cfg.Tokens,
		usageSource: usageSource,
		done:        make(chan struct{}),
	}
	p.server = &http.Server{
		Handler:           p.newHandler(transport),
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	go func() {
		defer close(p.done)
		_ = p.server.Serve(listener)
	}()

	return p, nil
}

// Addr returns the bound loopback host:port (for example "127.0.0.1:54321").
func (p *Proxy) Addr() string { return p.addr }

// BaseURL returns the loopback proxy base URL (for example "http://127.0.0.1:54321").
func (p *Proxy) BaseURL() string { return "http://" + p.addr }

// Secret returns the per-process loopback bearer secret.
func (p *Proxy) Secret() string { return p.secret }

// EnvForChild returns environment variables pointing an external CLI at the loopback proxy.
// provider may be "anthropic", "openai", or "all" (empty defaults to "all").
// Direct provider keys are stripped and raw Nullify user tokens and gateway JWTs are never placed in child environments.
func (p *Proxy) EnvForChild(provider string) map[string]string {
	env := map[string]string{
		"ANTHROPIC_API_KEY":       "",
		"CLAUDE_CODE_OAUTH_TOKEN": "",
		"OPENAI_API_KEY":          "",
		"CURSOR_API_KEY":          "",
		"ANTIGRAVITY_API_KEY":     "",
		"GEMINI_API_KEY":          "",
		"GOOGLE_API_KEY":          "",
		"FIREWORKS_API_KEY":       "",
	}
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "anthropic":
		p.addAnthropicEnv(env)
	case "openai":
		p.addOpenAIEnv(env)
	default:
		p.addAnthropicEnv(env)
		p.addOpenAIEnv(env)
	}
	return env
}

func (p *Proxy) addAnthropicEnv(env map[string]string) {
	env["ANTHROPIC_BASE_URL"] = p.BaseURL()
	env["ANTHROPIC_AUTH_TOKEN"] = p.secret
	env["ANTHROPIC_API_KEY"] = ""
	env["CLAUDE_CODE_OAUTH_TOKEN"] = ""
}

func (p *Proxy) addOpenAIEnv(env map[string]string) {
	env["OPENAI_BASE_URL"] = p.BaseURL() + "/v1"
	env["OPENAI_API_KEY"] = p.secret
}

// Close shuts down the loopback proxy and waits for the server goroutine to exit.
func (p *Proxy) Close() error {
	var err error
	p.closeOnce.Do(func() {
		err = p.server.Close()
		<-p.done
	})
	return err
}

func (p *Proxy) newHandler(transport http.RoundTripper) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Origin") != "" || !isAllowedProxyHost(r.Host, p.addr) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if !proxyAuthorized(r, p.secret) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		if r.URL.Path == "/v1/models" || r.URL.Path == "/models" {
			p.serveModels(w, r)
			return
		}

		mappedPath, ok := mapProxyPath(r.URL.Path)
		if !ok {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}

		var (
			buffered  []byte
			retryable bool
			firstBody io.Reader
		)
		if r.Body != nil {
			chunk, err := io.ReadAll(io.LimitReader(r.Body, maxProxyRetryBodyBytes+1))
			if err != nil {
				http.Error(w, "failed to read request body", http.StatusBadRequest)
				return
			}
			if int64(len(chunk)) <= maxProxyRetryBodyBytes {
				buffered = chunk
				retryable = true
				firstBody = bytes.NewReader(buffered)
			} else {
				retryable = false
				firstBody = io.MultiReader(bytes.NewReader(chunk), r.Body)
			}
		} else {
			retryable = true
		}

		tok, err := p.tokens.Token(r.Context())
		if err != nil {
			writeTokenError(w, err)
			return
		}

		resp, err := p.roundTripUpstream(r, transport, tok, mappedPath, firstBody, retryable, int64(len(buffered)))
		if err != nil {
			if errors.Is(err, context.Canceled) {
				return
			}
			http.Error(w, "upstream gateway error", http.StatusBadGateway)
			return
		}

		if resp.StatusCode == http.StatusUnauthorized {
			p.tokens.Invalidate()
			if retryable {
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxErrorBodyBytes))
				_ = resp.Body.Close()

				freshTok, refreshErr := p.tokens.Refresh(r.Context())
				if refreshErr != nil {
					writeTokenError(w, refreshErr)
					return
				}

				retryResp, retryErr := p.roundTripUpstream(r, transport, freshTok, mappedPath, bytes.NewReader(buffered), true, int64(len(buffered)))
				if retryErr != nil {
					if errors.Is(retryErr, context.Canceled) {
						return
					}
					http.Error(w, "upstream gateway error", http.StatusBadGateway)
					return
				}
				resp = retryResp
			}
		}
		defer resp.Body.Close()

		copyHeaders(w.Header(), resp.Header)
		w.WriteHeader(resp.StatusCode)
		streamResponseBody(w, resp.Body)
	})
}

func (p *Proxy) serveModels(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	tok, err := p.tokens.Token(r.Context())
	if err != nil {
		writeTokenError(w, err)
		return
	}

	type modelEntry struct {
		ID          string `json:"id"`
		Object      string `json:"object"`
		Type        string `json:"type"`
		Created     int64  `json:"created"`
		OwnedBy     string `json:"owned_by"`
		DisplayName string `json:"display_name"`
	}
	data := make([]modelEntry, 0, len(tok.AllowedModels))
	for _, id := range tok.AllowedModels {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		data = append(data, modelEntry{
			ID:          id,
			Object:      "model",
			Type:        "model",
			Created:     0,
			OwnedBy:     "nullify-ai-gateway",
			DisplayName: id,
		})
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"object":   "list",
		"data":     data,
		"has_more": false,
	})
}

func (p *Proxy) roundTripUpstream(
	in *http.Request,
	transport http.RoundTripper,
	tok GatewayToken,
	mappedPath string,
	body io.Reader,
	knownLength bool,
	bodyLen int64,
) (*http.Response, error) {
	targetURL, err := url.Parse(strings.TrimSpace(tok.GatewayURL))
	if err != nil || targetURL.Scheme == "" || targetURL.Host == "" {
		return nil, fmt.Errorf("invalid gateway url")
	}

	outURL := *targetURL
	outURL.Path = joinGatewayPath(targetURL.Path, mappedPath)
	outURL.RawPath = ""
	outURL.RawQuery = in.URL.RawQuery

	var reqBody io.ReadCloser
	if body != nil {
		reqBody = io.NopCloser(body)
	}
	outReq, err := http.NewRequestWithContext(in.Context(), in.Method, outURL.String(), reqBody)
	if err != nil {
		return nil, err
	}
	if knownLength {
		outReq.ContentLength = bodyLen
	} else {
		outReq.ContentLength = in.ContentLength
	}

	copyHeaders(outReq.Header, in.Header)
	outReq.Header.Del("Authorization")
	outReq.Header.Del("X-Api-Key")
	outReq.Header.Set("Authorization", "Bearer "+tok.Token)
	outReq.Header.Set(usageSourceHeader, p.usageSource)
	return transport.RoundTrip(outReq)
}

func writeTokenError(w http.ResponseWriter, err error) {
	status := http.StatusBadGateway
	switch {
	case errors.Is(err, ErrUnauthorized):
		status = http.StatusUnauthorized
	case errors.Is(err, ErrForbidden):
		status = http.StatusForbidden
	case errors.Is(err, ErrUnavailable):
		status = http.StatusNotImplemented
	case errors.Is(err, ErrBudgetExceeded):
		status = http.StatusPaymentRequired
	case errors.Is(err, ErrRateLimited):
		status = http.StatusTooManyRequests
	}
	http.Error(w, err.Error(), status)
}

func streamResponseBody(w http.ResponseWriter, body io.Reader) {
	flusher, canFlush := w.(http.Flusher)
	buf := make([]byte, 32*1024)
	for {
		n, err := body.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return
			}
			if canFlush {
				flusher.Flush()
			}
		}
		if err != nil {
			return
		}
	}
}

var hopByHopHeaders = map[string]bool{
	"Connection":          true,
	"Keep-Alive":          true,
	"Proxy-Authenticate":  true,
	"Proxy-Authorization": true,
	"Te":                  true,
	"Trailer":             true,
	"Transfer-Encoding":   true,
	"Upgrade":             true,
}

func copyHeaders(dst, src http.Header) {
	connTokens := make(map[string]bool)
	for _, v := range src.Values("Connection") {
		for _, tok := range strings.Split(v, ",") {
			if t := textproto.CanonicalMIMEHeaderKey(strings.TrimSpace(tok)); t != "" {
				connTokens[t] = true
			}
		}
	}
	for k, vals := range src {
		canon := textproto.CanonicalMIMEHeaderKey(k)
		if hopByHopHeaders[canon] || connTokens[canon] {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func isAllowedProxyHost(reqHost, listenAddr string) bool {
	if reqHost == listenAddr {
		return true
	}
	reqH, reqPort, err := net.SplitHostPort(reqHost)
	if err != nil {
		return false
	}
	_, listenPort, err := net.SplitHostPort(listenAddr)
	if err != nil || reqPort != listenPort {
		return false
	}
	switch strings.ToLower(reqH) {
	case "127.0.0.1", "localhost", "::1":
		return true
	default:
		return false
	}
}

func proxyAuthorized(r *http.Request, secret string) bool {
	presented, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		presented = r.Header.Get("X-Api-Key")
	}
	return presented != "" && subtle.ConstantTimeCompare([]byte(presented), []byte(secret)) == 1
}

func mapProxyPath(path string) (string, bool) {
	switch path {
	case "/v1/messages", "/messages":
		return "/ai/v1/anthropic/v1/messages", true
	case "/v1/messages/count_tokens", "/messages/count_tokens":
		return "/ai/v1/anthropic/v1/messages/count_tokens", true
	case "/fireworks/v1/messages", "/v1/fireworks/v1/messages":
		return "/ai/v1/fireworks/v1/messages", true
	case "/v1/responses", "/responses":
		return "/ai/v1/openai/v1/responses", true
	case "/v1/chat/completions", "/chat/completions":
		return "/ai/v1/openai/v1/chat/completions", true
	default:
		return "", false
	}
}

func validateLoopbackAddr(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrNonLoopbackListen, err)
	}
	if host == "localhost" {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("%w: %q", ErrNonLoopbackListen, addr)
	}
	return nil
}

func joinGatewayPath(basePath, targetPath string) string {
	base := strings.TrimRight(basePath, "/")
	if strings.HasSuffix(base, "/ai/v1") && strings.HasPrefix(targetPath, "/ai/v1/") {
		targetPath = strings.TrimPrefix(targetPath, "/ai/v1")
	}
	if base == "" {
		if strings.HasPrefix(targetPath, "/") {
			return targetPath
		}
		return "/" + targetPath
	}
	return singleJoiningSlash(base, targetPath)
}

func singleJoiningSlash(a, b string) string {
	aslash := strings.HasSuffix(a, "/")
	bslash := strings.HasPrefix(b, "/")
	switch {
	case aslash && bslash:
		return a + b[1:]
	case !aslash && !bslash:
		return a + "/" + b
	default:
		return a + b
	}
}
