package gateway

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"time"
)

// ProxyConfig configures the loopback AI Gateway reverse proxy.
type ProxyConfig struct {
	// Tokens mints and refreshes upstream Nullify AI Gateway JWTs.
	Tokens *TokenManager
	// ListenAddr defaults to "127.0.0.1:0". Non-loopback addresses are rejected.
	ListenAddr string
	// Transport is the upstream HTTP RoundTripper. Defaults to an HTTP/2-capable transport.
	Transport http.RoundTripper
}

// Proxy exposes a loopback-only HTTP proxy authenticated with a random per-process
// secret. It strips the local secret, attaches a fresh Nullify AI Gateway JWT from
// TokenManager, and streams responses without buffering.
type Proxy struct {
	addr      string
	secret    string
	tokens    *TokenManager
	server    *http.Server
	done      chan struct{}
	closeOnce sync.Once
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

	p := &Proxy{
		addr:   listener.Addr().String(),
		secret: secret,
		tokens: cfg.Tokens,
		done:   make(chan struct{}),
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
// Raw Nullify user tokens and gateway JWTs are never placed in child environments.
func (p *Proxy) EnvForChild(provider string) map[string]string {
	env := make(map[string]string)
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
	type upstreamCtxKey struct{}
	type upstreamTarget struct {
		targetURL *url.URL
		path      string
		token     string
	}

	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			ut := pr.In.Context().Value(upstreamCtxKey{}).(upstreamTarget)
			pr.SetURL(ut.targetURL)
			pr.Out.URL.Path = joinGatewayPath(ut.targetURL.Path, ut.path)
			pr.Out.URL.RawPath = ""
			pr.Out.URL.RawQuery = pr.In.URL.RawQuery
			pr.Out.Header.Del("Authorization")
			pr.Out.Header.Del("X-Api-Key")
			pr.Out.Header.Set("Authorization", "Bearer "+ut.token)
		},
		Transport:     transport,
		FlushInterval: -1,
		ModifyResponse: func(resp *http.Response) error {
			if resp.StatusCode == http.StatusUnauthorized {
				p.tokens.Invalidate()
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if errors.Is(err, context.Canceled) {
				return
			}
			http.Error(w, "upstream gateway error", http.StatusBadGateway)
		},
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Origin") != "" || r.Host != p.addr {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if !proxyAuthorized(r, p.secret) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		mappedPath, ok := mapProxyPath(r.URL.Path)
		if !ok {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}

		tok, err := p.tokens.Token(r.Context())
		if err != nil {
			status := http.StatusBadGateway
			if errors.Is(err, ErrUnauthorized) {
				status = http.StatusUnauthorized
			} else if errors.Is(err, ErrBudgetExceeded) {
				status = http.StatusPaymentRequired
			} else if errors.Is(err, ErrRateLimited) {
				status = http.StatusTooManyRequests
			}
			http.Error(w, err.Error(), status)
			return
		}

		targetURL, err := url.Parse(strings.TrimSpace(tok.GatewayURL))
		if err != nil || targetURL.Scheme == "" || targetURL.Host == "" {
			http.Error(w, "invalid gateway url", http.StatusBadGateway)
			return
		}

		ctx := context.WithValue(r.Context(), upstreamCtxKey{}, upstreamTarget{
			targetURL: targetURL,
			path:      mappedPath,
			token:     tok.Token,
		})
		rp.ServeHTTP(w, r.WithContext(ctx))
	})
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
