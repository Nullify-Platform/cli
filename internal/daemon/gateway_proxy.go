package daemon

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/textproto"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/nullify-platform/cli/internal/gatewayclient"
)

const (
	maxGatewayProxyRetryBody    = 10 << 20
	maxUnixSocketPathLen        = 100
	defaultSessionTokenRenewMin = time.Minute
)

// HostGatewayToken is a short-lived session-scoped gateway JWT minted for an
// enrolled host session.
type HostGatewayToken struct {
	TenantID  string
	Token     string
	ExpiresAt time.Time
	BaseURL   string
}

// GatewayUpstream configures how per-session Unix socket proxies authenticate
// and forward agent CLI requests to the tenant Nullify API.
type GatewayUpstream struct {
	// BaseURL is the tenant API base URL (for example "https://acme.nullify.ai").
	BaseURL string
	// Token returns a current OAuth/PAT bearer token for upstream API calls.
	Token func(ctx context.Context) (string, error)
	// Refresh forces a token refresh after an upstream 401. Optional.
	Refresh func(ctx context.Context) (string, error)
	// MintSessionToken mints a short-lived session-scoped gateway JWT for an
	// enrolled host session. It is the only credential source for linked sessions.
	MintSessionToken func(ctx context.Context, linkInstance, remoteID string) (HostGatewayToken, error)
	// HasHostAuth reports whether host enrolment credentials are available so
	// sessions without personal credentials still expose gateway.sock. Optional.
	HasHostAuth func() bool
	// QueryParams are optional default query parameters (such as githubOwnerId).
	QueryParams map[string]string
	// Transport is the upstream HTTP RoundTripper. Defaults to http.DefaultTransport.
	Transport http.RoundTripper
	// UserAgent overrides the User-Agent header sent upstream when absent.
	UserAgent string
	// Now overrides the clock used for cached session token expiry checks.
	Now func() time.Time
	// RenewSkew is how long before ExpiresAt a cached session token is renewed.
	// Defaults to 1 minute so a 5-minute JWT renews before expiry.
	RenewSkew time.Duration
}

// sessionGatewayProxy serves HTTP over a per-session 0600 Unix domain socket
// (gateway.sock inside the session's 0700 directory) and injects either the
// user's refreshing OAuth/PAT token or a cached auto-renewing session-scoped
// host gateway JWT plus X-Nullify-Agent-Session toward the tenant API.
type sessionGatewayProxy struct {
	sockPath       string
	tempDir        string
	upstream       *GatewayUpstream
	transport      http.RoundTripper
	ownedTransport *http.Transport
	sessionMeta    func() (remoteID, linkInstance string)
	now            func() time.Time
	renewSkew      time.Duration
	server         *http.Server
	done           chan struct{}
	closeOnce      sync.Once

	tokMu     sync.Mutex
	cachedTok HostGatewayToken
	bound     gatewayBinding
}

func startSessionGatewayProxy(sessionDir string, upstream *GatewayUpstream, sessionMeta func() (remoteID, linkInstance string)) (*sessionGatewayProxy, error) {
	if upstream == nil {
		return nil, nil
	}
	var initialRemote, initialInstance string
	if sessionMeta != nil {
		initialRemote, initialInstance = sessionMeta()
	}
	hasPersonal := strings.TrimSpace(upstream.BaseURL) != "" && upstream.Token != nil
	hasHost := upstream.MintSessionToken != nil && (upstream.HasHostAuth == nil || upstream.HasHostAuth() || strings.TrimSpace(initialRemote) != "" || strings.TrimSpace(initialInstance) != "")
	if !hasPersonal && !hasHost {
		return nil, nil
	}
	if base := strings.TrimSpace(upstream.BaseURL); base != "" {
		if _, err := url.Parse(base); err != nil {
			return nil, fmt.Errorf("parse gateway upstream url: %w", err)
		}
	}
	if err := os.MkdirAll(sessionDir, journalDirPerm); err != nil {
		return nil, fmt.Errorf("create session directory for gateway socket: %w", err)
	}
	if err := os.Chmod(sessionDir, journalDirPerm); err != nil {
		return nil, fmt.Errorf("chmod session directory for gateway socket: %w", err)
	}

	sockPath := filepath.Join(sessionDir, "gateway.sock")
	var tempDir string
	if len(sockPath) > maxUnixSocketPathLen {
		d, err := os.MkdirTemp("", "nlgw-*")
		if err != nil {
			return nil, fmt.Errorf("create short gateway socket dir: %w", err)
		}
		if err := os.Chmod(d, journalDirPerm); err != nil {
			_ = os.RemoveAll(d)
			return nil, fmt.Errorf("chmod short gateway socket dir: %w", err)
		}
		tempDir = d
		sockPath = filepath.Join(d, "gateway.sock")
	}
	_ = os.Remove(sockPath)

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		if tempDir != "" {
			_ = os.RemoveAll(tempDir)
		}
		return nil, fmt.Errorf("listen on session gateway socket %s: %w", sockPath, err)
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(sockPath)
		if tempDir != "" {
			_ = os.RemoveAll(tempDir)
		}
		return nil, fmt.Errorf("chmod session gateway socket %s: %w", sockPath, err)
	}

	var ownedTransport *http.Transport
	tr := upstream.Transport
	if tr == nil {
		cloned := http.DefaultTransport.(*http.Transport).Clone()
		cloned.ForceAttemptHTTP2 = true
		cloned.ResponseHeaderTimeout = 2 * time.Minute
		tr = cloned
		ownedTransport = cloned
	}
	nowFn := upstream.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	renewSkew := upstream.RenewSkew
	if renewSkew <= 0 {
		renewSkew = defaultSessionTokenRenewMin
	}

	p := &sessionGatewayProxy{
		sockPath:       sockPath,
		tempDir:        tempDir,
		upstream:       upstream,
		transport:      tr,
		ownedTransport: ownedTransport,
		sessionMeta:    sessionMeta,
		bound:          gatewayBinding{remoteID: initialRemote, instance: initialInstance},
		now:            nowFn,
		renewSkew:      renewSkew,
		done:           make(chan struct{}),
	}
	p.server = &http.Server{
		Handler:           http.HandlerFunc(p.serveHTTP),
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	go func() {
		defer close(p.done)
		_ = p.server.Serve(ln)
	}()
	return p, nil
}

func (p *sessionGatewayProxy) SocketPath() string {
	if p == nil {
		return ""
	}
	return p.sockPath
}

func (p *sessionGatewayProxy) Close() {
	if p == nil {
		return
	}
	p.closeOnce.Do(func() {
		_ = p.server.Close()
		<-p.done
		if p.ownedTransport != nil {
			p.ownedTransport.CloseIdleConnections()
		}
		_ = os.Remove(p.sockPath)
		if p.tempDir != "" {
			_ = os.RemoveAll(p.tempDir)
		}
	})
}

func (p *sessionGatewayProxy) serveHTTP(w http.ResponseWriter, r *http.Request) {
	binding, ok := p.binding()
	sessionRequest := r.Method == http.MethodPost && r.URL.EscapedPath() == gatewayclient.MCPPath && r.URL.RawQuery == "" && !r.URL.IsAbs()
	if !ok || (binding.linked() && !sessionRequest) || (!binding.linked() && r.URL.Path == gatewayclient.MCPPath) {
		http.Error(w, "gateway request outside session scope", http.StatusForbidden)
		return
	}
	var (
		buffered  []byte
		retryable bool
		firstBody io.Reader
	)
	if r.Body != nil {
		chunk, err := io.ReadAll(io.LimitReader(r.Body, maxGatewayProxyRetryBody+1))
		if err != nil {
			http.Error(w, "failed to read request body", http.StatusBadRequest)
			return
		}
		if int64(len(chunk)) <= maxGatewayProxyRetryBody {
			buffered = chunk
			retryable = true
			firstBody = bytes.NewReader(buffered)
		} else {
			firstBody = io.MultiReader(bytes.NewReader(chunk), r.Body)
		}
	} else {
		retryable = true
	}

	auth, err := p.resolveAuth(r.Context(), binding, false)
	if err != nil {
		http.Error(w, "gateway auth unavailable", http.StatusBadGateway)
		return
	}

	resp, err := p.forward(r, binding, auth, firstBody, retryable, int64(len(buffered)))
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return
		}
		http.Error(w, "upstream gateway error", http.StatusBadGateway)
		return
	}

	canRefresh := binding.linked() || p.upstream.Refresh != nil
	if resp.StatusCode == http.StatusUnauthorized && retryable && canRefresh {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		_ = resp.Body.Close()

		fresh, rerr := p.resolveAuth(r.Context(), binding, true)
		if rerr != nil {
			http.Error(w, "gateway auth refresh failed", http.StatusUnauthorized)
			return
		}
		retryResp, retryErr := p.forward(r, binding, fresh, bytes.NewReader(buffered), true, int64(len(buffered)))
		if retryErr != nil {
			if errors.Is(retryErr, context.Canceled) {
				return
			}
			http.Error(w, "upstream gateway error", http.StatusBadGateway)
			return
		}
		resp = retryResp
	}
	defer func() { _ = resp.Body.Close() }()

	copyGatewayHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	flusher, canFlush := w.(http.Flusher)
	buf := make([]byte, 32<<10)
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return
			}
			if canFlush {
				flusher.Flush()
			}
		}
		if rerr != nil {
			return
		}
	}
}

type gatewayBinding struct {
	remoteID string
	instance string
}

func (b gatewayBinding) linked() bool { return b.remoteID != "" || b.instance != "" }

func (p *sessionGatewayProxy) binding() (gatewayBinding, bool) {
	var current gatewayBinding
	if p.sessionMeta != nil {
		current.remoteID, current.instance = p.sessionMeta()
	}
	p.tokMu.Lock()
	defer p.tokMu.Unlock()
	if !p.bound.linked() && current.linked() {
		p.bound = current
	}
	return current, current == p.bound
}

func (p *sessionGatewayProxy) resolveAuth(ctx context.Context, b gatewayBinding, forceRefresh bool) (HostGatewayToken, error) {
	if !b.linked() {
		provider := p.upstream.Token
		if forceRefresh {
			provider = p.upstream.Refresh
		}
		if provider == nil || p.upstream.BaseURL == "" {
			return HostGatewayToken{}, errors.New("no local gateway credentials")
		}
		tok, err := provider(ctx)
		if err != nil {
			return HostGatewayToken{}, err
		}
		if strings.TrimSpace(tok) == "" {
			return HostGatewayToken{}, errors.New("empty gateway token")
		}
		return HostGatewayToken{Token: tok, BaseURL: p.upstream.BaseURL}, nil
	}
	if p.upstream.MintSessionToken == nil || strings.TrimSpace(b.remoteID) == "" || strings.TrimSpace(b.instance) == "" {
		return HostGatewayToken{}, errors.New("host gateway needs an enrolled session")
	}

	p.tokMu.Lock()
	defer p.tokMu.Unlock()
	if !forceRefresh && p.now().Add(p.renewSkew).Before(p.cachedTok.ExpiresAt) {
		return p.cachedTok, nil
	}
	minted, err := p.upstream.MintSessionToken(ctx, b.instance, b.remoteID)
	if err != nil {
		return HostGatewayToken{}, err
	}
	if minted.BaseURL == "" || minted.TenantID == "" || strings.TrimSpace(minted.Token) == "" || !minted.ExpiresAt.After(p.now()) {
		return HostGatewayToken{}, errors.New("incomplete host gateway token")
	}
	if p.cachedTok.Token != "" && (p.cachedTok.TenantID != minted.TenantID || p.cachedTok.BaseURL != minted.BaseURL) {
		return HostGatewayToken{}, errors.New("gateway scope changed")
	}
	p.cachedTok = minted
	return minted, nil
}

func (p *sessionGatewayProxy) forward(in *http.Request, b gatewayBinding, auth HostGatewayToken, body io.Reader, knownLen bool, bodyLen int64) (*http.Response, error) {
	if now, ok := p.binding(); !ok || now != b {
		return nil, errors.New("gateway binding changed")
	}
	baseURL := auth.BaseURL
	base, err := url.Parse(strings.TrimRight(strings.TrimSpace(baseURL), "/"))
	if err != nil || base.Scheme == "" || base.Host == "" {
		return nil, errors.New("invalid upstream base url")
	}
	outURL := *base
	reqPath := in.URL.Path
	if !strings.HasPrefix(reqPath, "/") {
		reqPath = "/" + reqPath
	}
	outURL.Path = strings.TrimRight(base.Path, "/") + reqPath
	outURL.RawPath = ""

	q := in.URL.Query()
	if b.linked() {
		q.Set("tenantId", auth.TenantID)
	} else {
		for k, v := range p.upstream.QueryParams {
			if q.Get(k) == "" {
				q.Set(k, v)
			}
		}
	}
	outURL.RawQuery = q.Encode()

	var reqBody io.ReadCloser
	if body != nil {
		reqBody = io.NopCloser(body)
	}
	outReq, err := http.NewRequestWithContext(in.Context(), in.Method, outURL.String(), reqBody)
	if err != nil {
		return nil, err
	}
	if knownLen {
		outReq.ContentLength = bodyLen
	} else {
		outReq.ContentLength = in.ContentLength
	}

	if b.linked() {
		for _, key := range []string{"Content-Type", "Accept", "Mcp-Session-Id", "MCP-Protocol-Version", "X-Nullify-Approval-Id"} {
			if value := in.Header.Get(key); value != "" {
				outReq.Header.Set(key, value)
			}
		}
		outReq.Header.Set(gatewayclient.SessionHeader, b.remoteID)
	} else {
		copyGatewayHeaders(outReq.Header, in.Header)
		outReq.Header.Del("Cookie")
		outReq.Header.Del(gatewayclient.SessionHeader)
	}
	outReq.Header.Set("Authorization", "Bearer "+auth.Token)
	if outReq.Header.Get("User-Agent") == "" && p.upstream.UserAgent != "" {
		outReq.Header.Set("User-Agent", p.upstream.UserAgent)
	}
	return p.transport.RoundTrip(outReq)
}

var gatewayHopByHop = map[string]bool{
	"Connection":          true,
	"Keep-Alive":          true,
	"Proxy-Authenticate":  true,
	"Proxy-Authorization": true,
	"Te":                  true,
	"Trailer":             true,
	"Transfer-Encoding":   true,
	"Upgrade":             true,
}

func copyGatewayHeaders(dst, src http.Header) {
	connTokens := map[string]bool{}
	for _, v := range src.Values("Connection") {
		for _, tok := range strings.Split(v, ",") {
			if t := textproto.CanonicalMIMEHeaderKey(strings.TrimSpace(tok)); t != "" {
				connTokens[t] = true
			}
		}
	}
	for k, vals := range src {
		canon := textproto.CanonicalMIMEHeaderKey(k)
		if gatewayHopByHop[canon] || connTokens[canon] {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}
