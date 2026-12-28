package daemon

import (
	"bytes"
	"cmp"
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
// enrolled host session when personal user credentials are not present.
type HostGatewayToken struct {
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
	// enrolled host session when personal Token is absent or fails.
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

	tokMu          sync.Mutex
	cachedTok      HostGatewayToken
	cachedRemoteID string
	cachedInstance string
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

	tok, baseURL, usedSessionTok, err := p.resolveAuth(r.Context(), false)
	if err != nil {
		http.Error(w, "gateway auth unavailable", http.StatusBadGateway)
		return
	}

	resp, err := p.forward(r, baseURL, tok, firstBody, retryable, int64(len(buffered)))
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return
		}
		http.Error(w, "upstream gateway error", http.StatusBadGateway)
		return
	}

	canRefresh := usedSessionTok || p.upstream.Refresh != nil || p.upstream.MintSessionToken != nil
	if resp.StatusCode == http.StatusUnauthorized && retryable && canRefresh {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		_ = resp.Body.Close()

		fresh, freshBaseURL, _, rerr := p.resolveAuth(r.Context(), true)
		if rerr != nil {
			http.Error(w, "gateway auth refresh failed", http.StatusUnauthorized)
			return
		}
		retryResp, retryErr := p.forward(r, freshBaseURL, fresh, bytes.NewReader(buffered), true, int64(len(buffered)))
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

func (p *sessionGatewayProxy) resolveAuth(ctx context.Context, forceRefresh bool) (token, baseURL string, usedSessionTok bool, err error) {
	if p.upstream.Token != nil && strings.TrimSpace(p.upstream.BaseURL) != "" {
		if forceRefresh {
			if p.upstream.Refresh != nil {
				tok, rerr := p.upstream.Refresh(ctx)
				if rerr == nil && strings.TrimSpace(tok) != "" {
					return tok, strings.TrimSpace(p.upstream.BaseURL), false, nil
				}
				if p.upstream.MintSessionToken == nil {
					if rerr != nil {
						return "", "", false, rerr
					}
					return "", "", false, errors.New("empty refreshed gateway token")
				}
			}
		} else {
			tok, terr := p.upstream.Token(ctx)
			if terr == nil && strings.TrimSpace(tok) != "" {
				return tok, strings.TrimSpace(p.upstream.BaseURL), false, nil
			}
			if p.upstream.MintSessionToken == nil {
				if terr != nil {
					return "", "", false, terr
				}
				return "", "", false, errors.New("empty gateway token")
			}
		}
	}

	if p.upstream.MintSessionToken == nil {
		return "", "", false, errors.New("no gateway token provider configured")
	}
	var remoteID, linkInstance string
	if p.sessionMeta != nil {
		remoteID, linkInstance = p.sessionMeta()
	}
	remoteID = strings.TrimSpace(remoteID)
	linkInstance = strings.TrimSpace(linkInstance)
	if remoteID == "" {
		return "", "", true, errors.New("session has no remoteId for host gateway token")
	}

	p.tokMu.Lock()
	defer p.tokMu.Unlock()
	if !forceRefresh &&
		p.cachedRemoteID == remoteID &&
		p.cachedInstance == linkInstance &&
		strings.TrimSpace(p.cachedTok.Token) != "" &&
		!p.cachedTok.ExpiresAt.IsZero() &&
		p.now().Add(p.renewSkew).Before(p.cachedTok.ExpiresAt) {
		base := cmp.Or(strings.TrimSpace(p.cachedTok.BaseURL), strings.TrimSpace(p.upstream.BaseURL))
		return p.cachedTok.Token, base, true, nil
	}

	minted, merr := p.upstream.MintSessionToken(ctx, linkInstance, remoteID)
	if merr != nil {
		return "", "", true, merr
	}
	if strings.TrimSpace(minted.Token) == "" {
		return "", "", true, errors.New("minted empty host gateway token")
	}
	base := cmp.Or(strings.TrimSpace(minted.BaseURL), strings.TrimSpace(p.upstream.BaseURL))
	if base == "" {
		return "", "", true, errors.New("host gateway token missing upstream base url")
	}
	p.cachedTok = minted
	p.cachedRemoteID = remoteID
	p.cachedInstance = linkInstance
	return minted.Token, base, true, nil
}

func (p *sessionGatewayProxy) forward(in *http.Request, baseURL, token string, body io.Reader, knownLen bool, bodyLen int64) (*http.Response, error) {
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
	for k, v := range p.upstream.QueryParams {
		if q.Get(k) == "" {
			q.Set(k, v)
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

	copyGatewayHeaders(outReq.Header, in.Header)
	outReq.Header.Del("Authorization")
	outReq.Header.Del("Cookie")
	outReq.Header.Del(gatewayclient.SessionHeader)
	if token != "" {
		outReq.Header.Set("Authorization", "Bearer "+token)
	}
	if p.sessionMeta != nil {
		if rid, _ := p.sessionMeta(); strings.TrimSpace(rid) != "" {
			outReq.Header.Set(gatewayclient.SessionHeader, strings.TrimSpace(rid))
		}
	}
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
