package daemon

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"

	"github.com/nullify-platform/cli/internal/agentbrowser"
	"github.com/nullify-platform/cli/internal/agentlink"
)

// browserMCPName is the name of the browser tools in claude-code.
const browserMCPName = "nullify-browser"

// guestBrowser is the browser that the agent of a sandbox guest and the
// people in its session share, and the MCP server that gives it to
// claude-code.
type guestBrowser struct {
	*agentbrowser.Browser
	url    string
	server *http.Server
}

// startGuestBrowser serves the browser tools on a loopback address. The path
// holds a random value, so a web page cannot guess it. Chromium starts on
// the first use.
func (s *Server) startGuestBrowser(chrome, localID string) (*guestBrowser, error) {
	return s.startBrowser(chrome, localID, s.chromeProfile, true)
}

func (s *Server) startBrowser(chrome, localID, profile string, guest bool) (*guestBrowser, error) {
	if err := s.admitResources(s.baseDir); err != nil {
		return nil, err
	}
	held := func() bool {
		sess, err := s.lookupSession(localID)
		return err == nil && sess.journal.Info().Controller != ""
	}
	browser := agentbrowser.New(agentbrowser.Options{Path: chrome, Profile: profile, Guest: guest, Held: held, Logf: func(m string) { s.logf("%s", m) }})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("listen for the browser tools: %w", err)
	}
	path := "/" + rand.Text() + "/mcp"
	mux := http.NewServeMux()
	mux.Handle(path, server.NewStreamableHTTPServer(browserMCP(browser), server.WithStateLess(true)))
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
			s.logf("the browser tools stopped: %v", err)
		}
	}()
	return &guestBrowser{Browser: browser, url: "http://" + ln.Addr().String() + path, server: srv}, nil
}

func (b *guestBrowser) stop() {
	_ = b.server.Close()
	b.Close()
}

func browserMCP(browser *agentbrowser.Browser) *server.MCPServer {
	srv := server.NewMCPServer(browserMCPName, "1")
	for _, t := range agentbrowser.Tools() {
		srv.AddTool(mcp.NewToolWithRawSchema(t.Name, t.Description, t.Schema), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			raw, err := json.Marshal(req.GetArguments())
			if err != nil {
				return mcp.NewToolResultError(err.Error()), nil
			}
			res, err := browser.Call(ctx, t.Name, raw)
			switch {
			case err != nil:
				return mcp.NewToolResultError(err.Error()), nil
			case res.PNG != nil:
				return mcp.NewToolResultImage(res.Text, base64.StdEncoding.EncodeToString(res.PNG), "image/png"), nil
			default:
				return mcp.NewToolResultText(res.Text), nil
			}
		})
	}
	return srv
}

// allowedBrowserTools are the browser tools that claude-code runs without
// asking the person.
func allowedBrowserTools() []string {
	var out []string
	for _, t := range agentbrowser.Tools() {
		if !t.Asks {
			out = append(out, "mcp__"+browserMCPName+"__"+t.Name)
		}
	}
	return out
}

func usesSessionBrowser(agent string) bool {
	return agent == "codex" || agent == "claude-code" || agent == AgentNullify
}

func (s *Server) sessionBrowser(id string) *guestBrowser {
	if s.browser != nil {
		return s.browser
	}
	v, _ := s.browsers.Load(id)
	browser, _ := v.(*guestBrowser)
	return browser
}

func (s *Server) stopSessionBrowser(id string) {
	if value, ok := s.browsers.LoadAndDelete(id); ok {
		value.(*guestBrowser).stop()
	}
}

// SessionBrowser returns the browser shared with this session's agent.
func (h *LinkHost) SessionBrowser(id string) (agentlink.SessionBrowser, error) {
	if _, err := h.own(id); err != nil {
		return nil, err
	}
	if browser := h.s.sessionBrowser(id); browser != nil {
		return browser, nil
	}
	return nil, nil
}
