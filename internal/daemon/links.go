package daemon

import (
	"context"
	"fmt"
	"path/filepath"
	"sync"
	"time"

	"github.com/nullify-platform/cli/internal/agentlink"
)

const enrolmentScanInterval = 15 * time.Second

// LinkSupervisor runs one agent link for each enrolment of this machine and
// follows enrolments that `nullify agent enroll` and `unenroll` change while
// the daemon runs.
type LinkSupervisor struct {
	srv       *Server
	store     agentlink.Store
	userAgent string
	cdp       agentlink.CDPLauncher
	logf      func(string)

	mu    sync.Mutex
	links map[string]*runningLink
}

type runningLink struct {
	link   *agentlink.Link
	token  string
	cancel context.CancelFunc
	done   chan struct{}
}

// NewLinkSupervisor returns a supervisor for the daemon srv.
func NewLinkSupervisor(srv *Server, store agentlink.Store, userAgent string, cdp agentlink.CDPLauncher, logf func(string)) *LinkSupervisor {
	return &LinkSupervisor{srv: srv, store: store, userAgent: userAgent, cdp: cdp, logf: logf, links: map[string]*runningLink{}}
}

// Run starts and stops links as enrolments change until ctx ends.
func (sup *LinkSupervisor) Run(ctx context.Context) {
	sup.srv.SetChangeObserver(func(string) { sup.wakeAll() })
	defer sup.srv.SetChangeObserver(nil)

	t := time.NewTicker(enrolmentScanInterval)
	defer t.Stop()
	for {
		sup.scan(ctx)
		select {
		case <-ctx.Done():
			sup.stopAll()
			return
		case <-t.C:
		}
	}
}

func (sup *LinkSupervisor) scan(ctx context.Context) {
	enrolments, err := sup.store.List()
	if err != nil {
		sup.logf(fmt.Sprintf("agent link: read enrolments: %v", err))
		return
	}
	want := map[string]agentlink.Enrolment{}
	for _, e := range enrolments {
		want[e.Instance] = e
	}

	var toStop []*runningLink
	sup.mu.Lock()
	for key, rl := range sup.links {
		if e, ok := want[key]; !ok || e.HostID != rl.link.State().HostID || (e.Token != rl.token && finished(rl)) {
			delete(sup.links, key)
			toStop = append(toStop, rl)
		}
	}
	sup.mu.Unlock()

	for _, rl := range toStop {
		rl.cancel()
		<-rl.done
	}
	if ctx.Err() != nil {
		return
	}

	sup.mu.Lock()
	defer sup.mu.Unlock()
	for key, e := range want {
		if _, ok := sup.links[key]; ok {
			continue
		}
		creds := agentlink.NewCredentials(sup.store, agentlink.NewAPI(e.Instance, sup.userAgent), e)
		statePath := ""
		if base := sup.srv.BaseDir(); base != "" {
			statePath = filepath.Join(base, "link-state-"+e.HostID+".json")
		}
		link := agentlink.New(agentlink.Options{
			Creds:     creds,
			Local:     NewLinkHost(sup.srv, sup.store, e.Instance, sup.defaultInstance),
			Config:    sup.store.LoadConfig,
			Logf:      sup.logf,
			CDP:       sup.cdp,
			StatePath: statePath,
		})
		lctx, cancel := context.WithCancel(ctx)
		rl := &runningLink{link: link, token: e.Token, cancel: cancel, done: make(chan struct{})}
		sup.links[key] = rl
		go func() {
			defer close(rl.done)
			_ = link.Run(lctx)
		}()
	}
}

// defaultInstance returns the instance that gets the sessions the user
// starts on this machine, or "" when none does.
func (sup *LinkSupervisor) defaultInstance() string {
	cfg, err := sup.store.LoadConfig()
	if err != nil {
		sup.logf(fmt.Sprintf("agent link: read agent config: %v", err))
		return ""
	}
	enrolments, err := sup.store.List()
	if err != nil {
		sup.logf(fmt.Sprintf("agent link: read enrolments: %v", err))
		return ""
	}
	return agentlink.DefaultInstance(cfg, enrolments)
}

func finished(rl *runningLink) bool {
	select {
	case <-rl.done:
		return true
	default:
		return false
	}
}

func (sup *LinkSupervisor) wakeAll() {
	sup.mu.Lock()
	defer sup.mu.Unlock()
	for _, rl := range sup.links {
		rl.link.Wake()
	}
}

func (sup *LinkSupervisor) stopAll() {
	sup.mu.Lock()
	toStop := make([]*runningLink, 0, len(sup.links))
	for key, rl := range sup.links {
		delete(sup.links, key)
		toStop = append(toStop, rl)
	}
	sup.mu.Unlock()

	for _, rl := range toStop {
		rl.cancel()
		<-rl.done
	}
}

// States returns the state of every link.
func (sup *LinkSupervisor) States() []agentlink.State {
	sup.mu.Lock()
	defer sup.mu.Unlock()
	out := make([]agentlink.State, 0, len(sup.links))
	for _, rl := range sup.links {
		out = append(out, rl.link.State())
	}
	return out
}

// AgentStatus reports the enrolments of this machine and the state of each
// link the daemon runs.
func (s *Server) AgentStatus() AgentStatusResponse {
	resp := AgentStatusResponse{Enrolments: []EnrolmentView{}, Links: []agentlink.State{}, Host: s.HostStatus()}
	s.mu.RLock()
	sup := s.links
	s.mu.RUnlock()
	if sup == nil {
		return resp
	}
	enrolments, err := sup.store.List()
	if err != nil {
		s.logf("agent status: read enrolments: %v", err)
	}
	for _, e := range enrolments {
		resp.Enrolments = append(resp.Enrolments, EnrolmentView{Instance: e.Instance, HostID: e.HostID, Kind: e.Kind, ExpiresAt: e.ExpiresAt})
	}
	resp.Enrolled = len(resp.Enrolments) > 0
	resp.Links = sup.States()
	return resp
}

// StartAgentLinks runs the agent links of this machine's enrolments until ctx
// ends.
func (s *Server) StartAgentLinks(ctx context.Context, store agentlink.Store, userAgent string, cdp agentlink.CDPLauncher) {
	sup := NewLinkSupervisor(s, store, userAgent, cdp, func(m string) { s.logf("%s", m) })
	s.mu.Lock()
	s.links = sup
	s.mu.Unlock()
	go sup.Run(ctx)
}
