package providerhome

import (
	"errors"
	"fmt"
	"sync"
)

// Pool counts the sessions that use each named login on one daemon.
type Pool struct {
	mu     sync.Mutex
	active map[string]int
	last   map[string]string
}

// ValidatePoolNames checks a configured pool without opening provider files.
func ValidatePoolNames(agent string, names []string) error {
	if agent != "claude-code" && agent != "codex" || len(names) == 0 {
		return errors.New("invalid subscription pool")
	}

	seen := make(map[string]bool, len(names))
	for _, name := range names {
		if name == "default" || name == "auto" || !validName.MatchString(name) || seen[name] {
			return fmt.Errorf("invalid or duplicate %s subscription profile", agent)
		}
		seen[name] = true
	}
	return nil
}

// Acquire selects a least-used profile, rotating ties in configuration order.
// Release the reservation after a failed start or when the session ends.
func (p *Pool) Acquire(agent string, names []string) (Home, func(), error) {
	if err := ValidatePoolNames(agent, names); err != nil {
		return Home{}, nil, err
	}
	homes := make([]Home, 0, len(names))
	for _, name := range names {
		home, err := resolve(agent, name)
		if err != nil {
			return Home{}, nil, err
		}
		homes = append(homes, home)
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	if p.active == nil {
		p.active = make(map[string]int)
		p.last = make(map[string]string)
	}
	start := 0
	for i, home := range homes {
		if home.Dir == p.last[agent] {
			start = (i + 1) % len(homes)
			break
		}
	}
	selected := homes[start]
	for i := 1; i < len(homes); i++ {
		candidate := homes[(start+i)%len(homes)]
		if p.active[candidate.Dir] < p.active[selected.Dir] {
			selected = candidate
		}
	}
	p.active[selected.Dir]++
	p.last[agent] = selected.Dir
	return selected, sync.OnceFunc(func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.active[selected.Dir]--
		if p.active[selected.Dir] == 0 {
			delete(p.active, selected.Dir)
		}
	}), nil
}
