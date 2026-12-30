package agentbrowser

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strconv"

	"github.com/nullify-platform/cli/internal/agentwire"
	"github.com/nullify-platform/cli/internal/cdp"
)

// PersonTab names a tab of a person: tab N of UserID.
type PersonTab struct{ UserID, N string }

// ErrPersonTab means that the agent cannot use the tab of a person.
var ErrPersonTab = errors.New("the tab belongs to a person")

// Tab is an open tab. Person is empty for a tab that no person opened.
type Tab struct {
	cdp.Page
	Person PersonTab
}

// Tabs returns the open tabs, in the order in which they opened, and the tab that the agent uses. It returns none,
// and does not start the browser, when the browser does not run.
func (b *Browser) Tabs(ctx context.Context) (tabs []Tab, agent string, running bool, err error) {
	run := b.running()
	if run == nil {
		return nil, "", false, nil
	}
	pages, people, err := run.pages(ctx)
	if err != nil {
		return nil, "", false, err
	}
	for _, p := range pages {
		tabs = append(tabs, Tab{Page: p, Person: people[p.ID]})
	}
	agent, _ = run.current()
	return tabs, agent, true, nil
}

// OpenPersonTab returns the page of a tab of a person and the DevTools port. It
// starts the browser and opens the tab when they do not exist. The tab has its
// own window, so it is drawn while the agent uses another one.
func (b *Browser) OpenPersonTab(ctx context.Context, tab PersonTab) (port int, page string, err error) {
	run, err := b.ensure(ctx)
	if err != nil {
		return 0, "", err
	}
	run.opening.Lock()
	defer run.opening.Unlock()
	pages, err := run.conn.Pages(ctx)
	if err != nil {
		return 0, "", err
	}
	for id, owner := range run.adopt(pages) {
		if owner == tab {
			return run.port, id, run.conn.Call(ctx, "", "Target.activateTarget", map[string]string{"targetId": id}, nil)
		}
	}
	run.order(pages)

	var opened struct {
		TargetID string `json:"targetId"`
	}
	if err := run.conn.Call(ctx, "", "Target.createTarget", map[string]any{"url": "about:blank", "newWindow": true}, &opened); err != nil {
		return 0, "", err
	}
	run.mu.Lock()
	run.people[opened.TargetID] = tab
	run.mu.Unlock()
	run.order([]cdp.Page{{ID: opened.TargetID}})
	return run.port, opened.TargetID, nil
}

// ClosePersonTab closes a tab of a person. It does nothing when the tab is not
// open.
func (b *Browser) ClosePersonTab(ctx context.Context, tab PersonTab) error {
	run := b.running()
	if run == nil {
		return nil
	}
	run.mu.Lock()
	page := ""
	for id, owner := range run.people {
		if owner == tab {
			page = id
		}
	}
	if page != "" {
		run.people[page] = PersonTab{UserID: tab.UserID}
	}
	run.mu.Unlock()
	if page == "" {
		return nil
	}
	return run.conn.Call(ctx, "", "Target.closeTarget", map[string]string{"targetId": page}, nil)
}

func (b *Browser) running() *instance {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.run == nil {
		return nil
	}
	select {
	case <-b.run.exited:
		return nil
	case <-b.run.conn.Closed():
		return nil
	default:
		return b.run
	}
}

// pages returns the open tabs and the owner of each tab of a person. It waits
// for a tab that opens now, because that one has no owner yet.
func (r *instance) pages(ctx context.Context) ([]cdp.Page, map[string]PersonTab, error) {
	r.opening.Lock()
	defer r.opening.Unlock()
	pages, err := r.conn.Pages(ctx)
	if err != nil {
		return nil, nil, err
	}
	people := r.adopt(pages)
	r.order(pages)
	return pages, people, nil
}

// order sorts pages by the time at which they opened. The list of Chrome has the
// tab that was used last first, so tabs that are new to it count from its end.
func (r *instance) order(pages []cdp.Page) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, p := range slices.Backward(pages) {
		if _, known := r.opened[p.ID]; !known {
			r.places++
			r.opened[p.ID] = r.places
		}
	}
	slices.SortFunc(pages, func(a, b cdp.Page) int { return r.opened[a.ID] - r.opened[b.ID] })
}

// adopt returns the owner of each tab of a person. It gives a tab that the page
// of a person opened, such as a sign-in window, the next free number of that
// person, or no number when none is free. It forgets the tabs that closed.
func (r *instance) adopt(pages []cdp.Page) map[string]PersonTab {
	r.mu.Lock()
	defer r.mu.Unlock()
	for range pages {
		for _, p := range pages {
			opener, fromPerson := r.people[p.OpenerID]
			if _, known := r.people[p.ID]; fromPerson && !known && p.ID != r.page {
				r.people[p.ID] = PersonTab{UserID: opener.UserID, N: r.freeNumber(opener.UserID)}
			}
		}
	}
	maps.DeleteFunc(r.people, func(id string, _ PersonTab) bool {
		return !slices.ContainsFunc(pages, func(p cdp.Page) bool { return p.ID == id })
	})
	return maps.Clone(r.people)
}

func (r *instance) freeNumber(userID string) string {
	used := map[PersonTab]bool{}
	for _, tab := range r.people {
		used[tab] = true
	}
	for n := range agentwire.MaxTabsPerPerson {
		if tab := strconv.Itoa(n + 1); !used[PersonTab{UserID: userID, N: tab}] {
			return tab
		}
	}
	return ""
}
