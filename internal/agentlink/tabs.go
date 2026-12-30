package agentlink

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/nullify-platform/cli/internal/agentwire"
	"github.com/nullify-platform/cli/internal/cdp"
)

func (sc *screencast) activePage() string {
	sc.mu.Lock()
	defer sc.mu.Unlock()
	return sc.page
}

func (sc *screencast) emitResult(method string, result any) {
	raw := mustRaw(map[string]any{"method": method, "result": result})
	if len(raw) <= agentwire.MaxCDPFrameBytes {
		sc.emit(raw)
	}
}

func (sc *screencast) applyInput(ctx context.Context, in browserInput) error {
	switch in.method {
	case "Target.getTargets", "Target.createTarget", "Target.closeTarget", "Target.activateTarget":
		return sc.tabInput(ctx, in)
	case "Page.getNavigationHistory":
		var result struct {
			CurrentIndex int `json:"currentIndex"`
			Entries      []struct {
				ID    int    `json:"id"`
				URL   string `json:"url"`
				Title string `json:"title"`
			} `json:"entries"`
		}
		if err := sc.conn.Call(ctx, sc.current(), in.method, nil, &result); err != nil {
			return err
		}
		for i := range result.Entries {
			entry := &result.Entries[i]
			entry.Title = clipLabel(entry.Title, 128)
			entry.URL = clipLabel(entry.URL, 384)
		}
		sc.emitResult(in.method, result)
		return nil
	case "Page.reload":
		in.params = nil
	}
	return sc.conn.Call(ctx, sc.current(), in.method, in.params, nil)
}

func clipLabel(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	return strings.ToValidUTF8(s[:limit], "")
}

func (sc *screencast) createTab(ctx context.Context, url string) (string, error) {
	var tab struct {
		ID string `json:"targetId"`
	}
	err := sc.conn.Call(ctx, "", "Target.createTarget", map[string]string{"url": url}, &tab)
	return tab.ID, err
}

func (sc *screencast) selectTab(ctx context.Context, id string) error {
	if sc.browser != nil {
		if err := sc.browser.SelectPage(ctx, id); err != nil {
			return err
		}
	} else if err := sc.conn.Call(ctx, "", "Target.activateTarget", map[string]string{"targetId": id}, nil); err != nil {
		return err
	}
	if id == sc.activePage() {
		return nil
	}
	return sc.show(ctx, id)
}

func (sc *screencast) tabInput(ctx context.Context, in browserInput) error {
	pages, err := sc.conn.Pages(ctx)
	if err != nil {
		return err
	}
	switch in.method {
	case "Target.createTarget":
		id, err := sc.createTab(ctx, in.params.(string))
		if err != nil {
			return err
		}
		if err := sc.selectTab(ctx, id); err != nil {
			return err
		}
	case "Target.activateTarget", "Target.closeTarget":
		id := in.params.(string)
		i := slices.IndexFunc(pages, func(p cdp.Page) bool { return p.ID == id })
		if i < 0 {
			break
		}
		if in.method == "Target.activateTarget" {
			if err := sc.selectTab(ctx, id); err != nil {
				return err
			}
			break
		}
		if sc.activePage() == id || len(pages) == 1 {
			next := pages[(i+1)%len(pages)].ID
			if next == id {
				next, err = sc.createTab(ctx, "about:blank")
				if err != nil {
					return err
				}
			}
			if err := sc.selectTab(ctx, next); err != nil {
				return err
			}
		}
		if err := sc.conn.Call(ctx, "", in.method, map[string]string{"targetId": id}, nil); err != nil {
			return err
		}
	}
	for in.method != "Target.getTargets" {
		pages, err = sc.conn.Pages(ctx)
		if err != nil {
			return err
		}
		if in.method != "Target.closeTarget" || !slices.ContainsFunc(pages, func(p cdp.Page) bool { return p.ID == in.params }) {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
	active := sc.activePage()
	if !sc.pinned && len(pages) > 0 && !slices.ContainsFunc(pages, func(p cdp.Page) bool { return p.ID == active }) {
		active = pages[0].ID
		if err := sc.selectTab(ctx, active); err != nil {
			return err
		}
	}
	for i := range pages {
		pages[i].URL = clipLabel(pages[i].URL, 1024)
		pages[i].Title = clipLabel(pages[i].Title, 192)
	}
	sc.emitResult("Target.getTargets", map[string]any{"targetInfos": pages, "activeTargetId": active})
	return nil
}
