package seccmd

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/output"
)

func (s *Service) integrations(ctx context.Context, line string) (Result, error) {
	read := directory(strings.TrimSpace(line))
	if read == nil {
		return Result{}, fmt.Errorf("%w: /integrations [slack|linear]", ErrUsage)
	}
	c, err := s.deps.Client(ctx)
	if err != nil {
		return Result{}, err
	}
	v, err := read(ctx, c)
	return Result{Text: v.Text, Work: v.work}, err
}

func directory(provider string) func(context.Context, *api.Client) (View, error) {
	switch provider {
	case "":
		return Integrations
	case "slack":
		return func(ctx context.Context, c *api.Client) (View, error) { return SlackChannels(ctx, c, "") }
	case "linear":
		return LinearTeams
	default:
		return nil
	}
}

func directoryItem(id, title, status, info string) output.WorkItem {
	return output.WorkItem{ID: id, Title: title, Status: status, Context: info,
		Open: func(ctx context.Context) (string, error) {
			return title + " · " + status + "\n" + id + "\n\n" + info, ctx.Err()
		},
	}
}

type team struct {
	ID   string `json:"id"`
	Key  string `json:"key"`
	Name string `json:"name"`
}

// LinearTeams lists teams visible to the connected Linear account.
func LinearTeams(ctx context.Context, c *api.Client) (View, error) {
	out, err := c.ListAdminIntegrationsLinearTeams(ctx, api.ListAdminIntegrationsLinearTeamsInput{})
	if err != nil {
		return View{}, fmt.Errorf("list Linear teams: %w", err)
	}
	page := &output.WorkPage{Title: "Linear teams", Scope: "Teams visible to the Linear connection", Number: 1, Unpaged: true, Empty: "No visible teams."}
	page.Load = func(ctx context.Context, _ int, _ string) (*output.WorkPage, error) {
		v, err := LinearTeams(ctx, c)
		return v.work, err
	}
	rows := make([]team, 0, len(out.Teams))
	var b strings.Builder
	fmt.Fprintf(&b, "Linear teams · %d", len(out.Teams))
	for _, t := range out.Teams {
		row := team{safeCell(t.ID, 128), safeCell(value(t.Key), 64), safeCell(t.Name, 160)}
		rows = append(rows, row)
		page.Items = append(page.Items, directoryItem(row.ID, row.Name, row.Key, "Linear team"))
		fmt.Fprintf(&b, "\n%s  %s  %s", row.Key, row.Name, row.ID)
	}
	page.Text = b.String()
	v, err := newView(rows, page.Text)
	v.work = page
	return v, err
}

type channel struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Private bool   `json:"isPrivate"`
	Member  bool   `json:"isMember"`
}

type channelPage struct {
	Channels   []channel `json:"channels"`
	Connected  bool      `json:"connected"`
	NextCursor string    `json:"nextCursor,omitempty"`
	Truncated  bool      `json:"truncated"`
}

// SlackChannels reads one channel directory page without message content.
func SlackChannels(ctx context.Context, c *api.Client, cursor string) (View, error) {
	return slackPage(ctx, c, []string{cursor})
}

func slackPage(ctx context.Context, c *api.Client, cursors []string) (View, error) {
	in := api.ListAdminIntegrationsSlackChannelsInput{}
	if cursor := cursors[len(cursors)-1]; cursor != "" {
		in.Cursor = &cursor
	}
	out, err := c.ListAdminIntegrationsSlackChannels(ctx, in)
	if err != nil {
		return View{}, fmt.Errorf("list Slack channels: %w", err)
	}
	if out.NextCursor != "" && slices.Contains(cursors, out.NextCursor) {
		return View{}, fmt.Errorf("%w: repeated Slack page", ErrUnreadableResponse)
	}
	rows := channelPage{Channels: []channel{}, Connected: out.Connected, NextCursor: out.NextCursor, Truncated: out.Truncated}
	page := &output.WorkPage{Title: "Slack channels", Scope: "Channels visible to the Slack connection", Number: len(cursors), More: out.NextCursor != "", Empty: "No visible channels."}
	if !out.Connected {
		page.Empty = "Slack is not connected."
	}
	if out.Truncated && !page.More {
		page.Scope = "Partial channel list"
	}
	page.Load = func(ctx context.Context, n int, _ string) (*output.WorkPage, error) {
		history := cursors
		if n == len(cursors)+1 && page.More {
			history = append(slices.Clone(cursors), out.NextCursor)
		}
		if n < 1 || n > len(history) {
			return nil, ErrUsage
		}
		v, err := slackPage(ctx, c, history[:n])
		return v.work, err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Slack channels · %d", len(out.Channels))
	if len(out.Channels) == 0 {
		fmt.Fprintf(&b, "\n%s", page.Empty)
	}
	for _, ch := range out.Channels {
		row := channel{safeCell(ch.ID, 128), safeCell(ch.Name, 160), ch.IsPrivate, ch.IsMember}
		rows.Channels = append(rows.Channels, row)
		access, member := "Public", "Nullify has not joined"
		if row.Private {
			access = "Private"
		}
		if row.Member {
			member = "Nullify has joined"
		}
		page.Items = append(page.Items, directoryItem(row.ID, "#"+row.Name, access, member))
		fmt.Fprintf(&b, "\n#%s  %s  %s  %s", row.Name, access, member, row.ID)
	}
	if page.More {
		b.WriteString("\nMore channels available. Use nextCursor from JSON with --cursor.")
	}
	if out.Truncated && !page.More {
		b.WriteString("\nPartial channel list.")
	}
	page.Text = b.String()
	v, err := newView(rows, page.Text)
	v.work = page
	return v, err
}
