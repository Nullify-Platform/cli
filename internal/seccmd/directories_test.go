package seccmd

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestConnectedDirectories(t *testing.T) {
	ctx := t.Context()
	f := &fakeAPI{routes: []route{
		ok("GET", "/admin/integrations/catalog", `{"connectors":[{"providerId":"Slack","displayName":"Slack","status":"connected","externalId":"hidden"}]}`),
		ok("GET", "/admin/integrations/linear/teams", `{"teams":[{"id":"L1","name":"Core","key":"ENG"}]}`),
		ok("GET", "/admin/integrations/slack/channels", `{"connected":true,"channels":[{"id":"C1","name":"payments","description":"hidden","isPrivate":true,"isMember":true}],"nextCursor":"page-2"}`),
	}}
	s := f.service("", "")
	_, err := s.integrations(ctx, "unknown")
	require.ErrorIs(t, err, ErrUsage)
	require.Empty(t, f.calls)
	catalog, err := s.integrations(ctx, "")
	require.NoError(t, err)
	require.Len(t, catalog.Work.Items, 1)
	require.Contains(t, catalog.Work.Items[0].Context, "/integrations slack")
	require.Len(t, f.calls, 1)

	channels, err := catalog.Work.Items[0].Browse(ctx)
	require.NoError(t, err)
	require.Equal(t, "Slack channels", channels.Title)
	v, err := s.integrations(ctx, "linear")
	require.NoError(t, err)
	require.Contains(t, v.Text, "ENG  Core  L1")
	require.True(t, v.Work.Unpaged)
	slack, err := SlackChannels(ctx, f.client(), "")
	require.NoError(t, err)
	require.NotContains(t, string(slack.Data), "hidden")
	require.NotContains(t, slack.Text, "page-2")
	require.Contains(t, slack.Text, "Private")
	require.True(t, slack.work.More)
	_, err = slack.work.Load(ctx, 2, "")
	require.ErrorIs(t, err, ErrUnreadableResponse)
	f.routes[2] = ok("GET", "/admin/integrations/slack/channels", `{"connected":true,"channels":[{"id":"C2","name":"general"}]}`)
	next, err := slack.work.Load(ctx, 2, "")
	require.NoError(t, err)
	require.Equal(t, 2, next.Number)
	require.False(t, next.More)
	require.Equal(t, "#general", next.Items[0].Title)
	prev, err := next.Load(ctx, 1, "")
	require.NoError(t, err)
	require.Equal(t, 1, prev.Number)
}
