package seccmd

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestTicketSources(t *testing.T) {
	for _, tc := range []struct{ source, key, want string }{{"auto", "", "GitHub"}, {"auto", "key", "Linear"}, {"github", "key", "GitHub"}, {"linear", "key", "Linear"}} {
		source, err := selectTicketSource(tc.source, tc.key)
		require.NoError(t, err)
		require.Equal(t, tc.want, source.name)
	}
	_, err := selectTicketSource("linear", "")
	require.ErrorContains(t, err, "LINEAR_API_KEY")
	_, err = selectTicketSource("unknown", "")
	require.ErrorIs(t, err, ErrUsage)
	_, err = decodeLinearTickets(strings.NewReader(`{"errors":[{"message":"secret"}]}`))
	require.Error(t, err)
	require.NotContains(t, err.Error(), "secret")
	source := ticketSource{"Linear", func(context.Context) (ticketBatch, error) {
		return decodeLinearTickets(strings.NewReader(`{"data":{"issues":{"pageInfo":{"hasNextPage":true},"nodes":[{"identifier":"L-1","priority":2},{"identifier":"L-2","priority":3},{"identifier":"L-3","priority":1}]}}}`))
	}}
	page, err := source.page(t.Context())
	require.NoError(t, err)
	require.Contains(t, page.Scope, "partial")
	require.Len(t, page.Items, 2)
	require.Equal(t, "L-3", page.Items[0].ID)
	require.Equal(t, "High", page.Items[1].Status)
}
