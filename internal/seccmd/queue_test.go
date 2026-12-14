package seccmd

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/nullify-platform/cli/internal/api"
	"github.com/stretchr/testify/require"
)

type queueTransport func(*http.Request) string

func (q queueTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(q(req))), Header: http.Header{"Content-Type": {"application/json"}}}, nil
}

func TestCampaignPaging(t *testing.T) {
	for _, tt := range []struct {
		name  string
		all   bool
		count int
		more  bool
	}{
		{"one page", false, 2, true}, {"all pages", true, 3, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			transport := queueTransport(func(req *http.Request) string {
				q := req.URL.Query()
				switch q.Get("page") + "/" + q.Get("pageSize") {
				case "1/2":
					return `{"campaigns":[{"id":"a"},{"id":"b"}],"numItems":2}`
				case "3/1", "2/2":
					return `{"campaigns":[{"id":"c"}],"numItems":1}`
				default:
					t.Fatal(req.URL)
					return ""
				}
			})
			c := api.NewClient("example.invalid", "token", nil, api.WithHTTPClient(&http.Client{Transport: transport}))
			v, err := CampaignPage(t.Context(), c, Page{1, 2}, tt.all)
			require.NoError(t, err)
			var result struct {
				Campaigns []struct{ ID string }
				NumItems  int
				HasMore   bool
				NextPage  int
			}
			require.NoError(t, json.Unmarshal(v.Data, &result))
			require.Len(t, result.Campaigns, tt.count)
			require.Equal(t, tt.count, result.NumItems)
			require.Equal(t, tt.more, result.HasMore)
			if tt.more {
				require.Equal(t, 2, result.NextPage)
			} else {
				require.Equal(t, "c", result.Campaigns[2].ID)
			}
		})
	}
}

func TestInboxRequest(t *testing.T) {
	transport := queueTransport(func(req *http.Request) string {
		require.Equal(t, http.MethodGet, req.Method)
		require.Equal(t, "/manager/action-items", req.URL.Path)
		q := req.URL.Query()
		for key, value := range map[string]string{"page": "2", "pageSize": "5", "sort": "priority", "state": "waiting", "status": "OPEN", "teamId": "web"} {
			require.Equal(t, value, q.Get(key), key)
		}
		return `{"actionItems":[{"id":"A1","teamId":"web","title":"Resolve \u001b[31mquestion"}],"numItems":6}`
	})
	c := api.NewClient("example.invalid", "token", nil, api.WithHTTPClient(&http.Client{Transport: transport}))
	v, err := ListActions(t.Context(), c, Page{2, 5}, "web", "")
	require.NoError(t, err)
	require.Contains(t, v.Text, "1 of 6")
	require.NotContains(t, v.Text, "\x1b")
	require.Contains(t, v.Text, "team web")
	for _, invalid := range []Page{{0, 1}, {1, 101}, {-1, 20}} {
		require.ErrorIs(t, invalid.Validate(), ErrUsage, fmt.Sprint(invalid))
	}
}
