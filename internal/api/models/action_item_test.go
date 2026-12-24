package models

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestActionItemViewerCan(t *testing.T) {
	tests := []struct {
		name string
		body string
		want []EndpointsAgentSessionAction
		out  string
	}{
		{name: "list", body: `{"id":"a1","title":"Run it?","viewerCan":["view","answer"]}`, want: []EndpointsAgentSessionAction{"view", "answer"}, out: `["view","answer"]`},
		{name: "empty list", body: `{"id":"a1","title":"Run it?","viewerCan":[]}`, want: []EndpointsAgentSessionAction{}, out: `[]`},
		{name: "object of an older server", body: `{"id":"a1","title":"Run it?","viewerCan":{"drive":true,"answer":true,"cancel":false}}`},
		{name: "null", body: `{"id":"a1","title":"Run it?","viewerCan":null}`},
		{name: "absent", body: `{"id":"a1","title":"Run it?"}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var item EndpointsActionItem
			require.NoError(t, json.Unmarshal([]byte(tt.body), &item))
			require.Equal(t, EndpointsActionItem{ID: "a1", Title: "Run it?", ViewerCan: tt.want}, item)

			encoded, err := json.Marshal(item)
			require.NoError(t, err)
			var fields map[string]json.RawMessage
			require.NoError(t, json.Unmarshal(encoded, &fields))
			require.Equal(t, tt.out, string(fields["viewerCan"]))
		})
	}
}

func TestActionItemRefusesWrongTypes(t *testing.T) {
	for name, body := range map[string]string{
		"another field":       `{"id":"a1","title":{"text":"Run it?"}}`,
		"an action of a list": `{"id":"a1","viewerCan":[{"action":"view"}]}`,
		"not an action item":  `["a1"]`,
	} {
		t.Run(name, func(t *testing.T) {
			var item EndpointsActionItem
			var typeErr *json.UnmarshalTypeError
			require.ErrorAs(t, json.Unmarshal([]byte(body), &item), &typeErr)
		})
	}
}
