// Wire types shared with the Nullify service. Do not edit; run make fetch-agentwire.

package agentwire

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestGoldenTabsMessagesRoundTrip(t *testing.T) {
	tests := []struct {
		fixture string
		message any
	}{
		{fixture: "tabs.request", message: &TabsRequest{}},
		{fixture: "tabs.state", message: &TabsState{}},
	}
	for _, tt := range tests {
		t.Run(tt.fixture, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join("testdata", tt.fixture+".json"))
			require.NoError(t, err)
			require.NoError(t, json.Unmarshal(raw, tt.message))
			encoded, err := json.Marshal(tt.message)
			require.NoError(t, err)
			require.JSONEq(t, string(raw), string(encoded))
		})
	}
}

func TestDecodeTabsRequest(t *testing.T) {
	tests := []struct {
		name    string
		raw     string
		wantErr error
	}{
		{name: "close a shell", raw: `{"id":"1","op":"shell.close","target":"8"}`},
		{name: "close a shell over the cap", raw: `{"id":"1","op":"shell.close","target":"9"}`, wantErr: ErrInvalidMessage},
		{name: "close a tab", raw: `{"id":"1","op":"tab.close","target":"8"}`},
		{name: "close a tab over the cap", raw: `{"id":"1","op":"tab.close","target":"9"}`, wantErr: ErrInvalidMessage},
		{name: "close no tab", raw: `{"id":"1","op":"tab.close"}`, wantErr: ErrInvalidMessage},
		{name: "operation of a later version", raw: `{"id":"1","op":"tab.pin"}`, wantErr: ErrUnsupported},
		{name: "no id", raw: `{"op":"tab.close","target":"1"}`, wantErr: ErrInvalidMessage},
		{name: "not JSON", raw: `tab`, wantErr: ErrInvalidMessage},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := DecodeTabsRequest([]byte(tt.raw))
			require.ErrorIs(t, err, tt.wantErr)
		})
	}
}
