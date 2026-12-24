// Wire types shared with the Nullify service. Do not edit; run make fetch-agentwire.

package agentwire

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestGoldenFSMessagesRoundTrip(t *testing.T) {
	tests := []struct {
		fixture string
		message any
	}{
		{fixture: "fs.write", message: &FSRequest{}},
		{fixture: "fs.part", message: &FSReply{}},
		{fixture: "fs.search", message: &FSRequest{}},
		{fixture: "fs.listed", message: &FSReply{}},
		{fixture: "fs.conflict", message: &FSReply{}},
		{fixture: "fs.changed", message: &FSReply{}},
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

func TestDecodeFSRequest(t *testing.T) {
	tests := []struct {
		name    string
		raw     string
		wantErr error
	}{
		{name: "list of the working directory", raw: `{"id":"1","op":"list"}`},
		{name: "read", raw: `{"id":"1","op":"read","path":"a.go","offset":15360}`},
		{name: "write of an empty file", raw: `{"id":"1","op":"write","path":"a.go","final":true,"sha":"e3b0"}`},
		{name: "final part without the hash", raw: `{"id":"1","op":"write","path":"a.go","final":true}`, wantErr: ErrInvalidMessage},
		{name: "not JSON", raw: `list`, wantErr: ErrInvalidMessage},
		{name: "no id", raw: `{"op":"list"}`, wantErr: ErrInvalidMessage},
		{name: "long id", raw: `{"op":"list","id":"` + strings.Repeat("1", maxFSIDBytes+1) + `"}`, wantErr: ErrInvalidMessage},
		{name: "unknown operation", raw: `{"id":"1","op":"delete","path":"a.go"}`, wantErr: ErrInvalidMessage},
		{name: "read without a path", raw: `{"id":"1","op":"read"}`, wantErr: ErrInvalidMessage},
		{name: "read before the start", raw: `{"id":"1","op":"read","path":"a.go","offset":-1}`, wantErr: ErrInvalidMessage},
		{name: "write without a path", raw: `{"id":"1","op":"write","final":true,"sha":"e3b0"}`, wantErr: ErrInvalidMessage},
		{name: "part over the limit", raw: `{"id":"1","op":"write","path":"a.go","data":"` + strings.Repeat("AAAA", MaxFSDataBytes/3+1) + `"}`, wantErr: ErrTooLarge},
		{name: "path over the limit", raw: `{"id":"1","op":"read","path":"` + strings.Repeat("a", MaxFSPathBytes+1) + `"}`, wantErr: ErrInvalidMessage},
		{name: "search without a query", raw: `{"id":"1","op":"search"}`, wantErr: ErrInvalidMessage},
		{name: "query over the limit", raw: `{"id":"1","op":"search","query":"` + strings.Repeat("a", MaxFSQueryBytes+1) + `"}`, wantErr: ErrInvalidMessage},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := DecodeFSRequest([]byte(tt.raw))
			require.ErrorIs(t, err, tt.wantErr)
		})
	}
}

// The largest part of a file fits one stream frame with the other fields of
// its message.
func TestAFilePartFitsOneStreamFrame(t *testing.T) {
	part, sha := make([]byte, MaxFSDataBytes), strings.Repeat("a", 64)
	tests := []struct {
		name    string
		message any
	}{
		{name: "write", message: FSRequest{ID: strings.Repeat("i", maxFSIDBytes), Op: FSWrite, Path: strings.Repeat("p", MaxFSPathBytes), Offset: MaxFSWriteBytes, BaseSHA: sha, Data: part, Final: true, SHA: sha}},
		{name: "read", message: FSReply{ID: strings.Repeat("i", maxFSIDBytes), SHA: sha, Data: part, Offset: MaxFSReadBytes, Size: MaxFSReadBytes, EOF: true}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			raw, err := json.Marshal(tt.message)
			require.NoError(t, err)
			require.LessOrEqual(t, len(raw), MaxStreamDataBytes)
		})
	}
}
