// Wire types shared with the Nullify service. Do not edit; run make fetch-agentwire.

package agentwire

import (
	"encoding/json"
	"fmt"
)

// Limits of an fs stream. One reply is one stream frame of at most
// MaxStreamDataBytes: MaxFSDataBytes keeps the base64 of a part of a file and
// its other fields under it. A longer file travels in parts. A file of at most
// MaxFSReadBytes can be read, and of at most MaxFSWriteBytes be written.
const (
	MaxFSDataBytes  = 15 * 1024
	MaxFSReadBytes  = 4 << 20
	MaxFSWriteBytes = 1 << 20
	MaxFSPathBytes  = 1024
	MaxFSQueryBytes = 256
	maxFSIDBytes    = 64
)

// Operations of an FSRequest.
const (
	FSList   = "list"
	FSRead   = "read"
	FSWrite  = "write"
	FSSearch = "search"
)

// FSOps lists every operation of an fs stream.
var FSOps = []string{FSList, FSRead, FSWrite, FSSearch}

// Error codes of an FSReply.
const (
	// FSErrorConflict refuses a write whose BaseSHA is not the hash of the
	// file. The reply's SHA is the current hash, or empty when the file does
	// not exist.
	FSErrorConflict = "conflict"
	// FSErrorMissingPart answers a part of a write that does not start where
	// the last part ended. The client goes on from the reply's Offset.
	FSErrorMissingPart = "missing_part"
	// FSErrorMismatch refuses a write whose content does not have the hash
	// that the final part names.
	FSErrorMismatch = "mismatch"
	FSErrorNotFound = "not_found"
	FSErrorTooLarge = "too_large"
	FSErrorInvalid  = "invalid"
	// FSErrorForbidden refuses a path outside the working directory, and a
	// write from a person who may not change files.
	FSErrorForbidden = "forbidden"
	// FSErrorBusy refuses a request over the number that the host queues.
	FSErrorBusy   = "busy"
	FSErrorFailed = "failed"
)

// Kinds of an FSEntry.
const (
	FSKindFile    = "file"
	FSKindDir     = "dir"
	FSKindSymlink = "symlink"
	FSKindOther   = "other"
)

// FSRequest is the data of an input frame of an fs stream: one request of a
// viewer. Path is relative to the working directory of the session, with
// forward slashes; empty is the working directory itself. ID is chosen by the
// viewer and comes back in the reply, which only that viewer gets.
//
// A read returns the part of the file from Offset. A write sends the file in
// parts from Offset 0, each part with the same ID, Path and BaseSHA, and is
// applied as one rename when the part with Final arrives. The reply to each
// other part has the Offset of the next one. BaseSHA is the hash of the content
// that the write replaces, or empty for a file that must not exist. SHA, on the
// final part, is the hash of the whole new content. Only a request of an Actor
// with MayWrite writes. There is no request that deletes, moves or makes a
// folder: a write makes the folders of a new file, and a shell does the rest.
type FSRequest struct {
	ID      string `json:"id"`
	Op      string `json:"op"`
	Path    string `json:"path,omitempty"`
	Cursor  string `json:"cursor,omitempty"`
	Offset  int64  `json:"offset,omitempty"`
	BaseSHA string `json:"baseSha,omitempty"`
	Data    []byte `json:"data,omitempty"`
	Final   bool   `json:"final,omitempty"`
	SHA     string `json:"sha,omitempty"`
	Query   string `json:"query,omitempty"`
}

// Validate checks the id, the operation and the fields that it needs.
func (r FSRequest) Validate() error {
	if err := requireField("id", r.ID); err != nil {
		return err
	}
	if len(r.ID) > maxFSIDBytes {
		return invalid("an id has at most %d bytes", maxFSIDBytes)
	}
	if err := requireOneOf("op", r.Op, FSOps); err != nil {
		return err
	}
	if len(r.Path) > MaxFSPathBytes {
		return invalid("a path has at most %d bytes", MaxFSPathBytes)
	}
	if r.Offset < 0 {
		return invalid("offset must be 0 or more")
	}
	switch r.Op {
	case FSRead:
		return requireField("path", r.Path)
	case FSWrite:
		if len(r.Data) > MaxFSDataBytes {
			return fmt.Errorf("%w: %d bytes of a file is over %d", ErrTooLarge, len(r.Data), MaxFSDataBytes)
		}
		if r.Final {
			if err := requireField("sha", r.SHA); err != nil {
				return err
			}
		}
		return requireField("path", r.Path)
	case FSSearch:
		if len(r.Query) > MaxFSQueryBytes {
			return invalid("a query has at most %d bytes", MaxFSQueryBytes)
		}
		return requireField("query", r.Query)
	}
	return nil
}

// DecodeFSRequest parses and validates the data of an input frame of an fs
// stream.
func DecodeFSRequest(data []byte) (FSRequest, error) {
	var r FSRequest
	if err := json.Unmarshal(data, &r); err != nil {
		return FSRequest{}, invalid("fs request is not JSON: %v", err)
	}
	return r, r.Validate()
}

// FSEntry is one entry of a folder.
type FSEntry struct {
	Name string `json:"name"`
	Kind string `json:"kind"`
	Size int64  `json:"size"`
}

// FSMatch is one line that a search found.
type FSMatch struct {
	Path string `json:"path"`
	Line int    `json:"line"`
	Text string `json:"text"`
}

// FSReply is the data of a data frame of an fs stream: the reply to the
// request ID, or, with no ID, the paths that Changed since the last notice.
// A Changed of "" says that more paths changed than one notice holds. Cursor
// is set when a list or a search has more; the next request sends it back. A
// search page can hold no match and still have a Cursor. SHA is the
// SHA-256 of the whole file in hex, of the content that Data is a part of.
// Offset is where Data starts in a read, and where the next part starts in the
// reply to a part of a write.
type FSReply struct {
	ID      string    `json:"id,omitempty"`
	Error   string    `json:"error,omitempty"`
	SHA     string    `json:"sha,omitempty"`
	Data    []byte    `json:"data,omitempty"`
	Offset  int64     `json:"offset,omitempty"`
	Size    int64     `json:"size,omitempty"`
	EOF     bool      `json:"eof,omitempty"`
	Entries []FSEntry `json:"entries,omitempty"`
	Matches []FSMatch `json:"matches,omitempty"`
	Cursor  string    `json:"cursor,omitempty"`
	Changed []string  `json:"changed,omitempty"`
}
