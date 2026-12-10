package ide

import (
	"encoding/json"
	"fmt"
)

// ProtocolVersion is the version of the IDE bridge protocol that this package uses.
const ProtocolVersion = 1

// Subprotocol is the WebSocket subprotocol of the IDE bridge.
const Subprotocol = "nullify-ide.v1"

// Methods and notifications of the IDE bridge protocol.
const (
	MethodInitialize       = "initialize"
	MethodGetContext       = "ide/getContext"
	MethodSelectionChanged = "ide/selectionChanged"
	MethodGetDiagnostics   = "ide/getDiagnostics"
	MethodOpenDiff         = "ide/openDiff"
	MethodCloseDiff        = "ide/closeDiff"
	MethodOpenFile         = "ide/openFile"
)

// JSON-RPC error codes of the IDE bridge protocol.
const (
	CodeParseError       = -32700
	CodeInvalidRequest   = -32600
	CodeMethodNotFound   = -32601
	CodeInvalidParams    = -32602
	CodeOutsideWorkspace = -32001
	CodeNotFound         = -32002
	CodeBusy             = -32003
	CodeCancelled        = -32004
)

// RPCError is a JSON-RPC error that the editor extension sent. errors.Is matches it to the sentinel error for its
// code: ErrUnsupported, ErrOutsideWorkspace, ErrNotFound, ErrBusy or ErrDiffClosed.
type RPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (e *RPCError) Error() string {
	return fmt.Sprintf("editor extension error %d: %s", e.Code, e.Message)
}

// Is reports whether target is the sentinel error for the code of e.
func (e *RPCError) Is(target error) bool {
	switch e.Code {
	case CodeMethodNotFound:
		return target == ErrUnsupported
	case CodeOutsideWorkspace:
		return target == ErrOutsideWorkspace
	case CodeNotFound:
		return target == ErrNotFound
	case CodeBusy:
		return target == ErrBusy
	case CodeCancelled:
		return target == ErrDiffClosed
	}
	return false
}

// Capabilities tells which methods and notifications the editor extension supports.
type Capabilities struct {
	Context                bool `json:"context"`
	SelectionNotifications bool `json:"selectionNotifications"`
	Diagnostics            bool `json:"diagnostics"`
	OpenDiff               bool `json:"openDiff"`
	OpenFile               bool `json:"openFile"`
}

// Info is the result of initialize. The CLI shows the names and versions to the user and never trusts them.
type Info struct {
	ProtocolVersion  int          `json:"protocolVersion"`
	IDEName          string       `json:"ideName"`
	IDEVersion       string       `json:"ideVersion"`
	ExtensionVersion string       `json:"extensionVersion"`
	WorkspaceFolders []string     `json:"workspaceFolders"`
	Capabilities     Capabilities `json:"capabilities"`
}

type initializeParams struct {
	ProtocolVersion int    `json:"protocolVersion"`
	ClientName      string `json:"clientName"`
	ClientVersion   string `json:"clientVersion"`
	Cwd             string `json:"cwd"`
}

// Position is a zero-based line and character. The character counts UTF-16 code units.
type Position struct {
	Line      int `json:"line"`
	Character int `json:"character"`
}

// Range is a start and an end position in a file.
type Range struct {
	Start Position `json:"start"`
	End   Position `json:"end"`
}

// ActiveFile is the file in the active text editor.
type ActiveFile struct {
	Path       string `json:"path"`
	LanguageID string `json:"languageId"`
	Dirty      bool   `json:"dirty"`
}

// Selection is the selected text in the active text editor. Truncated is true when the editor cut Text at 16 KiB.
type Selection struct {
	Path      string `json:"path"`
	Range     Range  `json:"range"`
	Text      string `json:"text"`
	Truncated bool   `json:"truncated,omitempty"`
}

// Context is the result of ide/getContext and the params of ide/selectionChanged. ActiveFile and Selection are nil
// when the editor has no active file or no selection.
type Context struct {
	ActiveFile       *ActiveFile `json:"activeFile"`
	Selection        *Selection  `json:"selection"`
	WorkspaceFolders []string    `json:"workspaceFolders"`
}

// Severity is the severity of a diagnostic.
type Severity string

// Severities of a diagnostic.
const (
	SeverityError       Severity = "error"
	SeverityWarning     Severity = "warning"
	SeverityInformation Severity = "information"
	SeverityHint        Severity = "hint"
)

// DiagnosticCode is the code of a diagnostic. The editor can send it as a string or as a number.
type DiagnosticCode string

// UnmarshalJSON reads a string or a number.
func (d *DiagnosticCode) UnmarshalJSON(data []byte) error {
	var text string
	if err := json.Unmarshal(data, &text); err == nil {
		*d = DiagnosticCode(text)
		return nil
	}

	var number json.Number
	if err := json.Unmarshal(data, &number); err != nil {
		return fmt.Errorf("diagnostic code: %w", err)
	}
	*d = DiagnosticCode(number.String())
	return nil
}

// Diagnostic is one problem that the editor shows for a file.
type Diagnostic struct {
	Range    Range          `json:"range"`
	Severity Severity       `json:"severity"`
	Message  string         `json:"message"`
	Source   string         `json:"source,omitempty"`
	Code     DiagnosticCode `json:"code,omitempty"`
}

// FileDiagnostics is the diagnostics of one file.
type FileDiagnostics struct {
	Path        string       `json:"path"`
	Diagnostics []Diagnostic `json:"diagnostics"`
}

// DiagnosticReport is the result of ide/getDiagnostics. Truncated is true when the editor cut files, diagnostics or
// messages.
type DiagnosticReport struct {
	Files     []FileDiagnostics `json:"files"`
	Truncated bool              `json:"truncated"`
}

type diagnosticsParams struct {
	Paths []string `json:"paths,omitempty"`
}

// DiffRequest is a proposed edit to show in the editor. OriginalContent is nil for a new file. When DiffID is
// empty, OpenDiff sets a new ULID.
type DiffRequest struct {
	DiffID          string  `json:"diffId"`
	Path            string  `json:"path"`
	OriginalContent *string `json:"originalContent"`
	ProposedContent string  `json:"proposedContent"`
	Title           string  `json:"title"`
}

// DiffOutcome is the choice of the user in the editor diff.
type DiffOutcome string

// Outcomes of an editor diff.
const (
	DiffAccepted DiffOutcome = "accepted"
	DiffRejected DiffOutcome = "rejected"
)

// DiffResult is the result of ide/openDiff. Content is the right-hand side as the user left it, and is set only
// when Outcome is DiffAccepted.
type DiffResult struct {
	DiffID  string      `json:"diffId"`
	Outcome DiffOutcome `json:"outcome"`
	Content string      `json:"content,omitempty"`
}

type diffResultWire struct {
	DiffID  string      `json:"diffId"`
	Outcome DiffOutcome `json:"outcome"`
	Content *string     `json:"content"`
}

type closeDiffParams struct {
	DiffID string `json:"diffId"`
}

type openFileParams struct {
	Path      string `json:"path"`
	Line      *int   `json:"line,omitempty"`
	Character *int   `json:"character,omitempty"`
}

type request struct {
	JSONRPC string `json:"jsonrpc"`
	ID      int64  `json:"id"`
	Method  string `json:"method"`
	Params  any    `json:"params"`
}

type message struct {
	ID     json.RawMessage `json:"id"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params"`
	Result json.RawMessage `json:"result"`
	Error  *RPCError       `json:"error"`
}

type response struct {
	result json.RawMessage
	err    *RPCError
}
