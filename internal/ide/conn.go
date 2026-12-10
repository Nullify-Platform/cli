package ide

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/oklog/ulid/v2"

	"github.com/nullify-platform/cli/internal/logger"
)

const (
	tokenHeader      = "X-Nullify-IDE-Token"
	bridgePath       = "/nullify-ide"
	clientName       = "nullify-cli"
	maxMessageBytes  = 4 << 20
	maxContentBytes  = 2 << 20
	handshakeTimeout = 10 * time.Second
	writeTimeout     = 10 * time.Second
	closeDiffTimeout = 10 * time.Second
	pingInterval     = 30 * time.Second
	pingTimeout      = 10 * time.Second
)

// Conn is a connection to an editor extension. One goroutine reads the messages of the extension and one sends a
// ping every 30 seconds. Close stops both. The connection ignores requests from the extension and notifications
// that it does not know.
type Conn struct {
	ws   *websocket.Conn
	info Info

	nextID  int64
	pending map[int64]chan response
	cause   error
	mu      sync.Mutex

	selections chan Context
	quit       chan struct{}
	done       chan struct{}
	closeOnce  sync.Once
	wg         sync.WaitGroup
}

// Connect opens the WebSocket of the lock file l and sends initialize. It returns ErrAuthRefused when the extension
// refuses the token and ErrVersionMismatch when the extension uses another protocol version.
func Connect(ctx context.Context, l Lock) (*Conn, error) {
	ws, err := dial(ctx, l)
	if err != nil {
		return nil, err
	}

	c := &Conn{
		ws:         ws,
		pending:    make(map[int64]chan response),
		selections: make(chan Context, 1),
		quit:       make(chan struct{}),
		done:       make(chan struct{}),
	}
	c.wg.Go(c.read)
	c.wg.Go(c.ping)

	if err := c.initialize(ctx, l.Cwd); err != nil {
		return nil, errors.Join(err, c.Close())
	}
	return c, nil
}

func dial(ctx context.Context, l Lock) (*websocket.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	defer cancel()

	header := http.Header{}
	header.Set(tokenHeader, l.AuthToken)

	client := &http.Client{
		Transport: &http.Transport{DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	url := "ws://" + net.JoinHostPort("127.0.0.1", strconv.Itoa(l.Port)) + bridgePath

	ws, resp, err := websocket.Dial(ctx, url, &websocket.DialOptions{
		HTTPClient:      client,
		HTTPHeader:      header,
		Subprotocols:    []string{Subprotocol},
		CompressionMode: websocket.CompressionDisabled,
	})
	if resp != nil && resp.Body != nil && err != nil {
		_ = resp.Body.Close()
	}
	if resp != nil && (resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden) {
		return nil, fmt.Errorf("%w (HTTP %d)", ErrAuthRefused, resp.StatusCode)
	}
	if err != nil {
		return nil, fmt.Errorf("connect to editor: %w", err)
	}

	if ws.Subprotocol() != Subprotocol {
		return nil, errors.Join(fmt.Errorf("%w: got %q", ErrSubprotocol, ws.Subprotocol()), ws.CloseNow())
	}
	ws.SetReadLimit(maxMessageBytes)
	return ws, nil
}

func (c *Conn) initialize(ctx context.Context, cwd string) error {
	ctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	defer cancel()

	params := initializeParams{
		ProtocolVersion: ProtocolVersion,
		ClientName:      clientName,
		ClientVersion:   logger.Version,
		Cwd:             cwd,
	}
	if err := c.call(ctx, MethodInitialize, params, &c.info); err != nil {
		return err
	}
	if c.info.ProtocolVersion != ProtocolVersion {
		return fmt.Errorf("%w: extension protocol version %d", ErrVersionMismatch, c.info.ProtocolVersion)
	}
	return nil
}

// Info returns the result of initialize.
func (c *Conn) Info() Info {
	return c.info
}

// Selections returns the context from each ide/selectionChanged notification. It keeps only the latest context
// that the caller did not receive yet. The channel closes when the connection ends.
func (c *Conn) Selections() <-chan Context {
	return c.selections
}

// Context returns the active file and the selection of the editor.
func (c *Conn) Context(ctx context.Context) (Context, error) {
	if !c.info.Capabilities.Context {
		return Context{}, fmt.Errorf("%s: %w", MethodGetContext, ErrUnsupported)
	}

	var result Context
	if err := c.call(ctx, MethodGetContext, struct{}{}, &result); err != nil {
		return Context{}, err
	}
	return result, nil
}

// Diagnostics returns the diagnostics of the files at paths. When paths is empty, it returns the diagnostics of
// all open files.
func (c *Conn) Diagnostics(ctx context.Context, paths []string) (DiagnosticReport, error) {
	if !c.info.Capabilities.Diagnostics {
		return DiagnosticReport{}, fmt.Errorf("%s: %w", MethodGetDiagnostics, ErrUnsupported)
	}
	for _, path := range paths {
		if err := checkAbs(path); err != nil {
			return DiagnosticReport{}, err
		}
	}

	var result DiagnosticReport
	if err := c.call(ctx, MethodGetDiagnostics, diagnosticsParams{Paths: paths}, &result); err != nil {
		return DiagnosticReport{}, err
	}
	return result, nil
}

// OpenDiff shows req as a diff in the editor and waits until the user accepts or rejects it. It returns an error
// that matches ErrDiffClosed when the user closes the diff without a choice. When ctx ends first, OpenDiff sends
// ide/closeDiff and returns the error of ctx.
func (c *Conn) OpenDiff(ctx context.Context, req DiffRequest) (DiffResult, error) {
	if !c.info.Capabilities.OpenDiff {
		return DiffResult{}, fmt.Errorf("%s: %w", MethodOpenDiff, ErrUnsupported)
	}
	if err := checkAbs(req.Path); err != nil {
		return DiffResult{}, err
	}
	if len(req.ProposedContent) > maxContentBytes || (req.OriginalContent != nil && len(*req.OriginalContent) > maxContentBytes) {
		return DiffResult{}, ErrContentTooLarge
	}
	if req.DiffID == "" {
		req.DiffID = ulid.Make().String()
	}

	var wire diffResultWire
	err := c.call(ctx, MethodOpenDiff, req, &wire)
	if ctxErr := ctx.Err(); ctxErr != nil && errors.Is(err, ctxErr) {
		closeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), closeDiffTimeout)
		defer cancel()
		return DiffResult{}, errors.Join(err, c.CloseDiff(closeCtx, req.DiffID))
	}
	if err != nil {
		return DiffResult{}, err
	}

	return diffResult(req.DiffID, wire)
}

func diffResult(diffID string, wire diffResultWire) (DiffResult, error) {
	if wire.DiffID != diffID {
		return DiffResult{}, fmt.Errorf("%w: diff id %q, want %q", ErrInvalidResponse, wire.DiffID, diffID)
	}

	switch {
	case wire.Outcome == DiffAccepted && wire.Content != nil:
		return DiffResult{DiffID: diffID, Outcome: DiffAccepted, Content: *wire.Content}, nil
	case wire.Outcome == DiffRejected:
		return DiffResult{DiffID: diffID, Outcome: DiffRejected}, nil
	}
	return DiffResult{}, fmt.Errorf("%w: diff outcome %q", ErrInvalidResponse, wire.Outcome)
}

// CloseDiff closes the editor diff with the id diffID. The pending OpenDiff call then returns ErrDiffClosed.
func (c *Conn) CloseDiff(ctx context.Context, diffID string) error {
	if !c.info.Capabilities.OpenDiff {
		return fmt.Errorf("%s: %w", MethodCloseDiff, ErrUnsupported)
	}
	return c.call(ctx, MethodCloseDiff, closeDiffParams{DiffID: diffID}, nil)
}

// OpenFile opens the file at path in the editor. When pos is not nil, the editor shows that position.
func (c *Conn) OpenFile(ctx context.Context, path string, pos *Position) error {
	if !c.info.Capabilities.OpenFile {
		return fmt.Errorf("%s: %w", MethodOpenFile, ErrUnsupported)
	}
	if err := checkAbs(path); err != nil {
		return err
	}

	params := openFileParams{Path: path}
	if pos != nil {
		params.Line = &pos.Line
		params.Character = &pos.Character
	}
	return c.call(ctx, MethodOpenFile, params, nil)
}

// Close closes the connection with status 1000 and stops its goroutines. Calls that wait for a response then
// return ErrClosed.
func (c *Conn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		c.end(errClosedByClient)
		close(c.quit)

		err = c.ws.Close(websocket.StatusNormalClosure, "")
		if errors.Is(err, net.ErrClosed) {
			err = nil
		}
		c.wg.Wait()
	})
	return err
}

func checkAbs(path string) error {
	if !filepath.IsAbs(path) {
		return fmt.Errorf("%w: %q", ErrRelativePath, path)
	}
	return nil
}

func (c *Conn) call(ctx context.Context, method string, params, result any) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%s: %w", method, err)
	}

	c.mu.Lock()
	if c.cause != nil {
		cause := c.cause
		c.mu.Unlock()
		return fmt.Errorf("%s: %w: %w", method, ErrClosed, cause)
	}
	c.nextID++
	id := c.nextID
	reply := make(chan response, 1)
	c.pending[id] = reply
	c.mu.Unlock()
	defer c.forget(id)

	data, err := json.Marshal(request{JSONRPC: "2.0", ID: id, Method: method, Params: params})
	if err != nil {
		return fmt.Errorf("%s: encode request: %w", method, err)
	}
	if len(data) > maxMessageBytes {
		return fmt.Errorf("%s: %w", method, ErrMessageTooLarge)
	}

	writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), writeTimeout)
	err = c.ws.Write(writeCtx, websocket.MessageText, data)
	cancel()
	if err != nil {
		return fmt.Errorf("%s: %w: %w", method, ErrClosed, err)
	}

	select {
	case resp := <-reply:
		return decodeResponse(method, resp, result)
	case <-c.done:
		select {
		case resp := <-reply:
			return decodeResponse(method, resp, result)
		default:
			return fmt.Errorf("%s: %w: %w", method, ErrClosed, c.closeCause())
		}
	case <-ctx.Done():
		return fmt.Errorf("%s: %w", method, ctx.Err())
	}
}

func decodeResponse(method string, resp response, result any) error {
	if resp.err != nil {
		return fmt.Errorf("%s: %w", method, resp.err)
	}
	if result == nil {
		return nil
	}
	if err := json.Unmarshal(resp.result, result); err != nil {
		return fmt.Errorf("%s: %w: %w", method, ErrInvalidResponse, err)
	}
	return nil
}

func (c *Conn) forget(id int64) {
	c.mu.Lock()
	delete(c.pending, id)
	c.mu.Unlock()
}

func (c *Conn) closeCause() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cause
}

func (c *Conn) end(cause error) {
	c.mu.Lock()
	if c.cause == nil {
		c.cause = cause
	}
	c.mu.Unlock()
}

func (c *Conn) read() {
	defer func() {
		close(c.selections)
		close(c.done)
	}()

	for {
		_, data, err := c.ws.Read(context.Background())
		if err != nil {
			c.end(err)
			_ = c.ws.CloseNow()
			return
		}

		if err := c.dispatch(data); err != nil {
			c.end(err)
			_ = c.ws.CloseNow()
			return
		}
	}
}

func (c *Conn) dispatch(data []byte) error {
	var msg message
	if err := json.Unmarshal(data, &msg); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidResponse, err)
	}

	switch {
	case msg.Method == MethodSelectionChanged && msg.ID == nil:
		var selection Context
		if err := json.Unmarshal(msg.Params, &selection); err != nil {
			return fmt.Errorf("%w: %s: %w", ErrInvalidResponse, MethodSelectionChanged, err)
		}
		c.publishSelection(selection)
	case msg.Method == "" && msg.ID != nil:
		var id int64
		if err := json.Unmarshal(msg.ID, &id); err != nil {
			return fmt.Errorf("%w: response id %s: %w", ErrInvalidResponse, msg.ID, err)
		}
		c.deliver(id, response{result: msg.Result, err: msg.Error})
	}
	return nil
}

func (c *Conn) publishSelection(selection Context) {
	select {
	case c.selections <- selection:
		return
	default:
	}

	select {
	case <-c.selections:
	default:
	}
	c.selections <- selection
}

func (c *Conn) deliver(id int64, resp response) {
	c.mu.Lock()
	reply, ok := c.pending[id]
	delete(c.pending, id)
	c.mu.Unlock()

	if ok {
		reply <- resp
	}
}

func (c *Conn) ping() {
	ticker := time.NewTicker(pingInterval)
	defer ticker.Stop()

	for {
		select {
		case <-c.quit:
			return
		case <-c.done:
			return
		case <-ticker.C:
			ctx, cancel := context.WithTimeout(context.Background(), pingTimeout)
			err := c.ws.Ping(ctx)
			cancel()
			if err != nil {
				c.end(fmt.Errorf("ping: %w", err))
				_ = c.ws.CloseNow()
				return
			}
		}
	}
}
