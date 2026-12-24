package agentsession

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/agentwire"
	"github.com/nullify-platform/cli/internal/broadcast"
	"github.com/nullify-platform/cli/internal/termsafe"
)

// screenBuffer is a terminal that a test reads while Attach writes to it.
type screenBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *screenBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *screenBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// typing is keys that the person types after the terminal shows a text.
type typing struct{ after, keys string }

// host plays the host of a session behind the broadcast connection.
type host struct {
	mu     sync.Mutex
	joins  int
	inputs []agentwire.StreamFrame
}

// serve grants each join. The viewer may input when mayInput says so. It sends frames after the first grant, and later
// after each other one.
func (h *host) serve(mayInput func() bool, frames, later []agentwire.StreamFrame) func(context.Context, *websocket.Conn) {
	return func(ctx context.Context, conn *websocket.Conn) {
		for {
			_, raw, err := conn.Read(ctx)
			if err != nil {
				return
			}
			frame, err := agentwire.DecodeStreamFrame(raw)
			if err == nil {
				h.mu.Lock()
				h.inputs = append(h.inputs, frame)
				h.mu.Unlock()
				continue
			}

			envelope, _ := agentwire.NewEnvelope(testSession, "", agentwire.StreamJoined{StreamID: "s1", Epoch: 1, MayInput: mayInput(), ExpiresAt: time.Now().Add(time.Hour)})
			granted, _ := envelope.Encode()
			_ = conn.Write(ctx, websocket.MessageText, granted)
			h.mu.Lock()
			h.joins++
			next := frames
			frames = later
			h.mu.Unlock()
			for i := range next {
				next[i].Action, next[i].StreamID, next[i].Epoch = agentwire.ActionStream, "s1", max(next[i].Epoch, 1)
				sent, _ := json.Marshal(next[i])
				_ = conn.Write(ctx, websocket.MessageText, sent)
			}
		}
	}
}

func (h *host) joined() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.joins
}

func (h *host) typed() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	var keys strings.Builder
	for _, frame := range h.inputs {
		keys.Write(frame.Data)
	}
	return keys.String()
}

func TestAttach(t *testing.T) {
	data := func(seq int64, text string) agentwire.StreamFrame {
		return agentwire.StreamFrame{Type: agentwire.StreamFrameData, Seq: seq, Data: []byte(text)}
	}
	closed := func(reason string) agentwire.StreamFrame {
		return agentwire.StreamFrame{Type: agentwire.StreamFrameClose, Reason: reason}
	}
	const leave = "\x1dd"
	tests := []struct {
		name         string
		frames       []agentwire.StreamFrame
		later        []agentwire.StreamFrame
		takeOver     bool
		typing       []typing
		wantScreen   string
		wantJoins    int
		wantInput    string
		wantCommands []string
		wantErr      error
	}{
		{name: "keys stay here while the person only watches", frames: []agentwire.StreamFrame{data(1, "READY")}, typing: []typing{{"READY", "rm -rf /\r"}, {"View only", leave}}, wantScreen: "READY"},
		{name: "keys reach the session after a take-over", takeOver: true, typing: []typing{{"You have control", "ls\r"}, {"You have control", "\x1d\x1d"}, {"You have control", leave}},
			wantInput: "ls\r\x1d", wantCommands: []string{"takeover", "release"}},
		{name: "take over and give back with keys", frames: []agentwire.StreamFrame{data(1, "READY")}, typing: []typing{{"READY", "\x1dt"}, {"You have control", "a"}, {"You have control", "\x1dr"}, {"You gave back control", "b"}, {"You gave back control", leave}},
			wantInput: "a", wantCommands: []string{"takeover", "release"}},
		{name: "the keys show again after a new connection with control", frames: []agentwire.StreamFrame{data(1, "READY")}, later: []agentwire.StreamFrame{closed(agentwire.StreamCloseExpired)}, typing: []typing{{"READY", "\x1dt"}, {"\x1b[0;7m " + helpKeys, leave}}, wantJoins: 3, wantCommands: []string{"takeover", "release"}},
		{name: "a person who only watches cannot release", frames: []agentwire.StreamFrame{data(1, "READY")}, typing: []typing{{"READY", "\x1dr"}, {"You do not have control", leave}}},
		{name: "a repeated frame is drawn once", frames: []agentwire.StreamFrame{data(1, "one"), data(1, "one"), data(2, "two!")}, typing: []typing{{"two!", leave}}, wantScreen: "onetwo!"},
		{name: "an attack on the terminal is dropped", frames: []agentwire.StreamFrame{data(1, "a\x1b]52;c;ZXZpbA=="), data(2, "\x07b\x1b[6nc!")}, typing: []typing{{"c!", leave}}, wantScreen: "abc!"},
		{name: "the session ends", frames: []agentwire.StreamFrame{data(1, "bye"), closed(agentwire.StreamCloseEnded)}, wantScreen: "bye"},
		{name: "it joins again when Nullify could not check the person", frames: []agentwire.StreamFrame{closed(agentwire.StreamCloseUnavailable)}, later: []agentwire.StreamFrame{data(1, "BACK")}, typing: []typing{{"BACK", leave}}, wantScreen: "Connecting again", wantJoins: 2},
		{name: "it gives up when Nullify still cannot check the person", frames: []agentwire.StreamFrame{closed(agentwire.StreamCloseUnavailable)}, later: []agentwire.StreamFrame{closed(agentwire.StreamCloseUnavailable)}, wantErr: ErrStreamEnded},
		{name: "the person may not watch", frames: []agentwire.StreamFrame{closed(agentwire.StreamCloseUnauthorized)}, wantErr: ErrStreamEnded},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := &host{}
			var srv *server
			control := func() []string {
				kinds := []string{}
				for _, body := range srv.sent(commandsRoute) {
					var command struct{ Kind string }
					_ = json.Unmarshal([]byte(body), &command)
					kinds = append(kinds, command.Kind)
				}
				return kinds
			}
			srv = newServer(t, map[string][]reply{
				getRoute: {ok(t, detail("running"))}, streamsRoute: {ok(t, map[string]any{"streamId": "s1"})}, commandsRoute: {ok(t, map[string]any{})},
				eventsRoute: {ok(t, events("", event("e9", eventAck, `{"controlId":"CONTROL-ID","status":"applied"}`)))},
			}, h.serve(func() bool { return len(control()) == 1 }, tt.frames, tt.later))
			screen, keys := &screenBuffer{}, make(chan []byte, len(tt.typing))
			typed := make(chan bool, 1)
			go func() {
				shown := true
				for _, step := range tt.typing {
					for try := 0; try < 10_000 && !strings.Contains(screen.String(), step.after); try++ {
						time.Sleep(time.Millisecond)
					}
					shown = shown && strings.Contains(screen.String(), step.after)
					time.Sleep(20 * time.Millisecond)
					keys <- []byte(step.keys)
				}
				typed <- shown
			}()

			err := srv.session().Attach(t.Context(), Terminal{Out: screen, Keys: keys, Size: Size{Cols: 80, Rows: 24}}, tt.takeOver)

			require.ErrorIs(t, err, tt.wantErr)
			require.True(t, <-typed)
			require.Contains(t, screen.String(), tt.wantScreen)
			require.NotContains(t, screen.String(), "\x1b]")
			require.NotContains(t, screen.String(), "\x1b[6n")
			require.Equal(t, tt.wantInput, h.typed())
			require.GreaterOrEqual(t, h.joined(), tt.wantJoins)
			require.Equal(t, append([]string{}, tt.wantCommands...), control())
		})
	}
}

func TestAttachDrawsItsHelpAgainOnlyOnAnErasedScreen(t *testing.T) {
	const help = "\x1b7\x1b(B\x0f\x1b[24;1H\x1b[0;7m View only."
	tests := []struct {
		name      string
		frames    []agentwire.StreamFrame
		after     string
		wantHelps int
	}{
		{name: "the program clears the screen", frames: []agentwire.StreamFrame{{Data: []byte("\x1b[2J\x1b[HREADY")}}, after: "READY" + help, wantHelps: 2},
		{name: "the program erases from the first cell", frames: []agentwire.StreamFrame{{Data: []byte("\x1b[H\x1b[JREADY")}}, after: "READY" + help, wantHelps: 2},
		{name: "the host starts the terminal again", frames: []agentwire.StreamFrame{{Data: []byte("one")}, {Epoch: 2, Data: []byte("again")}}, after: "again", wantHelps: 2},
		{name: "the output scrolls", frames: []agentwire.StreamFrame{{Data: []byte("line A")}, {Data: []byte("\r\nline B")}, {Data: []byte("\r\nline C")}}, after: "line A\r\nline B\r\nline C", wantHelps: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for i := range tt.frames {
				tt.frames[i].Type, tt.frames[i].Seq = agentwire.StreamFrameData, int64(i+1)
			}
			h := &host{}
			srv := newServer(t, map[string][]reply{getRoute: {ok(t, detail("running"))}, streamsRoute: {ok(t, map[string]any{"streamId": "s1"})}},
				h.serve(func() bool { return false }, tt.frames, nil))
			session := srv.session()
			session.timing.noteTime = time.Minute
			screen, keys := &screenBuffer{}, make(chan []byte, 1)
			go func() {
				for try := 0; try < 10_000 && !strings.Contains(screen.String(), tt.after); try++ {
					time.Sleep(time.Millisecond)
				}
				keys <- []byte("\x1dd")
			}()

			require.ErrorIs(t, session.Attach(t.Context(), Terminal{Out: screen, Keys: keys, Size: Size{Cols: 80, Rows: 24}}, false), nil)

			require.Contains(t, screen.String(), tt.after)
			require.Equal(t, tt.wantHelps, strings.Count(screen.String(), help))
		})
	}
}

var notReleased = reply{status: http.StatusPreconditionFailed, body: `{"code":"conflict","message":"You are not in control of this session."}`}

func TestAttachGivesBackControlItMayHave(t *testing.T) {
	applied := ok(t, events("", event("e9", eventAck, `{"controlId":"CONTROL-ID","status":"applied"}`)))
	refused := ok(t, events("", event("e9", eventAck, `{"controlId":"CONTROL-ID","status":"error","detail":"taken_over"}`)))
	lost, accepted := reply{status: http.StatusBadGateway, body: `{}`}, ok(t, map[string]any{})
	tests := []struct {
		name     string
		commands []reply
		events   []reply
		after    string
		want     []string
	}{
		{name: "the answer to the take-over is lost", commands: []reply{lost, accepted}, events: []reply{applied}, after: "502", want: []string{"takeover", "release"}},
		{name: "the server says that another person has control by then", commands: []reply{accepted, notReleased}, events: []reply{applied}, after: "You have control", want: []string{"takeover", "release"}},
		{name: "the host acts on the take-over after the person left", commands: []reply{lost, notReleased, accepted}, events: []reply{applied}, after: "502", want: []string{"takeover", "release", "release"}},
		{name: "a poll fails", commands: []reply{accepted}, events: []reply{lost, applied}, after: "You have control", want: []string{"takeover", "release"}},
		{name: "the host refuses", commands: []reply{accepted}, events: []reply{refused}, after: "another person has control", want: []string{"takeover"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := &host{}
			srv := newServer(t, map[string][]reply{getRoute: {ok(t, detail("running"))}, streamsRoute: {ok(t, map[string]any{"streamId": "s1"})}, commandsRoute: tt.commands, eventsRoute: tt.events},
				h.serve(func() bool { return true }, nil, nil))
			screen, keys := &screenBuffer{}, make(chan []byte, 1)
			go func() {
				for try := 0; try < 10_000 && !strings.Contains(screen.String(), tt.after); try++ {
					time.Sleep(time.Millisecond)
				}
				keys <- []byte("\x1dd")
			}()

			require.NoError(t, srv.session().Attach(t.Context(), Terminal{Out: screen, Keys: keys, Size: Size{Cols: 80, Rows: 24}}, true))

			require.Contains(t, screen.String(), tt.after)
			require.True(t, strings.HasSuffix(screen.String(), termsafe.ScreenLeave))
			kinds := []string{}
			for _, body := range srv.sent(commandsRoute) {
				var command struct{ Kind string }
				require.NoError(t, json.Unmarshal([]byte(body), &command))
				kinds = append(kinds, command.Kind)
			}
			require.Equal(t, tt.want, kinds)
		})
	}
}

func TestAttachSaysThatControlCanStillCome(t *testing.T) {
	tests := []struct {
		name   string
		typing []typing
	}{
		{name: "the person leaves", typing: []typing{{"502", "\x1dd"}}},
		{name: "the person tries to give it back first", typing: []typing{{"502", "\x1dr"}, {"the host did not answer", "\x1dd"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := newServer(t, map[string][]reply{
				getRoute: {ok(t, detail("running"))}, streamsRoute: {ok(t, map[string]any{"streamId": "s1"})},
				commandsRoute: {{status: http.StatusBadGateway, body: `{}`}, notReleased},
			}, (&host{}).serve(func() bool { return false }, nil, nil))
			session := srv.session()
			session.timing.releaseWait = time.Second
			screen, keys := &screenBuffer{}, make(chan []byte, len(tt.typing))
			go func() {
				for _, step := range tt.typing {
					for try := 0; try < 10_000 && !strings.Contains(screen.String(), step.after); try++ {
						time.Sleep(time.Millisecond)
					}
					keys <- []byte(step.keys)
				}
			}()

			require.ErrorIs(t, session.Attach(t.Context(), Terminal{Out: screen, Keys: keys, Size: Size{Cols: 80, Rows: 24}}, true), ErrMayGetControl)
		})
	}
}

func TestAttachWithControlFromBefore(t *testing.T) {
	accepted := ok(t, map[string]any{})
	tests := []struct {
		name     string
		commands []reply
		typing   string
		after    string
		mayInput bool
		want     int
	}{
		{name: "the person gives it back with a key", commands: []reply{accepted}, typing: "\x1dr", after: "You gave back control", mayInput: true, want: 1},
		{name: "another person took over since", commands: []reply{notReleased}, typing: "\x1dr", after: "You do not have control", want: 1},
		{name: "it stays when the person leaves", typing: "", after: "You still have control", mayInput: true, want: 0},
		{name: "another person took over before the terminal opened", typing: "", after: "View only", want: 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			session := detail("running")
			session.ControlledByMe = true
			srv := newServer(t, map[string][]reply{
				getRoute: {ok(t, session)}, streamsRoute: {ok(t, map[string]any{"streamId": "s1"})}, commandsRoute: tt.commands,
				eventsRoute: {ok(t, events("", event("e9", eventAck, `{"controlId":"CONTROL-ID","status":"applied"}`)))},
			}, (&host{}).serve(func() bool { return tt.mayInput }, nil, nil))
			screen, keys := &screenBuffer{}, make(chan []byte, 2)
			keys <- []byte(tt.typing)
			go func() {
				for try := 0; try < 10_000 && !strings.Contains(screen.String(), tt.after); try++ {
					time.Sleep(time.Millisecond)
				}
				keys <- []byte("\x1dd")
			}()

			require.ErrorIs(t, srv.session().Attach(t.Context(), Terminal{Out: screen, Keys: keys, Size: Size{Cols: 80, Rows: 24}}, false), nil)

			require.Contains(t, screen.String(), tt.after)
			require.Len(t, srv.sent(commandsRoute), tt.want)
		})
	}
}

// beforeContract is a session of a server that lacks the release check.
var beforeContract = reply{status: http.StatusOK, body: `{"id":"s1","sessions":[{"id":"s1","viewerCan":{"drive":true,"answer":true,"cancel":true}}],"status":"running","capabilities":["pty"],"viewerCan":{"drive":true,"answer":true,"cancel":true}}`}

func TestAttachRefusals(t *testing.T) {
	noTerminal := detail("running")
	noTerminal.Capabilities = nil
	tests := []struct {
		name    string
		session func(srv *server) *Session
		get     reply
		streams int
		wantErr error
	}{
		{name: "a session with no terminal opens no stream", session: (*server).session, get: ok(t, noTerminal), wantErr: ErrNoTerminal},
		{name: "a server from before this contract", session: (*server).session, get: beforeContract, wantErr: ErrServerVersion},
		{name: "a login with no live connection", session: func(srv *server) *Session { return New(testSession, srv.client(), nil) }, get: ok(t, detail("running")), wantErr: ErrNoLive},
		{name: "a server that refuses the live connection", session: (*server).session, get: ok(t, detail("running")), streams: 1, wantErr: broadcast.ErrRefused},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := newServer(t, map[string][]reply{getRoute: {tt.get}, streamsRoute: {ok(t, map[string]any{"streamId": "s1"})}}, nil)
			require.ErrorIs(t, tt.session(srv).Attach(t.Context(), Terminal{Out: &screenBuffer{}}, false), tt.wantErr)
			require.Len(t, srv.sent(streamsRoute), tt.streams)
			require.Empty(t, srv.sent(commandsRoute))
		})
	}
}
