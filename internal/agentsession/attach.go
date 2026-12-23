package agentsession

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"time"

	"github.com/oklog/ulid/v2"

	"github.com/nullify-platform/cli/internal/agentwire"
	"github.com/nullify-platform/cli/internal/api"
	"github.com/nullify-platform/cli/internal/api/models"
	"github.com/nullify-platform/cli/internal/apierror"
	"github.com/nullify-platform/cli/internal/broadcast"
	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/termsafe"
)

const (
	// prefixKey is Ctrl-], which starts a key of the CLI itself.
	prefixKey = 0x1d

	sendTimeout = 10 * time.Second

	canInput = "input"

	// codeConflict is the code of a request that does not fit the state of the
	// session.
	codeConflict = "conflict"

	helpKeys   = "Ctrl-] then t: take over, r: give back, d: leave, Ctrl-]: send Ctrl-]"
	helpView   = "View only. " + helpKeys
	helpPaused = "The terminal paused. Press any key to continue, or Ctrl-] d to leave"
)

var (
	// ErrStreamEnded reports a terminal that Nullify or its host closed.
	ErrStreamEnded = errors.New("the terminal of the session closed")

	// ErrNoTerminal reports a session with no terminal to show.
	ErrNoTerminal = errors.New("this session shows no terminal now: its agent has none, its host is offline, or the Nullify CLI on its host needs an update; 'nullify agent follow' shows what it does")

	// ErrMayGetControl reports a take-over that the host can still act on after
	// the person left.
	ErrMayGetControl = errors.New("the host of the session has not answered your take-over yet, so you can still get control; to give it back, run 'nullify agent attach <session-id> --take-over' and leave")

	// ErrConnectionLost reports a live connection that did not come back.
	ErrConnectionLost = errors.New("lost the connection to Nullify")
)

// closeReasons says why a terminal closed for good.
var closeReasons = map[string]string{
	agentwire.StreamCloseUnauthorized: "you may not watch it; a laptop shows its terminal only to its owner",
	agentwire.StreamCloseUnavailable:  "Nullify could not check that you may watch it; try again later",
	agentwire.ErrorCodeHostGone:       "its host is offline",
	agentwire.ErrorCodeNotFound:       "it is no longer open",
	agentwire.ErrorCodeTooManyViewers: "too many people watch it",
	agentwire.ErrorCodeRateLimited:    "Nullify is busy; try again later",
}

// Size is the size of a terminal in characters.
type Size struct{ Cols, Rows int }

// Terminal is the local terminal that Attach draws on.
type Terminal struct {
	Out   io.Writer
	Keys  <-chan []byte
	Sizes <-chan Size
	Size  Size
}

type dialed struct {
	conn *broadcast.Conn
	err  error
}

type received struct {
	conn *broadcast.Conn
	data []byte
	err  error
}

type commandDone struct {
	kind string
	err  error
	// refused says that the command surely did not act.
	refused bool
	// held says that the person could have control before the command.
	held bool
	// confirmed says that the host had confirmed the control before the command.
	confirmed bool
	// notMine says that a release found no control of this person.
	notMine bool
	// controller is who had control after a take-over.
	controller *models.EndpointsAgentSessionController
}

// viewer shows one terminal stream. One goroutine owns its fields.
type viewer struct {
	session  *Session
	terminal Terminal
	screen   *termsafe.Screen
	streamID string

	dials    chan dialed
	messages chan received
	commands chan commandDone
	retry    <-chan time.Time
	claim    <-chan time.Time
	stopKeep func()

	conn     *broadcast.Conn
	attempts int
	// grantedAt is when the grant that ended last had begun.
	grantedAt time.Time
	joinID    string
	granted   bool
	paused    bool
	rejoined  time.Time
	epoch     int64
	last      int64

	mayInput    bool
	claimUntil  time.Time
	driving     bool
	tookControl bool
	// confirmed says that the host acted on the last take-over.
	confirmed  bool
	commanding bool
	// before had control when Attach began, and mine is the control of the
	// person here, when the server names it.
	before  *models.EndpointsAgentSessionController
	mine    *models.EndpointsAgentSessionController
	prefix  bool
	sent    int64
	pending []byte
	resize  bool

	// note is the text of the CLI on the last line. It comes back until
	// noteUntil when the program of the session erases the screen.
	note      string
	noteUntil time.Time
}

// Attach shows the terminal of the session on terminal until the person
// leaves, the session ends or ctx ends. It only watches: keys reach the
// session after the person takes over, with takeOver or with a key. When
// Attach ends it restores the screen and gives back the control that it took.
func (s *Session) Attach(ctx context.Context, terminal Terminal, takeOver bool) error {
	if s.live == nil {
		return ErrNoLive
	}
	session, err := s.Get(ctx)
	if err != nil {
		return err
	}
	if !HasTerminal(session) {
		return ErrNoTerminal
	}
	interactive := slices.Contains(session.ViewerCan, canInput)
	stream, err := s.api.CreateManagerAgentSessionsSessionIdStreams(ctx, api.CreateManagerAgentSessionsSessionIdStreamsInput{
		SessionID: s.id, Kind: agentwire.StreamPTY, Interactive: &interactive,
	})
	if err != nil {
		return err
	}

	runCtx, stop := context.WithCancel(ctx)
	v := &viewer{
		session: s, terminal: terminal, screen: termsafe.NewScreen(terminal.Out), streamID: stream.StreamID, before: session.Controller,
		dials: make(chan dialed), messages: make(chan received), commands: make(chan commandDone), stopKeep: func() {},
	}
	err = v.watch(runCtx, takeOver)
	stop()
	v.hangUp()
	if !v.tookControl {
		return err
	}

	given := make(chan error, 1)
	go func() { given <- v.giveBack(ctx) }()
	giveBackErr := discardKeys(terminal.Keys, given)
	if giveBackErr != nil && errors.Is(err, context.Canceled) {
		return giveBackErr
	}
	return errors.Join(err, giveBackErr)
}

// watch opens the screen of the session and closes it again before the
// control goes back, so the local terminal is normal during that request.
func (v *viewer) watch(ctx context.Context, takeOver bool) error {
	if _, err := io.WriteString(v.terminal.Out, termsafe.ScreenEnter); err != nil {
		return fmt.Errorf("write to the terminal: %w", err)
	}
	defer func() { _, _ = io.WriteString(v.terminal.Out, termsafe.ScreenLeave) }()
	return v.run(ctx, takeOver)
}

// discardKeys reads the keys that come until done gives its result. They were
// for the session and must not reach the shell.
func discardKeys(keys <-chan []byte, done <-chan error) error {
	for {
		select {
		case err := <-done:
			return err
		case _, open := <-keys:
			if !open {
				return <-done
			}
		}
	}
}

// notInControl reports a release that the server refused because the person
// here does not have control, so there is nothing to give back.
func notInControl(err error) bool {
	var apiErr *apierror.APIError
	return errors.As(err, &apiErr) && apiErr.Code == codeConflict
}

// others reports whether controller is another person than the one here.
func (v *viewer) others(controller *models.EndpointsAgentSessionController) bool {
	switch {
	case controller == nil:
		return false
	case v.mine != nil:
		return controller.UserID != v.mine.UserID
	}
	return v.before != nil && *controller == *v.before
}

// giveBack releases the control of the session after the person left, also
// when ctx has ended. It leaves the control of another person alone. A host
// that has not confirmed the take-over can still act on it, so giveBack tries
// again until the release works or its time ends.
func (v *viewer) giveBack(ctx context.Context) error {
	s := v.session
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.timing.releaseWait)
	defer cancel()
	waiting := false
	for {
		session, err := s.Get(ctx)
		if err == nil && agentwire.IsTerminalStatus(session.Status) {
			return nil
		}
		notMine := err == nil && v.others(session.Controller)
		if !notMine {
			_, err = s.Send(ctx, agentwire.CommandRelease, "", "")
			notMine = notInControl(err)
		}
		switch {
		case err == nil && !notMine, notMine && v.confirmed:
			return nil
		case !notMine && !waiting:
			return fmt.Errorf("give back the control of the session: %w", err)
		}
		waiting = true
		if sleep(ctx, s.timing.ackPoll) != nil {
			return ErrMayGetControl
		}
	}
}

func (v *viewer) run(ctx context.Context, takeOver bool) error {
	v.dial(ctx)
	if takeOver {
		v.command(ctx, agentwire.CommandTakeover)
	}
	renew := time.NewTicker(v.session.timing.renew)
	defer renew.Stop()
	batch := time.NewTicker(v.session.timing.inputBatch)
	defer batch.Stop()

	for {
		var err error
		left := false
		select {
		case <-ctx.Done():
			return ctx.Err()
		case d := <-v.dials:
			err = v.connected(ctx, d)
		case m := <-v.messages:
			err = v.message(ctx, m)
		case done := <-v.commands:
			v.commandDone(ctx, done)
		case keys, open := <-v.terminal.Keys:
			left = !open || v.typed(ctx, keys)
		case size := <-v.terminal.Sizes:
			v.terminal.Size, v.resize = size, true
		case <-batch.C:
			v.sendInput(ctx)
		case <-renew.C:
			v.join(ctx)
		case <-v.retry:
			v.retry = nil
			v.again(ctx)
		case <-v.claim:
			v.claimAgain(ctx)
		}
		if left || errors.Is(err, errLeft) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

var (
	errLeft     = errors.New("the terminal ended")
	errNoAnswer = errors.New("the host did not answer")
)

func (v *viewer) dial(ctx context.Context) {
	go func() {
		conn, err := v.session.live.Dial(ctx)
		select {
		case v.dials <- dialed{conn: conn, err: err}:
		case <-ctx.Done():
			if conn != nil {
				_ = conn.CloseNow()
			}
		}
	}()
}

func (v *viewer) connected(ctx context.Context, d dialed) error {
	if errors.Is(d.err, broadcast.ErrRefused) {
		return d.err
	}
	if d.err != nil {
		return v.later(fmt.Errorf("%w: %w", ErrConnectionLost, d.err))
	}

	v.conn, v.sent = d.conn, 0
	v.stopKeep = d.conn.KeepAlive(v.session.timing.keepAlive)
	go v.read(ctx, d.conn)
	v.paused = false
	v.join(ctx)
	return nil
}

func (v *viewer) read(ctx context.Context, conn *broadcast.Conn) {
	for {
		_, data, err := conn.Read(ctx)
		select {
		case v.messages <- received{conn: conn, data: data, err: err}:
		case <-ctx.Done():
			return
		}
		if err != nil {
			return
		}
	}
}

func (v *viewer) hangUp() {
	v.stopKeep()
	v.stopKeep = func() {}
	if v.conn != nil {
		_ = v.conn.CloseNow()
	}
	v.conn, v.granted, v.mayInput = nil, false, false
}

// later tries to connect or join again after a delay, and returns err after
// too many tries. The tries count again from zero after a grant that lasted.
func (v *viewer) later(err error) error {
	if !v.grantedAt.IsZero() && time.Since(v.grantedAt) > v.session.timing.rejoinWindow {
		v.attempts = 0
	}
	v.grantedAt = time.Time{}
	if v.attempts >= v.session.timing.maxReconnects {
		return err
	}
	delay := min(v.session.timing.retry<<v.attempts, v.session.timing.retryMax)
	v.attempts++
	v.status("Connecting again")
	v.retry = time.After(delay)
	return nil
}

func (v *viewer) again(ctx context.Context) {
	if v.conn == nil {
		v.dial(ctx)
		return
	}
	v.paused = false
	v.join(ctx)
}

// join asks for a grant to watch the stream, or renews it.
func (v *viewer) join(ctx context.Context) {
	if v.conn == nil || v.paused {
		return
	}
	v.joinID = ulid.Make().String()
	envelope, err := agentwire.NewEnvelope(v.joinID, "", agentwire.StreamJoin{StreamID: v.streamID})
	if err != nil {
		return
	}
	payload, err := envelope.Encode()
	if err != nil {
		return
	}
	v.send(ctx, payload)
}

// send writes a message. A failed write also fails the read, which connects
// again.
func (v *viewer) send(ctx context.Context, payload []byte) {
	ctx, cancel := context.WithTimeout(ctx, sendTimeout)
	defer cancel()
	_ = v.conn.Send(ctx, payload)
}

func (v *viewer) message(ctx context.Context, m received) error {
	if m.conn != v.conn {
		return nil
	}
	if m.err != nil {
		v.hangUp()
		return v.later(fmt.Errorf("%w: %w", ErrConnectionLost, m.err))
	}

	var head struct {
		Action string `json:"action"`
	}
	if json.Unmarshal(m.data, &head) != nil {
		return nil
	}
	switch head.Action {
	case agentwire.ActionStream:
		return v.frame(ctx, m.data)
	case agentwire.ActionAgent:
		return v.envelope(ctx, m.data)
	}
	return nil
}

func (v *viewer) envelope(ctx context.Context, raw []byte) error {
	_, body, err := agentwire.DecodeEnvelope(raw)
	if err != nil {
		return nil
	}
	switch body := body.(type) {
	case *agentwire.StreamJoined:
		if body.StreamID == v.streamID && !v.paused {
			return v.joined(ctx, body)
		}
	case *agentwire.Error:
		if body.StreamID == v.streamID || body.RefID == v.joinID {
			return v.refused(body)
		}
	}
	return nil
}

func (v *viewer) joined(ctx context.Context, grant *agentwire.StreamJoined) error {
	first := !v.granted
	v.granted = true
	if first {
		v.grantedAt = time.Now()
	}
	v.follow(grant.Epoch)

	lost := v.driving && v.mayInput && !grant.MayInput
	v.mayInput = grant.MayInput
	switch {
	case lost:
		v.driving, v.tookControl = false, false
		v.status("Another person took control. " + helpView)
	case v.claim != nil && grant.MayInput:
		v.claim, v.driving, v.resize = nil, true, true
		v.status("You have control. " + helpKeys)
		v.sendInput(ctx)
	case first && v.driving:
		v.resize = true
		v.status(helpKeys)
	case first && v.claim == nil:
		v.status(helpView)
	}
	return nil
}

// refused handles an error of the server. A refused key or renewal does not
// end the view while there is a grant.
func (v *viewer) refused(e *agentwire.Error) error {
	if e.Seq > 0 {
		v.status("The session did not take the last keys")
		return nil
	}
	busy := e.Code == agentwire.ErrorCodeInternal || e.Code == agentwire.ErrorCodeRateLimited
	if v.granted && busy {
		return nil
	}

	err := streamClosed(e.Code, e.Message)
	if busy {
		v.paused = true
		return v.later(err)
	}
	return err
}

func (v *viewer) frame(ctx context.Context, raw []byte) error {
	frame, err := agentwire.DecodeStreamFrame(raw)
	if err != nil || frame.StreamID != v.streamID || frame.Epoch > 0 && frame.Epoch < v.epoch {
		return nil
	}
	switch frame.Type {
	case agentwire.StreamFrameClose:
		return v.closed(frame.Reason)
	case agentwire.StreamFrameData:
		v.follow(frame.Epoch)
		if frame.Seq <= v.last {
			return nil
		}
		v.last = frame.Seq
		if _, err := v.screen.Write(frame.Data); err != nil {
			return fmt.Errorf("write to the terminal: %w", err)
		}
		if v.screen.Erased() {
			v.noteAgain()
		}
	}
	return nil
}

// follow clears the screen when the host starts the stream again.
func (v *viewer) follow(epoch int64) {
	if epoch <= v.epoch {
		return
	}
	if v.epoch > 0 {
		v.screen.Reset()
		_, _ = io.WriteString(v.terminal.Out, termsafe.ScreenClear)
		v.noteAgain()
	}
	v.epoch, v.last = epoch, 0
}

func (v *viewer) closed(reason string) error {
	v.granted, v.mayInput = false, false
	switch reason {
	case agentwire.StreamCloseEnded, agentwire.StreamCloseByViewer:
		return errLeft
	case agentwire.StreamCloseRateLimited, agentwire.StreamCloseUnavailable:
		v.paused = true
		return v.later(streamClosed(reason, ""))
	case agentwire.StreamCloseExpired, agentwire.StreamCloseSlowViewer:
		if time.Since(v.rejoined) > v.session.timing.rejoinWindow {
			v.rejoined, v.retry = time.Now(), time.After(0)
			return nil
		}
	case agentwire.StreamCloseNoViewers, agentwire.StreamCloseIdle:
	default:
		return streamClosed(reason, "")
	}
	v.paused = true
	v.status(helpPaused)
	return nil
}

func streamClosed(code, message string) error {
	why, ok := closeReasons[code]
	if !ok {
		why = chat.SafeLine(message)
	}
	if why == "" {
		why = chat.SafeLine(code)
	}
	return fmt.Errorf("%w: %s", ErrStreamEnded, why)
}

// typed reads keys and reports whether the person leaves.
func (v *viewer) typed(ctx context.Context, keys []byte) bool {
	input := make([]byte, 0, len(keys))
	for _, key := range keys {
		if !v.prefix {
			v.prefix = key == prefixKey
			if !v.prefix {
				input = append(input, key)
			}
			continue
		}
		v.prefix = false
		switch key {
		case 'd', 'q':
			return true
		case 't':
			v.command(ctx, agentwire.CommandTakeover)
		case 'r':
			if !v.tookControl {
				v.status("You do not have control. " + helpKeys)
				break
			}
			v.command(ctx, agentwire.CommandRelease)
		case prefixKey:
			input = append(input, key)
		default:
			v.status(helpKeys)
		}
	}
	if v.prefix {
		v.status(helpKeys)
	}
	v.input(ctx, input)
	return false
}

func (v *viewer) input(ctx context.Context, input []byte) {
	switch {
	case len(input) == 0:
	case v.paused && v.retry == nil:
		v.again(ctx)
	case v.driving && v.mayInput:
		v.pending = append(v.pending, input...)
	case !bytes.HasPrefix(input, []byte{0x1b}):
		v.status(helpView)
	}
}

// command sends a take-over or a release. One runs at a time, so that they
// reach the host in the order of the keys.
func (v *viewer) command(ctx context.Context, kind string) {
	if v.commanding {
		v.status("Wait: the host has not answered the last request yet. " + helpKeys)
		return
	}
	held, confirmed := v.tookControl, v.confirmed
	v.commanding = true
	v.driving, v.claim, v.pending = false, nil, nil
	if kind == agentwire.CommandTakeover {
		v.tookControl, v.confirmed = true, false
		v.status("Asking the host for control")
	}
	go func() {
		done := v.runCommand(ctx, kind, confirmed)
		done.held, done.confirmed = held, confirmed
		select {
		case v.commands <- done:
		case <-ctx.Done():
		}
	}()
}

// runCommand sends a command and waits for it. The result is not refused when
// the command can still have acted, for example after a lost answer. A release
// leaves the control of another person alone.
func (v *viewer) runCommand(ctx context.Context, kind string, confirmed bool) commandDone {
	notReleased := commandDone{kind: kind, notMine: true}
	if !confirmed {
		notReleased = commandDone{kind: kind, err: errNoAnswer}
	}
	if kind == agentwire.CommandRelease {
		if session, err := v.session.Get(ctx); err == nil && v.others(session.Controller) {
			return notReleased
		}
	}

	command, err := v.session.Send(ctx, kind, "", "")
	if kind == agentwire.CommandRelease && notInControl(err) {
		return notReleased
	}
	if err != nil {
		var apiErr *apierror.APIError
		return commandDone{kind: kind, err: err, refused: errors.As(err, &apiErr) && apiErr.StatusCode < http.StatusInternalServerError}
	}
	acted, err := command.Wait(ctx)
	if err == nil && !acted {
		err = errNoAnswer
	}
	if err != nil || kind != agentwire.CommandTakeover {
		return commandDone{kind: kind, err: err, refused: errors.Is(err, ErrCommandRefused)}
	}

	done := commandDone{kind: kind}
	if session, err := v.session.Get(ctx); err == nil {
		done.controller = session.Controller
	}
	return done
}

// commandDone goes on after a command. The server decides who may type when a
// viewer joins, so a take-over joins again until the grant allows it.
func (v *viewer) commandDone(ctx context.Context, done commandDone) {
	v.commanding = false
	if done.refused && done.kind == agentwire.CommandTakeover {
		v.tookControl, v.confirmed = done.held, done.confirmed
	}
	switch {
	case done.err != nil:
		v.status(chat.SafeLine(done.err.Error()))
	case done.notMine:
		v.tookControl = false
		v.status("You do not have control. " + helpView)
		v.join(ctx)
	case done.kind == agentwire.CommandRelease:
		v.tookControl = false
		v.status("You gave back control. " + helpView)
		v.join(ctx)
	default:
		v.tookControl, v.confirmed = true, true
		if !v.others(done.controller) {
			v.mine = done.controller
		}
		v.claimUntil = time.Now().Add(v.session.timing.claimWait)
		v.claimAgain(ctx)
	}
}

func (v *viewer) claimAgain(ctx context.Context) {
	if time.Now().After(v.claimUntil) {
		v.claim = nil
		v.status("Nullify did not give you control. " + helpView)
		return
	}
	v.claim = time.After(v.session.timing.claimRetry)
	v.join(ctx)
}

// sendInput sends the size and the keys of one interval as one frame each.
func (v *viewer) sendInput(ctx context.Context) {
	if v.conn == nil || !v.driving || !v.mayInput {
		return
	}
	if v.resize && v.terminal.Size.Cols > 0 && v.terminal.Size.Rows > 0 {
		v.resize = false
		v.sendFrame(ctx, agentwire.StreamFrame{Type: agentwire.StreamFrameResize, Cols: v.terminal.Size.Cols, Rows: v.terminal.Size.Rows})
		return
	}
	if len(v.pending) == 0 {
		return
	}
	size := min(len(v.pending), agentwire.MaxStreamDataBytes)
	v.sendFrame(ctx, agentwire.StreamFrame{Type: agentwire.StreamFrameInput, Data: v.pending[:size]})
	v.pending = v.pending[size:]
}

func (v *viewer) sendFrame(ctx context.Context, frame agentwire.StreamFrame) {
	v.sent++
	frame.Action, frame.StreamID, frame.Seq = agentwire.ActionStream, v.streamID, v.sent
	payload, err := json.Marshal(frame)
	if err != nil {
		return
	}
	v.send(ctx, payload)
}

// status shows text on the last line of the screen, until the program of the
// session draws there. For noteTime it comes back when the screen is erased.
func (v *viewer) status(text string) {
	v.note, v.noteUntil = text, time.Now().Add(v.session.timing.noteTime)
	v.drawNote()
}

func (v *viewer) noteAgain() {
	if time.Now().Before(v.noteUntil) {
		v.drawNote()
	}
}

func (v *viewer) drawNote() {
	runes := []rune(" " + v.note + " ")
	if cols := v.terminal.Size.Cols; cols > 0 && len(runes) > cols {
		runes = runes[:cols]
	}
	_, _ = fmt.Fprintf(v.terminal.Out, "\x1b7\x1b(B\x0f\x1b[%d;1H\x1b[0;7m%s\x1b[0m\x1b[K\x1b8", max(v.terminal.Size.Rows, 1), string(runes))
}
