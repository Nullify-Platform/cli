package agentlink

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/oklog/ulid/v2"
	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/agentwire"
)

func TestLinkNotFoundReleasesInflightBytesAndDropsDeadCancels(t *testing.T) {
	f := newFakeNullify(t)
	f.autoAck = false
	f.cancelAck = false

	local := newFakeLocal(
		[]Session{
			{
				LocalID:  "work-dead",
				RemoteID: "remote-dead",
				Status:   agentwire.StatusRunning,
				LastSeq:  2,
				Cancels:  []agentwire.RequestCancel{{RequestID: "req-dead", Reason: agentwire.CancelNotNeeded}},
			},
			{
				LocalID:  "work-live",
				RemoteID: "remote-live",
				Status:   agentwire.StatusRunning,
				LastSeq:  2,
			},
		},
		map[string][]Item{
			"work-dead": items(epochA, 1, 2),
			"work-live": items(epochA, 1, 2),
		},
	)

	startLink(t, f, local, testEnrolment(KindServer, ""), Config{SyncLevel: agentwire.SyncFull})

	cancelEnvs := f.waitFor(agentwire.TypeRequestCancel, 1)
	require.Equal(t, "remote-dead", cancelEnvs[0].SessionID)

	eventEnvs := f.waitFor(agentwire.TypeEvents, 2)
	var deadEventEnvID string
	for _, env := range eventEnvs {
		if env.SessionID == "remote-dead" {
			deadEventEnvID = env.ID
		}
	}
	require.NotEmpty(t, deadEventEnvID)

	f.mu.Lock()
	ws := f.conn
	f.mu.Unlock()
	f.reply(context.Background(), ws, agentwire.TypeError, "", agentwire.Error{
		Code:    agentwire.ErrorCodeNotFound,
		Message: "request not found",
		RefID:   cancelEnvs[0].ID,
	})
	f.reply(context.Background(), ws, agentwire.TypeError, "", agentwire.Error{
		Code:    agentwire.ErrorCodeNotFound,
		Message: "session not found",
		RefID:   deadEventEnvID,
	})

	require.Eventually(t, func() bool {
		local.mu.Lock()
		defer local.mu.Unlock()
		return len(local.cancelsSent) == 1 && local.cancelsSent[0] == "req-dead"
	}, 5*time.Second, 10*time.Millisecond)

	// Adding more items to the dead session must not send further batches.
	local.mu.Lock()
	local.items["work-dead"] = append(local.items["work-dead"], items(epochA, 3, 4)...)
	local.mu.Unlock()
	require.Empty(t, f.quiet(agentwire.TypeEvents, 200*time.Millisecond))
}

func TestLinkProactiveReconnectBeforeMaxConnAge(t *testing.T) {
	f := newFakeNullify(t)
	local := newFakeLocal(nil, nil)
	e := testEnrolment(KindServer, "")
	e.Instance = f.host()
	creds := NewCredentials(Store{Dir: t.TempDir()}, &API{Host: f.host(), HTTP: f.srv.Client()}, e)

	link := New(Options{
		Creds:        creds,
		Local:        local,
		Config:       func() (Config, error) { return Config{}, nil },
		HTTPClient:   f.srv.Client(),
		BackoffBase:  10 * time.Millisecond,
		BackoffCap:   50 * time.Millisecond,
		HelloTimeout: 300 * time.Millisecond,
		PingInterval: 50 * time.Millisecond,
		PongTimeout:  200 * time.Millisecond,
		MaxConnAge:   180 * time.Millisecond,
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- link.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		<-done
	})

	// Expect at least 2 hello messages because MaxConnAge triggers a clean proactive reconnect.
	hellos := f.waitFor(agentwire.TypeHello, 2)
	require.Len(t, hellos, 2)
}

func TestBuildBatchTerminatesOnOversizedItem(t *testing.T) {
	c := newConn(New(Options{Creds: Guest{SessionID: "s-1"}}), nil, Enrolment{HostID: "h-1"})
	c.l.syncLevel = agentwire.SyncFull

	// Build a session update whose Entries alone exceed MaxMessageBytes even after stripUpdate.
	entries := make([]agentwire.PlanEntry, 15000)
	for i := range entries {
		entries[i] = agentwire.PlanEntry{Content: "step", Priority: "high", Status: "pending"}
	}
	payload, err := json.Marshal(agentwire.SessionUpdate{
		SessionUpdate: agentwire.UpdatePlan,
		Entries:       entries,
	})
	require.NoError(t, err)
	require.Greater(t, len(payload), agentwire.MaxMessageBytes)

	envID, batch, raw, err := c.buildBatch("remote-1", []Item{{
		Epoch: epochA,
		EventItem: agentwire.EventItem{
			Seq:     1,
			TS:      time.Now().UTC(),
			Type:    agentwire.EventSessionUpdate,
			Payload: payload,
		},
	}})
	require.NoError(t, err)
	require.NotEmpty(t, envID)
	require.Len(t, batch.Items, 1)
	require.LessOrEqual(t, len(raw), agentwire.MaxMessageBytes)
	require.Contains(t, string(batch.Items[0].Payload), `"truncated":true`)

	// Also verify an oversized non-update event terminates cleanly.
	hugeErr, err := json.Marshal(map[string]string{"code": "failed", "message": strings.Repeat("x", agentwire.MaxMessageBytes+1024)})
	require.NoError(t, err)
	envID, batch, raw, err = c.buildBatch("remote-1", []Item{{
		Epoch: epochA,
		EventItem: agentwire.EventItem{
			Seq:     2,
			TS:      time.Now().UTC(),
			Type:    agentwire.EventError,
			Payload: hugeErr,
		},
	}})
	require.NoError(t, err)
	require.NotEmpty(t, envID)
	require.Len(t, batch.Items, 1)
	require.LessOrEqual(t, len(raw), agentwire.MaxMessageBytes)
}

func TestLinkPersistsSinceIDAndHandledCommandsAcrossRestart(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "link-state.json")
	f := newFakeNullify(t)
	local := newFakeLocal([]Session{{LocalID: "work-1", RemoteID: "remote-1", Status: agentwire.StatusRunning}}, nil)
	e := testEnrolment(KindServer, "")
	e.Instance = f.host()
	creds := NewCredentials(Store{Dir: t.TempDir()}, &API{Host: f.host(), HTTP: f.srv.Client()}, e)

	opts := Options{
		Creds:        creds,
		Local:        local,
		Config:       func() (Config, error) { return Config{}, nil },
		HTTPClient:   f.srv.Client(),
		BackoffBase:  10 * time.Millisecond,
		BackoffCap:   50 * time.Millisecond,
		HelloTimeout: 300 * time.Millisecond,
		StatePath:    statePath,
	}
	link1 := New(opts)
	ctx1, cancel1 := context.WithCancel(context.Background())
	done1 := make(chan error, 1)
	go func() { done1 <- link1.Run(ctx1) }()

	f.waitFor(agentwire.TypeHello, 1)
	<-f.connCh
	cmd := agentwire.Command{
		SessionID: "remote-1",
		ControlID: "ctl-persist-1",
		Kind:      agentwire.CommandPause,
		Actor:     agentwire.Actor{UserID: "user-ops"},
		IssuedAt:  time.Now().UTC(),
	}
	f.push(agentwire.TypeCommand, "row-42", cmd)
	f.waitFor(agentwire.TypeCommandAck, 1)

	require.Eventually(t, func() bool {
		raw, err := os.ReadFile(statePath)
		return err == nil && strings.Contains(string(raw), "row-42") && strings.Contains(string(raw), "ctl-persist-1")
	}, 5*time.Second, 10*time.Millisecond)

	cancel1()
	<-done1

	// Start a fresh Link instance pointing at the same StatePath: it must load sinceID and skip re-running ctl-persist-1.
	link2 := New(opts)
	ctx2, cancel2 := context.WithCancel(context.Background())
	done2 := make(chan error, 1)
	go func() { done2 <- link2.Run(ctx2) }()
	t.Cleanup(func() {
		cancel2()
		<-done2
	})

	f.waitFor(agentwire.TypeHello, 1)
	<-f.connCh
	f.push(agentwire.TypeCommand, "row-42", cmd)
	f.waitFor(agentwire.TypeCommandAck, 1)

	require.Equal(t, []string{"ctl-persist-1"}, local.executed())
	require.Contains(t, f.allFrames(), `"sinceId":"row-42"`)
}

func TestLinkDeliversTerminalStatusAfterReconnect(t *testing.T) {
	f := newFakeNullify(t)
	local := newFakeLocal(
		[]Session{{LocalID: "work-1", RemoteID: "remote-1", Status: agentwire.StatusCompleted, Acked: agentwire.Cursor{Epoch: epochA, Seq: 2}, LastSeq: 2}},
		map[string][]Item{"work-1": items(epochA, 1, 2)},
	)
	f.helloOK = func(agentwire.Hello) agentwire.HelloOK {
		return agentwire.HelloOK{
			HostID:   "host-1",
			Sessions: []agentwire.AckedSession{{SessionID: "remote-1", Epoch: epochA, AckedSeq: 2}},
			Limits:   agentwire.LinkLimits{SyncLevel: agentwire.SyncFull},
		}
	}

	startLink(t, f, local, testEnrolment(KindServer, ""), Config{SyncLevel: agentwire.SyncFull})

	// Even when all events were already acked prior to reconnect, terminal status must still be delivered.
	statuses := f.waitFor(agentwire.TypeSessionStatus, 1)
	st, err := decodeBody[agentwire.SessionStatus](statuses[0])
	require.NoError(t, err)
	require.Equal(t, agentwire.StatusCompleted, st.Status)
}

func TestScreencastAllowsExpandedInteractiveCDPCommands(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		wantErr error
		want    string
	}{
		{name: "navigate https", input: `{"method":"Page.navigate","params":{"url":"https://example.com"}}`, want: "Page.navigate"},
		{name: "navigate http loopback", input: `{"method":"Page.navigate","params":{"url":"http://127.0.0.1:3000"}}`, want: "Page.navigate"},
		{name: "navigate allowlisted optional params", input: `{"method":"Page.navigate","params":{"url":"https://example.com","referrer":"https://ref.example","transitionType":"typed","frameId":"F1"}}`, want: "Page.navigate"},
		{name: "navigate file refused", input: `{"method":"Page.navigate","params":{"url":"file:///etc/passwd"}}`, wantErr: errBrowserInputRefused},
		{name: "navigate case-variant url bypass refused", input: `{"method":"Page.navigate","params":{"url":"file:///etc/passwd","URL":"https://example.com"}}`, wantErr: errBrowserInputRefused},
		{name: "navigate uppercase URL key refused", input: `{"method":"Page.navigate","params":{"URL":"https://example.com"}}`, wantErr: errBrowserInputRefused},
		{name: "navigate duplicate url key refused", input: `{"method":"Page.navigate","params":{"url":"file:///etc/passwd","url":"https://example.com"}}`, wantErr: errBrowserInputRefused},
		{name: "navigate unknown param refused", input: `{"method":"Page.navigate","params":{"url":"https://example.com","extra":"bad"}}`, wantErr: errBrowserInputRefused},
		{name: "navigate javascript refused", input: `{"method":"Page.navigate","params":{"url":"javascript:alert(1)"}}`, wantErr: errBrowserInputRefused},
		{name: "reload", input: `{"method":"Page.reload","params":{}}`, want: "Page.reload"},
		{name: "navigation history", input: `{"method":"Page.getNavigationHistory","params":{}}`, want: "Page.getNavigationHistory"},
		{name: "navigate history entry", input: `{"method":"Page.navigateToHistoryEntry","params":{"entryId":2}}`, want: "Page.navigateToHistoryEntry"},
		{name: "get targets", input: `{"method":"Target.getTargets","params":{}}`, want: "Target.getTargets"},
		{name: "activate target", input: `{"method":"Target.activateTarget","params":{"targetId":"tab-1"}}`, want: "Target.activateTarget"},
		{name: "insert text", input: `{"method":"Input.insertText","params":{"text":"hello"}}`, want: "Input.insertText"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sc := newScreencast(true, func([]byte) {}, time.Now)
			err := sc.Input(agentwire.Actor{UserID: "user-owner"}, []byte(tc.input))
			close(sc.inputs)
			require.ErrorIs(t, err, tc.wantErr)
			require.Equal(t, tc.want, (<-sc.inputs).method)
		})
	}
}

func TestChromeProfileDirPermissionsAndValidation(t *testing.T) {
	base := t.TempDir()
	dir, err := ChromeProfileDir("work-login", base)
	require.NoError(t, err)
	require.Equal(t, filepath.Join(base, "work-login"), dir)
	info, err := os.Stat(dir)
	require.NoError(t, err)
	require.True(t, info.IsDir())
	require.Equal(t, os.FileMode(0o700), info.Mode().Perm())

	for _, bad := range []string{"", "../escape", "a/b", ".hidden"} {
		_, err := ChromeProfileDir(bad, base)
		require.ErrorIs(t, err, ErrInvalidChromeProfile, "name=%q", bad)
	}
}

func TestAPIGatewayToken(t *testing.T) {
	f := newFakeNullify(t)
	var gotAuth string
	var gotSessionID string
	var status int
	var respBody string
	srv := newGatewayTokenTestServer(t, func(authHeader, sessionID string) (int, string) {
		gotAuth = authHeader
		gotSessionID = sessionID
		return status, respBody
	})
	_ = f
	host := strings.TrimPrefix(srv.URL, "https://")
	api := &API{Host: host, HTTP: srv.Client(), UserAgent: "test-cli"}

	exp := time.Now().UTC().Add(5 * time.Minute).Truncate(time.Second)
	status = 200
	respBody = `{"token":"gw-jwt-123","expiresAt":"` + exp.Format(time.RFC3339) + `"}`
	tok, err := api.GatewayToken(context.Background(), "host-secret", "sess-remote-1")
	require.NoError(t, err)
	require.Equal(t, "Bearer host-secret", gotAuth)
	require.Equal(t, "sess-remote-1", gotSessionID)
	require.Equal(t, "gw-jwt-123", tok.Token)
	require.Equal(t, exp, tok.ExpiresAt)

	_, err = api.GatewayToken(context.Background(), "host-secret", "")
	require.Error(t, err)

	status = 401
	respBody = `{"error":"revoked"}`
	_, err = api.GatewayToken(context.Background(), "host-secret", "sess-remote-1")
	require.ErrorIs(t, err, ErrRevoked)

	status = 404
	respBody = `{"error":"not found"}`
	_, err = api.GatewayToken(context.Background(), "host-secret", "sess-remote-1")
	require.ErrorIs(t, err, ErrUnsupported)

	status = 200
	respBody = `{"token":""}`
	_, err = api.GatewayToken(context.Background(), "host-secret", "sess-remote-1")
	require.Error(t, err)
}

func TestLinkSkipsRequestCancelForLocalOnlyTransientWithdrawal(t *testing.T) {
	f := newFakeNullify(t)
	local := newFakeLocal(
		[]Session{{LocalID: "work-1", RemoteID: "remote-1", Status: agentwire.StatusRunning}},
		nil,
	)
	link, _ := startLink(t, f, local, testEnrolment(KindServer, ""), Config{SyncLevel: agentwire.SyncFull})
	f.waitFor(agentwire.TypeHello, 1)

	// Simulate a transient claude_wait_1 raised and withdrawn locally before ever being sent to the server.
	local.mu.Lock()
	local.sessions[0].Cancels = append(local.sessions[0].Cancels, agentwire.RequestCancel{
		RequestID: "claude_wait_1",
		Reason:    agentwire.CancelNotNeeded,
	})
	local.mu.Unlock()
	link.Wake()

	// Must be marked locally cancelled immediately via CancelSent, with zero request.cancel frames sent.
	require.Eventually(t, func() bool {
		local.mu.Lock()
		defer local.mu.Unlock()
		return len(local.cancelsSent) == 1 && local.cancelsSent[0] == "claude_wait_1"
	}, 5*time.Second, 10*time.Millisecond)
	require.Empty(t, f.quiet(agentwire.TypeRequestCancel, 250*time.Millisecond))

	// Contrast: a request that WAS actually sent to the server must still send request.cancel when withdrawn.
	local.mu.Lock()
	local.sessions[0].Requests = append(local.sessions[0].Requests, agentwire.Request{
		RequestID:  "perm-sent-1",
		Kind:       agentwire.RequestPermission,
		Title:      "Bash",
		Question:   "Run command?",
		AnswerType: agentwire.AnswerApproveDeny,
		Options:    []agentwire.RequestOption{PermissionOption(OptionAllowOnce, "Allow"), PermissionOption(OptionRejectOnce, "Deny")},
	})
	local.mu.Unlock()
	link.Wake()
	f.waitFor(agentwire.TypeRequest, 1)

	local.mu.Lock()
	local.sessions[0].Requests = nil
	local.sessions[0].Cancels = append(local.sessions[0].Cancels, agentwire.RequestCancel{
		RequestID: "perm-sent-1",
		Reason:    agentwire.CancelNotNeeded,
	})
	local.mu.Unlock()
	link.Wake()

	cancels := f.waitFor(agentwire.TypeRequestCancel, 1)
	rc, err := decodeBody[agentwire.RequestCancel](cancels[0])
	require.NoError(t, err)
	require.Equal(t, "perm-sent-1", rc.RequestID)
}

func TestScreencastReMarshalsSanitizedNavigateParams(t *testing.T) {
	sc := newScreencast(true, func([]byte) {}, time.Now)
	err := sc.Input(agentwire.Actor{UserID: "user-owner"}, []byte(`{"method":"Page.navigate","params":{"url":"  https://example.com/a  ","frameId":"F1"}}`))
	require.NoError(t, err)
	close(sc.inputs)

	in := <-sc.inputs
	require.Equal(t, "Page.navigate", in.method)
	raw, ok := in.params.(json.RawMessage)
	require.True(t, ok)
	require.JSONEq(t, `{"url":"https://example.com/a","frameId":"F1"}`, string(raw))
}

func TestLinkCleansPendingOnAcksAndSentRequestsOnAnswer(t *testing.T) {
	local := newFakeLocal([]Session{{LocalID: "work-1", RemoteID: "remote-1", Status: agentwire.StatusRunning}}, nil)
	link := New(Options{Creds: Guest{SessionID: "remote-1"}, Local: local})
	c := newConn(link, nil, Enrolment{HostID: "h-1", Kind: KindServer})
	link.live.set(c)

	// Duplicate hello.ok must not block readLoop.
	helloEnv, err := agentwire.NewEnvelope(ulid.Make().String(), "", agentwire.HelloOK{HostID: "h-1", Limits: agentwire.LinkLimits{SyncLevel: agentwire.SyncFull}})
	require.NoError(t, err)
	helloRaw, err := helloEnv.Encode()
	require.NoError(t, err)
	require.NoError(t, c.reply(helloRaw))
	require.NoError(t, c.reply(helloRaw))

	// SessionOpened cleans c.pending and c.opening.
	openEnvID := ulid.Make().String()
	c.opening["work-2"] = openEnvID
	c.pending[openEnvID] = pendingRef{kind: pendingOpen, localID: "work-2"}
	openEnv, err := agentwire.NewEnvelope(ulid.Make().String(), "", agentwire.SessionOpened{LocalID: "work-2", SessionID: "remote-2"})
	require.NoError(t, err)
	openRaw, err := openEnv.Encode()
	require.NoError(t, err)
	require.NoError(t, c.reply(openRaw))
	require.NotContains(t, c.pending, openEnvID)
	require.NotContains(t, c.opening, "work-2")

	// RequestAck cleans pending request entry; Answer cleans l.sentRequests.
	key := "remote-1/req-1"
	reqEnvID := ulid.Make().String()
	link.markRequestSent(key)
	c.sentRequests[key] = reqEnvID
	c.pending[reqEnvID] = pendingRef{kind: pendingRequest, remoteID: "remote-1", localID: "work-1", requestID: "req-1"}
	reqAckEnv, err := agentwire.NewEnvelope(ulid.Make().String(), "remote-1", agentwire.RequestAck{SessionID: "remote-1", RequestID: "req-1"})
	require.NoError(t, err)
	reqAckRaw, err := reqAckEnv.Encode()
	require.NoError(t, err)
	require.NoError(t, c.reply(reqAckRaw))
	require.NotContains(t, c.pending, reqEnvID)
	require.True(t, link.wasRequestSent(key))

	link.answer(context.Background(), agentwire.Answer{SessionID: "remote-1", RequestID: "req-1", By: "user-1"})
	require.False(t, link.wasRequestSent(key))
	require.NotContains(t, c.sentRequests, key)

	// RequestCancelAck cleans pending cancel entry.
	cancelKey := "remote-1/req-2"
	cancelEnvID := ulid.Make().String()
	link.markRequestSent(cancelKey)
	c.sentCancels[cancelKey] = cancelEnvID
	c.pending[cancelEnvID] = pendingRef{kind: pendingCancel, remoteID: "remote-1", localID: "work-1", requestID: "req-2"}
	cancelAckEnv, err := agentwire.NewEnvelope(ulid.Make().String(), "remote-1", agentwire.RequestCancelAck{SessionID: "remote-1", RequestID: "req-2"})
	require.NoError(t, err)
	cancelAckRaw, err := cancelAckEnv.Encode()
	require.NoError(t, err)
	require.NoError(t, c.reply(cancelAckRaw))
	require.NotContains(t, c.pending, cancelEnvID)
	require.NotContains(t, c.sentCancels, cancelKey)
	require.False(t, link.wasRequestSent(cancelKey))

	stale := Session{LocalID: "work-1", RemoteID: "remote-1", Status: agentwire.StatusRunning, Cancels: []agentwire.RequestCancel{{RequestID: "req-2", Reason: agentwire.CancelNotNeeded}}}
	require.NoError(t, c.pumpSession(t.Context(), stale))
	require.NoError(t, c.reply(cancelAckRaw))
	require.Equal(t, []string{"req-2"}, local.cancelsSent)
}

func TestBlankBrowserFallbackUsesOnlyTemporaryProfile(t *testing.T) {
	base := t.TempDir()
	launcher := ChromeLauncher{Path: filepath.Join(base, "absent"), Profile: "persistent", ProfileBaseDir: base}
	_, err := launcher.Attach(t.Context(), nil, func() string { return "target" }, true, func([]byte) {}, func() {})
	require.ErrorIs(t, err, ErrNoSessionBrowser)
	_, err = launcher.Attach(t.Context(), nil, func() string { return "" }, true, func([]byte) {}, func() {})
	require.ErrorContains(t, err, "start browser")
	require.NoDirExists(t, filepath.Join(base, "persistent"))
}

func TestLinkRepairsAMissingEventAckOnTheSameConnection(t *testing.T) {
	tests := []struct {
		name     string
		answer   func(f *fakeNullify, batch agentwire.Envelope, late func())
		wantNext int64
	}{
		{name: "Nullify misses events before the batch", answer: func(f *fakeNullify, _ agentwire.Envelope, _ func()) { f.ack("remote", epochA, 17) }, wantNext: 18},
		{name: "no ack comes", answer: func(_ *fakeNullify, _ agentwire.Envelope, late func()) { late() }, wantNext: 21},
		{name: "Nullify could not store the batch", answer: func(f *fakeNullify, batch agentwire.Envelope, late func()) {
			f.mu.Lock()
			ws := f.conn
			f.mu.Unlock()
			f.reply(context.Background(), ws, agentwire.TypeError, "", agentwire.Error{Code: "internal", Message: "later", RefID: batch.ID})
			late()
		}, wantNext: 21},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFakeNullify(t)
			f.autoAck = false
			f.helloOK = func(h agentwire.Hello) agentwire.HelloOK {
				sessions := acceptAll(h)
				sessions[0].AckedSeq = 20
				return agentwire.HelloOK{HostID: "host-1", Sessions: sessions, Limits: agentwire.LinkLimits{SyncLevel: agentwire.SyncFull}}
			}
			local := newFakeLocal([]Session{{LocalID: "work", RemoteID: "remote", Status: agentwire.StatusRunning, LastSeq: 374}}, map[string][]Item{"work": items(epochA, 1, 374)})
			link := newTestLink(t, f, local, testEnrolment(KindServer, ""), Config{SyncLevel: agentwire.SyncFull}, nil)
			var elapsed atomic.Int64
			link.opts.Now = func() time.Time { return time.Now().Add(time.Duration(elapsed.Load())) }
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan error, 1)
			go func() { done <- link.Run(ctx) }()
			defer func() { cancel(); <-done }()

			tt.answer(f, f.waitFor(agentwire.TypeEvents, 1)[0], func() {
				elapsed.Store(int64(eventAckTimeout + time.Second))
				link.Wake()
			})
			for next := tt.wantNext; next <= 374; {
				events, err := decodeBody[agentwire.Events](f.waitFor(agentwire.TypeEvents, 1)[0])
				require.NoError(t, err)
				require.Equal(t, next, events.FromSeq)
				next += int64(len(events.Items))
				f.ack("remote", epochA, next-1)
			}
			require.Eventually(t, func() bool {
				local.mu.Lock()
				defer local.mu.Unlock()
				return local.acked["work"].Seq == 374
			}, time.Second, 10*time.Millisecond)
			require.Len(t, f.connCh, 1, "the link must not reconnect")
		})
	}
}

// A refused message names its type and session in the log, so that the person
// at the host can tell what Nullify did not take.
func TestLinkNamesARefusedMessage(t *testing.T) {
	f := newFakeNullify(t)
	request := agentwire.Request{RequestID: "r-1", Kind: agentwire.RequestQuestion, Question: "Go on?", AnswerType: agentwire.AnswerFreeText}
	local := newFakeLocal([]Session{{LocalID: "work", RemoteID: "remote", Status: agentwire.StatusRunning, Requests: []agentwire.Request{request}}}, nil)
	link := newTestLink(t, f, local, testEnrolment(KindServer, ""), Config{}, nil)
	logs := make(chan string, 64)
	link.opts.Logf = func(line string) { logs <- line }
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- link.Run(ctx) }()
	defer func() { cancel(); <-done }()

	sent := f.waitFor(agentwire.TypeRequest, 1)[0]
	f.mu.Lock()
	ws := f.conn
	f.mu.Unlock()
	f.reply(ctx, ws, agentwire.TypeError, "", agentwire.Error{Code: agentwire.ErrorCodeInvalid, Message: "options is empty", RefID: sent.ID})

	require.Eventually(t, func() bool {
		return <-logs == "ERROR agent link: Nullify refused request "+sent.ID+" of session remote, request r-1: invalid: options is empty"
	}, 5*time.Second, time.Millisecond)
}

// The streams of a person outlive a connection: no output is lost, nothing
// closes and the source starts once.
func TestStreamsOutliveTheConnection(t *testing.T) {
	tests := []struct {
		name   string
		maxAge time.Duration
		drop   func(*fakeNullify)
	}{
		{name: "the connection drops", maxAge: time.Hour, drop: (*fakeNullify).drop},
		{name: "a planned reconnect", maxAge: 400 * time.Millisecond, drop: func(*fakeNullify) {}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFakeNullify(t)
			f.helloOK = func(h agentwire.Hello) agentwire.HelloOK {
				return agentwire.HelloOK{HostID: "host-1", Sessions: acceptAll(h), Limits: agentwire.LinkLimits{SyncLevel: agentwire.SyncFull}}
			}
			local := newFakeLocal([]Session{{LocalID: "work-1", RemoteID: "remote-1", Status: agentwire.StatusRunning}}, nil)
			link := newTestLink(t, f, local, testEnrolment(KindLaptop, "user-owner"), Config{SyncLevel: agentwire.SyncFull}, nil)
			link.opts.MaxConnAge = tt.maxAge
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan error, 1)
			go func() { done <- link.Run(ctx) }()
			defer func() { cancel(); <-done }()
			f.waitFor(agentwire.TypeHello, 1)
			<-f.connCh
			f.push(agentwire.TypeStreamOpen, "row-1", ptyOpen(1))
			f.nextStream()

			want := "$ "
			output := map[int64]string{1: "$ "}
			tt.drop(f)
			for i := range 20 {
				line := strconv.Itoa(i) + "\n"
				want += line
				local.pty.mu.Lock()
				local.pty.emit([]byte(line))
				local.pty.mu.Unlock()
				time.Sleep(50 * time.Millisecond)
			}
			for got := ""; got != want; {
				sf := f.nextStream()
				require.Equal(t, agentwire.StreamFrameData, sf.Type)
				output[sf.Seq] = string(sf.Data)
				var all strings.Builder
				for seq := int64(1); output[seq] != ""; seq++ {
					all.WriteString(output[seq])
				}
				got = all.String()
			}
			f.waitFor(agentwire.TypeHello, 1)
			require.False(t, local.pty.isClosed())
			require.Equal(t, 1, local.pty.opens)
		})
	}
}

func TestGatewayRoutingTenant(t *testing.T) {
	token := GatewayToken{Token: "header." + base64.RawURLEncoding.EncodeToString([]byte(`{"tenant_id":"GitHub-42","session_id":"one"}`)) + ".signature"}
	tenant, err := token.RoutingTenant("one")
	require.NoError(t, err)
	require.Equal(t, "GitHub-42", tenant)
	_, err = token.RoutingTenant("other")
	require.Error(t, err)
	_, err = (GatewayToken{Token: "missing"}).RoutingTenant("one")
	require.Error(t, err)
}
