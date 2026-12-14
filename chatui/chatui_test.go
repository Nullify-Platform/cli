package chatui_test

import (
	"context"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/chatui"
)

type fakeSession struct {
	events chan chatui.Event
	mu     sync.Mutex
	sent   []chatui.Message
	closed bool
}

func (f *fakeSession) Events() <-chan chatui.Event { return f.events }
func (f *fakeSession) ChatID() string              { return "chat-1" }
func (f *fakeSession) SendMessage(_ context.Context, m chatui.Message) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sent = append(f.sent, m)
	f.events <- chatui.FrameEvent{Frame: chatui.ResponseFrame{RequestID: m.RequestID, Status: chatui.StatusFinished, Message: "hello back"}}
	return nil
}
func (f *fakeSession) CancelTurn(context.Context, string) error { return nil }
func (f *fakeSession) Approve(context.Context, string) error    { return nil }
func (f *fakeSession) Deny(context.Context, string) error       { return nil }
func (f *fakeSession) Reconnect()                               {}
func (f *fakeSession) ClockOffset() time.Duration               { return 0 }
func (f *fakeSession) ClockMeasured() bool                      { return true }
func (f *fakeSession) Close() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
}

func (f *fakeSession) texts() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, m := range f.sent {
		out = append(out, m.Text)
	}
	return out
}

type fakeAPI struct{}

func (fakeAPI) EnsureGeneral(context.Context) (chatui.General, error) { return chatui.General{}, nil }
func (fakeAPI) NewChat(context.Context) (string, error)               { return "chat-2", nil }
func (fakeAPI) SubmitResult(context.Context, string, string, chatui.LocalToolResult) error {
	return nil
}
func (fakeAPI) ListSessions(context.Context, int, string) ([]chatui.SessionSummary, string, error) {
	return nil, "", nil
}
func (fakeAPI) History(context.Context, string, int) ([]chatui.HistoryMessage, error) {
	return nil, nil
}
func (fakeAPI) HistoryPage(context.Context, string, int, int) ([]chatui.HistoryMessage, bool, error) {
	return nil, false, nil
}
func (fakeAPI) PendingActions(context.Context, string) ([]chatui.ChatAction, error) { return nil, nil }

func TestRunSendsTypedPrompt(t *testing.T) {
	session := &fakeSession{events: make(chan chatui.Event, 16)}
	session.events <- chatui.Connected{}
	in, typed := io.Pipe()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- chatui.Run(ctx, chatui.Options{
			Session: session, API: fakeAPI{}, Input: in, Output: io.Discard,
			Version: "test", Folder: t.TempDir(), Cwd: t.TempDir(), Now: time.Now,
		})
	}()

	time.Sleep(500 * time.Millisecond)
	_, err := typed.Write([]byte("hello"))
	require.NoError(t, err)
	time.Sleep(200 * time.Millisecond)
	_, err = typed.Write([]byte("\r"))
	require.NoError(t, err)
	require.Eventually(t, func() bool { return len(session.texts()) == 1 }, 10*time.Second, 50*time.Millisecond)

	cancel()
	require.ErrorIs(t, <-done, nil)
	require.Equal(t, []string{"hello"}, session.texts())
	require.True(t, session.closed)
}

func TestRunOpensTheChatThatAModelNeeds(t *testing.T) {
	session := &fakeSession{events: make(chan chatui.Event, 16)}
	session.events <- chatui.Connected{}
	in, typed := io.Pipe()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()

	reopened := make(chan string, 1)
	done := make(chan error, 1)
	go func() {
		done <- chatui.Run(ctx, chatui.Options{
			Session: session, API: fakeAPI{}, Input: in, Output: io.Discard,
			Version: "test", Folder: t.TempDir(), Cwd: t.TempDir(), Now: time.Now,
			Models: []chatui.ModelOption{{ID: "here", Default: true}, {ID: "elsewhere"}},
			ChatForModel: func(_ context.Context, chatID, modelID string) (string, error) {
				if modelID == "elsewhere" {
					return "chat-9", nil
				}
				return "", nil
			},
			Reopen: func(_ context.Context, chatID string) (chatui.ChatSession, error) {
				reopened <- chatID
				return &fakeSession{events: make(chan chatui.Event, 1)}, nil
			},
		})
	}()

	time.Sleep(500 * time.Millisecond)
	_, err := typed.Write([]byte("/model elsewhere"))
	require.NoError(t, err)
	time.Sleep(200 * time.Millisecond)
	_, err = typed.Write([]byte("\r"))
	require.NoError(t, err)

	select {
	case id := <-reopened:
		require.Equal(t, "chat-9", id)
	case <-time.After(10 * time.Second):
		t.Fatal("the chat that the model needs did not open")
	}
	cancel()
	require.ErrorIs(t, <-done, nil)
}
