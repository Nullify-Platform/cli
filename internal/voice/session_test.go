package voice

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/gateway"
	"github.com/nullify-platform/cli/internal/topagent"
)

type testAudio struct {
	sent       chan struct{}
	played     [][]byte
	interrupts int
}

func (a *testAudio) Capture(ctx context.Context, send func([]byte) error) error {
	defer close(a.sent)
	if err := send([]byte{1, 2}); err != nil {
		return err
	}
	<-ctx.Done()
	return ctx.Err()
}
func (a *testAudio) Play(_ context.Context, p []byte) error {
	a.played = append(a.played, p)
	return nil
}
func (a *testAudio) Interrupt() { a.interrupts++ }

func fakeSession(t *testing.T, opts Options) (context.Context, *websocket.Conn, *testAudio, <-chan error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	t.Cleanup(cancel)
	opened := make(chan *websocket.Conn, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer synthetic" || r.URL.RequestURI() != "/ai/v1/bedrock/voice" {
			t.Error("unexpected path or auth header")
			http.Error(w, "bad request", 400)
			return
		}
		sock, err := websocket.Accept(w, r, nil)
		if err != nil {
			t.Error(err)
			return
		}
		opened <- sock
	}))
	t.Cleanup(server.Close)
	audio := &testAudio{sent: make(chan struct{})}
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, gateway.GatewayToken{Token: "synthetic", GatewayURL: server.URL + "/ai/v1/?ignore=1"}, audio, opts)
	}()
	var sock *websocket.Conn
	select {
	case sock = <-opened:
	case err := <-done:
		t.Fatalf("session failed before handshake: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	t.Cleanup(func() { _ = sock.CloseNow() })
	require.NoError(t, wsjson.Write(ctx, sock, fields{"ready": "synthetic"}))
	return ctx, sock, audio, done
}

func receive(t *testing.T, ctx context.Context, socket *websocket.Conn, name string) fields {
	t.Helper()
	var f struct{ Event map[string]fields }
	require.NoError(t, wsjson.Read(ctx, socket, &f))
	require.Contains(t, f.Event, name)
	return f.Event[name]
}

func TestDuplex(t *testing.T) {
	text := make(chan string, 1)
	var captions []string
	ctx, sock, audio, done := fakeSession(t, Options{Text: text, Transcript: func(s, v string) { captions = append(captions, s+" "+v) }})
	receive(t, ctx, sock, "sessionStart")
	prompt := receive(t, ctx, sock, "promptStart")
	require.Equal(t, 24000.0, prompt["audioOutputConfiguration"].(map[string]any)["sampleRateHertz"])
	require.Contains(t, prompt, "toolConfiguration")
	require.Equal(t, "SYSTEM", receive(t, ctx, sock, "contentStart")["role"])
	receive(t, ctx, sock, "textInput")
	receive(t, ctx, sock, "contentEnd")
	mic := receive(t, ctx, sock, "contentStart")
	require.Equal(t, 16000.0, mic["audioInputConfiguration"].(map[string]any)["sampleRateHertz"])
	chunk := receive(t, ctx, sock, "audioInput")
	require.Equal(t, mic["contentName"], chunk["contentName"])
	require.Equal(t, "AQI=", chunk["content"])
	text <- "Status?"
	require.Equal(t, "USER", receive(t, ctx, sock, "contentStart")["role"])
	require.Equal(t, "Status?", receive(t, ctx, sock, "textInput")["content"])
	receive(t, ctx, sock, "contentEnd")

	for _, evt := range []fields{
		{"contentStart": fields{"role": "ASSISTANT", "type": "TEXT", "additionalModelFields": `{"generationStage":"SPECULATIVE"}`}},
		{"textOutput": fields{"content": "Guess"}},
		{"contentEnd": fields{"type": "TEXT"}},
		{"contentStart": fields{"role": "ASSISTANT", "type": "TEXT", "additionalModelFields": `{"generationStage":"FINAL"}`}},
		{"textOutput": fields{"content": "Ready"}},
		{"contentEnd": fields{"type": "TEXT"}},
		{"audioOutput": fields{"content": "AQI="}},
		{"contentEnd": fields{"stopReason": "INTERRUPTED"}},
		{"audioOutput": fields{"content": "AwQ="}},
		{"contentStart": fields{"role": "ASSISTANT", "type": "AUDIO"}},
		{"audioOutput": fields{"content": "BQY="}},
		{"toolUse": fields{"toolName": "end_conversation", "toolUseId": "end", "content": "{}"}},
		{"contentEnd": fields{"type": "TOOL", "stopReason": "TOOL_USE"}},
	} {
		require.NoError(t, wsjson.Write(ctx, sock, fields{"event": evt}))
	}
	receive(t, ctx, sock, "contentEnd")
	receive(t, ctx, sock, "promptEnd")
	receive(t, ctx, sock, "sessionEnd")
	require.NoError(t, <-done)
	require.Equal(t, []string{"You Status?", "Assistant Ready"}, captions)
	require.Equal(t, [][]byte{{1, 2}, {5, 6}}, audio.played)
	require.Equal(t, 2, audio.interrupts)
	select {
	case <-audio.sent:
	default:
		t.Fatal("capture outlived Run")
	}
}

func TestMeetingExcludesPersonalToolsAndInput(t *testing.T) {
	text := make(chan string, 1)
	text <- "private"
	ctx, sock, _, done := fakeSession(t, Options{Meeting: true, Text: text, Tools: topagent.NewToolRegistry(topagent.Tool{Spec: topagent.ToolSpec{Name: "get_agent_session"}})})
	receive(t, ctx, sock, "sessionStart")
	prompt := receive(t, ctx, sock, "promptStart")
	require.NotContains(t, prompt, "toolConfiguration")
	receive(t, ctx, sock, "contentStart")
	require.Equal(t, meetingPrompt, receive(t, ctx, sock, "textInput")["content"])
	receive(t, ctx, sock, "contentEnd")
	receive(t, ctx, sock, "contentStart")
	receive(t, ctx, sock, "audioInput")
	require.NoError(t, sock.CloseNow())
	require.Error(t, <-done)
	require.Len(t, text, 1)
}

func TestVoiceToolAuthorization(t *testing.T) {
	var calls int
	tools := topagent.NewToolRegistry()
	for _, name := range []string{"list_agent_sessions", "control_agent_session", "call_nullify_api"} {
		tools.Register(topagent.Tool{Spec: topagent.ToolSpec{Name: name}, Handler: func(context.Context, json.RawMessage) (string, error) {
			calls++
			return "ok", nil
		}})
	}
	opts := Options{Tools: tools}
	read := toolCall{ToolName: "list_agent_sessions", Content: "{}"}
	write := toolCall{ToolName: "control_agent_session", Content: `{"session_id":"a","action":"pause"}`}
	require.Equal(t, "ok", opts.execute(t.Context(), read))
	require.NotEqual(t, "ok", opts.execute(t.Context(), write))
	confirm := false
	opts.Confirm = func(ctx context.Context, name, input string) bool {
		require.Equal(t, write.ToolName, name)
		require.Equal(t, write.Content, input)
		return confirm
	}
	require.NotEqual(t, "ok", opts.execute(t.Context(), write))
	confirm = true
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	require.NotEqual(t, "ok", opts.execute(ctx, write))
	require.Equal(t, "ok", opts.execute(t.Context(), write))
	require.NotEqual(t, "ok", opts.execute(t.Context(), toolCall{ToolName: "call_nullify_api", Content: "{}"}))
	opts.Meeting = true
	require.NotEqual(t, "ok", opts.execute(t.Context(), read))
	require.NotEqual(t, "ok", opts.execute(t.Context(), write))
	require.Equal(t, 2, calls)
}

func TestRefuseInsecureGateway(t *testing.T) {
	for _, endpoint := range []string{"http://example.com", "https://guest@example.com", "ws://example.com", ""} {
		_, err := connect(t.Context(), gateway.GatewayToken{Token: "synthetic", GatewayURL: endpoint})
		require.Error(t, err)
		require.NotContains(t, err.Error(), "synthetic")
	}
}

func TestSystemAudioMissing(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	_, err := SystemAudio()
	require.ErrorContains(t, err, "SoX")
}
