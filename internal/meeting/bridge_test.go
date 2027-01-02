package meeting

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"github.com/nullify-platform/cli/internal/voice"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestProvider(t *testing.T) {
	for link, want := range map[string]string{
		"https://meet.google.com/abc-defg-hij?authuser=1":   "Google Meet",
		"https://us02web.zoom.us/j/12345678901?pwd=private": "Zoom",
		"https://zoom.us/j/123456789":                       "Zoom",
	} {
		got, err := Provider(link)
		require.NoError(t, err)
		require.Equal(t, want, got)
	}
	for _, link := range []string{
		"https://zoom.us.bad.example/j/123456789", "https://zoom.us@evil.example/j/123456789",
		"https://zoom.us:8443/j/123456789", "https://meet.google.com/abc-defg-hij/other",
		"http://meet.google.com/abc-defg-hij", "https://zoom.us/j/%31123456789", "https://zoom.us/j/not-a-number",
	} {
		_, err := Provider(link)
		require.Error(t, err)
		require.NotContains(t, err.Error(), link)
	}
}

func TestRequiresSecureCallback(t *testing.T) {
	for _, origin := range []string{"", "ws://example.org", "wss://secret@example.org", "wss://example.org/path", "wss://example.org?key=x"} {
		require.Error(t, (Config{Key: "fixture", Origin: origin, Port: 18749}).Validate())
	}
	require.NoError(t, (Config{Key: "fixture", Origin: "wss://example.org", Port: 18749}).Validate())
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestMeetingBridge(t *testing.T) {
	for _, provider := range []string{"https://meet.google.com/abc-defg-hij", "https://zoom.us/j/123456789?pwd=private"} {
		t.Run(provider, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			defer ln.Close()
			var callback string
			var left bool
			client := &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
				assert.Equal(t, "Token fixture", r.Header.Get("Authorization"))
				assert.Equal(t, http.MethodPost, r.Method)
				assert.NoError(t, r.Context().Err())
				switch r.URL.String() {
				case botURL:
					var body map[string]any
					assert.NoError(t, json.NewDecoder(r.Body).Decode(&body))
					assert.Equal(t, provider, body["meeting_url"])
					assert.Equal(t, map[string]any{"format": "none"}, body["recording_settings"])
					assert.Equal(t, map[string]any{"enabled": false}, body["transcription_settings"])
					ws, _ := body["websocket_settings"].(map[string]any)
					audio, _ := ws["audio"].(map[string]any)
					assert.Equal(t, float64(16000), audio["sample_rate"])
					callback, _ = audio["url"].(string)
					assert.True(t, strings.HasPrefix(callback, "wss://fixture.example/nullify/audio/"))
					assert.NotContains(t, callback, "private")
				case botURL + "/bot_abc/leave":
					left = true
				default:
					t.Errorf("unexpected route %v", r.URL)
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"id":"bot_abc"}`))}, nil
			})}
			cfg := Config{Origin: "wss://fixture.example"}
			invited := make(chan struct{})
			var log strings.Builder
			out := io.MultiWriter(&log, notifyWriter{invited})
			done := make(chan error, 1)
			go func() {
				done <- cfg.serve(ctx, ln, attendee{client: client, key: "fixture"}, provider, out, func(ctx context.Context, audio voice.Audio) error {
					return audio.Capture(ctx, func(pcm []byte) error { return audio.Play(ctx, pcm) })
				})
			}()
			select {
			case <-invited:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			base := "ws://" + ln.Addr().String()
			_, bad, err := websocket.Dial(ctx, base+"/nullify/audio/wrong", nil)
			require.Error(t, err)
			require.Equal(t, http.StatusNotFound, bad.StatusCode)
			url := base + strings.TrimPrefix(callback, cfg.Origin)
			conn, _, err := websocket.Dial(ctx, url, nil)
			require.NoError(t, err)
			defer func() { _ = conn.CloseNow() }()
			_, repeat, err := websocket.Dial(ctx, url, nil)
			require.Error(t, err)
			require.Equal(t, http.StatusNotFound, repeat.StatusCode)
			p := packet{BotID: "bot_abc", Trigger: "realtime_audio.mixed"}
			p.Data.Rate = 16000
			p.Data.Chunk = []byte{1, 2, 3, 4}
			require.NoError(t, wsjson.Write(ctx, conn, p))
			var reply packet
			require.NoError(t, wsjson.Read(ctx, conn, &reply))
			require.Equal(t, "realtime_audio.bot_output", reply.Trigger)
			require.Equal(t, 24000, reply.Data.Rate)
			require.Equal(t, p.Data.Chunk, reply.Data.Chunk)
			if strings.Contains(provider, "zoom.us") {
				p.BotID = "bot_other"
				require.NoError(t, wsjson.Write(ctx, conn, p))
				require.EqualError(t, <-done, "unexpected meeting audio frame")
			} else {
				cancel()
				require.NoError(t, <-done)
			}
			require.True(t, left)
			require.NotContains(t, log.String(), provider)
			require.NotContains(t, log.String(), callback)
		})
	}
}

type notifyWriter struct{ sent chan struct{} }

func (w notifyWriter) Write(p []byte) (int, error) {
	if strings.Contains(string(p), "Invitation sent") {
		close(w.sent)
	}
	return len(p), nil
}

func TestInviteErrorRedactsProviderResponse(t *testing.T) {
	a := attendee{client: &http.Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("sensitive callback")
	})}}
	_, err := a.invite(t.Context(), "https://meet.google.com/abc-defg-hij", "wss://private.example")
	require.Error(t, err)
	require.NotContains(t, err.Error(), "sensitive")
}

func TestInterruptOnlyStopsEarlierPlayback(t *testing.T) {
	s := newStream(nil)
	require.NoError(t, s.Play(t.Context(), []byte{1, 2}))
	require.Len(t, s.output, 1)
	active := <-s.output
	require.NoError(t, s.Play(t.Context(), []byte{3, 4}))

	s.Interrupt()
	require.Empty(t, s.output)
	select {
	case <-active.interrupted:
	default:
		t.Fatal("in-flight playback did not stop")
	}

	require.NoError(t, s.Play(t.Context(), make([]byte, 3840)))
	require.Len(t, s.output, 1)
	next := <-s.output
	select {
	case <-next.interrupted:
		t.Fatal("previous interrupt reached the new reply")
	default:
	}
}
