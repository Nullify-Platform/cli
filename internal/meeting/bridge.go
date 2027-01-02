package meeting

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/nullify-platform/cli/internal/gateway"
	"github.com/nullify-platform/cli/internal/voice"
)

// Config holds the Attendee key and the public WebSocket origin routed to the loopback listener.
type Config struct {
	Key    string
	Origin string
	Port   int
}

// Validate checks the meeting configuration before requesting an invitation.
func (c Config) Validate() error {
	if strings.TrimSpace(c.Key) == "" {
		return errors.New("set ATTENDEE_API_KEY to your Attendee project key")
	}
	u, err := url.Parse(c.Origin)
	if err != nil || u.Scheme != "wss" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Path != "" && u.Path != "/" || strings.ContainsAny(c.Origin, "#?") {
		return errors.New("set NULLIFY_MEETING_ORIGIN to a public wss:// host that forwards to the loopback listener")
	}
	if c.Port < 1 || c.Port > 65535 {
		return errors.New("choose a port from 1 to 65535")
	}
	return nil
}

// Join runs the bot until the host removes it, the stream stops, or the user cancels.
func (c Config) Join(ctx context.Context, link string, tokens *gateway.TokenManager, out io.Writer) error {
	if err := c.Validate(); err != nil {
		return err
	}
	if _, err := Provider(link); err != nil {
		return err
	}
	if _, err := tokens.Token(ctx); err != nil {
		return err
	}

	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", c.Port))
	if err != nil {
		return fmt.Errorf("listen for meeting audio: %w", err)
	}
	a := attendee{key: c.Key, client: &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	return c.serve(ctx, ln, a, link, out, func(ctx context.Context, audio voice.Audio) error {
		for {
			token, err := tokens.Token(ctx)
			if err != nil {
				return err
			}
			err = voice.Run(ctx, token, audio, voice.Options{Meeting: true})
			if !errors.Is(err, voice.ErrSessionExpired) || ctx.Err() != nil {
				return err
			}
			fmt.Fprintln(out, "Renewing voice. The next session starts with a fresh conversation.")
		}
	})
}

func (c Config) serve(ctx context.Context, ln net.Listener, a attendee, link string, out io.Writer, run func(context.Context, voice.Audio) error) (result error) {
	ctx, stop := context.WithTimeout(ctx, time.Hour)
	defer stop()
	path := "/nullify/audio/" + rand.Text()
	connected := make(chan *websocket.Conn)
	var taken atomic.Bool
	srv := http.Server{ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 10 * time.Second, MaxHeaderBytes: 8192,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet || r.RequestURI != path || !taken.CompareAndSwap(false, true) {
				http.NotFound(w, r)
				return
			}
			conn, err := websocket.Accept(w, r, nil)
			if err != nil {
				taken.Store(false)
				return
			}
			select {
			case connected <- conn:
			case <-ctx.Done():
				_ = conn.CloseNow()
			}
		})}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	defer srv.Close()

	id, err := a.invite(ctx, link, strings.TrimSuffix(c.Origin, "/")+path)
	if err != nil {
		return err
	}
	defer func() {
		if result == context.Canceled && ctx.Err() == context.Canceled {
			result = nil
		}
		result = errors.Join(result, a.leave(ctx, id))
	}()
	fmt.Fprintf(out, "Invitation sent (%s). Admit Nullify Assistant. Ctrl+C asks it to leave.\n", id)

	select {
	case <-ctx.Done():
		return ctx.Err()
	case err := <-done:
		return err
	case <-time.After(3 * time.Minute):
		return errors.New("no audio connection within three minutes, check admission and WebSocket forwarding")
	case conn := <-connected:
		defer func() { _ = conn.CloseNow() }()
		conn.SetReadLimit(128 << 10)
		audio := newStream(conn)
		readCtx, cancel := context.WithCancel(ctx)
		var workers sync.WaitGroup
		workers.Go(func() { audio.read(readCtx, id) })
		workers.Go(func() { audio.write(readCtx) })
		defer func() {
			cancel()
			workers.Wait()
		}()
		fmt.Fprintln(out, "Audio connected. Meeting participants can talk to Nullify. Workspace tools are off.")
		return run(ctx, audio)
	}
}

type packet struct {
	BotID   string `json:"bot_id,omitempty"`
	Trigger string `json:"trigger"`
	Data    struct {
		Chunk []byte `json:"chunk"`
		Rate  int    `json:"sample_rate"`
	} `json:"data"`
}

type playback struct {
	pcm         []byte
	interrupted <-chan struct{}
}

func newStream(conn *websocket.Conn) *stream {
	return &stream{
		conn:      conn,
		input:     make(chan []byte, 16),
		output:    make(chan playback, 128),
		interrupt: make(chan struct{}),
		failed:    make(chan error, 1),
	}
}

type stream struct {
	conn      *websocket.Conn
	input     chan []byte
	output    chan playback
	interrupt chan struct{}
	failed    chan error
	err       error
}

func (s *stream) read(ctx context.Context, id string) {
	defer close(s.input)
	for {
		typ, b, err := s.conn.Read(ctx)
		if err != nil {
			if websocket.CloseStatus(err) != websocket.StatusNormalClosure {
				s.err = errors.New("meeting audio connection lost")
			}
			return
		}
		var p packet
		if typ != websocket.MessageText || json.Unmarshal(b, &p) != nil || p.BotID != id || p.Trigger != "realtime_audio.mixed" || p.Data.Rate != 16000 || len(p.Data.Chunk) == 0 || len(p.Data.Chunk)%2 != 0 {
			s.err = errors.New("unexpected meeting audio frame")
			return
		}
		select {
		case s.input <- p.Data.Chunk:
		case <-ctx.Done():
			return
		}
	}
}

func (s *stream) Capture(ctx context.Context, send func([]byte) error) error {
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-s.failed:
			return err
		case pcm, ok := <-s.input:
			if !ok {
				return s.err
			}
			for len(pcm) > 0 {
				n := min(len(pcm), 1024)
				if err := send(pcm[:n]); err != nil {
					return err
				}
				pcm = pcm[n:]
			}
		}
	}
}

func (s *stream) Play(ctx context.Context, pcm []byte) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case s.output <- playback{pcm: append([]byte(nil), pcm...), interrupted: s.interrupt}:
		return nil
	default:
		return errors.New("meeting playback fell behind")
	}
}

func (s *stream) Interrupt() {
	close(s.interrupt)
	s.interrupt = make(chan struct{})

	for {
		select {
		case <-s.output:
		default:
			return
		}
	}
}

func (s *stream) write(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case frame := <-s.output:
			pcm := frame.pcm
		play:
			for len(pcm) > 0 {
				select {
				case <-frame.interrupted:
					break play
				default:
				}

				n := min(len(pcm), 1920)
				if err := s.send(ctx, pcm[:n]); err != nil {
					s.failed <- errors.New("could not play meeting audio")
					return
				}
				pcm = pcm[n:]
				select {
				case <-ctx.Done():
					return
				case <-frame.interrupted:
					break play
				case <-time.After(time.Duration(n) * time.Second / 48000):
				}
			}
		}
	}
}

func (s *stream) send(ctx context.Context, pcm []byte) error {
	p := packet{Trigger: "realtime_audio.bot_output"}
	p.Data.Chunk = pcm
	p.Data.Rate = 24000
	b, err := json.Marshal(p)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	return s.conn.Write(ctx, websocket.MessageText, b)
}
