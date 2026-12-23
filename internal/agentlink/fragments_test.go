package agentlink

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/agentwire"
)

// recordedConn keeps the bytes that the host writes after TLS decryption.
type recordedConn struct {
	net.Conn
	mu  sync.Mutex
	out bytes.Buffer
}

func (c *recordedConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.out.Write(p)
	c.mu.Unlock()
	return c.Conn.Write(p)
}

// frameSizes returns the payload size of each WebSocket frame that the host
// wrote after the upgrade request.
func (c *recordedConn) frameSizes() []int {
	c.mu.Lock()
	defer c.mu.Unlock()
	request, raw, _ := bytes.Cut(c.out.Bytes(), []byte("\r\n\r\n"))
	if !bytes.HasPrefix(request, []byte("GET /broadcast")) {
		return nil
	}
	var sizes []int
	for len(raw) >= 2 {
		size, header := int(raw[1]&0x7f), 2
		switch size {
		case 126:
			size, header = int(binary.BigEndian.Uint16(raw[2:])), 4
		case 127:
			size, header = int(binary.BigEndian.Uint64(raw[2:])), 10
		}
		header += 4 // the mask
		if len(raw) < header+size {
			break
		}
		sizes = append(sizes, size)
		raw = raw[header+size:]
	}
	return sizes
}

func TestLinkSendsLargeMessagesInFragments(t *testing.T) {
	f := newFakeNullify(t)
	f.helloOK = func(agentwire.Hello) agentwire.HelloOK {
		return agentwire.HelloOK{HostID: "host-1", Sessions: []agentwire.AckedSession{}, Limits: agentwire.LinkLimits{SyncLevel: agentwire.SyncFull}}
	}
	var mu sync.Mutex
	var conns []*recordedConn
	transport := f.srv.Client().Transport.(*http.Transport)
	dialer := &tls.Dialer{Config: transport.TLSClientConfig.Clone()}
	transport.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := dialer.DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		rec := &recordedConn{Conn: c}
		mu.Lock()
		defer mu.Unlock()
		conns = append(conns, rec)
		return rec, nil
	}

	text := strings.Repeat("x", 30<<10)
	events := items("epoch-1", 1, 3)
	for i := range events {
		events[i].Payload = update(agentwire.UpdateAgentMessage, text)
	}
	local := newFakeLocal([]Session{{LocalID: "work-1", RemoteID: "remote-1", Status: agentwire.StatusRunning}}, map[string][]Item{"work-1": events})
	startLink(t, f, local, testEnrolment(KindLaptop, "user-owner"), Config{SyncLevel: agentwire.SyncFull})
	got := f.waitFor(agentwire.TypeEvents, 1)[0]
	require.Equal(t, len(events), strings.Count(string(got.Body), text))

	var sizes []int
	mu.Lock()
	defer mu.Unlock()
	for _, c := range conns {
		sizes = append(sizes, c.frameSizes()...)
	}
	require.NotEmpty(t, sizes)
	for _, size := range sizes {
		require.LessOrEqual(t, size, agentwire.MaxFrameBytes)
	}
}
