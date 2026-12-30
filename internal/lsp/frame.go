package lsp

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
)

// maxFrameBytes bounds one message from the client. An editor sends a whole document in one message.
const maxFrameBytes = 64 << 20

const lengthHeader = "content-length:"

// frameReader reads messages with a Content-Length header.
type frameReader struct {
	r   *bufio.Reader
	max int64
}

func newFrameReader(r io.Reader, limit int64) *frameReader {
	return &frameReader{r: bufio.NewReaderSize(r, 8<<10), max: limit}
}

// next returns the body of the next message. After errBadFrame and errFrameTooLarge the reader can be used again: it
// continues at the next Content-Length header, even when the rest of a broken message comes before it on the line.
func (f *frameReader) next() ([]byte, error) {
	length, headers := int64(-1), 0
	for {
		line, err := f.r.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			headers++
			continue
		}
		if err != nil {
			return nil, err
		}

		text := strings.TrimSpace(string(line))
		if text != "" {
			headers++
			if at := strings.LastIndex(strings.ToLower(text), lengthHeader); at >= 0 {
				length = parseLength(text[at+len(lengthHeader):])
			}
			continue
		}
		if length >= 0 {
			break
		}
		if headers > 0 {
			return nil, errBadFrame
		}
	}

	if length > f.max {
		if _, err := io.CopyN(io.Discard, f.r, length); err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("%w: %d bytes, the limit is %d", errFrameTooLarge, length, f.max)
	}
	var body bytes.Buffer
	if _, err := io.CopyN(&body, f.r, length); err != nil {
		return nil, err
	}
	return body.Bytes(), nil
}

// parseLength returns the value of a Content-Length header, or -1 when it is not a length.
func parseLength(value string) int64 {
	n, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
	if err != nil || n < 0 {
		return -1
	}
	return n
}

// frameWriter writes messages in the order that send gets them. send never waits for the client, so a client that
// reads slowly cannot stop the server.
type frameWriter struct {
	mu     sync.Mutex
	queue  [][]byte
	closed bool
	wake   chan struct{}
	done   chan struct{}
}

func newFrameWriter(w io.Writer) *frameWriter {
	f := &frameWriter{wake: make(chan struct{}, 1), done: make(chan struct{})}
	go f.run(w)
	return f
}

func (f *frameWriter) send(body []byte) {
	f.mu.Lock()
	if !f.closed {
		f.queue = append(f.queue, body)
	}
	f.mu.Unlock()
	f.signal()
}

// close stops the writer after it wrote the messages that it has. done is closed when that is finished.
func (f *frameWriter) close() {
	f.mu.Lock()
	f.closed = true
	f.mu.Unlock()
	f.signal()
}

func (f *frameWriter) signal() {
	select {
	case f.wake <- struct{}{}:
	default:
	}
}

func (f *frameWriter) run(w io.Writer) {
	defer close(f.done)
	for range f.wake {
		f.mu.Lock()
		queue, closed := f.queue, f.closed
		f.queue = nil
		f.mu.Unlock()

		for _, body := range queue {
			frame := append(fmt.Appendf(nil, "Content-Length: %d\r\n\r\n", len(body)), body...)
			if _, err := w.Write(frame); err != nil {
				f.close()
				return
			}
		}
		if closed {
			return
		}
	}
}
