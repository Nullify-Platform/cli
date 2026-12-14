package auth

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// errNotCallback reports a pasted address that is not the sign-in callback of this login.
var errNotCallback = errors.New("that is not the sign-in address of this login")

// parsePastedCallback reads the callback address that the browser shows after sign-in, as the user pasted it. It
// accepts only the address of this login: http://127.0.0.1 or localhost on port, path /callback, with sessionID and a
// valid redemption secret.
func parsePastedCallback(raw, sessionID string, port int) (cliCallback, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return cliCallback{}, fmt.Errorf("%w: %w", errNotCallback, err)
	}
	host, gotPort, err := net.SplitHostPort(u.Host)
	switch {
	case err != nil, u.Scheme != "http", host != "127.0.0.1" && host != "localhost", gotPort != strconv.Itoa(port), u.Path != "/callback":
		return cliCallback{}, errNotCallback
	}

	query := u.Query()
	secret := query.Get("redemption_secret")
	switch {
	case sessionID == "", len(query["session_id"]) != 1, query.Get("session_id") != sessionID:
		return cliCallback{}, fmt.Errorf("%w: it belongs to another sign-in", errNotCallback)
	case len(query["redemption_secret"]) != 1, !validRedemptionSecret(secret):
		return cliCallback{}, fmt.Errorf("%w: it has no valid redemption secret", errNotCallback)
	}
	return cliCallback{SessionID: sessionID, RedemptionSecret: secret}, nil
}

// LoginInput reads lines from an input in the background, so the sign-in wait can take a pasted line and the
// organization prompt can read the next one from the same input.
type LoginInput struct {
	lines chan string
	rest  []byte
}

// NewLoginInput shares terminal input between the callback, organization and setup prompts.
func NewLoginInput(r io.Reader) *LoginInput {
	if input, ok := r.(*LoginInput); ok {
		return input
	}

	f := &LoginInput{lines: make(chan string)}
	go func() {
		defer close(f.lines)
		scanner := bufio.NewScanner(r)
		for scanner.Scan() {
			f.lines <- scanner.Text() + "\n"
		}
	}()
	return f
}

// Read returns at most one line per call, so a buffered reader on top of it never takes more than the line it asks
// for.
func (f *LoginInput) Read(p []byte) (int, error) {
	if len(f.rest) == 0 {
		line, ok := <-f.lines
		if !ok {
			return 0, io.EOF
		}
		f.rest = []byte(line)
	}
	n := copy(p, f.rest)
	f.rest = f.rest[n:]
	return n, nil
}
