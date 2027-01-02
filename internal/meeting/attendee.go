// Package meeting connects one invited meeting participant to an isolated Assistant conversation.
package meeting

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const botURL = "https://app.attendee.dev/api/v1/bots"

var (
	meetPath = regexp.MustCompile("^/[a-z]{3}-[a-z]{4}-[a-z]{3}/?$")
	zoomPath = regexp.MustCompile("^/j/[0-9]{9,11}/?$")
	zoomHost = regexp.MustCompile("^([a-z0-9][a-z0-9-]*[.])?zoom[.]us$")
	botID    = regexp.MustCompile("^bot_[a-zA-Z0-9_-]{1,128}$")
)

// Provider checks that the invitation is a supported call link.
func Provider(link string) (string, error) {
	u, err := url.Parse(link)
	if err == nil && len(link) <= 4096 && u.Scheme == "https" && u.User == nil && u.Host == u.Hostname() && u.Fragment == "" && u.RawPath == "" && !strings.ContainsAny(link, " \t\r\n\\") {
		switch {
		case u.Host == "meet.google.com" && meetPath.MatchString(u.Path):
			return "Google Meet", nil
		case zoomHost.MatchString(u.Host) && zoomPath.MatchString(u.Path):
			return "Zoom", nil
		}
	}
	return "", errors.New("use a Google Meet code link or a Zoom /j/ meeting link over HTTPS")
}

type attendee struct {
	client *http.Client
	key    string
}

func (a attendee) post(ctx context.Context, path string, body []byte) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, botURL+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Token "+a.key)
	req.Header.Set("Content-Type", "application/json")
	resp, err := a.client.Do(req)
	if err != nil {
		return nil, errors.New("could not reach Attendee, check the bot state in the Attendee dashboard")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		resp.Body.Close()
		return nil, fmt.Errorf("the Attendee API returned HTTP %d, check the bot state in the Attendee dashboard", resp.StatusCode)
	}
	return resp, nil
}

func (a attendee) invite(ctx context.Context, link, callback string) (string, error) {
	u, err := url.Parse(link)
	if err != nil {
		return "", errors.New("invalid invitation")
	}
	key := sha256.Sum256([]byte(strings.TrimSuffix(u.Host+u.Path, "/")))
	payload, err := json.Marshal(map[string]any{
		"meeting_url": link, "bot_name": "Nullify Assistant (AI)",
		"deduplication_key":        fmt.Sprintf("nullify-%x", key),
		"bot_chat_message":         map[string]string{"message": "Nullify Assistant is here. Attendee and Nullify process live meeting audio. Say “Nullify” to ask a question. The host can remove me at any time."},
		"websocket_settings":       map[string]any{"audio": map[string]any{"url": callback, "sample_rate": 16000}},
		"recording_settings":       map[string]string{"format": "none"},
		"transcription_settings":   map[string]bool{"enabled": false},
		"automatic_leave_settings": map[string]int{"waiting_room_timeout_seconds": 180, "wait_for_host_to_start_meeting_timeout_seconds": 180, "max_uptime_seconds": 3600},
	})
	if err != nil {
		return "", err
	}
	resp, err := a.post(ctx, "", payload)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var bot struct {
		ID string `json:"id"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&bot) != nil || !botID.MatchString(bot.ID) {
		return "", errors.New("the Attendee API did not return a valid bot ID, check the dashboard and remove any pending bot")
	}
	return bot.ID, nil
}

func (a attendee) leave(ctx context.Context, id string) error {
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	resp, err := a.post(cleanup, "/"+id+"/leave", nil)
	if err != nil {
		return fmt.Errorf("could not confirm that %s left, remove it from the call if necessary: %w", id, err)
	}
	resp.Body.Close()
	return nil
}
