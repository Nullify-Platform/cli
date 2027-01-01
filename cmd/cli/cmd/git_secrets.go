package cmd

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"

	"github.com/coder/websocket"
	"github.com/nullify-platform/cli/internal/broadcast"
	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/gitfirewall"
)

const pushTriageAction = "triagePushSecrets"

type pushBatch struct {
	Action     string                 `json:"action"`
	RequestID  string                 `json:"requestId"`
	TenantID   string                 `json:"tenantId"`
	Version    int                    `json:"version"`
	Candidates []gitfirewall.Evidence `json:"candidates"`
}

type pushReply struct {
	Action    string            `json:"action"`
	RequestID string            `json:"requestId"`
	TenantID  string            `json:"tenantId"`
	Results   map[string]string `json:"results"`
}

func gitSecretCheck(authCtx *commandAuthContext, repo string, policy gitfirewall.Policy) gitfirewall.Check {
	if !policy.Secrets.Enabled() {
		return nil
	}
	tenant, err := chat.TenantFromQuery(authCtx.QueryParams)
	if err != nil || tenant.ID == "" || repo == "" {
		return gitfirewall.SecretCheck(repo, nil)
	}
	return gitfirewall.SecretCheck(tenant.ID+"\x00"+repo, func(ctx context.Context, candidates []gitfirewall.Evidence) (map[string]string, error) {
		id := make([]byte, 16)
		_, _ = rand.Read(id)
		batch := pushBatch{Action: pushTriageAction, Version: 1, RequestID: hex.EncodeToString(id), TenantID: tenant.ID, Candidates: candidates}
		return classifyPushBatch(ctx, broadcast.URL(authCtx.DataHost, tenant.ID), broadcast.Origin(authCtx.DataHost), authCtx.Token, batch)
	})
}

func classifyPushBatch(ctx context.Context, endpoint, origin, token string, batch pushBatch) (map[string]string, error) {
	payload, err := json.Marshal(batch)
	if err != nil || len(payload) > 24576 || token == "" {
		return nil, errors.New("invalid push triage request")
	}
	if origin == "" {
		origin = broadcast.DefaultOrigin
	}
	header := http.Header{}
	header.Set("Origin", origin)
	header.Set("Cookie", "access_token="+url.QueryEscape(token))
	connection, resp, err := websocket.Dial(ctx, endpoint, &websocket.DialOptions{
		HTTPClient: &http.Client{
			Transport:     http.DefaultTransport,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		HTTPHeader: header, CompressionMode: websocket.CompressionDisabled,
	})
	if err != nil {
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		return nil, gitfirewall.ErrTriageSession
	}
	defer func() { _ = connection.CloseNow() }()
	connection.SetReadLimit(24576)
	if err := connection.Write(ctx, websocket.MessageText, payload); err != nil {
		return nil, gitfirewall.ErrTriageSend
	}
	for i := 0; i < 4; i++ {
		kind, raw, err := connection.Read(ctx)
		if err != nil || kind != websocket.MessageText {
			break
		}
		var reply pushReply
		if err := json.Unmarshal(raw, &reply); err != nil {
			break
		}
		if reply.Action != pushTriageAction {
			continue
		}
		if reply.RequestID != batch.RequestID || reply.TenantID != batch.TenantID {
			break
		}
		return reply.Results, nil
	}
	return nil, gitfirewall.ErrTriageReply
}
