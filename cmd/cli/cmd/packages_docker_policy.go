package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

func dockerBuildRevision(ctx context.Context, cred dockerCredential, ecosystem string, machineRevision int64) (string, error) {
	client := &http.Client{
		Timeout:       15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	revision, err := dockerGatewayRevision(ctx, client, cred, ecosystem, machineRevision)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%s-%d", cred.host, revision), nil
}

func dockerGatewayRevision(ctx context.Context, client *http.Client, cred dockerCredential, ecosystem string, machineRevision int64) (int64, error) {
	const canary = "nullify-pkgfirewall-canary"
	version := "1.0.0"
	if ecosystem == "go" {
		version = "v1.0.0"
	}
	q := url.Values{"ecosystem": {ecosystem}, "name": {canary}, "version": {version}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+cred.host+"/device/explain?"+q.Encode(), nil)
	if err != nil {
		return 0, err
	}
	req.SetBasicAuth(cred.id, cred.token)
	req.Header.Set("Cache-Control", "no-store")
	resp, err := client.Do(req)
	if err != nil {
		return 0, errors.New("cannot reach the package gateway for Docker policy verification")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("the Docker policy check failed (HTTP %d)", resp.StatusCode)
	}

	var decision struct {
		Ecosystem     string `json:"ecosystem"`
		Name          string `json:"name"`
		Version       string `json:"version"`
		Enforced      bool   `json:"enforced"`
		Rule          string `json:"rule"`
		Action        string `json:"action"`
		Revision      int64  `json:"policy_revision"`
		DockerEnabled *bool  `json:"docker_enabled"`
	}
	const limit = 64 << 10
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || len(data) > limit || json.Unmarshal(data, &decision) != nil || decision.Name != canary || decision.Version != version ||
		decision.Ecosystem != ecosystem || !decision.Enforced || decision.Rule != "canary" || decision.Action != "block" || decision.Revision <= 0 {
		return 0, errors.New("cannot verify an enforcing package policy and revision for this Docker build")
	}
	if decision.DockerEnabled == nil && machineRevision > 0 || decision.DockerEnabled != nil && !*decision.DockerEnabled {
		return 0, errors.New("Docker builds are not permitted by the gateway policy")
	}
	if machineRevision > 0 && machineRevision != decision.Revision {
		return 0, errors.New("Docker policy changed. Wait for the gateway and device to agree before retrying")
	}
	return decision.Revision, nil
}
