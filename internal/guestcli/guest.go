// Package guestcli holds the commands that an agent uses inside a Nullify
// sandbox guest. They reach the tool gateway through the loopback address of
// the session relay, which adds every credential outside the guest. The
// package reads, holds and sends no credential.
package guestcli

import (
	"fmt"
	"strings"

	"github.com/nullify-platform/cli/internal/gatewayclient"
)

// Environment of a sandbox guest that has a tool gateway.
const (
	EnvGatewayMode = "NULLIFY_GATEWAY_MODE"
	EnvGatewayURL  = gatewayclient.EnvURL

	// ModeRelay is the value of EnvGatewayMode in a sandbox guest.
	ModeRelay = "relay"
)

// Detected reports whether this process runs in a sandbox guest.
func Detected(getenv func(string) string) bool {
	return getenv(EnvGatewayMode) == ModeRelay
}

// GatewayURL returns the base URL of the tool gateway. It accepts only a
// loopback http address, and never falls back to another host.
func GatewayURL(getenv func(string) string) (string, error) {
	client, err := gatewayFromEnv(getenv)
	if err != nil {
		return "", err
	}
	return client.BaseURL(), nil
}

// MCPURL returns the streamable HTTP MCP endpoint of the tool gateway. It
// serves the same tools as the commands and needs no credential.
func MCPURL(getenv func(string) string) (string, error) {
	base, err := GatewayURL(getenv)
	if err != nil {
		return "", err
	}
	return base + "/mcp", nil
}

// SessionEnv returns the variables that the agent and its commands need to
// reach the tool gateway. It is empty when getenv has no valid gateway.
func SessionEnv(getenv func(string) string) map[string]string {
	if _, err := GatewayURL(getenv); err != nil {
		return nil
	}
	return map[string]string{EnvGatewayMode: ModeRelay, EnvGatewayURL: getenv(EnvGatewayURL)}
}

func gatewayFromEnv(getenv func(string) string) (*gatewayclient.Client, error) {
	if !Detected(getenv) {
		return nil, fmt.Errorf("%w: this command works only inside a Nullify sandbox session (%s is not %q)", ErrNoSession, EnvGatewayMode, ModeRelay)
	}
	raw := strings.TrimSpace(getenv(EnvGatewayURL))
	if raw == "" {
		return nil, fmt.Errorf("%w: this session has no tool gateway (%s is not set)", ErrNoSession, EnvGatewayURL)
	}
	client, err := gatewayclient.NewFromURL(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNoSession, err)
	}
	return client, nil
}
