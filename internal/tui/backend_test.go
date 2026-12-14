package tui

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestExternalBackendCommandsAreDiscoverableAndBounded(t *testing.T) {
	m := newModel(context.Background(), Options{Backend: "adapter", Commands: []ExternalCommand{
		{Name: "backend", Usage: "/backend [name]", Description: "Choose backend"},
	}}, &backgroundWork{})
	_, found := m.findCommand("backend")
	require.True(t, found)
	for _, name := range []string{"history", "resume", "model", "clear", "approvals", "review", "btw"} {
		_, found := m.findCommand(name)
		require.False(t, found, name)
	}
	m.helpTab = 1
	require.Contains(t, strings.Join(m.helpLines(), "\n"), "/backend")
	m.helpTab = 0
	require.Contains(t, strings.Join(m.helpLines(), "\n"), "defensive")
}
