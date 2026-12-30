// Package chatui runs the Nullify terminal chat with a chat backend that another Go module provides. It is the same
// full-screen chat as 'nullify chat': the backend implements ChatSession and ChatAPI, as the Nullify cloud chat
// does, and the chat draws the transcript, the approvals, the model picker and the commands.
//
// A backend sends FrameEvent values on ChatSession.Events. Every frame of a reply carries the RequestID of the
// Message that started it; a ResponseFrame or ErrorFrame with a status other than StatusInProgress ends the reply.
// A reply that gets no frame for two minutes is stopped, so a backend sends a StatusMessageFrame while it works.
package chatui

import (
	"context"

	"github.com/nullify-platform/cli/internal/auth"
	"github.com/nullify-platform/cli/internal/chat"
	"github.com/nullify-platform/cli/internal/tui"
)

// Options configures Run. Leave Local empty: a backend that runs its own agent has no local tools.
type Options = tui.Options

// ChatSession is the live connection to one chat.
type ChatSession = tui.ChatSession

// AgentSession is a ChatSession whose agent runs its own tools and waits for each approval.
type AgentSession = tui.AgentSession

// SubagentSession runs background tasks in independent conversations.
type SubagentSession = tui.SubagentSession

// ChatAPI lists, opens and reads chats.
type ChatAPI = tui.ChatAPI

// SessionCatalog is an optional ChatAPI extension for backends that can list all chats at once.
type SessionCatalog = tui.SessionCatalog

// SessionUpdate is the saved chats that a SessionCatalog knows at one time.
type SessionUpdate = tui.SessionUpdate

// ExternalCommand is a slash command that the backend adds.
type ExternalCommand = tui.ExternalCommand

// CommandResult is the output of an ExternalCommand.
type CommandResult = tui.CommandResult

// Persona mode types and constants.
type PersonaMode = auth.PersonaMode

const (
	ModeDev       = auth.ModeDev
	ModeSec       = auth.ModeSec
	ModeWorkforce = auth.ModeWorkforce
)

// Budget and Home dashboard types.
type (
	BudgetStatus = tui.BudgetStatus
	HomeSection  = tui.HomeSection
)

// Multi-agent fleet types and constants.
type (
	FleetTarget    = tui.FleetTarget
	FleetStatus    = tui.FleetStatus
	FleetApproval  = tui.FleetApproval
	FleetAgent     = tui.FleetAgent
	FleetProvider  = tui.FleetProvider
	FleetCallbacks = tui.FleetCallbacks
)

const (
	FleetTargetLocal    = tui.FleetTargetLocal
	FleetTargetDaemon   = tui.FleetTargetDaemon
	FleetTargetSandbox  = tui.FleetTargetSandbox
	FleetTargetWorkflow = tui.FleetTargetWorkflow

	FleetStatusNeedsApproval = tui.FleetStatusNeedsApproval
	FleetStatusRunning       = tui.FleetStatusRunning
	FleetStatusPaused        = tui.FleetStatusPaused
	FleetStatusCompleted     = tui.FleetStatusCompleted
	FleetStatusFailed        = tui.FleetStatusFailed
	FleetStatusStopped       = tui.FleetStatusStopped
)

// Session events.
type (
	Event        = chat.Event
	Connected    = chat.Connected
	Reconnecting = chat.Reconnecting
	FrameEvent   = chat.FrameEvent
	Fatal        = chat.Fatal
)

// Chat frames.
type (
	Frame              = chat.Frame
	ResponseFrame      = chat.ResponseFrame
	ErrorFrame         = chat.ErrorFrame
	StatusMessageFrame = chat.StatusMessageFrame
	ToolStartFrame     = chat.ToolStartFrame
	ToolResultFrame    = chat.ToolResultFrame
	PendingActionFrame = chat.PendingActionFrame
	ActionResultFrame  = chat.ActionResultFrame
	TitleFrame         = chat.TitleFrame
	AnswerCardsFrame   = chat.AnswerCardsFrame
	AnswerCard         = chat.AnswerCard
)

// Chat data.
type (
	Message         = chat.Message
	General         = chat.General
	ModelOption     = chat.ModelOption
	HistoryMessage  = chat.HistoryMessage
	SessionSummary  = chat.SessionSummary
	ChatAction      = chat.ChatAction
	LocalToolResult = chat.LocalToolResult
	Repo            = chat.Repo
)

// Frame statuses.
const (
	StatusInProgress = chat.StatusInProgress
	StatusErrored    = chat.StatusErrored
	StatusFinished   = chat.StatusFinished
	StatusCancelled  = chat.StatusCancelled
)

// Run runs the chat until the user exits. It closes the session.
func Run(ctx context.Context, opts Options) error {
	return tui.Run(ctx, opts)
}
