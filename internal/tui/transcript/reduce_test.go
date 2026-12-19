package transcript

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/nullify-platform/cli/internal/chat"
)

var (
	t0 = time.Date(2026, 12, 6, 10, 12, 0, 0, time.UTC)
	t1 = t0.Add(12 * time.Second)
)

func sent(declared ...string) Sent {
	return Sent{RequestID: "r1", Text: "fix main.go", Body: "fix main.go", Declared: declared, At: t0}
}

func recv(f chat.Frame) Received {
	return Received{Frame: f, At: t1}
}

var (
	finished  = chat.ResponseFrame{RequestID: "r1", Status: chat.StatusFinished, Message: "Fixed."}
	readCall  = chat.LocalToolCallFrame{RequestID: "r1", CallID: "c1", ToolName: "read", Input: json.RawMessage(`{"path":"main.go"}`)}
	readOK    = chat.LocalToolResult{RequestID: "r1", Outcome: chat.OutcomeOK, Output: "package main"}
	userPrint = Print{Item: UserItem{Text: "fix main.go"}}
	done      = Print{Item: DoneItem{Verb: DoneVerb, Elapsed: 12 * time.Second, At: t1}}
	answer    = Print{Item: AnswerItem{Markdown: "Fixed."}}
	probe     = ProbeHistory{RequestID: "r1", Body: "fix main.go", SentAt: t0}

	notStartedResult = chat.LocalToolResult{RequestID: "r1", Outcome: chat.OutcomeError,
		Output: "The action did not run on the user's computer: too little time was left before its deadline."}
)

func TestReduce(t *testing.T) {
	tests := []struct {
		name         string
		agent        bool
		events       []Event
		want         []Effect
		wantInFlight bool
	}{
		{
			name: "plain answer after streaming",
			events: []Event{
				sent(),
				recv(chat.ResponseFrame{RequestID: "r1", Status: chat.StatusInProgress, Message: "Fix"}),
				recv(finished),
			},
			want: []Effect{userPrint, StopLocal{}, answer, done},
		},
		{
			name:         "frames of another turn are ignored",
			events:       []Event{sent(), recv(chat.ResponseFrame{RequestID: "r2", Status: chat.StatusFinished, Message: "other"})},
			want:         []Effect{userPrint},
			wantInFlight: true,
		},
		{
			name: "local call runs and its result is posted",
			events: []Event{
				sent("read"),
				recv(readCall),
				LocalDone{Call: readCall, Ran: true, Outcome: chat.OutcomeOK, Output: "package main", Label: "Read(main.go)", Summary: "Read 1 line"},
			},
			want: []Effect{
				userPrint,
				RunLocal{Call: readCall},
				Print{Item: ToolItem{Name: "Read(main.go)", Summary: "Read 1 line"}},
				PostResult{CallID: "c1", Result: readOK, Ran: true},
			},
			wantInFlight: true,
		},
		{
			name: "a repeated call id re-posts the stored result",
			events: []Event{
				sent("read"),
				recv(readCall),
				LocalDone{Call: readCall, Ran: true, Outcome: chat.OutcomeOK, Output: "package main", Label: "Read(main.go)", Summary: "Read 1 line"},
				recv(readCall),
			},
			want: []Effect{
				userPrint,
				RunLocal{Call: readCall},
				Print{Item: ToolItem{Name: "Read(main.go)", Summary: "Read 1 line"}},
				PostResult{CallID: "c1", Result: readOK, Ran: true},
				PostResult{CallID: "c1", Result: readOK},
			},
			wantInFlight: true,
		},
		{
			name: "a denied call is posted as not run",
			events: []Event{
				sent("read"),
				recv(readCall),
				LocalDone{Call: readCall, Outcome: chat.OutcomeDenied, Output: "The user declined.", Label: "Read(main.go)", Summary: "Declined by you"},
			},
			want: []Effect{
				userPrint,
				RunLocal{Call: readCall},
				Print{Item: ToolItem{Name: "Read(main.go)", Summary: "Declined by you", Failed: true}},
				PostResult{CallID: "c1", Result: chat.LocalToolResult{RequestID: "r1", Outcome: chat.OutcomeDenied, Output: "The user declined."}},
			},
			wantInFlight: true,
		},
		{
			name: "an invalid call is posted as not run",
			events: []Event{
				sent("read"),
				recv(readCall),
				LocalDone{Call: readCall, Outcome: chat.OutcomeError, Output: "local_read: invalid input", Label: "Read(main.go)", Summary: "Invalid input"},
			},
			want: []Effect{
				userPrint,
				RunLocal{Call: readCall},
				Print{Item: ToolItem{Name: "Read(main.go)", Summary: "Invalid input", Failed: true}},
				PostResult{CallID: "c1", Result: chat.LocalToolResult{RequestID: "r1", Outcome: chat.OutcomeError, Output: "local_read: invalid input"}},
			},
			wantInFlight: true,
		},
		{
			name:         "a call from another client never runs",
			events:       []Event{sent("read"), recv(chat.LocalToolCallFrame{RequestID: "r-browser", CallID: "c9", ToolName: "read"})},
			want:         []Effect{userPrint},
			wantInFlight: true,
		},
		{
			name:   "a call with no turn in flight never runs",
			events: []Event{recv(readCall)},
		},
		{
			name:   "an undeclared tool is refused",
			events: []Event{sent("read"), recv(chat.LocalToolCallFrame{RequestID: "r1", CallID: "c2", ToolName: "shell"})},
			want: []Effect{userPrint, PostResult{CallID: "c2", Result: chat.LocalToolResult{
				RequestID: "r1", Outcome: chat.OutcomeError, Output: `The tool "shell" was not offered in this turn.`,
			}}},
			wantInFlight: true,
		},
		{
			name: "interrupt stops the turn and refuses later calls",
			events: []Event{
				sent("read"),
				Interrupt{At: t0},
				recv(readCall),
				recv(chat.ResponseFrame{RequestID: "r1", Status: chat.StatusCancelled}),
			},
			want: []Effect{
				userPrint,
				StopLocal{},
				CancelTurn{RequestID: "r1"},
				PostResult{CallID: "c1", Result: chat.LocalToolResult{RequestID: "r1", Outcome: chat.OutcomeDenied, Output: "The user stopped this reply."}},
				StopLocal{},
				Print{Item: NoticeItem{Kind: NoticeDim, Text: InterruptedText}},
			},
		},
		{
			name:   "a dropped connection stops the turn",
			events: []Event{sent(), Dropped{}},
			want:   []Effect{userPrint, StopLocal{}, CancelTurn{RequestID: "r1"}, Print{Item: NoticeItem{Kind: NoticeError, Text: DroppedText}}},
		},
		{
			name:   "a lost connection stops the turn without asking the server",
			events: []Event{sent(), Dropped{Lost: true}},
			want:   []Effect{userPrint, StopLocal{}, Print{Item: NoticeItem{Kind: NoticeError, Text: DroppedText}}},
		},
		{
			name: "a dropped connection points to the server approvals of the turn",
			events: []Event{
				sent(),
				recv(chat.PendingActionFrame{RequestID: "r1", ActionID: "a1", DisplayName: "Create ticket"}),
				recv(chat.PendingActionFrame{RequestID: "r1", ActionID: "a2", DisplayName: "Close finding"}),
				Dropped{},
				sent(),
				recv(finished),
			},
			want: []Effect{
				userPrint,
				StopLocal{},
				CancelTurn{RequestID: "r1"},
				Print{Item: NoticeItem{Kind: NoticeError, Text: DroppedText}},
				Print{Item: NoticeItem{Kind: NoticeDim, Text: "2 actions wait for your approval. Type /approvals to decide."}},
				userPrint,
				StopLocal{},
				answer,
				done,
			},
		},
		{
			name: "a call with too little time left does not run and posts an error",
			events: []Event{
				sent("read"),
				recv(readCall),
				NotStarted{Call: readCall, Label: "Read(main.go)", Reason: chat.ErrCallTooLate},
				recv(readCall),
			},
			want: []Effect{
				userPrint,
				RunLocal{Call: readCall},
				Print{Item: ToolItem{Name: "Read(main.go)", Summary: "Not run: " + chat.ErrCallTooLate.Error(), Failed: true}},
				PostResult{CallID: "c1", Result: notStartedResult},
				PostResult{CallID: "c1", Result: notStartedResult},
			},
			wantInFlight: true,
		},
		{
			name: "a call past its deadline does not run and still posts an error",
			events: []Event{
				sent("read"),
				recv(readCall),
				NotStarted{Call: readCall, Label: "Read(main.go)", Reason: chat.ErrCallExpired},
			},
			want: []Effect{
				userPrint,
				RunLocal{Call: readCall},
				Print{Item: ToolItem{Name: "Read(main.go)", Summary: "Not run: " + chat.ErrCallExpired.Error(), Failed: true}},
				PostResult{CallID: "c1", Result: notStartedResult},
			},
			wantInFlight: true,
		},
		{
			name:   "a dropped connection with no turn does nothing",
			events: []Event{Dropped{}},
		},
		{
			name: "server approvals open when the turn ends",
			events: []Event{
				sent(),
				recv(chat.PendingActionFrame{RequestID: "r1", ActionID: "a1", DisplayName: "Create ticket"}),
				recv(finished),
				recv(chat.ActionResultFrame{ActionID: "a1", ActionStatus: "executed", Result: "SEC-12"}),
			},
			want: []Effect{
				userPrint,
				StopLocal{},
				answer,
				done,
				AskServer{Action: chat.PendingActionFrame{RequestID: "r1", ActionID: "a1", DisplayName: "Create ticket"}},
				Settled{ActionID: "a1"},
				Print{Item: NoticeItem{Kind: NoticeSuccess, Text: "Approved · Create ticket: SEC-12"}},
			},
		},
		{
			name:  "an agent's approval opens when it comes",
			agent: true,
			events: []Event{
				sent(),
				recv(chat.PendingActionFrame{RequestID: "r1", ActionID: "a1", DisplayName: "Run go test"}),
				recv(chat.ActionResultFrame{ActionID: "a1", ActionStatus: "approved"}),
				recv(finished),
			},
			want: []Effect{
				userPrint,
				AskServer{Action: chat.PendingActionFrame{RequestID: "r1", ActionID: "a1", DisplayName: "Run go test"}},
				Settled{ActionID: "a1"},
				Print{Item: NoticeItem{Kind: NoticeSuccess, Text: "Approved · Run go test"}},
				StopLocal{},
				answer,
				done,
			},
		},
		{
			name: "an approval answered elsewhere before the turn ends does not open",
			events: []Event{
				sent(),
				recv(chat.PendingActionFrame{RequestID: "r1", ActionID: "a1", DisplayName: "Create ticket"}),
				recv(chat.ActionResultFrame{ActionID: "a1", ActionStatus: "denied"}),
				recv(finished),
			},
			want: []Effect{
				userPrint,
				Settled{ActionID: "a1"},
				Print{Item: NoticeItem{Kind: NoticeDim, Text: "Denied · Create ticket"}},
				StopLocal{},
				answer,
				done,
			},
		},
		{
			name: "a repeated action result prints once and a new status prints again",
			events: []Event{
				recv(chat.ActionResultFrame{ActionID: "a1", ActionStatus: "failed", Result: "Ticket creation could not be confirmed."}),
				recv(chat.ActionResultFrame{ActionID: "a1", ActionStatus: "failed", Result: "Ticket creation could not be confirmed."}),
				recv(chat.ActionResultFrame{ActionID: "a2", ActionStatus: "failed", Result: "Ticket creation could not be confirmed."}),
				recv(chat.ActionResultFrame{ActionID: "a2", ActionStatus: "executed", Result: "SEC-12"}),
			},
			want: []Effect{
				Settled{ActionID: "a1"},
				Print{Item: NoticeItem{Kind: NoticeError, Text: "Failed · the action: Ticket creation could not be confirmed."}},
				Settled{ActionID: "a2"},
				Print{Item: NoticeItem{Kind: NoticeError, Text: "Failed · the action: Ticket creation could not be confirmed."}},
				Settled{ActionID: "a2"},
				Print{Item: NoticeItem{Kind: NoticeSuccess, Text: "Approved · the action: SEC-12"}},
			},
		},
		{
			name: "cards print after the answer",
			events: []Event{
				sent(),
				recv(chat.AnswerCardsFrame{RequestID: "r1", Cards: []chat.AnswerCard{{Headline: "SQL injection"}}}),
				recv(chat.ResultCardsFrame{RequestID: "r1", Cards: []chat.ResultCard{{Type: "ticketCreated"}}}),
				recv(finished),
			},
			want: []Effect{
				userPrint,
				StopLocal{},
				answer,
				Print{Item: CardsItem{Cards: []chat.AnswerCard{{Headline: "SQL injection"}}}},
				Print{Item: ResultCardsItem{Cards: []chat.ResultCard{{Type: "ticketCreated"}}}},
				done,
			},
		},
		{
			name: "server tool inside a sub-task",
			events: []Event{
				sent(),
				recv(chat.SubtaskStartFrame{RequestID: "r1", TaskID: "t1", TaskName: "Investigating auth findings", Description: "internal prompt"}),
				recv(chat.ToolStartFrame{RequestID: "r1", TaskID: "t1", ToolName: "search", DisplayName: "Search findings"}),
				recv(chat.ToolResultFrame{RequestID: "r1", TaskID: "t1", ToolName: "search", DisplayName: "Search findings", Success: true, Summary: "3 found"}),
				recv(chat.SubtaskEndFrame{RequestID: "r1", TaskID: "t1", Summary: "Two are exposed", DurationMs: 12400}),
			},
			want: []Effect{
				userPrint,
				Print{Item: ToolItem{Name: "Search findings", Summary: "3 found", Nested: true}},
				Print{Item: ToolItem{Activity: true, Name: "Investigating auth findings", Summary: "12s"}},
			},
			wantInFlight: true,
		},
		{
			name:   "a failed turn shows its error",
			events: []Event{sent(), recv(chat.ErrorFrame{RequestID: "r1", Status: chat.StatusErrored, Message: "Your AI budget is used up."})},
			want:   []Effect{userPrint, StopLocal{}, Print{Item: NoticeItem{Kind: NoticeError, Text: "Your AI budget is used up."}}},
		},
		{
			name:         "an oversized update is noted",
			events:       []Event{sent(), recv(chat.OversizedFrame{OriginalType: "chat.toolCallResult"})},
			want:         []Effect{userPrint, Print{Item: NoticeItem{Kind: NoticeDim, Text: "… an update (chat.toolCallResult) was too large to show here"}}},
			wantInFlight: true,
		},
		{
			name:   "404 after a call ran is shown",
			events: []Event{ResultPosted{CallID: "c1", Ran: true, Err: chat.ErrCallNotAwaited}},
			want:   []Effect{Print{Item: NoticeItem{Kind: NoticeDim, Text: chat.NotAwaitedNotice}}},
		},
		{
			name:   "409 goes to the debug log",
			events: []Event{ResultPosted{CallID: "c1", Ran: true, Err: chat.ErrCallAnswered}},
			want:   []Effect{Debug{Message: "local tool result not awaited", CallID: "c1", Err: chat.ErrCallAnswered}},
		},
		{
			name:   "a failed submission is shown",
			events: []Event{ResultPosted{CallID: "c1", Ran: true, Err: chat.ErrResultNotSent}},
			want:   []Effect{Print{Item: NoticeItem{Kind: NoticeError, Text: "Could not send the result to Nullify"}}},
		},
		{
			name:   "no frame for two minutes ends the turn as stalled and connects again",
			events: []Event{sent(), Tick{At: t0.Add(119 * time.Second)}, Tick{At: t0.Add(120 * time.Second)}},
			want: []Effect{
				userPrint,
				probe,
				StopLocal{},
				CancelTurn{RequestID: "r1"},
				Stalled{RequestID: "r1"},
				Reconnect{},
			},
		},
		{
			name: "a stalled turn ends once and the reconnect after it prints nothing",
			events: []Event{
				sent(),
				Tick{At: t0.Add(120 * time.Second)},
				Tick{At: t0.Add(121 * time.Second)},
				Dropped{},
			},
			want: []Effect{userPrint, StopLocal{}, CancelTurn{RequestID: "r1"}, Stalled{RequestID: "r1"}, Reconnect{}},
		},
		{
			name: "a stalled turn points to its server approval",
			events: []Event{
				sent(),
				recv(chat.PendingActionFrame{RequestID: "r1", ActionID: "a1", DisplayName: "Create ticket"}),
				Tick{At: t1.Add(120 * time.Second)},
			},
			want: []Effect{
				userPrint,
				StopLocal{},
				CancelTurn{RequestID: "r1"},
				Stalled{RequestID: "r1"},
				Reconnect{},
				Print{Item: NoticeItem{Kind: NoticeDim, Text: "1 action waits for your approval. Type /approvals to decide."}},
			},
		},
		{
			name: "any frame restarts the stall clock",
			events: []Event{
				sent(),
				recv(chat.TitleFrame{Title: "SQL injection"}),
				Tick{At: t1.Add(119 * time.Second)},
			},
			want:         []Effect{userPrint, probe},
			wantInFlight: true,
		},
		{
			name: "local work restarts the stall clock",
			events: []Event{
				sent(),
				Tick{At: t0.Add(10 * time.Minute), LocalBusy: true},
				Tick{At: t0.Add(10*time.Minute + 119*time.Second)},
			},
			want:         []Effect{userPrint, probe},
			wantInFlight: true,
		},
		{
			name:         "an error frame with no request id ends the turn as a server failure",
			events:       []Event{sent(), recv(chat.ErrorFrame{Status: chat.StatusErrored, Message: "Nullify could not answer this message."})},
			want:         []Effect{userPrint, StopLocal{}, Print{Item: NoticeItem{Kind: NoticeError, Text: "Nullify could not answer this message."}}},
			wantInFlight: false,
		},
		{
			name:         "an error frame of another turn is ignored",
			events:       []Event{sent(), recv(chat.ErrorFrame{RequestID: "r2", Status: chat.StatusErrored, Message: "other"})},
			want:         []Effect{userPrint},
			wantInFlight: true,
		},
		{
			name:   "an error frame with no request id and no turn is ignored",
			events: []Event{recv(chat.ErrorFrame{Status: chat.StatusErrored, Message: "other"})},
		},
		{
			name:         "no frame for 30 seconds reads the history once",
			events:       []Event{sent(), Tick{At: t0.Add(29 * time.Second)}, Tick{At: t0.Add(30 * time.Second)}, Tick{At: t0.Add(31 * time.Second)}},
			want:         []Effect{userPrint, probe},
			wantInFlight: true,
		},
		{
			name: "a frame after the history probe allows another probe",
			events: []Event{
				sent(),
				Tick{At: t0.Add(30 * time.Second)},
				Received{Frame: chat.StatusMessageFrame{RequestID: "r1", Status: chat.StatusInProgress, Message: "Searching"}, At: t0.Add(40 * time.Second)},
				Tick{At: t0.Add(70 * time.Second)},
			},
			want:         []Effect{userPrint, probe, probe},
			wantInFlight: true,
		},
		{
			name: "a reply in the history ends the turn and stops it on Nullify",
			events: []Event{
				sent(),
				Tick{At: t0.Add(30 * time.Second)},
				HistoryProbed{RequestID: "r1", Probe: chat.HistoryProbe{Stored: true, Reply: "Nullify could not finish this reply."}, At: t1},
			},
			want: []Effect{
				userPrint,
				probe,
				CancelTurn{RequestID: "r1"},
				StopLocal{},
				Print{Item: AnswerItem{Markdown: "Nullify could not finish this reply."}},
				Print{Item: NoticeItem{Kind: NoticeDim, Text: FromHistoryText}},
			},
		},
		{
			name: "a history with the message and no reply keeps waiting",
			events: []Event{
				sent(),
				Tick{At: t0.Add(30 * time.Second)},
				HistoryProbed{RequestID: "r1", Probe: chat.HistoryProbe{Stored: true}, At: t1},
			},
			want:         []Effect{userPrint, probe, Print{Item: NoticeItem{Kind: NoticeDim, Text: chat.StillWaitingNotice}}},
			wantInFlight: true,
		},
		{
			name: "a history without the message says that Nullify has not stored it",
			events: []Event{
				sent(),
				Tick{At: t0.Add(30 * time.Second)},
				HistoryProbed{RequestID: "r1", At: t1},
			},
			want:         []Effect{userPrint, probe, Print{Item: NoticeItem{Kind: NoticeDim, Text: chat.NotStoredNotice}}},
			wantInFlight: true,
		},
		{
			name: "a history that cannot be read keeps waiting",
			events: []Event{
				sent(),
				Tick{At: t0.Add(30 * time.Second)},
				HistoryProbed{RequestID: "r1", Err: chat.ErrUnexpectedResponse, At: t1},
			},
			want: []Effect{
				userPrint,
				probe,
				Debug{Message: "chat history probe failed", Err: chat.ErrUnexpectedResponse},
				Print{Item: NoticeItem{Kind: NoticeDim, Text: chat.StillWaitingNotice}},
			},
			wantInFlight: true,
		},
		{
			name:         "a history probe of an earlier turn is ignored",
			events:       []Event{sent(), HistoryProbed{RequestID: "r0", Probe: chat.HistoryProbe{Stored: true, Reply: "old"}, At: t1}},
			want:         []Effect{userPrint},
			wantInFlight: true,
		},
		{
			name: "a stop that Nullify does not confirm ends the turn after five seconds and later frames are ignored",
			events: []Event{
				sent(),
				Interrupt{At: t0},
				Tick{At: t0.Add(4 * time.Second)},
				Tick{At: t0.Add(5 * time.Second)},
				recv(finished),
			},
			want: []Effect{
				userPrint,
				StopLocal{},
				CancelTurn{RequestID: "r1"},
				StopLocal{},
				Print{Item: NoticeItem{Kind: NoticeDim, Text: InterruptedText + " " + StopUnconfirmedText}},
			},
		},
		{
			name:   "a turn ends after sixteen minutes",
			events: []Event{sent(), Tick{At: t0.Add(16*time.Minute - time.Second), LocalBusy: true}, Tick{At: t0.Add(16 * time.Minute), LocalBusy: true}},
			want: []Effect{
				userPrint,
				StopLocal{},
				CancelTurn{RequestID: "r1"},
				Print{Item: NoticeItem{Kind: NoticeError, Text: "No reply from Nullify after 16 minutes. /resume to reload this chat."}},
			},
		},
		{
			name:         "an agent's turn runs past sixteen minutes",
			agent:        true,
			events:       []Event{sent(), Tick{At: t0.Add(16 * time.Minute), LocalBusy: true}, Tick{At: t0.Add(40 * time.Minute), LocalBusy: true}},
			want:         []Effect{userPrint},
			wantInFlight: true,
		},
		{
			name: "a turn that ends after sixteen minutes points to its server approval",
			events: []Event{
				sent(),
				recv(chat.PendingActionFrame{RequestID: "r1", ActionID: "a1", DisplayName: "Create ticket"}),
				Tick{At: t0.Add(16 * time.Minute)},
			},
			want: []Effect{
				userPrint,
				StopLocal{},
				CancelTurn{RequestID: "r1"},
				Print{Item: NoticeItem{Kind: NoticeError, Text: "No reply from Nullify after 16 minutes. /resume to reload this chat."}},
				Print{Item: NoticeItem{Kind: NoticeDim, Text: "1 action waits for your approval. Type /approvals to decide."}},
			},
		},
		{
			name:   "ticks without a turn do nothing",
			events: []Event{Tick{At: t0.Add(time.Hour)}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			state := State{ActionNames: map[string]string{}, Agent: tt.agent}
			var got []Effect
			for _, ev := range tt.events {
				var effects []Effect
				state, effects = Reduce(state, ev)
				got = append(got, effects...)
			}

			require.Equal(t, tt.want, got)
			require.Equal(t, tt.wantInFlight, state.Turn != nil)
		})
	}
}

func TestReduceDoesNotChangeTheInput(t *testing.T) {
	before, _ := Reduce(State{ActionNames: map[string]string{}}, sent("read"))

	_, _ = Reduce(before, recv(readCall))
	after, effects := Reduce(before, recv(readCall))

	require.Equal(t, []Effect{RunLocal{Call: readCall}}, effects)
	require.NotNil(t, after.Turn)
}

func TestTurnActivity(t *testing.T) {
	tests := []struct {
		name string
		turn Turn
		want string
	}{
		{name: "no frame yet", turn: Turn{}, want: "Waiting for Nullify…"},
		{name: "a frame came", turn: Turn{Heard: true}, want: "Working…"},
		{name: "a status from Nullify", turn: Turn{Heard: true, Status: "Searching findings"}, want: "Searching findings"},
		{name: "stopping", turn: Turn{Heard: true, Cancelling: true, Status: "Stopping…"}, want: "Stopping…"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, tt.turn.Activity())
		})
	}
}

func TestStreamVersionAndNoopTickFastPath(t *testing.T) {
	state, _ := Reduce(State{ActionNames: map[string]string{}}, sent())
	require.Equal(t, uint64(0), state.Turn.StreamVersion)

	state, _ = Reduce(state, recv(chat.ResponseFrame{RequestID: "r1", Status: chat.StatusInProgress, Message: "hello"}))
	require.Equal(t, uint64(1), state.Turn.StreamVersion)

	state, _ = Reduce(state, recv(chat.ResponseFrame{RequestID: "r1", Status: chat.StatusInProgress, Message: "hello"}))
	require.Equal(t, uint64(1), state.Turn.StreamVersion)

	state, _ = Reduce(state, recv(chat.ResponseFrame{RequestID: "r1", Status: chat.StatusInProgress, Message: "hello world"}))
	require.Equal(t, uint64(2), state.Turn.StreamVersion)

	beforeTurn := state.Turn
	next, effects := Reduce(state, Tick{At: t0.Add(time.Second)})
	require.Empty(t, effects)
	require.Same(t, beforeTurn, next.Turn)
}
