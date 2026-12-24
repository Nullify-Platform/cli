// Wire types shared with the Nullify service. Do not edit; run make fetch-agentwire.

package agentwire

import (
	"encoding/json"
	"time"
)

// Code says why Nullify refused a request about an agent session, a host, a
// thread start or a job. A client chooses what to do from the code.
//
// The ErrorCode constants are not in this list: they are the codes of an
// error message on the agent link.
type Code string

// The refusal codes.
const (
	// CodeUserLimit is a person's own AI limit.
	CodeUserLimit Code = "user_limit"
	// CodeTeamLimit is the AI limit of a team.
	CodeTeamLimit Code = "team_limit"
	// CodeTenantLimit is the AI limit of the organization.
	CodeTenantLimit Code = "tenant_limit"
	// CodeRunLimit is the number of runs allowed in a day or a month.
	CodeRunLimit Code = "run_limit"
	// CodeConcurrencyLimit is the limit on sessions that run at once.
	CodeConcurrencyLimit Code = "concurrency_limit"
	// CodeBudgetUnavailable means that Nullify cannot confirm the AI budget
	// now, so it starts no work.
	CodeBudgetUnavailable Code = "budget_unavailable"
	// CodeHostOffline means that the laptop, server or sandbox of the
	// session cannot be reached.
	CodeHostOffline Code = "host_offline"
	// CodeSessionEnded means that the session has ended.
	CodeSessionEnded Code = "session_ended"
	// CodeTurnedOff means that an admin of the organization turned the
	// feature off and can turn it on.
	CodeTurnedOff Code = "turned_off"
	// CodeNotOffered means that the host, or this Nullify install, does not
	// offer the action.
	CodeNotOffered Code = "not_offered"
	// CodeBusy means that the session or its host cannot take the action
	// now. The same request can succeed later.
	CodeBusy Code = "busy"
	// CodeDiffPending means that the changes of the session are not saved
	// yet.
	CodeDiffPending Code = "diff_pending"
	// CodeRepositoryUnavailable means that Nullify cannot read the
	// repository.
	CodeRepositoryUnavailable Code = "repository_unavailable"
	// CodeSharedChannel means that the chat channel is shared with another
	// organization.
	CodeSharedChannel Code = "shared_channel"
	// CodeForbidden means that the caller may not do the action.
	CodeForbidden Code = "forbidden"
	// CodeNotFound means that the caller can see no such thing.
	CodeNotFound Code = "not_found"
	// CodeInvalid means that the request is not valid.
	CodeInvalid Code = "invalid"
	// CodeConflict means that the request does not fit the current state: the
	// revision is stale, the name is taken, or the status does not allow the
	// action.
	CodeConflict Code = "conflict"
	// CodeStartKeyReused means that the start key belongs to a session with
	// other start values.
	CodeStartKeyReused Code = "start_key_reused"
	// CodeAlreadyResolved means that the request to a person was answered or
	// closed before.
	CodeAlreadyResolved Code = "already_resolved"
	// CodeInternal means that Nullify failed. The caller did nothing wrong.
	CodeInternal Code = "internal"
)

// Codes lists every refusal code.
var Codes = []Code{
	CodeUserLimit, CodeTeamLimit, CodeTenantLimit, CodeRunLimit, CodeConcurrencyLimit, CodeBudgetUnavailable,
	CodeHostOffline, CodeSessionEnded, CodeTurnedOff, CodeNotOffered, CodeBusy, CodeDiffPending,
	CodeRepositoryUnavailable, CodeSharedChannel, CodeForbidden, CodeNotFound, CodeInvalid, CodeConflict,
	CodeStartKeyReused, CodeAlreadyResolved, CodeInternal,
}

// Refusal is the error body of every agent session, host, thread start and
// job route.
type Refusal struct {
	Code Code `json:"code" required:"true" description:"Why Nullify refused the request."`
	// Message is a sentence that a client may show to a person.
	Message string `json:"message" required:"true" description:"A sentence that a client may show to a person."`
	// RetryAt is when the same request can succeed, when Nullify knows it.
	RetryAt *time.Time `json:"retryAt,omitempty" description:"When the same request can succeed, when Nullify knows it."`
	// Fields names each wrong input field of an invalid request.
	Fields []RefusalField `json:"fields,omitempty" description:"Each wrong input field of an invalid request."`
	// Answered is the answer that won. Only already_resolved has it.
	Answered *RefusalAnswered `json:"answered,omitempty" description:"The answer that won, when the code is already_resolved."`
}

// RefusalAnswered is the answer that closed a request before the caller
// answered it.
type RefusalAnswered struct {
	ActionItemID string `json:"actionItemId" required:"true"`
	Status       string `json:"status" required:"true" description:"The status of the request, such as RESOLVED."`
	// Via is the client the answer came from.
	Via string `json:"via,omitempty" description:"The client the answer came from."`
	// By is the person who answered. It is nil when no person did.
	By *RefusalPerson `json:"by,omitempty" description:"The person who answered; absent when no person did."`
	// Answer is the answer as the client sent it.
	Answer json.RawMessage `json:"answer,omitempty"`
	At     *time.Time      `json:"at,omitempty"`
}

// RefusalPerson is a person in a refusal.
type RefusalPerson struct {
	ID    string `json:"id" required:"true"`
	Name  string `json:"name,omitempty"`
	Email string `json:"email,omitempty"`
}

// Codes of a RefusalField.
const (
	// FieldRequired means that the field is missing.
	FieldRequired = "required"
	// FieldInvalid means that the value of the field is not valid.
	FieldInvalid = "invalid"
)

// RefusalField is one wrong input field.
type RefusalField struct {
	// Path is the name of the field. A dot separates the parts of a nested
	// field, such as repo.name.
	Path string `json:"path" required:"true" description:"The name of the field; a dot separates the parts of a nested field."`
	// Code says what is wrong: required, invalid, or a code of the route.
	Code string `json:"code" required:"true" description:"What is wrong: required, invalid, or a code of the route."`
	// Message is a sentence that a client may show to a person.
	Message string `json:"message" required:"true" description:"A sentence that a client may show to a person."`
}

// Enum returns the values of a Code in the OpenAPI specification.
func (Code) Enum() []any {
	values := make([]any, len(Codes))
	for i, code := range Codes {
		values[i] = string(code)
	}
	return values
}
