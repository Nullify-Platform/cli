package chat

import "errors"

var (
	// ErrOrgRequired reports that the chat cannot tell which organisation to use.
	ErrOrgRequired = errors.New("choose an organisation with --org to use the Nullify chat")

	// ErrAmbiguousOrg reports that the organisation scope names more than one provider.
	ErrAmbiguousOrg = errors.New("the organisation scope names more than one provider; choose one with --org")

	// ErrUnsupportedOrg reports an organisation scope that the chat cannot map to a tenant.
	ErrUnsupportedOrg = errors.New("the Nullify chat does not support this organisation's provider")

	// ErrHandshakeRefused reports that the server refused the connection after one token refresh.
	ErrHandshakeRefused = errors.New("the Nullify server refused the chat connection: your sign-in may have expired (run 'nullify auth login'), " +
		"it may have no access to this organisation (check --org), or your network may not be on the organisation's IP allowlist")

	// ErrChatRefused reports that the server refused the subscription to the chat. The CLI opens a chat only after
	// Nullify gave it the general chat, which a role that cannot use the chat does not get, so the refusal is about
	// the chat: Nullify answers the same for a chat that does not exist and for another user's chat.
	ErrChatRefused = errors.New("the Nullify server could not open this chat: it does not exist, or it belongs to another user")

	// ErrProtocolVersion reports a frame in a protocol version that this CLI does not know.
	ErrProtocolVersion = errors.New("the Nullify server uses a newer chat protocol; update the Nullify CLI")

	// ErrMessageTooLarge reports an outgoing action over the size that the server accepts.
	ErrMessageTooLarge = errors.New("the message is too large to send; make it shorter")

	// ErrReconnectsExhausted reports that the connection dropped and every reconnect attempt failed.
	ErrReconnectsExhausted = errors.New("lost the connection to Nullify")

	// ErrClosed reports a call on a closed session.
	ErrClosed = errors.New("chat session closed")

	// ErrCallNotAwaited reports that Nullify no longer waits for the result of a local tool call (HTTP 404).
	ErrCallNotAwaited = errors.New("the Nullify server no longer waits for this result")

	// ErrCallAnswered reports that the result of a local tool call was already accepted (HTTP 409).
	ErrCallAnswered = errors.New("the Nullify server already has a result for this call")

	// ErrResultNotSent reports that the result of a local tool call could not be sent after every retry.
	ErrResultNotSent = errors.New("could not send the result to Nullify")

	// ErrCallExpired reports that the deadline of a local tool call passed before the call could start, so the call
	// does not run.
	ErrCallExpired = errors.New("the Nullify server stopped waiting for this action before it could start")

	// ErrCallTooLate reports that too little time was left before the deadline of a local tool call to start it.
	ErrCallTooLate = errors.New("too little time was left to run this action before Nullify stops waiting")

	// ErrReplyStalled reports that the server sent nothing for StallLimit while a reply ran in print mode.
	ErrReplyStalled = errors.New("no answer from Nullify within 2 minutes, so the reply was stopped; ask again to continue")

	// ErrNoReply reports that a reply ran for longer than TurnLimit in print mode.
	ErrNoReply = errors.New("no reply from Nullify after 16 minutes, so the reply was stopped; ask again to continue")

	// ErrInvalidChatID reports a chat id that is not 1 to 128 letters, digits, hyphens and underscores.
	ErrInvalidChatID = errors.New("the chat id must be 1 to 128 letters, digits, hyphens and underscores")

	// ErrUnexpectedResponse reports a server response that the CLI cannot read.
	ErrUnexpectedResponse = errors.New("unexpected response from the Nullify server")

	// ErrNotRegularFile reports a project instruction file that is not a regular file, for example a link or a folder.
	ErrNotRegularFile = errors.New("not a regular file")

	// ErrMemoryFileExists reports that NULLIFY.md exists and the caller did not ask to replace it.
	ErrMemoryFileExists = errors.New("NULLIFY.md already exists")

	errSubscribeFailed = errors.New("subscribe failed")
)
