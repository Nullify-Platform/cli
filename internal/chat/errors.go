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

	// ErrChatRefused reports that the server refused the subscription to the chat.
	ErrChatRefused = errors.New("the Nullify server refused to open this chat: your role cannot use the Nullify chat, or the chat is not yours")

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

	// ErrUnexpectedResponse reports a server response that the CLI cannot read.
	ErrUnexpectedResponse = errors.New("unexpected response from the Nullify server")

	errSubscribeFailed = errors.New("subscribe failed")
)
