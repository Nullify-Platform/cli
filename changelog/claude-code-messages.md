### Fixed

- Messages reach Claude Code 2.1.280 and later in a session that the daemon runs. Before, the first message, and later messages in an account without Claude Code channels, could get lost without a sign. A message now waits until Claude Code is ready, and the session says when a message waits or did not reach Claude Code.
- A session says when the version of Claude Code is older than 2.1.280, and when Claude Code waits for an answer in its terminal at the start. The session then shows as waiting in every Nullify client. Nullify presses nothing in such a question, and delivers the message after you answer it.

### Changed

- In an account without Claude Code channels, a message that starts with `!` or `/` is refused, because Claude Code would run it as a command. Type it in the terminal of the session.
