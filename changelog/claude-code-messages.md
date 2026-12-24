### Changed

- A request of Claude Code offers "Allow once" and "Deny". "Always allow" and "Always deny" are gone, because Claude Code took them for one call only.
- A question with choices and a plan of Claude Code show in Nullify, and the terminal of the session takes the answer.
- A session says when the permission mode of Claude Code changes, for example to auto mode, in which it runs tools without a request.

- In an account without Claude Code channels, a message that starts with `!` or `/` is refused, because Claude Code would run it as a command. Type it in the terminal of the session.

### Fixed

- Messages reach Claude Code 2.1.280 and later in a session that the daemon runs. Before, the first message, and later messages in an account without Claude Code channels, could get lost without a sign. A message now waits until Claude Code is ready, and the session says when a message waits or did not reach Claude Code.
- A session says when the version of Claude Code is older than 2.1.280, and when Claude Code waits for an answer in its terminal at the start. The session then shows as waiting in every Nullify client. Nullify presses nothing in such a question, and delivers the message after you answer it.
- A permission question of Claude Code opens a request in Nullify in every session that the daemon runs. Before, it opened only in an account with Claude Code channels, so in other accounts and in a sandbox the session showed as running and nobody could answer. The request has the complete tool input, and the first answer counts, in Nullify or in the terminal.
- If the daemon stops or the connection to a question gets lost, the question stays open in the terminal and nothing is allowed. The session still shows as waiting.
- A message reaches Claude Code after a person refuses a tool or stops a turn in the terminal. Before, it waited until the person typed something.
- A request hides secrets, like the other content of a session.
