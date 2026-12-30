### Fixed

- Each agent session (Claude Code, Codex, Cursor, Antigravity, Devin and Nullify) now reports at once when the agent ended its answer and waits for the next message. Before, such a session looked as if the agent still worked. An agent that a person started in a terminal of its own, apart from Claude Code, does not report it.
- A person's terminals and browser tabs stay in the order in which they were opened, also after a reload.
