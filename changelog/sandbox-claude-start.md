### Fixed

- Claude Code starts its work in a Nullify sandbox. Before, it stopped at its first-run questions (theme, folder trust and the MCP servers of the repository), and nobody was at that terminal to answer them. On your own machine Claude Code still asks these questions.
- In a Nullify sandbox, the Claude Code settings of a repository cannot send the model calls or the telemetry of Claude Code to another address, and its permission rules and permission mode do not approve a tool call without a person. Its `ask` and `deny` rules still apply. The hooks and MCP servers of the repository run in the sandbox.
