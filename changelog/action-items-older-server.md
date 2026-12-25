### Fixed

- `nullify actions`, `nullify api manager list-action-items`, `/inbox` and the MCP tool `list_action_items` read action items from a server whose agent requests have an older format. Before, one agent request in the list made the whole list fail with `decode response: json: cannot unmarshal object`.
