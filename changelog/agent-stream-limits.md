### Fixed

- The agent host connection keeps to the current size limits of Nullify. Large terminal output goes out in several frames of at most 22 KiB, a browser frame over 22 KiB lowers the picture quality or size, and a message over 32 KiB goes out in fragments. Before, the CLI sent terminal and browser frames of up to 48 KiB and whole messages of up to 96 KiB, which a server with agent host support refuses.
